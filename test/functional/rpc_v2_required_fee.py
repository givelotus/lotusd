#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise the indexed standalone quote and its inactive default."""

from test_framework.messages import COutPoint, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import new_v7_tx, regtest_native_address, v2_txout, v7_input

OP_TRUE = b"\x4e"
COINBASE_MATURITY = 100
FEE_WINDOW_BLOCKS = 6


def unsigned_decimal(value):
    assert isinstance(value, str)
    number = int(value)
    assert number >= 0
    assert_equal(value, str(number))
    return number


class V2RequiredFeeTest(BitcoinTestFramework):
    variants = {"default": {}, "indexed": {"indexed_fee_node_arg": ["-v2indexedfees=1"]}}

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=1", "-coinbaseversion=7"]]

    def add_options(self, parser):
        parser.add_argument(
            "--indexed-fee-node-arg",
            action="append",
            default=[],
            help="Node argument selecting the private indexed fee regtest profile",
        )

    def setup_network(self):
        self.extra_args[0].extend(self.options.indexed_fee_node_arg)
        super().setup_network()

    def run_test(self):
        node = self.nodes[0]
        assert node.help("getv2requiredfee").startswith("getv2requiredfee")
        if not self.options.indexed_fee_node_arg:
            assert_raises_rpc_error(
                -1, "Indexed V2 fee policy is inactive", node.getv2requiredfee, "00"
            )
            return

        branch = lotus_v2_branch_leaf(OP_TRUE)
        address = regtest_native_address(branch)
        self.generatetoaddress(node, COINBASE_MATURITY + 2, address)
        [coinbase] = node.getblock(node.getblockhash(1), 2)["tx"]
        value = coinbase["vout"][0]["v2"]["value"]

        def draft(vout, output_amount):
            tx = new_v7_tx()
            # Both the RPC and the framework serialize the digest in order.
            prevout = COutPoint(int(coinbase["txid"], 16), vout)
            tx.vin = [v7_input(prevout, OP_TRUE)]
            tx.vout = [v2_txout(output_amount, branch)]
            return tx.serialize().hex()

        tx_hex = draft(0, value)
        quote = node.getv2requiredfee(tx_hex)
        self.check_quote(node, quote, tx_hex)

        # Fee size does not affect the serialized resource cost of this fixed
        # shape. The quote has to work before the proposed fee is funded.
        required = unsigned_decimal(quote["required_fee_atoms"])
        assert 0 < required < value
        assert_equal(node.getv2requiredfee(draft(0, value - required)), quote)
        assert_equal(node.getrawmempool(), [])

        assert_raises_rpc_error(-22, "TX decode failed", node.getv2requiredfee, "00")
        assert_raises_rpc_error(
            -8, "coinbase", node.getv2requiredfee, coinbase["hex"]
        )
        assert_raises_rpc_error(
            -25, "Input", node.getv2requiredfee, draft(0x7FFFFFFF, value)
        )

        # Tip identity and lagged state move together. On disconnect the same
        # input and parent state reproduce the previous quote exactly.
        [next_tip] = self.generatetoaddress(node, 1, address)
        next_quote = node.getv2requiredfee(tx_hex)
        self.check_quote(node, next_quote, tx_hex)
        assert_equal(next_quote["parent_hash"], next_tip)
        assert_equal(
            next_quote["byte_fee_state_height"], quote["byte_fee_state_height"] + 1
        )
        assert_equal(
            next_quote["transaction_cost_cu"], quote["transaction_cost_cu"]
        )
        node.invalidateblock(next_tip)
        assert_equal(node.getv2requiredfee(tx_hex), quote)

        self.restart_node(0)
        assert_equal(node.getv2requiredfee(tx_hex), quote)

        # Both profiles can use the same base directory without sharing chain
        # data. Switching back also verifies that the indexed tip survived.
        indexed_genesis = node.getblockhash(0)
        self.restart_node(0, extra_args=["-acceptnonstdtxn=1", "-coinbaseversion=7"])
        assert_equal(node.getblockcount(), 0)
        assert node.getblockhash(0) != indexed_genesis
        assert_raises_rpc_error(
            -1, "Indexed V2 fee policy is inactive", node.getv2requiredfee, tx_hex
        )
        self.restart_node(0)
        assert_equal(node.getv2requiredfee(tx_hex), quote)

    def check_quote(self, node, quote, tx_hex):
        height = node.getblockcount()
        assert_equal(quote["parent_height"], height)
        assert_equal(quote["parent_hash"], node.getbestblockhash())
        assert_equal(
            quote["byte_fee_state_height"], max(0, height - COINBASE_MATURITY)
        )
        assert_equal(len(bytes.fromhex(tx_hex)), 108)
        assert_equal(quote["serialized_bytes"], 108)
        assert_equal(quote["base_cost_cu"], "0")
        assert_equal(quote["includes_block_framing"], False)
        for key in ("byte_fee_index", "candidate_fee_index"):
            assert unsigned_decimal(quote[key]["subsidy_atoms"]) > 0
            assert unsigned_decimal(quote[key]["parent_work"]) > 0
        unsigned_decimal(quote["ema_block_cost_cu"])
        # The approved reference schedule charges L=755 for a 108-byte
        # transaction with one 116-byte Coin and a 3-CU OP_1 invocation.
        assert_equal(unsigned_decimal(quote["transaction_cost_cu"]), 757)
        byte_fee = unsigned_decimal(quote["byte_fee_atoms"])
        token_burn = unsigned_decimal(quote["token_burn_atoms"])
        cu_share = unsigned_decimal(quote["cu_share_atoms"])
        assert_equal(token_burn, 0)
        assert_equal(unsigned_decimal(quote["consensus_fee_floor_atoms"]), byte_fee)
        next_required = unsigned_decimal(quote["next_block_required_fee_atoms"])
        assert_equal(next_required, max(byte_fee, token_burn + cu_share))

        window = quote["byte_fee_window"]
        assert_equal(window["from_height"], height + 1)
        assert_equal(window["through_height"], height + FEE_WINDOW_BLOCKS)
        window_byte_fee = unsigned_decimal(window["max_byte_fee_atoms"])
        # Indexed regtest never retargets and has no bootstrap issuance.
        assert_equal(window_byte_fee, byte_fee)
        assert_equal(
            unsigned_decimal(window["max_consensus_fee_floor_atoms"]),
            max(window_byte_fee, token_burn),
        )
        assert_equal(
            unsigned_decimal(quote["required_fee_atoms"]),
            max(next_required, window_byte_fee),
        )


if __name__ == "__main__":
    V2RequiredFeeTest().main()
