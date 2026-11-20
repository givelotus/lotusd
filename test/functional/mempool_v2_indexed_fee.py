#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Apply the indexed fee to native relay through all mempool entry points."""

from test_framework.messages import (
    COutPoint,
    lotus_v2_branch_leaf,
    lotus_v2_compute_tx_identities,
    uint256_from_str,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import new_v7_tx, regtest_native_address, v2_txout, v7_input

OP_TRUE = b"\x4e"
MINT_SCRIPT = b"\x79\x4e"
COINBASE_MATURITY = 100


class V2IndexedFeeRelayTest(BitcoinTestFramework):
    variants = {"default": {}, "indexed": {"indexed": True}}

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-acceptnonstdtxn=1", "-coinbaseversion=7", "-minrelaytxfee=0.000001"
        ]]

    def add_options(self, parser):
        parser.add_argument("--indexed", action="store_true")

    def setup_network(self):
        if self.options.indexed:
            self.extra_args[0].append("-v2indexedfees=1")
        super().setup_network()

    def run_test(self):
        node = self.nodes[0]
        root = lotus_v2_branch_leaf(OP_TRUE)
        self.generatetoaddress(node, COINBASE_MATURITY + 6, regtest_native_address(root))

        def coinbase(height):
            [tx] = node.getblock(node.getblockhash(height), 2)["tx"]
            return COutPoint(int(tx["txid"], 16), 0), (
                tx["vout"][0]["v2"]["value"]
            )

        def spend(prevout, output_value):
            tx = new_v7_tx()
            tx.vin = [v7_input(prevout, OP_TRUE)]
            tx.vout = [v2_txout(output_value, root)]
            return tx

        def raw(tx):
            return tx.serialize().hex()

        def assert_allowed(raws):
            results = node.testmempoolaccept(raws, 0)
            assert all(result["allowed"] for result in results), results

        prev, value = coinbase(1)
        free = raw(spend(prev, value))
        if not self.options.indexed:
            assert_raises_rpc_error(
                -1, "Indexed V2 fee policy is inactive", node.getv2requiredfee, free
            )
            [result] = node.testmempoolaccept([free], 0)
            assert_equal(result["reject-reason"], "bad-txns-fee-floor")
            return

        config = node.getchainconfig()
        chain_id = bytes.fromhex(config["chain"]["chainid"])

        def digest(tx):
            return lotus_v2_compute_tx_identities(tx, chain_id)[0]

        quote = node.getv2requiredfee(free)
        required = int(quote["required_fee_atoms"])
        floor = int(quote["consensus_fee_floor_atoms"])
        assert 0 < floor <= required < value // 3

        # Local prioritization can adjust a mining bid. The indexed checks
        # require atoms actually relinquished by the transaction.
        below = spend(prev, value - required + 1)
        node.prioritisetransaction(digest(below).hex(), 0, required + 1)
        [result] = node.testmempoolaccept([raw(below)], 0)
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-fee-floor" if required == floor
                     else "min indexed relay fee not met")
        assert_equal(node.getrawmempool(), [])
        parent = spend(prev, value - required)
        assert_allowed([raw(parent)])
        assert_equal(node.sendrawtransaction(raw(parent), 0), digest(parent).hex())

        # An already-admitted producer and a package-only producer have the
        # same priced coin shape as the confirmed input above. The indexed
        # coin record uses fixed widths for its lifetime and height fields.
        child_prev = COutPoint(uint256_from_str(digest(parent)), 0)
        child = spend(child_prev, parent.vout[0].nValue - required)
        assert_allowed([raw(child)])
        assert_equal(node.sendrawtransaction(raw(child), 0), digest(child).hex())

        prev, value = coinbase(2)
        parent = spend(prev, value - required)
        child_prev = COutPoint(uint256_from_str(digest(parent)), 0)
        child = spend(child_prev, parent.vout[0].nValue - required)
        assert_allowed([raw(parent), raw(child)])
        assert_equal(node.submitpackage([raw(parent), raw(child)])["package_msg"],
                     "success")

        prev, value = coinbase(3)
        parent = spend(prev, value - required)
        child_prev = COutPoint(uint256_from_str(digest(parent)), 0)
        underpaid = spend(child_prev, parent.vout[0].nValue - required + 1)
        before = set(node.getrawmempool())
        rejected = node.submitrawtxbatch([raw(parent), raw(underpaid)], 0)
        assert_equal(rejected["accepted"], False)
        assert_equal(set(node.getrawmempool()), before)
        child = spend(child_prev, parent.vout[0].nValue - required)
        batch = [raw(parent), raw(child)]
        assert_equal(node.testrawtxbatch(batch, 0)["allowed"], True)
        result = node.submitrawtxbatch(batch, 0)
        assert_equal(result["accepted"], True)
        assert_equal(result["txids"], [digest(parent).hex(), digest(child).hex()])

        # A mint witness incurs a charge and the token output adds its burn
        # floor. The mint input has no outpoint to project as a spent coin.
        prev, value = coinbase(4)
        mint = spend(prev, value)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        mint_input = v7_input(COutPoint(uint256_from_str(token_id), 0), MINT_SCRIPT)
        mint_input.nFlags = 3
        token_out = v2_txout(1_000, root)
        token_out.nFlags = 1
        token_out.tokenId = token_id
        mint.vin.append(mint_input)
        mint.vout.append(token_out)
        quote = node.getv2requiredfee(raw(mint))
        assert int(quote["token_burn_atoms"]) > 0
        mint.vout[0].nValue -= int(quote["required_fee_atoms"])
        assert_allowed([raw(mint)])


if __name__ == "__main__":
    V2IndexedFeeRelayTest().main()
