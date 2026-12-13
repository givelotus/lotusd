#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Block and transaction totals count native atoms only.

A token output carries a token quantity, not native atoms. The test mines a
block holding a mint of a quantity at the money limit and a transfer of that
quantity, so the token quantities of the block add up to twice the native
money range, and checks that every surface that sums a block or a
transaction (getblockstats, getblock at verbosity 2 and 3, Chronik's block
info) gives the native sums computed by hand, that none of them fails, and
that inputs less outputs equals the fees, natives only.
"""

import struct
from decimal import Decimal

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
# The mint delta is pushed before the script runs: DROP it, then push 1.
MINT_SCRIPT = b"\x79\x4e"
FEE = 100_000
# The largest token quantity of a transaction: the money limit, 2^62.
QUANTITY = 1 << 62


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def spend_input(txid: bytes, vout: int, script: bytes) -> bytes:
    out = txid + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    return out + ser_compact_size(0) + ser_compact_size(1) + witness(script)


def mint_input(token_id: bytes, script: bytes) -> bytes:
    return token_id + struct.pack("<IIB", 0, 0xFFFFFFFF, 3) + witness(script)


def output(value: int, root: bytes, token_id: bytes = None) -> bytes:
    out = struct.pack("<BQ", 1 if token_id else 0, value)
    if token_id:
        out += token_id
    out += ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


def atoms(value) -> int:
    # Block totals are decimal strings, other amounts decimals.
    return int(Decimal(str(value)) * XEC)


class TokenBlockTotalsTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7", "-chronik"]]

    def run_test(self):
        node = self.nodes[0]
        root = lotus_v2_branch_leaf(OP_TRUE)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        self.generatetoaddress(node, 110, regtest_native_address(root))

        coins = []
        for height in (1, 2):
            cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
            coins.append((bytes.fromhex(cb["txid"])[::-1], atoms(cb["vout"][0]["value"])))
        (cb1, value1), (cb2, value2) = coins

        mint = v7(
            [spend_input(cb1, 0, OP_TRUE), mint_input(token_id, MINT_SCRIPT)],
            [output(value1 - FEE, root), output(QUANTITY, root, token_id)],
        )
        mint_txid = node.sendrawtransaction(mint)
        transfer = v7(
            [
                spend_input(cb2, 0, OP_TRUE),
                spend_input(bytes.fromhex(mint_txid)[::-1], 1, OP_TRUE),
            ],
            [output(value2 - FEE, root), output(QUANTITY, root, token_id)],
        )
        transfer_txid = node.sendrawtransaction(transfer)

        [block_hash] = self.generatetoaddress(node, 1, regtest_native_address(root))
        block = node.getblock(block_hash, 2)
        assert_equal(
            sorted(t["txid"] for t in block["tx"][1:]),
            sorted([mint_txid, transfer_txid]),
        )
        coinbase_out = sum(atoms(o["value"]) for o in block["tx"][0]["vout"])

        # By hand, natives only: each transaction spends one native coin and
        # pays FEE; the token quantities are neither inputs nor outputs.
        native_in = value1 + value2
        native_out = value1 + value2 - 2 * FEE
        fees = 2 * FEE
        assert_equal(native_in - native_out, fees)

        self.log.info("getblockstats sums native atoms")
        stats = node.getblockstats(block_hash)
        assert_equal(atoms(stats["total_out"]), native_out)
        assert_equal(atoms(stats["totalfee"]), fees)
        assert_equal(atoms(stats["minfee"]), FEE)
        assert_equal(atoms(stats["maxfee"]), FEE)
        assert_equal(atoms(stats["medianfee"]), FEE)
        assert_equal(stats["ins"], 4)
        assert_equal(stats["outs"], 4 + len(block["tx"][0]["vout"]))

        self.log.info("getblock gives each transaction its native fee")
        for verbosity in (2, 3):
            txs = node.getblock(block_hash, verbosity)["tx"]
            for tx in txs[1:]:
                assert_equal(atoms(tx["fee"]), FEE)
            assert_equal(sum(atoms(tx["fee"]) for tx in txs[1:]), fees)

        self.log.info("Chronik's block info sums native atoms")
        info = node.get_chronik_client().block(block_hash).ok().block_info
        assert_equal(int(info.sum_input_sats), native_in)
        assert_equal(int(info.sum_normal_output_sats), native_out)
        assert_equal(int(info.sum_coinbase_output_sats), coinbase_out)
        assert_equal(int(info.sum_burned_sats), 0)
        assert_equal(int(info.sum_input_sats) - int(info.sum_normal_output_sats), fees)


if __name__ == "__main__":
    TokenBlockTotalsTest().main()
