#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Mine, disconnect and reconnect a block holding a token mint.

A mint input resolves no coin, but the block undo holds one record per
input. The test mines a transaction that spends a native coin and mints a
token, then checks that the node stays up, that the block and its undo are
written, that invalidating the block restores the spent coin and removes
the token output, that reconnecting it restores the token output, and that
the node reads the block back after a restart. getblock and gettxout show
each output's V2 fields, with its value in atoms as an integer.
"""

import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
# The mint delta is pushed before the script runs: DROP it, then push 1.
MINT_SCRIPT = b"\x79\x4e"
FEE = 100_000
MINT_AMOUNT = 1000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    # Bytes(script) || Vec(siblings) || Vec(args), all empty but the script.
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


class V2TokenMintBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=1", "-coinbaseversion=7"]]

    def mine(self, n=1):
        return self.generatetoaddress(
            self.nodes[0], n, regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        )

    def run_test(self):
        node = self.nodes[0]
        self.mine(110)
        root = lotus_v2_branch_leaf(OP_TRUE)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)

        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        cb_txid = cb["txid"]
        value = int(cb["vout"][0]["value"] * XEC)
        mint = v7(
            [
                spend_input(bytes.fromhex(cb_txid)[::-1], 0, OP_TRUE),
                mint_input(token_id, MINT_SCRIPT),
            ],
            [output(value - FEE, root), output(MINT_AMOUNT, root, token_id)],
        )
        assert_equal(node.testv2transaction(mint)["valid"], True)
        mint_txid = node.sendrawtransaction(mint)

        self.log.info("Mine the mint: the node writes the block and its undo")
        [block_hash] = self.mine()
        assert_equal(node.getbestblockhash(), block_hash)
        assert mint_txid in node.getblock(block_hash)["tx"]
        assert node.gettxout(mint_txid, 1) is not None
        assert node.gettxout(cb_txid, 0) is None

        self.log.info("getblock and gettxout show each V2 output's fields")
        tx2 = [t for t in node.getblock(block_hash, 2)["tx"] if t["txid"] == mint_txid][0]
        native = {
            "flags": 0,
            "value": value - FEE,
            "has_token": False,
            "is_burn": False,
            "has_state": False,
            "branches": [root.hex()],
            "paths": [[0]],
        }
        token = dict(
            native, flags=1, value=MINT_AMOUNT, has_token=True, token_id=token_id.hex()
        )
        assert_equal(tx2["vout"][0]["v2"], native)
        assert_equal(tx2["vout"][1]["v2"], token)
        assert_equal(node.gettxout(mint_txid, 0)["v2"], native)
        assert_equal(node.gettxout(mint_txid, 1)["v2"], token)
        # Atoms are JSON integers, never floats.
        assert isinstance(node.gettxout(mint_txid, 1)["v2"]["value"], int)

        self.log.info("Reports read the undo: a mint input has no prevout")
        block = node.getblock(block_hash, 3)
        [tx] = [t for t in block["tx"] if t["txid"] == mint_txid]
        assert "prevout" in tx["vin"][0]
        assert "prevout" not in tx["vin"][1]
        stats = node.getblockstats(block_hash, ["ins", "outs", "utxo_increase"])
        assert_equal(stats["ins"], 2)
        # Two new outputs, one spent coin; the mint input removes none.
        assert_equal(stats["utxo_increase"], 1 + len(block["tx"][0]["vout"]))

        self.log.info("Disconnect it: the spent coin returns, the token goes")
        node.invalidateblock(block_hash)
        assert node.gettxout(mint_txid, 1, False) is None
        assert node.gettxout(cb_txid, 0, False) is not None
        assert mint_txid in node.getrawmempool()

        self.log.info("Reconnect it")
        node.reconsiderblock(block_hash)
        assert_equal(node.getbestblockhash(), block_hash)
        assert node.gettxout(mint_txid, 1) is not None
        assert node.gettxout(cb_txid, 0) is None

        self.log.info("Restart: the block and its undo read back")
        self.restart_node(0)
        assert_equal(node.getbestblockhash(), block_hash)
        assert_equal(node.verifychain(4, 0), True)
        self.mine()


if __name__ == "__main__":
    V2TokenMintBlockTest().main()
