#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8) in real transactions.

Coins are locked to the two checks of the shared script vectors
(src/test/data/bls_opcode_vectors.json, from the lotus repository's
gen_bls_opcode_vectors.py): a Groth16 verifier, whose verifying key is in the
script and whose proof and public input are the spend's arguments, and a KZG
opening check, spent with the opening proof. Each is spent and mined; the
same spend with a wrong public input or a wrong proof is refused. The charge
the node reports is the vectors' static charge.
"""

import json
import os
import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
FEE = 300_000
# The spends pay for their compute charge (about 17,000 cu for Groth16).
SPEND_FEE = 3_000_000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid_hex: str, vout: int, script: bytes, args=()) -> bytes:
    out = bytes.fromhex(txid_hex)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)  # path 0, one witness
    out += ser_bytes(script) + ser_compact_size(0)  # no siblings
    out += ser_compact_size(len(args)) + b"".join(ser_bytes(a) for a in args)
    return out


def output(value: int, root: bytes) -> bytes:
    out = struct.pack("<BQ", 0, value)
    out += ser_compact_size(1) + root
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class Bls12381OpcodesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def coinbase(self, height: int):
        block = self.node.getblock(self.node.getblockhash(height), 2)
        cb = block["tx"][0]
        return cb["txid"], 0, int(cb["vout"][0]["value"] * XEC)

    def mine(self, n=1):
        return self.generatetoaddress(self.node, n, self.address)

    def fund(self, height: int, script: bytes):
        txid, vout, value = self.coinbase(height)
        raw = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [output(value - FEE, lotus_v2_branch_leaf(script))],
        )
        funded = self.node.sendrawtransaction(raw)
        self.mine()
        assert funded not in self.node.getrawmempool()
        return funded, value - FEE

    def vectors(self):
        path = os.path.join(
            self.config["environment"]["SRCDIR"],
            "src", "test", "data", "bls_opcode_vectors.json",
        )
        with open(path, encoding="utf8") as f:
            rows = json.load(f)["valid"]
        return {row["name"]: row for row in rows}

    def run_test(self):
        self.node = self.nodes[0]
        self.address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.mine(110)
        rows = self.vectors()
        groth16 = rows["groth16 proof verifies"]
        wrong_input = rows["groth16 proof fails for another public input"]
        kzg = rows["kzg opening verifies"]
        wrong_proof = rows["kzg opening fails for another proof"]
        # The failing rows end in NOT; their arguments, under the plain
        # script, make it false.
        self.spend(1, "Groth16 proof", groth16,
                   [bytes.fromhex(a) for a in wrong_input["args_hex"]])
        self.spend(2, "KZG opening", kzg,
                   [bytes.fromhex(a) for a in wrong_proof["args_hex"]])

    def spend(self, height, name, row, wrong_args):
        self.log.info(f"Spend a coin locked to a {name} check")
        script = bytes.fromhex(row["script_hex"])
        args = [bytes.fromhex(a) for a in row["args_hex"]]
        coin, value = self.fund(height, script)
        back = [output(value - SPEND_FEE, lotus_v2_branch_leaf(OP_TRUE))]
        wrong = v7([spend_input(coin, 0, script, wrong_args)], back)
        assert_equal(self.node.testvmtransaction(wrong)["valid"], False)
        assert_raises_rpc_error(-26, None, self.node.sendrawtransaction, wrong)
        good = v7([spend_input(coin, 0, script, args)], back)
        result = self.node.testvmtransaction(good)
        assert_equal(result["valid"], True)
        assert_equal(result["invocations"][0]["accounting_cost"], row["static_cost"])
        self.log.info(f"  {name}: {len(script)} script bytes, "
                      f"invocation {result['invocations'][0]}")
        txid = self.node.sendrawtransaction(good, 0)
        block = self.mine()[0]
        assert txid in self.node.getblock(block)["tx"]


if __name__ == "__main__":
    Bls12381OpcodesTest().main()
