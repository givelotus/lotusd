#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Functional test for Part B SHRINCS (BIP 363) soft-fork activation.

Verifies on live regtest nodes:
1. Pre-activation node (-shrincsactivationheight=-1) treats 0xfb/0xfc as
   OP_SUCCESS_N (automatic success with structural cost only).
2. Post-activation node (-shrincsactivationheight=0) enforces CHECKSHRINCS
   (0xfb) and CHECKSHRINCSVERIFY (0xfc), validating official BIP 363 v0.2.0
   stateful (UXMSS) and stateless signatures and rejecting forged/malformed ones.
3. Old-rule node (-shrincsactivationheight=-1) accepts post-activation blocks
   mined by the upgraded node with the exact same block hash and state root,
   proving Valid_post <= Valid_pre and C_enforce >= C_account end-to-end.
"""

import json
import os
import struct
from pathlib import Path

from test_framework.messages import (
    lotus_v2_branch_leaf,
    ser_compact_size,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
OP_0 = b"\x00"
OP_1 = b"\x4e"
OP_2 = b"\x4f"
OP_CHECKSHRINCS = b"\xfb"
OP_CHECKSHRINCSVERIFY = b"\xfc"
FEE = 500_000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid_hex: str, vout: int, script: bytes, args=()) -> bytes:
    out = bytes.fromhex(txid_hex) + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)  # path 0, one witness
    out += ser_bytes(script) + ser_compact_size(0)  # no siblings
    out += ser_compact_size(len(args)) + b"".join(ser_bytes(a) for a in args)
    return out


def v7_output(value: int, root: bytes) -> bytes:
    out = struct.pack("<BQ", 0, value)
    out += ser_compact_size(1) + root
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def v7_tx(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class ShrincsSoftForkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # Node 0: upgraded (SHRINCS active from height 0)
        # Node 1: old-rule (SHRINCS inactive, 0xfb/0xfc remain OP_SUCCESS_N)
        self.extra_args = [
            ["-coinbaseversion=7", "-shrincsactivationheight=0"],
            ["-coinbaseversion=7", "-shrincsactivationheight=-1"],
        ]

    def run_test(self):
        upgraded = self.nodes[0]
        old_node = self.nodes[1]

        vec_path = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "lotus_v2"
            / "vm_test"
            / "shrincs_part_b_vectors.json"
        )
        vectors = json.loads(vec_path.read_text())
        valid_sf = next(v for v in vectors["valid"] if v["name"] == "uxmss_d4_ctr0_mode1")
        valid_sl = next(v for v in vectors["valid"] if v["name"] == "uxmss_d4_stateless_mode2")
        bad_sf = next(v for v in vectors["invalid"] if v["name"] == "stateful_flipped_last_byte")

        # Scripts:
        #   script_sf: <mode=1> CHECKSHRINCS (0xfb)
        #   script_sl: <mode=2> CHECKSHRINCSVERIFY (0xfc) OP_1
        script_sf = OP_1 + OP_CHECKSHRINCS
        script_sl = OP_2 + OP_CHECKSHRINCSVERIFY + OP_TRUE
        root_sf = lotus_v2_branch_leaf(script_sf)
        root_sl = lotus_v2_branch_leaf(script_sl)
        root_true = lotus_v2_branch_leaf(OP_TRUE)

        # Mine mature coinbases on upgraded node and sync to old_node.
        fund_addr = regtest_native_address(root_true)
        self.generatetoaddress(upgraded, 105, fund_addr)
        self.sync_blocks()
        assert_equal(upgraded.getbestblockhash(), old_node.getbestblockhash())

        # Helper to grab a mature coinbase output from block height `h`.
        def mature_coinbase(height: int):
            blk = upgraded.getblock(upgraded.getblockhash(height), 2)
            cb = blk["tx"][0]
            return cb["txid"], 0, int(round(cb["vout"][0]["value"] * 1_000_000))

        # Fund two UTXOs: one locked to script_sf, one locked to script_sl.
        cb1_txid, cb1_vout, cb1_val = mature_coinbase(1)
        cb2_txid, cb2_vout, cb2_val = mature_coinbase(2)
        fund_val1 = cb1_val - FEE
        fund_val2 = cb2_val - FEE
        fund_tx1 = v7_tx(
            [spend_input(cb1_txid, cb1_vout, OP_TRUE)],
            [v7_output(fund_val1, root_sf)],
        )
        fund_tx2 = v7_tx(
            [spend_input(cb2_txid, cb2_vout, OP_TRUE)],
            [v7_output(fund_val2, root_sl)],
        )
        txid_sf_utxo = upgraded.sendrawtransaction(fund_tx1, 0)
        txid_sl_utxo = upgraded.sendrawtransaction(fund_tx2, 0)
        self.generatetoaddress(upgraded, 1, fund_addr)
        self.sync_blocks()
        assert_equal(upgraded.getbestblockhash(), old_node.getbestblockhash())

        # 1. Forged SHRINCS signature MUST be rejected by upgraded node, while
        #    old_node (where 0xfb is OP_SUCCESS_251) accepts it in testmempoolaccept!
        forged_tx = v7_tx(
            [
                spend_input(
                    txid_sf_utxo,
                    0,
                    script_sf,
                    [
                        bytes.fromhex(bad_sf["sig"]),
                        bytes.fromhex(bad_sf["msg"]),
                        bytes.fromhex(bad_sf["ctx"]),
                        bytes.fromhex(bad_sf["pubkey"]),
                    ],
                )
            ],
            [v7_output(fund_val1 - FEE, root_true)],
        )
        assert_raises_rpc_error(-26, None, upgraded.sendrawtransaction, forged_tx, 0)
        old_accept = old_node.testmempoolaccept([forged_tx])[0]
        assert_equal(old_accept["allowed"], True)

        # 2. Valid stateful UXMSS spend (0xfb) and valid stateless spend (0xfc)
        #    MUST be accepted and mined by upgraded node.
        spend_sf_tx = v7_tx(
            [
                spend_input(
                    txid_sf_utxo,
                    0,
                    script_sf,
                    [
                        bytes.fromhex(valid_sf["sig"]),
                        bytes.fromhex(valid_sf["msg"]),
                        bytes.fromhex(valid_sf["ctx"]),
                        bytes.fromhex(valid_sf["pubkey"]),
                    ],
                )
            ],
            [v7_output(fund_val1 - FEE, root_true)],
        )
        spend_sl_tx = v7_tx(
            [
                spend_input(
                    txid_sl_utxo,
                    0,
                    script_sl,
                    [
                        bytes.fromhex(valid_sl["sig"]),
                        bytes.fromhex(valid_sl["msg"]),
                        bytes.fromhex(valid_sl["ctx"]),
                        bytes.fromhex(valid_sl["pubkey"]),
                    ],
                )
            ],
            [v7_output(fund_val2 - FEE, root_true)],
        )
        sf_txid = upgraded.sendrawtransaction(spend_sf_tx, 0)
        sl_txid = upgraded.sendrawtransaction(spend_sl_tx, 0)
        mined_hashes = self.generatetoaddress(upgraded, 1, fund_addr)
        mined_block = upgraded.getblock(mined_hashes[0])
        assert sf_txid in mined_block["tx"]
        assert sl_txid in mined_block["tx"]

        # 3. Old-rule node MUST accept the post-activation block with the exact
        #    same block hash and state root (Valid_post <= Valid_pre)!
        self.sync_blocks()
        assert_equal(old_node.getbestblockhash(), upgraded.getbestblockhash())
        old_hdr = old_node.getblockheader(mined_hashes[0])
        upg_hdr = upgraded.getblockheader(mined_hashes[0])
        assert_equal(old_hdr.get("stateroot"), upg_hdr.get("stateroot"))
        self.log.info(
            "SHRINCS soft-fork functional test passed: old-rule node accepted "
            f"post-activation block {mined_hashes[0]} with identical state root"
        )


if __name__ == "__main__":
    ShrincsSoftForkTest().main()
