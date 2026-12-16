#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""CHECKSHRINCS (0xfb) and CHECKSHRINCSVERIFY (0xfc) on regtest.

Coins are locked to scripts that check a BIP 363 signature from the shared
vectors (src/lotus_v2/vm_test/shrincs_vectors.json) over its fixed message:
`<msg> <ctx> <pubkey> <mode> CHECKSHRINCSVERIFY TRUE`, with the signature
as the spend's argument, and `... CHECKSHRINCS NOT` for the plain form.
A stateful and a stateless signature are each relayed and mined in the
VERIFY form, whose check block validation defers. A wrong signature is
refused by the VERIFY form, makes the plain form push false (so the NOT
script is spent with it), and a 47-byte key or a 256-byte context is a
script error in either form.
"""

import json
import os
import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
NOT = b"\x9c"
CHECKSHRINCS, CHECKSHRINCSVERIFY = b"\xfb", b"\xfc"
FEE = 2_000_000


def push(data: bytes) -> bytes:
    if len(data) == 0:
        return b"\x4c\x00"
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) < 253:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4c\xfd" + struct.pack("<H", len(data)) + data


def small(value: int) -> bytes:
    return b"\x00" if value == 0 else bytes([0x4D + value])


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid_hex, vout, script, args=()):
    out = bytes.fromhex(txid_hex)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)
    out += ser_bytes(script) + ser_compact_size(0)
    out += ser_compact_size(len(args)) + b"".join(ser_bytes(a) for a in args)
    return out


def output(value, root):
    out = struct.pack("<BQ", 0, value)
    out += ser_compact_size(1) + root
    out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
    return out


def v7(inputs, outputs):
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


def lock(vector, op, tail, pubkey=None, ctx=None):
    return (push(bytes.fromhex(vector["msg"]))
            + push(bytes.fromhex(vector["ctx"]) if ctx is None else ctx)
            + push(bytes.fromhex(vector["pubkey"]) if pubkey is None else pubkey)
            + small(vector["mode"]) + op + tail)


class ShrincsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def run_test(self):
        node = self.nodes[0]
        path = os.path.join(self.config["environment"]["SRCDIR"], "src",
                            "lotus_v2", "vm_test", "shrincs_vectors.json")
        with open(path, encoding="utf8") as f:
            vectors = {v["name"]: v for v in json.load(f)["valid"]}
        stateful = vectors["uxmss_d255_ctr254"]
        stateless = vectors["uxmss_d4_stateless_mode2_ctx"]

        profile = node.getvmprofile()
        classes = {e["byte"]: e["class"] for e in profile["opcodes"]}
        assert_equal(classes["fb"], "assigned")
        assert_equal(classes["fc"], "assigned")

        address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.generatetoaddress(node, 110, address)

        def fund(height, script):
            cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
            value = int(cb["vout"][0]["value"] * XEC)
            tx = v7([spend_input(cb["txid"], 0, OP_TRUE)],
                    [output(value - FEE, lotus_v2_branch_leaf(script))])
            return node.sendrawtransaction(tx, 0), value - FEE

        verify_sf = lock(stateful, CHECKSHRINCSVERIFY, OP_TRUE)
        verify_sl = lock(stateless, CHECKSHRINCSVERIFY, OP_TRUE)
        plain_not = lock(stateful, CHECKSHRINCS, NOT)
        short_key = lock(stateful, CHECKSHRINCS, NOT,
                         pubkey=bytes.fromhex(stateful["pubkey"])[:47])
        long_ctx = lock(stateless, CHECKSHRINCS, NOT, ctx=bytes(256))
        coins = [fund(h, s) for h, s in
                 enumerate([verify_sf, verify_sl, plain_not, short_key,
                            long_ctx], start=1)]
        self.generatetoaddress(node, 1, address)

        def spend(index, script, sig):
            coin, value = coins[index]
            return v7([spend_input(coin, 0, script, [sig])],
                      [output(value - FEE, lotus_v2_branch_leaf(OP_TRUE))])

        sf_sig = bytes.fromhex(stateful["sig"])
        sl_sig = bytes.fromhex(stateless["sig"])
        bad_sf = sf_sig[:-1] + bytes([sf_sig[-1] ^ 1])
        bad_sl = sl_sig[:-1] + bytes([sl_sig[-1] ^ 1])

        self.log.info("CHECKSHRINCSVERIFY refuses a wrong signature")
        for index, script, sig in ((0, verify_sf, bad_sf),
                                   (1, verify_sl, bad_sl),
                                   (1, verify_sl, sl_sig[:-1])):
            tx = spend(index, script, sig)
            assert_equal(node.testvmtransaction(tx)["valid"], False)
            assert_raises_rpc_error(-26, None, node.sendrawtransaction, tx, 0)

        self.log.info("A 47-byte key or a 256-byte context is a script error")
        for index, script, sig in ((3, short_key, sf_sig),
                                   (4, long_ctx, sl_sig)):
            tx = spend(index, script, sig)
            assert_equal(node.testvmtransaction(tx)["valid"], False)
            assert_raises_rpc_error(-26, None, node.sendrawtransaction, tx, 0)

        self.log.info("A wrong signature makes CHECKSHRINCS push false")
        plain_bad = spend(2, plain_not, bad_sf)
        assert_equal(node.testvmtransaction(plain_bad)["valid"], True)
        plain_good = spend(2, plain_not, sf_sig)
        assert_equal(node.testvmtransaction(plain_good)["valid"], False)

        self.log.info("Stateful (depth 255) and stateless spends are mined")
        txids = [node.sendrawtransaction(spend(0, verify_sf, sf_sig), 0),
                 node.sendrawtransaction(spend(1, verify_sl, sl_sig), 0),
                 node.sendrawtransaction(plain_bad, 0)]
        block = self.generatetoaddress(node, 1, address)[0]
        mined = node.getblock(block)["tx"]
        for txid in txids:
            assert txid in mined


if __name__ == "__main__":
    ShrincsTest().main()
