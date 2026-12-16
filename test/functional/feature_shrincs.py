#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SHRINCS via CHECKDATASIG (0xbd) and CHECKDATASIGVERIFY (0xc6) on regtest.

Coins are locked to scripts that check a BIP 363 signature (empty context)
from the shared vectors (src/lotus_v2/vm_test/shrincs_vectors.json) over its
fixed message:
`<msg> <pubkey> <alg> CHECKDATASIGVERIFY TRUE`, with the signature as the
spend's argument, and `... CHECKDATASIG NOT` for the plain form (algorithms 7
either, 8 stateful only, 9 stateless only). A stateful and a stateless
signature are each relayed and mined in the VERIFY form, whose check block
validation defers. A wrong signature is refused by the VERIFY form, makes the
plain form push false (so the NOT script is spent with it), and a 47-byte key
or algorithm 10 is a script error in either form. Bytes 0xfb and 0xfc are
unassigned again (OP_SUCCESS).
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
CHECKDATASIG, CHECKDATASIGVERIFY = b"\xbd", b"\xc6"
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


def lock(vector, op, tail, pubkey=None, alg=None):
    return (push(bytes.fromhex(vector["msg"]))
            + push(bytes.fromhex(vector["pubkey"]) if pubkey is None else pubkey)
            + small(vector["algorithm"] if alg is None else alg) + op + tail)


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
        stateless = vectors["uxmss_d4_stateless_alg9_msg45"]

        profile = node.getvmprofile()
        classes = {e["byte"]: e["class"] for e in profile["opcodes"]}
        assert_equal(classes["fb"], "success")
        assert_equal(classes["fc"], "success")
        assert_equal(classes["84"], "assigned")

        address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.generatetoaddress(node, 110, address)

        def fund(height, script):
            cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
            value = int(cb["vout"][0]["value"] * XEC)
            tx = v7([spend_input(cb["txid"], 0, OP_TRUE)],
                    [output(value - FEE, lotus_v2_branch_leaf(script))])
            return node.sendrawtransaction(tx, 0), value - FEE

        verify_sf = lock(stateful, CHECKDATASIGVERIFY, OP_TRUE)
        verify_sl = lock(stateless, CHECKDATASIGVERIFY, OP_TRUE)
        plain_not = lock(stateful, CHECKDATASIG, NOT)
        short_key = lock(stateful, CHECKDATASIG, NOT,
                         pubkey=bytes.fromhex(stateful["pubkey"])[:47])
        bad_alg = lock(stateless, CHECKDATASIG, NOT, alg=10)
        coins = [fund(h, s) for h, s in
                 enumerate([verify_sf, verify_sl, plain_not, short_key,
                            bad_alg, verify_sf, verify_sl], start=1)]
        self.generatetoaddress(node, 1, address)

        def spend(index, script, sig):
            coin, value = coins[index]
            return v7([spend_input(coin, 0, script, [sig])],
                      [output(value - FEE, lotus_v2_branch_leaf(OP_TRUE))])

        sf_sig = bytes.fromhex(stateful["sig"])
        sl_sig = bytes.fromhex(stateless["sig"])
        bad_sf = sf_sig[:-1] + bytes([sf_sig[-1] ^ 1])
        bad_sl = sl_sig[:-1] + bytes([sl_sig[-1] ^ 1])

        self.log.info("CHECKDATASIGVERIFY (SHRINCS) refuses a wrong signature")
        for index, script, sig in ((0, verify_sf, bad_sf),
                                   (1, verify_sl, bad_sl),
                                   (1, verify_sl, sl_sig[:-1])):
            tx = spend(index, script, sig)
            assert_equal(node.testvmtransaction(tx)["valid"], False)
            assert_raises_rpc_error(-26, None, node.sendrawtransaction, tx, 0)

        self.log.info("A 47-byte key or algorithm 10 is a script error")
        for index, script, sig in ((3, short_key, sf_sig),
                                   (4, bad_alg, sl_sig)):
            tx = spend(index, script, sig)
            assert_equal(node.testvmtransaction(tx)["valid"], False)
            assert_raises_rpc_error(-26, None, node.sendrawtransaction, tx, 0)

        self.log.info("A wrong signature makes CHECKDATASIG (SHRINCS) push false")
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

        self.log.info("Multi-tx ConnectBlock deferred-batch failure fallback")
        good_batch_tx = spend(5, verify_sf, sf_sig)
        bad_batch_tx = spend(6, verify_sl, bad_sl)
        tip_before = node.getbestblockhash()
        assert_raises_rpc_error(
            -25, None, self.generateblock, node, address,
            [good_batch_tx, bad_batch_tx])
        assert_equal(node.getbestblockhash(), tip_before)

        # The valid transaction alone is accepted and mined via generateblock.
        res = self.generateblock(node, address, [good_batch_tx])
        assert node.getbestblockhash() == res["hash"]
        assert_equal(len(node.getblock(res["hash"])["tx"]), 2)


if __name__ == "__main__":
    ShrincsTest().main()
