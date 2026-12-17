#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""POPCOUNT (97) and KECCAK256 (b7) in real transactions, and the relay
policy for reserved opcode bytes.

A coin locked to `DUP KECCAK256 <digest> EQUALVERIFY POPCOUNT <bits>
NUMEQUAL` is spent with its preimage and mined; a wrong preimage is refused.

Relay and mining policy refuse a spend whose revealed script reaches an
unassigned success byte or an unassigned `ff xx` pair in the success scan,
skipped arms included (docs/lotus/scripts.md, "Relay of unassigned
opcodes"), with reason `reserved-opcode`. Consensus is unchanged: a block
holding such a spend is valid.
"""

import struct

from test_framework.messages import (
    XEC,
    CTransaction,
    FromHex,
    lotus_v2_branch_leaf,
    msg_tx,
    ser_compact_size,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
FEE = 300_000
DUP, EQUALVERIFY, NUMEQUAL = b"\x7a", b"\x92", b"\xa6"
POPCOUNT, KECCAK256, SHA3_256 = b"\x97", b"\xb7", b"\x84"
IF, ENDIF = b"\x61", b"\x64"

# Ethereum's Keccak-256 and FIPS 202 SHA3-256 of "abc"; "abc" has 10 set bits.
PREIMAGE = b"abc"
DIGEST = bytes.fromhex(
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
)
SHA3_DIGEST = bytes.fromhex(
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
)
BITS = 10


def num(n: int) -> bytes:
    return n.to_bytes(16, "little", signed=True)


def push(data: bytes) -> bytes:
    assert 0 < len(data) <= 75
    return bytes([len(data)]) + data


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


HASHLOCK = (
    DUP + KECCAK256 + push(DIGEST) + EQUALVERIFY
    + DUP + SHA3_256 + push(SHA3_DIGEST) + EQUALVERIFY
    + POPCOUNT + push(num(BITS)) + NUMEQUAL
)

# Scripts that are anyone-can-spend today because the scan stops at a
# reserved byte: alone, in an arm that never runs, unassigned fb/fc, and an
# unassigned two-byte opcode.
RESERVED = [
    ("unassigned byte 87", b"\x87"),
    ("unassigned byte fb", b"\xfb"),
    ("unassigned byte fc", b"\xfc"),
    ("unassigned byte in a skipped arm", b"\x00" + IF + b"\x87" + ENDIF + OP_TRUE),
    ("unassigned pair ff 00", b"\xff\x00"),
]


class PopcountKeccakRelayTest(BitcoinTestFramework):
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
        """A confirmed coin locked to `script`, from coinbase `height`."""
        txid, vout, value = self.coinbase(height)
        raw = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [output(value - FEE, lotus_v2_branch_leaf(script))],
        )
        funded = self.node.sendrawtransaction(raw)
        self.mine()
        assert funded not in self.node.getrawmempool()
        return funded, value - FEE

    def run_test(self):
        self.node = self.nodes[0]
        self.address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.mine(110)
        self.test_hashlock()
        self.test_reserved_bytes()

    def test_hashlock(self):
        self.log.info("Spend a Keccak-256 hash lock that also counts bits")
        coin, value = self.fund(1, HASHLOCK)
        back = [output(value - FEE, lotus_v2_branch_leaf(OP_TRUE))]
        wrong = v7([spend_input(coin, 0, HASHLOCK, [b"abd"])], back)
        result = self.node.testvmtransaction(wrong)
        assert_equal(result["valid"], False)
        assert_raises_rpc_error(-26, None, self.node.sendrawtransaction, wrong)
        good = v7([spend_input(coin, 0, HASHLOCK, [PREIMAGE])], back)
        result = self.node.testvmtransaction(good)
        assert_equal(result["valid"], True)
        txid = self.node.sendrawtransaction(good)
        block = self.mine()[0]
        assert txid in self.node.getblock(block)["tx"]

    def test_reserved_bytes(self):
        self.log.info("Relay refuses spends that reveal a reserved byte")
        peer = self.node.add_p2p_connection(P2PInterface())
        for height, (name, script) in enumerate(RESERVED, start=2):
            coin, value = self.fund(height, script)
            spend = v7(
                [spend_input(coin, 0, script)],
                [output(value - FEE, lotus_v2_branch_leaf(OP_TRUE))],
            )
            # The script itself succeeds: only policy refuses it.
            result = self.node.testvmtransaction(spend)
            assert_equal(result["invocations"][0]["status"], "automatic-success")
            assert_raises_rpc_error(
                -26, "reserved-opcode", self.node.sendrawtransaction, spend
            )
            # The same refusal for a transaction a peer relays, which takes
            # the prepared admission path.
            txid = self.node.decoderawtransaction(spend)["txid"]
            with self.node.assert_debug_log(["reserved-opcode"], timeout=20):
                peer.send_without_ping(msg_tx(FromHex(CTransaction(), spend)))
                peer.sync_with_ping()
            assert txid not in self.node.getrawmempool()
            self.log.info(f"  {name}: refused by relay; valid in a block")
            block = self.generateblock(
                self.node, output=self.address, transactions=[spend]
            )["hash"]
            assert_equal(self.node.getbestblockhash(), block)
            txid = self.node.decoderawtransaction(spend)["txid"]
            assert txid in self.node.getblock(block)["tx"]


if __name__ == "__main__":
    PopcountKeccakRelayTest().main()
