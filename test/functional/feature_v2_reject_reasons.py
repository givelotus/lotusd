#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Rejections of version 7 transactions name their cause.

A transaction whose witness program fails is refused with the reason
"Witness program failed", not the legacy interpreter's false-stack text, and
the details (sendrawtransaction's message, testmempoolaccept's
reject-details) carry the VM's own error, the one testvmtransaction
reports.

Every output amount, native or token, is at most MAX_MONEY = 2^62 (rule
C16a). An amount above it is refused with the range reason
bad-txns-vout-toolarge. That is also the answer from 2^63, which the node
cannot hold as a signed amount and so cannot decode.
"""

import struct

from test_framework.authproxy import JSONRPCException
from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
FEE = 100_000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def spend_input(txid: bytes, vout: int, script: bytes) -> bytes:
    out = txid + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    out += ser_compact_size(0) + ser_compact_size(1)  # path 0, one witness
    return out + ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def output(value: int, root: bytes, flags: int = 0) -> bytes:
    out = struct.pack("<BQ", flags, value) + ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class RejectReasonsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]]

    def mine(self, n=1, script=OP_TRUE):
        return self.generatetoaddress(
            self.nodes[0], n, regtest_native_address(lotus_v2_branch_leaf(script))
        )

    def coinbase(self, height: int):
        cb = self.nodes[0].getblock(self.nodes[0].getblockhash(height), 2)["tx"][0]
        return bytes.fromhex(cb["txid"])[::-1], int(cb["vout"][0]["value"] * XEC)

    def run_test(self):
        self.root = lotus_v2_branch_leaf(OP_TRUE)
        # Coins whose only branch is a failing program.
        self.mine(10, FAILING)
        self.mine(110)
        self.test_vm_failure_reason()
        self.test_amount_range()

    def test_vm_failure_reason(self):
        self.log.info("A failing witness program is refused with its VM error")
        node = self.nodes[0]
        txid, value = self.coinbase(1)
        tx = v7([spend_input(txid, 0, FAILING)], [output(value - FEE, self.root)])
        result = node.testvmtransaction(tx)
        assert_equal(result["valid"], False)
        vm_error = result["invocations"][0]["error"]
        assert vm_error
        assert_raises_rpc_error(-26, vm_error, node.sendrawtransaction, tx)
        [accept] = node.testmempoolaccept([tx])
        assert_equal(accept["allowed"], False)
        assert vm_error in accept["reject-details"], accept["reject-details"]
        # The reason names the witness program, not a legacy script stack.
        assert_equal(
            accept["reject-reason"],
            "mandatory-script-verify-flag-failed (Witness program failed)",
        )

    def test_amount_range(self):
        self.log.info("An amount above 2^62 is refused with a range reason")
        node = self.nodes[0]
        txid, value = self.coinbase(11)
        token_id = lotus_v2_branch_leaf(b"\x79\x4e")
        tip = node.getbestblockhash()
        for atoms in (MAX_MONEY + 1, 2**63 - 1, 2**63, 2**64 - 1):
            for flags in (0, IS_BURN, HAS_TOKEN, HAS_TOKEN | IS_BURN):
                out = struct.pack("<BQ", flags, atoms)
                if flags & HAS_TOKEN:
                    out += token_id
                out += ser_compact_size(1) + self.root
                if flags & IS_BURN:
                    out += ser_compact_size(0)
                else:
                    out += ser_compact_size(1) + ser_compact_size(1)
                    out += ser_compact_size(0)
                tx = v7(
                    [spend_input(txid, 0, OP_TRUE)],
                    [output(value - FEE, self.root), out],
                )
                assert_raises_rpc_error(
                    -26, "bad-txns-vout-toolarge", node.sendrawtransaction, tx
                )
                try:
                    [accept] = node.testmempoolaccept([tx])
                    reason = accept["reject-reason"]
                except JSONRPCException as e:
                    assert_equal(e.error["code"], -26)
                    reason = e.error["message"]
                assert_equal(
                    (atoms, flags, reason), (atoms, flags, "bad-txns-vout-toolarge")
                )
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getrawmempool(), [])


# Pushes 0: the program ends on a false stack.
FAILING = b"\x00"
MAX_MONEY = 2**62
HAS_TOKEN = 0x01
IS_BURN = 0x02

if __name__ == "__main__":
    RejectReasonsTest().main()
