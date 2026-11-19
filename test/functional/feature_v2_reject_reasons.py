#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Rejections of version 7 transactions name their cause.

A transaction whose witness program fails is refused with the reason "V2
witness program failed", not the legacy interpreter's false-stack text, and
the details (sendrawtransaction's message, testmempoolaccept's
reject-details) carry the VM's own error, the one testv2transaction
reports.

C14c: a spendable native output below DUST_LIMIT (546 atoms) is invalid, in
the mempool and in a block; a burn output may hold zero and a token output
one atom.

C16a: every output amount, native or token, is at most MAX_MONEY = 2^62. An
amount above it is refused with the range reason bad-txns-vout-toolarge,
also from 2^63, which the node cannot hold as a signed amount and so cannot
decode.
"""

import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.authproxy import JSONRPCException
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
    if flags & 0x02:
        return out + ser_compact_size(0)  # a burn output has no paths
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class V2RejectReasonsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=1", "-coinbaseversion=7"]]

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
        self.test_native_output_minimum()
        self.test_amount_range()

    def test_vm_failure_reason(self):
        self.log.info("A failing witness program is refused with its VM error")
        node = self.nodes[0]
        txid, value = self.coinbase(1)
        tx = v7([spend_input(txid, 0, FAILING)], [output(value - FEE, self.root)])
        result = node.testv2transaction(tx)
        assert_equal(result["valid"], False)
        vm_error = result["invocations"][0]["error"]
        assert vm_error
        assert_raises_rpc_error(-26, vm_error, node.sendrawtransaction, tx)
        [accept] = node.testmempoolaccept([tx])
        assert_equal(accept["allowed"], False)
        assert vm_error in accept["reject-details"], accept["reject-details"]
        # The reason names the V2 witness program, not a legacy script stack.
        assert_equal(
            accept["reject-reason"],
            "mandatory-script-verify-flag-failed (V2 witness program failed)",
        )

    def test_native_output_minimum(self):
        self.log.info("C14c: a spendable native output holds DUST_LIMIT")
        node = self.nodes[0]
        txid, value = self.coinbase(20)

        def pay(*outs):
            rest = value - FEE - sum(v for v, _ in outs)
            return v7(
                [spend_input(txid, 0, OP_TRUE)],
                [output(rest, self.root)]
                + [output(v, self.root, flags) for v, flags in outs],
            )

        for atoms in (0, 1, DUST_LIMIT - 1):
            tx = pay((atoms, 0))
            [accept] = node.testmempoolaccept([tx])
            assert_equal(accept["reject-reason"], "bad-txns-vout-dust")
            assert_raises_rpc_error(
                -26, "bad-txns-vout-dust", node.sendrawtransaction, tx
            )
            # A block holding it is invalid too.
            assert_raises_rpc_error(
                -25,
                "bad-txns-vout-dust",
                node.generateblock,
                regtest_native_address(self.root),
                [tx],
                invalid_call=False,
            )
        # A zero-value burn output is exempt.
        [accept] = node.testmempoolaccept([pay((DUST_LIMIT, 0), (0, IS_BURN))])
        assert accept["allowed"], accept
        node.sendrawtransaction(pay((DUST_LIMIT, 0), (0, IS_BURN)))
        self.mine()

    def test_amount_range(self):
        self.log.info("C16a: an amount above 2^62 fails with a range reason")
        node = self.nodes[0]
        txid, value = self.coinbase(21)
        token_id = lotus_v2_branch_leaf(b"\x79\x4e")
        for atoms in (MAX_MONEY + 1, 2**63 - 1, 2**63, 2**64 - 1):
            for flags in (0, HAS_TOKEN):
                out = struct.pack("<BQ", flags, atoms)
                if flags:
                    out += token_id
                out += ser_compact_size(1) + self.root
                out += ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)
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
                assert_equal(reason, "bad-txns-vout-toolarge")


MAX_MONEY = 2**62
HAS_TOKEN = 0x01
DUST_LIMIT = 546
IS_BURN = 0x02

# Pushes 0: the program ends on a false stack.
FAILING = b"\x00"

if __name__ == "__main__":
    V2RejectReasonsTest().main()
