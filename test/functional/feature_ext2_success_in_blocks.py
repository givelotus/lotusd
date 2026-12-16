#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blocks that spend through an unassigned two-byte opcode are valid.

Every `ff xx` pair (EXT2) is unassigned, so a revealed script that reaches
one succeeds in consensus whatever its arguments, as an unassigned single
byte does. Relay and mining policy refuse such a spend (`reserved-opcode`),
but a block that holds one must be accepted by every node: a later soft fork
that gives a pair a meaning relies on that.

For `ff 00`, `ff ff`, `ff 00` in an arm that never runs, and the unassigned
byte 87 as a control, the test shows the spend refused by
sendrawtransaction and testmempoolaccept, mines it with generateblock,
and checks that a connected peer takes the block, that the peer rebuilds the
same tip with -reindex, and that a node started from genesis syncs it.

A script that ends in a lone `ff` is a truncated EXT2 and is invalid: a
block holding its spend is rejected and no tip moves.
"""

from feature_popcount_keccak_relay import (
    ENDIF,
    FEE,
    IF,
    OP_TRUE,
    output,
    spend_input,
    v7,
)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import XEC, CTransaction, FromHex, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

# Scripts a spend reveals. Each succeeds in consensus and is refused by relay.
UNASSIGNED = [
    ("pair ff 00", b"\xff\x00"),
    ("pair ff ff", b"\xff\xff"),
    (
        "pair ff 00 in an arm that never runs",
        b"\x00" + IF + b"\xff\x00" + ENDIF + OP_TRUE,
    ),
    ("single byte 87 (control)", b"\x87"),
]
TRUNCATED = b"\xff"
BAD_SCRIPT = "mandatory-script-verify-flag-failed (Witness program failed)"


class Ext2SuccessInBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7"]] * 3

    def setup_network(self):
        # Node 2 stays apart, at genesis, until the end.
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def coinbase(self, height):
        cb = self.miner.getblock(self.miner.getblockhash(height), 2)["tx"][0]
        return cb["txid"], 0, int(cb["vout"][0]["value"] * XEC)

    def fund(self, height, script):
        """A confirmed coin locked to `script`, spent back to OP_TRUE."""
        txid, vout, value = self.coinbase(height)
        funding = v7(
            [spend_input(txid, vout, OP_TRUE)],
            [output(value - FEE, lotus_v2_branch_leaf(script))],
        )
        coin = self.miner.sendrawtransaction(funding)
        self.generatetoaddress(self.miner, 1, self.address, sync_fun=self.sync_01)
        return v7(
            [spend_input(coin, 0, script)],
            [output(value - 2 * FEE, lotus_v2_branch_leaf(OP_TRUE))],
        )

    def sync_01(self):
        self.sync_blocks(self.nodes[:2])

    def run_test(self):
        self.miner, self.peer, self.fresh = self.nodes
        self.address = regtest_native_address(lotus_v2_branch_leaf(OP_TRUE))
        self.generatetoaddress(self.miner, 110, self.address, sync_fun=self.sync_01)

        mined = []
        for height, (name, script) in enumerate(UNASSIGNED, start=1):
            self.log.info(f"Unassigned {name}: refused by relay, valid in a block")
            spend = self.fund(height, script)
            txid = self.miner.decoderawtransaction(spend)["txid"]
            assert_equal(
                self.miner.testvmtransaction(spend)["invocations"][0]["status"],
                "automatic-success",
            )
            assert_raises_rpc_error(
                -26, "reserved-opcode", self.miner.sendrawtransaction, spend
            )
            result = self.miner.testmempoolaccept([spend])[0]
            assert_equal(result["allowed"], False)
            assert_equal(result["reject-reason"], "reserved-opcode")
            assert txid not in self.miner.getrawmempool()

            block = self.generateblock(
                self.miner,
                output=self.address,
                transactions=[spend],
                sync_fun=self.sync_01,
            )["hash"]
            assert_equal(self.miner.getbestblockhash(), block)
            assert_equal(self.peer.getbestblockhash(), block)
            assert txid in self.miner.getblock(block)["tx"]
            assert txid in self.peer.getblock(block)["tx"]
            mined.append((block, txid))

        self.test_truncated()

        tip = self.miner.getbestblockhash()
        height = self.miner.getblockcount()
        self.log.info("The peer rebuilds the same chain with -reindex")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-reindex"])
        self.wait_until(lambda: self.peer.getblockcount() == height)
        assert_equal(self.peer.getbestblockhash(), tip)

        self.log.info("A node at genesis syncs the chain from a peer")
        assert_equal(self.fresh.getblockcount(), 0)
        self.connect_nodes(2, 1)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(self.fresh.getbestblockhash(), tip)
        for block, txid in mined:
            assert txid in self.fresh.getblock(block)["tx"]

    def test_truncated(self):
        self.log.info("A lone ff (truncated EXT2) makes the block invalid")
        spend = self.fund(len(UNASSIGNED) + 1, TRUNCATED)
        status = self.miner.testvmtransaction(spend)["invocations"][0]["status"]
        assert status != "automatic-success", status
        result = self.miner.testmempoolaccept([spend])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], BAD_SCRIPT)
        tip = self.miner.getbestblockhash()
        height = self.miner.getblockcount()

        assert_raises_rpc_error(
            -25,
            f"TestBlockValidity failed: {BAD_SCRIPT}",
            self.generateblock,
            self.miner,
            output=self.address,
            transactions=[spend],
            sync_fun=self.no_op,
        )

        # The same spend in a solved block offered to both nodes.
        header = self.miner.getblockheader(tip)
        block = create_block(
            int(tip, 16),
            create_coinbase(height + 1),
            header["time"] + 1,
            txlist=[FromHex(CTransaction(), spend)],
            height=height + 1,
        )
        block.solve()
        for node in (self.miner, self.peer):
            with node.assert_debug_log(["truncated EXT2"]):
                reason = node.submitblock(block.serialize().hex())
            assert_equal(reason, BAD_SCRIPT)
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(node.getblockcount(), height)


if __name__ == "__main__":
    Ext2SuccessInBlocksTest().main()
