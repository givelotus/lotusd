#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node prunes V2 state files below a deep checkpoint and refuses to
reorganize below it.

With checkpoints every 10 blocks and pruning 15 blocks below the tip (no
block is finalized), a node at height 40 removes the state files of the
blocks below its checkpoint at 20 and keeps the rest. Invalidating or
parking a block is refused when the node would then need a pruned state:
the block's parent's, or that of a stored chain forking below 20 that it
would switch to. A heavier chain that forks below 20 would need those
states, so the node stops with an error that says to reindex; after
-reindex it follows that chain.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import strip_placeholder_genesis_warning
from test_framework.messages import lotus_v2_branch_leaf
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address

ARGS = [
    "-v2statecheckpointblocks=10",
    "-v2statepruneblocks=15",
    "-gbtwithoutpeers=1",
    "-noparkdeepreorg",
]
# A native program other than the OP_TRUE the framework's blocks pay.
BRANCH_ADDRESS = regtest_native_address(lotus_v2_branch_leaf(b"\x4e\x4e"))


class V2StatePruneTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [ARGS, ["-gbtwithoutpeers=1"]]

    def setup_network(self):
        self.setup_nodes()

    def state_file(self, node, height):
        return os.path.join(
            node.chain_path, "v2_state", node.getblockhash(height) + ".bin"
        )

    def run_test(self):
        node = self.nodes[0]
        # gettxoutsetinfo flushes, which checkpoints and prunes.
        for height in (12, 22):
            self.generate(node, height - node.getblockcount(), sync_fun=self.no_op)
            node.gettxoutsetinfo()
        self.generate(node, 40 - node.getblockcount(), sync_fun=self.no_op)
        with node.assert_debug_log(
            ["Pruning V2 state files below height 20"], timeout=30
        ):
            node.gettxoutsetinfo()
        self.wait_until(lambda: not os.path.exists(self.state_file(node, 19)))
        for height in (1, 10, 19):
            assert not os.path.exists(self.state_file(node, height)), height
        for height in (20, 21, 39, 40):
            assert os.path.exists(self.state_file(node, height)), height

        self.log.info("Invalidating or parking a block below the base is refused")
        refusal = (
            "The V2 state below height 20 was pruned, so the node cannot "
            "reorganize to a chain that forks at height 14."
        )
        for call in (node.invalidateblock, node.parkblock):
            assert_raises_rpc_error(None, refusal, call, node.getblockhash(15))
            assert_equal(node.getblockcount(), 40)
        # At the base itself the parent's state is still there.
        block_21 = node.getblockhash(21)
        node.invalidateblock(block_21)
        assert_equal(node.getblockcount(), 20)
        node.reconsiderblock(block_21)
        assert_equal(node.getblockcount(), 40)

        self.log.info("Unwinding onto a stored chain forking below the base is refused")
        # The other node builds a branch from height 10 to 30 and the node
        # stores it: less work than its chain, so it is not followed.
        other = self.nodes[1]
        for height in range(1, 11):
            other.submitblock(node.getblock(node.getblockhash(height), 0))
        assert_equal(other.getblockcount(), 10)
        # Paid elsewhere than the node's own blocks, which are otherwise
        # mined identically (same parent, time and coinbase address).
        branch = self.generatetoaddress(other, 20, BRANCH_ADDRESS, sync_fun=self.no_op)
        for block_hash in branch:
            node.submitblock(other.getblock(block_hash, 0))
        assert_equal(node.getblockcount(), 40)
        # Without block 25 the branch has more work than the node's chain:
        # the node would switch to it, which needs the pruned states.
        refusal = (
            "The V2 state below height 20 was pruned, so the node cannot "
            "reorganize to a chain that forks at height 10."
        )
        for call in (node.invalidateblock, node.parkblock):
            assert_raises_rpc_error(None, refusal, call, node.getblockhash(25))
            assert_equal(node.getblockcount(), 40)
        # Without block 35 the node's chain still has more work.
        block_35 = node.getblockhash(35)
        node.invalidateblock(block_35)
        assert_equal(node.getblockcount(), 34)
        node.reconsiderblock(block_35)
        assert_equal(node.getblockcount(), 40)

        self.log.info("A heavier chain forking below the base is refused")
        self.generate(other, 30, sync_fun=self.no_op)
        message = (
            "The V2 state below height 20 was pruned, so the node cannot "
            "reorganize to a chain that forks at height 10. Restart with "
            "-reindex to follow that chain."
        )
        with node.assert_debug_log([message], timeout=60):
            self.connect_nodes(0, 1, wait_for_connect=False)
            self.wait_until(lambda: node.process.poll() is not None, timeout=60)
            # Blocks still arriving before shutdown repeat the error.
            node.stderr.seek(0)
            stderr = strip_placeholder_genesis_warning(node.stderr.read().decode("utf-8"))
            lines = [line for line in stderr.splitlines() if line]
            assert lines and all(line == "Error: " + message for line in lines), stderr
            node.wait_until_stopped(expect_error=True, expected_stderr=stderr)

        self.log.info("After -reindex the node follows that chain")
        self.start_node(0, extra_args=ARGS + ["-reindex"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), other.getbestblockhash())


if __name__ == "__main__":
    V2StatePruneTest().main()
