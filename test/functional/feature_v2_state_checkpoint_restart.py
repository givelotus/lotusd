#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that keeps its V2 state on disk checkpoints it and restarts from it.

Each block's V2 state file normally holds only that block's changes, so
loading a state replays change files back to the last complete one. The
node rewrites the file of the block at each multiple of the checkpoint
interval as a complete state (a checkpoint) at the next flush, so every node
holds the same checkpoints. With the interval lowered to 10 blocks, a flush
at height 12 writes a checkpoint at height 10; after five more blocks and a
restart, loading the tip reads eight files (seven changes and the
checkpoint) instead of eighteen, and the restarted node commits to the same
state: the same next-block state root and coinbase value, and it goes on
mining.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ARGS = ["-v2statecheckpointblocks=10", "-gbtwithoutpeers=1"]


class V2StateCheckpointRestartTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS]

    def template(self, node):
        tmpl = node.getblocktemplate()
        return tmpl["previousblockhash"], tmpl["stateroot"], tmpl["coinbasevalue"]

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 12, sync_fun=self.no_op)
        checkpoint_hash = node.getblockhash(10)
        # gettxoutsetinfo flushes the chainstate, which runs the checkpointer.
        with node.assert_debug_log(
            ["Wrote V2 state checkpoint at height 10"], timeout=30
        ):
            node.gettxoutsetinfo()

        self.generate(node, 5, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        assert_equal(node.getblockcount(), 17)
        before = self.template(node)
        header = node.getblockheader(tip)

        self.restart_node(0, extra_args=ARGS)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getblockheader(tip)["stateroot"], header["stateroot"])
        after = self.template(node)
        assert_equal(after, before)
        def log_text():
            with open(node.debug_log_path, encoding="utf-8") as log:
                return log.read()

        # The restarted node loaded the tip from the seven change files and
        # the checkpoint, once.
        loaded = f"Loaded V2 state {tip} from 8 state files"
        self.wait_until(lambda: loaded in log_text(), timeout=10)
        text = log_text()
        assert_equal(text.count("Loaded V2 state"), 1)
        # No multiple of 10 passed since: the shutdown flush wrote none.
        assert_equal(text.count("Wrote V2 state checkpoint"), 1)
        assert checkpoint_hash != tip

        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 18)


if __name__ == "__main__":
    V2StateCheckpointRestartTest().main()
