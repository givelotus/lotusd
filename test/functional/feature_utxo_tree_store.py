#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The UTXO tree lives in its own store and a node resumes from it.

A node keeps the UTXO tree of the blocks it has connected in
<datadir>/utxo_tree. This test checks that

- after a restart the node reads the tree of its tip from the store, without
  going through the blocks again, and the blocks it then mines are accepted by
  a peer that kept running;
- a node whose store was removed derives the tree again from its blocks, and
  agrees with the peer afterwards;
- a node whose store is damaged refuses to start with a message that says so,
  rather than run with a tree it cannot trust, and that removing the store or
  reindexing brings it back.
"""

import os
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LOADED = "UTXO tree store: state of tip"
REBUILDING = "UTXO tree store: no state for tip"
REBUILT = "UTXO tree store: rebuilt"


class UtxoTreeStoreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]] * 2

    def store_dir(self, node):
        return os.path.join(node.datadir, self.chain, "utxo_tree")

    def mine_with_transactions(self, miner, wallet, blocks=3, transactions=5):
        """Blocks that spend and create coins, so each changes the tree."""
        for _ in range(blocks):
            for _ in range(transactions):
                wallet.send_self_transfer(from_node=miner)
            block_hash = self.generate(miner, 1)[0]
            assert_equal(miner.getblock(block_hash)["nTx"], transactions + 1)
        assert_equal(
            self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash()
        )

    def run_test(self):
        node, peer = self.nodes
        wallet = MiniWallet(node)
        self.generate(wallet, 120)
        self.mine_with_transactions(node, wallet)

        self.log.info("A restarted node resumes from the store")
        tip = node.getbestblockhash()
        height = node.getblockcount()
        self.stop_node(0)
        assert os.path.isfile(os.path.join(self.store_dir(node), "mdbx.dat"))
        with node.assert_debug_log(
            [f"{LOADED} {tip} (height {height}) loaded"],
            unexpected_msgs=[REBUILDING],
            timeout=30,
        ):
            self.start_node(0)
        assert_equal(node.getbestblockhash(), tip)
        self.connect_nodes(0, 1)
        self.mine_with_transactions(node, wallet)
        # And it follows the peer's blocks from the resumed tree.
        self.mine_with_transactions(peer, wallet)

        self.log.info("A node without its store derives the tree from its blocks")
        tip = node.getbestblockhash()
        height = node.getblockcount()
        self.stop_node(0)
        shutil.rmtree(self.store_dir(node))
        with node.assert_debug_log(
            [
                f"{REBUILDING} {tip} (height {height}); rebuilding {height} block states",
                f"{REBUILT} {height} block states up to tip {tip}",
            ],
            timeout=60,
        ):
            self.start_node(0)
        assert_equal(node.getbestblockhash(), tip)
        self.connect_nodes(0, 1)
        self.mine_with_transactions(node, wallet)
        self.mine_with_transactions(peer, wallet)

        self.log.info("The rebuilt store is then resumed from like any other")
        tip = node.getbestblockhash()
        self.stop_node(0)
        with node.assert_debug_log(
            [f"{LOADED} {tip}"], unexpected_msgs=[REBUILDING], timeout=30
        ):
            self.start_node(0)
        self.connect_nodes(0, 1)
        self.mine_with_transactions(node, wallet)

        self.log.info("A node with a damaged store refuses to start")
        tip = node.getbestblockhash()
        self.stop_node(0)
        store_file = os.path.join(self.store_dir(node), "mdbx.dat")
        size = os.path.getsize(store_file)
        with open(store_file, "r+b") as store:
            store.write(b"\xa5" * min(size, 1 << 20))
        node.assert_start_raises_init_error(
            expected_msg="The UTXO tree store cannot be used: .* Restart with -reindex",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        # Meanwhile the chain moves on without it.
        self.generate(peer, 2, sync_fun=self.no_op)

        self.log.info("Removing the damaged store brings the node back")
        shutil.rmtree(self.store_dir(node))
        with node.assert_debug_log([REBUILDING, REBUILT], timeout=60):
            self.start_node(0)
        assert_equal(node.getbestblockhash(), tip)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.mine_with_transactions(node, wallet)

        self.log.info("So does a reindex, which starts the store afresh")
        tip = node.getbestblockhash()
        self.stop_node(0)
        with open(store_file, "r+b") as store:
            store.write(b"\xa5" * min(os.path.getsize(store_file), 1 << 20))
        self.start_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        self.wait_until(lambda: node.getbestblockhash() == tip, timeout=120)
        self.connect_nodes(0, 1)
        self.mine_with_transactions(node, wallet)
        self.mine_with_transactions(peer, wallet)


if __name__ == "__main__":
    UtxoTreeStoreTest().main()
