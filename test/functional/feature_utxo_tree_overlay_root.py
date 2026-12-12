#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block that equals the mempool takes its state root from the mempool.

A node keeps the UTXO tree its mempool would produce on top of the tip. When
a block arrives that holds exactly the mempool's transactions, the node takes
the block's state root from that tree instead of applying the block's
transactions to the tip's tree again. The test checks, on a node whose tree
is flushed to its store now and then, that

- such a block takes the short way, and a block the mempool does not match
  takes the long way; both end with the state root the miner, another node,
  put in the header;
- the short way is still taken right after a flush, when the tip's tree is
  the stored one and the mempool's tree was built on the copy that was in
  memory before, flush after flush, and after a restart;
- what older blocks commit to besides their tree is still answered after
  the flush let go of their trees;
- blocks the node then mines itself are accepted by the other node.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

FROM_MEMPOOL = "State root from the mempool overlay"
FROM_BLOCK = "State root from the block's transactions"
OLDER_BLOCKS = 80


class UtxoTreeOverlayRootTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]] * 2

    def send(self, count=4):
        for i in range(count):
            self.wallet.send_self_transfer_multi(
                from_node=self.miner, num_outputs=1 + i % 3
            )

    def how(self, block_hash):
        """Which way the node took for the state root of a block."""
        assert_equal(self.node.getbestblockhash(), block_hash)
        assert_equal(
            self.node.getblockheader(block_hash)["stateroot"],
            self.miner.getblockheader(block_hash)["stateroot"],
        )

        def logged():
            with open(self.node.debug_log_path, encoding="utf-8") as log:
                log.seek(self.offset)
                lines = log.read().splitlines()
            assert not any("bad-blk-stateroot" in line for line in lines)
            return [
                way
                for line in lines
                for way in (FROM_MEMPOOL, FROM_BLOCK)
                if way in line
            ]

        # The log is written a moment after the block is connected.
        self.wait_until(lambda: logged() != [])
        return logged()

    def mine_matching_block(self):
        """A block of exactly what the node's mempool holds."""
        self.send()
        self.sync_mempools()
        self.offset = os.path.getsize(self.node.debug_log_path)
        block_hash = self.generate(self.miner, 1)[0]
        assert_equal(self.miner.getblock(block_hash)["nTx"], 5)
        return self.how(block_hash)

    def run_test(self):
        self.node, self.miner = self.nodes
        self.wallet = MiniWallet(self.miner)
        self.generate(self.wallet, 200)

        self.log.info("Blocks that equal the mempool")
        for _ in range(5):
            assert_equal(self.mine_matching_block(), [FROM_MEMPOOL])

        self.log.info("A block the mempool does not match")
        self.disconnect_nodes(0, 1)
        self.send()
        self.offset = os.path.getsize(self.node.debug_log_path)
        block_hash = self.generate(self.miner, 1, sync_fun=self.no_op)[0]
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(self.how(block_hash), [FROM_BLOCK])

        self.log.info("Right after a flush of the tree, again and again")
        for _ in range(4):
            self.send()
            self.sync_mempools()
            # Flushes the chain state: the tip's tree is now the stored one.
            self.node.gettxoutsetinfo()
            tip = self.node.getblockcount()
            for height in range(tip - OLDER_BLOCKS, tip):
                block = self.node.getblockhash(height)
                assert_equal(
                    self.node.getblockmonetarystate(block),
                    self.miner.getblockmonetarystate(block),
                )
            self.offset = os.path.getsize(self.node.debug_log_path)
            block_hash = self.generate(self.miner, 1)[0]
            assert_equal(self.miner.getblock(block_hash)["nTx"], 5)
            assert_equal(self.how(block_hash), [FROM_MEMPOOL])
            # And the block after it, with no flush between.
            assert_equal(self.mine_matching_block(), [FROM_MEMPOOL])

        self.log.info("After a restart")
        self.restart_node(0)
        self.connect_nodes(0, 1)
        for _ in range(3):
            assert_equal(self.mine_matching_block(), [FROM_MEMPOOL])

        self.log.info("The node's own blocks are accepted by the other node")
        self.send()
        self.sync_mempools()
        block_hash = self.generate(self.node, 1)[0]
        assert_equal(self.node.getblock(block_hash)["nTx"], 5)
        assert_equal(self.miner.getbestblockhash(), block_hash)


if __name__ == "__main__":
    UtxoTreeOverlayRootTest().main()
