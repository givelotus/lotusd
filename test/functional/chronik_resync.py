# Copyright (c) 2023 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil

from test_framework.address import ADDRESS_ECREG_P2SH_OP_TRUE, ADDRESS_ECREG_UNSPENDABLE
from test_framework.blocktools import GENESIS_BLOCK_HASH
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_datadir_path


class ChronikResyncTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 1
    rpc_timeout = 240

    requires = {"chronik"}

    def run_test(self):
        node = self.nodes[0]
        chronik = node.get_chronik_client()

        # Mine 100 blocks, that Chronik doesn't index
        block_hashes = [GENESIS_BLOCK_HASH] + self.generatetoaddress(
            node, 100, ADDRESS_ECREG_P2SH_OP_TRUE
        )

        # Restart with Chronik: syncs blocks from genesis
        with node.assert_debug_log(
            [
                f"Chronik database empty, syncing to block {block_hashes[100]} "
                + "at height 100.",
            ]
        ):
            self.restart_node(0, ["-chronik"])

        for i in range(0, 101):
            proto_block = chronik.block(i).ok()
            assert_equal(proto_block.block_info.hash[::-1].hex(), block_hashes[i])

        chronik.block(101).err(404)

        # Invalidated tip must be disconnected on resync.
        invalidated_tip_hash = block_hashes[100]
        chronik.block(invalidated_tip_hash).ok()

        # Without Chronik: invalidate the tip
        self.restart_node(0, [])
        node.invalidateblock(invalidated_tip_hash)

        # Restart with chronik and check the block is missing
        self.restart_node(0, ["-chronik"])
        chronik.block(100).err(404)
        assert_equal(
            chronik.block(invalidated_tip_hash).err(404).msg,
            f"404: Block not found: {invalidated_tip_hash}",
        )

        # Restore height 100 so the following deep-reorg case stays unchanged
        block_hashes[100] = self.generatetoaddress(node, 1, ADDRESS_ECREG_UNSPENDABLE)[
            0
        ]
        node.syncwithvalidationinterfacequeue()
        chronik.block(100).ok()

        self.restart_node(0, [])

        # Without Chronik: Undo last 50 blocks, then add 100 new ones
        node.invalidateblock(block_hashes[50])
        chronik_hash = block_hashes[100]
        del block_hashes[50:]
        block_hashes += self.generatetoaddress(node, 100, ADDRESS_ECREG_UNSPENDABLE)

        # Restart with Chronik: Undoes last 50 blocks, then adds node's next 100
        with node.assert_debug_log(
            [
                f"Node and Chronik diverged, node is on block {block_hashes[149]} "
                + f"at height 149, and Chronik is on block {chronik_hash} at height"
                " 100.",
                f"The last common block is {block_hashes[49]} at height 49.",
                "Reverting Chronik blocks 50 to 100",
            ]
        ):
            self.restart_node(0, ["-chronik"])

        for i in range(0, 150):
            proto_block = chronik.block(i).ok()
            assert_equal(proto_block.block_info.hash[::-1].hex(), block_hashes[i])

        chronik.block(150).err(404)

        # Reset node blockchain back to genesis
        # Leave Chronik untouched
        node.stop_node()
        datadir = get_datadir_path(self.options.tmpdir, 0)
        shutil.rmtree(os.path.join(datadir, self.chain, "blocks"))
        shutil.rmtree(os.path.join(datadir, self.chain, "chainstate"))

        # Chronik is ahead of the node and the node no longer has the blocks
        # needed to undo Chronik's. Chronik sets its index aside under a name
        # ending in the block it was on, and builds a new one from the node's
        # chain.
        indexes = os.path.join(datadir, self.chain, "indexes")
        preserved = os.path.join(
            indexes, f"chronik.before-recovery-{block_hashes[149]}"
        )
        with node.assert_debug_log(
            [
                "Chronik is ahead of the recovered chain. Preserved",
                "rebuilding from the node chain",
            ]
        ):
            self.start_node(0, ["-chronik"])
        assert os.path.isdir(preserved)
        assert_equal(node.getbestblockhash(), GENESIS_BLOCK_HASH)
        assert_equal(
            chronik.block(0).ok().block_info.hash[::-1].hex(), GENESIS_BLOCK_HASH
        )
        chronik.block(1).err(404)

        # The rebuilt index follows the node: blocks mined now are indexed,
        # and they are the node's blocks, not the ones set aside.
        new_hashes = self.generatetoaddress(node, 10, ADDRESS_ECREG_UNSPENDABLE)
        for height, block_hash in enumerate(new_hashes, start=1):
            proto_block = chronik.block(height).ok()
            assert_equal(proto_block.block_info.hash[::-1].hex(), block_hash)
            assert_equal(proto_block.block_info.height, height)
            assert block_hash != block_hashes[height]
        chronik.block(11).err(404)

        # A restart finds the rebuilt index in step with the node: nothing is
        # set aside again and the index is the same.
        with node.assert_debug_log(
            ["Chronik completed re-syncing with the node"],
            unexpected_msgs=["Chronik is ahead of the recovered chain"],
        ):
            self.restart_node(0, ["-chronik"])
        assert_equal(
            sorted(os.listdir(indexes)),
            sorted(["chronik", os.path.basename(preserved)]),
        )
        assert_equal(
            chronik.block(10).ok().block_info.hash[::-1].hex(), new_hashes[-1]
        )

        # Reindexing with -chronik wipes the Chronik data and indexes again
        with node.assert_debug_log(["Wiping Chronik at "]):
            self.restart_node(0, ["-chronik", "-reindex"])
        self.wait_until(lambda: node.getbestblockhash() == new_hashes[-1])
        node.syncwithvalidationinterfacequeue()
        chronik.block(0).ok()
        chronik.block(10).ok()
        chronik.block(11).err(404)

        # Generate 100 blocks without chronik
        self.restart_node(0, [])
        tip = self.generatetoaddress(node, 100, ADDRESS_ECREG_P2SH_OP_TRUE)[-1]

        # Reindexing indexes all 110 blocks
        self.restart_node(0, ["-chronik", "-reindex"])
        # Wait until the node catched up, and for the validation interface to
        # drain the queue
        self.wait_until(lambda: node.getbestblockhash() == tip)
        node.syncwithvalidationinterfacequeue()
        # Chronik should catch up as well
        chronik.block(110).ok()

        # Test -chronikreindex
        with node.assert_debug_log(["Wiping Chronik at "]):
            self.restart_node(0, ["-chronik", "-chronikreindex"])
        chronik.block(0).ok()
        chronik.block(110).ok()
        chronik.block(111).err(404)

        # Simply restarting the node fully synced doesn't log any divergence
        with node.assert_debug_log(
            ["Chronik completed re-syncing with the node"],
            unexpected_msgs=["Node and Chronik diverged"],
        ):
            self.restart_node(0, ["-chronik"])

        self.log.info("Restart after a partial reindex does not wipe the index")
        self.generate(node, 1500)
        node.stop_node()
        with node.wait_for_debug_log([b"initload thread start"], interval=None):
            node.start(["-chronik", "-reindex"])
            node.wait_for_rpc_connection(wait_for_import=False)
        node.stop_node()
        # Start node without the reindex flag and verify it does not wipe the indexes data again
        with node.assert_debug_log(
            expected_msgs=["Opening Chronik at "],
            unexpected_msgs=["Wiping Chronik at "],
        ):
            node.start(["-chronik"])
            node.wait_for_rpc_connection(wait_for_import=False)
        node.stop_node()


if __name__ == "__main__":
    ChronikResyncTest().main()
