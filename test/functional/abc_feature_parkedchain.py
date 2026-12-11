# Copyright (c) 2018 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the parkblock and unparkblock RPC calls."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class ParkedChainTest(BitcoinTestFramework):
    num_nodes = 2
    extra_args = [
        [
            "-noparkdeepreorg",
            "-noautomaticunparking",
            "-whitelist=noban@127.0.0.1",
        ],
        [
            "-automaticunparking=1",
        ],
    ]

    requires = {"wallet"}

    # There should only be one chaintip, which is expected_tip
    def only_valid_tip(self, expected_tip, other_tip_status=None):
        node = self.nodes[0]
        assert_equal(node.getbestblockhash(), expected_tip)
        for tip in node.getchaintips():
            if tip["hash"] == expected_tip:
                assert_equal(tip["status"], "active")
            else:
                assert_equal(tip["status"], other_tip_status)

    def run_test(self):
        node = self.nodes[0]
        parking_node = self.nodes[1]

        self.log.info("Test chain parking...")
        self.generate(node, 10, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.generate(node, 1, sync_fun=self.no_op)
        block_to_park = node.getbestblockhash()
        self.generate(node, 10)
        parked_tip = node.getbestblockhash()
        parked_height = node.getblockcount()

        # Let's park the chain.
        assert parked_tip != tip
        assert block_to_park != tip
        assert block_to_park != parked_tip
        with node.assert_debug_log(
            [
                "Warning: Large fork found",
                f"lasting to height {parked_height} ({parked_tip})",
            ]
        ):
            node.parkblock(block_to_park)
        assert_equal(node.getbestblockhash(), tip)

        # When the chain is unparked, the node reorg into its original chain.
        node.unparkblock(parked_tip)
        assert_equal(node.getbestblockhash(), parked_tip)

        # The "Warning: Large fork found" is no longer printed on new blocks
        with node.assert_debug_log(
            expected_msgs=["UpdateTip: new best=", f" height={parked_height + 1}"],
            unexpected_msgs=["Warning: Large fork found"],
        ):
            self.generate(node, 1)

        # Parking and then unparking a block should not change its validity,
        # and invaliding and reconsidering a block should not change its
        # parked state.  See the following test cases:
        self.log.info("Test invalidate, park, unpark, reconsider...")
        self.generate(node, 1, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.generate(node, 1, sync_fun=self.no_op)
        bad_tip = node.getbestblockhash()
        # Generate an extra block to check that children are invalidated as
        # expected and do not produce dangling chaintips
        self.generate(node, 1)
        good_tip = node.getbestblockhash()

        node.invalidateblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.parkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.unparkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.reconsiderblock(bad_tip)
        self.only_valid_tip(good_tip)

        self.log.info("Test park, invalidate, reconsider, unpark")
        self.generate(node, 1, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.generate(node, 1, sync_fun=self.no_op)
        bad_tip = node.getbestblockhash()
        self.generate(node, 1)
        good_tip = node.getbestblockhash()

        node.parkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="parked")
        node.invalidateblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.reconsiderblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="parked")
        node.unparkblock(bad_tip)
        self.only_valid_tip(good_tip)

        self.log.info("Test invalidate, park, reconsider, unpark...")
        self.generate(node, 1, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.generate(node, 1, sync_fun=self.no_op)
        bad_tip = node.getbestblockhash()
        self.generate(node, 1)
        good_tip = node.getbestblockhash()

        node.invalidateblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.parkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.reconsiderblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="parked")
        node.unparkblock(bad_tip)
        self.only_valid_tip(good_tip)

        self.log.info("Test park, invalidate, unpark, reconsider")
        self.generate(node, 1, sync_fun=self.no_op)
        tip = node.getbestblockhash()
        self.generate(node, 1, sync_fun=self.no_op)
        bad_tip = node.getbestblockhash()
        self.generate(node, 1)
        good_tip = node.getbestblockhash()

        node.parkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="parked")
        node.invalidateblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.unparkblock(bad_tip)
        self.only_valid_tip(tip, other_tip_status="invalid")
        node.reconsiderblock(bad_tip)
        self.only_valid_tip(good_tip)

        # To get ready for next testset, make sure both nodes are in sync.
        self.wait_until(lambda: parking_node.getbestblockhash() == good_tip)
        assert_equal(node.getbestblockhash(), parking_node.getbestblockhash())

        def check_no_reorg_protection(depth):
            self.log.info(f"Test a {depth} block deep reorg without a quorum")

            # Invalidate the tip on node 0, so it doesn't follow node 1.
            node.invalidateblock(node.getbestblockhash())
            # Mine block to create a fork of proper depth
            self.generatetoaddress(
                parking_node,
                nblocks=depth - 1,
                address=parking_node.getnewaddress(label="coinbase"),
                sync_fun=self.no_op,
            )
            # A deep reorg is parked only to ask an Avalanche quorum to vote
            # on it. This node has none, so nothing can vote the block back:
            # it is not parked, and the node follows the other chain as soon
            # as that has more work, which is one block past a tie (generate
            # waits for chain sync).
            self.generatetoaddress(
                node,
                nblocks=depth,
                address=node.getnewaddress(label="coinbase"),
                sync_fun=self.no_op,
            )
            self.generate(node, 1)
            for tip in parking_node.getchaintips():
                assert tip["status"] != "parked", tip

        with parking_node.assert_debug_log(
            ["UpdateTip: new best="], unexpected_msgs=["Park block"]
        ):
            for depth in (1, 2, 3, 4, 5, 6, 100):
                check_no_reorg_protection(depth)


if __name__ == "__main__":
    ParkedChainTest().main()
