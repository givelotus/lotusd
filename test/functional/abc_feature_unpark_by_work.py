# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Who releases a parked chain: work without a quorum, votes with one.

A node with no Avalanche quorum has nobody to ask, so a chain it holds parked
is released once it has more than twice the work the node's own chain has
added since the two split.

A node with a quorum leaves parked chains to the quorum. A chain it parked
stays parked however much work it gathers, and is activated when the quorum
votes for it.

Neither work nor a later vote for another chain undoes finality: once the
quorum has finalized a block, a chain that leaves that block out stays
parked.
"""

from test_framework.avatools import can_find_inv_in_poll, get_ava_p2p_interface
from test_framework.messages import AvalancheVoteError
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

QUORUM_NODE_COUNT = 16


class UnparkByWorkTest(BitcoinTestFramework):
    num_nodes = 2
    noban_tx_relay = True
    extra_args = [
        [
            "-avaproofstakeutxodustthreshold=100",
            "-avaproofstakeutxoconfirmations=1",
            "-avacooldown=0",
            "-avaminquorumstake=0",
            "-avaminavaproofsnodecount=0",
            # The other node has no quorum, so its blocks keep the stakers'
            # share. This test is about work, not about the coinbase.
            "-avalanchestakingrewards=0",
            "-avalanchetreasury=0",
            "-enablertt=0",
        ],
        [],
    ]

    def tip_status(self, node, blockhash):
        for tip in node.getchaintips():
            if tip["hash"] == blockhash:
                return tip["status"]
        return None

    def run_test(self):
        node, other = self.nodes

        self.log.info("The first node gets a quorum; the second has none")
        quorum = [get_ava_p2p_interface(self, node) for _ in range(QUORUM_NODE_COUNT)]
        assert node.getavalancheinfo()["ready_to_poll"] is True
        assert not other.getavalancheinfo()["ready_to_poll"]
        self.sync_blocks()
        fork_height = node.getblockcount()

        self.log.info("Apart, the first node mines 4 blocks and the second 8")
        self.disconnect_nodes(0, 1)
        own_tip = self.generate(node, 4, sync_fun=self.no_op)[-1]
        other_tip = self.generate(other, 8, sync_fun=self.no_op)[-1]

        self.log.info("With a quorum, the 8 blocks are parked for the quorum to judge")
        with node.assert_debug_log(["as it would cause a deep reorg"]):
            self.connect_nodes(0, 1)
            self.wait_until(lambda: self.tip_status(node, other_tip) == "parked")
        assert_equal(node.getbestblockhash(), own_tip)
        # The second node keeps the chain with the most work, its own.
        assert_equal(other.getbestblockhash(), other_tip)

        self.log.info("No amount of work releases them while the quorum is silent")
        # 9 blocks would pass the work rule; 20 is five times the work.
        with node.assert_debug_log(
            ["but that chain contains a parked block"],
            unexpected_msgs=["as it has accumulated enough PoW"],
        ):
            other_tip = self.generate(other, 12, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: self.tip_status(node, other_tip) == "parked")
        assert_equal(node.getbestblockhash(), own_tip)
        assert_equal(node.getblockcount(), fork_height + 4)
        assert not node.isfinalblock(own_tip)

        self.log.info("A vote for the parked chain releases it")
        # Polls sent while the quorum was silent are stale by now. A new
        # block on the parked chain is polled afresh.
        for peer in quorum:
            while peer.get_avapoll_if_available() is not None:
                pass
        other_tip = self.generate(other, 1, sync_fun=self.no_op)[-1]
        voted_tip = other_tip

        def has_accepted_tip():
            can_find_inv_in_poll(
                quorum,
                int(voted_tip, 16),
                other_response=AvalancheVoteError.UNKNOWN,
            )
            return node.getbestblockhash() == voted_tip

        self.wait_until(has_accepted_tip)
        # It was the vote: this node never released a chain by work.
        with open(node.debug_log_path, encoding="utf-8") as log:
            assert "as it has accumulated enough PoW" not in log.read()
        assert_equal(node.getblockcount(), fork_height + 21)
        assert_equal(self.tip_status(node, own_tip), "valid-fork")
        for tip in node.getchaintips():
            assert tip["status"] != "parked", tip

        self.log.info("The quorum finalizes the tip")
        final_tip = other_tip

        def has_finalized_tip():
            can_find_inv_in_poll(
                quorum,
                int(final_tip, 16),
                other_response=AvalancheVoteError.UNKNOWN,
            )
            return node.isfinalblock(final_tip)

        self.wait_until(has_finalized_tip)
        assert_equal(node.getblockchaininfo()["finalized_blockhash"], final_tip)

        self.log.info("Without a quorum, a parked chain is released by work")
        # The second node now follows the first. Its operator parks the next
        # 4 blocks the first node mines, and it mines 4 of its own in their
        # place: the first node's chain is parked on a node with no quorum.
        self.disconnect_nodes(0, 1)
        split_height = other.getblockcount()
        assert_equal(split_height, fork_height + 21)
        first_chain = self.generate(node, 4, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: other.getbestblockhash() == first_chain[-1])
        other.parkblock(first_chain[0])
        assert_equal(other.getblockcount(), split_height)
        own_chain = self.generate(other, 4, sync_fun=self.no_op)
        assert_equal(other.getbestblockhash(), own_chain[-1])
        assert_equal(self.tip_status(other, first_chain[-1]), "parked")
        # The first node keeps its own chain: the second node's leaves out
        # the block its quorum finalized.
        assert_equal(node.getbestblockhash(), first_chain[-1])

        self.log.info("Twice the work is not enough")
        with other.assert_debug_log(
            ["but that chain contains a parked block"],
            unexpected_msgs=["as it has accumulated enough PoW"],
        ):
            first_tip = self.generate(node, 4, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: self.tip_status(other, first_tip) == "parked")
        assert_equal(other.getbestblockhash(), own_chain[-1])

        self.log.info("One block more than twice the work brings it back")
        with other.assert_debug_log(["as it has accumulated enough PoW"]):
            first_tip = self.generate(node, 1, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: other.getbestblockhash() == first_tip)
        assert_equal(other.getblockcount(), split_height + 9)
        assert_equal(self.tip_status(other, own_chain[-1]), "valid-fork")
        for tip in other.getchaintips():
            assert tip["status"] != "parked", tip

        self.log.info("A chain that leaves the finalized block out stays parked")
        # On the first node the second node's 4 blocks left out nothing
        # final (they built on the finalized block), so take a chain that
        # does: the second node drops the finalized block and mines past it.
        other.invalidateblock(final_tip)
        with node.assert_debug_log(
            ["because it forks prior to the avalanche finalized chaintip"],
            unexpected_msgs=["as it has accumulated enough PoW"],
        ):
            rival_tip = self.generate(other, 30, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: self.tip_status(node, rival_tip) == "parked")
        assert_equal(node.getbestblockhash(), first_tip)
        assert node.isfinalblock(final_tip)


if __name__ == "__main__":
    UnparkByWorkTest().main()
