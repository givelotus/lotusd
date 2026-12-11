# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A parked chain comes back by work, also with an Avalanche quorum.

A node with a quorum parks a chain that would rewind several of its blocks.
The quorum here never answers, so no vote releases the park. Work does: the
parked chain is activated once it has more than twice the work the node's own
chain has added since the two split.

Work does not undo finality. Once the quorum has finalized a block, a chain
that leaves that block out stays parked however much work it has.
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

        self.log.info("Twice the work is not enough: the chain is parked")
        with node.assert_debug_log(["as it would cause a deep reorg"]):
            self.connect_nodes(0, 1)
            self.wait_until(lambda: self.tip_status(node, other_tip) == "parked")
        assert_equal(node.getbestblockhash(), own_tip)
        assert_equal(node.getblockcount(), fork_height + 4)
        # Nothing was finalized, and nothing was voted on.
        assert not node.isfinalblock(own_tip)

        self.log.info("One block more than twice the work brings it back")
        with node.assert_debug_log(["as it has accumulated enough PoW"]):
            other_tip = self.generate(other, 1, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: node.getbestblockhash() == other_tip)
        assert_equal(node.getblockcount(), fork_height + 9)
        assert_equal(self.tip_status(node, own_tip), "valid-fork")
        for tip in node.getchaintips():
            assert tip["status"] != "parked", tip

        self.log.info("The quorum finalizes the tip")
        # Polls sent while the quorum was silent are stale by now.
        for peer in quorum:
            while peer.get_avapoll_if_available() is not None:
                pass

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

        self.log.info("A chain that leaves the finalized block out stays parked")
        # The second node drops the finalized block and mines 4 in its place:
        # far more than the work rule asks of a chain one block behind.
        other.invalidateblock(final_tip)
        with node.assert_debug_log(
            ["because it forks prior to the avalanche finalized chaintip"],
            unexpected_msgs=["as it has accumulated enough PoW"],
        ):
            rival_tip = self.generate(other, 4, sync_fun=self.no_op)[-1]
            self.wait_until(lambda: self.tip_status(node, rival_tip) == "parked")
        assert_equal(other.getblockcount(), fork_height + 12)
        assert_equal(node.getbestblockhash(), final_tip)
        assert_equal(node.getblockcount(), fork_height + 9)
        assert node.isfinalblock(final_tip)


if __name__ == "__main__":
    UnparkByWorkTest().main()
