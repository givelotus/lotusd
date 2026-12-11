# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node synced from scratch is brought to the quorum's chain by votes.

Two chains split at one block. The quorum's chain has 4 blocks. The other
has more work and is one the quorum rejects. A node that syncs from nothing
has no quorum and knows nothing of what was voted, so it follows the chain
with the most work, the rejected one, and mines on it.

Once it has a quorum it polls the blocks it connected. The quorum's members
answer as nodes that hold the rejected chain parked, so the node parks every
block of that chain, which leaves the quorum's chain as the one with the most
work. The node switches to it, finalizes its tip, and from there no amount of
work brings the rejected chain back.

Finality and the quorum are not kept across a restart. Until the node has a
quorum again the work rule applies: the rejected chain stays parked at twice
the work of the quorum's chain and is released one block later. The quorum
then brings the node back as before, and the next block it accepts is final.
"""

from test_framework.address import ADDRESS_ECREG_UNSPENDABLE
from test_framework.avatools import (
    AvaP2PInterface,
    avalanche_proof_from_hex,
    create_coinbase_stakes,
)
from test_framework.key import ECKey
from test_framework.messages import (
    MSG_BLOCK,
    NODE_AVALANCHE,
    NODE_NETWORK,
    AvalancheDelegation,
    AvalancheVote,
    AvalancheVoteError,
    FromHex,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, uint256_hex
from test_framework.wallet_util import bytes_to_wif

QUORUM_NODE_COUNT = 16


class ResyncFollowsQuorumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.noban_tx_relay = True
        self.extra_args = [
            [
                "-avaproofstakeutxodustthreshold=100",
                "-avaproofstakeutxoconfirmations=1",
                "-avacooldown=0",
                "-avaminquorumstake=0",
                "-avaminavaproofsnodecount=0",
                # This test is about which chain is followed, not about what
                # a coinbase pays.
                "-avalanchestakingrewards=0",
                "-avalanchetreasury=0",
                "-enablertt=0",
            ]
        ] * 2

    def setup_network(self):
        # The second node starts with nothing and alone.
        self.setup_nodes()

    def tip_status(self, node, blockhash):
        for tip in node.getchaintips():
            if tip["hash"] == blockhash:
                return tip["status"]
        return None

    def assert_no_quorum(self, node):
        assert node.getavalancheinfo()["ready_to_poll"] is False
        # It cannot say what is final either.
        assert_raises_rpc_error(
            -1,
            "Avalanche is not ready to poll yet",
            node.isfinalblock,
            node.getbestblockhash(),
        )

    def make_identity(self, source, blockhash):
        """Keys and a proof staked by the coinbase of a block every chain
        here shares, so the proof is valid whichever chain a node follows."""
        master = ECKey()
        master.generate()
        delegated = ECKey()
        delegated.generate()
        stakes = create_coinbase_stakes(
            source, [blockhash], source.get_deterministic_priv_key().key
        )
        proof = avalanche_proof_from_hex(
            source.buildavalancheproof(
                42,
                0,
                bytes_to_wif(master.get_bytes()),
                stakes,
                ADDRESS_ECREG_UNSPENDABLE,
            )
        )
        delegation = FromHex(
            AvalancheDelegation(),
            source.delegateavalancheproof(
                uint256_hex(proof.limited_proofid),
                bytes_to_wif(master.get_bytes()),
                delegated.get_pubkey().get_bytes().hex(),
            ),
        )
        return master, delegated, proof, delegation

    def connect_quorum(self, node):
        quorum = []
        for master, delegated, proof, delegation in self.identities:
            peer = AvaP2PInterface()
            peer.master_privkey = master
            peer.delegated_privkey = delegated
            peer.proof = proof
            peer.delegation = delegation
            node.add_p2p_connection(peer, services=NODE_NETWORK | NODE_AVALANCHE)
            peer.nodeid = node.getpeerinfo()[-1]["id"]
            quorum.append(peer)
        self.wait_until(lambda: node.getavalancheinfo()["ready_to_poll"] is True)
        return quorum

    def answer_polls(self, quorum):
        """Vote as a node on the quorum's chain that holds every other block
        it has heard of parked."""
        for peer in quorum:
            poll = peer.get_avapoll_if_available()
            if poll is None:
                continue
            votes = []
            for inv in poll.invs:
                if inv.type != MSG_BLOCK:
                    vote = AvalancheVoteError.UNKNOWN
                elif uint256_hex(inv.hash) in self.quorum_chain:
                    vote = AvalancheVoteError.ACCEPTED
                else:
                    vote = AvalancheVoteError.PARKED
                votes.append(AvalancheVote(vote, inv.hash))
            peer.send_avaresponse(poll.round, votes, peer.delegated_privkey)

    def follow_votes_to(self, node, quorum, wanted_tip):
        """Answer polls until the node's tip is wanted_tip; return the tips
        it passed through."""
        path = [node.getbestblockhash()]

        def arrived():
            self.answer_polls(quorum)
            tip = node.getbestblockhash()
            if tip != path[-1]:
                path.append(tip)
            return tip == wanted_tip

        self.wait_until(arrived)
        return path

    def finalize(self, node, quorum, blockhash):
        def finalized():
            self.answer_polls(quorum)
            return node.isfinalblock(blockhash)

        self.wait_until(finalized)

    def run_test(self):
        source, fresh = self.nodes

        self.log.info("One node builds the shared history and both chains")
        shared = self.generate(source, 120, sync_fun=self.no_op)
        self.identities = [
            self.make_identity(source, blockhash)
            for blockhash in shared[-QUORUM_NODE_COUNT:]
        ]
        fork_height = source.getblockcount()
        quorum_blocks = self.generate(source, 4, sync_fun=self.no_op)
        quorum_tip = quorum_blocks[-1]
        raw_quorum_blocks = [source.getblock(h, 0) for h in quorum_blocks]
        self.quorum_chain = {
            source.getblockhash(height) for height in range(fork_height + 5)
        }
        assert quorum_tip in self.quorum_chain
        # The rejected chain: 6 blocks in place of the quorum's 4, paying
        # another address so that they are different blocks.
        source.invalidateblock(quorum_blocks[0])
        rejected = self.generatetoaddress(
            source, 6, ADDRESS_ECREG_UNSPENDABLE, sync_fun=self.no_op
        )
        source.reconsiderblock(quorum_blocks[0])
        assert_equal(source.getbestblockhash(), rejected[-1])

        self.log.info("A node syncing from nothing follows the most work")
        assert_equal(fresh.getblockcount(), 0)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: fresh.getbestblockhash() == rejected[-1])
        # Its other peers send it the quorum's chain too. It has less work.
        for raw in raw_quorum_blocks:
            fresh.submitblock(raw)
        assert_equal(fresh.getbestblockhash(), rejected[-1])
        assert self.tip_status(fresh, quorum_tip) in ("valid-fork", "valid-headers")
        for tip in fresh.getchaintips():
            assert tip["status"] != "parked", tip

        self.log.info("With no quorum yet it mines on that chain")
        self.assert_no_quorum(fresh)
        mined = self.generate(fresh, 1, sync_fun=self.no_op)[0]
        assert_equal(fresh.getblock(mined)["previousblockhash"], rejected[-1])
        rejected.append(mined)
        self.wait_until(lambda: source.getbestblockhash() == mined)

        self.log.info("With a quorum, votes take it off that chain")
        quorum = self.connect_quorum(fresh)
        path = self.follow_votes_to(fresh, quorum, quorum_tip)
        heights = [fresh.getblockheader(h)["height"] for h in path]
        self.log.info(f"Tips seen on the way, by height: {heights}")
        # It left the rejected chain and arrived on the quorum's tip without
        # going below the block the two chains share.
        assert_equal(path[0], rejected[-1])
        assert_equal(path[-1], quorum_tip)
        assert min(heights) >= fork_height, heights
        assert_equal(self.tip_status(fresh, rejected[-1]), "parked")
        with open(fresh.debug_log_path, encoding="utf-8") as log:
            text = log.read()
        for blockhash in rejected:
            assert f"Avalanche rejected block {blockhash}" in text, blockhash

        self.log.info("It finalizes the quorum's tip")
        self.finalize(fresh, quorum, quorum_tip)
        assert_equal(fresh.getblockchaininfo()["finalized_blockhash"], quorum_tip)

        self.log.info("More work on the rejected chain changes nothing now")
        # 8 blocks against 4: twice the work.
        with fresh.assert_debug_log(
            ["because it forks prior to the avalanche finalized chaintip"],
            unexpected_msgs=["as it has accumulated enough PoW"],
        ):
            rejected += self.generate(source, 1, sync_fun=self.no_op)
            self.wait_until(lambda: self.tip_status(fresh, rejected[-1]) == "parked")
        assert_equal(len(rejected), 8)
        assert_equal(fresh.getbestblockhash(), quorum_tip)

        self.log.info("A restart forgets finality and the quorum, not the parks")
        fresh.disconnect_p2ps()
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.assert_no_quorum(fresh)
        assert_equal(fresh.getbestblockhash(), quorum_tip)
        assert_equal(self.tip_status(fresh, rejected[-1]), "parked")

        self.log.info("Until the quorum is back, work decides")
        # Present behaviour, shown so that it is not a surprise: with no
        # quorum and no memory of what was final, one block more than twice
        # the work releases the rejected chain.
        with fresh.assert_debug_log(["as it has accumulated enough PoW"]):
            rejected += self.generate(source, 1, sync_fun=self.no_op)
            self.wait_until(lambda: fresh.getbestblockhash() == rejected[-1])

        self.log.info("The quorum brings it back")
        quorum = self.connect_quorum(fresh)
        self.follow_votes_to(fresh, quorum, quorum_tip)
        assert_equal(self.tip_status(fresh, rejected[-1]), "parked")
        # This time the quorum's tip was voted final while the node was
        # still on the other chain. A block that is not on the active chain
        # is not recorded as final, and it is not polled again, so what
        # makes the chain final here is the next block.
        self.disconnect_nodes(0, 1)
        next_block = self.generate(fresh, 1, sync_fun=self.no_op)[0]
        assert_equal(fresh.getblock(next_block)["previousblockhash"], quorum_tip)
        self.quorum_chain.add(next_block)
        self.finalize(fresh, quorum, next_block)
        assert fresh.isfinalblock(quorum_tip)


if __name__ == "__main__":
    ResyncFollowsQuorumTest().main()
