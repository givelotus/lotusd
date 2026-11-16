# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the stake-weighted treasury vote carried in Avalanche proofs.

Each staker's proof names a treasury slate. At each block the node sums the
eligible stake behind each distinct slate, the slate with the most stake is
its local winner, and Avalanche polling finalizes it. The next block pays the
treasury share to the winning slate. When stake moves to another slate, the
winner changes.
"""

import time

from test_framework.address import ADDRESS_ECREG_P2SH_OP_TRUE
from test_framework.avatools import (
    can_find_inv_in_poll,
    get_ava_p2p_interface,
    treasury_outputs,
)
from test_framework.blocktools import get_block_subsidy
from test_framework.messages import (
    MSG_AVA_TREASURY_CONTENDER,
    NODE_AVALANCHE,
    NODE_MERKLIX_EPOCH,
    NODE_NETWORK,
    XEC,
    AvalancheProofVoteResponse,
    AvalancheVote,
    AvalancheVoteError,
    treasury_contender_id,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, uint256_hex
from test_framework.v7tx import coinbase_output_pays_script

TREASURY_REWARDS_RATIO_PERCENT = 25

# Slate A: two P2PKH scripts given as hex, weighted 3:1.
SLATE_A = [("76a914" + "aa" * 20 + "88ac", 3), ("76a914" + "bb" * 20 + "88ac", 1)]


class AvalancheTreasuryVoteTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.noban_tx_relay = True
        self.extra_args = [
            [
                "-avaproofstakeutxodustthreshold=100",
                "-avaproofstakeutxoconfirmations=1",
                "-avacooldown=0",
                "-avaminquorumstake=0",
                "-avaminavaproofsnodecount=0",
                "-avalanchestakingrewards=1",
                "-avalanchetreasury=1",
            ],
        ]

    def run_test(self):
        node = self.nodes[0]
        self.now = int(time.time())
        node.setmocktime(self.now)

        # Slate B: one address, with the default weight.
        slate_b = [
            (node.validateaddress(ADDRESS_ECREG_P2SH_OP_TRUE)["scriptPubKey"], 100)
        ]
        slate_a_args = [f"{script}:{weight}" for script, weight in SLATE_A]
        slate_b_args = [ADDRESS_ECREG_P2SH_OP_TRUE]

        self.quorum = []

        def add_stakers(count, coinbase_utxos, payouts):
            peers = [
                get_ava_p2p_interface(
                    self,
                    node,
                    services=NODE_NETWORK | NODE_AVALANCHE | NODE_MERKLIX_EPOCH,
                    coinbase_utxos=coinbase_utxos,
                    treasury_payouts=payouts,
                )
                for _ in range(count)
            ]
            self.quorum.extend(peers)
            for p in peers:
                assert_equal(len(p.proof.treasury_payouts), len(payouts))
            return peers

        def finalize_proofs(peers):
            for p in peers:

                def finalized():
                    can_find_inv_in_poll(
                        self.quorum,
                        p.proof.proofid,
                        response=AvalancheProofVoteResponse.ACTIVE,
                    )
                    return node.getrawavalancheproof(
                        uint256_hex(p.proof.proofid)
                    ).get("finalized", False)

                self.wait_until(finalized)

        self.log.info("Slate B has more stakers, slate A has more stake")
        # 8 stakers with one coinbase each vote for B, 3 with four each for A
        # and 2 with one each for the built-in slate.
        stakers = add_stakers(8, 1, slate_b_args)
        stakers += add_stakers(3, 4, slate_a_args)
        stakers += add_stakers(2, 1, [])
        finalize_proofs(stakers)
        assert node.getavalancheinfo()["ready_to_poll"] is True

        self.check_winner(SLATE_A, other_slates=[slate_b])

        self.log.info("Stake moves to slate B and the winner changes")
        # Three more stakers for B with three coinbases each: B now has
        # 8 + 9 = 17 coinbases of stake against A's 12.
        movers = add_stakers(3, 3, slate_b_args)
        finalize_proofs(movers)
        self.check_winner(slate_b, other_slates=[SLATE_A])

    def check_winner(self, winning_slate, other_slates):
        node = self.nodes[0]
        # Let the stakers' registrations age past the eligibility delay, then
        # mine the block whose successor the tally is for.
        self.now += 60 * 60 + 1
        node.setmocktime(self.now)
        tip = self.generate(node, 1)[0]
        height = node.getblockcount()

        reward = get_block_subsidy(height + 1) * TREASURY_REWARDS_RATIO_PERCENT // 100
        prev = int(tip, 16)
        winner_outputs = treasury_outputs(winning_slate, reward)
        winner_id = treasury_contender_id(prev, winner_outputs)
        loser_ids = [
            treasury_contender_id(prev, treasury_outputs(slate, reward))
            for slate in other_slates
        ]

        # The quorum agrees with the node's tally: yes to the winner, no to
        # every other treasury contender, yes to everything else.
        polled = set()

        def answer_polls():
            winner_seen = False
            for n in self.quorum:
                poll = n.get_avapoll_if_available()
                if poll is None:
                    continue
                votes = []
                for inv in poll.invs:
                    r = AvalancheVoteError.ACCEPTED
                    if inv.type == MSG_AVA_TREASURY_CONTENDER:
                        polled.add(inv.hash)
                        if inv.hash != winner_id:
                            r = AvalancheVoteError.INVALID
                        else:
                            winner_seen = True
                    votes.append(AvalancheVote(r, inv.hash))
                n.send_avaresponse(poll.round, votes, n.delegated_privkey)
            return winner_seen

        quiet_rounds = [0]

        def winner_finalized():
            # The node stops polling its winner once it is finalized.
            if answer_polls():
                quiet_rounds[0] = 0
            else:
                quiet_rounds[0] += 1
            # It votes for its winner.
            poller = self.quorum[0]
            poller.send_poll([winner_id], inv_type=MSG_AVA_TREASURY_CONTENDER)
            vote = poller.wait_for_avaresponse().response.votes[0]
            return (
                vote.error == AvalancheVoteError.ACCEPTED
                and winner_id in polled
                and quiet_rounds[0] >= 20
            )

        self.wait_until(winner_finalized)
        # The losing slates, which have stake behind them, were polled too.
        assert set(loser_ids) <= polled, "a losing slate was never polled"

        mined = self.generate(node, 1)[0]
        paid = [
            (v["scriptPubKey"]["hex"], int(round(v["value"] * XEC)))
            for v in node.getblock(mined, 2)["tx"][0]["vout"]
        ]
        # The coinbase pays the winning slate scaled to its treasury share of
        # the block, which the vote's nominal outputs don't know.
        def payee(out_hex, value, scripts):
            return next(
                (
                    s
                    for s in scripts
                    if coinbase_output_pays_script(out_hex, value, bytes.fromhex(s))
                ),
                None,
            )

        winner_scripts = [out.scriptPubKey.hex() for out in winner_outputs]
        paid_to_winner = [
            (payee(h, v, winner_scripts), v)
            for h, v in paid
            if payee(h, v, winner_scripts)
        ]
        share = sum(v for _, v in paid_to_winner)
        assert_equal(
            sorted(paid_to_winner),
            sorted(
                (out.scriptPubKey.hex(), out.nValue)
                for out in treasury_outputs(winning_slate, share)
            ),
        )
        for slate in other_slates:
            for script, _ in slate:
                assert not any(payee(h, v, [script]) for h, v in paid), (
                    f"losing slate paid in {paid}"
                )


if __name__ == "__main__":
    AvalancheTreasuryVoteTest().main()
