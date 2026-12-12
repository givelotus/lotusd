# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
How a coinbase is split, before and after an Avalanche quorum.

Two nodes mine with the staking reward and the treasury turned on.

Before either has a quorum, a block pays 75% to its miner and 25% to the
network's default treasury address, and the other node accepts it.

Once the first node has a quorum and a staking reward winner, its blocks pay
50% to the miner, 25% to the winner and 25% to the treasury. The second node,
which has no quorum yet, accepts them.

A node enforces the split only once it has a quorum: the first node then parks
a block of the second node that still keeps the stakers' quarter.
"""

import time

from test_framework.avatools import can_find_inv_in_poll, get_ava_p2p_interface
from test_framework.blocktools import create_block, create_coinbase
from test_framework.currency import RpcCurrency
from test_framework.messages import AvalancheProofVoteResponse, CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, uint256_hex

QUORUM_NODE_COUNT = 16
# The payout script of the framework's Avalanche proofs.
STAKER_SCRIPT = "76a914000000000000000000000000000000000000000088ac"


class CoinbaseSplitTest(BitcoinTestFramework):
    num_nodes = 2
    noban_tx_relay = True
    extra_args = [
        [
            "-avaproofstakeutxodustthreshold=100",
            "-avaproofstakeutxoconfirmations=1",
            "-avacooldown=0",
            "-avaminquorumstake=0",
            "-avaminavaproofsnodecount=0",
            "-avalanchestakingrewards=1",
            "-avalanchetreasury=1",
        ],
    ] * 2

    def coinbase_outputs(self, node, blockhash):
        """The (atoms, script hex) pairs of a block's coinbase outputs.

        The node rounds each share down to a whole atom, so the shares are
        compared in atoms rather than in the decimal amounts of the RPC."""
        currency = RpcCurrency.from_node(node)
        coinbase = node.getblock(blockhash, 2)["tx"][0]
        return [
            (currency.to_atoms(vout["value"]), vout["scriptPubKey"]["hex"])
            for vout in coinbase["vout"]
        ]

    def run_test(self):
        miner, late = self.nodes

        now = int(time.time())
        for node in self.nodes:
            node.setmocktime(now)

        self.log.info("No quorum: 75% to the miner, 25% to the default treasury")
        assert not miner.getavalancheinfo()["ready_to_poll"]
        tip = self.generate(miner, 1)[-1]
        outputs = self.coinbase_outputs(miner, tip)
        assert_equal(len(outputs), 2)
        total = sum(value for value, _ in outputs)
        (miner_value, miner_script), (treasury_value, treasury_script) = outputs
        assert_equal(treasury_value, total // 4)
        assert_equal(miner_value, total - total // 4)
        # The default treasury address is a native key address.
        assert treasury_script != miner_script
        # The other node, also without a quorum, follows.
        assert_equal(late.getbestblockhash(), tip)

        # The template names the treasury output a coinbase owes.
        tmpl = miner.getblocktemplate()
        assert "stakingrewards" not in tmpl["coinbasetxn"]
        assert_equal(
            tmpl["treasuryrewards"],
            [{"script": treasury_script, "amount": tmpl["coinbasevalue"] // 4}],
        )

        self.log.info("The other node builds the same split")
        tip = self.generate(late, 1)[-1]
        late_outputs = self.coinbase_outputs(late, tip)
        assert_equal(len(late_outputs), 2)
        # A quarter of this block's issue, which is a little less than the
        # one before it issued.
        late_total = sum(value for value, _ in late_outputs)
        assert late_total < total
        assert_equal(late_outputs[1], (late_total // 4, treasury_script))
        assert_equal(miner.getbestblockhash(), tip)

        self.log.info("The first node gets a quorum and a staking reward winner")
        quorum = [get_ava_p2p_interface(self, miner) for _ in range(QUORUM_NODE_COUNT)]
        assert miner.getavalancheinfo()["ready_to_poll"] is True
        assert not late.getavalancheinfo()["ready_to_poll"]

        now += 90 * 60 + 1
        for node in self.nodes:
            node.setmocktime(now)

        def finalize_proof(proofid):
            can_find_inv_in_poll(
                quorum, proofid, response=AvalancheProofVoteResponse.ACTIVE
            )
            return miner.getrawavalancheproof(uint256_hex(proofid)).get(
                "finalized", False
            )

        for peer in quorum:
            self.wait_until(lambda: finalize_proof(peer.proof.proofid))

        # The block that makes the winner of the next one known.
        tip = self.generate(miner, 1)[-1]
        assert_equal(miner.getstakingreward(tip)[0]["hex"], STAKER_SCRIPT)

        self.log.info("Quorum: 50% to the miner, 25% to the staker, 25% treasury")
        tip = self.generate(miner, 1)[-1]
        outputs = self.coinbase_outputs(miner, tip)
        assert_equal(len(outputs), 3)
        total = sum(value for value, _ in outputs)
        assert_equal(outputs[1], (total // 4, STAKER_SCRIPT))
        assert_equal(outputs[2], (total // 4, treasury_script))
        assert_equal(outputs[0][0], total - total // 4 - total // 4)
        # The node without a quorum enforces nothing and accepts it.
        assert_equal(late.getbestblockhash(), tip)

        self.log.info("A miner builds the coinbase from the template's payouts alone")
        tmpl = miner.getblocktemplate()
        staking = tmpl["coinbasetxn"]["stakingrewards"]
        assert_equal(staking["payoutscript"]["hex"], STAKER_SCRIPT)
        assert_equal(
            tmpl["treasuryrewards"],
            [{"script": treasury_script, "amount": tmpl["coinbasevalue"] // 4}],
        )
        payouts = [(staking["minimumvalue"], STAKER_SCRIPT)] + [
            (reward["amount"], reward["script"]) for reward in tmpl["treasuryrewards"]
        ]
        coinbase = create_coinbase(tmpl["height"])
        coinbase.vout[0].nValue = tmpl["coinbasevalue"] - sum(
            value for value, _ in payouts
        )
        coinbase.vout += [
            CTxOut(value, bytes.fromhex(script)) for value, script in payouts
        ]
        block = create_block(tmpl=tmpl, coinbase=coinbase)
        block.solve()
        assert_equal(miner.submitblock(block.serialize().hex()), None)
        # The node with a quorum, which enforces both shares, takes it.
        tip = miner.getbestblockhash()
        assert_equal(tip, block.hash_hex)
        self.sync_blocks()

        self.log.info("A node with a quorum parks a block that keeps the staker's share")
        assert_equal(miner.getstakingreward(tip)[0]["hex"], STAKER_SCRIPT)
        late_tip = self.generate(late, 1, sync_fun=self.no_op)[-1]
        late_outputs = self.coinbase_outputs(late, late_tip)
        assert_equal(len(late_outputs), 2)

        def parked():
            return any(
                chaintip["hash"] == late_tip and chaintip["status"] == "parked"
                for chaintip in miner.getchaintips()
            )

        self.wait_until(parked)
        assert_equal(miner.getbestblockhash(), tip)


if __name__ == "__main__":
    CoinbaseSplitTest().main()
