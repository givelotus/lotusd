# Copyright (c) 2020 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Tests for Bitcoin ABC mining RPCs
"""

from test_framework.address import SCRIPT_UNSPENDABLE_HEX
from test_framework.avatools import get_ava_p2p_interface
from test_framework.blocktools import regtest_subsidy
from test_framework.cdefs import (
    BLOCK_MAXBYTES_MAXSIGCHECKS_RATIO,
    DEFAULT_MAX_BLOCK_SIZE,
)
from test_framework.messages import XEC
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# V2 pays 25% of the coinbase to staking rewards (v2/042).
STAKING_REWARD_RATIO = 25


class AbcMiningRPCTest(BitcoinTestFramework):
    num_nodes = 2
    extra_args = [[], ["-usecashaddr=0"]]

    # Don't connect the nodes
    topology = "none"

    def run_for_node(self, node):
        # Connect to a peer so getblocktemplate will return results
        # (getblocktemplate has a sanity check that ensures it's connected to a
        # network).
        node.add_p2p_connection(P2PInterface())

        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        block_reward = sum(vout["value"] for vout in coinbase["vout"])

        assert_equal(node.getmempoolinfo()["size"], 0)
        gbt = node.getblocktemplate()
        assert_equal(
            gbt["sigchecklimit"],
            DEFAULT_MAX_BLOCK_SIZE // BLOCK_MAXBYTES_MAXSIGCHECKS_RATIO,
        )
        # Lotus has no miner fund: the template's coinbase is the miner's.
        assert "minerfund" not in gbt
        assert "minerfund" not in gbt["coinbasetxn"]
        # The subsidy is flat on regtest and the mempool is empty, so the
        # template's coinbase may claim what the last one did.
        assert_equal(gbt["coinbasevalue"], block_reward * XEC)

    def test_simplified_gbt(self):
        # A staking reward is only paid once the node has a quorum.
        quorum_args = [
            "-avalanchestakingrewards",
            "-avaproofstakeutxodustthreshold=100",
            "-avaproofstakeutxoconfirmations=1",
            "-avacooldown=0",
            "-avaminquorumstake=0",
            "-avaminavaproofsnodecount=0",
            "-persistavapeers=0",
        ]

        def build_quorum(node):
            for _ in range(16):
                get_ava_p2p_interface(self, node)
            self.wait_until(lambda: node.getavalancheinfo()["ready_to_poll"])

        self.restart_node(0, extra_args=quorum_args)

        node = self.nodes[0]
        node.add_p2p_connection(P2PInterface())

        # Without a quorum the miner keeps the stakers' share.
        node.setstakingreward(node.getbestblockhash(), SCRIPT_UNSPENDABLE_HEX)
        assert "stakingrewards" not in node.getblocktemplate()["coinbasetxn"]
        build_quorum(node)

        # Force a staking reward winner so we have an block template output
        node.setstakingreward(node.getbestblockhash(), SCRIPT_UNSPENDABLE_HEX)

        gbt = node.getblocktemplate()
        assert "minerfund" not in gbt
        assert "stakingrewards" not in gbt
        assert "minerfund" not in gbt["coinbasetxn"]
        assert "stakingrewards" in gbt["coinbasetxn"]

        self.restart_node(
            0,
            extra_args=quorum_args + ["-simplegbt"],
        )

        node.add_p2p_connection(P2PInterface())
        build_quorum(node)

        node.setstakingreward(node.getbestblockhash(), SCRIPT_UNSPENDABLE_HEX)

        gbt = node.getblocktemplate()
        assert "minerfund" not in gbt
        assert "stakingrewards" in gbt
        assert "stakingrewards" not in gbt["coinbasetxn"]

        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        block_reward = sum([vout["value"] for vout in coinbase["vout"]])

        assert_equal(gbt["stakingrewards"]["script"], SCRIPT_UNSPENDABLE_HEX)
        assert_equal(
            gbt["stakingrewards"]["amount"],
            block_reward * STAKING_REWARD_RATIO // 100 * XEC,
        )

    def run_test(self):
        self.run_for_node(self.nodes[0])
        self.run_for_node(self.nodes[1])
        self.test_simplified_gbt()


if __name__ == "__main__":
    AbcMiningRPCTest().main()
