#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm beside Avalanche: Snowstorm takes over voting on mempool transactions.

With -snowstorm=1, Avalanche's pre-consensus defaults off, and asking for it is a
startup error, since the two could finalize different sides of one double spend.
The finalizetransaction RPC is refused too. Avalanche itself stays on, for block
voting and staking. A double spend still
freezes through Snowstorm with Avalanche running.
"""
from feature_snowstorm_conflict import SNOWSTORM, SnowstormConflictTest
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet


class SnowstormAvalancheTest(SnowstormConflictTest):
    def set_test_params(self):
        self.num_nodes = 8
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM + ["-avalanche=1"]] * self.num_nodes

    def run_test(self):
        self.log.info("Avalanche runs, without pre-consensus")
        for node in self.nodes:
            info = node.getinfo()
            assert_equal(info["avalanche"], True)
            assert_equal(info["avalanche_preconsensus"], False)
            assert_equal(info["avalanche_mining_preconsensus"], False)
            # The block-level processor answers. Without stake it has no quorum,
            # so it can't poll or finalize a block on this network.
            assert "ready_to_poll" in node.getavalancheinfo()

        self.log.info("Asking for pre-consensus with Snowstorm is a startup error")
        last = self.nodes[-1]
        self.stop_node(last.index)
        last.assert_start_raises_init_error(
            extra_args=SNOWSTORM + ["-avalanche=1", "-avalanchepreconsensus=1"],
            expected_msg="Error: -avalanchepreconsensus can't be used with -snowstorm",
            match=ErrorMatch.PARTIAL_REGEX)
        # Turning it off by hand is what the default does anyway.
        self.start_node(last.index, extra_args=SNOWSTORM + [
            "-avalanche=1", "-avalanchepreconsensus=0"])
        assert_equal(last.getinfo()["avalanche"], True)
        assert_equal(last.getinfo()["avalanche_preconsensus"], False)
        # Snowstorm peers form once the chain is out of initial download, below.
        self.join(wait=False)

        self.log.info("A double spend still freezes, with Avalanche running")
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200)
        self.sync_blocks()
        self.wait_for_peers()
        more = (self.num_nodes * 3 + 4) // 5
        families, winner = self.conflict(more, label="with avalanche")
        for node in self.nodes:
            assert families[winner][0] in node.getrawmempool()
            # No transaction was finalized by Avalanche.
            assert_equal(node.getinfo()["avalanche_preconsensus"], False)

        self.log.info("Nothing may Avalanche-finalize a mempool transaction")
        assert_raises_rpc_error(
            -1, "finalizetransaction can't be used with -snowstorm",
            self.nodes[0].finalizetransaction, families[winner][0])

        self.log.info("The next block carries the winner, with Avalanche still on")
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        assert families[winner][0] in self.nodes[0].getblock(block)["tx"]
        self.wait_until(lambda: all(n.getbestblockhash() == block for n in self.nodes),
                        timeout=60)
        for node in self.nodes:
            assert_equal(node.getinfo()["avalanche"], True)


if __name__ == "__main__":
    SnowstormAvalancheTest().main()
