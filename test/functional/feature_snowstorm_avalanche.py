#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm beside Avalanche: Snowstorm takes over voting on mempool transactions.

With -snowstorm=1, Avalanche's pre-consensus defaults off, and asking for it is a
startup error, since the two could finalize different sides of one double spend.
Avalanche itself stays on, for block voting and staking.

Node 0 connects out to node 1, so node 0 polls its one peer and node 1, with no
outbound peer, is off for its tip and abstains: nothing freezes, and
transactions reach node 1 by ordinary relay. feature_snowstorm_conflict runs some of its mesh with Avalanche on,
and requires a double spend to freeze there. feature_snowstorm_avalanche_txs
covers what a Snowstorm node refuses of Avalanche: the startup options in full,
finalizetransaction, and mempool batches.
"""
from test_framework.test_node import ErrorMatch
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SNOWSTORM = ["-snowstorm=1"]


class SnowstormAvalancheTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM + ["-avalanche=1"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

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
            expected_msg="cannot run while Snowstorm decides transactions on this node",
            match=ErrorMatch.PARTIAL_REGEX)
        # Turning it off by hand is what the default does anyway.
        self.start_node(last.index, extra_args=SNOWSTORM + [
            "-avalanche=1", "-avalanchepreconsensus=0"])
        assert_equal(last.getinfo()["avalanche"], True)
        assert_equal(last.getinfo()["avalanche_preconsensus"], False)
        self.connect_nodes(0, 1)

        wallet = MiniWallet(self.nodes[0])
        self.generate(wallet, 110)
        # A tip once node 1 is out of initial download and can be polled.
        self.wait_until(lambda: self.nodes[0].getsnowstorminfo()["host"]["pollable_peers"] == 1)
        # Below its sample size node 0 needs a network-size estimate, which
        # counts only blocks it saw arrive at its tip, one at a time with
        # node 1 connected: mined one by one until it is on.
        for _ in range(60):
            tip = self.generate(self.nodes[0], 1)[0]
            self.wait_until(lambda: self.nodes[0].getsnowstorminfo()["tip"] == tip)
            if self.nodes[0].getsnowstorminfo()["snowstorm_on"]:
                break
        txid = wallet.send_self_transfer(from_node=self.nodes[0])["txid"]

        self.log.info("With Avalanche on beside Snowstorm, it relays and mines it")
        # Node 0 polls its one outbound peer; node 1 has none, so it is off.
        assert_equal(self.nodes[0].getsnowstorminfo()["snowstorm_on"], True)
        assert_equal(self.nodes[1].getsnowstorminfo()["snowstorm_on"], False)
        self.wait_until(lambda: txid in self.nodes[1].getrawmempool())
        block = self.generate(self.nodes[1], 1)[0]
        assert txid in self.nodes[1].getblock(block)["tx"]
        for node in self.nodes:
            assert_equal(node.getinfo()["avalanche"], True)
            assert_equal(node.getsnowstorminfo()["frozen"]["overlay_size"], 0)


if __name__ == "__main__":
    SnowstormAvalancheTest().main()
