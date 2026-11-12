#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm beside Avalanche: Snowstorm takes over voting on mempool transactions.

With -snowstorm=1, Avalanche's pre-consensus defaults off, and asking for it is a
startup error, since the two could finalize different sides of one double spend.
The finalizetransaction RPC is refused too. Avalanche itself stays on, for block
voting and staking.

Two nodes are too few to turn Snowstorm on, so transactions move by ordinary
relay here. feature_snowstorm_conflict runs some of its mesh with Avalanche on,
and requires a double spend to freeze there.
"""
from test_framework.test_node import ErrorMatch
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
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
            expected_msg="Error: -avalanchepreconsensus can't be used with -snowstorm",
            match=ErrorMatch.PARTIAL_REGEX)
        # Turning it off by hand is what the default does anyway.
        self.start_node(last.index, extra_args=SNOWSTORM + [
            "-avalanche=1", "-avalanchepreconsensus=0"])
        assert_equal(last.getinfo()["avalanche"], True)
        assert_equal(last.getinfo()["avalanche_preconsensus"], False)
        self.connect_nodes(0, 1)

        self.log.info("Nothing may Avalanche-finalize a mempool transaction")
        wallet = MiniWallet(self.nodes[0])
        self.generate(wallet, 110)
        txid = wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        assert_raises_rpc_error(
            -1, "finalizetransaction can't be used with -snowstorm",
            self.nodes[0].finalizetransaction, txid)

        self.log.info("With Snowstorm off, it relays and mines it with Avalanche on")
        for node in self.nodes:
            assert_equal(node.getsnowstorminfo()["snowstorm_on"], False)
        self.wait_until(lambda: txid in self.nodes[1].getrawmempool())
        block = self.generate(self.nodes[1], 1)[0]
        assert txid in self.nodes[1].getblock(block)["tx"]
        for node in self.nodes:
            assert_equal(node.getinfo()["avalanche"], True)
            assert_equal(node.getsnowstorminfo()["frozen"]["overlay_size"], 0)


if __name__ == "__main__":
    SnowstormAvalancheTest().main()
