#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Finality on a two-node launch-rule network, as a small testnet starts.

1. Snowstorm runs but is not on for the tip, and Avalanche has no quorum:
   node 1 polls node 0, but with 10 blocks neither has a network-size
   estimate, and below its sample size a node needs one to open rounds.
2. Without a quorum no chain is parked: two partitions that each mine more
   than one block rejoin on the chain with the most work, and stay together
   when one node restarts.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-coinbaseversion=7", "-wallettxversion=7", "-gbtwithoutpeers=1"]


class FinSmallNetworkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_snowstorm()

    def addr(self, node):
        return node.get_wallet_rpc(self.default_wallet_name).getnewaddress()

    def run_test(self):
        a, b = self.nodes
        a_addr, b_addr = self.addr(a), self.addr(b)
        self.generatetoaddress(a, 10, a_addr)

        self.log.info("1. Snowstorm runs but is off for the tip; no quorum")
        for n in self.nodes:
            ss = n.getsnowstorminfo()
            assert_equal(ss["enabled"], True)
            assert_equal(ss["snowstorm_on"], False)
            assert_equal(ss["host"]["exclusive_relay"], False)
            assert_equal(n.getavalancheinfo()["ready_to_poll"], False)

        self.log.info("2. Both partitions mine; they rejoin on the heavier chain")
        self.disconnect_nodes(0, 1)
        old_a = self.generatetoaddress(a, 2, a_addr, sync_fun=self.no_op)[-1]
        self.generatetoaddress(b, 6, b_addr, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(a.getblockcount(), 16)
        tips = {t["hash"]: t["status"] for t in a.getchaintips()}
        assert_equal(tips[old_a], "valid-fork")
        assert "parked" not in tips.values()

        self.log.info("They stay together as B mines on and A restarts")
        self.generatetoaddress(b, 20, b_addr)
        self.restart_node(0, LAUNCH)
        self.connect_nodes(0, 1)
        self.generatetoaddress(b, 1, b_addr)
        assert_equal(a.getbestblockhash(), b.getbestblockhash())
        self.generatetoaddress(a, 1, a_addr)
        assert_equal(b.getblockcount(), 38)


if __name__ == "__main__":
    FinSmallNetworkTest().main()
