#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Nodes that each mined while apart join the chain with the most work.

Without an Avalanche quorum nobody can vote a parked chain back, so a node
parks no deep reorganisation. Two launch-rule nodes that each mined two or
more blocks while apart reconnect, and the node with less work moves to the
other chain; a third node agrees. The same holds for a deeper split, and
for a node restarted before the two reconnect.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-coinbaseversion=7", "-wallettxversion=7", "-gbtwithoutpeers=1"]


class DeepReorgSplitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def addr(self, node):
        return node.get_wallet_rpc(self.default_wallet_name).getnewaddress()

    def split_and_heal(self, mined_a, mined_b, restart=False):
        a, b, c = self.nodes
        self.disconnect_nodes(0, 1)
        self.wait_until(lambda: len(a.getpeerinfo()) == 0)
        old_a = self.generatetoaddress(a, mined_a, self.addr_a, sync_fun=self.no_op)
        self.generatetoaddress(b, mined_b, self.addr_b, sync_fun=lambda: self.sync_blocks([b, c]))
        tip_b = b.getbestblockhash()
        if restart:
            self.restart_node(0, LAUNCH)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(a.getbestblockhash(), tip_b)
        tips = {t["hash"]: t["status"] for t in a.getchaintips()}
        assert_equal(tips[old_a[-1]], "valid-fork")
        assert "parked" not in tips.values()

    def run_test(self):
        a, b, _ = self.nodes
        self.addr_a, self.addr_b = self.addr(a), self.addr(b)
        self.generatetoaddress(a, 20, self.addr_a)
        assert_equal(a.getavalancheinfo()["ready_to_poll"], False)

        self.log.info("A mines 2 blocks while apart, B 3: A moves to B's chain")
        self.split_and_heal(2, 3)

        self.log.info("A mines 10 blocks while apart, B 11: A reorganises 10 deep")
        self.split_and_heal(10, 11)

        self.log.info("A restarts before the two reconnect: the same")
        self.split_and_heal(4, 5, restart=True)

        self.log.info("Both mine on the one chain afterwards")
        self.generatetoaddress(a, 1, self.addr_a)
        self.generatetoaddress(b, 1, self.addr_b)


if __name__ == "__main__":
    DeepReorgSplitTest().main()
