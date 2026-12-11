# Copyright (c) 2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test logic for setting -maxtipage on command line.

A node is in "initial block download" while its tip is more than -maxtipage
in the past and it knows a header chain with more work than its tip (or has
only the genesis block). An old tip with nothing better known is not initial
block download.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

DEFAULT_MAX_TIP_AGE = 24 * 60 * 60


class MaxTipAgeTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 2

    def test_maxtipage(self, maxtipage, set_parameter=True, test_deltas=True):
        node_miner = self.nodes[0]
        node_ibd = self.nodes[1]
        cur_time = int(time.time())
        self.disconnect_nodes(0, 1)

        if test_deltas:
            # The node learns of a block it does not have before it restarts.
            node_miner.setmocktime(cur_time - maxtipage - 5)
            ahead = self.generate(node_miner, 1, sync_fun=self.no_op)[0]
            node_ibd.submitheader(node_miner.getblockheader(ahead, False))

        self.restart_node(1, [f"-maxtipage={maxtipage}"] if set_parameter else None)
        node_ibd.setmocktime(cur_time)
        if test_deltas:
            # tip older than maximum age and a better header known -> in IBD
            assert_equal(node_ibd.getblockchaininfo()["initialblockdownload"], True)

        # tip within maximum age -> leave IBD
        node_miner.setmocktime(max(cur_time - maxtipage, 0))
        self.generate(node_miner, 1, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node_ibd.getblockchaininfo()["initialblockdownload"], False)

        if test_deltas:
            # tip older than maximum age but nothing better known -> not IBD
            self.restart_node(1, [f"-maxtipage={max(maxtipage - 3600, 1)}"])
            node_ibd.setmocktime(cur_time)
            assert_equal(node_ibd.getblockchaininfo()["initialblockdownload"], False)
            self.connect_nodes(0, 1)

    def run_test(self):
        self.log.info("Test IBD with maximum tip age of 24 hours (default).")
        self.test_maxtipage(DEFAULT_MAX_TIP_AGE, set_parameter=False)

        for hours in [20, 10, 5, 2, 1]:
            maxtipage = hours * 60 * 60
            self.log.info(
                f"Test IBD with maximum tip age of {hours} hours (-maxtipage={maxtipage})."
            )
            self.test_maxtipage(maxtipage)

        max_long_val = 9223372036854775807
        self.log.info(
            f"Test IBD with highest allowable maximum tip age ({max_long_val})."
        )
        self.test_maxtipage(max_long_val, test_deltas=False)


if __name__ == "__main__":
    MaxTipAgeTest().main()
