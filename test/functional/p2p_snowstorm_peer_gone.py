#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The Snowstorm host forgets a peer when its connection closes.

Node 0 opens a link to node 1. Once both have left initial block download the
host of each counts the other, and node 0 counts node 1 as a peer it can poll.
When the link closes, both counts return to zero, and a new link is counted
once, not on top of the old one.
"""
from test_framework.snowstorm import SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class SnowstormPeerGoneTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-snowstorm=1"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def counts(self):
        """Each host's peers, then the peers node 0 can poll"""
        hosts = [self.info(n)["host"] for n in self.nodes]
        return [h["peers"] for h in hosts], hosts[0]["pollable_peers"]

    def wait_for_counts(self, peers, pollable):
        try:
            self.wait_until(lambda: self.counts() == ([peers] * 2, pollable), timeout=30)
        except AssertionError:
            self.log.info("Host peers %s, node 0 can poll %d; node 0 has %d connections",
                          *self.counts(), len(self.nodes[0].getpeerinfo()))
            raise

    def run_test(self):
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        assert_equal(self.counts(), ([0, 0], 0))

        for attempt in range(2):
            self.log.info("Link %d: each host counts the other", attempt)
            self.connect_nodes(0, 1)
            self.sync_blocks()
            self.wait_for_counts(1, 1)

            self.log.info("The link closes: neither host counts a peer")
            self.disconnect_nodes(0, 1)
            self.wait_for_counts(0, 0)


if __name__ == "__main__":
    SnowstormPeerGoneTest().main()
