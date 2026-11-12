#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Merklix live sync between Snowstorm nodes follows Snowstorm's on or off.

Live sync is the windowed LIVE_MEMPOOL summary nodes send each other as a
safety net under relay fan-out. Two Snowstorm nodes don't need it while
Snowstorm is on for the tip, since they reconcile through its polls. While it
is off, a node runs the ordinary mempool policy, live sync included.

Here nodes 0 and 1 run Snowstorm and node 2 doesn't, and nobody has the 37
outbound Snowstorm peers that would turn it on, so every tip is off: live sync
must run on every link. p2p_snowstorm_reconciliation covers a tip that is on.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import p2p_port
from test_framework.wallet import MiniWallet

RECON_ARGS = ["-txreconinterval=100", "-txreconwindow=30", "-txreconfull=0"]
SNOWSTORM = 0
SNOWSTORM_PEER = 1
ORDINARY = 2


class SnowstormLiveSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-snowstorm=1"] + RECON_ARGS,
            ["-snowstorm=1"] + RECON_ARGS,
            RECON_ARGS,
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(SNOWSTORM, SNOWSTORM_PEER)
        self.connect_nodes(SNOWSTORM, ORDINARY)

    def summaries(self, node, to_port):
        return sum(peer["bytessent_per_msg"].get("merklixsync", 0)
                   for peer in node.getpeerinfo()
                   if peer["addr"].endswith(f":{to_port}"))

    def run_test(self):
        wallet = MiniWallet(self.nodes[SNOWSTORM])
        self.generate(wallet, 110)
        self.sync_blocks()
        for node in self.nodes[:2]:
            assert not node.getsnowstorminfo()["snowstorm_on"]

        self.log.info("Transactions admitted on a Snowstorm node with Snowstorm off")
        txids = [wallet.send_self_transfer(from_node=self.nodes[SNOWSTORM])["txid"]
                 for _ in range(5)]
        self.wait_until(lambda: set(txids) <= set(self.nodes[ORDINARY].getrawmempool()))

        self.log.info("Live sync runs to the ordinary peer and to the Snowstorm peer")
        self.wait_until(lambda: self.summaries(self.nodes[SNOWSTORM], p2p_port(ORDINARY)) > 0)
        self.wait_until(lambda: self.summaries(self.nodes[SNOWSTORM], p2p_port(SNOWSTORM_PEER)) > 0)


if __name__ == "__main__":
    SnowstormLiveSyncTest().main()
