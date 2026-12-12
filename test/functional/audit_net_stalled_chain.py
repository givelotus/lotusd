#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A chain without a block for two days starts again after its nodes restart.

Two connected launch-rule nodes restart two days after their last block.
An old tip alone does not put a node in initial block download: neither
knows of a chain with more work, so both give work through
getblocktemplate, a version 7 wallet payment relays, and the next block
mines it. A third node that starts from genesis is in initial block
download until it has the chain.
"""

import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-coinbaseversion=7", "-wallettxversion=7"]


class NetStalledChainTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        n0, n1, _ = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress()
        self.disconnect_nodes(1, 2)
        self.generatetoaddress(n0, 110, address, sync_fun=lambda: self.sync_blocks([n0, n1]))
        assert_equal(n1.getblocktemplate()["height"], 111)

        self.log.info("Both nodes restart two days after the last block")
        later = int(time.time()) + 2 * 24 * 3600
        for i in (0, 1):
            self.restart_node(i, LAUNCH + [f"-mocktime={later}"])
        self.connect_nodes(0, 1)
        for n in (n0, n1):
            assert_equal(n.getblockchaininfo()["initialblockdownload"], False)
            assert_equal(n.getblocktemplate()["height"], 111)

        self.log.info("A payment relays and the next block mines it")
        if self.default_wallet_name not in n0.listwallets():
            n0.loadwallet(self.default_wallet_name)
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        txid = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))
        # The clock is set by hand here: move it on, as real time would, so
        # that the relay's request timers run.
        self.now = later

        def arrived():
            self.now += 5
            for n in (n0, n1):
                n.setmocktime(self.now)
            return txid in n1.getrawmempool()

        self.wait_until(arrived, timeout=30)
        block = self.generatetoaddress(
            n1, 1, address, sync_fun=lambda: self.sync_blocks([n0, n1])
        )[0]
        assert txid in n1.getblock(block)["tx"]

        self.log.info("A node with only the genesis block is downloading")
        self.restart_node(2, LAUNCH + [f"-mocktime={self.now}"])
        assert_equal(self.nodes[2].getblockchaininfo()["initialblockdownload"], True)
        self.connect_nodes(2, 1)
        self.sync_blocks()
        assert_equal(self.nodes[2].getblockchaininfo()["initialblockdownload"], False)


if __name__ == "__main__":
    NetStalledChainTest().main()
