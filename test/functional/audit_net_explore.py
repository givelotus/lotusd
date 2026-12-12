#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Payments on three launch-rule nodes in a line reach the far end.

A version 7 wallet payment made on the first node reaches the third through
the second and is mined there. A payment made while the first node has no
peer reaches the others once it reconnects, at the latest when it announces
the payment again. So does one that was in its mempool when it restarted.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = [
    "-coinbaseversion=7",
    "-wallettxversion=7",
    "-acceptnonstdtxn=0",
    "-gbtwithoutpeers=1",
]


class NetExploreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_all()

    def reaches(self, txid, node):
        sender = self.nodes[0]
        try:
            self.wait_until(lambda: txid in node.getrawmempool(), timeout=20)
        except AssertionError:
            self.log.info("Not announced on reconnect; waiting for the next announcement")
            sender.mockscheduler(16 * 60)
            self.wait_until(lambda: txid in node.getrawmempool(), timeout=30)

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress()
        self.generatetoaddress(n0, 110, address)

        self.log.info("A: a payment crosses the line and is mined at the far end")
        txid = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))
        assert_equal(n0.getrawtransaction(txid, True)["version"], 7)
        self.sync_mempools()
        block = self.generatetoaddress(n2, 1, address)[0]
        assert txid in n2.getblock(block)["tx"]
        assert_equal(n0.getrawmempool(), [])

        self.log.info("B: a payment made while isolated, after reconnecting")
        self.disconnect_nodes(0, 1)
        txid = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))
        self.connect_nodes(0, 1)
        self.reaches(txid, n2)

        self.log.info("C: a payment in the mempool across a restart")
        self.disconnect_nodes(0, 1)
        txid3 = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))
        self.restart_node(0, LAUNCH)
        assert txid3 in n0.getrawmempool()
        self.connect_nodes(0, 1)
        self.reaches(txid3, n2)
        block = self.generatetoaddress(n2, 1, address)[0]
        assert txid in n2.getblock(block)["tx"]
        assert txid3 in n2.getblock(block)["tx"]
        self.sync_blocks()
        assert_equal(n0.getrawmempool(), [])


if __name__ == "__main__":
    NetExploreTest().main()
