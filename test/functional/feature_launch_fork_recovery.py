#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Default nodes with no Avalanche quorum follow the most-work chain.

A block that would rewind more than one block of the active chain is parked
only to ask an Avalanche quorum to vote on it. With no quorum nobody can vote
it back, so it is not parked. Three default nodes on the launch rules:

- a partition in which one side mines 2 blocks and the other 6 heals onto the
  6-block chain;
- the node on the short side follows the long side also when it was stopped
  while the long side was mined and learns of it after a restart;
- two connected miners that keep finding blocks at the same time end on one
  chain.
"""

import threading

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class LaunchForkRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
            ]
        ] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def native_address(self, node):
        return node.get_wallet_rpc(self.default_wallet_name).getnewaddress(
            "mine", "native"
        )

    def assert_no_parked_tip(self, node):
        for tip in node.getchaintips():
            assert tip["status"] != "parked", tip

    def run_test(self):
        a, b, c = self.nodes
        addr_a, addr_b = self.native_address(a), self.native_address(b)
        self.generatetoaddress(a, 20, addr_a)

        self.log.info("Partition: A mines 2 blocks, B (with C) mines 6")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(a, 2, addr_a, sync_fun=self.no_op)
        self.generatetoaddress(b, 6, addr_b, sync_fun=lambda: self.sync_blocks([b, c]))
        tip_a, tip_b = a.getbestblockhash(), b.getbestblockhash()
        assert tip_a != tip_b

        self.log.info("Healing the partition moves A to the 6-block chain")
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(a.getbestblockhash(), tip_b)
        assert_equal(a.getblockcount(), 26)
        self.assert_no_parked_tip(a)

        self.log.info("A is stopped on a 3-block side chain and restarts")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(a, 3, addr_a, sync_fun=self.no_op)
        short_tip = a.getbestblockhash()
        self.stop_node(0)
        self.generatetoaddress(b, 5, addr_b, sync_fun=lambda: self.sync_blocks([b, c]))
        self.start_node(0)
        assert_equal(a.getbestblockhash(), short_tip)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(a.getbestblockhash(), b.getbestblockhash())
        assert_equal(a.getblockcount(), 31)
        self.assert_no_parked_tip(a)

        self.log.info("Two connected miners find 2 blocks each, 15 times over")
        errors = []

        def mine(index, address):
            try:
                self.nodes[index].cli.generatetoaddress(2, address)
            except Exception as e:  # pylint: disable=broad-except
                errors.append(e)

        for _ in range(15):
            threads = [
                threading.Thread(target=mine, args=(0, addr_a)),
                threading.Thread(target=mine, args=(1, addr_b)),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        assert_equal(errors, [])
        # The two sides may hold equal work; one more block decides it.
        self.generatetoaddress(b, 1, addr_b, sync_fun=self.no_op)
        self.sync_blocks(timeout=60)
        for node in self.nodes:
            self.assert_no_parked_tip(node)
        assert_equal(a.getbestblockhash(), c.getbestblockhash())


if __name__ == "__main__":
    LaunchForkRecoveryTest().main()
