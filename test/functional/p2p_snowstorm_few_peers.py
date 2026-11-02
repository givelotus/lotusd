#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Ordinary relay stays on until a node has enough peers to reconcile.

The core opens no round below 3 peers, so a node there must announce
transactions the ordinary way, and must go back to doing so when it falls below.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

COMMON_ARGS = ["-snowstorm=1", "-snowstormidlepollms=100", "-debug=0"]
# Node 4 cuts so rarely that what it admits stays unadvertised for the whole test.
SLOW_CUT = 4


class SnowstormFewPeersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 5
        self.setup_clean_chain = True
        self.extra_args = [COMMON_ARGS] * self.num_nodes
        self.extra_args[SLOW_CUT] = COMMON_ARGS + ["-snowstormmincutms=3600000"]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def info(self, node):
        return node.getsnowstorminfo()

    def link(self, pairs):
        for a, b in pairs:
            self.connect_nodes(a, b)

    def unlink(self, pairs):
        for a, b in pairs:
            self.disconnect_nodes(a, b)

    def wait_for_peers(self, expected):
        self.wait_until(lambda: all(
            self.info(self.nodes[i])["host"]["peers"] == count
            for i, count in expected.items()), timeout=60)

    def assert_exclusive(self, expected):
        for i, value in expected.items():
            assert_equal(self.info(self.nodes[i])["host"]["exclusive_relay"], value)

    def fetched(self, node):
        """Bodies this node got through Snowstorm, not ordinary relay"""
        return self.info(node)["fetches"]["admitted"]

    def holds(self, indices, txid):
        return all(txid in self.nodes[i].getrawmempool() for i in indices)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.log.info("Bring every node to one tip, then leave three in a mesh")
        everyone = [(0, i) for i in range(1, self.num_nodes)]
        self.link(everyone)
        self.generate(self.wallet, 110)
        self.sync_blocks()
        self.unlink(everyone)
        self.triangle = [(0, 1), (0, 2), (1, 2)]
        self.link(self.triangle)
        self.wait_for_peers({0: 2, 1: 2, 2: 2})

        self.test_below_the_floor()
        self.test_reaching_the_floor()
        self.test_falling_below_the_floor()
        self.test_unspread_transactions_when_peers_leave()
        self.test_leaf_behind_a_reconciling_node()
        self.test_peer_in_download_is_not_counted()

    def test_below_the_floor(self):
        self.log.info("At two peers a transaction moves by ordinary relay")
        self.assert_exclusive({0: False, 1: False, 2: False})
        txid = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: self.holds((0, 1, 2), txid), timeout=60)
        for i in (0, 1, 2):
            assert_equal(self.fetched(self.nodes[i]), 0)
            assert_equal(self.info(self.nodes[i])["frozen"]["overlay_size"], 0)

    def test_reaching_the_floor(self):
        self.log.info("A third peer turns reconciliation on and ordinary relay off")
        self.fourth = [(3, 0), (3, 1), (3, 2)]
        self.link(self.fourth)
        self.wait_for_peers({0: 3, 1: 3, 2: 3, 3: 3})
        self.assert_exclusive({0: True, 1: True, 2: True, 3: True})
        mesh = [self.nodes[i] for i in range(4)]
        # What the ordinary path carried reconciles too, so wait for it first.
        self.wait_until(lambda: all(
            n.getmempoolinfo()["size"] == 1 and self.info(n)["frozen"]["overlay_size"] == 1
            for n in mesh), timeout=60)
        # Each side's ssstate crosses after the host has counted its peers.
        time.sleep(1)
        before = [self.fetched(n) for n in mesh]
        txid = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: self.holds(range(4), txid) and all(
            self.info(n)["frozen"]["overlay_size"] == 2 for n in mesh), timeout=60)
        # Every node but the source got it as a fetched body.
        assert_equal([self.fetched(n) - b for n, b in zip(mesh, before)], [0, 1, 1, 1])

    def test_falling_below_the_floor(self):
        self.log.info("Losing the third peer turns ordinary relay back on")
        self.unlink(self.fourth)
        self.wait_for_peers({0: 2, 1: 2, 2: 2, 3: 0})
        self.assert_exclusive({0: False, 1: False, 2: False, 3: False})
        before = [self.fetched(self.nodes[i]) for i in (1, 2)]
        txid = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: self.holds((0, 1, 2), txid), timeout=60)
        assert_equal([self.fetched(self.nodes[i]) for i in (1, 2)], before)

    def settle_on_new_tip(self):
        tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.sync_blocks([self.nodes[i] for i in (0, 1, 2)])
        for i in (3, 4):
            # A node with a link may have it already.
            assert self.nodes[i].submitblock(self.nodes[0].getblock(tip, 0)) in (None, "duplicate")
        self.wait_until(lambda: all(
            self.info(n)["tip"] == tip for n in self.nodes), timeout=60)

    def test_unspread_transactions_when_peers_leave(self):
        self.log.info("What reconciliation hadn't spread is announced on losing the floor")
        self.settle_on_new_tip()
        node = self.nodes[SLOW_CUT]
        spokes = [(SLOW_CUT, 0), (SLOW_CUT, 1), (SLOW_CUT, 2)]
        self.link(spokes)
        self.wait_for_peers({SLOW_CUT: 3})
        self.assert_exclusive({SLOW_CUT: True})
        txid = self.wallet.send_self_transfer(from_node=node)["txid"]
        time.sleep(3)
        self.log.info("Bodies on the slow node after 3s: %s", self.info(node)["bodies"])
        assert not self.holds((0, 1, 2), txid)
        self.unlink(spokes[1:])
        self.wait_for_peers({SLOW_CUT: 1})
        self.assert_exclusive({SLOW_CUT: False})
        self.wait_until(lambda: self.holds((0,), txid), timeout=60)
        self.unlink(spokes[:1])
        self.wait_for_peers({0: 2, 1: 2, 2: 2})

    def test_leaf_behind_a_reconciling_node(self):
        self.log.info("A reconciling node announces to a peer with too few peers of its own")
        self.link(self.fourth)
        self.settle_on_new_tip()
        self.wait_for_peers({0: 3, 1: 3, 2: 3, 3: 3})
        # The mesh freezes something before the leaf joins. The leaf then abstains from
        # its polls, so only an ordinary announcement can reach it.
        first = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: self.holds(range(4), first) and all(
            self.info(self.nodes[i])["frozen"]["overlay_size"] >= 1 for i in range(4)),
            timeout=60)
        self.link([(SLOW_CUT, 3)])
        self.wait_for_peers({0: 3, 1: 3, 2: 3, 3: 4, SLOW_CUT: 1})
        # Each side's ssstate crosses after the host has counted its peers.
        time.sleep(1)
        before = self.fetched(self.nodes[SLOW_CUT])
        # Not the first's child, which the leaf doesn't hold.
        txid = self.wallet.send_self_transfer(
            from_node=self.nodes[0], utxo_to_spend=self.wallet.get_utxo(confirmed_only=True))["txid"]
        self.wait_until(lambda: self.holds(range(5), txid), timeout=60)
        assert_equal(self.fetched(self.nodes[SLOW_CUT]), before)
        self.unlink([(SLOW_CUT, 3)] + self.fourth)
        self.wait_for_peers({0: 2, 1: 2, 2: 2, 3: 0, SLOW_CUT: 0})

    def test_peer_in_download_is_not_counted(self):
        self.log.info("A peer in initial block download isn't one of the three")
        self.settle_on_new_tip()
        # Time runs ahead of the tip, so this node starts out believing it's behind.
        behind = 3
        self.restart_node(behind, COMMON_ARGS + [
            "-maxtipage=1000", f"-mocktime={int(time.time()) + 100000}"])
        assert self.nodes[behind].getblockchaininfo()["initialblockdownload"]
        pairs = [(behind, 0), (behind, 1), (behind, 2)]
        self.link(pairs)
        self.wait_until(lambda: all(
            p["bytesrecv_per_msg"].get("ssstate", 0) > 0
            for p in self.nodes[behind].getpeerinfo()), timeout=60)
        self.wait_for_peers({0: 2, 1: 2, 2: 2, behind: 0})
        self.assert_exclusive({0: False, 1: False, 2: False})
        txid = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: self.holds((0, 1, 2), txid), timeout=60)

        self.log.info("It joins once it has left the download")
        self.nodes[behind].setmocktime(0)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_blocks([self.nodes[i] for i in (0, 1, 2, behind)])
        assert not self.nodes[behind].getblockchaininfo()["initialblockdownload"]
        self.wait_for_peers({0: 3, 1: 3, 2: 3, behind: 3})
        self.assert_exclusive({0: True, 1: True, 2: True, behind: True})
        time.sleep(1)
        txid = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: all(
            txid in self.nodes[i].getrawmempool()
            and self.info(self.nodes[i])["frozen"]["overlay_size"] >= 1
            for i in (0, 1, 2, behind)), timeout=60)


if __name__ == '__main__':
    SnowstormFewPeersTest().main()
