#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm is on for a tip only with 37 outbound Snowstorm peers.

A node decides as each tip arrives. With fewer than 37 outbound peers that
negotiated Snowstorm and have left initial block download, it is off for the
tip: it opens no rounds and relays transactions the ordinary way. With 37 it is
on. Peers that connected to it don't count, since it polls only the ones it
chose. Gaining or losing peers within a tip changes nothing until the next one.

The peers here are test peers that offer the feature and answer nothing, so the
test watches the node's own state and the polls it sends. Node 1 doesn't run
Snowstorm, and connects to node 0 to watch its ordinary relay.
"""

from test_framework.snowstorm import SAMPLE_SIZE, STATE_EXCLUSIVE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODE = 0
WATCHER = 1


class SnowstormFewPeersTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # The watcher takes ordinary relay only: Snowstorm is on by default.
        self.extra_args = [["-snowstorm=1", "-snowstormidlepollms=100"], ["-snowstorm=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(WATCHER, NODE)

    def state(self):
        """On for the tip, pollable peers, and exclusive relay"""
        info = self.info(self.nodes[NODE])
        return (info["snowstorm_on"], info["host"]["pollable_peers"],
                info["host"]["exclusive_relay"])

    def new_tip(self):
        tip = self.generate(self.nodes[NODE], 1)[0]
        self.wait_until(lambda: self.info(self.nodes[NODE])["tip"] == tip)

    def polls(self):
        return sum(peer.polls for peer in self.peers)

    def add_outbound(self, count, **offer):
        for _ in range(count):
            self.peers.append(self.add_outbound_snowstorm_peer(self.nodes[NODE], **offer))

    def drop(self, count):
        for _ in range(count):
            peer = self.peers.pop()
            peer.peer_disconnect()
            peer.wait_for_disconnect()

    def assert_ordinary_relay(self):
        """A transaction from the node reaches the watcher, and nothing freezes"""
        txid = self.wallet.send_self_transfer(from_node=self.nodes[NODE])["txid"]
        self.wait_until(lambda: txid in self.nodes[WATCHER].getrawmempool())
        assert_equal(self.info(self.nodes[NODE])["frozen"]["overlay_size"], 0)

    def run_test(self):
        node = self.nodes[NODE]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 110)
        self.peers = []

        self.log.info("With 36 outbound Snowstorm peers, a tip is off")
        self.add_outbound(SAMPLE_SIZE - 1)
        self.wait_until(lambda: self.state()[1] == SAMPLE_SIZE - 1)
        self.new_tip()
        assert_equal(self.state(), (False, SAMPLE_SIZE - 1, False))
        self.assert_ordinary_relay()
        assert_equal(self.polls(), 0)

        self.log.info("A 37th within the tip changes nothing until the next one")
        self.add_outbound(1)
        self.wait_until(lambda: self.state()[1] == SAMPLE_SIZE)
        assert_equal(self.state(), (False, SAMPLE_SIZE, False))
        self.assert_ordinary_relay()
        assert_equal(self.polls(), 0)

        self.log.info("The next tip is on: the node polls, and relays exclusively")
        self.new_tip()
        assert_equal(self.state(), (True, SAMPLE_SIZE, True))
        self.wait_until(lambda: self.polls() >= SAMPLE_SIZE)
        # A peer that doesn't reconcile is still announced to.
        self.assert_ordinary_relay()

        self.log.info("Losing one within the tip keeps it on, with no new rounds")
        self.drop(1)
        self.wait_until(lambda: self.state()[1] == SAMPLE_SIZE - 1)
        assert_equal(self.state(), (True, SAMPLE_SIZE - 1, True))
        self.wait_until(lambda: not self.info(node)["core"]["round_open"])
        polls = self.polls()
        self.assert_ordinary_relay()
        assert_equal(self.polls(), polls)

        self.log.info("The next tip is off")
        self.new_tip()
        assert_equal(self.state(), (False, SAMPLE_SIZE - 1, False))

        self.log.info("A peer still in initial block download isn't counted")
        self.add_outbound(1, state=STATE_EXCLUSIVE)
        self.new_tip()
        assert_equal(self.state(), (False, SAMPLE_SIZE - 1, False))

        self.log.info("Peers that connected to the node don't count")
        self.drop(len(self.peers))
        self.wait_until(lambda: self.info(node)["host"]["peers"] == 0)
        for _ in range(SAMPLE_SIZE):
            self.peers.append(self.add_inbound_snowstorm_peer(node))
        self.wait_until(lambda: self.info(node)["host"]["peers"] == SAMPLE_SIZE)
        self.new_tip()
        assert_equal(self.state(), (False, 0, False))
        self.assert_ordinary_relay()
        assert_equal(self.polls(), 0)


if __name__ == '__main__':
    SnowstormFewPeersTest().main()
