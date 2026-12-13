#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm is on for a tip with any outbound Snowstorm peer to poll.

A node decides as each tip arrives. With no outbound peer that negotiated
Snowstorm and has left initial block download, it is off for the tip: it opens
no rounds and relays transactions the ordinary way. With one or more, and a
network-size estimate that it and its peers cover, it is on, and a round polls
every one of them up to the sample size, 37 here, and samples 37 from more. Peers that connected to it don't count, since it polls only the
ones it chose. Gaining or losing peers within a tip doesn't turn it on or off
until the next one.

The peers here are test peers that offer the feature and answer nothing, so the
test watches the node's own state and the polls it sends. Node 1 doesn't run
Snowstorm, and connects to node 0 to watch its ordinary relay. Node 2 runs
Snowstorm and connects to node 0, so is not one it polls: its network-size
claims are what give node 0 an estimate (node 1 makes none, and the test peers
send none).
"""

from test_framework.snowstorm import SAMPLE_SIZE, STATE_EXCLUSIVE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODE = 0
WATCHER = 1
CLAIMER = 2


class SnowstormFewPeersTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # The watcher takes ordinary relay only: Snowstorm is on by default.
        # The silent test peers stay: replacing them is p2p_snowstorm_silent_peers.py.
        self.extra_args = [["-snowstorm=1", "-snowstormidlepollms=100",
                            "-snowstormsilentpolllimit=1000000"], ["-snowstorm=0"],
                           ["-snowstorm=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(WATCHER, NODE)
        self.connect_nodes(CLAIMER, NODE)

    def state(self):
        """On for the tip, pollable peers, and exclusive relay"""
        info = self.info(self.nodes[NODE])
        return (info["snowstorm_on"], info["host"]["pollable_peers"],
                info["host"]["exclusive_relay"])

    def polled_per_round(self):
        return self.info(self.nodes[NODE])["host"]["polled_per_round"]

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

        self.log.info("With no outbound Snowstorm peer, a tip is off")
        self.new_tip()
        assert_equal(self.state(), (False, 0, False))
        assert_equal(self.polled_per_round(), 0)
        self.assert_ordinary_relay()

        self.log.info("A first one within the tip changes nothing until the next one")
        self.add_outbound(1)
        self.wait_until(lambda: self.state()[1] == 1)
        assert_equal(self.state(), (False, 1, False))
        self.assert_ordinary_relay()
        assert_equal(self.polls(), 0)

        self.log.info("A later tip is on: the node polls its one peer, and relays exclusively")
        # Below the sample size the node opens rounds only for a tip whose
        # network-size estimate it and its peer cover. The estimate counts the
        # node and node 2, once blocks that arrived with node 2's claims are
        # settled; a tip before that is still off.
        self.mine_until_on([NODE])
        assert_equal(self.state(), (True, 1, True))
        assert 0 < self.info(node)["host"]["network_size_at_tip"] <= 3
        assert_equal(self.polled_per_round(), 1)
        self.wait_until(lambda: self.polls() >= 3)
        # A peer that doesn't reconcile is still announced to.
        self.assert_ordinary_relay()

        self.log.info("Below the sample size each round polls every peer")
        self.add_outbound(SAMPLE_SIZE - 2)
        self.wait_until(lambda: self.state()[1] == SAMPLE_SIZE - 1)
        assert_equal(self.polled_per_round(), SAMPLE_SIZE - 1)
        before = [peer.polls for peer in self.peers]
        self.wait_until(lambda: all(peer.polls >= b + 2 for peer, b in zip(self.peers, before)))
        assert_equal(self.info(node)["core"]["round_k"], SAMPLE_SIZE - 1)

        self.log.info("From the sample size up it samples that many, as before")
        self.add_outbound(2)
        self.wait_until(lambda: self.state()[1] == SAMPLE_SIZE + 1)
        assert_equal(self.polled_per_round(), SAMPLE_SIZE)
        self.wait_until(lambda: self.info(node)["core"]["round_k"] == SAMPLE_SIZE)

        self.log.info("Losing every one within the tip keeps it on, with no new rounds")
        self.drop(len(self.peers))
        self.wait_until(lambda: self.state()[1] == 0)
        # On for the tip, but with rounds paused relay is ordinary at once.
        assert_equal(self.state(), (True, 0, False))
        assert not self.info(node)["host"]["rounds_may_open"]
        assert_equal(self.polled_per_round(), 0)
        self.wait_until(lambda: not self.info(node)["core"]["round_open"])
        self.assert_ordinary_relay()

        self.log.info("The next tip is off")
        self.new_tip()
        assert_equal(self.state(), (False, 0, False))

        self.log.info("A peer still in initial block download isn't counted")
        self.add_outbound(1, state=STATE_EXCLUSIVE)
        self.new_tip()
        assert_equal(self.state(), (False, 0, False))

        self.log.info("Peers that connected to the node don't count")
        self.drop(len(self.peers))
        # (Node 2 stays: it connected to the node, so it is one of these.)
        self.wait_until(lambda: self.info(node)["host"]["peers"] == 1)
        for _ in range(SAMPLE_SIZE):
            self.peers.append(self.add_inbound_snowstorm_peer(node))
        self.wait_until(lambda: self.info(node)["host"]["peers"] == SAMPLE_SIZE + 1)
        self.new_tip()
        assert_equal(self.state(), (False, 0, False))
        self.assert_ordinary_relay()
        assert_equal(self.polls(), 0)


if __name__ == '__main__':
    SnowstormFewPeersTest().main()
