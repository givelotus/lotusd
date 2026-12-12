#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Peers that don't answer polls are replaced; peers that answer, however, are not.

A node counts, for each outbound peer it polls, the windows of the core's
longest round, 16 s, that pass with a poll outstanding and no reply. Any reply
resets the count, and at -snowstormsilentpolllimit the peer is replaced. An
abstention is a reply, whatever its reason, including the one a node gives
while Snowstorm is off for its tip, as it is after a restart. A reply that
comes late, within the window, is a reply too.

Node 0 polls 36 test peers that abstain at once, one that abstains 3 s late,
and node 1, a Snowstorm node with no outbound peers of its own, so off for
every tip. Node 0 keeps them all, and keeps node 1 after it restarts. A test
peer that stops answering is replaced after about the limit times the window.
"""
import time

from test_framework.snowstorm import (
    ABSTAIN_BEHIND_EPOCH,
    ABSTAIN_RESOURCE_LIMITED,
    SAMPLE_SIZE,
    SnowstormMesh,
    SnowstormPeer,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

NODE = 0
OFF = 1
LIMIT = 2
#: The core's longest round, in seconds: a poll unanswered this long has timed out.
WINDOW = 16
LATE = 3


class SnowstormSilentPeersTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-snowstorm=1", "-snowstormidlepollms=100",
             f"-snowstormsilentpolllimit={LIMIT}"],
            ["-snowstorm=1"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def host(self):
        return self.info(self.nodes[NODE])["host"]

    def links_to_off(self):
        return OFF in self.outbound_to(self.nodes[NODE])

    def wait_for_polls(self, rounds):
        """Until every test peer has had `rounds` times the limit in polls more"""
        target = {id(p): p.polls + rounds * LIMIT for p in self.peers}
        # A peer that has gone gets no more polls; the caller says which went.
        self.wait_until(lambda: all(p.polls >= target[id(p)] or not p.is_connected
                                    for p in self.peers), timeout=120)

    def off_abstentions(self):
        """The abstentions node 1 has sent since it started"""
        return self.info(self.nodes[OFF])["diag"]["sent"]["abstain"]["frames"]

    def assert_all_kept(self):
        # Node 1 was polled, and abstained, more often than the limit allows silence.
        assert_greater_than(self.off_abstentions(), LIMIT)
        assert_equal(self.host()["silent_peers_replaced"], 0)
        assert_equal(self.host()["pollable_peers"], SAMPLE_SIZE + 1)
        assert self.links_to_off()
        assert all(p.is_connected for p in self.peers)

    def run_test(self):
        node = self.nodes[NODE]
        self.generate(node, 101, sync_fun=self.no_op)
        self.connect_nodes(NODE, OFF)
        self.sync_blocks()

        self.log.info("Node 0 polls 36 abstaining test peers, a late one, and node 1, which is off")
        reasons = [ABSTAIN_RESOURCE_LIMITED, ABSTAIN_BEHIND_EPOCH]
        self.peers = [
            self.add_outbound_snowstorm_peer(
                node, SnowstormPeer(abstain=reasons[i % len(reasons)]))
            for i in range(SAMPLE_SIZE - 1)
        ]
        self.peers.append(self.add_outbound_snowstorm_peer(
            node, SnowstormPeer(abstain=ABSTAIN_RESOURCE_LIMITED, delay=LATE)))
        self.wait_for_pollable([NODE], SAMPLE_SIZE + 1)
        self.generate(node, 1)
        self.wait_on_tip([NODE])
        self.wait_on_tip([OFF], on=False)
        assert_equal(self.host()["silent_poll_limit"], LIMIT)

        self.log.info("Abstentions are answers, and so are late ones: every peer stays")
        # The late peer has many polls outstanding at once, each answered in time.
        self.wait_for_polls(3)
        time.sleep(LATE + 1)
        self.assert_all_kept()

        self.log.info("Node 1 restarts, and stays while it is off")
        self.restart_node(OFF, extra_args=self.extra_args[OFF])
        self.connect_nodes(NODE, OFF)
        self.wait_for_pollable([NODE], SAMPLE_SIZE + 1)
        assert not self.info(self.nodes[OFF])["snowstorm_on"]
        self.wait_for_polls(3)
        self.assert_all_kept()

        self.log.info("A test peer that stops answering is replaced after about %d s",
                      LIMIT * WINDOW)
        quiet = self.peers[0]
        quiet.abstain = None
        stopped = time.time()
        quiet.wait_for_disconnect(timeout=LIMIT * WINDOW + 60)
        took = time.time() - stopped
        self.log.info("Replaced after %.1f s", took)
        assert_greater_than(took, (LIMIT - 1) * WINDOW)
        assert_equal(self.host()["silent_peers_replaced"], 1)
        self.peers = self.peers[1:]
        self.wait_for_polls(2)
        assert_equal(self.host()["silent_peers_replaced"], 1)
        assert_equal(self.host()["pollable_peers"], SAMPLE_SIZE)
        assert self.links_to_off()
        assert all(p.is_connected for p in self.peers)


if __name__ == '__main__':
    SnowstormSilentPeersTest().main()
