#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Only an answer to a poll keeps an outbound Snowstorm peer from being replaced.

A node replaces an outbound peer that leaves -snowstormsilentpolllimit polls in
a row unanswered. The node here has one sample of outbound test peers. All but
one answer each poll with an abstention that echoes the poll's header. The last
answers each poll with the same abstention under a poll ID the node never sent:
a well-formed reply, which is not penalized, and no answer to anything.

The node must replace that peer and keep the others.
"""
from test_framework.messages import (
    NODE_AVALANCHE,
    NODE_NETWORK,
    NODE_TXRELAY_SHORTIDS,
    msg_sendinvshort,
)
from test_framework.p2p import MESSAGEMAP, P2PInterface, p2p_lock
from test_framework.snowstorm import SAMPLE_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

TXRELAY_SNOWSTORM = 1 << 16
STATE_READY = 1
WIRE_VERSION = 3
KIND_POLL = 0
KIND_REPLY_ABSTAIN = 4
# What a node that is off for its tip answers.
ABSTAIN_RESOURCE_LIMITED = 2
# Version, kind, tip context, epoch, prefix root, then the poll ID.
HEADER_BYTES = 82
SILENT_POLL_LIMIT = 2
# A poll counts as unanswered once a round's longest time has passed.
REPLY_WINDOW_SECS = 16


class RawMessage:
    """A Snowstorm message as its bytes"""

    def __init__(self, data=b""):
        self.data = data

    def deserialize(self, f):
        self.data = f.read()

    def serialize(self):
        return self.data

    def __repr__(self):
        return f"{self.msgtype.decode()}({len(self.data)} bytes)"


class msg_snowstorm(RawMessage):
    msgtype = b"snowstorm"


class msg_ssstate(RawMessage):
    msgtype = b"ssstate"


MESSAGEMAP.update({m.msgtype: m for m in (msg_snowstorm, msg_ssstate)})


class SnowstormPeer(P2PInterface):
    def __init__(self, answers):
        super().__init__()
        self.answers = answers
        self.polls = 0

    def on_snowstorm(self, message):
        frame = message.data
        if len(frame) < HEADER_BYTES or frame[0] != WIRE_VERSION or frame[1] != KIND_POLL:
            return
        self.polls += 1
        header = bytearray(frame[:HEADER_BYTES])
        header[1] = KIND_REPLY_ABSTAIN
        if not self.answers:
            header[-1] ^= 0x80
        self.send_without_ping(msg_snowstorm(
            bytes(header) + bytes([ABSTAIN_RESOURCE_LIMITED])))

    def on_ssstate(self, message):
        pass


class SnowstormSilentPeerTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-snowstorm=1", "-snowstormidlepollms=100",
                            f"-snowstormsilentpolllimit={SILENT_POLL_LIMIT}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def host(self):
        return self.info(self.nodes[0])["host"]

    def run_test(self):
        node = self.nodes[0]
        # Past initial block download, so peers are counted.
        self.generate(node, 1)

        peers = []
        for i in range(SAMPLE_SIZE):
            peer = node.add_outbound_p2p_connection(
                SnowstormPeer(answers=i > 0), p2p_idx=i,
                # The connection type with room for a whole sample.
                connection_type="avalanche",
                services=NODE_NETWORK | NODE_AVALANCHE | NODE_TXRELAY_SHORTIDS)
            peer.send_without_ping(msg_sendinvshort(flags=TXRELAY_SNOWSTORM))
            peer.send_without_ping(msg_ssstate(bytes([STATE_READY])))
            peers.append(peer)
        stale, answering = peers[0], peers[1:]
        self.wait_for_pollable()

        self.log.info("The tip that turns Snowstorm on: every peer is polled")
        self.generate(node, 1)
        self.wait_on_tip()

        def polled(peer):
            with p2p_lock:
                return peer.polls

        self.wait_until(lambda: all(polled(p) > 0 for p in peers), timeout=60)
        assert_equal(self.host()["silent_peers_replaced"], 0)

        self.log.info("The peer answering under a poll ID never sent is replaced")
        try:
            self.wait_until(lambda: self.host()["silent_peers_replaced"] == 1,
                            timeout=(SILENT_POLL_LIMIT + 4) * REPLY_WINDOW_SECS)
        except AssertionError:
            self.log.info("After %d polls to it, host %s", polled(stale), self.host())
            raise
        stale.wait_for_disconnect()

        self.log.info("The peers that answered their polls are kept")
        host = self.host()
        assert_equal(host["silent_peers_replaced"], 1)
        assert_equal(host["peers"], len(answering))
        assert all(p.is_connected for p in answering)
        self.log.info("Polls received: %d by the replaced peer, %d to %d by the others",
                      polled(stale), min(map(polled, answering)),
                      max(map(polled, answering)))


if __name__ == "__main__":
    SnowstormSilentPeerTest().main()
