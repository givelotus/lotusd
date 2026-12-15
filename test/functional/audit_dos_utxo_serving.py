#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Repeated fast-sync requests do not make the node rebuild its answer.

A getutxoroots or getblockundo request is 32 bytes, and its answer costs
the node work in proportion to its coin set. Any peer may send them, so the
node builds the answer for a block once and serves the copy it kept to
every later request for that block, and a peer that sends more requests in
a second than the node serves is not answered for the rest.

A request for a block below the tip can make the node undo up to 50 blocks
to reach that block's state. Each block undone counts against the peer's
rate as a request does.

A peer sends 40 getutxoroots for the tip and 40 getblockundo for an older
block: all are answered, each answer is built once, and another peer's ping
is answered meanwhile. Then a peer sends 2,000 getutxoroots at once and is
not answered for all of them.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, block_hash_to_v2_id
from test_framework.messages import (
    msg_getblockundo,
    msg_getutxoroots,
    msg_getutxoshard,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

BURST = 40
FLOOD = 2000
REWINDS = 100
LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.roots = 0
        self.undos = 0
        self.shards = 0

    def on_utxoroots(self, message):
        self.roots += 1

    def on_blockundo(self, message):
        self.undos += 1

    def on_utxoshard(self, message):
        self.shards += 1


class UtxoServingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH]

    def count_log(self, needle):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as f:
            return sum(needle in line for line in f)

    def run_test(self):
        node = self.nodes[0]
        self.generatetoaddress(node, 120, V2_OP_TRUE_ADDRESS)
        tip = node.getbestblockhash()
        old = node.getblockhash(node.getblockcount() - 3)
        peer = node.add_p2p_connection(Peer())
        other = node.add_p2p_connection(Peer())

        self.log.info(f"{BURST} getutxoroots and {BURST} getblockundo from one peer")
        for _ in range(BURST):
            peer.send_without_ping(msg_getutxoroots(block_hash_to_v2_id(tip)))
        for _ in range(BURST):
            peer.send_without_ping(msg_getblockundo(block_hash_to_v2_id(old)))
        other.sync_with_ping()
        peer.sync_with_ping()
        with p2p_lock:
            assert_equal((peer.roots, peer.undos), (BURST, BURST))
        assert_equal(self.count_log(f"built utxoroots for block {tip}"), 1)
        assert_equal(self.count_log(f"built blockundo for block {old}"), 1)

        self.log.info(f"{FLOOD} getutxoroots at once are not all answered")
        flood = node.add_p2p_connection(Peer())
        for _ in range(FLOOD):
            flood.send_without_ping(msg_getutxoroots(block_hash_to_v2_id(tip)))
        flood.sync_with_ping(timeout=120)
        with p2p_lock:
            answered = flood.roots
        self.log.info(f"{answered} of {FLOOD} answered")
        assert 0 < answered < FLOOD
        assert flood.is_connected
        assert_equal(self.count_log(f"built utxoroots for block {tip}"), 1)

        self.log.info("Multi-peer attribution: honest peer is unaffected by flood peer")
        honest = node.add_p2p_connection(Peer())
        for _ in range(BURST):
            honest.send_without_ping(msg_getutxoroots(block_hash_to_v2_id(tip)))
            honest.send_without_ping(msg_getblockundo(block_hash_to_v2_id(old)))
        honest.sync_with_ping()
        with p2p_lock:
            assert_equal((honest.roots, honest.undos), (BURST, BURST))
        assert honest.is_connected

        self.log.info("Depth-2016 post-flush integration: cold deep getblockundo does not stall")
        # Mine past the 2,016-block retention horizon and restart to force a
        # full flush and cold in-memory state cache.
        self.generatetoaddress(node, 2020, V2_OP_TRUE_ADDRESS)
        self.restart_node(0, extra_args=LAUNCH)
        node = self.nodes[0]
        tip_height = node.getblockcount()
        assert tip_height >= 2020
        tip_after = node.getblockhash(tip_height)
        near_hash = node.getblockhash(tip_height - 3)
        depth_2016_hash = node.getblockhash(tip_height - 2016)
        beyond_retention_hash = node.getblockhash(tip_height - 2017)

        post_flush = node.add_p2p_connection(Peer())
        post_flush.send_without_ping(
            msg_getblockundo(block_hash_to_v2_id(depth_2016_hash)))
        post_flush.send_without_ping(
            msg_getblockundo(block_hash_to_v2_id(beyond_retention_hash)))
        post_flush.send_without_ping(
            msg_getutxoroots(block_hash_to_v2_id(tip_after)))
        post_flush.send_without_ping(
            msg_getblockundo(block_hash_to_v2_id(near_hash)))
        post_flush.sync_with_ping(timeout=60)
        with p2p_lock:
            # Cold depth-2016 and depth-2017 requests are outside the bounded
            # reverse-reconstruction window and are safely unanswered; tip
            # roots and near-tip undo are served cleanly.
            assert_equal(post_flush.roots, 1)
            assert_equal(post_flush.undos, 1)
        assert post_flush.is_connected

        self.log.info("Blocks undone for a peer count against its request rate")
        # The node holds the tip's state alone. It answers for a block
        # below from the nearest state above, undoing up to 50 blocks, and
        # keeps 256 derived states: a peer walking down 50 blocks at a time
        # over 550 blocks and starting again has 50 undone by every request.
        # Each block undone counts as a request against the 512 a second.
        cycle = [
            block_hash_to_v2_id(node.getblockhash(tip_height - 50 * k))
            for k in range(1, 12)
        ]
        walker = node.add_p2p_connection(Peer())
        for i in range(REWINDS):
            walker.send_without_ping(msg_getutxoshard(cycle[i % len(cycle)], 8, i))
        walker.sync_with_ping(timeout=120)
        with p2p_lock:
            answered = walker.shards
        self.log.info(f"{answered} of {REWINDS} answered")
        # Ten in a one-second window, and one more as the window fills. The
        # requests may straddle two windows.
        assert 0 < answered <= 22, answered
        assert walker.is_connected


if __name__ == "__main__":
    UtxoServingTest().main()
