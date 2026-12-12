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

A peer sends 40 getutxoroots for the tip and 40 getblockundo for an older
block: all are answered, each answer is built once, and another peer's ping
is answered meanwhile. Then a peer sends 2,000 getutxoroots at once and is
not answered for all of them.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, block_hash_to_v2_id
from test_framework.messages import msg_getblockundo, msg_getutxoroots
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

BURST = 40
FLOOD = 2000
LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.roots = 0
        self.undos = 0

    def on_utxoroots(self, message):
        self.roots += 1

    def on_blockundo(self, message):
        self.undos += 1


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


if __name__ == "__main__":
    UtxoServingTest().main()
