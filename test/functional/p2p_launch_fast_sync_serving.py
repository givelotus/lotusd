#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Repeated fast-sync requests do not make a node rebuild the same answer.

Answering getutxoroots or getblockundo reads the whole coin set of the
block asked about. A launch-rule node builds each answer once: a peer asking
for the same block again gets the same bytes without the work, and requests
beyond the per-peer rate limit are dropped.
"""

from test_framework.messages import msg_getblockundo, msg_getutxoroots
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7

REPEATS = 20
BURST = 1500


class Asker(P2PInterface):
    def __init__(self):
        super().__init__()
        self.roots = []
        self.undos = []

    def on_utxoroots(self, message):
        self.roots.append(message.raw_payload)

    def on_blockundo(self, message):
        self.undos.append(message.raw_payload)


class LaunchFastSyncServingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
            ]
        ]

    def built(self, what):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return sum(f"built {what} for block" in line for line in log)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWalletV7(node)
        self.generate(wallet, 120)
        wallet.send_self_transfer(from_node=node)
        tip = self.generate(wallet, 1)[0]
        block_id = bytes.fromhex(tip)[::-1]
        peer = node.add_p2p_connection(Asker())
        other = node.add_p2p_connection(Asker())

        self.log.info("The same answer is built once, whoever asks")
        for asker in [peer] * REPEATS + [other]:
            asker.send_without_ping(msg_getutxoroots(block_id))
            asker.send_without_ping(msg_getblockundo(block_id))
        peer.sync_with_ping()
        other.sync_with_ping()
        with p2p_lock:
            assert_equal(len(peer.roots), REPEATS)
            assert_equal(len(peer.undos), REPEATS)
            assert_equal(len(set(peer.roots + other.roots)), 1)
            assert_equal(len(set(peer.undos + other.undos)), 1)
        assert_equal(self.built("utxoroots"), 1)
        assert_equal(self.built("blockundo"), 1)

        self.log.info("Requests beyond the per-peer rate limit are dropped")
        for _ in range(BURST):
            peer.send_without_ping(msg_getutxoroots(block_id))
        peer.sync_with_ping(timeout=120)
        with p2p_lock:
            assert len(peer.roots) - REPEATS < BURST, len(peer.roots)
        other.sync_with_ping()


if __name__ == "__main__":
    LaunchFastSyncServingTest().main()
