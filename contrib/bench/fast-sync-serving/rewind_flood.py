#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a peer cycling fast-sync targets costs the node that serves it.

A node answers getutxoshard for a block below its tip from the nearest
block above it whose state it holds, undoing up to 50 blocks under cs_main
to get there. It keeps 256 derived states. A peer that walks down the chain
50 blocks at a time, over more than 256 blocks, and starts again at the top
finds the states of its last walk forgotten: every request makes the node
undo 50 blocks.

This sends such requests at the 512 a second the per-peer limit admits,
and the same number for the tip (no block undone) for comparison. It logs
how many were answered, how long the node took to get through them, and
how long another peer waited for a pong meanwhile.

    ninja -C <build> all link-functional-test_runner.py
    contrib/bench/fast-sync-serving/rewind_flood.py \
        --configfile=<build>/test/config.ini --outputs=200

--outputs is how many coins each block the node undoes created (0: only
its coinbase).
"""

import os
import statistics
import sys
import time

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../test/functional"),
)

from p2p_v2_fast_sync_and_reverse_peel import (  # noqa: E402
    V2_OP_TRUE_ADDRESS,
    block_hash_to_v2_id,
    build_v2_op_true_tx,
)
from test_framework.currency import RpcCurrency  # noqa: E402
from test_framework.messages import msg_getutxoshard, msg_ping  # noqa: E402
from test_framework.p2p import P2PInterface, p2p_lock  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402

STRIDE = 50
TARGETS = 11
RATE = 512
SECONDS = 5
LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.shards = 0
        self.pongs = {}

    def on_utxoshard(self, message):
        self.shards += 1

    def on_pong(self, message):
        self.pongs[message.nonce] = time.monotonic()
        super().on_pong(message)


class ServingRewindTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH]
        self.rpc_timeout = 600

    def add_options(self, parser):
        parser.add_argument("--outputs", type=int, default=0)

    def flood(self, node, label, targets):
        flood = node.add_p2p_connection(Peer())
        other = node.add_p2p_connection(Peer())
        pings = {}
        sent = 0
        start = time.monotonic()
        for tick in range(SECONDS * 10):
            for _ in range(RATE // 10):
                flood.send_without_ping(
                    msg_getutxoshard(targets[sent % len(targets)], 8, sent % 256)
                )
                sent += 1
            nonce = 1_000_000 + tick
            pings[nonce] = time.monotonic()
            other.send_without_ping(msg_ping(nonce))
            time.sleep(max(0, start + (tick + 1) / 10 - time.monotonic()))
        flood.sync_with_ping(timeout=600)
        drained = time.monotonic() - start
        other.sync_with_ping(timeout=600)
        with p2p_lock:
            answered = flood.shards
            waits = [other.pongs[n] - t for n, t in pings.items() if n in other.pongs]
        self.log.info(
            f"{label}: sent {sent} in {SECONDS}s, answered {answered}, "
            f"node done after {drained:.2f}s, other peer's pong: "
            f"median {statistics.median(waits) * 1000:.1f} ms, "
            f"max {max(waits) * 1000:.1f} ms"
        )
        flood.peer_disconnect()
        other.peer_disconnect()
        return answered, drained, max(waits)

    def run_test(self):
        node = self.nodes[0]
        for _ in range(7):
            self.generatetoaddress(node, 100, V2_OP_TRUE_ADDRESS)
        if self.options.outputs:
            # The blocks the node will undo each create this many coins.
            currency = RpcCurrency.from_node(node)
            for h in range(1, STRIDE * TARGETS + 11):
                coinbase = node.getblock(node.getblockhash(h), 2)["tx"][0]
                value = currency.to_atoms(coinbase["vout"][0]["value"])
                n = self.options.outputs
                tx = build_v2_op_true_tx(
                    int(coinbase["txid"], 16), 0, [value * 9 // (10 * n)] * n
                )
                node.sendrawtransaction(tx.serialize().hex(), 0)
                self.generatetoaddress(node, 1, V2_OP_TRUE_ADDRESS)
        # Written out and read back, the node holds the tip's state alone.
        self.restart_node(0, extra_args=LAUNCH)
        node = self.nodes[0]
        height = node.getblockcount()
        tip = block_hash_to_v2_id(node.getbestblockhash())
        cycle = [
            block_hash_to_v2_id(node.getblockhash(height - STRIDE * k))
            for k in range(1, TARGETS + 1)
        ]
        self.flood(node, "tip only", [tip])
        self.flood(node, "cycling targets", cycle)


if __name__ == "__main__":
    ServingRewindTest().main()
