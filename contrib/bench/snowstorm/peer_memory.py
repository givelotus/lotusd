#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node's memory per peer, up to Snowstorm's 500 connections.

Starts one regtest node and connects test peers to it in steps: first outbound
ones, which the node polls, up to --outbound, then inbound ones up to --inbound.
The peers offer Snowstorm and answer nothing, and the node keeps them however
many polls they leave unanswered. After each step a block starts a new tip, so
Snowstorm is on once the node has 37 outbound peers, and the node's resident
memory is sampled after --settle seconds. --txs puts that many transactions in
the mempool first, so polls carry a set.

--mode=ordinary runs the same steps with -snowstorm=0, as a baseline: the
difference per peer is what Snowstorm adds to a connection.

From the source tree:

    MallocNanoZone=0 contrib/bench/snowstorm/peer_memory.py \\
        --configfile=<build>/test/config.ini --tmpdir=<scratch> \\
        --mode=snowstorm --txs=1000 --json=<result.json>
"""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "test", "functional"))

from test_framework.snowstorm import SnowstormMesh, SnowstormPeer  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.wallet import MiniWallet  # noqa: E402

COMMON = [
    "-avalanche=0",
    "-maxmempool=300",
    "-debug=0",
    "-checkmempool=0",
    "-persistmempool=0",
]
SNOWSTORM = COMMON + [
    "-snowstorm=1",
    "-snowstormidlepollms=100",
    "-snowstormsilentpolllimit=1000000000",
]
ORDINARY = COMMON + ["-snowstorm=0", "-maxconnections=500"]


class PeerMemory(SnowstormMesh, BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--mode", choices=("snowstorm", "ordinary"),
                            default="snowstorm")
        parser.add_argument("--outbound", type=int, default=250)
        parser.add_argument("--inbound", type=int, default=250)
        parser.add_argument("--step", type=int, default=50)
        parser.add_argument("--txs", type=int, default=0)
        parser.add_argument("--settle", type=float, default=10)
        parser.add_argument("--json", default="")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM if self.options.mode == "snowstorm" else ORDINARY]

    def rss_kib(self):
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.nodes[0].process.pid)],
                             capture_output=True, text=True).stdout
        return int(out.strip())

    def sample(self, outbound, inbound):
        node = self.nodes[0]
        self.generate(node, 1, sync_fun=self.no_op)
        time.sleep(self.options.settle)
        peers = node.getpeerinfo()
        row = {
            "outbound": sum(not p["inbound"] for p in peers),
            "inbound": sum(p["inbound"] for p in peers),
            "asked_outbound": outbound,
            "asked_inbound": inbound,
            "rss_kib": self.rss_kib(),
        }
        if self.options.mode == "snowstorm":
            info = node.getsnowstorminfo()
            row["snowstorm_on"] = info["snowstorm_on"]
            row["pollable_peers"] = info["host"]["pollable_peers"]
        self.log.info("%s", row)
        self.rows.append(row)

    def add(self, count, outbound):
        node = self.nodes[0]
        for _ in range(count):
            if outbound:
                self.add_outbound_snowstorm_peer(node)
            else:
                self.add_inbound_snowstorm_peer(node, SnowstormPeer())

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 110 + self.options.txs // 100 + 1, sync_fun=self.no_op)
        if self.options.txs:
            fans = []
            for _ in range(self.options.txs // 100 + 1):
                fans.append(wallet.send_self_transfer_multi(
                    from_node=node, utxos_to_spend=[wallet.get_utxo()], num_outputs=100))
            self.generate(node, 1, sync_fun=self.no_op)
            wallet.rescan_utxos()
            for _ in range(self.options.txs):
                wallet.send_self_transfer(from_node=node, confirmed_only=True)
        self.rows = []
        self.sample(0, 0)
        outbound = inbound = 0
        while outbound < self.options.outbound:
            step = min(self.options.step, self.options.outbound - outbound)
            self.add(step, outbound=True)
            outbound += step
            self.sample(outbound, inbound)
        while inbound < self.options.inbound:
            step = min(self.options.step, self.options.inbound - inbound)
            try:
                self.add(step, outbound=False)
            except AssertionError:
                # The node refused one, so this is as far as it takes inbound.
                inbound += step
                self.sample(outbound, inbound)
                break
            inbound += step
            self.sample(outbound, inbound)
        base, last = self.rows[0], self.rows[-1]
        links = last["outbound"] + last["inbound"]
        per_peer = (last["rss_kib"] - base["rss_kib"]) / max(1, links)
        self.log.info("%s: %d links, %.0f KiB more, %.1f KiB a peer", self.options.mode,
                      links, last["rss_kib"] - base["rss_kib"], per_peer)
        if self.options.json:
            with open(self.options.json, "w") as f:
                json.dump({"mode": self.options.mode, "txs": self.options.txs,
                           "rows": self.rows, "kib_per_peer": per_peer}, f, indent=1)
        self.nodes[0].disconnect_p2ps()


if __name__ == "__main__":
    PeerMemory().main()
