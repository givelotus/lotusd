#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Transactions reach every node through Snowstorm reconciliation alone.

Ordinary transaction relay is turned off, so the only way a transaction can
leave the node that admitted it is the Snowstorm core: a poll finds the
difference, the host fetches and validates the body, and the core freezes the
batch once the nodes agree. The test asserts each step on the 38 regtest nodes
it takes to turn Snowstorm on, and that no ordinary transaction message crossed
the network. Merklix live sync is enabled, but two nodes with Snowstorm on don't
run it between them, so no summary crosses either.
"""
import http.client
import re
import time

from test_framework.snowstorm import MESH_ARGS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, rpc_port
from test_framework.wallet import MiniWallet

SNOWSTORM_ARGS = MESH_ARGS + [
    "-snowstorm=1",
    # Silence every other way a transaction can move.
    "-txreconfull=0",
    # Live sync would run, if Snowstorm didn't stop it.
    "-txreconinterval=100",
    "-txreconwindow=30",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-testdisablehighbandwidthshorttx=1",
    "-snowstormidlepollms=100",
    "-metrics",
]


class SnowstormReconciliationTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = MESH_SIZE
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM_ARGS] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()
        # A link each way to every other node.
        self.links = 2 * (self.num_nodes - 1)

    def ordinary_tx_bytes(self, node):
        total = 0
        for peer in node.getpeerinfo():
            for key in ("tx", "shorttx", "invshort", "getshorttx"):
                total += peer["bytesrecv_per_msg"].get(key, 0)
        return total

    def metrics(self, node):
        """{stat: value} from the node's Prometheus endpoint"""
        conn = http.client.HTTPConnection("127.0.0.1", rpc_port(node.index), timeout=30)
        conn.request("GET", "/metrics")
        body = conn.getresponse().read().decode()
        conn.close()
        out = {}
        for line in body.splitlines():
            m = re.match(r'^fullnode_snowstorm\{[^}]*stat="(\w+)"[^}]*\} (\S+)$', line)
            if m:
                out[m.group(1)] = float(m.group(2))
        return out

    def report(self, label):
        for i, n in enumerate(self.nodes):
            info = self.info(n)
            self.log.info(
                "%s node%d: mempool=%d bodies=%s frozen=%s epoch=%d idle=%s "
                "root_run=%d fetches=%s error=%s",
                label, i, n.getmempoolinfo()["size"], info["bodies"],
                info["frozen"], info["epoch"], info["idle"],
                info["root_run_length"], info["fetches"]["registered"],
                info["last_error"])

    def run_test(self):
        self.log.info("Without a peer population the host idles")
        node0 = self.nodes[0]
        assert_equal(self.info(node0)["enabled"], True)

        self.log.info("Mine a spendable chain, and leave initial block download")
        wallet = MiniWallet(node0)
        self.generate(wallet, 110)
        self.sync_blocks()
        for n in self.nodes:
            self.wait_until(lambda: self.info(n)["height"] == n.getblockcount())
        # Neither side of a link counts the other until both have left it, and
        # Snowstorm is on from the next tip.
        self.turn_snowstorm_on()
        for n in self.nodes:
            assert_equal(self.info(n)["host"]["peers"], self.links)

        self.log.info("Each template built with nothing frozen counts as having no overlay")
        assert self.info(node0)["template"]["no_overlay"] > 110
        for n in self.nodes:
            assert_equal(self.info(n)["template"]["frozen"], 0)
        for n in self.nodes[1:]:
            assert_equal(self.info(n)["template"]["no_overlay"], 0)

        self.log.info("Admit transactions over RPC on one node")
        txids = []
        for _ in range(8):
            txids.append(wallet.send_self_transfer(from_node=node0)["txid"])
        start = time.time()
        assert_equal(sorted(node0.getrawmempool()), sorted(txids))

        self.log.info("Bodies reach every other node through Snowstorm")
        def everyone_has_them():
            return all(set(txids) <= set(n.getrawmempool()) for n in self.nodes)
        try:
            self.wait_until(everyone_has_them, timeout=60)
        finally:
            self.report("after-spread")
        spread_seconds = time.time() - start
        self.log.info("Every mempool holds all %d after %.2fs", len(txids), spread_seconds)
        for n in self.nodes:
            assert_equal(self.ordinary_tx_bytes(n), 0)
            for peer in n.getpeerinfo():
                assert peer["bytesrecv_per_msg"].get("snowstorm", 0) > 0
        for n in self.nodes[1:]:
            assert sum(p["bytesrecv_per_msg"].get("ssbody", 0)
                       for p in n.getpeerinfo()) > 0
            fetches = self.info(n)["fetches"]
            assert fetches["registered"] > 0
            assert fetches["admitted"] + fetches["refused"] + fetches["not_found"] > 0

        self.log.info("The nodes freeze the same set")
        def everyone_froze():
            return all(self.info(n)["frozen"]["overlay_size"] == len(txids)
                       for n in self.nodes)
        try:
            self.wait_until(everyone_froze, timeout=120)
        finally:
            self.report("after-freeze")
        freeze_seconds = time.time() - start
        roots = {self.info(n)["frozen"]["overlay_root"] for n in self.nodes}
        assert_equal(len(roots), 1)
        self.log.info("All nodes froze root %s after %.2fs", roots.pop(), freeze_seconds)

        self.log.info("Every token got exactly one outcome")
        def tokens_settled():
            return all(
                self.info(n)["fetches"]["live"] == 0
                and self.info(n)["fetches"]["registered"]
                == self.info(n)["fetches"]["completed"]
                for n in self.nodes)
        self.wait_until(tokens_settled, timeout=60)
        for n in self.nodes:
            info = self.info(n)
            assert_equal(info["host"]["journal_overflows"], 0)
            assert_equal(info["host"]["ghost_removals"], 0)
            assert_equal(info["host"]["shadow_size"], len(txids))
            assert_equal(self.ordinary_tx_bytes(n), 0)

        self.log.info("No live sync summary crossed between them")
        for n in self.nodes:
            for peer in n.getpeerinfo():
                assert "merklixsync" not in peer["bytesrecv_per_msg"]
                assert "merklixsync" not in peer["bytessent_per_msg"]

        self.log.info("The host's figures are served as metrics")
        for n in self.nodes:
            values = self.metrics(n)
            info = self.info(n)
            assert_equal(values["frozen_overlay_size"], len(txids))
            assert_equal(values["host_peers"], self.links)
            assert_equal(values["fetches_live"], 0)
            assert_equal(values["fetches_registered"],
                         info["fetches"]["registered"])


if __name__ == "__main__":
    SnowstormReconciliationTest().main()
