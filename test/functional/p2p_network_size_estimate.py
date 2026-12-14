#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The estimated network size (netsize claims, getnetworkinfo).

Eight nodes in a line, so that claims must be relayed, not only heard
directly. After enough blocks every node agrees on each settled block's
smallest id, and every node's estimate is within a factor of 8.

The tolerance: with 8 nodes the estimate is the median over 61 settled
blocks of the per-block minimum; its spread is about 1.44 / sqrt(61), 18%.
Twelve runs gave 6.3 to 12.3 (geometric mean 8.6, spread 18% on the log
scale), and 2.7 to 3.0 claims sent per node per block. A factor of 2
either way is about 3.8 standard deviations.

Also: a restarted node keeps its key, and has no estimate until 16 blocks
that arrived since it started are settled, never one from its own claims;
a peer sending a claim with a bad proof is disconnected, even one that
would improve nothing, until it has sent a valid claim; one sending a valid
claim that improves nothing is not; a peer that does not advertise
NODE_NETWORK_SIZE is never sent a claim, and its claims are ignored unchecked.
"""

import random
import time

from test_framework import netsize
from test_framework.messages import NODE_NETWORK_SIZE, msg_netsize
from test_framework.metrics import m, scrape
from test_framework.p2p import P2P_SERVICES, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

WINDOW_BLOCKS = 64
SETTLED_DEPTH = 3
MIN_ESTIMATE_BLOCKS = 16
FACTOR = 2


class ClaimCollector(P2PInterface):
    def __init__(self):
        super().__init__()
        self.claims = []

    def on_netsize(self, message):
        self.claims.append(message)


class NetworkSizeEstimateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 8
        self.setup_clean_chain = True
        self.extra_args = [["-metrics"]] + [[] for _ in range(self.num_nodes - 1)]

    def scrape(self):
        time.sleep(1.05)  # past the rendering cache
        return scrape(self.nodes[0])

    def settled_minima(self, node, seen_at_tip=False):
        info = node.getnetworksizeinfo()
        tip = info["blocks"][0]["height"]
        return {
            b["hash"]: b["min_id"]
            for b in info["blocks"]
            if "min_id" in b and tip - b["height"] >= SETTLED_DEPTH
            and (b["seen_at_tip"] or not seen_at_tip)
        }

    def wait_for_agreement(self, seen_at_tip=False):
        """Every node has the same minimum for each settled block (with
        `seen_at_tip`: of the blocks every node saw arrive at its tip)"""
        def agree():
            minima = [self.settled_minima(n, seen_at_tip) for n in self.nodes]
            common = set.intersection(*(set(m) for m in minima))
            return all({h: m[h] for h in common} == {h: minima[0][h] for h in common}
                       for m in minima)

        self.wait_until(agree)

    def run_test(self):
        nodes = self.nodes

        self.log.info("Too few blocks: no estimate, not zero")
        self.generate(nodes[0], 5)
        info = nodes[0].getnetworkinfo()
        assert info["estimated_network_size"] is None
        assert_greater_than(MIN_ESTIMATE_BLOCKS, info["estimated_network_size_blocks"])
        metrics = self.scrape()
        assert not metrics.has(m("estimated_network_size"))
        assert_equal(
            metrics.value(m("estimated_network_size_blocks")),
            info["estimated_network_size_blocks"],
        )

        self.log.info("Mine past the window, one block at a time from every node")
        for i in range(WINDOW_BLOCKS + SETTLED_DEPTH + 5):
            self.generate(nodes[i % self.num_nodes], 1)
        self.wait_for_agreement()

        minima = self.settled_minima(nodes[0])
        assert_equal(len(minima), WINDOW_BLOCKS - SETTLED_DEPTH)
        estimates = []
        for node in nodes:
            info = node.getnetworkinfo()
            assert_equal(
                info["estimated_network_size_blocks"], WINDOW_BLOCKS - SETTLED_DEPTH
            )
            estimates.append(float(info["estimated_network_size"]))
        self.log.info(f"Estimates: {estimates}")
        for est in estimates:
            assert 8 / FACTOR < est < 8 * FACTOR, est
        # Same minima, same estimate
        assert all(abs(e - estimates[0]) < 1e-9 for e in estimates)
        metrics = self.scrape()
        assert abs(metrics.value(m("estimated_network_size")) - estimates[0]) < 1e-6
        assert_equal(
            metrics.value(m("estimated_network_size_blocks")),
            WINDOW_BLOCKS - SETTLED_DEPTH,
        )

        # The minima are the nodes' own ids: each is one of 8 keys'
        own = {n.getnetworksizeinfo()["pubkey"] for n in nodes}
        assert_equal(len(own), self.num_nodes)

        self.log.info("Claims per node per block (improvements only)")
        before = [n.getnetworksizeinfo()["sent"] for n in nodes]
        blocks = 20
        for i in range(blocks):
            self.generate(nodes[(3 * i) % self.num_nodes], 1)
        self.wait_for_agreement()
        after = [n.getnetworksizeinfo()["sent"] for n in nodes]
        per_node_block = (sum(after) - sum(before)) / self.num_nodes / blocks
        self.log.info(f"Claims sent per node per block: {per_node_block:.2f}")
        # At most one per peer per improvement; a line has at most 2 peers
        # per node, and the minimum improves at most a few times
        assert_greater_than(4, per_node_block)

        self.log.info("A restarted node keeps its key")
        pubkey = nodes[7].getnetworksizeinfo()["pubkey"]
        self.restart_node(7)
        assert_equal(nodes[7].getnetworksizeinfo()["pubkey"], pubkey)
        assert (nodes[7].chain_path / "netsize_key").exists()
        self.connect_nodes(7, 6)

        self.log.info("A restarted node's estimate is the network's, never its own")
        # Only blocks that arrive after it starts count: none until 16 of
        # them are settled, then within a factor of 4 (3.8 standard
        # deviations at 16 blocks), and within FACTOR once they fill the
        # window.
        first = None
        for i in range(WINDOW_BLOCKS + SETTLED_DEPTH + 3):
            self.generate(nodes[i % 7], 1)
            # Its blocks from before it started, not seen at its tip, have
            # the minima its peers sent since, not all of them.
            self.wait_for_agreement(seen_at_tip=True)
            est = nodes[7].getnetworkinfo()["estimated_network_size"]
            self.log.debug(f"Block {i + 1} after the restart: estimate {est}")
            if est is None:
                assert first is None, i
                continue
            if first is None:
                first = i + 1
            assert 8 / 4 < float(est) < 8 * 4, est
        self.log.info(f"First estimate {first} blocks after the restart")
        assert MIN_ESTIMATE_BLOCKS + SETTLED_DEPTH <= first <= MIN_ESTIMATE_BLOCKS + SETTLED_DEPTH + 3
        assert 8 / FACTOR < float(est) < 8 * FACTOR, est
        assert_equal(
            nodes[7].getnetworkinfo()["estimated_network_size_blocks"],
            WINDOW_BLOCKS - SETTLED_DEPTH,
        )

        self.log.info("A broken proof from a peer that has sent no valid claim is misbehaviour, whatever its id")
        # Its id is no smaller than the block's minimum, so it would improve
        # nothing: still checked, since the peer is not yet a source.
        garbage = nodes[7].add_p2p_connection(
            ClaimCollector(), services=P2P_SERVICES | NODE_NETWORK_SIZE
        )
        target = nodes[7].getnetworksizeinfo()["blocks"][SETTLED_DEPTH]
        block = bytes.fromhex(target["hash"])[::-1]
        while True:
            sk = random.randrange(1, netsize.N)
            if netsize.gamma_id(sk, block) >= int(target["min_id"], 16):
                break
        claim = netsize.make_claim(sk, block)
        claim["s"] = ((int.from_bytes(claim["s"], "big") + 1) % netsize.N or 1).to_bytes(32, "big")
        with nodes[7].assert_debug_log(["Misbehaving", "netsize"]):
            garbage.send_without_ping(msg_netsize(claim))
            garbage.wait_for_disconnect()

        self.test_peers()

    def test_peers(self):
        node = self.nodes[0]
        stock = node.add_p2p_connection(ClaimCollector())
        capable = node.add_p2p_connection(
            ClaimCollector(), services=P2P_SERVICES | NODE_NETWORK_SIZE
        )

        self.log.info("A peer with the feature is sent the window's minima but the tip's")
        self.wait_until(lambda: len(capable.claims) >= WINDOW_BLOCKS - 1)
        for m in capable.claims[:3]:
            assert netsize.verify_claim(m.claim()) is not None

        self.log.info("A claim that improves nothing is ignored, not penalised")
        capable.send_and_ping(msg_netsize(capable.claims[0].claim()))
        worse = netsize.make_claim(random.randrange(1, netsize.N), capable.claims[1].block)
        capable.send_and_ping(msg_netsize(worse))
        self.log.info("A claim for an unknown block is dropped silently")
        capable.send_and_ping(
            msg_netsize(netsize.make_claim(12345, random.randbytes(32)))
        )
        assert capable.is_connected

        self.log.info("A peer without the feature is never sent a claim")
        self.generate(node, 3)
        stock.sync_with_ping()
        assert_equal(len(stock.claims), 0)

        self.log.info("A peer without the feature is not heard: its claims are ignored unchecked")
        received = node.getnetworksizeinfo()["received"]
        valid = capable.claims[2].claim()
        for _ in range(20):
            stock.send_without_ping(msg_netsize(valid))
        broken = dict(valid)
        broken["s"] = ((int.from_bytes(valid["s"], "big") + 1) % netsize.N or 1).to_bytes(32, "big")
        stock.send_and_ping(msg_netsize(broken))
        assert stock.is_connected
        assert_equal(node.getnetworksizeinfo()["received"], received)

        self.log.info("A claim with a bad proof is misbehaviour")
        # The block with the largest minimum, and a key whose id beats it,
        # so that the claim is checked
        info = node.getnetworksizeinfo()
        target = max(
            (b for b in info["blocks"] if "min_id" in b),
            key=lambda b: int(b["min_id"], 16),
        )
        block = bytes.fromhex(target["hash"])[::-1]
        limit = int(target["min_id"], 16)
        while True:
            sk = random.randrange(1, netsize.N)
            if netsize.gamma_id(sk, block) < limit:
                break
        claim = netsize.make_claim(sk, block)
        assert netsize.verify_claim(claim) < limit
        s = int.from_bytes(claim["s"], "big")
        claim["s"] = ((s + 1) % netsize.N or 1).to_bytes(32, "big")
        with node.assert_debug_log(["Misbehaving", "netsize"]):
            capable.send_without_ping(msg_netsize(claim))
            capable.wait_for_disconnect()


if __name__ == "__main__":
    NetworkSizeEstimateTest().main()
