#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Helpers for full Snowstorm functional-test meshes."""

import re
from concurrent.futures import ThreadPoolExecutor

from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal

#: The core polls this many peers a round unless -snowstormsamplesize says
#: otherwise, and needs that many outbound ones.
SAMPLE_SIZE = 37
#: The smallest network where every node can have that many.
MESH_SIZE = SAMPLE_SIZE + 1
#: For each node of a mesh of MESH_SIZE nodes on one machine, which at ordinary
#: settings needs more memory and threads than a test should take.
MESH_ARGS = [
    "-dbcache=4",
    "-par=1",
    "-maxsigcachesize=1",
    "-maxmempool=5",
    "-rpcthreads=2",
    "-persistmempool=0",
    "-debug=0",
    "-checkmempool=0",
    # Saves a proof filter of 3.8 MB per peer.
    "-avalanche=0",
]


def node_index(subver):
    """The test node a user agent names, or None for a test peer"""
    m = re.search(r"testnode-(\d+)(?!\d)", subver)
    return int(m.group(1)) if m else None


class SnowstormMesh:
    """Full Snowstorm meshes for a BitcoinTestFramework.

    Each link is opened from both ends, so every node has an outbound link to
    every other. Mixed in ahead of BitcoinTestFramework.
    """

    def info(self, node):
        return node.getsnowstorminfo()

    def on_each_node(self, work, indices=None):
        """Run work(index, node) on the nodes at once. One thread uses one node's RPC."""
        indices = list(range(self.num_nodes) if indices is None else indices)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i: work(i, self.nodes[i]), indices))

    def outbound_to(self, node):
        return {node_index(p["subver"]) for p in node.getpeerinfo() if not p["inbound"]}

    def connect_mesh(self, indices=None, *, timeout=300):
        """Open an outbound link from each node of `indices` to each other one.

        Nodes still in initial block download connect too, and count each other as
        Snowstorm peers once both have left it.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        # A one-try connection can lose out, so ask again for whichever are missing.
        def connect(i, node):
            have = self.outbound_to(node)
            for other in indices:
                if other != i and other not in have:
                    node.addnode(f"127.0.0.1:{self.nodes[other].p2p_port}", "onetry")

        def connected():
            if all(set(indices) - {i} <= self.outbound_to(self.nodes[i])
                   for i in indices):
                return True
            self.on_each_node(connect, indices)
            return False
        self.wait_until(connected, timeout=timeout)

    def disconnect_between(self, these, those=None):
        """Close every link between a node of `these` and one of `those`

        By default, between any two of `these`.
        """
        these = set(these)
        those = these if those is None else set(those)

        def disconnect(i, node):
            far = those if i in these else these
            for peer in node.getpeerinfo():
                if node_index(peer["subver"]) in far - {i}:
                    try:
                        node.disconnectnode(nodeid=peer["id"])
                    except JSONRPCException:
                        # The other end got there first.
                        pass

        def apart():
            for i in these | those:
                far = (those if i in these else set()) | (these if i in those else set())
                if any(node_index(p["subver"]) in far - {i}
                       for p in self.nodes[i].getpeerinfo()):
                    return False
            return True
        self.on_each_node(disconnect, sorted(these | those))
        self.wait_until(apart, timeout=120)

    def wait_for_pollable(self, indices=None, count=SAMPLE_SIZE, *, timeout=120):
        """Until each node of `indices` has `count` or more peers it can poll"""
        indices = list(range(self.num_nodes) if indices is None else indices)
        try:
            self.wait_until(lambda: all(
                self.info(self.nodes[i])["host"]["pollable_peers"] >= count
                for i in indices), timeout=timeout)
        except AssertionError:
            for i in indices:
                node = self.nodes[i]
                host = self.info(node)["host"]
                self.log.info("node%d: pollable %d of %d Snowstorm peers, %d outbound links, "
                              "download %s", i, host["pollable_peers"], host["peers"],
                              len(self.outbound_to(node)),
                              node.getblockchaininfo()["initialblockdownload"])
            raise

    def wait_on_tip(self, indices=None, *, tip=None, on=True, timeout=120):
        """Until each node of `indices` is on `tip`, with Snowstorm on or off for it

        Pass the tip when a block was just mined without syncing: the first
        node's best block, the default, is the old tip until the block reaches
        it, and the other nodes never return to that one.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        if tip is None:
            tip = self.nodes[indices[0]].getbestblockhash()
        try:
            self.wait_until(lambda: all(
                self.nodes[i].getbestblockhash() == tip
                and self.info(self.nodes[i])["tip"] == tip
                and self.info(self.nodes[i])["snowstorm_on"] == on
                for i in indices), timeout=timeout)
        except AssertionError:
            self.log.info("Waited for tip %s with Snowstorm %s", tip[:12], "on" if on else "off")
            for i in indices:
                node = self.nodes[i]
                info = self.info(node)
                self.log.info("node%d: chain tip %s, Snowstorm tip %s, on %s, pollable %d of %d "
                              "Snowstorm peers, %d outbound links, silent peers replaced %s",
                              i, node.getbestblockhash()[:12], info["tip"][:12],
                              info["snowstorm_on"], info["host"]["pollable_peers"],
                              info["host"]["peers"], len(self.outbound_to(node)),
                              info["host"].get("silent_peers_replaced"))
            raise
        return tip

    def wait_for_links(self, indices=None, *, timeout=120):
        """Until each link of `indices` has carried all that was sent on it so far

        A node tells each peer what it can do now, and until the peer has read
        that, the link is not yet one of reconciliation alone. A link's messages
        are read in the order sent, so a ping sent now is answered once all
        before it was read, however much that is.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)

        def pings(node):
            return {p["id"]: p["bytessent_per_msg"].get("ping", 0) for p in node.getpeerinfo()}
        before = {i: pings(self.nodes[i]) for i in indices}
        for i in indices:
            self.nodes[i].ping()

        def answered(i):
            return all(p["bytessent_per_msg"].get("ping", 0) > before[i].get(p["id"], 0)
                       and "pingwait" not in p for p in self.nodes[i].getpeerinfo())
        self.wait_until(lambda: all(answered(i) for i in indices), timeout=timeout)

    def mine_until_on(self, indices=None, *, miner=None, timeout=120,
                      max_blocks=NETSIZE_MIN_ESTIMATE_BLOCKS + NETSIZE_SETTLED_DEPTH + 60):
        """Mine one block at a time until Snowstorm is on for the tip at each node of `indices`

        With its sample size of peers a node is on for the first tip. Below it a
        node opens rounds only for a tip whose network-size estimate its peers
        and itself cover (snowstorm::v2::may_freeze), so this first mines the
        blocks the estimate needs: NETSIZE_MIN_ESTIMATE_BLOCKS settled
        NETSIZE_SETTLED_DEPTH deep, with another node's id among their minima.
        A whole small network's estimate exceeds what its nodes cover on a few
        tips in a hundred, so a few more blocks may be needed. Returns the tip.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        miner = self.nodes[indices[0] if miner is None else miner]
        for mined in range(1, max_blocks + 1):
            tip = self.generate(miner, 1, sync_fun=self.no_op)[0]
            self.wait_until(lambda: all(
                self.nodes[i].getbestblockhash() == tip and self.info(self.nodes[i])["tip"] == tip
                for i in indices), timeout=timeout)
            if all(self.info(self.nodes[i])["snowstorm_on"] for i in indices):
                if mined > 1:
                    self.log.debug("Snowstorm on after %d blocks, estimates %s", mined,
                                   [self.info(self.nodes[i])["host"]["network_size_at_tip"]
                                    for i in indices])
                return tip
        self.wait_on_tip(indices, tip=tip, timeout=1)

    def turn_snowstorm_on(self, indices=None, *, miner=None, timeout=120,
                          count=SAMPLE_SIZE):
        """Once each node has its `count` outbound peers, mine until Snowstorm is on for the tip

        Returns that tip.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        self.wait_for_pollable(indices, count, timeout=timeout)
        miner = self.nodes[indices[0] if miner is None else miner]
        tip = self.generate(miner, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            self.nodes[i].getbestblockhash() == tip for i in indices), timeout=timeout)
        self.wait_on_tip(indices, timeout=timeout)
        self.wait_for_links(indices, timeout=timeout)
        # Every peer answered: none was replaced as silent.
        assert_equal([self.info(self.nodes[i])["host"]["silent_peers_replaced"]
                      for i in indices], [0] * len(indices))
        return tip
