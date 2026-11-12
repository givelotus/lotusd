#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Shared pieces of the Snowstorm functional tests.

A node takes part in Snowstorm on a tip only if it had at least SAMPLE_SIZE
outbound Snowstorm peers when the tip arrived. A test that needs voting therefore
runs MESH_SIZE nodes, each with an outbound link to every other, and turns
Snowstorm on with a block once the links are up. SnowstormMesh does that for a
BitcoinTestFramework. SnowstormPeer is a test peer that offers the feature, for a
test that needs a node's peer count without the nodes behind it.
"""
import re
import socket
from concurrent.futures import ThreadPoolExecutor

from test_framework import p2p
from test_framework.authproxy import JSONRPCException
from test_framework.messages import msg_sendinvshort
from test_framework.p2p import NetworkThread, P2PInterface

#: The core polls this many peers a round, and needs that many outbound ones.
SAMPLE_SIZE = 37
#: The smallest network where every node can have that many.
MESH_SIZE = SAMPLE_SIZE + 1
TXRELAY_SNOWSTORM = 1 << 16
#: ssstate flags: past initial block download, and wanting no announcements.
STATE_READY = 1 << 0
STATE_EXCLUSIVE = 1 << 1
#: The kind byte of a poll, after the wire version.
FRAME_POLL = 0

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


class RawFrame:
    __slots__ = ("data",)
    msgtype = b""

    def __init__(self, data=b""):
        self.data = data

    def deserialize(self, f):
        self.data = f.read()

    def serialize(self):
        return self.data

    def __repr__(self):
        return f"{self.msgtype.decode()}({len(self.data)} bytes)"


class msg_snowstorm(RawFrame):
    msgtype = b"snowstorm"


class msg_ssgetbody(RawFrame):
    msgtype = b"ssgetbody"


class msg_ssbody(RawFrame):
    msgtype = b"ssbody"


class msg_ssstate(RawFrame):
    msgtype = b"ssstate"


p2p.MESSAGEMAP[b"snowstorm"] = msg_snowstorm
p2p.MESSAGEMAP[b"ssgetbody"] = msg_ssgetbody
p2p.MESSAGEMAP[b"ssbody"] = msg_ssbody
p2p.MESSAGEMAP[b"ssstate"] = msg_ssstate


class SnowstormPeer(P2PInterface):
    """Offers the feature, counts the polls it gets, and answers nothing"""

    def __init__(self):
        super().__init__()
        self.polls = 0

    def offer(self, state=STATE_READY | STATE_EXCLUSIVE):
        self.send_without_ping(msg_sendinvshort(version=1, flags=TXRELAY_SNOWSTORM))
        self.send_without_ping(msg_ssstate(bytes([state])))
        self.sync_with_ping()

    def on_ssstate(self, message):
        pass

    def on_snowstorm(self, message):
        if len(message.data) > 1 and message.data[1] == FRAME_POLL:
            self.polls += 1

    def on_ssgetbody(self, message):
        pass

    def on_ssbody(self, message):
        pass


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

    def wait_on_tip(self, indices=None, *, on=True, timeout=120):
        """Until each node of `indices` is on one tip, with Snowstorm on or off for it"""
        indices = list(range(self.num_nodes) if indices is None else indices)
        tip = self.nodes[indices[0]].getbestblockhash()
        self.wait_until(lambda: all(
            self.nodes[i].getbestblockhash() == tip
            and self.info(self.nodes[i])["tip"] == tip
            and self.info(self.nodes[i])["snowstorm_on"] == on
            for i in indices), timeout=timeout)
        return tip

    def turn_snowstorm_on(self, indices=None, *, miner=None, timeout=120):
        """Once each node has its outbound peers, mine the tip that turns Snowstorm on

        Returns that tip.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        self.wait_for_pollable(indices, timeout=timeout)
        miner = self.nodes[indices[0] if miner is None else miner]
        tip = self.generate(miner, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            self.nodes[i].getbestblockhash() == tip for i in indices), timeout=timeout)
        self.wait_on_tip(indices, timeout=timeout)
        return tip

    def add_outbound_snowstorm_peer(self, node, peer=None, **offer):
        """A test peer the node connects out to, as it would to one it chose

        Each gets a port of its own, since a node opens one link to an address.
        """
        peer = peer or SnowstormPeer()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        connect = lambda address, port: node.addnode(f"{address}:{port}", "onetry")
        # This only readies the peer. The listener goes on a port of our choosing.
        peer.peer_accept_connection(connect_id=1, connect_cb=connect, net=node.chain,
                                    timeout_factor=node.timeout_factor)
        NetworkThread.listen(peer, connect, port=port)
        peer.wait_for_connect()
        node.p2ps.append(peer)
        peer.wait_for_verack()
        peer.offer(**offer)
        return peer

    def add_inbound_snowstorm_peer(self, node, peer=None, **offer):
        peer = node.add_p2p_connection(peer or SnowstormPeer())
        peer.offer(**offer)
        return peer
