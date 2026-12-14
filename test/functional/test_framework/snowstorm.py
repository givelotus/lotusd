#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Shared pieces of the Snowstorm functional tests.

A node takes part in Snowstorm on a tip if it had an outbound Snowstorm peer
when the tip arrived. A round polls SAMPLE_SIZE of its outbound peers, or every
one when it has fewer. A test of the default sample therefore runs MESH_SIZE
nodes, each with an outbound link to every other, and turns Snowstorm on with a
block once the links are up. SnowstormMesh does that for a
BitcoinTestFramework. SnowstormPeer is a test peer that offers the feature, for a
test that needs a node's peer count without the nodes behind it.
"""
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from test_framework import p2p
from test_framework.authproxy import JSONRPCException
from test_framework.messages import msg_sendinvshort
from test_framework.p2p import NetworkThread, P2PInterface
from test_framework.util import assert_equal

#: Regtest's sample size: the core polls this many peers a round unless
#: -snowstormsamplesize says otherwise, and every one when it has fewer.
SAMPLE_SIZE = 37
#: The smallest network where every node can have that many.
MESH_SIZE = SAMPLE_SIZE + 1
# The node's network-size estimate (net/netsize_gossip.h): a block counts once
# this deep, and with fewer such blocks than MIN_ESTIMATE_BLOCKS there is none.
NETSIZE_SETTLED_DEPTH = 3
NETSIZE_MIN_ESTIMATE_BLOCKS = 16
#: The test runner's job slots a test of a whole mesh takes (`job_slots`):
#: 38 or 39 nodes load the machine like eight ordinary tests, so with 16
#: parallel jobs two such tests run at once, not nine.
MESH_JOB_SLOTS = 8
TXRELAY_SNOWSTORM = 1 << 16
#: ssstate flags: past initial block download, and wanting no announcements.
STATE_READY = 1 << 0
STATE_EXCLUSIVE = 1 << 1
#: The kind byte of a poll, after the wire version.
FRAME_POLL = 0
#: The kind byte of an abstention, and the header every reply echoes from its poll.
FRAME_ABSTAIN = 4
FRAME_HEADER_BYTES = 82
#: Abstention reasons.
ABSTAIN_BEHIND_EPOCH = 0
ABSTAIN_RESOURCE_LIMITED = 2

#: For each node of a mesh of MESH_SIZE nodes on one machine, which at ordinary
#: settings needs more memory and threads than a test should take.
MESH_ARGS = [
    "-dbcache=4",
    "-par=1",
    "-maxsigcachesize=1",
    "-maxmempool=5",
    "-rpcthreads=2",
    "-persistmempool=0",
    "-debug=net",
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
    """Offers the feature and counts the polls it gets

    It answers nothing, or, with `abstain` set to a reason, abstains from each
    poll for that reason, `delay` seconds after the poll arrives.
    """

    def __init__(self, abstain=None, delay=0):
        super().__init__()
        self.polls = 0
        self.abstain = abstain
        self.delay = delay

    def offer(self, state=STATE_READY | STATE_EXCLUSIVE):
        self.send_without_ping(msg_sendinvshort(version=1, flags=TXRELAY_SNOWSTORM))
        self.send_without_ping(msg_ssstate(bytes([state])))
        self.sync_with_ping()

    def on_ssstate(self, message):
        pass

    def on_snowstorm(self, message):
        if len(message.data) > 1 and message.data[1] == FRAME_POLL:
            self.polls += 1
            if self.abstain is not None:
                header = bytearray(message.data[:FRAME_HEADER_BYTES])
                header[1] = FRAME_ABSTAIN
                reply = msg_snowstorm(bytes(header) + bytes([self.abstain]))
                if self.delay:
                    threading.Timer(self.delay, self.send_late, [reply]).start()
                else:
                    self.send_without_ping(reply)

    def send_late(self, reply):
        # The timer can fire after the test has ended and its network thread closed.
        if self.is_connected and NetworkThread.network_event_loop is not None:
            self.send_without_ping(reply)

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
        """Run work(index, node) on the nodes at once; the results, in order. One thread
        uses one node's RPC."""
        indices = list(range(self.num_nodes) if indices is None else indices)
        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(lambda i: work(i, self.nodes[i]), indices))

    def outbound_to(self, node):
        return {node_index(p["subver"]) for p in node.getpeerinfo() if not p["inbound"]}

    def connect_mesh(self, indices=None, *, timeout=300):
        """Open an outbound link from each node of `indices` to each other one.

        Nodes still in initial block download connect too, and count each other as
        Snowstorm peers once both have left it. Returns once every link is open and,
        between two nodes past initial block download, counted by both as a peer to
        poll. A link that is lost before then (a dial that lost out, or a peer the
        node dropped, as a silent one under load) is opened again.
        """
        indices = list(range(self.num_nodes) if indices is None else indices)
        complete = set()

        def missing(i, node):
            return set(indices) - {i} - self.outbound_to(node)

        def connect(i, node):
            for other in missing(i, node):
                node.addnode(f"127.0.0.1:{self.nodes[other].p2p_port}", "onetry")

        def check(i, node):
            lost = missing(i, node)
            if lost and i in complete:
                self.log.info("node%d lost its link to %s (%d silent peers replaced); "
                              "opening it again", i, sorted(lost),
                              self.info(node)["host"]["silent_peers_replaced"])
                complete.discard(i)
            if lost:
                return False
            complete.add(i)
            return True

        def downloading(i, node):
            return node.getblockchaininfo()["initialblockdownload"]

        def pollable(i, node):
            return self.info(node)["host"]["pollable_peers"]

        def connected():
            links = dict(zip(indices, self.on_each_node(check, indices)))
            if all(links.values()):
                # Each node past initial block download polls every other one
                # past it: a link is a Snowstorm peer only once both are.
                past = [i for i, d in zip(indices, self.on_each_node(downloading, indices))
                        if not d]
                counts = dict(zip(past, self.on_each_node(pollable, past)))
                if all(counts[i] >= len(past) - 1 for i in past):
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
                outbound = self.outbound_to(node)
                self.log.info("node%d: pollable %d of %d Snowstorm peers, %d outbound links "
                              "(none to %s), %d silent peers replaced, download %s", i,
                              host["pollable_peers"], host["peers"], len(outbound),
                              sorted(set(indices) - {i} - outbound),
                              host["silent_peers_replaced"],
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
        tip = self.mine_until_on(indices, miner=miner, timeout=timeout)
        self.wait_on_tip(indices, timeout=timeout)
        self.wait_for_links(indices, timeout=timeout)
        # Every peer answered: none was replaced as silent.
        assert_equal([self.info(self.nodes[i])["host"]["silent_peers_replaced"]
                      for i in indices], [0] * len(indices))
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
