#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Hostile peers can't crash a Snowstorm node or settle what it accepts.

A test peer doesn't implement the Snowstorm core. To be a believable participant
it forwards real frames between two regtest nodes and changes only what the test
wants changed. The victim therefore polls real responders and asks them for
bodies it has good reason to want, and every answer it gets is a lie of a chosen
kind: silence, a false "not found", an unrelated valid transaction, or bytes that
aren't a transaction. None of those may be admitted or cost the victim its peers,
and every node must converge on the next tip.

With exactly three peers each round needs all three votes, so this victim stalls
the honest nodes for the rest of the tip. The test logs how far the transactions
got rather than asserting it, because the vote rule is expected to change.
"""
import os
import struct
import time

from test_framework import p2p
from test_framework.address import ADDRESS_ECREG_UNSPENDABLE
from test_framework.messages import msg_sendinvshort
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

TXRELAY_SNOWSTORM = 1 << 16
MAX_GETBODY_ENTRIES = 256
WIRE_VERSION = 3
BODY_FOUND = 0
BODY_NOT_FOUND = 1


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

# Below this many eligible peers a node takes no part in rounds.
FLOOR = 7
# Ready, exclusive, in rounds.
STATE_ALL = 7
STATE_NOT_IN_ROUNDS = 3


class SnowstormPeer(P2PInterface):
    """Offers the feature, and ignores everything the node sends it"""

    def on_ssstate(self, message):
        pass

    def on_snowstorm(self, message):
        pass

    def on_ssgetbody(self, message):
        pass

    def on_ssbody(self, message):
        pass


class Forwarder(SnowstormPeer):
    """One side of a forwarding link. Bodies going to the victim are rewritten."""

    def __init__(self):
        super().__init__()
        self.other = None
        self.towards_victim = False
        self.mode = "honest"
        self.replacement = b""
        self.bodies_changed = 0

    def forward(self, message):
        if self.other is not None and self.other.is_connected:
            self.other.send_without_ping(message)

    def on_snowstorm(self, message):
        self.forward(message)

    def on_ssgetbody(self, message):
        self.forward(message)

    def on_ssbody(self, message):
        # This side hears the honest node, and the victim is on the other side.
        if self.towards_victim or self.mode == "honest":
            self.forward(message)
            return
        self.bodies_changed += 1
        token = message.data[:8]
        if self.mode == "withhold":
            return
        if self.mode == "not_found":
            self.forward(msg_ssbody(token + bytes([BODY_NOT_FOUND])))
        elif self.mode == "wrong_tx":
            self.forward(msg_ssbody(token + bytes([BODY_FOUND]) + self.replacement))
        elif self.mode == "garbage":
            self.forward(msg_ssbody(token + bytes([BODY_FOUND]) + os.urandom(64)))
        else:
            raise AssertionError(self.mode)


COMMON_ARGS = [
    "-snowstorm=1",
    "-txreconfull=0",
    "-txreconinterval=0",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-testdisablehighbandwidthshorttx=1",
    "-snowstormidlepollms=100",
    "-snowstormfetchtimeoutms=500",
]


class SnowstormHostileTest(BitcoinTestFramework):
    def set_test_params(self):
        # The honest nodes have six peers among them and one path to the victim,
        # which is the floor for rounds. The spare stays apart until the last case.
        self.num_nodes = 9
        self.setup_clean_chain = True
        self.extra_args = [COMMON_ARGS] * self.num_nodes
        self.honest = tuple(range(7))
        self.victim = 7
        self.spare = 8

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        for a in self.honest:
            for b in self.honest:
                if a < b:
                    self.connect_nodes(a, b)

    def info(self, node):
        return node.getsnowstorminfo()

    def add_snowstorm_peer(self, node, peer=None):
        peer = node.add_p2p_connection(peer or SnowstormPeer())
        peer.send_without_ping(msg_sendinvshort(version=1, flags=TXRELAY_SNOWSTORM))
        # Past initial block download, wanting no ordinary announcements, in rounds.
        peer.send_without_ping(msg_ssstate(bytes([STATE_ALL])))
        peer.sync_with_ping()
        return peer

    def add_enough_peers(self, node):
        """One peer to speak through, and enough beside it for frames to reach the core"""
        others = [self.add_snowstorm_peer(node) for _ in range(FLOOR - 1)]
        peer = self.add_snowstorm_peer(node)
        self.wait_until(lambda: self.info(node)["host"]["in_rounds"])
        return peer, others

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.log.info("Bring every node to one tip over ordinary links")
        self.connect_nodes(self.victim, 0)
        self.connect_nodes(self.spare, 0)
        self.generate(self.wallet, 110)
        self.sync_blocks()
        self.disconnect_nodes(self.victim, 0)
        self.disconnect_nodes(self.spare, 0)

        self.test_malformed_frames()
        far_sides = self.test_lying_responders()
        self.test_one_lying_path_among_eight(far_sides)

    def test_malformed_frames(self):
        node = self.nodes[self.victim]
        self.log.info("Frames from a peer that didn't negotiate are ignored")
        before = self.info(node)["host"]["frames_received"]
        plain = node.add_p2p_connection(SnowstormPeer())
        plain.send_without_ping(msg_snowstorm(os.urandom(100)))
        plain.send_without_ping(msg_ssgetbody(b"\xff" * 10))
        plain.send_without_ping(msg_ssbody(b"\xff"))
        plain.sync_with_ping()
        assert plain.is_connected
        assert_equal(self.info(node)["host"]["frames_received"], before)
        node.disconnect_p2ps()

        self.log.info("Below the floor a frame reaches nothing, so it can't be a fault")
        peer = self.add_snowstorm_peer(node)
        peer.send_without_ping(msg_snowstorm(bytes([WIRE_VERSION, 0]) + os.urandom(100)))
        peer.sync_with_ping()
        assert peer.is_connected
        assert_equal(self.info(node)["host"]["penalized"], 0)
        node.disconnect_p2ps()
        self.wait_until(lambda: self.info(node)["host"]["peers"] == 0)

        self.log.info("Frames of another wire version are ignored, for upgrades")
        peer, _ = self.add_enough_peers(node)
        before = self.info(node)["host"]["frames_received"]
        for version in (0, 2, 4, 255):
            peer.send_without_ping(msg_snowstorm(bytes([version]) + os.urandom(100)))
        peer.sync_with_ping()
        self.wait_until(
            lambda: self.info(node)["host"]["frames_received"] == before + 4)
        assert peer.is_connected
        self.log.info("So are frames of a kind this version doesn't know")
        for kind in (7, 77, 255):
            peer.send_without_ping(msg_snowstorm(
                bytes([WIRE_VERSION, kind]) + os.urandom(100)))
        peer.sync_with_ping()
        self.wait_until(
            lambda: self.info(node)["host"]["frames_received"] == before + 7)
        self.log.info("core after unknown kinds: %s", self.info(node)["core"])
        assert peer.is_connected
        node.disconnect_p2ps()

        cases = [
            ("empty core frame", msg_snowstorm(b"")),
            ("core frame shorter than its header", msg_snowstorm(bytes([WIRE_VERSION]))),
            ("a poll that doesn't decode",
             msg_snowstorm(bytes([WIRE_VERSION, 0]) + os.urandom(100))),
            ("truncated ssgetbody", msg_ssgetbody(b"\x01" * 10)),
            ("ssgetbody over its limit",
             msg_ssgetbody(b"\x00" * 32 + b"\xfd"
                           + struct.pack("<H", MAX_GETBODY_ENTRIES + 1))),
            ("ssgetbody with a huge count",
             msg_ssgetbody(b"\x00" * 32 + b"\xff" + b"\xff" * 8)),
            ("ssbody without a token", msg_ssbody(b"\x01\x02")),
        ]
        for name, frame in cases:
            self.log.info("Disconnected for: %s", name)
            peer, _ = self.add_enough_peers(node)
            peer.send_without_ping(frame)
            peer.wait_for_disconnect()
            self.info(node)
            node.disconnect_p2ps()
            self.wait_until(lambda: self.info(node)["host"]["peers"] == 0)
        assert_equal(self.info(node)["host"]["penalized"], 3)

        self.log.info("Answers nobody asked for are counted and dropped")
        peer = self.add_snowstorm_peer(node)
        before = self.info(node)["fetches"]["unsolicited"]
        for token in range(50):
            peer.send_without_ping(msg_ssbody(
                struct.pack("<Q", token + (1 << 40)) + bytes([BODY_NOT_FOUND])))
        peer.sync_with_ping()
        self.wait_until(
            lambda: self.info(node)["fetches"]["unsolicited"] == before + 50)
        assert peer.is_connected

        self.log.info("Asking for bodies that don't exist costs a bounded budget")
        request = (b"\x11" * 32 + b"\xfd" + struct.pack("<H", MAX_GETBODY_ENTRIES)
                   + b"\x07" * (16 * MAX_GETBODY_ENTRIES))
        for _ in range(20):
            peer.send_without_ping(msg_ssgetbody(request))
        peer.sync_with_ping()
        host = self.info(node)
        self.log.info("serve_not_found=%d serve_dropped=%d",
                      host["fetches"]["serve_not_found"],
                      host["fetches"]["serve_dropped"])
        assert host["fetches"]["serve_not_found"] + host["fetches"]["serve_dropped"] > 0
        node.disconnect_p2ps()
        self.wait_until(lambda: self.info(node)["host"]["peers"] == 0)

        self.log.info("A peer that keeps joining and leaving rounds is soon left out")
        peer, _ = self.add_enough_peers(node)
        flips = 40
        for i in range(flips):
            peer.send_without_ping(msg_ssstate(bytes([STATE_NOT_IN_ROUNDS if i % 2 == 0
                                                      else STATE_ALL])))
        peer.sync_with_ping()
        self.wait_until(lambda: self.info(node)["host"]["rounds_changes_ignored"] > 0)
        # It ends up out, however its last message read, and that leaves this
        # node below the floor, so it relays normally. Nothing else follows.
        host = self.info(node)["host"]
        assert not host["in_rounds"]
        assert not host["exclusive_relay"]
        assert_equal(host["peers"], FLOOR)
        assert peer.is_connected
        node.disconnect_p2ps()
        self.wait_until(lambda: self.info(node)["host"]["peers"] == 0)

    def attach_forwarders(self):
        """The victim's only links run through one forwarder per honest node"""
        victim = self.nodes[self.victim]
        pairs = []
        for i in self.honest:
            near = Forwarder()
            far = Forwarder()
            near.towards_victim = True
            near.other, far.other = far, near
            self.add_snowstorm_peer(victim, near)
            self.add_snowstorm_peer(self.nodes[i], far)
            pairs.append(far)
        self.wait_until(lambda: self.info(victim)["host"]["peers"] == FLOOR)
        self.wait_until(lambda: all(
            self.info(self.nodes[i])["host"]["peers"] == FLOOR for i in self.honest))
        return pairs

    def settle_on_new_tip(self, *, empty=False):
        """A block ends the reconciliation in progress on every node"""
        honest = [self.nodes[i] for i in self.honest]
        victim = self.nodes[self.victim]
        if empty:
            block_hash = self.generateblock(
                self.nodes[0], output=ADDRESS_ECREG_UNSPENDABLE, transactions=[],
                sync_fun=self.no_op)["hash"]
        else:
            block_hash = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            n.getbestblockhash() == block_hash for n in honest))
        assert_equal(victim.submitblock(self.nodes[0].getblock(block_hash, 0)), None)
        everyone = honest + [victim]
        self.wait_until(lambda: all(
            self.info(n)["tip"] == block_hash for n in everyone))

    def log_state(self, label):
        for i, n in enumerate(self.nodes):
            info = self.info(n)
            self.log.info(
                "%s node%d: mempool=%d bodies=%s frozen=%s epoch=%d round=%s k=%d",
                label, i, n.getmempoolinfo()["size"], info["bodies"], info["frozen"],
                info["epoch"], info["core"]["round_open"], info["core"]["round_k"])

    def test_lying_responders(self):
        far_sides = self.attach_forwarders()
        victim = self.nodes[self.victim]
        honest = [self.nodes[i] for i in self.honest]
        node0 = honest[0]
        # An unrelated, valid transaction for the wrong-body case. The funds stay
        # unspent because it's never admitted.
        replacement = self.wallet.create_self_transfer(
            utxo_to_spend=self.wallet.get_utxo())["tx"].serialize()

        expected = {
            "withhold": "deadlines",
            "not_found": "not_found",
            "wrong_tx": "unbound",
            "garbage": "unbound",
        }
        for mode, counter in expected.items():
            self.log.info("The victim's responders lie: %s", mode)
            for far in far_sides:
                far.mode = mode
                far.replacement = replacement
            before = self.info(victim)["fetches"][counter]
            admitted_before = self.info(victim)["fetches"]["admitted"]
            changed_before = sum(far.bodies_changed for far in far_sides)
            txids = {self.wallet.send_self_transfer(from_node=node0)["txid"]
                     for _ in range(3)}
            try:
                self.wait_until(
                    lambda: self.info(victim)["fetches"][counter] > before, timeout=60)
            finally:
                self.log_state(mode)
            assert sum(far.bodies_changed for far in far_sides) > changed_before
            assert_equal(victim.getrawmempool(), [])
            assert_equal(self.info(victim)["fetches"]["admitted"], admitted_before)
            # A wrong body isn't a framing fault, so nobody was disconnected.
            assert_equal(self.info(victim)["host"]["peers"], FLOOR)
            for n in honest:
                assert_equal(self.info(n)["host"]["peers"], FLOOR)
            self.settle_on_new_tip()

        self.log.info("With exactly seven peers, the victim is in every honest "
                      "node's sample, so see how far they get while it's lied to")
        for far in far_sides:
            far.mode = "withhold"
        all_txids = {self.wallet.send_self_transfer(from_node=node0)["txid"]
                     for _ in range(6)}
        time.sleep(10)
        spread = [len(all_txids & set(n.getrawmempool())) for n in honest]
        self.log.info("After 10s with one lying path, honest nodes hold %s of %d",
                      spread, len(all_txids))
        self.log_state("stall")

        self.log.info("Lies stop. Bodies the victim marked failed stay failed on "
                      "this tip, so a stalled round doesn't restart")
        for far in far_sides:
            far.mode = "honest"
        everyone = honest + [victim]
        time.sleep(20)
        self.log.info("After 20s of honest answers on the same tip, nodes hold %s of %d",
                      [len(all_txids & set(n.getrawmempool())) for n in everyone],
                      len(all_txids))
        self.log_state("same-tip")

        self.log.info("A new tip starts a fresh reconciliation")
        self.settle_on_new_tip(empty=True)
        assert all_txids <= set(node0.getrawmempool())
        def recovered():
            return all(all_txids <= set(n.getrawmempool()) for n in everyone)
        start = time.time()
        try:
            self.wait_until(recovered, timeout=120)
            self.log.info("Everyone held all %d after %.2fs", len(all_txids),
                          time.time() - start)
        finally:
            self.log_state("recovered")

        self.log.info("All of them freeze the same set")
        def frozen():
            # A block carried only the frozen part of an earlier case, so what
            # it left behind is here too.
            return all(self.info(n)["frozen"]["overlay_size"]
                       == n.getmempoolinfo()["size"] >= len(all_txids) for n in everyone)
        try:
            self.wait_until(frozen, timeout=120)
            self.log.info("Everyone froze after %.2fs", time.time() - start)
        finally:
            self.log_state("frozen")
        assert_equal(len({self.info(n)["frozen"]["overlay_root"] for n in everyone}), 1)

        self.log.info("Every fetch token still got exactly one outcome")
        def settled():
            return all(self.info(n)["fetches"]["live"] == 0
                       and self.info(n)["fetches"]["registered"]
                       == self.info(n)["fetches"]["completed"] for n in everyone)
        self.wait_until(settled, timeout=60)
        return far_sides

    def test_one_lying_path_among_eight(self, far_sides):
        self.log.info("With an eighth peer, see how far the honest nodes get with "
                      "one lying path among their samples")
        spare = self.nodes[self.spare]
        for i in self.honest:
            self.connect_nodes(i, self.spare)
        self.sync_blocks([self.nodes[i] for i in self.honest] + [spare])
        self.wait_until(lambda: all(
            self.info(self.nodes[i])["host"]["peers"] == FLOOR + 1 for i in self.honest))
        self.settle_on_new_tip()
        for far in far_sides:
            far.mode = "withhold"
        node0 = self.nodes[0]
        txids = {self.wallet.send_self_transfer(from_node=node0)["txid"] for _ in range(6)}
        time.sleep(10)
        honest = [self.nodes[i] for i in self.honest]
        self.log.info("After 10s, K=%s, honest nodes hold %s of %d and froze %s, victim "
                      "holds %d", [self.info(n)["core"]["round_k"] for n in honest],
                      [len(txids & set(n.getrawmempool())) for n in honest], len(txids),
                      [self.info(n)["frozen"]["overlay_size"] for n in honest],
                      len(txids & set(self.nodes[self.victim].getrawmempool())))
        # Close the forwarders while nodes are still reading, or their backlog can
        # outlast the framework's wait for the network thread to stop.
        for node in self.nodes:
            node.disconnect_p2ps()


if __name__ == "__main__":
    SnowstormHostileTest().main()
