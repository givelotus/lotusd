#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A transaction sent again is dropped unvalidated, and its sender kept.

A node remembers what it refused, by reject key, until the tip changes; the
same bytes again are dropped before validation. Whoever sends them, and
however often, the peer is not punished. Honest peers do send them again:

- a transaction whose parent is missing waits as an orphan. Later the node
  asks the same peer for it, as the parent of another orphan, and another
  peer's copy reaches the node first, which clears the request in the node's
  request tracker. The peer answers;
- a transaction refused for its fee, asked of the same peer again as the
  parent of an orphan, and answered after the request expired.

Sent 1,000 times by one peer, a refused transaction is validated once. A
transaction refused at one tip for a reason the next block removes (a lock
height) is accepted when sent again at that block.
"""

import re
import time

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS

from test_framework.messages import COutPoint
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    new_v7_tx,
    v2_op_true_txout,
    v7_input,
)

# Orphans expire after 20 minutes, swept at most 5 minutes later.
ORPHAN_EXPIRY = 30 * 60
# A getdata for a transaction expires after 60 seconds.
GETDATA_EXPIRY = 2 * 60


class RawTx:
    msgtype = b"tx"

    def __init__(self, raw):
        self.raw = raw

    def serialize(self):
        return self.raw

    def __repr__(self):
        return f"RawTx({len(self.raw)} bytes)"


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.requested = []

    def on_getdata(self, message):
        self.requested += [inv.hash for inv in message.inv]


class RefusedTxAskedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
                # The clock is moved past orphan and request expiry.
                "-peertimeout=999999999",
            ]
        ] * 2

    def build(self, prevouts, values, lock=0):
        tx = new_v7_tx(lock)
        tx.vin = [
            v7_input(COutPoint(int(txid, 16), vout), V2_OP_TRUE)
            for txid, vout in prevouts
        ]
        tx.vout = [v2_op_true_txout(value) for value in values]
        return tx

    def txid(self, tx):
        return self.nodes[0].decoderawtransaction(tx.serialize().hex())["txid"]

    def required_fee(self, utxo):
        result = self.nodes[0].testmempoolaccept(
            [self.build([(utxo["txid"], utxo["vout"])], [utxo["value"] - 1]).serialize().hex()], 0
        )[0]
        assert_equal(result["allowed"], False)
        details = result.get("reject-details", result["reject-reason"])
        return int(re.search(r"required=(\d+)", details).group(1))

    def count_log(self, node, needle):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return sum(1 for line in log if needle in line)

    def punished(self, node):
        """How often the node has punished a peer"""
        return self.count_log(node, "Misbehaving")

    def validations(self, node, txid):
        return self.count_log(node, f"tx-admission-precheck txid={txid}")

    def wait_requested(self, node, peer, txid):
        """Until `peer` is sent a getdata for `txid`, moving the clock on so
        that the delay for a peer that is not preferred passes"""
        def asked():
            self.mocktime += 1
            node.setmocktime(self.mocktime)
            return int(txid, 16) in peer.requested
        self.wait_until(asked)

    def run_test(self):
        holder, node = self.nodes
        self.wallet = MiniWalletV7(holder)
        self.generate(self.wallet, 110)
        self.disconnect_nodes(0, 1)
        self.mocktime = int(time.time())
        node.setmocktime(self.mocktime)
        self.test_orphan_parent_answered()
        self.test_expired_request_answered()
        self.test_sent_many_times()
        self.test_valid_at_next_tip()

    def test_orphan_parent_answered(self):
        self.log.info("An orphan asked of its sender as a parent, answered "
                      "after another peer's copy")
        node = self.nodes[1]
        utxo = self.wallet.get_utxo()
        # The parent of the orphan is never sent: only node0 knows it.
        parent = self.build([(utxo["txid"], utxo["vout"])], [utxo["value"] - 10000])
        parent_id = self.txid(parent)
        value = utxo["value"] - 10000
        orphan = self.build([(parent_id, 0)], [value // 2 - 10000, value // 2 - 10000])
        orphan_id = self.txid(orphan)
        child = self.build([(orphan_id, 0)], [value // 2 - 20000])
        other_child = self.build([(orphan_id, 1)], [value // 2 - 20000])

        sender = node.add_p2p_connection(Peer())
        other = node.add_p2p_connection(Peer())
        sender.send_and_ping(RawTx(orphan.serialize()))
        assert_equal(node.getorphantxs(), [orphan_id])

        # The orphan expires: it leaves the orphanage when the next one enters.
        self.mocktime += ORPHAN_EXPIRY
        node.setmocktime(self.mocktime)
        sender.send_and_ping(RawTx(child.serialize()))
        assert orphan_id not in node.getorphantxs()

        # Another orphan of it: the node asks the sender for it.
        sender.requested.clear()
        sender.send_and_ping(RawTx(other_child.serialize()))
        self.wait_requested(node, sender, orphan_id)

        # Another peer's copy comes first: an orphan again, and the request
        # to the sender is cleared from the request tracker.
        other.send_and_ping(RawTx(orphan.serialize()))
        assert orphan_id in node.getorphantxs()

        before = self.punished(node)
        sender.send_and_ping(RawTx(orphan.serialize()))
        assert_equal(self.punished(node), before)
        assert sender.is_connected
        assert other.is_connected
        node.disconnect_p2ps()

    def test_expired_request_answered(self):
        self.log.info("A transaction refused for its fee, asked again of its "
                      "sender, answered after the request expired")
        node = self.nodes[1]
        utxo = self.wallet.get_utxo()
        fee = self.required_fee(utxo)
        cheap = self.build([(utxo["txid"], utxo["vout"])], [utxo["value"] - 1])
        cheap_id = self.txid(cheap)
        child = self.build([(cheap_id, 0)], [utxo["value"] - 1 - 2 * fee])

        sender = node.add_p2p_connection(Peer())
        with node.assert_debug_log(["indexed-fee-too-low=1"]):
            sender.send_and_ping(RawTx(cheap.serialize()))
        assert cheap_id not in node.getrawmempool()

        # The refusal is kept by the whole transaction's hash: its id is
        # still asked for, here as the parent of an orphan.
        sender.requested.clear()
        sender.send_and_ping(RawTx(child.serialize()))
        self.wait_requested(node, sender, cheap_id)

        # The request expires in the request tracker before the answer.
        self.mocktime += GETDATA_EXPIRY
        node.setmocktime(self.mocktime)
        before = self.punished(node)
        sender.send_and_ping(RawTx(cheap.serialize()))
        assert_equal(self.punished(node), before)
        assert sender.is_connected

        self.log.info("Sent again unasked, it is dropped and its sender kept")
        sender.send_and_ping(RawTx(cheap.serialize()))
        assert_equal(self.punished(node), before)
        assert_equal(self.validations(node, cheap_id), 1)
        assert sender.is_connected
        node.disconnect_p2ps()

    def test_sent_many_times(self):
        self.log.info("A refused transaction sent 1,000 times is validated once")
        node = self.nodes[1]
        utxo = self.wallet.get_utxo()
        cheap = self.build([(utxo["txid"], utxo["vout"])], [utxo["value"] - 1])
        cheap_id = self.txid(cheap)
        sender = node.add_p2p_connection(Peer())
        sender.send_and_ping(RawTx(cheap.serialize()))
        assert_equal(self.validations(node, cheap_id), 1)
        before = self.punished(node)
        start = time.monotonic()
        for _ in range(1000):
            sender.send_without_ping(RawTx(cheap.serialize()))
        sender.sync_with_ping()
        self.log.info(f"1,000 copies handled in {time.monotonic() - start:.2f} s")
        assert_equal(self.validations(node, cheap_id), 1)
        assert_equal(self.punished(node), before)
        assert sender.is_connected
        node.disconnect_p2ps()

    def test_valid_at_next_tip(self):
        self.log.info("Refused for its lock at one tip, accepted at the next")
        node = self.nodes[1]
        utxo = self.wallet.get_utxo()
        fee = self.required_fee(utxo)
        height = node.getblockcount()
        # A height lock (kind 1) of height + 2: final for a block at
        # height + 2, so not for the next block now, and for the next block
        # once one more is mined.
        lock = ((height + 2) << 8) | 1
        locked = self.build(
            [(utxo["txid"], utxo["vout"])], [utxo["value"] - 2 * fee], lock=lock
        )
        locked_id = self.txid(locked)
        sender = node.add_p2p_connection(Peer())
        with node.assert_debug_log([f"{locked_id} from peer=", "bad-txns-nonfinal"]):
            sender.send_and_ping(RawTx(locked.serialize()))
        assert locked_id not in node.getrawmempool()
        assert_equal(self.validations(node, locked_id), 1)
        # Sent again at the same tip: remembered, dropped unvalidated.
        sender.send_and_ping(RawTx(locked.serialize()))
        assert_equal(self.validations(node, locked_id), 1)

        # One block on this node alone; the tip change resets the memory.
        self.generatetoaddress(node, 1, V2_OP_TRUE_ADDRESS, sync_fun=self.no_op)
        sender.send_and_ping(RawTx(locked.serialize()))
        assert_equal(self.validations(node, locked_id), 2)
        assert locked_id in node.getrawmempool()
        assert sender.is_connected


if __name__ == "__main__":
    RefusedTxAskedTest().main()
