#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Version 7 transactions get orphan handling and a reject memory.

On the launch rules:

- a child that arrives before its parent is kept, the parent is requested
  from the peer that sent the child, and both enter the mempool when the
  parent arrives;
- a refused transaction is validated once; the same bytes from another peer
  are dropped unvalidated, and a peer that sends again what was refused from
  it is disconnected;
- a refusal is remembered by the hash of the whole transaction, so a copy
  with a bad witness does not keep out the good copy with the same id.
"""

import re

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


class LaunchOrphansAndRejectsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-testdisablehighbandwidthshorttx=0", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ] * 2

    def build(self, utxo, fee, arguments=None):
        tx = new_v7_tx()
        tx.vin = [
            v7_input(
                COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE, arguments
            )
        ]
        tx.vout = [v2_op_true_txout(utxo["value"] - fee)]
        return tx

    def required_fee(self, utxo):
        result = self.nodes[0].testmempoolaccept(
            [self.build(utxo, 1).serialize().hex()], 0
        )[0]
        assert_equal(result["allowed"], False)
        details = result.get("reject-details", result["reject-reason"])
        return int(re.search(r"required=(\d+)", details).group(1))

    def spend(self, utxo):
        """An OP_TRUE self-transfer at the fee node0 asks, held by node0."""
        fee = self.required_fee(utxo)
        tx = self.build(utxo, fee)
        txid = self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)
        return tx, txid, {"txid": txid, "vout": 0, "value": utxo["value"] - fee}

    def txid(self, tx):
        return self.nodes[0].decoderawtransaction(tx.serialize().hex())["txid"]

    def validations(self, txid):
        with open(self.nodes[1].debug_log_path, encoding="utf-8") as log:
            return sum(1 for line in log if f"tx-admission-precheck txid={txid}" in line)

    def run_test(self):
        holder, node = self.nodes
        wallet = MiniWalletV7(holder)
        self.generate(wallet, 110)
        self.disconnect_nodes(0, 1)

        self.log.info("A child sent before its parent is adopted")
        parent, parent_id, parent_out = self.spend(wallet.get_utxo())
        child, child_id, _ = self.spend(parent_out)
        peer = node.add_p2p_connection(Peer())
        peer.send_and_ping(RawTx(child.serialize()))
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getorphantxs(), [child_id])
        self.wait_until(lambda: int(parent_id, 16) in peer.requested)
        peer.send_and_ping(RawTx(parent.serialize()))
        self.wait_until(lambda: set(node.getrawmempool()) == {parent_id, child_id})
        assert_equal(node.getorphantxs(), [])

        self.log.info("A refused transaction is validated once")
        utxo = wallet.get_utxo()
        cheap = self.build(utxo, 1)
        cheap_id = self.txid(cheap)
        # The refusal is reported at the default log level, with its reason.
        with node.assert_debug_log(
            ["Refused 1 transactions from peers", "indexed-fee-too-low=1"]
        ):
            peer.send_and_ping(RawTx(cheap.serialize()))
        assert_equal(self.validations(cheap_id), 1)
        other = node.add_p2p_connection(Peer())
        other.send_and_ping(RawTx(cheap.serialize()))
        assert_equal(self.validations(cheap_id), 1)
        assert other.is_connected

        self.log.info("A peer that sends it again is disconnected")
        with node.assert_debug_log([f"refused transaction {cheap_id} sent again"]):
            peer.send_without_ping(RawTx(cheap.serialize()))
            peer.wait_for_disconnect()
        assert_equal(self.validations(cheap_id), 1)

        self.log.info("A bad copy does not keep out the good one of the same id")
        fee = self.required_fee(utxo)
        good = self.build(utxo, fee)
        # One witness argument too many: OP_TRUE leaves two items.
        bad = self.build(utxo, fee, arguments=[b"\x01"])
        good_id = self.txid(good)
        assert_equal(good_id, self.txid(bad))
        assert good.serialize() != bad.serialize()
        liar = node.add_p2p_connection(Peer())
        liar.send_without_ping(RawTx(bad.serialize()))
        liar.wait_for_disconnect()
        assert good_id not in node.getrawmempool()
        other.send_and_ping(RawTx(good.serialize()))
        assert good_id in node.getrawmempool()


if __name__ == "__main__":
    LaunchOrphansAndRejectsTest().main()
