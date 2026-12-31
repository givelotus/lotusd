#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Chronik's event queue holds back the node when it is full.

Chronik indexes node events on its own worker thread, through a queue of
bounded size. This test stalls the worker (by pausing indexing) and sends more
transactions than the queue can hold. The thread that delivers the events must
then wait for space: the node keeps running and serving RPCs, and once
indexing resumes, Chronik indexes every transaction, in the order the node
accepted them (as its websocket reports them), and the blocks that follow.
The queue's counters at /metrics show the wait and the depth. Last, the node
stops cleanly while a sender is waiting for the stalled queue.
"""

import time

from test_framework.address import (
    ADDRESS_ECREG_UNSPENDABLE,
    P2SH_OP_TRUE,
    SCRIPTSIG_OP_TRUE,
)
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.metrics import m, scrape
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal, chronik_sub_to_txs

QUEUE_LIMIT = 4
NUM_TXS = 5 * QUEUE_LIMIT


class ChronikQueueBackpressureTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 1
    extra_args = [["-chronik", "-chronikallowpause", "-metrics"]]
    supports_cli = False
    rpc_timeout = 240

    requires = {"chronik"}

    def fresh_scrape(self):
        """A scrape past the one-second rendering cache"""
        time.sleep(1.05)
        return scrape(self.nodes[0])

    def run_test(self):
        node = self.nodes[0]
        cointx, coinvalue = self.mine_mature_coin(node)

        self.log.info(f"Restart with room for {QUEUE_LIMIT} events in the queue")
        self.restart_node(
            0, self.extra_args[0] + [f"-chronikmaxqueuedevents={QUEUE_LIMIT}"]
        )
        chronik = node.get_chronik_client()
        peer = node.add_p2p_connection(P2PDataStore())

        # A chain of transactions, each spending the previous one
        txs = []
        prev_txid, value = int(cointx, 16), coinvalue
        for _ in range(NUM_TXS):
            value -= 10_000
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(prev_txid, 0), SCRIPTSIG_OP_TRUE)]
            tx.vout = [CTxOut(value, P2SH_OP_TRUE)]
            pad_tx(tx)
            txs.append(tx)
            prev_txid = tx.txid_int

        node.syncwithvalidationinterfacequeue()
        before = self.fresh_scrape()
        assert_equal(before.value(m("chronik_queue_full_waits_total")), 0)
        assert_equal(before.value(m("chronik_queue_depth")), 0)

        # Chronik reports each transaction it indexes on a websocket, in the
        # order it indexes them.
        ws = chronik.ws()
        chronik_sub_to_txs(ws, node)

        self.log.info("Stall the Chronik worker")
        chronik.pause().ok()

        self.log.info(
            f"Send {NUM_TXS} transactions while the queue holds {QUEUE_LIMIT}"
        )
        # sendrawtransaction waits for the subscribers, so use P2P instead
        peer.send_txs_and_test(txs, node)

        self.log.info("The node keeps running and answering")
        time.sleep(1)
        assert node.process.poll() is None, "the node stopped"
        assert_equal(node.getblockcount(), 101)
        assert_equal(node.getmempoolinfo()["size"], NUM_TXS)
        chronik.tx(txs[-1].txid_hex).err(404)

        self.log.info("The metrics show the full queue and the waiting thread")
        s = self.fresh_scrape()
        assert_equal(s.value(m("chronik_queue_depth")), QUEUE_LIMIT)
        assert_equal(s.value(m("chronik_queue_depth_peak")), QUEUE_LIMIT)
        assert_equal(
            s.value(m("chronik_queue_events_total"))
            - before.value(m("chronik_queue_events_total")),
            QUEUE_LIMIT,
        )

        self.log.info("Resume: Chronik indexes every transaction")
        chronik.resume().ok()
        node.syncwithvalidationinterfacequeue()
        unconfirmed = chronik.unconfirmed_txs().ok()
        assert_equal(
            sorted(tx.txid[::-1].hex() for tx in unconfirmed.txs),
            sorted(tx.txid_hex for tx in txs),
        )
        for tx in txs:
            chronik.tx(tx.txid_hex).ok()
        from test_framework.chronik.client import pb

        self.log.info("...in the order the node accepted them")
        received = [ws.recv() for _ in txs]
        assert all(msg.tx.msg_type == pb.TX_ADDED_TO_MEMPOOL for msg in received)
        assert_equal(
            [msg.tx.txid for msg in received],
            [bytes.fromhex(tx.txid_hex)[::-1] for tx in txs],
        )
        ws.close()

        self.log.info("Every event that waited is counted, with its wait")
        s = self.fresh_scrape()
        # At least the first event past the limit found the queue full (the
        # wait is counted when it begins); later ones may find room
        full_waits = s.value(m("chronik_queue_full_waits_total"))
        assert 1 <= full_waits <= NUM_TXS - QUEUE_LIMIT, full_waits
        # The first of them waited from its arrival until the resume
        assert s.value(m("chronik_queue_full_wait_seconds_total")) > 1
        assert_equal(
            s.value(m("chronik_queue_events_total"))
            - before.value(m("chronik_queue_events_total")),
            NUM_TXS,
        )
        assert_equal(
            s.value(m("chronik_queue_tasks_total")),
            s.value(m("chronik_queue_events_total")),
        )
        assert s.value(m("chronik_queue_task_seconds_total")) > 1
        assert_equal(s.value(m("chronik_queue_depth")), 0)
        assert_equal(s.value(m("chronik_queue_depth_peak")), QUEUE_LIMIT)
        avg_depth = s.value(m("chronik_queue_depth_at_enqueue_total")) / s.value(
            m("chronik_queue_events_total")
        )
        assert 1 <= avg_depth <= QUEUE_LIMIT, avg_depth

        self.log.info("Blocks are indexed after the stall")
        blockhash = self.generatetoaddress(node, 1, ADDRESS_ECREG_UNSPENDABLE)[0]
        node.syncwithvalidationinterfacequeue()
        assert_equal(chronik.block(blockhash).ok().block_info.num_txs, NUM_TXS + 1)
        assert_equal(len(chronik.unconfirmed_txs().ok().txs), 0)
        assert_equal(chronik.blockchain_info().ok().tip_height, 102)

        self.log.info("The node stops while a sender waits for the queue")
        more = []
        prev_txid = txs[-1].txid_int
        for _ in range(NUM_TXS):
            value -= 10_000
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(prev_txid, 0), SCRIPTSIG_OP_TRUE)]
            tx.vout = [CTxOut(value, P2SH_OP_TRUE)]
            pad_tx(tx)
            more.append(tx)
            prev_txid = tx.txid_int
        chronik.pause().ok()
        peer.send_txs_and_test(more, node)
        self.wait_until(
            lambda: self.fresh_scrape().value(m("chronik_queue_depth")) == QUEUE_LIMIT
        )
        assert_equal(node.getmempoolinfo()["size"], NUM_TXS)
        start = time.time()
        self.stop_node(0)
        self.log.info(f"...stopped cleanly in {time.time() - start:.1f} s")


if __name__ == "__main__":
    ChronikQueueBackpressureTest().main()
