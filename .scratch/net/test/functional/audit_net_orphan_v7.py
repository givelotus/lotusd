#!/usr/bin/env python3
"""Audit: a launch-format (version 7) child that arrives before its parent,
and a refused version 7 transaction sent again and again."""
import time
from decimal import Decimal
from test_framework.messages import msg_inv, CInv, MSG_TX
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.messages import COutPoint
from test_framework.v7tx import V2_OP_TRUE, MiniWalletV7, new_v7_tx, v7_input, v2_op_true_txout
from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS
import re

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class RawTx:
    msgtype = b"tx"
    def __init__(self, raw):
        self.raw = raw
    def serialize(self):
        return self.raw
    def __repr__(self):
        return "RawTx(%d bytes)" % len(self.raw)


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.getdata_hashes = []
    def on_getdata(self, message):
        for inv in message.inv:
            self.getdata_hashes.append(inv.hash)


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def count_log(self, node, needle):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return sum(1 for l in f if needle in l)

    def spend(self, utxo):
        """A v7 OP_TRUE self-transfer at exactly the fee node0 asks."""
        n0 = self.nodes[0]
        fee = 1
        while True:
            tx = new_v7_tx()
            tx.vin = [v7_input(COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE)]
            tx.vout = [v2_op_true_txout(utxo["value"] - fee)]
            res = n0.testmempoolaccept([tx.serialize().hex()], 0)[0]
            if res["allowed"]:
                break
            m = re.search(r"required=(\d+)", res.get("reject-details", res["reject-reason"]))
            assert m, res
            fee = int(m.group(1))
        txid = n0.sendrawtransaction(tx.serialize().hex(), 0)
        return tx.serialize().hex(), txid, {"txid": txid, "vout": 0, "value": utxo["value"] - fee}

    def run_test(self):
        n0, n1 = self.nodes
        mw = MiniWalletV7(n0)
        self.generate(mw, 110, sync_fun=self.no_op)
        self.sync_all()
        self.disconnect_nodes(0, 1)
        rawP, P, uP = self.spend(mw.get_utxo())
        rawC, C, uC = self.spend(uP)
        assert P in n0.getmempoolentry(C)["depends"]
        self.log.info("C depends on P")

        peer = n1.add_p2p_connection(Peer())
        self.log.info("child first")
        peer.send_without_ping(RawTx(bytes.fromhex(rawC)))
        peer.sync_with_ping()
        time.sleep(3)
        peer.sync_with_ping()
        self.log.info("n1 mempool after child: %s; parent requested from sender: %s" % (
            n1.getrawmempool(), int(P, 16) in peer.getdata_hashes))
        try:
            self.log.info("orphans: %s" % n1.getorphantxs())
        except Exception as e:
            self.log.info("getorphantxs: %s" % e)
        self.log.info("then parent")
        peer.send_without_ping(RawTx(bytes.fromhex(rawP)))
        peer.sync_with_ping()
        time.sleep(3)
        mp = n1.getrawmempool()
        self.log.info("n1 mempool after parent: P=%s C=%s" % (P in mp, C in mp))

        self.log.info("a real peer that holds both now connects")
        self.connect_nodes(0, 1)
        n0.mockscheduler(16 * 60)
        time.sleep(5)
        mp = n1.getrawmempool()
        self.log.info("after connecting node0 + rebroadcast interval: P=%s C=%s" % (P in mp, C in mp))
        # a block from n1 leaves the child behind
        blk = self.generatetoaddress(n1, 1, V2_OP_TRUE_ADDRESS)[0]
        txs = n1.getblock(blk)["tx"]
        self.log.info("n1's block holds P=%s C=%s; n0 mempool still has C=%s" % (P in txs, C in txs, C in n0.getrawmempool()))

        self.log.info("the same refused transaction, 300 times")
        # a v7 transaction n1 refuses for policy: spends an output n1 sees as missing? use C-like orphan
        self.disconnect_nodes(0, 1)
        rawP2, P2, uP2 = self.spend(mw.get_utxo())
        rawX, X, _ = self.spend(uP2)
        before = self.count_log(n1, "tx-admission-precheck txid=" + X)
        for _ in range(300):
            peer.send_without_ping(RawTx(bytes.fromhex(rawX)))
        peer.sync_with_ping()
        time.sleep(2)
        after = self.count_log(n1, "tx-admission-precheck txid=" + X)
        mid = after
        self.log.info("validation attempts so far: %d" % (after - before))
        t0 = time.time()
        for _ in range(20000):
            peer.send_without_ping(RawTx(bytes.fromhex(rawX)))
        peer.sync_with_ping(timeout=240)
        self.log.info("20000 more copies processed in %.1fs" % (time.time() - t0))
        after = self.count_log(n1, "tx-admission-precheck txid=" + X)
        self.log.info("validation attempts for the one refused transaction: %d; peer still connected: %s; in n1 mempool: %s" % (after - before, peer.is_connected, X in n1.getrawmempool()))


if __name__ == "__main__":
    T().main()
