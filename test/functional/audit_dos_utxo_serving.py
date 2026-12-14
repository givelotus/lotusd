#!/usr/bin/env python3
"""Audit proof: getutxoroots / getblockundo cost the server O(UTXO set) per
32-byte request, with no rate limit, on the message thread.

Any handshaked inbound peer may send them (-serveutxoshards defaults on).
The test times a fixed burst of requests against a small UTXO set and again
after the set has grown, and shows that every request in the burst is served
(no rate limit) and that the node's answer to a ping waits behind them.
"""

import re
import time

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    _lotus_v2_encode_output,
    lotus_v2_branch_leaf,
    msg_getblockundo,
    msg_getutxoroots,
    msg_ping,
)
from test_framework.currency import RpcCurrency
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.xpiaddr import encode

OP_TRUE = b"\x4e"
LEAF = lotus_v2_branch_leaf(OP_TRUE)
ADDRESS = encode("rxpi", LEAF)

BURST = 40
GROWN_BURST = 3
FANOUT_TXS = 240
OUTPUTS_PER_TX = 256


def txout(value):
    out = CTxOut()
    out.nFlags = 0
    out.nValue = value
    out.tokenId = b"\x00" * 32
    out.vBranches = [LEAF]
    out.vPaths = [[0]]
    out.scriptPubKey = _lotus_v2_encode_output((0, value, b"\x00" * 32, [LEAF], [[0]]))
    return out


def fanout(prev_txid, prev_n, values):
    tx = CTransaction()
    tx.nVersion = 7
    tx.fHasV2Lock = True
    tx.nV2Lock = 0
    tx.nLockTime = 0
    txin = CTxIn(COutPoint(prev_txid, prev_n), OP_TRUE, 0xFFFFFFFF)
    txin.nFlags = 1
    txin.nPathIndex = 0
    txin.vWitnesses = [(OP_TRUE, [], [])]
    tx.vin = [txin]
    tx.vout = [txout(v) for v in values]
    return tx


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.roots = 0
        self.undos = 0

    def on_utxoroots(self, message):
        self.roots += 1

    def on_blockundo(self, message):
        self.undos += 1


class UtxoServingCost(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ]
        self.rpc_timeout = 600

    def burst(self, peer, node, label, BURST=BURST):
        tip = bytes.fromhex(node.getbestblockhash())[::-1]
        old = bytes.fromhex(node.getblockhash(node.getblockcount() - 3))[::-1]
        peer.sync_with_ping()
        with p2p_lock:
            peer.roots = 0
            peer.undos = 0
        start = time.time()
        for _ in range(BURST):
            peer.send_without_ping(msg_getutxoroots(tip))
        peer.sync_with_ping(timeout=600)
        roots_time = time.time() - start
        with p2p_lock:
            roots = peer.roots
        start = time.time()
        for _ in range(BURST):
            peer.send_without_ping(msg_getblockundo(old))
        peer.sync_with_ping(timeout=600)
        undo_time = time.time() - start
        with p2p_lock:
            undos = peer.undos
        coins = node.gettxoutsetinfo()["txouts"]
        self.log.info(
            f"[{label}] utxos={coins}: {BURST} getutxoroots (32 B each) -> "
            f"{roots} replies, ping answered after {roots_time:.3f}s "
            f"({1000 * roots_time / BURST:.1f} ms/request); "
            f"{BURST} getblockundo -> {undos} replies, {undo_time:.3f}s "
            f"({1000 * undo_time / BURST:.1f} ms/request)"
        )
        return coins, roots, roots_time, undos, undo_time

    def run_test(self):
        node = self.nodes[0]
        currency = RpcCurrency.from_node(node)
        self.generatetoaddress(node, 101 + FANOUT_TXS, ADDRESS, coinbase_version=7)
        peer = node.add_p2p_connection(Peer())

        small = self.burst(peer, node, "small set")

        self.log.info("Grow the UTXO set")
        for height in range(1, FANOUT_TXS + 1):
            cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
            value = currency.to_atoms(cb["vout"][0]["value"])
            fee = 2_000_000
            for _ in range(3):
                each = (value - fee) // OUTPUTS_PER_TX
                tx = fanout(int(cb["txid"], 16), 0, [each] * OUTPUTS_PER_TX)
                res = node.testmempoolaccept([tx.serialize().hex()], 0)[0]
                if res["allowed"]:
                    break
                m = re.search(r"required=(\d+)", res.get("reject-details", "") + res.get("reject-reason", ""))
                assert m, res
                fee = int(m.group(1)) + 1000
            node.sendrawtransaction(tx.serialize().hex(), 0)
            if height % 40 == 0:
                self.generatetoaddress(node, 1, ADDRESS, coinbase_version=7)
        self.generatetoaddress(node, 5, ADDRESS, coinbase_version=7)

        # One more peer shows the message thread is shared: its ping waits.
        other = node.add_p2p_connection(Peer())
        tip = bytes.fromhex(node.getbestblockhash())[::-1]
        for _ in range(GROWN_BURST):
            peer.send_without_ping(msg_getutxoroots(tip))
        time.sleep(0.5)
        start = time.time()
        other.sync_with_ping(timeout=600)
        self.log.info(
            f"an unrelated peer's ping was answered after {time.time() - start:.1f}s "
            f"while {GROWN_BURST} getutxoroots from another peer were served"
        )
        start = time.time()
        self.generatetoaddress(node, 1, ADDRESS, coinbase_version=7)
        self.log.info(f"mining one block afterwards took {time.time() - start:.2f}s")
        peer.sync_with_ping(timeout=600)

        big = self.burst(peer, node, "grown set", GROWN_BURST)

        assert small[1] == BURST and big[1] == GROWN_BURST, "a rate limit dropped getutxoroots"
        ratio = (big[2] / GROWN_BURST) / (small[2] / BURST)
        self.log.info(
            f"UTXO set grew {big[0] / small[0]:.0f}x; getutxoroots time per request grew {ratio:.0f}x; "
            f"getblockundo burst time grew {(big[4] / GROWN_BURST) / max(small[4] / BURST, 1e-9):.0f}x (per request)"
        )
        per_coin_us = 1e6 * (big[2] / GROWN_BURST) / big[0]
        self.log.info(
            f"getutxoroots: {per_coin_us:.2f} us per coin per request -> "
            f"{per_coin_us * 10_000_000 / 1e6:.1f} s per request at 10M coins"
        )
        assert ratio > 5


if __name__ == "__main__":
    UtxoServingCost().main()
