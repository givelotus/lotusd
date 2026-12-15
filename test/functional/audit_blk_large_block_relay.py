#!/usr/bin/env python3
"""Audit: multi-megabyte launch-rule blocks between three real nodes.

A - B - C in a line. C runs -blocksonly, so it never has the block's
transactions and must take the compact-block round trip or the full block.
"""
import time

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NOUT = 256
NTX = 400


class LargeBlockRelay(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        base = ["-regtestlaunchissuance", "-acceptnonstdtxn=1", "-gbtwithoutpeers=1"]
        self.extra_args = [base, base, base + ["-blocksonly"]]
        self.rpc_timeout = 240

    def mine(self, node, n):
        return self.generatetoaddress(
            node, n, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )

    def fanout(self, node, heights):
        """Confirm 256 spendable outputs per coinbase; returns (txid, n, value)."""
        coins = []
        for h in heights:
            cb = node.getblock(node.getblockhash(h), 2)["tx"][0]
            value = int(cb["vout"][0]["value"] * 10**6)
            each = (value * 9 // 10) // NOUT
            tx = build_v2_op_true_tx(int(cb["txid"], 16), 0, [each] * NOUT)
            txid = node.sendrawtransaction(tx.serialize().hex(), 0)
            coins += [(txid, i, each) for i in range(NOUT)]
        return coins

    def fill(self, node, _unused):
        total = 0
        ids = []
        for _ in range(NTX):
            txid, n, value = self.coins.pop()
            each = (value * 9 // 10) // NOUT
            raw = build_v2_op_true_tx(int(txid, 16), n, [each] * NOUT).serialize().hex()
            total += len(raw) // 2
            ids.append(node.sendrawtransaction(raw, 0))
        return ids, total

    def run_test(self):
        a, b, c = self.nodes
        self.mine(a, 240)
        self.coins = self.fanout(a, range(1, 9))
        self.mine(a, 1)
        self.sync_blocks(timeout=120)

        self.log.info("1) B has the transactions, C (blocksonly) does not")
        ids, total = self.fill(a, 1)
        self.log.info(f"   {NTX} txs, {total} bytes in A's mempool")
        t0 = time.time()
        self.wait_until(lambda: len(b.getrawmempool()) == NTX, timeout=120)
        self.log.info(f"   B mempool synced in {time.time()-t0:.1f}s")
        assert_equal(len(c.getrawmempool()), 0)
        t0 = time.time()
        h = self.mine(a, 1)[0]
        size = a.getblock(h)["size"]
        self.wait_until(lambda: b.getbestblockhash() == h, timeout=120)
        tb = time.time() - t0
        self.wait_until(lambda: c.getbestblockhash() == h, timeout=120)
        self.log.info(
            f"   block {size} bytes: B after {tb:.2f}s, C after {time.time()-t0:.2f}s"
        )

        self.log.info("2) C offline for three large blocks, then catches up")
        self.disconnect_nodes(1, 2)
        hs = []
        for i in range(3):
            self.fill(a, 41 + i * NTX)
            self.wait_until(lambda: len(b.getrawmempool()) == NTX, timeout=120)
            hs += self.mine(a, 1)
            self.wait_until(lambda: b.getbestblockhash() == hs[-1], timeout=120)
        t0 = time.time()
        self.connect_nodes(1, 2)
        self.wait_until(lambda: c.getbestblockhash() == hs[-1], timeout=180)
        self.log.info(f"   C caught up 3 blocks in {time.time()-t0:.2f}s")

        self.log.info("3) A mines a large block nobody else has transactions for")
        self.disconnect_nodes(0, 1)
        self.fill(a, 161)
        h = self.mine(a, 1)[0]
        t0 = time.time()
        self.connect_nodes(0, 1)
        self.wait_until(lambda: c.getbestblockhash() == h, timeout=180)
        self.log.info(f"   B and C got it in {time.time()-t0:.2f}s")
        for n in self.nodes:
            self.log.info(f"   p2p stats: {n.getnettotals()['totalbytesrecv']} recv")


if __name__ == "__main__":
    LargeBlockRelay().main()
