#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Transactions announced together whose bodies pass 2 MB all arrive.

A takes 300 transactions of about 11.5 kB each while it has no peer. When B
connects, A announces all of them on its first relay tick, and B asks for
them together. Their bodies come to about 3.4 MB,
more than one message other than a block may carry. B must receive every
one of them and stay connected to A.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NOUT = 256
NTX = 300
BASE = [
    "-coinbaseversion=7",
    "-acceptnonstdtxn=1",
    "-gbtwithoutpeers=1",
    "-checkmempool=0",
    "-testdisablehighbandwidthshorttx=0",
]


class ShortTxOversizeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [BASE, BASE]
        self.rpc_timeout = 240

    def mine(self, node, n):
        return self.generatetoaddress(node, n, V2_OP_TRUE_ADDRESS, sync_fun=self.no_op)

    def run_test(self):
        a, b = self.nodes
        self.mine(a, 120)
        coins = []
        for h in (1, 2):
            cb = a.getblock(a.getblockhash(h), 2)["tx"][0]
            value = int(cb["vout"][0]["value"] * 10**6)
            each = (value * 9 // 10) // NOUT
            tx = build_v2_op_true_tx(int(cb["txid"], 16), 0, [each] * NOUT)
            txid = a.sendrawtransaction(tx.serialize().hex(), 0)
            coins += [(txid, i, each) for i in range(NOUT)]
        self.mine(a, 1)
        self.sync_blocks(timeout=120)
        raws = []
        for txid, n, value in coins[:NTX]:
            each = (value * 9 // 10) // NOUT
            raws.append(
                build_v2_op_true_tx(int(txid, 16), n, [each] * NOUT).serialize().hex()
            )
        total = sum(len(r) // 2 for r in raws)
        self.log.info(f"{NTX} transactions, {total} bytes")
        assert total > 3_000_000
        self.disconnect_nodes(0, 1)
        txids = [a.sendrawtransaction(r, 0) for r in raws]
        self.connect_nodes(0, 1)
        peers_a = [p["id"] for p in b.getpeerinfo()]
        self.wait_until(lambda: len(b.getrawmempool()) == NTX, timeout=120)
        assert_equal(sorted(b.getrawmempool()), sorted(txids))
        assert_equal([p["id"] for p in b.getpeerinfo()], peers_a)
        h = self.mine(b, 1)[0]
        self.sync_blocks()
        assert_equal(len(a.getblock(h)["tx"]), NTX + 1)


if __name__ == "__main__":
    ShortTxOversizeTest().main()
