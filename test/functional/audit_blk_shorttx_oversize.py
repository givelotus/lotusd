#!/usr/bin/env python3
"""Audit: a getshorttx answer larger than the 2 MB non-block message limit.

A announces ~300 standard-format transactions of 11.5 kB each in one relay
tick (a long -txrelaytick stands in for a burst). B asks for them by short id
in one getshorttx; A answers with one shorttx message of ~3.4 MB.
"""
import time

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.test_framework import BitcoinTestFramework

NOUT = 256
NTX = 300


class ShortTxOversize(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        base = ["-regtestlaunchissuance", "-acceptnonstdtxn=1", "-gbtwithoutpeers=1",
                "-checkmempool=0"]
        import os
        tick = os.environ.get("AUDIT_TICK")
        self.extra_args = [base + ([f"-txrelaytick={tick}"] if tick else []), base]
        self.rpc_timeout = 240

    def mine(self, node, n):
        return self.generatetoaddress(
            node, n, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )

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
            raws.append(build_v2_op_true_tx(int(txid, 16), n, [each] * NOUT).serialize().hex())
        total = sum(len(r) // 2 for r in raws)
        self.log.info(f"{NTX} transactions, {total} bytes, largest {max(len(r)//2 for r in raws)}")
        peers_before = [p["id"] for p in b.getpeerinfo()]
        t0 = time.time()
        for r in raws:
            a.sendrawtransaction(r, 0)
        self.log.info(f"submitted to A in {time.time()-t0:.1f}s; peers of B before: {peers_before}")
        deadline = time.time() + 90
        while time.time() < deadline:
            n = len(b.getrawmempool())
            peers = [p["id"] for p in b.getpeerinfo()]
            if n == NTX or peers != peers_before:
                break
            time.sleep(1)
        self.log.info(
            f"RESULT: B mempool {len(b.getrawmempool())}/{NTX}, B peers now {[p['id'] for p in b.getpeerinfo()]}, "
            f"A peers now {len(a.getpeerinfo())}"
        )


if __name__ == "__main__":
    ShortTxOversize().main()
