#!/usr/bin/env python3
"""Audit repro: a getshorttx answered with bodies totalling > 2 MB.

Node A holds many large payments announced in one relay tick. Node B asks
for them in one getshorttx; A answers with one shorttx whose size exceeds
MAX_PROTOCOL_MESSAGE_LENGTH, which B treats as a header error.
"""
from decimal import Decimal
import time

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class RawTx:
    msgtype = b"tx"

    def __init__(self, raw):
        self.raw = raw

    def serialize(self):
        return self.raw

    def __repr__(self):
        return f"RawTx({len(self.raw)})"


class ShortTxOversize(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        common = ["-regtestlaunchissuance", "-coinbaseversion=7",
                  "-gbtwithoutpeers=1"]
        # A 1 s tick on the sender makes "many announcements in one tick"
        # deterministic; under load the default 10 ms tick batches the same.
        import sys
        tick = [a for a in sys.argv if a.startswith("--tick=")]
        self.extra_args = [common + ([f"-txrelaytick={tick[0][7:]}"] if tick else []), common]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        a, b = self.nodes
        w = a.get_wallet_rpc(self.default_wallet_name)
        addr = w.getnewaddress("fund", "native")
        self.generatetoaddress(a, 100 + int(self.options.ntx) + 20, addr)
        a.createwallet("r")
        r = a.get_wallet_rpc("r")
        dests = [r.getnewaddress("", "native") for _ in range(int(self.options.nout))]
        NOUT = int(self.options.nout)
        NTX = int(self.options.ntx)
        raws = []
        for i in range(NTX):
            outs = [{dests[j % len(dests)]: Decimal("0.01")} for j in range(NOUT)]
            p = w.walletcreatefundednativepsbt(outs)
            s = w.walletprocesspsbt(p["psbt"], True, "DEFAULT")
            raw = a.finalizepsbt(s["psbt"])["hex"]
            raws.append(raw)
            # lock the inputs by remembering them is automatic? submit later
            w.lockunspent(False, [{"txid": x["txid"], "vout": x["vout"]}
                                  for x in a.decoderawtransaction(raw)["vin"]])
        sizes = [len(x) // 2 for x in raws]
        self.log.info(f"{NTX} txs, sizes {min(sizes)}..{max(sizes)}, total {sum(sizes)}")
        x = a.add_p2p_connection(P2PInterface())
        t0 = time.time()
        for raw in raws:
            x.send_without_ping(RawTx(bytes.fromhex(raw)))
        x.sync_with_ping(timeout=120)
        self.log.info(f"pushed over p2p in {time.time()-t0:.2f}s; A mempool {len(a.getrawmempool())}")
        deadline = time.time() + 40
        while time.time() < deadline:
            n = len(b.getrawmempool())
            if n == NTX:
                break
            time.sleep(1)
        self.log.info(f"B mempool {len(b.getrawmempool())}/{NTX}; A peers {len(a.getpeerinfo())} B peers {len(b.getpeerinfo())}")
        for node in (a, b):
            with open(node.debug_log_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if "Size too large" in line or "oversized" in line or "sending shorttx" in line or "disconnecting peer" in line:
                        self.log.info(f"node{node.index}: {line.strip()[:300]}")

    def add_options(self, parser):
        parser.add_argument("--nout", default="250")
        parser.add_argument("--tick", default="")
        parser.add_argument("--ntx", default="260")


if __name__ == "__main__":
    ShortTxOversize().main()
