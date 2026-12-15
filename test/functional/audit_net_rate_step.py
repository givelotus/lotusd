#!/usr/bin/env python3
"""Audit: what a relay-rate step at a new tip does to payments (launch rules).

On regtest launch rules the published rate steps 8000 -> 7999 per kcu at a
fixed height as the bootstrap reserve drains. Moving the tip back across that
height is a rate *rise* at a new tip, which is what a difficulty drop does on
mainnet after any slow block.
"""
import json
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def prepare(self, wallet, outputs):
        node = self.nodes[0]
        prepared = wallet.walletcreatefundednativepsbt(outputs)
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        return node.finalizepsbt(signed["psbt"])["hex"], prepared["fee"]

    def rate(self, n):
        return n.getfeerateinfo()["indexed_feerate_per_kcu"]

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        self.generatetoaddress(n0, 1000, address)
        while self.rate(n0) == 8000:
            self.generatetoaddress(n0, 1, address)
        H = n0.getblockcount()
        hashH = n0.getblockhash(H)
        self.log.info(f"rate steps to {self.rate(n0)} at tip height {H}")
        self.sync_all()

        self.log.info("1: a payment admitted at tip H (lower rate) when the tip then asks more")
        dest = wallet.getnewaddress("a", "native")
        raw1, fee1 = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        t1 = n0.sendrawtransaction(raw1)
        # only node0 and node1 hear of it
        self.disconnect_nodes(1, 2)
        self.disconnect_nodes(0, 2)
        self.sync_mempools([n0, n1])
        assert t1 not in n2.getrawmempool()
        for n in self.nodes:
            n.invalidateblock(hashH)
        assert_equal([self.rate(n) for n in self.nodes], [8000] * 3)
        self.log.info("after tip moved to the higher rate: in mempool n0=%s n1=%s" % (t1 in n0.getrawmempool(), t1 in n1.getrawmempool()))
        self.log.info("testmempoolaccept on n2: %s" % json.dumps(n2.testmempoolaccept([raw1]), default=str))
        # does it travel to a peer that has not seen it?
        self.connect_nodes(1, 2)
        self.connect_nodes(0, 2)
        n0.mockscheduler(16 * 60)
        n1.mockscheduler(16 * 60)
        import time; time.sleep(5)
        self.log.info("n2 has it after reconnect + rebroadcast interval: %s" % (t1 in n2.getrawmempool()))
        # restart node1: is the persisted mempool entry reloaded?
        self.restart_node(1, LAUNCH)
        self.log.info("n1 has it after restart (mempool.dat reload): %s" % (t1 in n1.getrawmempool()))
        self.connect_nodes(0, 1); self.connect_nodes(1, 2)
        self.log.info("wallet view of t1: confirmations=%s" % wallet.gettransaction(t1)["confirmations"])
        address = wallet.getnewaddress("fund2", "native")
        self.log.info("2: a confirmed payment after a reorganisation onto a higher-rate tip")
        # get back above the step
        while self.rate(n0) == 8000:
            self.generatetoaddress(n0, 1, address)
        self.sync_all()
        H2 = n0.getblockcount()
        dest = wallet.getnewaddress("b", "native")
        raw2, fee2 = self.prepare(wallet, [{dest: Decimal("2.000000")}])
        t2 = n0.sendrawtransaction(raw2)
        self.sync_mempools()
        b = self.generatetoaddress(n1, 1, address)[0]
        assert t2 in n1.getblock(b)["tx"]
        self.log.info("confirmed: %s" % wallet.gettransaction(t2)["confirmations"])
        # two-block reorganisation back to below the step
        hH2 = n0.getblockhash(H2)
        for n in self.nodes:
            n.invalidateblock(hH2)
        self.log.info("rates after reorg: %s" % [self.rate(n) for n in self.nodes])
        self.log.info("t2 back in mempool: %s" % [t2 in n.getrawmempool() for n in self.nodes])
        w = wallet.gettransaction(t2)
        self.log.info("wallet view: confirmations=%s trusted=%s" % (w["confirmations"], w.get("trusted")))
        try:
            n0.sendrawtransaction(raw2)
            self.log.info("resubmission accepted")
        except Exception as e:
            self.log.info("resubmission refused: %s" % e)
        # grep rejection logging
        for n in self.nodes:
            with open(n.debug_log_path, encoding="utf-8") as f:
                hits = [l.strip()[:300] for l in f if "indexed-fee-too-low" in l]
            self.log.info(f"node{n.index} log lines mentioning indexed-fee-too-low: {len(hits)}; first: {hits[:1]}")


if __name__ == "__main__":
    T().main()
