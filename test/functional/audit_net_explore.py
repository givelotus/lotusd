#!/usr/bin/env python3
"""Audit exploration: 3 nodes in a line under launch rules."""
import json, time
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]

class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3
    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.sync_all()
    def prepare(self, wallet, outputs):
        node = self.nodes[0]
        prepared = wallet.walletcreatefundednativepsbt(outputs)
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        return node.finalizepsbt(signed["psbt"])["hex"], prepared["fee"]
    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        rates = []
        for i in range(11):
            self.generatetoaddress(n0, 10, address)
            rates.append(n0.getfeerateinfo()["indexed_feerate_per_kcu"])
        self.log.info(f"rates every 10 blocks: {rates}")
        self.log.info("feerateinfo: " + json.dumps(n0.getfeerateinfo(), default=str))
        dest = wallet.getnewaddress("p", "native")
        raw, fee = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        dec = n0.decoderawtransaction(raw)
        self.log.info(f"tx size={dec['size']} version={dec['version']} fee={fee}")
        txid = n0.sendrawtransaction(raw)
        t = time.time()
        self.sync_mempools()
        self.log.info(f"3-node line relay took {time.time()-t:.2f}s")
        e = n2.getmempoolentry(txid)
        self.log.info("entry: " + json.dumps(e, default=str))
        for n in self.nodes:
            for p in n.getpeerinfo():
                self.log.info(f"node{n.index} peer {p['id']} minfeefilter={p.get('minfeefilter')} relaytxes={p.get('relaytxes')} transport={p.get('transport_protocol_type')} conn={p.get('connection_type')} bytesrecv_per_msg={p.get('bytesrecv_per_msg')}")
        self.log.info("mempoolinfo: " + json.dumps(n2.getmempoolinfo(), default=str))
        self.log.info("networkinfo relayfee: %s" % n2.getnetworkinfo().get("relayfee"))
        # mine at the far end
        self.generatetoaddress(n2, 1, address)
        assert_equal(n0.getrawmempool(), [])

        self.log.info("B: payment accepted while isolated")
        self.disconnect_nodes(0, 1)
        dest = wallet.getnewaddress("p2", "native")
        raw, fee = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        txid = n0.sendrawtransaction(raw)
        time.sleep(1)
        self.connect_nodes(0, 1)
        t = time.time()
        try:
            self.wait_until(lambda: txid in n1.getrawmempool(), timeout=20)
            self.log.info(f"announced after reconnect in {time.time()-t:.1f}s")
        except AssertionError:
            self.log.info("NOT announced within 20s of reconnect; unbroadcast=%s" % n0.getmempoolinfo().get("unbroadcastcount"))
            n0.mockscheduler(16 * 60)
            try:
                self.wait_until(lambda: txid in n1.getrawmempool(), timeout=20)
                self.log.info("announced after mockscheduler 16 min")
            except AssertionError:
                self.log.info("STILL not announced after rebroadcast interval")
        self.log.info("C: restart node0 with tx in mempool, peers know nothing")
        self.disconnect_nodes(0, 1)
        dest = wallet.getnewaddress("p3", "native")
        raw, fee = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        txid3 = n0.sendrawtransaction(raw)
        self.restart_node(0, LAUNCH)
        self.log.info("after restart mempool=%s info=%s" % (n0.getrawmempool(), json.dumps(n0.getmempoolinfo(), default=str)))
        self.connect_nodes(0, 1)
        try:
            self.wait_until(lambda: txid3 in n2.getrawmempool(), timeout=20)
            self.log.info("restart: announced")
        except AssertionError:
            self.log.info("restart: NOT announced in 20s; unbroadcast=%s" % n0.getmempoolinfo().get("unbroadcastcount"))
            n0.mockscheduler(16 * 60)
            try:
                self.wait_until(lambda: txid3 in n2.getrawmempool(), timeout=20)
                self.log.info("restart: announced after mockscheduler")
            except AssertionError:
                self.log.info("restart: STILL not announced")

if __name__ == "__main__":
    T().main()
