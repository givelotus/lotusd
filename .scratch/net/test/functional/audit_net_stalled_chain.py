#!/usr/bin/env python3
"""Audit: a chain that has not had a block for more than a day, after its
nodes restart (launch rules, two connected nodes)."""
import time
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.v7tx import MiniWalletV7

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7"]


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        self.generatetoaddress(n0, 110, address)
        tmpl = n1.getblocktemplate()
        self.log.info("template before the stall: height %d" % tmpl["height"])
        later = int(time.time()) + 2 * 24 * 3600
        for i in (0, 1):
            self.restart_node(i, LAUNCH + [f"-mocktime={later}"])
        self.connect_nodes(0, 1)
        self.log.info("after a 2-day stall and restart: ibd n0=%s n1=%s" % (
            n0.getblockchaininfo()["initialblockdownload"], n1.getblockchaininfo()["initialblockdownload"]))
        for n in (n0, n1):
            try:
                n.getblocktemplate()
                self.log.info(f"node{n.index} getblocktemplate ok")
            except Exception as e:
                self.log.info(f"node{n.index} getblocktemplate refused: {e}")
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        dest = wallet.getnewaddress("p", "native")
        p = wallet.walletcreatefundednativepsbt([{dest: Decimal("1.000000")}])
        s = wallet.walletprocesspsbt(p["psbt"], True, "DEFAULT")
        txid = n0.sendrawtransaction(n0.finalizepsbt(s["psbt"])["hex"])
        time.sleep(5)
        self.log.info("payment submitted on n0 reached n1: %s; n0 peer feefilter seen by n1: %s" % (
            txid in n1.getrawmempool(), [p["minfeefilter"] for p in n0.getpeerinfo()]))


if __name__ == "__main__":
    T().main()
