#!/usr/bin/env python3
"""Audit: a payment announced by short id while the two ends are on different
tips (launch rules, two nodes: a wallet node and a miner)."""
import time
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def pay(self, wallet, amount="1.000000"):
        n0 = self.nodes[0]
        dest = wallet.getnewaddress("p", "native")
        p = wallet.walletcreatefundednativepsbt([{dest: Decimal(amount)}])
        s = wallet.walletprocesspsbt(p["psbt"], True, "DEFAULT")
        return n0.sendrawtransaction(n0.finalizepsbt(s["psbt"])["hex"])

    def count_log(self, node, needle):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return sum(1 for l in f if needle in l)

    def run_test(self):
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        addr1 = n1.get_wallet_rpc(self.default_wallet_name).getnewaddress("m", "native")
        self.generatetoaddress(n0, 120, address)

        self.log.info("control: same tip, payment relays")
        t = self.pay(wallet)
        self.wait_until(lambda: t in n1.getrawmempool(), timeout=30)
        self.generatetoaddress(n1, 1, addr1)

        self.log.info("the two nodes find competing blocks at the same height")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(n0, 1, address, sync_fun=self.no_op)
        self.generatetoaddress(n1, 1, addr1, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        time.sleep(2)
        assert n0.getbestblockhash() != n1.getbestblockhash()
        assert_equal(n0.getblockcount(), n1.getblockcount())

        self.log.info("a payment is submitted on node0 during the tie")
        t = self.pay(wallet)
        time.sleep(3)
        self.log.info("reached the miner during the tie: %s" % (t in n1.getrawmempool()))
        self.log.info("miner log 'invshort for unknown epoch': %d" % self.count_log(n1, "invshort for unknown epoch"))

        self.log.info("the miner wins the tie; both nodes are on one tip again")
        self.generatetoaddress(n1, 1, addr1, sync_fun=self.sync_blocks)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        self.log.info("payment still in node0's mempool: %s; unbroadcast: %s" % (
            t in n0.getrawmempool(), n0.getmempoolentry(t)["unbroadcast"] if t in n0.getrawmempool() else None))
        time.sleep(5)
        self.log.info("in the miner's mempool 5s after the tie resolved: %s" % (t in n1.getrawmempool()))
        for i in range(3):
            n0.mockscheduler(16 * 60)
            time.sleep(3)
            self.log.info("after rebroadcast interval %d: in miner's mempool: %s" % (i + 1, t in n1.getrawmempool()))
        blocks = self.generatetoaddress(n1, 5, addr1, sync_fun=self.sync_blocks)
        mined = any(t in n1.getblock(b)["tx"] for b in blocks)
        self.log.info("5 more blocks from the miner; payment mined: %s; still pending on node0: %s" % (mined, t in n0.getrawmempool()))
        # a later payment on the same link is fine
        t2 = self.pay(wallet, "2.000000")
        self.wait_until(lambda: t2 in n1.getrawmempool(), timeout=30)
        self.log.info("a later payment relays normally; the earlier one in miner mempool: %s" % (t in n1.getrawmempool()))


if __name__ == "__main__":
    T().main()
