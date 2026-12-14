#!/usr/bin/env python3
"""Audit: operator reality under launch rules: kill -9, restart, -reindex,
-reindex-chainstate, then confirm the node still relays and mines payments."""
import json, time
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH, LAUNCH, LAUNCH]
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.sync_all(self.nodes[:2])

    def prepare(self, wallet, outputs):
        node = self.nodes[0]
        prepared = wallet.walletcreatefundednativepsbt(outputs)
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        return node.finalizepsbt(signed["psbt"])["hex"], prepared["fee"]

    def pay(self, wallet):
        dest = wallet.getnewaddress("p", "native")
        raw, _ = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        return self.nodes[0].sendrawtransaction(raw)

    def check_alive(self, label, wallet, addr1):
        n0, n1 = self.nodes[:2]
        t = time.time()
        txid = self.pay(wallet)
        self.wait_until(lambda: txid in n1.getrawmempool(), timeout=60)
        blk = self.generatetoaddress(n1, 1, addr1, sync_fun=lambda: self.sync_blocks([n0, n1]))[0]
        assert txid in n1.getblock(blk)["tx"]
        self.log.info(f"{label}: payment relayed and mined ({time.time()-t:.1f}s); tip {n0.getblockcount()} rate {n0.getfeerateinfo()['indexed_feerate_per_kcu']}")

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        addr1 = n1.get_wallet_rpc(self.default_wallet_name).getnewaddress("m", "native")
        self.generatetoaddress(n0, 120, address, sync_fun=lambda: self.sync_all([n0, n1]))
        for i in range(5):
            self.check_alive(f"baseline {i}", wallet, addr1)
        info0 = n0.gettxoutsetinfo()
        self.log.info("txoutsetinfo: " + json.dumps(info0, default=str)[:400])

        self.log.info("kill -9 with a payment in the mempool and right after a block")
        pending = self.pay(wallet)
        self.sync_mempools([n0, n1])
        self.generatetoaddress(n1, 1, addr1, sync_fun=lambda: self.sync_all([n0, n1]))
        pending2 = self.pay(wallet)
        n0.kill_process()
        t = time.time()
        self.start_node(0, LAUNCH)
        self.log.info(f"restart after kill -9 took {time.time()-t:.1f}s; tip={n0.getblockcount()} vs n1={n1.getblockcount()}; mempool={len(n0.getrawmempool())}; pending2 kept={pending2 in n0.getrawmempool()}")
        self.connect_nodes(0, 1)
        self.sync_blocks([n0, n1])
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        self.log.info("wallet sees pending2: %s" % wallet.gettransaction(pending2)["confirmations"])
        self.check_alive("after kill -9", wallet, addr1)

        for flag in ["-reindex-chainstate", "-reindex"]:
            self.log.info(flag)
            before = n0.getbestblockhash()
            t = time.time()
            self.restart_node(0, LAUNCH + [flag])
            self.wait_until(lambda: n0.getbestblockhash() == before, timeout=120)
            self.log.info(f"{flag}: back at tip in {time.time()-t:.1f}s")
            self.restart_node(0, LAUNCH)
            assert_equal(n0.getbestblockhash(), before)
            self.connect_nodes(0, 1)
            wallet = n0.get_wallet_rpc(self.default_wallet_name)
            self.check_alive("after " + flag, wallet, addr1)

        self.log.info("kill -9 node1 (the miner) mid-stream, 3 times")
        for i in range(3):
            self.pay(wallet)
            self.generatetoaddress(n1, 1, addr1, sync_fun=self.no_op)
            n1.kill_process()
            self.start_node(1, LAUNCH)
            self.connect_nodes(0, 1)
            self.sync_blocks([n0, n1])
            self.check_alive(f"after miner kill {i}", wallet, addr1)

        self.log.info("a fresh node syncs from genesis against these two")
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert_equal(n2.gettxoutsetinfo()["hash_serialized"] if "hash_serialized" in n2.gettxoutsetinfo() else None,
                     n0.gettxoutsetinfo().get("hash_serialized"))
        a = n0.gettxoutsetinfo(); b = n2.gettxoutsetinfo()
        self.log.info("utxo set equal across reindexed and fresh nodes: %s" % ({k: a[k] for k in a if k not in ("disk_size", "bogosize")} == {k: b[k] for k in b if k not in ("disk_size", "bogosize")}))
        self.log.info("monetary state equal: %s" % (n0.getblockmonetarystate(n0.getbestblockhash()) == n2.getblockmonetarystate(n2.getbestblockhash())))
        t = time.time()
        self.stop_nodes()
        self.log.info(f"clean shutdown of 3 nodes took {time.time()-t:.1f}s")


if __name__ == "__main__":
    T().main()
