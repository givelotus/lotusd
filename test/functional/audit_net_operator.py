#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What an operator does to a launch-rule node leaves it working.

SIGKILL with payments in the mempool, -reindex-chainstate, -reindex, and
SIGKILL of the miner three times: after each the node is back at its tip,
relays a version 7 wallet payment that the miner mines, and a fresh node
syncing from genesis ends with the same coin set and monetary state.
"""
import time
from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = [
    "-coinbaseversion=7",
    "-wallettxversion=7",
    "-acceptnonstdtxn=0",
    "-gbtwithoutpeers=1",
]


class NetOperatorTest(BitcoinTestFramework):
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

    def pay(self, wallet):
        return wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))

    def check_alive(self, label, wallet, addr1):
        n0, n1 = self.nodes[:2]
        t = time.time()
        txid = self.pay(wallet)
        self.wait_until(lambda: txid in n1.getrawmempool(), timeout=60)
        blk = self.generatetoaddress(n1, 1, addr1, sync_fun=lambda: self.sync_blocks([n0, n1]))[0]
        assert txid in n1.getblock(blk)["tx"]
        self.log.info(f"{label}: payment relayed and mined ({time.time()-t:.1f}s)")

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress()
        addr1 = n1.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        self.generatetoaddress(n0, 120, address, sync_fun=lambda: self.sync_all([n0, n1]))
        for i in range(5):
            self.check_alive(f"baseline {i}", wallet, addr1)

        self.log.info("kill -9 with a payment in the mempool and right after a block")
        pending = self.pay(wallet)
        self.sync_mempools([n0, n1])
        self.generatetoaddress(n1, 1, addr1, sync_fun=lambda: self.sync_all([n0, n1]))
        pending2 = self.pay(wallet)
        n0.kill_process()
        t = time.time()
        self.start_node(0, LAUNCH)
        self.log.info(f"restart after kill -9 took {time.time()-t:.1f}s")
        # Blocks it had not yet written come back from the miner.
        self.connect_nodes(0, 1)
        self.sync_blocks([n0, n1])
        if self.default_wallet_name not in n0.listwallets():
            n0.loadwallet(self.default_wallet_name)
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        # The wallet keeps the payment it made, mined or not.
        assert pending2 in [t["txid"] for t in wallet.listtransactions("*", 1000)]
        assert wallet.gettransaction(pending)["confirmations"] > 0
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
            if self.default_wallet_name not in n0.listwallets():
                n0.loadwallet(self.default_wallet_name)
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
        a = n0.gettxoutsetinfo()
        b = n2.gettxoutsetinfo()
        for k in ("height", "bestblock", "txouts", "hash_serialized", "total_amount"):
            assert_equal(a[k], b[k])
        tip = n0.getbestblockhash()
        assert_equal(n0.getblockmonetarystate(tip), n2.getblockmonetarystate(tip))


if __name__ == "__main__":
    NetOperatorTest().main()
