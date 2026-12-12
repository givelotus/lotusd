#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Payments survive a reorganisation onto a tip that asks a higher relay fee.

The relay fee rate follows the subsidy, so on regtest it steps down at
some height as the chain grows. Moving the tip back below that height is a
rate rise at a new tip, as a difficulty drop is on a public network.

1. A payment admitted at the lower rate stays in the mempools that hold it
   when the tip moves back, and the next block mines it.
2. A payment confirmed at the lower rate returns to the mempool when a
   reorganisation takes its block away, and is mined again.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = [
    "-coinbaseversion=7",
    "-wallettxversion=7",
    "-acceptnonstdtxn=0",
    "-gbtwithoutpeers=1",
]
# How far to look for the step.
MAX_HEIGHT = 3000


class NetRateStepTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def rate(self, n):
        return n.getfeerateinfo()["indexed_feerate_per_kcu"]

    def run_test(self):
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress()
        self.generatetoaddress(n0, 110, address)
        first = self.rate(n0)
        while self.rate(n0) == first:
            assert n0.getblockcount() < MAX_HEIGHT, f"rate {first} did not move"
            self.generatetoaddress(n0, 1, address, sync_fun=self.no_op)
        self.sync_blocks()
        h = n0.getblockcount()
        low = self.rate(n0)
        self.log.info(f"rate {first} at tip {h - 1}, {low} at tip {h}")
        assert low < first

        self.log.info("1. A payment admitted at the lower rate, then the tip moves back")
        t1 = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("1"))
        self.sync_mempools()
        tip = n0.getbestblockhash()
        for n in self.nodes:
            n.invalidateblock(tip)
            assert_equal(self.rate(n), first)
            assert t1 in n.getrawmempool()
        block = self.generatetoaddress(n1, 1, address)[0]
        assert t1 in n1.getblock(block)["tx"]
        assert_equal(wallet.gettransaction(t1)["confirmations"], 1)

        self.log.info("2. A payment confirmed at the lower rate, then a reorganisation")
        # Back above the step on the new chain.
        while self.rate(n0) == first:
            self.generatetoaddress(n0, 1, address)
        t2 = wallet.sendtoaddress(wallet.getnewaddress(), Decimal("2"))
        self.sync_mempools()
        mined = self.generatetoaddress(n1, 1, address)[0]
        assert t2 in n1.getblock(mined)["tx"]
        # Take away the block and the one before it: the tip asks the higher rate.
        before = n0.getblockhash(n0.getblockcount() - 1)
        for n in self.nodes:
            n.invalidateblock(before)
            assert_equal(self.rate(n), first)
            assert t2 in n.getrawmempool()
        block = self.generatetoaddress(n0, 1, address)[0]
        assert t2 in n0.getblock(block)["tx"]
        assert_equal(wallet.gettransaction(t2)["confirmations"], 1)


if __name__ == "__main__":
    NetRateStepTest().main()
