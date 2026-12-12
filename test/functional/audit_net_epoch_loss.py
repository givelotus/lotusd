#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A payment made while two nodes are on different tips is still mined.

A wallet node and a miner find competing blocks at the same height and
connect: each keeps its own tip. A payment made on the wallet node then is
announced by a short id the miner may not be able to place. Once the miner
wins the tie and both are on one tip, the payment reaches the miner, at the
latest when the wallet node announces it again, and is mined.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = [
    "-coinbaseversion=7",
    "-wallettxversion=7",
    "-gbtwithoutpeers=1",
    "-testdisablehighbandwidthshorttx=0",
]


class NetEpochLossTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        n0, n1 = self.nodes
        wallet = n0.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress()
        addr1 = n1.get_wallet_rpc(self.default_wallet_name).getnewaddress()
        self.generatetoaddress(n0, 120, address)

        def pay(amount=Decimal("1")):
            return wallet.sendtoaddress(wallet.getnewaddress(), amount)

        self.log.info("Same tip: a payment relays")
        t = pay()
        self.wait_until(lambda: t in n1.getrawmempool(), timeout=30)
        self.generatetoaddress(n1, 1, addr1)

        self.log.info("The two nodes find competing blocks at the same height")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(n0, 1, address, sync_fun=self.no_op)
        self.generatetoaddress(n1, 1, addr1, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.wait_until(
            lambda: len(n0.getchaintips()) == 2 and len(n1.getchaintips()) == 2
        )
        assert n0.getbestblockhash() != n1.getbestblockhash()

        self.log.info("A payment is made on node0 during the tie")
        t = pay()

        self.log.info("The miner wins the tie; both are on one tip")
        self.generatetoaddress(n1, 1, addr1)
        if t not in n0.getrawmempool():
            raise AssertionError("the payment left node0's mempool")
        if t not in n1.getrawmempool():
            self.log.info("Not with the miner yet; node0 announces it again")
            n0.mockscheduler(16 * 60)
            self.wait_until(lambda: t in n1.getrawmempool(), timeout=30)
        block = self.generatetoaddress(n1, 1, addr1)[0]
        assert t in n1.getblock(block)["tx"]
        assert_equal(wallet.gettransaction(t)["confirmations"], 1)

        self.log.info("A later payment relays as usual")
        t2 = pay(Decimal("2"))
        self.wait_until(lambda: t2 in n1.getrawmempool(), timeout=30)


if __name__ == "__main__":
    NetEpochLossTest().main()
