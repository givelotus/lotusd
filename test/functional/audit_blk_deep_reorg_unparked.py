#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A reorganisation 100 blocks deep, across coinbase maturity, completes.

Two launch-rule nodes without a quorum mine apart, each with payments in its
blocks: one 100 blocks, the other 130. When they reconnect, the first moves
to the longer chain. Both then agree on the tip, its monetary state, the
relay fee rate and the coin set. The payments the shorter chain had
confirmed return to the first node's mempool, are mined in its next block,
and the other node accepts that block.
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


class DeepReorgUnparkedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        a, b = self.nodes
        wa = a.get_wallet_rpc(self.default_wallet_name)
        wb = b.get_wallet_rpc(self.default_wallet_name)
        addr_a = wa.getnewaddress()
        addr_b = wb.getnewaddress()
        self.generatetoaddress(a, 110, addr_a)
        self.generatetoaddress(b, 110, addr_b)
        self.disconnect_nodes(0, 1)

        self.log.info("A: 100 blocks with payments; B: 130 blocks with payments")
        paid_a = []
        for i in range(100):
            if i % 10 == 0:
                paid_a.append(wa.sendtoaddress(wa.getnewaddress(), Decimal("1.5")))
            self.generatetoaddress(a, 1, addr_a, sync_fun=self.no_op)
        for i in range(130):
            if i % 10 == 0:
                wb.sendtoaddress(wb.getnewaddress(), Decimal("1.25"))
            self.generatetoaddress(b, 1, addr_b, sync_fun=self.no_op)
        tip_b = b.getbestblockhash()
        assert_equal(a.getblockcount(), 320)
        assert_equal(b.getblockcount(), 350)
        assert_equal(a.getrawmempool(), [])
        assert_equal(b.getrawmempool(), [])

        self.log.info("Reconnect: A reorganises 100 blocks deep")
        self.connect_nodes(0, 1)
        self.wait_until(lambda: a.getbestblockhash() == tip_b, timeout=120)
        assert "parked" not in [t["status"] for t in a.getchaintips()]
        assert_equal(a.getblockmonetarystate(tip_b), b.getblockmonetarystate(tip_b))
        assert_equal(
            a.getfeerateinfo()["indexed_feerate_per_kcu"],
            b.getfeerateinfo()["indexed_feerate_per_kcu"],
        )
        assert_equal(a.gettxoutsetinfo()["hash_serialized"], b.gettxoutsetinfo()["hash_serialized"])

        self.log.info("A's confirmed payments spend shared coins and return to the mempool")
        pool_a = set(a.getrawmempool())
        returned = [t for t in paid_a if t in pool_a]
        self.log.info(f"{len(returned)} of {len(paid_a)} of A's payments returned")
        assert_equal(len(returned), len(paid_a))

        self.log.info("A mines them again; the two nodes agree afterwards")
        h = self.generatetoaddress(a, 1, addr_a)[0]
        mined = a.getblock(h)["tx"]
        assert all(t in mined for t in paid_a)
        assert_equal(b.getbestblockhash(), h)
        assert_equal(a.getrawmempool(), [])
        assert_equal(b.getrawmempool(), [])
        assert_equal(a.gettxoutsetinfo()["hash_serialized"], b.gettxoutsetinfo()["hash_serialized"])
        for t in paid_a:
            assert_equal(wa.gettransaction(t)["confirmations"], 1)


if __name__ == "__main__":
    DeepReorgUnparkedTest().main()
