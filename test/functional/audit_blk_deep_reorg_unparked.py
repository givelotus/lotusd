#!/usr/bin/env python3
"""Audit: with work-based unparking on, a 130-block reorg under launch rules
(across coinbase maturity, with payments on both sides) completes and both
nodes agree on tip, monetary state and mempool."""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class DeepReorgUnparked(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-regtestlaunchissuance",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
                "-automaticunparking=1",
            ]
        ] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def pay(self, node, wallet, amount):
        dest = wallet.getnewaddress("p", "native")
        prepared = wallet.walletcreatefundednativepsbt([{dest: Decimal(amount)}])
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        return node.sendrawtransaction(node.finalizepsbt(signed["psbt"])["hex"])

    def run_test(self):
        a, b = self.nodes
        wa = a.get_wallet_rpc(self.default_wallet_name)
        wb = b.get_wallet_rpc(self.default_wallet_name)
        addr_a = wa.getnewaddress("m", "native")
        addr_b = wb.getnewaddress("m", "native")
        self.generatetoaddress(a, 110, addr_a)
        self.generatetoaddress(b, 110, addr_b)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)

        self.log.info("A: 100 blocks with payments; B: 130 blocks with payments")
        txs_a = []
        for i in range(100):
            if i % 10 == 0:
                txs_a.append(self.pay(a, wa, "1.5"))
            self.generatetoaddress(a, 1, addr_a, sync_fun=self.no_op)
        pending_a = self.pay(a, wa, "2.5")
        for i in range(130):
            if i % 10 == 0:
                self.pay(b, wb, "1.25")
            self.generatetoaddress(b, 1, addr_b, sync_fun=self.no_op)
        tip_b = b.getbestblockhash()
        assert_equal(a.getblockcount(), 320)
        assert_equal(b.getblockcount(), 350)

        self.log.info("Connect: A must reorganise 100 blocks deep")
        self.connect_nodes(0, 1)
        self.wait_until(lambda: a.getbestblockhash() == tip_b, timeout=120)
        assert_equal(
            a.getblockmonetarystate(tip_b), b.getblockmonetarystate(tip_b)
        )
        assert_equal(
            a.getfeerateinfo()["indexed_feerate_per_kcu"],
            b.getfeerateinfo()["indexed_feerate_per_kcu"],
        )
        pool_a = set(a.getrawmempool())
        self.log.info(
            f"A mempool after reorg: {len(pool_a)} txs; "
            f"{sum(t in pool_a for t in txs_a)}/{len(txs_a)} of its confirmed payments returned, "
            f"pending returned: {pending_a in pool_a}"
        )
        self.sync_mempools(timeout=60)
        h = self.generatetoaddress(b, 1, addr_b)[0]
        assert_equal(a.getbestblockhash(), h)
        self.log.info(f"after next block: mempool A={len(a.getrawmempool())} B={len(b.getrawmempool())}")
        self.log.info(f"gettxoutsetinfo equal: {a.gettxoutsetinfo()['hash_serialized'] == b.gettxoutsetinfo()['hash_serialized']}")


if __name__ == "__main__":
    DeepReorgUnparked().main()
