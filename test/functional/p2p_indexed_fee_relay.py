#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A payment at the indexed relay fee travels from node to node.

On the launch issuance rules a node asks, of every transaction it admits, the
transaction's cost at the rate it publishes for its tip. That holds for a
transaction a peer sends exactly as for one submitted over RPC: the node that
receives a payment from a peer prices it from the outputs it spends, admits
it, and a block it then mines includes it. Transactions returned to the
mempool when their block is disconnected are priced the same way.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class IndexedFeeRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
            ]
        ] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def prepare(self, wallet, outputs):
        node = self.nodes[0]
        prepared = wallet.walletcreatefundednativepsbt(outputs)
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        return node.finalizepsbt(signed["psbt"])["hex"], prepared["fee"]

    def run_test(self):
        sender, miner = self.nodes
        wallet = sender.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        sender.createwallet("recipient")
        recipient = sender.get_wallet_rpc("recipient")
        self.generatetoaddress(sender, 110, address)
        miner_address = miner.get_wallet_rpc(self.default_wallet_name).getnewaddress(
            "mine", "native"
        )
        assert_equal(
            sender.getfeerateinfo()["indexed_feerate_per_kcu"],
            miner.getfeerateinfo()["indexed_feerate_per_kcu"],
        )

        self.log.info("A payment submitted on one node reaches its peer's mempool")
        dest = recipient.getnewaddress("payment", "native")
        raw, fee = self.prepare(wallet, [{dest: Decimal("1.000000")}])
        txid = sender.sendrawtransaction(raw)
        self.sync_mempools()
        assert_equal(miner.getrawmempool(), [txid])
        entry = miner.getmempoolentry(txid)
        assert_equal(entry["fees"]["base"], fee)

        self.log.info("The peer mines it")
        block = self.generatetoaddress(miner, 1, miner_address)[0]
        assert txid in miner.getblock(block)["tx"]
        assert_equal(recipient.getreceivedbyaddress(dest), Decimal("1"))

        self.log.info("A second payment relays the same way")
        dest2 = recipient.getnewaddress("second", "native")
        raw2, _ = self.prepare(wallet, [{dest2: Decimal("2.000000")}])
        txid2 = sender.sendrawtransaction(raw2)
        self.sync_mempools()
        assert_equal(miner.getrawmempool(), [txid2])

        self.log.info("Transactions of a disconnected block return to the mempool")
        before = set(miner.getrawmempool())
        assert before
        block = self.generatetoaddress(miner, 1, miner_address)[0]
        assert_equal(miner.getrawmempool(), [])
        for node in self.nodes:
            node.invalidateblock(block)
        assert_equal(set(miner.getrawmempool()), before)
        assert_equal(set(sender.getrawmempool()), before)


if __name__ == "__main__":
    IndexedFeeRelayTest().main()
