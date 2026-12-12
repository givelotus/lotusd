#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A fee computed from a published rate stays acceptable when the rate moves.

The relay fee rate of a block follows that block's work, so it can move by a
unit at any tip. A node publishes the highest rate of its last 10 tips and
accepts the lowest. On the regtest launch rules the rate of a block steps
down by four (one unit of the fee floor's base rate) at fixed heights; H is the first such height after block 1210,
and moving the tip back below H is a rate rise at a new tip. Three default
nodes:

- a pending wallet payment made at tip H stays in every mempool when the tip
  moves back to H - 1, where every block asks the higher rate, and is still
  there after a restart reloads the mempool;
- the same payment, once confirmed, returns to every mempool when its block
  and block H are disconnected;
- a payment made below the step stays when the tip moves up across it;
- a transaction paying exactly the accepted (lowest) rate is admitted and
  relayed while the published rate is higher, and the published rate follows
  once the window has passed the step;
- a transaction paying far more than the required fee is refused by
  testmempoolaccept whether it is tested alone or with another.
"""

import re
from decimal import Decimal

from test_framework.messages import COutPoint
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    new_v7_tx,
    v2_op_true_txout,
    v7_input,
)

WINDOW = 10


class LaunchFeeRateWindowTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-testdisablehighbandwidthshorttx=0", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ] * 3
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def rates(self, node):
        info = node.getfeerateinfo()
        return (
            info["indexed_feerate_per_kcu"],
            info["indexed_feerate_accepted_per_kcu"],
        )

    def pay(self):
        node = self.nodes[0]
        dest = self.wallet.getnewaddress("payment", "native")
        prepared = self.wallet.walletcreatefundednativepsbt([{dest: Decimal("1")}])
        signed = self.wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        return node.sendrawtransaction(node.finalizepsbt(signed["psbt"])["hex"])

    def on_all(self, method, *args):
        for node in self.nodes:
            getattr(node, method)(*args)

    def assert_in_all_mempools(self, txid):
        for node in self.nodes:
            assert txid in node.getrawmempool(), f"node{node.index} lost {txid}"

    def run_test(self):
        node, peer, far = self.nodes
        self.wallet = node.get_wallet_rpc(self.default_wallet_name)
        address = self.wallet.getnewaddress("fund", "native")
        op_true = MiniWalletV7(node)
        self.generate(op_true, 110)
        self.generatetoaddress(node, 1100, address)
        # The last ten blocks ask one rate. The rate is four times the fee
        # floor's base rate, so the next step is four units down.
        high = self.rates(node)[0]
        low = high - 4
        assert_equal(self.rates(node), (high, high))
        while self.rates(node)[1] == high:
            self.generatetoaddress(node, 1, address)
        step = node.getblockcount()
        step_hash = node.getbestblockhash()
        self.log.info(f"Block {step} asks {low}; the blocks before it ask {high}")
        assert_equal(self.rates(node), (high, low))
        assert_equal(self.rates(far), (high, low))

        self.log.info("A pending payment survives the tip moving below the step")
        txid = self.pay()
        self.sync_mempools()
        self.on_all("invalidateblock", step_hash)
        assert_equal(self.rates(node), (high, high))
        self.assert_in_all_mempools(txid)

        self.log.info("And a restart that reloads the mempool")
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        assert txid in peer.getrawmempool()

        self.log.info("A payment made below the step stays when the tip crosses it")
        below = self.pay()
        self.sync_mempools()
        self.on_all("reconsiderblock", step_hash)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), step_hash)
        self.assert_in_all_mempools(txid)
        self.assert_in_all_mempools(below)

        self.log.info("A confirmed payment returns after a two-block reorganisation")
        block = self.generatetoaddress(far, 1, address)[0]
        assert txid in far.getblock(block)["tx"]
        assert self.wallet.gettransaction(txid)["confirmations"] == 1
        self.on_all("invalidateblock", step_hash)
        self.assert_in_all_mempools(txid)
        self.assert_in_all_mempools(below)
        assert_equal(self.wallet.gettransaction(txid)["confirmations"], 0)
        self.on_all("reconsiderblock", step_hash)
        self.sync_blocks()
        assert_equal(node.getrawmempool(), [])

        self.log.info("The accepted rate is the lowest of the window")
        assert_equal(self.rates(node), (high, low))
        utxo = op_true.get_utxo()

        def build(fee):
            tx = new_v7_tx()
            tx.vin = [
                v7_input(COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE)
            ]
            tx.vout = [v2_op_true_txout(utxo["value"] - fee)]
            return tx.serialize().hex()

        refused = node.testmempoolaccept([build(1)], 0)[0]
        details = refused.get("reject-details", refused["reject-reason"])
        required = int(re.search(r"required=(\d+)", details).group(1))
        assert_equal(int(re.search(r"rate=(\d+)", details).group(1)), low)
        assert_equal(node.testmempoolaccept([build(required - 1)], 0)[0]["allowed"], False)
        exact = node.sendrawtransaction(build(required), 0)
        self.sync_mempools()
        self.assert_in_all_mempools(exact)

        self.log.info("The published rate follows once the window is past the step")
        self.generatetoaddress(node, step + WINDOW - 2 - node.getblockcount(), address)
        assert_equal(self.rates(node), (high, low))
        self.generatetoaddress(node, 1, address)
        assert_equal(node.getblockcount(), step + WINDOW - 1)
        assert_equal(self.rates(node), (low, low))
        assert_equal(self.rates(far), (low, low))

        self.log.info("The fee cap is the same for one transaction and for several")
        costly = []
        for _ in range(2):
            utxo = op_true.get_utxo()
            costly.append(build(1000 * required))
        for txs in ([costly[0]], costly):
            verdict = node.testmempoolaccept(txs)[0]
            assert_equal(verdict["allowed"], False)
            assert_equal(verdict["reject-reason"], "max-fee-exceeded")


if __name__ == "__main__":
    LaunchFeeRateWindowTest().main()
