#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a node has reaches its peers even after its rounds have stopped.

Two sequences have stopped a network's freezing until the next block: a flood of
conflicting pairs, each side given to different nodes, and an honest chained burst
given to one node. Reconciliation can't cross that stall, and in exclusive mode no
ordinary relay goes round it, so an unrelated transaction stays on the node that
took it. Contract v5.11's §1.5 item 13 relays it once it's old enough.

The test asserts the transaction arrives everywhere. It only logs frozen counts,
since whether freezing recovers is an open question in the contract.
"""
import time

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

RELAY_AFTER = 5
NODES = 8
PAIRS = 500
BURST = 10000


class SnowstormStallRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.rpc_timeout = 300
        self.extra_args = [[
            "-snowstorm=1",
            "-snowstormidlepollms=100",
            f"-snowstormstalledrelaysecs={RELAY_AFTER}",
            "-snowstormfetchtimeoutms=1000",
            "-checkmempool=0",
            "-txreconfull=0",
            "-txreconinterval=0",
            "-txrelayfanoutmin=0",
            "-txrelayfanoutmax=0",
        ]] * NODES

    def setup_network(self):
        self.setup_nodes()
        for a in range(NODES):
            for b in range(a + 1, NODES):
                self.connect_nodes(a, b)

    def info(self, node):
        return node.getsnowstorminfo()

    def wait_for_peers(self):
        self.wait_until(lambda: all(self.info(n)["host"]["in_rounds"] for n in self.nodes),
                        timeout=60)

    def make_coins(self, count):
        for _ in range(count // 200 + 1):
            fan = self.wallet.create_self_transfer_multi(
                utxos_to_spend=[self.wallet.get_utxo()], num_outputs=200)
            self.nodes[0].sendrawtransaction(fan["hex"])
        self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks)
        self.wallet.rescan_utxos()
        # A rescan brings it back.
        self.wallet.get_utxo(txid=self.mature["txid"], vout=self.mature["vout"])
        return [self.wallet.get_utxo() for _ in range(count)]

    def assert_unrelated_arrives(self, label):
        before = [self.info(n)["frozen"]["overlay_size"] for n in self.nodes]
        tx = self.wallet.create_self_transfer(utxo_to_spend=self.spare.pop())
        txid = self.nodes[-1].sendrawtransaction(tx["hex"])
        started = time.time()
        self.wait_until(lambda: all(txid in n.getrawmempool() for n in self.nodes),
                        timeout=RELAY_AFTER + 60)
        infos = [self.info(n) for n in self.nodes]
        self.log.info("%s: everywhere after %.1fs. frozen %s then %s, relayed %s", label,
                      time.time() - started, before,
                      [i["frozen"]["overlay_size"] for i in infos],
                      [i["host"]["stalled_relay_bodies"] for i in infos])

    def clear(self):
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(n.getbestblockhash() == block for n in self.nodes),
                        timeout=120)

    def conflict_flood(self):
        utxos = self.coins[:PAIRS]
        one, other = self.nodes[:3], self.nodes[3:]
        for utxo in utxos:
            a = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(300000))
            b = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(1000000))
            for node, tx in [(n, a) for n in one] + [(n, b) for n in other]:
                try:
                    node.sendrawtransaction(tx["hex"], maxfeerate=0)
                except JSONRPCException:
                    pass  # The pair's other side reached this node first.
        self.assert_unrelated_arrives("conflict flood")

    def chained_burst(self):
        root = self.wallet.create_self_transfer(utxo_to_spend=self.mature)
        self.nodes[0].sendrawtransaction(root["hex"])
        fan = self.wallet.create_self_transfer_multi(
            utxos_to_spend=[root["new_utxo"]], num_outputs=20)
        self.nodes[0].sendrawtransaction(fan["hex"])
        tips = list(fan["new_utxos"])
        made = 0
        while made < BURST:
            next_tips = []
            for utxo in tips:
                tx = self.wallet.create_self_transfer(utxo_to_spend=utxo)
                self.nodes[0].sendrawtransaction(tx["hex"])
                next_tips.append(tx["new_utxo"])
                made += 1
            tips = next_tips
        self.assert_unrelated_arrives("chained burst")

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.sync_blocks)
        self.wait_for_peers()
        # A block needn't clear the flood, so what comes later spends coins it left.
        self.mature = self.wallet.get_utxo()
        self.coins = self.make_coins(PAIRS + 3)
        self.spare = self.coins[PAIRS:]
        self.conflict_flood()
        self.clear()
        self.chained_burst()


if __name__ == "__main__":
    SnowstormStallRecoveryTest().main()
