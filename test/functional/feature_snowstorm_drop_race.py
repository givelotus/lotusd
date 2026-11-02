#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A tip change during a drop leaves the node's books straight.

The losing side holds a loser with a large cone of descendants. When the winner
freezes, a job removes them a step at a time, without keeping the mempool lock. While
it runs the test strikes the node with one of three: a block mined on it, a reorg on
it, or a block from the far side.

-checkmempool stays on, which is the framework's default, so a mempool the drop has
left inconsistent stops the node.
"""
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODES = 8
# The smaller side, so that its body is the one that loses.
LOSING = 3
CONE = 1200
ROUNDS = 6


class SnowstormDropRaceTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.rpc_timeout = 300
        self.extra_args = [[
            "-snowstorm=1",
            "-snowstormidlepollms=100",
            "-txreconfull=0",
            "-txreconinterval=0",
            "-txrelayfanoutmin=0",
            "-txrelayfanoutmax=0",
        ]] * NODES

    def setup_network(self):
        self.setup_nodes()
        self.join(wait=False)

    def info(self, node):
        return node.getsnowstorminfo()

    def join(self, *, wait=True):
        for a in range(NODES):
            for b in range(a + 1, NODES):
                self.connect_nodes(a, b)
        # A node in initial block download doesn't announce itself.
        if not wait:
            return
        self.wait_until(lambda: all(self.info(n)["host"]["peers"] >= NODES - 1
                                    for n in self.nodes), timeout=120)

    def part(self):
        for a in range(NODES):
            for b in range(a + 1, NODES):
                self.disconnect_nodes(a, b)
        self.wait_until(lambda: all(self.info(n)["host"]["peers"] == 0 for n in self.nodes))

    def conflict_with_cone(self):
        self.part()
        utxo = self.wallet.get_utxo()
        loser = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(300000))
        winner = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(1000000))
        losing, winning = self.nodes[:LOSING], self.nodes[LOSING:]
        fan = self.wallet.create_self_transfer_multi(
            utxos_to_spend=[loser["new_utxo"]], num_outputs=20)
        batch = [loser["hex"], fan["hex"]]
        tips = list(fan["new_utxos"])
        while len(batch) < CONE:
            next_tips = []
            for tip in tips:
                child = self.wallet.create_self_transfer(utxo_to_spend=tip)
                batch.append(child["hex"])
                next_tips.append(child["new_utxo"])
            tips = next_tips
        for node in losing:
            for tx in batch:
                node.sendrawtransaction(tx)
        for node in winning:
            node.sendrawtransaction(winner["hex"])
        return losing, winning

    def assert_clean(self, node):
        host = self.info(node)["host"]
        assert_equal(host["ghost_removals"], 0)
        assert_equal(host["contract_errors"], 0)
        self.wait_until(
            lambda: self.info(node)["host"]["shadow_size"] == node.getmempoolinfo()["size"])

    def strike(self, kind, victim, winning):
        if kind == 0:
            self.log.info("A block on the victim")
            self.generate(victim, 1, sync_fun=self.no_op)
        elif kind == 1:
            self.log.info("A reorg on the victim")
            tip = victim.getbestblockhash()
            victim.invalidateblock(tip)
            time.sleep(0.05)
            victim.reconsiderblock(tip)
        else:
            self.log.info("A block from the far side")
            self.generate(winning[0], 1, sync_fun=self.no_op)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.sync_blocks)
        self.wallet.rescan_utxos()
        began_in = 0
        for round_ in range(ROUNDS):
            losing, winning = self.conflict_with_cone()
            victim = losing[0]
            start = self.info(victim)["host"]["loser_steps"]
            self.join()
            began = False
            deadline = time.time() + 60
            while not began and time.time() < deadline:
                began = self.info(victim)["host"]["loser_steps"] > start
            self.log.info("Round %d: the drop %s", round_, "began" if began else "never began")
            began_in += began
            self.strike(round_ % 3, victim, winning)
            time.sleep(3)
            self.assert_clean(victim)
            # Back to one chain, an empty mempool and fresh coins for the next round.
            self.generate(self.nodes[0], 1, sync_fun=self.no_op)
            for node in self.nodes[1:]:
                self.connect_nodes(node.index, 0)
            self.wait_until(lambda: len({n.getbestblockhash() for n in self.nodes}) == 1,
                            timeout=180)
            self.generate(self.nodes[0], 1, sync_fun=self.sync_blocks)
            self.wallet.rescan_utxos()
        for node in self.nodes:
            self.assert_clean(node)
        # Timing decides how many rounds land inside a drop, but none would prove nothing.
        assert began_in > 0


if __name__ == "__main__":
    SnowstormDropRaceTest().main()
