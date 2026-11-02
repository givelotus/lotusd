#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A double spend still lands when links come up one at a time.

Rounds on loopback take under a millisecond, so while a mesh is forming a pair's
clock can reach the contested bound within about 100 ms, before a side has won. The
test repeats a split on 9 nodes, each on a fresh tip, opening one link at a time and
waiting for each handshake. A parallel join doesn't show this.

It needs a wall-clock floor under the bound, due in the core at contract v5.9. Until
then its 6-3 tries fail.
"""
import time

from feature_snowstorm_conflict import SnowstormConflictTest
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

MESH = 9
# How long one side gets to win, well past what a settled network takes.
SETTLE = 15


class SnowstormConflictSlowJoinTest(SnowstormConflictTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--attempts", type=int, default=12)

    def set_test_params(self):
        self.options.meshsize = MESH
        super().set_test_params()

    def join(self, *, wait=True):
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.connect_nodes(a, b)
        if wait:
            self.wait_for_peers()

    def side(self, txids):
        pools = [set(n.getrawmempool()) for n in self.nodes]
        for i in (0, 1):
            if all(txids[i] in pool and txids[1 - i] not in pool for pool in pools):
                return i
        return None

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200)
        self.sync_blocks()
        self.wait_for_peers()
        more = (MESH * 2) // 3
        unresolved = []
        for attempt in range(self.options.attempts):
            split = more if attempt % 2 == 0 else MESH - more
            self.part()
            utxo = self.wallet.get_utxo()
            first = self.wallet.create_self_transfer(
                utxo_to_spend=utxo, fee_rate=self.rate(300000))
            second = self.wallet.create_self_transfer(
                utxo_to_spend=utxo, fee_rate=self.rate(600000))
            for n in self.nodes[:split]:
                n.sendrawtransaction(first["hex"])
            for n in self.nodes[split:]:
                n.sendrawtransaction(second["hex"])
            self.join()
            txids = (first["txid"], second["txid"])
            start = time.time()
            won = None
            while won is None and time.time() - start < SETTLE:
                won = self.side(txids)
                time.sleep(0.05)
            self.log.info("Try %d, %d-%d: %s", attempt, split, MESH - split,
                          "unresolved" if won is None else f"side {won} won")
            if won is None:
                unresolved.append(attempt)
            tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
            self.wait_until(lambda: all(
                n.getbestblockhash() == tip and self.info(n)["tip"] == tip
                for n in self.nodes), timeout=60)
        assert_equal(unresolved, [])


if __name__ == "__main__":
    SnowstormConflictSlowJoinTest().main()
