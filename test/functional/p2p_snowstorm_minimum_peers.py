#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Rounds open only with the minimum polled peers.

A node opens Snowstorm rounds when it can poll at least its minimum
(snowstorm::v2::rounds_may_open). On mainnet and testnet the minimum is the
sample size, so no round polls fewer than K; -snowstormminpolled lowers it on
regtest only, so that this test can run Snowstorm below regtest's K of 37. No
network-size estimate enters the decision.

- Sixteen nodes, each with the other fifteen as outbound peers, at a minimum of
  15: exactly the minimum. A payment freezes at every one of them.
- A seventeenth node with fourteen outbound peers, one below: it is off for
  the tip and says why, relays the payment it is given the ordinary way,
  answers the polls of a node that polls it, freezes nothing, and a block
  settles the payment.
- A double spend on the sixteen, parted and joined: every node ends on one
  side without a block.
- All twenty-five nodes, each with twenty-four peers, at a minimum of 24: a
  payment freezes at every one, and a double spend ends on one side.
"""
import time

from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODES = 25
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
    "-snowstormfetchtimeoutms=1000",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
]
# How long one side of a double spend gets to win, well past what a settled
# network takes.
SETTLE = 40
# The kinds of frame a node sends to answer a poll.
ANSWERS = ("match", "reply", "diff", "abstain")


class SnowstormMinimumPeersTest(SnowstormMesh, BitcoinTestFramework):
    job_slots = 5

    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.extra_args = [ARGS + ["-snowstormminpolled=15"]] * NODES

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def frozen(self, i):
        return self.info(self.nodes[i])["frozen"]["overlay_size"]

    def answers(self, i):
        sent = self.info(self.nodes[i])["diag"]["sent"]
        return sum(sent[kind]["frames"] for kind in ANSWERS)

    def link(self, indices):
        """Only `indices` linked, each to each"""
        self.disconnect_between(range(self.num_nodes))
        self.connect_mesh(indices)
        self.wait_for_pollable(indices, len(indices) - 1)

    def rate(self, atoms):
        return self.wallet._currency.from_atoms(atoms)

    def pay(self, sender, indices):
        txid = self.wallet.send_self_transfer(from_node=self.nodes[sender])["txid"]
        self.wait_until(lambda: all(txid in self.nodes[i].getrawmempool() for i in indices))
        return txid

    def network(self, indices, minimum):
        """Only `indices` linked, each to each, and Snowstorm on for a new tip"""
        self.link(indices)
        self.mine_until_on(indices)
        for i in indices:
            host = self.info(self.nodes[i])["host"]
            assert_equal(host["min_polled"], minimum)
            assert_equal(host["polled_per_round"], len(indices) - 1)
            assert host["rounds_may_open"]
            assert_equal(host["rounds_closed"], "")

    def freezes(self, indices):
        txid = self.pay(indices[0], indices)
        self.wait_until(lambda: all(self.frozen(i) >= 1 for i in indices), timeout=120)
        for i in indices:
            core = self.info(self.nodes[i])["core"]
            assert_equal(core["round_k"], len(indices) - 1)
        self.log.info("Froze at %d polled, threshold %d", len(indices) - 1,
                      self.info(self.nodes[indices[0]])["core"]["round_threshold"])
        self.mine_all_frozen(self.wallet, [self.nodes[i] for i in indices])
        return txid

    def double_spend(self, indices, split):
        """Part `indices`, spend one coin two ways with `split` of them on the
        first, join them, and wait for one side everywhere"""
        nodes = [self.nodes[i] for i in indices]
        self.disconnect_between(indices)
        self.wait_until(lambda: all(self.info(n)["host"]["pollable_peers"] == 0 for n in nodes))
        utxo = self.wallet.get_utxo()
        first = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(300000))
        second = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(600000))
        spends = [first["txid"], second["txid"]]
        for k, node in enumerate(nodes):
            node.sendrawtransaction((first if k < split else second)["hex"])
        height = nodes[0].getblockcount()
        self.connect_mesh(indices)
        start = time.time()

        def side():
            pools = [set(n.getrawmempool()) for n in nodes]
            for s in (0, 1):
                if all(spends[s] in pool and spends[1 - s] not in pool for pool in pools):
                    return s
            return None
        try:
            self.wait_until(lambda: side() is not None, timeout=SETTLE)
            # Frozen, not only held: every node froze the winner, in one overlay.
            self.wait_until(lambda: all(self.frozen(i) >= 1 for i in indices) and len(
                {self.info(n)["frozen"]["overlay_root"] for n in nodes}) == 1, timeout=SETTLE)
        except AssertionError:
            for i, n in zip(indices, nodes):
                pool = set(n.getrawmempool())
                self.log.info("node%d: first %s second %s frozen %d pollable %d", i,
                              spends[0] in pool, spends[1] in pool, self.frozen(i),
                              self.info(n)["host"]["pollable_peers"])
            raise
        # No block did this.
        assert all(n.getblockcount() == height for n in nodes)
        self.log.info("%d nodes, split %d-%d: side %d won in %.2fs", len(indices), split,
                      len(indices) - split, side(), time.time() - start)
        self.wait_for_pollable(indices, len(indices) - 1)
        self.mine_all_frozen(self.wallet, nodes)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.no_op)
        # Every node leaves initial block download from node 0 first.
        for i in range(1, NODES):
            self.connect_nodes(i, 0)
        self.sync_blocks()

        sixteen = list(range(16))
        self.log.info("Sixteen nodes, fifteen peers each, a minimum of 15: a payment freezes")
        self.network(sixteen, 15)
        self.freezes(sixteen)

        self.log.info("A node with fourteen peers, one below the minimum: off, and a block settles")
        below = 16
        for j in range(1, 15):
            self.connect_nodes(below, j)
        # Node 15 polls it, so that it has polls to answer.
        self.connect_nodes(15, below)
        self.sync_blocks(self.nodes[:17])
        self.wait_until(lambda: self.info(self.nodes[below])["host"]["pollable_peers"] == 14)
        self.wait_until(lambda: self.info(self.nodes[15])["host"]["pollable_peers"] == 16)
        tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_on_tip(sixteen, tip=tip)
        self.wait_on_tip([below], tip=tip, on=False)
        host = self.info(self.nodes[below])["host"]
        assert not host["rounds_may_open"]
        assert not host["exclusive_relay"]
        assert_equal(host["polled_per_round"], 14)
        assert_equal(host["rounds_closed"], "polled 14 of minimum 15")
        answered = self.answers(below)
        # It relays its payment the ordinary way, and the sixteen freeze it.
        txid = self.pay(below, sixteen + [below])
        self.wait_until(lambda: all(self.frozen(i) >= 1 for i in sixteen), timeout=120)
        self.wait_until(lambda: self.answers(below) > answered)
        assert_equal(self.frozen(below), 0)
        assert not self.info(self.nodes[below])["core"]["round_open"]
        blocks = self.mine_all_frozen(self.wallet, [self.nodes[i] for i in sixteen])
        assert txid in self.nodes[0].getblock(blocks[0])["tx"]
        self.wait_until(lambda: self.nodes[below].getbestblockhash() == blocks[1])
        assert txid not in self.nodes[below].getrawmempool()
        assert_equal(self.frozen(below), 0)

        self.log.info("A double spend on the sixteen, fifteen polled: one side")
        self.network(sixteen, 15)
        self.double_spend(sixteen, 8)
        self.double_spend(sixteen, 11)

        self.log.info("Twenty-five nodes, twenty-four peers each, a minimum of 24")
        every = list(range(NODES))
        self.disconnect_between(every)
        for i in every:
            self.restart_node(i, extra_args=ARGS + ["-snowstormminpolled=24"])
        self.connect_mesh(every)
        self.sync_blocks()
        self.network(every, 24)
        self.freezes(every)
        self.double_spend(every, 12)
        self.double_spend(every, 17)


if __name__ == "__main__":
    SnowstormMinimumPeersTest().main()
