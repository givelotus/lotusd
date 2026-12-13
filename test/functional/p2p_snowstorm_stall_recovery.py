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

The test asserts the transaction reaches every node that is in step before any
block. A node out of step waits for the tip (contract v5.36), so one left behind
an earlier epoch is logged as lagging rather than failed. One block then follows,
and every node, a lagging one too, must take it, come to the same frozen root and
have the transaction, in the block or frozen on the new tip, within a bounded
number of rounds.
"""
import time

from test_framework.authproxy import JSONRPCException
from test_framework.snowstorm import MESH_ARGS, MESH_JOB_SLOTS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

RELAY_AFTER = 5
PAIRS = 500
BURST = 10000
#: After the block, every node comes to one root within this many rounds, each
#: at most the core's max_round_duration.
CATCH_UP_ROUNDS = 8
MAX_ROUND_SECS = 16


class SnowstormStallRecoveryTest(SnowstormMesh, BitcoinTestFramework):
    # A mesh of 38 or more nodes: too heavy to run beside the default list.
    extended = True
    job_slots = MESH_JOB_SLOTS

    def set_test_params(self):
        self.num_nodes = MESH_SIZE
        self.setup_clean_chain = True
        self.rpc_timeout = 300
        self.extra_args = [MESH_ARGS + [
            # Room for the burst.
            "-maxmempool=100",
            "-snowstorm=1",
            "-snowstormidlepollms=100",
            f"-snowstormstalledrelaysecs={RELAY_AFTER}",
            "-snowstormfetchtimeoutms=1000",
            "-checkmempool=0",
            "-txrelayfanoutmin=0",
            "-txrelayfanoutmax=0",
        ]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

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
        lagging = self.wait_for_relay(txid)
        infos = [self.info(n) for n in self.nodes]
        self.log.info("%s: on every node in step after %.1fs, lagging %s. frozen %s then %s, "
                      "relayed %s", label, time.time() - started, lagging, before,
                      [i["frozen"]["overlay_size"] for i in infos],
                      [i["host"]["stalled_relay_bodies"] for i in infos])
        self.mine_and_catch_up(txid, lagging, label)

    def wait_for_relay(self, txid):
        """Until every node in step has txid. Returns the nodes out of step without it.

        A node is out of step when its epoch is behind every node that has txid.
        """
        def missing():
            return [i for i, n in enumerate(self.nodes) if txid not in n.getrawmempool()]
        try:
            self.wait_until(lambda: not missing(), timeout=RELAY_AFTER + 60)
            return []
        except AssertionError:
            pass
        left = missing()
        epochs = [self.info(n)["epoch"] for n in self.nodes]
        lowest_with = min(e for i, e in enumerate(epochs) if i not in left)
        in_step = [i for i in left if epochs[i] >= lowest_with]
        assert not in_step, f"nodes {in_step} are in step without {txid}"
        for i in left:
            self.log.info("node%d is lagging: epoch %d, the nodes with the transaction %d or later",
                          i, epochs[i], lowest_with)
        return left

    def mine_and_catch_up(self, txid, lagging, label):
        """Mine one block; every node takes it, comes to one frozen root and has txid.

        Freezing may have stopped before txid froze, so the block needn't hold it. Then
        every node must have it frozen on the new tip, in its block template.
        """
        miner = next(n for i, n in enumerate(self.nodes) if i not in lagging)
        block = self.generate(miner, 1, sync_fun=self.no_op)[0]
        mined = txid in miner.getblock(block)["tx"]
        started = time.time()

        def has(node):
            return mined or txid in {t["txid"] for t in node.getblocktemplate()["transactions"]}

        def caught_up():
            if any(n.getbestblockhash() != block for n in self.nodes):
                return False
            infos = [self.info(n) for n in self.nodes]
            return (all(i["tip"] == block and i["idle"] for i in infos)
                    and len({i["frozen"]["overlay_root"] for i in infos}) == 1
                    and all(has(n) for n in self.nodes))
        self.wait_until(caught_up, timeout=CATCH_UP_ROUNDS * MAX_ROUND_SECS)
        self.log.info("%s: one block (%s the transaction), then one root on every node "
                      "after %.1fs", label, "with" if mined else "without", time.time() - started)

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
        self.turn_snowstorm_on()
        # A block needn't clear the flood, so what comes later spends coins it left.
        self.mature = self.wallet.get_utxo()
        self.coins = self.make_coins(PAIRS + 3)
        self.spare = self.coins[PAIRS:]
        self.conflict_flood()
        self.chained_burst()


if __name__ == "__main__":
    SnowstormStallRecoveryTest().main()
