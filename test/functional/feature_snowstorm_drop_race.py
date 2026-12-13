#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A tip change during a drop leaves the node's books straight.

One side holds a spend with a large cone of descendants, and the other a conflicting
spend alone. When one of them freezes, a job removes the other, with its cone a step
at a time, without keeping the mempool lock. While
it runs the test strikes the node with one of three: a block mined on it, a reorg on
it, or a block from the far side.

-checkmempool is on, so a mempool the drop has left inconsistent stops the node.
"""
import time

from test_framework.snowstorm import MESH_ARGS, MESH_JOB_SLOTS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

# The side holding the cone.
CONE_NODES = 3
# Large enough to take many steps, small enough for 38 nodes on one machine.
CONE = 600
# One of each strike.
ROUNDS = 3


class SnowstormDropRaceTest(SnowstormMesh, BitcoinTestFramework):
    # A mesh of 38 or more nodes: too heavy to run beside the default list.
    extended = True
    job_slots = MESH_JOB_SLOTS

    def set_test_params(self):
        self.num_nodes = MESH_SIZE
        self.setup_clean_chain = True
        self.rpc_timeout = 300
        self.extra_args = [MESH_ARGS + [
            "-snowstorm=1",
            "-snowstormidlepollms=100",
            "-txrelayfanoutmin=0",
            "-txrelayfanoutmax=0",
            "-checkmempool=1",
            # Room for the cone.
            "-maxmempool=50",
        ]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

    def join(self):
        self.connect_mesh()
        self.wait_for_pollable()

    def part(self):
        self.disconnect_between(range(self.num_nodes))
        self.wait_until(lambda: all(self.info(n)["host"]["peers"] == 0 for n in self.nodes))

    def conflict_with_cone(self):
        self.part()
        utxo = self.wallet.get_utxo()
        cone_root = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(300000))
        single = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=self.wallet._currency.from_atoms(1000000))
        cone_side, single_side = self.nodes[:CONE_NODES], self.nodes[CONE_NODES:]
        fan = self.wallet.create_self_transfer_multi(
            utxos_to_spend=[cone_root["new_utxo"]], num_outputs=20)
        batch = [cone_root["hex"], fan["hex"]]
        tips = list(fan["new_utxos"])
        while len(batch) < CONE:
            next_tips = []
            for tip in tips:
                child = self.wallet.create_self_transfer(utxo_to_spend=tip)
                batch.append(child["hex"])
                next_tips.append(child["new_utxo"])
            tips = next_tips
        for node in cone_side:
            for tx in batch:
                node.sendrawtransaction(tx)
        for node in single_side:
            node.sendrawtransaction(single["hex"])
        return cone_side, single_side

    def assert_clean(self, node):
        host = self.info(node)["host"]
        assert_equal(host["ghost_removals"], 0)
        assert_equal(host["contract_errors"], 0)
        # The shadow covers the mempool and the holding set: a node that lost the
        # vote can still hold the losing body.
        def straight():
            host = self.info(node)["host"]
            return host["shadow_size"] == node.getmempoolinfo()["size"] + host["held_size"]
        try:
            self.wait_until(straight)
        except AssertionError:
            host = self.info(node)["host"]
            self.log.info("node%d: shadow=%d mempool=%d held=%d", node.index,
                          host["shadow_size"], node.getmempoolinfo()["size"],
                          host["held_size"])
            raise

    def strike(self, kind, victim, far):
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
            self.generate(far, 1, sync_fun=self.no_op)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.sync_blocks)
        self.turn_snowstorm_on()
        self.wallet.rescan_utxos()
        began_in = 0
        for round_ in range(ROUNDS):
            cone_side, single_side = self.conflict_with_cone()
            # Which side loses is the vote's. The victim is a node of the side
            # whose drop starts first, and the far side is the other.
            sides = {"cone": (cone_side[0], single_side[0]),
                     "single spend": (single_side[0], cone_side[0])}
            starts = {side: self.info(node)["host"]["loser_steps"]
                      for side, (node, _) in sides.items()}
            self.join()
            began = None
            deadline = time.time() + 60
            while began is None and time.time() < deadline:
                for side, (node, _) in sides.items():
                    if self.info(node)["host"]["loser_steps"] > starts[side]:
                        began = side
            self.log.info("Round %d: the drop %s", round_,
                          f"began on the {began} side" if began else "never began")
            victim, far = sides[began or "cone"]
            began_in += began is not None
            self.strike(round_ % 3, victim, far)
            time.sleep(3)
            self.assert_clean(victim)
            # Back to one chain, an empty mempool and fresh coins for the next round,
            # on a tip the whole mesh turns Snowstorm on for.
            self.generate(self.nodes[0], 1, sync_fun=self.no_op)
            self.connect_mesh()
            self.wait_until(lambda: len({n.getbestblockhash() for n in self.nodes}) == 1,
                            timeout=180)
            self.turn_snowstorm_on()
            self.wallet.rescan_utxos()
        for node in self.nodes:
            self.assert_clean(node)
        # Timing decides how many rounds land inside a drop, but none would prove nothing.
        assert began_in > 0


if __name__ == "__main__":
    SnowstormDropRaceTest().main()
