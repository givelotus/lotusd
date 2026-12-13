#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A frozen absent member whose parent is absent too waits for it, then fills.

A member is absent on a node whose peers froze it before the node admitted its
body. Its body is then fetched again. A child whose parent is absent too can't be
admitted until the parent is: it waits for the parent's fetch (absent_parent_waits)
rather than being given up, which would leave the node without it until the next
block.

In the 38-node mesh that needs a freeze to overtake an admission, which only load
has brought about. Here a few nodes validate each relayed body a set time after
it is queued (-snowstormtestadmitdelayms, regtest only), with the wait settings
left at their defaults; bodies fetched for absent members go ahead, undelayed.

A delayed node takes the bodies of a frozen batch all at once, and admits a
chain a link or two at a time, one delay apart: a child validated before its
parent waits, and is queued again when the parent is in. A child still waiting
when its fetch times out gets one more attempt, a delay later, and is refused if
its parent is still missing. The rest of the mesh has frozen it, so the node
freezes it as an absent member. Only a link about five or more past what the
node has admitted is refused, so the batch the mesh freezes has to hold chains
longer than that. The chains here are several times that long, and are made
first and given to node 0 together, so the mesh freezes most of each chain in
one batch whatever the speed of the machine. Shorter chains given one
transaction at a time left it to the load on the machine whether a batch held
five links of a chain.

A burst that brought no absent child waiting for its parent is followed by
another, up to BURSTS of them.

The delayed nodes must then fill their absent members, children waiting for
parents, none given up, and come to the same frozen root as the rest with every
transaction. A delayed node may hold absent members for at most one fetch
timeout at a time.
"""
import json
import time

from test_framework.snowstorm import MESH_ARGS, MESH_JOB_SLOTS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

FETCH_TIMEOUT_MS = 5000
# Under the fetch timeout, and as near it as leaves room: the longer the delay,
# the likelier a freeze overtakes the admission.
ADMIT_DELAY_MS = 4500
# The delayed nodes: a few of the mesh.
DELAYED = range(MESH_SIZE - 6, MESH_SIZE)
CHAINS = 20
# Several times the links a delayed node admits before it refuses the rest.
DEPTH = 25
SETTLE_SECS = 120
# Most bursts sent for an absent child to wait for its parent.
BURSTS = 12


class SnowstormAbsentParentTest(SnowstormMesh, BitcoinTestFramework):
    # A mesh of 38 or more nodes: too heavy to run beside the default list.
    extended = True
    job_slots = MESH_JOB_SLOTS

    def add_options(self, parser):
        parser.add_argument("--admitdelayms", type=int, default=ADMIT_DELAY_MS)
        parser.add_argument("--chains", type=int, default=CHAINS)
        parser.add_argument("--depth", type=int, default=DEPTH)

    def set_test_params(self):
        self.num_nodes = MESH_SIZE
        self.setup_clean_chain = True
        self.common = MESH_ARGS + [
            "-snowstorm=1",
            "-snowstormidlepollms=100",
            f"-snowstormfetchtimeoutms={FETCH_TIMEOUT_MS}",
            "-txrelayfanoutmin=0",
            "-txrelayfanoutmax=0",
        ]
        self.extra_args = [self.common] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        delay = [f"-snowstormtestadmitdelayms={self.options.admitdelayms}"]
        self.extra_args = [self.common + (delay if i in DELAYED else [])
                           for i in range(self.num_nodes)]
        self.setup_nodes()
        self.connect_mesh()

    def complete(self, i, txids):
        node = self.nodes[i]
        info = self.info(node)
        return (info["idle"] and info["frozen_absent_members"] == 0
                and txids <= set(node.getrawmempool()))

    def report(self, txids):
        root0 = self.info(self.nodes[0])["frozen"]["overlay_root"]
        for i in DELAYED:
            node = self.nodes[i]
            info = self.info(node)
            self.log.info("node%d: absent members %d, frozen %s, missing %d, idle %s, "
                          "epoch %d, same root %s, overlay %d",
                          i, info["frozen_absent_members"],
                          {k: v for k, v in info["frozen"].items() if k.startswith("absent")},
                          len(txids - set(node.getrawmempool())), info["idle"],
                          info["epoch"], info["frozen"]["overlay_root"] == root0,
                          info["frozen"]["overlay_size"])

    def burst(self):
        chains, depth = self.options.chains, self.options.depth
        self.log.info("A burst of %d chains, %d deep, given to node 0", chains, depth)
        fan = self.wallet.create_self_transfer_multi(
            utxos_to_spend=[self.wallet.get_utxo()], num_outputs=chains)
        txs = [fan]
        tips = list(fan["new_utxos"])
        for _ in range(depth):
            level = [self.wallet.create_self_transfer(utxo_to_spend=utxo) for utxo in tips]
            txs += level
            tips = [tx["new_utxo"] for tx in level]
        # All made before any is sent, so the mesh sees the chains whole.
        for tx in txs:
            self.nodes[0].sendrawtransaction(tx["hex"])
        txids = {tx["txid"] for tx in txs}
        return txids

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 120, sync_fun=self.sync_blocks)
        self.turn_snowstorm_on()

        # How long each delayed node has had absent members, without a break
        since = {i: None for i in DELAYED}
        longest = {i: 0.0 for i in DELAYED}

        def watch():
            now = time.time()
            for i in DELAYED:
                absent = self.info(self.nodes[i])["frozen_absent_members"]
                if absent and since[i] is None:
                    since[i] = now
                elif not absent and since[i] is not None:
                    longest[i] = max(longest[i], now - since[i])
                    since[i] = None
            return all(self.complete(i, txids) for i in range(self.num_nodes))

        def delayed_counts():
            frozen = [self.info(self.nodes[i])["frozen"] for i in DELAYED]
            return (sum(f["absent"] for f in frozen),
                    sum(f.get("absent_parent_waits", 0) for f in frozen))

        for attempt in range(BURSTS):
            txids = self.burst()
            started = time.time()
            self.log.info("Every node freezes every transaction; the delayed nodes "
                          "fill their absent members within a fetch timeout")
            try:
                self.wait_until(watch, timeout=SETTLE_SECS)
            except AssertionError:
                for i in (0, DELAYED[0]):
                    self.log.info("node%d info %s", i,
                                  json.dumps(self.info(self.nodes[i]), default=str))
                raise
            finally:
                self.report(txids)
            absent, waits = delayed_counts()
            self.log.info("Burst %d complete after %.1fs; absent members held for at most %s; "
                          "delayed nodes: %d absent members, %d parent waits",
                          attempt + 1, time.time() - started,
                          {i: round(t, 1) for i, t in longest.items()}, absent, waits)
            if waits:
                break
            if attempt + 1 < BURSTS:
                # A completed burst is mineable on every node. Clear it before
                # trying again so earlier attempts do not fill the small test
                # mempools.
                self.generate(self.wallet, 1, sync_fun=self.sync_blocks)
                self.wait_until(lambda: all(
                    node.getmempoolinfo()["size"] == 0 for node in self.nodes
                ))

        infos = [self.info(n) for n in self.nodes]
        assert_equal(len({i["frozen"]["overlay_root"] for i in infos}), 1)
        # Which delayed nodes freeze absent members depends on when each epoch
        # freezes, so the path is required of the delayed nodes together.
        frozen = [infos[i]["frozen"] for i in DELAYED]
        assert sum(f["absent"] for f in frozen) > 0, "no delayed node froze an absent member"
        assert sum(f.get("absent_parent_waits", 0) for f in frozen) > 0, \
            "no absent child waited for an absent parent"
        for f in frozen:
            assert_equal(f["absent_given_up"], 0)
            assert_equal(f["absent_filled"], f["absent"])
        # A frozen absent member is asked of one peer at a time, each given one
        # fetch timeout; here the first peer asked has it.
        for i, held in longest.items():
            assert held <= FETCH_TIMEOUT_MS / 1000, \
                f"node{i} held absent members for {held:.1f}s, past the fetch timeout"

        self.log.info("The delay is refused when it's out of range")
        node = self.nodes[DELAYED[0]]
        self.stop_node(node.index)
        for value in (-1, 60001):
            node.assert_start_raises_init_error(
                [f"-snowstormtestadmitdelayms={value}"],
                "Error: -snowstormtestadmitdelayms requires regtest and a delay of 0 to 60000 ms.")


if __name__ == "__main__":
    SnowstormAbsentParentTest().main()
