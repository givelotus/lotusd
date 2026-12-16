#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Readers under Snowstorm.

Eight nodes in a full mesh, each with its full sample of seven, freeze on
every tip.

- Readers of one confirmed coin and a spender of that coin are not in
  conflict: all of them freeze and are mined in one block.
- Once a spend of a coin is frozen, a new reader of that coin is still
  admitted and frozen in a later layer, and mined in the same block when a
  template takes both layers.
- When a block mines only up to the spend, the dead reader is evicted,
  carry-over keeps layers before the reader's layer, its own layer and later
  layers start over and re-freeze on the new tip, and a template built from
  those layers connects.
"""

from test_framework.address import ADDRESS_ECREG_UNSPENDABLE
from test_framework.messages import COutPoint
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    new_v7_tx,
    v2_op_true_txout,
    v7_input,
    v7_read,
)

SIZE = 7
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    f"-snowstormsamplesize={SIZE}",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
]


class SnowstormReadsTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = SIZE + 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

    def overlay_size(self, node):
        return self.info(node)["frozen"]["overlay_size"]

    def batch_sizes(self, node):
        return [b["size"] for b in self.info(node)["batches"]]

    def wait_chain(self, sizes):
        self.wait_until(
            lambda: all(self.batch_sizes(n) == sizes for n in self.nodes),
            timeout=120,
        )
        chains = {
            tuple((b["epoch"], b["size"], b["prefix_root"], b["overlay_root"])
                  for b in self.info(n)["batches"])
            for n in self.nodes
        }
        assert_equal(len(chains), 1)

    def counters(self):
        return [
            (self.info(n)["frozen"]["batches"], self.info(n)["frozen"]["carried"])
            for n in self.nodes
        ]

    def transfer(self, utxo, reads=()):
        tx = new_v7_tx()
        tx.vin = [v7_input(COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE)]
        tx.vin += [v7_read(read) for read in reads]
        tx.vout = [v2_op_true_txout(utxo["value"] - MiniWalletV7.FEE)]
        return tx

    def take(self, txid):
        for i, utxo in enumerate(self.wallet._utxos):
            if utxo["txid"] == txid and utxo["vout"] == 0:
                return self.wallet._utxos.pop(i)
        raise AssertionError(f"no wallet coin {txid}:0")

    def mined(self, txids):
        """Every node's chain holds txids, in blocks above the start height."""
        tip = self.nodes[0].getbestblockhash()
        found = set()
        block = tip
        for _ in range(4):
            info = self.nodes[0].getblock(block)
            found.update(info["tx"][1:])
            block = info["previousblockhash"]
        return set(txids) <= found

    def run_test(self):
        node0 = self.nodes[0]
        self.legacy = MiniWallet(node0)
        self.generate(self.legacy, 130)
        self.turn_snowstorm_on(count=SIZE)
        # Native coins, bridged from legacy ones: a legacy coin cannot be read.
        self.wallet = MiniWalletV7(node0)
        self.wallet.fund_from(self.legacy, count=20)
        self.wait_until(lambda: all(self.overlay_size(n) == 20 for n in self.nodes))
        self.mine_all_frozen(self.legacy, self.nodes)

        self.log.info("A confirmed coin to read")
        oracle_tx = self.wallet.send_self_transfer(from_node=node0)
        oracle_utxo = self.take(oracle_tx.txid_hex)
        oracle = COutPoint(int(oracle_tx.txid_hex, 16), 0)
        self.wait_until(lambda: all(self.overlay_size(n) == 1 for n in self.nodes))
        self.mine_all_frozen(self.legacy, self.nodes)
        assert node0.gettxout(oracle_tx.txid_hex, 0) is not None

        self.log.info("Readers and a spender of one coin all freeze and are mined together")
        readers = [self.transfer(self.wallet.get_utxo(), [oracle]) for _ in range(3)]
        spender = self.transfer(oracle_utxo)
        for tx in readers + [spender]:
            self.wallet.sendrawtransaction(tx)
        self.wait_until(lambda: all(self.overlay_size(n) == 4 for n in self.nodes))
        self.mine_all_frozen(self.legacy, self.nodes)
        self.sync_blocks()
        assert self.mined([t.txid_hex for t in readers + [spender]])
        for node in self.nodes:
            assert node.gettxout(oracle_tx.txid_hex, 0) is None
            assert_equal(node.getmempoolinfo()["size"], 0)

        self.log.info("A reader admitted after a spend froze freezes in a later layer and is mined with it")
        coin_tx = self.wallet.send_self_transfer(from_node=node0)
        coin_utxo = self.take(coin_tx.txid_hex)
        coin = COutPoint(int(coin_tx.txid_hex, 16), 0)
        self.wait_until(lambda: all(self.overlay_size(n) == 1 for n in self.nodes))
        _, tip = self.mine_all_frozen(self.legacy, self.nodes)
        self.wait_on_tip(tip=tip)
        spend = self.transfer(coin_utxo)
        node0.sendrawtransaction(spend.serialize().hex())
        self.wait_chain([1])
        late = self.transfer(self.wallet.get_utxo(), [coin])
        node0.sendrawtransaction(late.serialize().hex())
        self.wait_chain([1, 1])
        # A third layer closes so node0's template takes layers 1 and 2 together.
        closer = self.close_overlay(self.legacy, self.nodes, sender=node0)
        used_before = self.info(node0)["template"]["frozen"]
        invalid_before = self.info(node0)["template"]["invalid"]
        first = self.generate(self.legacy, 1, sync_fun=self.no_op)[0]
        assert_equal(self.info(node0)["template"]["frozen"], used_before + 1)
        assert_equal(self.info(node0)["template"]["invalid"], invalid_before)
        assert_equal(set(node0.getblock(first)["tx"][1:]), {spend.txid_hex, late.txid_hex})
        self.wait_on_tip(tip=first)
        self.wait_chain([1])
        second = self.generate(self.legacy, 1, sync_fun=self.no_op)[0]
        assert_equal(node0.getblock(second)["tx"][1:], [closer])
        self.wait_on_tip(tip=second)
        for node in self.nodes:
            assert node.gettxout(coin_tx.txid_hex, 0) is None
            assert_equal(node.getmempoolinfo()["size"], 0)

        self.log.info("A block mining only up to the spend evicts the reader and stops carry-over at its layer")
        oracle2_tx = self.wallet.send_self_transfer(from_node=node0)
        oracle2_utxo = self.take(oracle2_tx.txid_hex)
        oracle2 = COutPoint(int(oracle2_tx.txid_hex, 16), 0)
        self.wait_until(lambda: all(self.overlay_size(n) == 1 for n in self.nodes))
        _, tip = self.mine_all_frozen(self.legacy, self.nodes)
        self.wait_on_tip(tip=tip)

        spend2 = self.transfer(oracle2_utxo)
        before_tx = self.transfer(self.wallet.get_utxo())
        reader2 = self.transfer(self.wallet.get_utxo(), [oracle2])
        companion = self.transfer(self.wallet.get_utxo())
        after_tx = self.transfer(self.wallet.get_utxo())

        # Layer 1: spend of oracle2.
        node0.sendrawtransaction(spend2.serialize().hex())
        self.wait_chain([1])
        # Layer 2: independent tx before the reader's layer.
        node0.sendrawtransaction(before_tx.serialize().hex())
        self.wait_chain([1, 1])
        # Layer 3: reader of oracle2 alongside a companion tx.
        node0.sendrawtransaction(reader2.serialize().hex())
        node0.sendrawtransaction(companion.serialize().hex())
        self.wait_until(lambda: all(self.overlay_size(n) == 4 for n in self.nodes), timeout=120)
        # Ensure every node agrees on the batch chain before freezing layer 4.
        # If reader2 and companion froze in separate layers, reader2 arrived
        # first so both still sit at or after reader2's layer.
        sizes_before_after = self.batch_sizes(node0)
        assert_equal(sizes_before_after[:2], [1, 1])
        self.wait_chain(sizes_before_after)
        # Layer 4: tx after the reader's layer.
        node0.sendrawtransaction(after_tx.serialize().hex())
        self.wait_chain(sizes_before_after + [1])

        before_counts = self.counters()
        # Mine a block containing only layer 1 (spend2).
        spend_block = self.generateblock(
            node0,
            output=ADDRESS_ECREG_UNSPENDABLE,
            transactions=[spend2.txid_hex],
            sync_fun=self.no_op,
        )["hash"]
        self.wait_on_tip(tip=spend_block)

        # reader2 is evicted; before_tx is carried; companion and after_tx re-freeze on the new tip.
        self.wait_chain([1, 2])
        for i, node in enumerate(self.nodes):
            mp = set(node.getrawmempool())
            assert reader2.txid_hex not in mp
            assert {before_tx.txid_hex, companion.txid_hex, after_tx.txid_hex} <= mp
            old_batches, old_carried = before_counts[i]
            frozen = self.info(node)["frozen"]
            assert_equal(frozen["carried"], old_carried + 1)
            assert_equal(frozen["batches"], old_batches + 1)

        # A template built on the new tip from the carried and re-frozen layers connects.
        closer2 = self.close_overlay(self.legacy, self.nodes, sender=node0)
        used_before = self.info(node0)["template"]["frozen"]
        invalid_before = self.info(node0)["template"]["invalid"]
        refrozen_block = self.generate(self.legacy, 1, sync_fun=self.no_op)[0]
        assert_equal(self.info(node0)["template"]["frozen"], used_before + 1)
        assert_equal(self.info(node0)["template"]["invalid"], invalid_before)
        assert_equal(
            set(node0.getblock(refrozen_block)["tx"][1:]),
            {before_tx.txid_hex, companion.txid_hex, after_tx.txid_hex},
        )
        self.wait_on_tip(tip=refrozen_block)
        self.wait_chain([1])
        final_block = self.generate(self.legacy, 1, sync_fun=self.no_op)[0]
        assert_equal(node0.getblock(final_block)["tx"][1:], [closer2])
        self.wait_on_tip(tip=final_block)
        for node in self.nodes:
            assert node.gettxout(oracle2_tx.txid_hex, 0) is None
            assert_equal(node.getmempoolinfo()["size"], 0)


if __name__ == "__main__":
    SnowstormReadsTest().main()
