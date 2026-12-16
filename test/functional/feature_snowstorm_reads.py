#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Readers under Snowstorm.

Eight nodes in a full mesh, each with its full sample of seven, freeze on
every tip.

- Readers of one confirmed coin and a spender of that coin are not in
  conflict: all of them freeze and are mined in one block.
- Once a spend of a coin is frozen, a new reader of that coin is not
  frozen: the block that mines the spend leaves it nothing to read, and it
  leaves every mempool. Nothing frozen is dropped.
"""

import time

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
        self.wallet.fund_from(self.legacy, count=10)
        self.wait_until(lambda: all(self.overlay_size(n) == 10 for n in self.nodes))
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

        self.log.info("A reader of a coin whose spend is frozen does not freeze")
        coin_tx = self.wallet.send_self_transfer(from_node=node0)
        coin_utxo = self.take(coin_tx.txid_hex)
        coin = COutPoint(int(coin_tx.txid_hex, 16), 0)
        self.wait_until(lambda: all(self.overlay_size(n) == 1 for n in self.nodes))
        self.mine_all_frozen(self.legacy, self.nodes)
        spend = self.transfer(coin_utxo)
        node0.sendrawtransaction(spend.serialize().hex())
        self.wait_until(lambda: all(self.overlay_size(n) == 1 for n in self.nodes))
        late = self.transfer(self.wallet.get_utxo(), [coin])
        node0.sendrawtransaction(late.serialize().hex())
        # It waits in the mempool, but no round freezes it (several idle polls).
        time.sleep(2)
        assert late.txid_hex in node0.getrawmempool()
        assert all(self.overlay_size(n) == 1 for n in self.nodes)
        # The spend's block, then the closer's: the late reader froze nowhere.
        self.mine_all_frozen(self.legacy, self.nodes)
        self.sync_blocks()
        assert self.mined([spend.txid_hex])
        assert not self.mined([late.txid_hex])
        for node in self.nodes:
            assert late.txid_hex not in node.getrawmempool()
            assert_equal(node.getmempoolinfo()["size"], 0)


if __name__ == "__main__":
    SnowstormReadsTest().main()
