#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Read inputs (flags 05) on a regtest chain.

A read names a coin of the parent block's coin set and leaves it there.
This test covers relay and mining of readers, the same-block rules, the
eviction of waiting readers when a block spends their coin, a reorganization
that takes a read coin out of the chain, and a chain with reads checked
three ways: by a node that relays it, by reverse peeling from a snapshot,
and by a fresh node that syncs it from genesis.
"""

from test_framework.messages import COutPoint
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    lotus_v2_branch_leaf,
    new_v7_tx,
    regtest_native_address,
    v2_op_true_txout,
    v7_input,
    v7_read,
)

ARGS = ["-avalanche=0", "-defersnapsynctree=0", "-coinbaseversion=7"]


class ReadInputsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.supports_cli = False
        # node1 peels the whole chain back to genesis (no horizon).
        self.extra_args = [ARGS, ARGS + ["-reversesynchorizon=0"], ARGS + ["-snapsync=0"]]

    def setup_network(self):
        self.setup_nodes()
        # node2 joins at the end and syncs the chain from genesis.
        self.connect_nodes(0, 1)

    def outpoint(self, txid_hex, n=0):
        return COutPoint(int(txid_hex, 16), n)

    def transfer(self, utxo, reads=()):
        """Spend utxo to one OP_TRUE output, reading the given outpoints."""
        tx = new_v7_tx()
        tx.vin = [v7_input(self.outpoint(utxo["txid"], utxo["vout"]), V2_OP_TRUE)]
        tx.vin += [v7_read(read) for read in reads]
        tx.vout = [v2_op_true_txout(utxo["value"] - MiniWalletV7.FEE)]
        return tx

    def confirmed_coin(self):
        """A fresh confirmed OP_TRUE coin, mined in its own block."""
        tx = self.wallet.create_self_transfer()
        self.wallet.sendrawtransaction(tx)
        self.generate(self.wallet, 1, sync_fun=self.no_op)
        return self.outpoint(tx.txid_hex), self.take(tx.txid_hex)

    def take(self, txid):
        """Remove the wallet's record of output 0 of txid and return it."""
        for i, utxo in enumerate(self.wallet._utxos):
            if utxo["txid"] == txid and utxo["vout"] == 0:
                return self.wallet._utxos.pop(i)
        raise AssertionError(f"no wallet coin {txid}:0")

    def mine(self, txs):
        return self.node.generateblock(
            self.address,
            # Blocks hold their transactions in TxID order, compared as the
            # node's uint256 does: byte by byte in wire order.
            [tx.serialize().hex()
             for tx in sorted(txs, key=lambda t: bytes.fromhex(t.txid_hex)[::-1])],
            invalid_call=False,
        )["hash"]

    def run_test(self):
        self.node = self.nodes[0]
        self.address = regtest_native_address(lotus_v2_branch_leaf(V2_OP_TRUE))
        self.wallet = MiniWalletV7(self.node)
        self.generate(self.wallet, 130, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))

        self.log.info("A read coin stays in the coin set")
        oracle, oracle_utxo = self.confirmed_coin()
        reader = self.transfer(self.wallet.get_utxo(), [oracle])
        decoded = self.node.decoderawtransaction(reader.serialize().hex())
        simulation = self.node.simulatevmtransaction(reader.serialize().hex())
        assert_equal(simulation["invocations"][0]["status"], "success")
        assert_equal(len(decoded["vin"]), 1)
        assert_equal(
            decoded["reads"], [{"txid": oracle_utxo["txid"], "vout": oracle_utxo["vout"]}]
        )
        self.wallet.sendrawtransaction(reader)
        self.sync_mempools(self.nodes[:2])
        self.generate(self.wallet, 1, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert self.node.gettxout(oracle_utxo["txid"], oracle_utxo["vout"]) is not None
        assert reader.txid_hex not in self.node.getrawmempool()
        self.take(reader.txid_hex)

        self.log.info("Many readers of one coin, and its spender, share a block")
        readers = [self.transfer(self.wallet.get_utxo(), [oracle]) for _ in range(5)]
        spender = self.transfer(oracle_utxo)
        for tx in readers + [spender]:
            self.node.sendrawtransaction(tx.serialize().hex())
        assert_equal(len(self.node.getrawmempool()), 6)
        self.generate(self.wallet, 1, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert_equal(self.node.getrawmempool(), [])
        assert self.node.gettxout(oracle_utxo["txid"], oracle_utxo["vout"]) is None

        self.log.info("A spent coin cannot be read")
        late = self.transfer(self.wallet.get_utxo(), [oracle])
        assert_raises_rpc_error(
            None, "bad-txns-read-missing", self.node.sendrawtransaction, late.serialize().hex()
        )

        self.log.info("A waiting coin cannot be read")
        parent = self.wallet.create_self_transfer()
        self.node.sendrawtransaction(parent.serialize().hex())
        child_reader = self.transfer(self.wallet.get_utxo(), [self.outpoint(parent.txid_hex)])
        assert_raises_rpc_error(
            None,
            "bad-txns-read-missing",
            self.node.sendrawtransaction,
            child_reader.serialize().hex(),
        )

        self.log.info("A coin created in the same block cannot be read")
        assert_raises_rpc_error(
            None, "bad-txns-read-missing", self.mine, [parent, child_reader]
        )
        self.generate(self.wallet, 1, sync_fun=self.no_op)
        assert_equal(self.node.getrawmempool(), [])

        self.log.info("A block that spends a read coin evicts its waiting readers")
        coin, coin_utxo = self.confirmed_coin()
        waiting = self.transfer(self.wallet.get_utxo(), [coin])
        self.node.sendrawtransaction(waiting.serialize().hex())
        self.mine([self.transfer(coin_utxo)])
        assert waiting.txid_hex not in self.node.getrawmempool()
        assert_raises_rpc_error(
            None,
            "bad-txns-read-missing",
            self.node.sendrawtransaction,
            waiting.serialize().hex(),
        )

        self.log.info("A reorganization re-checks waiting readers")
        coin, _ = self.confirmed_coin()
        coin_block = self.node.getbestblockhash()
        waiting = self.transfer(self.wallet.get_utxo(), [coin])
        self.node.sendrawtransaction(waiting.serialize().hex())
        self.node.invalidateblock(coin_block)
        # The coin's transaction waits again, so its reader cannot.
        assert "%064x" % coin.txid in self.node.getrawmempool()
        assert waiting.txid_hex not in self.node.getrawmempool()
        self.node.reconsiderblock(coin_block)
        assert_equal(self.node.getbestblockhash(), coin_block)
        self.node.sendrawtransaction(waiting.serialize().hex())
        self.generate(self.wallet, 1, sync_fun=self.no_op)
        assert_equal(self.node.getrawmempool(), [])

        self.log.info("A block whose read coin was spent before it is invalid")
        coin, coin_utxo = self.confirmed_coin()
        stale = self.transfer(self.wallet.get_utxo(), [coin])
        self.mine([self.transfer(coin_utxo)])
        assert_raises_rpc_error(None, "bad-txns-read-missing", self.mine, [stale])

        self.sync_blocks(self.nodes[:2])
        tip = self.node.getbestblockhash()
        height = self.node.getblockcount()

        self.log.info("Reverse peeling from a snapshot checks every read")
        client = self.nodes[1]
        before = client.gettxoutsetinfo()
        client.syncutxoshardswarm(tip, [], True)
        self.wait_until(lambda: client.getfastsyncinfo()["swarm_state"] == "completed")
        info = client.getfastsyncinfo()
        assert_equal(info["blocks_peeled"], height)
        assert_equal(info["earliest_verified_height"], 0)
        after = client.gettxoutsetinfo()
        for key in ("bestblock", "txouts", "total_amount", "hash_serialized"):
            assert_equal(after[key], before[key])
        assert client.verifychain(4, 0)

        self.log.info("A fresh node syncs the chain with reads from genesis")
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert_equal(self.nodes[2].getbestblockhash(), tip)
        assert self.nodes[2].verifychain(4, 0)


if __name__ == "__main__":
    ReadInputsTest().main()
