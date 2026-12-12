#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block with a value-carrying burn output is valid on every node.

A miner commits the state root its template computed from the mempool; a
node that did not have the block's transactions recomputes it from the
block. The two must agree for every transaction, including one with a
burn output that carries value. Node0 mines such a version 7 transaction
from its mempool and node1, whose mempool is empty, accepts the block; so
does node1 when it had the transaction too.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS
from test_framework.messages import CTxOut, _lotus_v2_encode_output, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7, v2_op_true_txout

LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]
BURNED = 5000
OUTPUT_FLAG_IS_BURN = 0x02


def burn_txout(value, data):
    leaf = lotus_v2_branch_leaf(b"\x6a" + bytes([len(data)]) + data)
    out = CTxOut()
    out.nFlags = OUTPUT_FLAG_IS_BURN
    out.nValue = value
    out.tokenId = b"\x00" * 32
    out.vBranches = [leaf]
    out.vPaths = []
    out.scriptPubKey = _lotus_v2_encode_output(
        (OUTPUT_FLAG_IS_BURN, value, b"\x00" * 32, [leaf], [])
    )
    return out


class BurnStateRootTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def burning_tx(self, data):
        utxo = self.mw.get_utxo()
        tx = self.mw.create_self_transfer(utxo)
        tx.vout = [
            v2_op_true_txout(utxo["value"] - MiniWalletV7.FEE - BURNED),
            burn_txout(BURNED, data),
        ]
        return tx

    def mine_and_offer(self, txid):
        n0, n1 = self.nodes
        h = self.generatetoaddress(n0, 1, V2_OP_TRUE_ADDRESS, sync_fun=self.no_op)[0]
        assert txid in n0.getblock(h)["tx"]
        assert_equal(n1.submitblock(n0.getblock(h, 0)), None)
        assert_equal(n1.getbestblockhash(), h)

    def run_test(self):
        n0, n1 = self.nodes
        self.mw = MiniWalletV7(n0)
        self.generate(self.mw, 110)
        self.disconnect_nodes(0, 1)

        self.log.info("Control: an ordinary payment only node0 has")
        tx = self.mw.create_self_transfer()
        txid = n0.sendrawtransaction(tx.serialize().hex())
        assert_equal(n1.getrawmempool(), [])
        self.mine_and_offer(txid)

        self.log.info(f"A payment burning {BURNED} atoms, only node0 has it")
        tx = self.burning_tx(b"audit")
        txid = n0.sendrawtransaction(tx.serialize().hex())
        assert_equal(n1.getrawmempool(), [])
        self.mine_and_offer(txid)

        self.log.info("The same shape when node1 has it in its mempool too")
        tx = self.burning_tx(b"audit2")
        txid = n0.sendrawtransaction(tx.serialize().hex())
        n1.sendrawtransaction(tx.serialize().hex())
        self.mine_and_offer(txid)
        assert_equal(n1.getrawmempool(), [])


if __name__ == "__main__":
    BurnStateRootTest().main()
