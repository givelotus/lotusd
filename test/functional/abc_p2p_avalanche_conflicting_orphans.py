# Copyright (c) 2026 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that orphans of a conflicting tx are reconsidered once avalanche moves
that tx into the mempool."""

import time
from decimal import Decimal

from test_framework.avatools import can_find_inv_in_poll, get_ava_p2p_interface
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import AvalancheTxVoteError, CTransaction, FromHex
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode

QUORUM_NODE_COUNT = 16


def from_wallet_tx(tx):
    return FromHex(CTransaction(), tx["hex"])


class AvalancheConflictingOrphansTest(BitcoinTestFramework):
    num_nodes = 1
    noban_tx_relay = True
    extra_args = [
        [
            "-avacooldown=0",
            "-avaproofstakeutxoconfirmations=1",
            # Low enough for coinbase transactions to be staked in valid proofs
            "-avaproofstakeutxodustthreshold=100",
            "-avaminquorumstake=0",
            "-avaminavaproofsnodecount=0",
            "-avastalevotethreshold=256",
            "-avalanchepreconsensus=1",
            # Pre-consensus and Snowstorm are competing protocols.
            "-snowstorm=0",
        ]
    ]

    def run_test(self):
        node = self.nodes[0]
        node.setmocktime(int(time.time()))
        self.peer = node.add_p2p_connection(P2PDataStore())

        self.wallet = MiniWallet(node, mode=MiniWalletMode.RAW_P2PK)
        self.generate(self.wallet, 2, sync_fun=self.no_op)
        self.generate(node, COINBASE_MATURITY, sync_fun=self.no_op)

        self.quorum = [
            get_ava_p2p_interface(self, node) for _ in range(QUORUM_NODE_COUNT)
        ]
        assert node.getavalancheinfo()["ready_to_poll"]

        def has_finalized_proof(proofid):
            can_find_inv_in_poll(self.quorum, proofid)
            return node.getrawavalancheproof(f"{proofid:064x}")["finalized"]

        for q in self.quorum:
            self.wait_until(lambda: has_finalized_proof(q.proof.proofid))

        def has_finalized_block(block_hash):
            can_find_inv_in_poll(self.quorum, int(block_hash, 16))
            return node.isfinalblock(block_hash)

        tip = node.getbestblockhash()
        self.wait_until(lambda: has_finalized_block(tip))

        self.test_promoted_on_rejection()
        self.test_promoted_on_acceptance()

    def poll_until(self, txid, response, in_mempool):
        node = self.nodes[0]

        def done():
            can_find_inv_in_poll(
                self.quorum,
                int(txid, 16),
                response=response,
                other_response=AvalancheTxVoteError.UNKNOWN,
            )
            return (txid in node.getrawmempool()) == in_mempool

        self.wait_until(done)

    def setup_conflict(self):
        """A mempool tx and a conflicting tx in the conflicting pool."""
        node = self.nodes[0]
        utxo = self.wallet.get_utxo()
        mempool_tx = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=Decimal("2000")
        )
        conflicting_tx = self.wallet.create_self_transfer(
            utxo_to_spend=utxo, fee_rate=Decimal("3000")
        )
        self.peer.send_txs_and_test([from_wallet_tx(mempool_tx)], node, success=True)
        with node.assert_debug_log([f"stored conflicting tx {conflicting_tx['txid']}"]):
            self.peer.send_txs_and_test(
                [from_wallet_tx(conflicting_tx)],
                node,
                success=False,
                reject_reason="txn-mempool-conflict",
            )
        return mempool_tx, conflicting_tx

    def send_orphan_child(self, parent):
        node = self.nodes[0]
        child = self.wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"])
        self.peer.send_txs_and_test(
            [from_wallet_tx(child)],
            node,
            success=False,
            reject_reason="bad-txns-inputs-missingorspent",
        )
        assert_equal(node.gettransactionstatus(child["txid"])["pool"], "orphanage")
        return child

    def test_promoted_on_rejection(self):
        self.log.info(
            "An orphan of a conflicting tx pulled back after its rival is "
            "rejected reaches the mempool"
        )
        node = self.nodes[0]
        mempool_tx, conflicting_tx = self.setup_conflict()
        child = self.send_orphan_child(conflicting_tx)

        self.poll_until(
            mempool_tx["txid"], AvalancheTxVoteError.CONFLICTING, in_mempool=False
        )
        assert conflicting_tx["txid"] in node.getrawmempool()
        self.wait_until(lambda: child["txid"] in node.getrawmempool())

        # Clean up for the next subtest.
        self.generate(node, 1, sync_fun=self.no_op)
        self.wallet.rescan_utxos()

    def test_promoted_on_acceptance(self):
        self.log.info(
            "An orphan of a conflicting tx that avalanche accepts reaches the mempool"
        )
        node = self.nodes[0]
        mempool_tx, conflicting_tx = self.setup_conflict()

        # Get both txs voted on: the conflicting tx enters the mempool when its
        # rival is rejected, then goes back to the conflicting pool when it is
        # rejected in turn.
        self.poll_until(
            mempool_tx["txid"], AvalancheTxVoteError.CONFLICTING, in_mempool=False
        )
        self.poll_until(
            conflicting_tx["txid"], AvalancheTxVoteError.CONFLICTING, in_mempool=False
        )
        assert mempool_tx["txid"] in node.getrawmempool()
        assert_equal(
            node.gettransactionstatus(conflicting_tx["txid"])["pool"], "conflicting"
        )

        child = self.send_orphan_child(conflicting_tx)
        self.poll_until(
            conflicting_tx["txid"], AvalancheTxVoteError.ACCEPTED, in_mempool=True
        )
        assert mempool_tx["txid"] not in node.getrawmempool()
        self.wait_until(lambda: child["txid"] in node.getrawmempool())


if __name__ == "__main__":
    AvalancheConflictingOrphansTest().main()
