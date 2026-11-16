# Copyright (c) 2014-2016 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mempool re-org scenarios.

Test re-org scenarios with a mempool that contains transactions
that spend (directly or indirectly) coinbase transactions.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import MSG_TX, CInv, msg_getdata
from test_framework.p2p import P2PTxInvStore, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import NativeMiniWallet


class TxServedStore(P2PTxInvStore):
    """Records each transaction received, and whether its inv came first."""

    def __init__(self):
        super().__init__()
        self.served = []

    def on_tx(self, message):
        super().on_tx(message)
        txid = message.tx.txid_int
        self.served.append((txid, txid in self.tx_invs_received))


class MempoolCoinbaseTest(BitcoinTestFramework):
    num_nodes = 2
    extra_args = [
        [
            "-whitelist=noban@127.0.0.1",  # immediate tx relay
        ],
        # The longest relay tick, so that announcements usually come after
        # the requests in test_reorg_relay
        ["-txrelaytick=1000"],
    ]

    def test_reorg_relay(self):
        self.log.info(
            "Test that transactions from disconnected blocks are available for relay"
            " immediately"
        )
        self.connect_nodes(0, 1)
        self.generate(self.wallet, 3)

        # Disconnect node0 and node1 to create different chains.
        self.disconnect_nodes(0, 1)
        # Connect a peer to node1, which doesn't have immediate tx relay
        peer1 = self.nodes[1].add_p2p_connection(TxServedStore())

        # Create a transaction that is included in a block.
        tx_disconnected = self.wallet.send_self_transfer(from_node=self.nodes[1])
        self.generate(self.nodes[1], 1, sync_fun=self.no_op)

        # Create a transaction and submit it to node1's mempool.
        tx_before_reorg = self.wallet.send_self_transfer(from_node=self.nodes[1])

        # Create a child of that transaction and submit it to node1's mempool.
        tx_child = self.wallet.send_self_transfer(
            utxo_to_spend=tx_disconnected["new_utxo"], from_node=self.nodes[1]
        )
        assert_equal(self.nodes[1].getmempoolentry(tx_child["txid"])["depends"], [])

        # node0 has a longer chain in which tx_disconnected was not confirmed.
        self.generate(self.nodes[0], 3, sync_fun=self.no_op)

        # Reconnect the nodes and sync chains. node0's chain should win.
        self.connect_nodes(0, 1)
        self.sync_blocks()

        # Child now has an ancestor from the disconnected block
        assert_equal(
            self.nodes[1].getmempoolentry(tx_child["txid"])["depends"],
            [tx_disconnected["txid"]],
        )
        assert_equal(
            self.nodes[1].getmempoolentry(tx_before_reorg["txid"])["depends"], []
        )

        # node1 announces on a fixed relay tick of the monotonic clock, which
        # mocktime cannot pause, so some of these transactions may already
        # have been announced. A peer can fetch a mempool transaction only
        # once it has been announced to it; the inv goes out before any tx
        # reply on the same connection. The transaction from the
        # recently-disconnected block is the exception: the node answers for
        # it whether or not it has been announced.
        txs = [tx_before_reorg, tx_child, tx_disconnected]
        peer1.send_and_ping(
            msg_getdata([CInv(t=MSG_TX, h=tx["tx"].txid_int) for tx in txs])
        )
        for _ in range(len(txs)):
            peer1.sync_with_ping()
        with p2p_lock:
            served = dict(peer1.served)
        assert tx_disconnected["tx"].txid_int in served
        for txid, announced in served.items():
            assert announced or txid == tx_disconnected["tx"].txid_int

        # All three are announced at the next ticks
        peer1.wait_until(
            lambda: {tx["tx"].txid_int for tx in txs} <= set(peer1.tx_invs_received)
        )

    def run_test(self):
        self.wallet = NativeMiniWallet(self.nodes[0])
        wallet = self.wallet

        # Start with a 200 block chain
        assert_equal(self.nodes[0].getblockcount(), 200)

        self.log.info("Add 4 coinbase utxos to the miniwallet")
        # Block 76 contains the first spendable coinbase txs.
        first_block = 76

        # Three scenarios for re-orging coinbase spends in the memory pool:
        # 1. Direct coinbase spend  :  spend_1
        # 2. Indirect (coinbase spend in chain, child in mempool) : spend_2 and spend_2_1
        # 3. Indirect (coinbase and child both in chain) : spend_3 and spend_3_1
        # Use invalidateblock to make all of the above coinbase spends invalid (immature coinbase),
        # and make sure the mempool code behaves correctly.
        b = [self.nodes[0].getblockhash(n) for n in range(first_block, first_block + 4)]
        coinbase_txids = [self.nodes[0].getblock(h)["tx"][0] for h in b]
        utxo_1 = wallet.get_utxo(txid=coinbase_txids[1])
        utxo_2 = wallet.get_utxo(txid=coinbase_txids[2])
        utxo_3 = wallet.get_utxo(txid=coinbase_txids[3])
        self.log.info(
            "Create three transactions spending from coinbase utxos: spend_1, spend_2,"
            " spend_3"
        )
        spend_1 = wallet.create_self_transfer(utxo_to_spend=utxo_1)
        spend_2 = wallet.create_self_transfer(utxo_to_spend=utxo_2)
        spend_3 = wallet.create_self_transfer(utxo_to_spend=utxo_3)

        self.log.info(
            "Create another transaction which is time-locked to two blocks in the"
            " future"
        )
        utxo = wallet.get_utxo(txid=coinbase_txids[0])
        # A native lock names the first height that may include the
        # transaction, so this one is final only three blocks from now.
        timelock_tx = wallet.create_self_transfer(
            utxo_to_spend=utxo,
            locktime=self.nodes[0].getblockcount() + 3,
        )["hex"]

        self.log.info("Check that the time-locked transaction is too immature to spend")
        assert_raises_rpc_error(
            -26, "non-final", self.nodes[0].sendrawtransaction, timelock_tx
        )

        self.log.info("Broadcast and mine spend_2 and spend_3")
        wallet.sendrawtransaction(from_node=self.nodes[0], tx_hex=spend_2["hex"])
        wallet.sendrawtransaction(from_node=self.nodes[0], tx_hex=spend_3["hex"])
        self.log.info("Generate a block")
        self.generate(self.nodes[0], 1)
        self.log.info(
            "Check that time-locked transaction is still too immature to spend"
        )
        assert_raises_rpc_error(
            -26, "non-final", self.nodes[0].sendrawtransaction, timelock_tx
        )

        self.log.info("Create spend_2_1 and spend_3_1")
        spend_2_1 = wallet.create_self_transfer(utxo_to_spend=spend_2["new_utxo"])
        spend_3_1 = wallet.create_self_transfer(utxo_to_spend=spend_3["new_utxo"])

        self.log.info("Broadcast and mine spend_3_1")
        spend_3_1_id = self.nodes[0].sendrawtransaction(spend_3_1["hex"])
        self.log.info("Generate a block")
        last_block = self.generate(self.nodes[0], 1)
        # generate() implicitly syncs blocks, so that peer 1 gets the block
        # before timelock_tx.
        # Otherwise, peer 1 would put the timelock_tx in m_recent_rejects

        self.log.info("The time-locked transaction can now be spent")
        timelock_tx_id = self.nodes[0].sendrawtransaction(timelock_tx)

        self.log.info("Add spend_1 and spend_2_1 to the mempool")
        spend_1_id = self.nodes[0].sendrawtransaction(spend_1["hex"])
        spend_2_1_id = self.nodes[0].sendrawtransaction(spend_2_1["hex"])

        assert_equal(
            set(self.nodes[0].getrawmempool()),
            {spend_1_id, spend_2_1_id, timelock_tx_id},
        )
        self.sync_all()

        # save acceptance heights of 2 of the txs to later test that they are
        # preserved across reorgs
        spend_1_height = self.nodes[0].getmempoolentry(spend_1_id)["height"]
        spend_2_1_height = self.nodes[0].getmempoolentry(spend_2_1_id)["height"]

        self.log.info("invalidate the last block")
        for node in self.nodes:
            node.invalidateblock(last_block[0])
        self.log.info(
            "The time-locked transaction is now too immature and has been removed from"
            " the mempool"
        )
        self.log.info(
            "spend_3_1 has been re-orged out of the chain and is back in the mempool"
        )
        assert_equal(
            set(self.nodes[0].getrawmempool()), {spend_1_id, spend_2_1_id, spend_3_1_id}
        )

        # now ensure that the acceptance height of the two txs was preserved
        # across reorgs (and is not the same as the current tip height)
        tip_height = self.nodes[0].getblockchaininfo()["blocks"]
        assert spend_1_height != tip_height
        assert spend_2_1_height != tip_height
        assert_equal(
            spend_1_height, self.nodes[0].getmempoolentry(spend_1_id)["height"]
        )
        assert_equal(
            spend_2_1_height, self.nodes[0].getmempoolentry(spend_2_1_id)["height"]
        )
        # The new resurrected tx should just have height equal to current tip
        # height
        assert_equal(tip_height, self.nodes[0].getmempoolentry(spend_3_1_id)["height"])

        self.log.info(
            "Use invalidateblock to re-org back and make all those coinbase spends"
            " immature/invalid"
        )
        b = self.nodes[0].getblockhash(first_block + COINBASE_MATURITY)
        for node in self.nodes:
            node.invalidateblock(b)

        self.log.info("Check that the mempool is empty")
        assert_equal(set(self.nodes[0].getrawmempool()), set())
        self.sync_all()

        self.test_reorg_relay()


if __name__ == "__main__":
    MempoolCoinbaseTest().main()
