# Copyright (c) 2015-2016 The Bitcoin Core developers
# Copyright (c) 2017 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
This test checks simple acceptance of bigger blocks via p2p.
It is derived from the much more complex p2p-fullblocktest.
The intention is that small tests can be derived from this one, or
this one can be extended, to cover the checks done for bigger blocks
(e.g. sigCheck limits).
"""

import random
import time
from collections import deque
from typing import Optional

from test_framework.blocktools import (
    create_block,
    create_coinbase,
    make_conform_to_ctor,
)
from test_framework.cdefs import ONE_MEGABYTE
from test_framework.fees import block_floor_fee, legacy_cost
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    HeaderAndShortIDs,
    msg_cmpctblock,
    msg_sendcmpct,
    ser_compact_size,
)
from test_framework.p2p import P2PDataStore, P2PInterface, p2p_lock
from test_framework.script import OP_RETURN, OP_TRUE, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal

# Empty blocks mined after the first one, so that enough coinbases are mature
# to pay the fee floor of the large block (see fund_block).
EXTRA_MATURITY_BLOCKS = 900
# The coinbases consolidated into fee coins for the large block. At 320 cu per
# signature, the 16 MB block of 70,000 transactions owes about 745 times a
# block's issue. Since a transaction takes at most 256 inputs, we consolidate
# 4 batches of 220 mature coinbases into 4 outputs in a prior block.
LARGE_BLOCK_BATCHES = 4
LARGE_BLOCK_BATCH_SIZE = 220


class PreviousSpendableOutput:
    def __init__(self, tx: CTransaction, n=-1):
        self.tx = tx
        # the output we're spending
        self.n = n


# TestP2PConn: A peer we use to send messages to bitcoind, and store responses.
class TestP2PConn(P2PInterface):
    def __init__(self):
        self.last_sendcmpct = None
        self.last_cmpctblock = None
        self.last_getheaders = None
        self.last_headers = None
        super().__init__()

    def on_sendcmpct(self, message):
        self.last_sendcmpct = message

    def on_cmpctblock(self, message):
        self.last_cmpctblock = message

    def on_getheaders(self, message):
        self.last_getheaders = message

    def on_headers(self, message):
        self.last_headers = message

    def clear_block_data(self):
        with p2p_lock:
            self.last_sendcmpct = None
            self.last_cmpctblock = None


class FullBlockTest(BitcoinTestFramework):
    extended = True

    num_nodes = 1
    setup_clean_chain = True
    block_heights = {}
    tip = None
    blocks = {}
    excessive_block_size = 16 * ONE_MEGABYTE
    noban_tx_relay = True
    extra_args = [
        [
            "-maxmempool=99999",
            f"-regtestblocksizefloor={excessive_block_size}",
            "-acceptnonstdtxn=1",
            "-debugexclude=mempool",
            "-debugexclude=validation",
            "-debugexclude=txpackages",
        ]
    ]
    # UBSAN will cause this test to timeout without this.
    rpc_timeout = 180

    def add_transactions_to_block(self, block, tx_list):
        block.vtx.extend(tx_list)

    def fund_block(self, txs, parents, coins):
        """Make every transaction of a block pay the block's fee floor.

        Every transaction in a block owes its cost at one rate, which rises
        steeply with the total cost of the block's transactions, so a block
        this large owes many times a block's issue. The transactions form a
        tree (`parents[i]` is None for the first, the root, which spends
        `coins`, otherwise the index of the parent and the output it spends).
        Each output that is spent carries what the transactions below it owe
        together with its own floor; the other outputs carry nothing. Sizes
        do not depend on amounts, so the floors are exact."""
        node = self.nodes[0]
        sizes = [len(tx.serialize()) for tx in txs]
        costs = [legacy_cost(size, len(tx.vin)) for size, tx in zip(sizes, txs)]
        block_cost = sum(costs)
        floors = {}
        children = [[] for _ in txs]
        for index, parent in enumerate(parents):
            if parent is not None:
                children[parent[0]].append((index, parent[1]))
        needs = [0] * len(txs)
        # A child comes after its parent, so going backwards visits children
        # first.
        for index in reversed(range(len(txs))):
            if costs[index] not in floors:
                floors[costs[index]] = block_floor_fee(node, costs[index], block_cost)
            needs[index] = (
                floors[costs[index]]
                + sum(out.nValue for out in txs[index].vout)
                + sum(needs[child] for child, _ in children[index])
            )
        funds = sum(coin.tx.vout[coin.n].nValue for coin in coins)
        assert funds >= needs[0], (funds, needs[0])
        for index, parent in enumerate(parents):
            if parent is not None:
                txs[parent[0]].vout[parent[1]].nValue = needs[index]
        # An output's amount is part of its transaction's id, so each spend
        # points at the final id of its parent.
        for index, parent in enumerate(parents):
            if parent is not None:
                txs[index].vin[0].prevout = COutPoint(
                    txs[parent[0]].txid_int, parent[1]
                )

    def next_block(
        self,
        number,
        spend=None,
        script: Optional[CScript] = None,
        block_size=0,
        extra_txns=0,
        fee_coins=(),
    ):
        script = script or CScript([OP_TRUE])
        if self.tip is None:
            base_block_hash = self.genesis_hash
            block_time = int(time.time()) + 1
        else:
            base_block_hash = self.tip.hash_int
            block_time = self.tip.nTime + 1
        # First create the coinbase
        height = self.block_heights[base_block_hash] + 1
        coinbase = create_coinbase(height)
        if spend is None:
            # We need to have something to spend to fill the block.
            assert_equal(block_size, 0)
            block = create_block(base_block_hash, coinbase, block_time)
        else:
            # The coinbase claims the subsidy only. What the transactions pay
            # is paid by the coins they spend (see fund_block).
            block = create_block(base_block_hash, coinbase, block_time)

            # Make sure we have plenty enough to spend going forward.
            spendable_outputs = deque([spend])
            # The block's transactions, and for each the transaction and
            # output it spends (None for the first, which spends coins).
            txs = []
            parents = []
            index_of = {}

            def get_base_transaction():
                # Create the new transaction
                tx = CTransaction()
                # Spend from one of the spendable outputs
                spend = spendable_outputs.popleft()
                tx.vin.append(CTxIn(COutPoint(spend.tx.txid_int, spend.n)))
                parent = index_of.get(id(spend.tx))
                parents.append(None if parent is None else (parent, spend.n))
                index_of[id(tx)] = len(txs)
                txs.append(tx)
                # Add spendable outputs
                for i in range(4):
                    tx.vout.append(CTxOut(0, CScript([OP_TRUE])))
                    spendable_outputs.append(PreviousSpendableOutput(tx, i))
                pad_tx(tx)
                return tx

            tx = get_base_transaction()
            # The first transaction also spends the coins that pay the fees.
            tx.vin.extend(
                CTxIn(COutPoint(coin.tx.txid_int, coin.n)) for coin in fee_coins
            )

            # If a specific script is required, add it.
            if script is not None:
                tx.vout.append(CTxOut(1, script))

            # Put some random data into the first transaction of the chain to
            # randomize ids.
            tx.vout.append(CTxOut(0, CScript([random.randint(0, 256), OP_RETURN])))

            # Add the transaction to the block
            self.add_transactions_to_block(block, [tx])

            # Add transaction until we reach the expected transaction count
            for _ in range(extra_txns):
                self.add_transactions_to_block(block, [get_base_transaction()])

            # If we have a block size requirement, just fill
            # the block until we get there
            current_block_size = len(block.serialize())
            overage_bytes = 0
            while current_block_size < block_size:
                # The block's transaction count is a fixed four bytes, but
                # each transaction is preceded by its length.

                # Add padding to fill the block.
                left_to_fill = block_size - current_block_size

                # Don't go over the 1 mb limit for a txn
                if left_to_fill > 500000:
                    # Make sure we eat up non-divisible by 100 amounts quickly
                    # Also keep transaction less than 1 MB
                    left_to_fill = 500000 + left_to_fill % 100

                # Create the new transaction
                tx = get_base_transaction()
                pad_tx(tx, left_to_fill - overage_bytes)
                raw_size = len(tx.serialize())
                framed_size = len(ser_compact_size(raw_size)) + raw_size
                if framed_size + current_block_size > block_size:
                    # Our padding was too big try again
                    overage_bytes += 1
                    continue

                # Add the tx to the list of transactions to be included
                # in the block.
                self.add_transactions_to_block(block, [tx])
                current_block_size += framed_size

            self.fund_block(txs, parents, [spend, *fee_coins])

            # Now that we added a bunch of transaction, we need to recompute
            # the merkle root.
            make_conform_to_ctor(block)
            block.hashMerkleRoot = block.calc_merkle_root()

        # Check that the block size is what's expected
        if block_size > 0:
            assert_equal(len(block.serialize()), block_size)

        # Do PoW, which is cheap on regnet
        block.solve()
        self.tip = block
        self.block_heights[block.hash_int] = height
        assert number not in self.blocks
        self.blocks[number] = block
        return block

    def run_test(self):
        node = self.nodes[0]
        default_p2p = node.add_p2p_connection(P2PDataStore())
        test_p2p = node.add_p2p_connection(TestP2PConn())

        self.genesis_hash = int(node.getbestblockhash(), 16)
        self.block_heights[self.genesis_hash] = 0
        spendable_outputs = []

        # save the current tip so it can be spent by a later block
        def save_spendable_output():
            spendable_outputs.append(self.tip)

        # get an output that we previously marked as spendable
        def get_spendable_output():
            return PreviousSpendableOutput(spendable_outputs.pop(0).vtx[0], 0)

        # shorthand for functions
        block = self.next_block

        # Create a new block
        block(0)
        save_spendable_output()
        default_p2p.send_blocks_and_test([self.tip], node)

        # Now we need that block to mature so we can spend the coinbase.
        maturity_blocks = []
        for i in range(99 + EXTRA_MATURITY_BLOCKS):
            # The numbers of the extra blocks keep clear of the 5100 range.
            block(5000 + i if i < 99 else 6000 + i)
            maturity_blocks.append(self.tip)
            save_spendable_output()

        # Get to one block of the May 15, 2018 HF activation
        for i in range(6):
            block(5100 + i)
            maturity_blocks.append(self.tip)

        # Send it all to the node at once.
        default_p2p.send_blocks_and_test(maturity_blocks, node)

        # collect spendable outputs now to avoid cluttering the code later on
        out = []
        while spendable_outputs:
            out.append(get_spendable_output())

        # Consolidate mature coinbases into 4 large outputs so b2's root
        # transaction stays within the 256-input limit while covering b2's
        # steep congestion fee floor.
        height = self.block_heights[self.tip.hash_int] + 1
        consol_coinbase = create_coinbase(height)
        consol_block = create_block(
            self.tip.hash_int, consol_coinbase, self.tip.nTime + 1
        )
        consol_txs = []
        for batch in range(LARGE_BLOCK_BATCHES):
            start = 2 + batch * LARGE_BLOCK_BATCH_SIZE
            batch_coins = out[start : start + LARGE_BLOCK_BATCH_SIZE]
            tx = CTransaction()
            tx.vin = [
                CTxIn(COutPoint(c.tx.txid_int, c.n)) for c in batch_coins
            ]
            total = sum(c.tx.vout[c.n].nValue for c in batch_coins)
            tx.vout = [CTxOut(total, CScript([OP_TRUE]))]
            consol_txs.append(tx)
        consol_costs = [
            legacy_cost(len(tx.serialize()), len(tx.vin)) for tx in consol_txs
        ]
        consol_block_cost = sum(consol_costs)
        for tx, cost in zip(consol_txs, consol_costs):
            fee = block_floor_fee(node, cost, consol_block_cost)
            tx.vout[0].nValue -= fee
        self.add_transactions_to_block(consol_block, consol_txs)
        make_conform_to_ctor(consol_block)
        consol_block.hashMerkleRoot = consol_block.calc_merkle_root()
        consol_block.solve()
        self.tip = consol_block
        self.block_heights[consol_block.hash_int] = height
        self.blocks[4999] = consol_block
        default_p2p.send_blocks_and_test([self.tip], node)
        fee_coins = [PreviousSpendableOutput(tx, 0) for tx in consol_txs]

        # Check that compact block also work for big blocks
        # Wait for SENDCMPCT
        def received_sendcmpct():
            return test_p2p.last_sendcmpct is not None

        self.wait_until(received_sendcmpct, timeout=30)

        test_p2p.send_and_ping(msg_sendcmpct(announce=True, version=1))

        # Exchange headers
        def received_getheaders():
            return test_p2p.last_getheaders is not None

        self.wait_until(received_getheaders, timeout=30)

        # Return the favor
        test_p2p.send_without_ping(test_p2p.last_getheaders)

        # Wait for the header list
        def received_headers():
            return test_p2p.last_headers is not None

        self.wait_until(received_headers, timeout=30)

        # It's like we know about the same headers !
        test_p2p.send_without_ping(test_p2p.last_headers)

        # Send a block
        b1 = block(1, spend=out[0], block_size=ONE_MEGABYTE + 1)
        default_p2p.send_blocks_and_test([self.tip], node)

        # Checks the node to forward it via compact block
        def received_block():
            return test_p2p.last_cmpctblock is not None

        self.wait_until(received_block, timeout=30)

        # Was it our block ?
        cmpctblk_header = test_p2p.last_cmpctblock.header_and_shortids.header
        assert cmpctblk_header.hash_int == b1.hash_int

        # Send a large block with numerous transactions.
        test_p2p.clear_block_data()
        b2 = block(
            2,
            spend=out[1],
            fee_coins=fee_coins,
            extra_txns=70000,
            block_size=self.excessive_block_size - 1000,
        )
        default_p2p.send_blocks_and_test([self.tip], node)

        # Checks the node forwards it via compact block
        self.wait_until(received_block, timeout=30)

        # Was it our block ?
        cmpctblk_header = test_p2p.last_cmpctblock.header_and_shortids.header
        assert cmpctblk_header.hash_int == b2.hash_int

        # In order to avoid having to resend a ton of transactions, we invalidate
        # b2, which will send all its transactions in the mempool. Note that this
        # assumes reorgs will insert low-fee transactions back into the
        # mempool.
        node.invalidateblock(node.getbestblockhash())

        # Let's send a compact block and see if the node accepts it.
        # Let's modify b2 and use it so that we can reuse the mempool.
        tx = b2.vtx[0]
        tx.vout.append(CTxOut(0, CScript([random.randint(0, 256), OP_RETURN])))
        b2.vtx[0] = tx
        b2.hashMerkleRoot = b2.calc_merkle_root()
        b2.solve()

        # Now we create the compact block and send it
        comp_block = HeaderAndShortIDs()
        comp_block.initialize_from_block(b2)
        test_p2p.send_and_ping(msg_cmpctblock(comp_block.to_p2p()))

        # Check that compact block is received properly
        assert int(node.getbestblockhash(), 16) == b2.hash_int


if __name__ == "__main__":
    FullBlockTest().main()
