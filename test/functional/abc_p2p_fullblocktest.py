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
    ToHex,
    ser_compact_size,
)
from test_framework.p2p import P2PDataStore
from test_framework.script import OP_RETURN, OP_TRUE, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# Empty blocks mined after the first one, so that coinbases beyond the ones
# the blocks spend one each are mature to pay the fee floor of the largest
# blocks (see fund_block).
EXTRA_MATURITY_BLOCKS = 100
# The coinbases that pay the fee floor of a block of 100 MB, which owes about
# twice a block's issue. Each coinbase holds one block's issue.
LARGE_BLOCK_COINS = 4


class PreviousSpendableOutput:
    def __init__(self, tx: CTransaction, n=-1):
        self.tx = tx
        # the output we're spending
        self.n = n


class FullBlockTest(BitcoinTestFramework):
    extended = True

    num_nodes = 1
    setup_clean_chain = True
    block_heights = {}
    tip = None
    blocks = {}
    excessive_block_size = 100 * ONE_MEGABYTE
    noban_tx_relay = True
    # The floor of the block size limit, so that blocks 17 and 18 are valid.
    extra_args = [[f"-regtestblocksizefloor={excessive_block_size + 1}"]]
    supports_cli = False
    # The default timeout is not enough when submitting large blocks with
    # TSAN enabled
    rpc_timeout = 360

    def add_transactions_to_block(self, block, tx_list):
        block.vtx.extend(tx_list)

    def fund_block(self, txs, parents, coins):
        """Make every transaction of a block pay the block's fee floor.

        Every transaction in a block owes its cost at one rate, which rises
        steeply with the total cost of the block's transactions. The
        transactions form a tree (`parents[i]` is None for the first, the
        root, which spends `coins`, otherwise the index of the parent and the
        output it spends). Each output that is spent carries what the
        transactions below it owe together with its own floor; the other
        outputs carry nothing. Sizes do not depend on amounts, so the floors
        are exact."""
        node = self.nodes[0]
        costs = [legacy_cost(len(tx.serialize()), len(tx.vin)) for tx in txs]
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

    def next_block(self, number, spend=None, script=None, block_size=0, fee_coins=()):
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

            # Make sure we have plenty engough to spend going forward.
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
                return tx

            tx = get_base_transaction()
            # Make it the same format as transaction added for padding and save the size.
            # It's missing the padding output, so we add a constant to account
            # for it.
            base_tx_size = len(tx.serialize()) + 18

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

            # If we have a block size requirement, just fill
            # the block until we get there
            current_block_size = len(block.serialize())
            while current_block_size < block_size:
                # The block's transaction count is a fixed four bytes, but
                # each transaction is preceded by its length.

                # Create the new transaction
                tx = get_base_transaction()

                # Add padding to fill the block, leaving room for the new
                # transaction's length prefix.
                script_length = block_size - current_block_size - base_tx_size
                script_length -= len(ser_compact_size(base_tx_size + script_length))
                if script_length > 510000:
                    if script_length < 1000000:
                        # Make sure we don't find ourselves in a position where we
                        # need to generate a transaction smaller than what we
                        # expected.
                        script_length = script_length // 2
                    else:
                        script_length = 500000
                script_pad_len = script_length
                script_output = CScript([b"\x00" * script_pad_len])
                tx.vout.append(CTxOut(0, script_output))

                # Add the tx to the list of transactions to be included
                # in the block.
                self.add_transactions_to_block(block, [tx])
                raw_size = len(tx.serialize())
                current_block_size += len(ser_compact_size(raw_size)) + raw_size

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
        peer = node.add_p2p_connection(P2PDataStore())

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
        peer.send_blocks_and_test([self.tip], node)

        # Now we need that block to mature so we can spend the coinbase.
        maturity_blocks = []
        for i in range(99 + EXTRA_MATURITY_BLOCKS):
            block(5000 + i)
            maturity_blocks.append(self.tip)
            save_spendable_output()
        peer.send_blocks_and_test(maturity_blocks, node)

        # collect spendable outputs now to avoid cluttering the code later on
        out = []
        while spendable_outputs:
            out.append(get_spendable_output())

        # Let's build some blocks and test them.
        for i in range(16):
            n = i + 1
            block(n, spend=out[i], block_size=n * ONE_MEGABYTE)
            peer.send_blocks_and_test([self.tip], node)

        # A block of 100 MB
        # The coins that pay the fees of the blocks of 100 MB are ones the
        # earlier blocks do not spend.
        coins = iter(out[19:])

        def fee_coins():
            return [next(coins) for _ in range(LARGE_BLOCK_COINS)]

        block(
            17,
            spend=out[16],
            fee_coins=fee_coins(),
            block_size=self.excessive_block_size,
        )
        peer.send_blocks_and_test([self.tip], node)

        # A block of exactly the block size limit is valid.
        block(
            18,
            spend=out[17],
            fee_coins=fee_coins(),
            block_size=self.excessive_block_size + 1,
        )
        peer.send_blocks_and_test([self.tip], node, timeout=360)

        # A block message above the unsolicited bound (2 MiB) that the node
        # did not ask for disconnects the peer before the block is read. That
        # is a transport bound, not a validity rule; a WebSocket transport may
        # refuse it before the P2P header.
        rejected_fee_coins = fee_coins()
        block(
            19,
            spend=out[18],
            fee_coins=rejected_fee_coins,
            block_size=self.excessive_block_size,
        )
        peer.send_blocks_and_test(
            [self.tip],
            node,
            success=False,
            force_send=True,
            timeout=360,
            expect_disconnect=True,
        )

        # Disconnect all the peers now so our node doesn't try to relay the next
        # large block, which could cause a timeout during the test shutdown.
        node.disconnect_p2ps()

        # Rewind the rejected block.
        self.tip = self.blocks[18]

        # Submit a very large block via RPC
        large_block = block(
            33,
            spend=out[18],
            fee_coins=rejected_fee_coins,
            block_size=self.excessive_block_size,
        )
        assert_equal(node.submitblock(ToHex(large_block)), None)


if __name__ == "__main__":
    FullBlockTest().main()
