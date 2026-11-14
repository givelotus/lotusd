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
    byte_fee,
    create_block,
    create_coinbase,
    make_conform_to_ctor,
)
from test_framework.cdefs import ONE_MEGABYTE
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
    extra_args = [[f"-excessiveblocksize={excessive_block_size}"]]
    supports_cli = False
    # The default timeout is not enough when submitting large blocks with
    # TSAN enabled
    rpc_timeout = 360

    def add_transactions_to_block(self, block, tx_list):
        block.vtx.extend(tx_list)

    def next_block(self, number, spend=None, script=None, block_size=0):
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
            # The spent value pays each transaction's fee floor; what is left
            # stays unspent in the last outputs. The coinbase claims no fees.
            block = create_block(base_block_hash, coinbase, block_time)

            # Make sure we have plenty engough to spend going forward.
            spendable_outputs = deque([spend])

            def get_base_transaction():
                # Create the new transaction
                tx = CTransaction()
                # Spend from one of the spendable outputs
                spend = spendable_outputs.popleft()
                tx.vin.append(CTxIn(COutPoint(spend.tx.txid_int, spend.n)))
                # Add spendable outputs
                for i in range(4):
                    tx.vout.append(CTxOut(0, CScript([OP_TRUE])))
                    spendable_outputs.append(PreviousSpendableOutput(tx, i))
                return tx, spend.tx.vout[spend.n].nValue

            def fund(tx, value):
                # Once the transaction is complete, pay its fee floor and share
                # the rest of the spent value between its spendable outputs.
                rest = value - sum(out.nValue for out in tx.vout[4:])
                rest -= byte_fee(len(tx.serialize()))
                assert rest >= 0, "not enough value to fill the block"
                for out in tx.vout[:4]:
                    out.nValue = rest // 4

            tx, value = get_base_transaction()

            # Make it the same format as transaction added for padding and save the size.
            # It's missing the padding output, so we add a constant to account
            # for it.
            base_tx_size = len(tx.serialize()) + 18

            # If a specific script is required, add it.
            if script is not None:
                tx.vout.append(CTxOut(1, script))

            # Put some random data into the first transaction of the chain to
            # randomize ids.
            tx.vout.append(CTxOut(0, CScript([random.randint(0, 256), OP_RETURN])))
            fund(tx, value)

            # Add the transaction to the block
            self.add_transactions_to_block(block, [tx])

            # If we have a block size requirement, just fill
            # the block until we get there
            current_block_size = len(block.serialize())
            while current_block_size < block_size:
                # The block's transaction count is a fixed four bytes, but
                # each transaction is preceded by its length.

                # Create the new transaction
                tx, value = get_base_transaction()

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
                fund(tx, value)

                # Add the tx to the list of transactions to be included
                # in the block.
                self.add_transactions_to_block(block, [tx])
                raw_size = len(tx.serialize())
                current_block_size += len(ser_compact_size(raw_size)) + raw_size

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
        for i in range(99):
            block(5000 + i)
            maturity_blocks.append(self.tip)
            save_spendable_output()
        peer.send_blocks_and_test(maturity_blocks, node)

        # collect spendable outputs now to avoid cluttering the code later on
        out = []
        for i in range(100):
            out.append(get_spendable_output())

        # Let's build some blocks and test them.
        for i in range(16):
            n = i + 1
            block(n, spend=out[i], block_size=n * ONE_MEGABYTE)
            peer.send_blocks_and_test([self.tip], node)

        # block of maximal size
        block(17, spend=out[16], block_size=self.excessive_block_size)
        peer.send_blocks_and_test([self.tip], node)

        # A block one byte over the limit claims that size in its header. The
        # node rejects that header, so it never asks for the block; sent
        # unsolicited, the block fails the same header check: bad-blk-size.
        block(18, spend=out[17], block_size=self.excessive_block_size + 1)
        peer.send_blocks_and_test(
            [self.tip],
            node,
            success=False,
            force_send=True,
            reject_reason="bad-blk-size",
            timeout=360,
        )

        # Reject way oversized blocks that don't pass the message header check.
        # Their block header is rejected too, so send the block unsolicited.
        overrsize = self.excessive_block_size + 256 * 1024 + 1
        block(19, spend=out[17], block_size=overrsize)
        with node.assert_debug_log(
            expected_msgs=[f"Header error: Size too large (block, {overrsize} bytes)"]
        ):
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

        # Rewind bad blocks.
        self.tip = self.blocks[17]

        # Submit a very large block via RPC
        large_block = block(33, spend=out[17], block_size=self.excessive_block_size)
        assert_equal(node.submitblock(ToHex(large_block)), None)


if __name__ == "__main__":
    FullBlockTest().main()
