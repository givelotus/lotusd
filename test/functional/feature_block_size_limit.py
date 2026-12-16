#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The block size rule.

A block may declare at most max(floor, 4 x the lower median of the sizes
declared by the previous `window` blocks of its own chain). The launch
values are a floor of 32,000,000 bytes and a window of 5,040 blocks; this
test runs two nodes with a floor of 20,000 bytes and a window of 5 blocks so
that small blocks move the limit.

It checks that
- getblockchaininfo, getmininginfo and getblocktemplate report one number,
  and that validation enforces exactly that number;
- a header over the limit is refused as a header, by both nodes, with a log
  line that names the declared size and the limit;
- on a new chain the slots before the genesis block count as size 0;
- the limit rises once most of the window is large blocks, and falls again;
- a node restarted in between agrees with the other;
- after a reorganisation each node applies the limit of the chain it is now
  on;
- a block built by the node fills the limit, and -blockmaxsize lowers that.
"""

import copy

from test_framework.blocktools import create_block, create_coinbase
from test_framework.currency import RpcCurrency
from test_framework.fees import block_floor_fee, legacy_cost, tx_cost
from test_framework.messages import CBlockHeader, CTxOut, ToHex, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

FLOOR = 20_000
# The most coins one of this test's block-filling transactions spends.
MAX_COINS = 8
MULTIPLIER = 4
WINDOW = 5


def expected_limit(sizes):
    """The rule, from the sizes of a chain's blocks in height order."""
    held = sizes[-WINDOW:]
    # The window always has WINDOW slots; those before the genesis block
    # count as size 0.
    window = sorted([0] * (WINDOW - len(held)) + held)
    median = window[(WINDOW - 1) // 2]
    return max(FLOOR, MULTIPLIER * median), median, len(held)


class BlockSizeLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-avalanche=0",
                "-snapsync=0",
                f"-regtestblocksizefloor={FLOOR}",
                f"-regtestblocksizewindow={WINDOW}",
            ]
        ] * 2

    def chain_sizes(self, node):
        tip = node.getblockcount()
        return [
            node.getblockheader(node.getblockhash(h))["size"]
            for h in range(max(0, tip + 1 - WINDOW), tip + 1)
        ]

    def check_limit(self, node):
        """Every interface reports the rule's number for the node's tip."""
        limit, median, window = expected_limit(self.chain_sizes(node))
        chain = node.getblockchaininfo()
        assert_equal(chain["block_size_limit"], limit)
        assert_equal(chain["block_size_median"], median)
        assert_equal(chain["block_size_window"], window)
        mining = node.getmininginfo()
        assert_equal(mining["block_size_limit"], limit)
        assert_equal(mining["block_size_median"], median)
        assert_equal(mining["block_size_window"], window)
        # A node gives out templates only while it has a peer.
        if node.getconnectioncount() > 0:
            template = node.getblocktemplate()
            assert_equal(template["sizelimit"], limit)
            assert_equal(template["sigchecklimit"], limit // 141)
        return limit

    def block_of_size(self, node, size):
        """A block on the node's tip whose serialized size is exactly `size`."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        # The block's one transaction must pay the block's fee floor, which
        # rises steeply as the block fills: a block at the size limit owes
        # about twice the block's issue in fees. The transaction therefore
        # spends as many matured coinbases as an upper bound of that fee
        # takes (the bound is the floor for a transaction that fills `size`
        # and spends MAX_COINS coins), and one XPI more to leave an output.
        cost_bound = legacy_cost(size, MAX_COINS)
        fee_bound = block_floor_fee(node, cost_bound)
        coins, funds = [], 0
        while funds < fee_bound + 1_000_000:
            coins.append(self.wallet.get_utxo(confirmed_only=True))
            funds += self.currency.to_atoms(coins[-1]["value"])
        assert len(coins) <= MAX_COINS
        tx = self.wallet.create_self_transfer_multi(
            utxos_to_spend=coins, fee_per_output=0
        )["tx"]
        assert_equal(tx.vout[0].nValue, funds)

        def build(padding):
            padded = copy.deepcopy(tx)
            left = padding
            while left > 0:
                # Keep every data push between 300 and 9,990 bytes, so the
                # length prefixes have one width and the size is linear.
                take = left if left <= 9_990 else min(9_990, left - 300)
                padded.vout.append(CTxOut(0, CScript([OP_RETURN, b"x" * take])))
                left -= take
            # Exactly the floor of the block this transaction is alone in.
            padded.vout[0].nValue = funds - block_floor_fee(node, tx_cost(padded))
            block = create_block(
                int(tip, 16), create_coinbase(height), ntime, txlist=[padded]
            )
            return block

        padding = max(300, size - 600)
        for _ in range(6):
            block = build(padding)
            got = len(block.serialize())
            if got == size:
                block.solve()
                assert_equal(block.nSize, size)
                return block
            padding += size - got
            assert padding >= 300, "size too small for this helper"
        raise AssertionError(f"could not build a block of {size} bytes")

    def submit(self, block, nodes=None):
        for node in nodes or self.nodes:
            # A connected node may already have it from the other.
            assert node.submitblock(ToHex(block)) in (None, "duplicate")
            assert_equal(node.getbestblockhash(), block.hash_hex)

    def run_test(self):
        a, b = self.nodes
        self.wallet = MiniWallet(a)
        self.currency = RpcCurrency.from_node(a)

        self.log.info("A new chain: the slots before the genesis block are size 0")
        info = a.getblockchaininfo()
        assert_equal(info["block_size_window"], 1)
        assert_equal(info["block_size_median"], 0)
        assert_equal(info["block_size_limit"], FLOOR)
        self.generate(self.wallet, 2)
        # Three blocks of five slots: the median is the smallest of them.
        info = a.getblockchaininfo()
        assert_equal(info["block_size_window"], 3)
        assert_equal(info["block_size_median"], min(self.chain_sizes(a)))
        assert_equal(info["block_size_limit"], FLOOR)
        self.generate(self.wallet, 218)

        self.log.info("Small blocks: the limit is the floor, on every interface")
        assert_equal(self.check_limit(a), FLOOR)
        assert_equal(self.check_limit(b), FLOOR)

        self.log.info("A block of exactly the limit is valid, one byte more is not")
        over = self.block_of_size(a, FLOOR + 1)
        for node in self.nodes:
            assert_equal(node.submitblock(ToHex(over)), "bad-blk-size")
        self.submit(self.block_of_size(a, FLOOR))
        # One large block of five does not move the median.
        assert_equal(self.check_limit(a), FLOOR)

        self.log.info("A header over the limit is refused as a header by both nodes")
        over = self.block_of_size(a, FLOOR + 1)
        for node in self.nodes:
            peer = node.add_p2p_connection(P2PInterface())
            with node.assert_debug_log(
                [
                    f"it declares a block of {FLOOR + 1} bytes and the block "
                    f"size limit at that height is {FLOOR} bytes"
                ]
            ):
                peer.send_without_ping(msg_headers([CBlockHeader(over)]))
            # The header was never stored, so the body is never asked for.
            assert_raises_rpc_error(
                -5, "Block not found", node.getblockheader, over.hash_hex
            )
            node.disconnect_p2ps()

        self.log.info("The limit rises when three of the last five blocks are large")
        self.submit(self.block_of_size(a, FLOOR))
        assert_equal(self.check_limit(a), FLOOR)
        self.submit(self.block_of_size(a, 15_000))
        # Sizes of the window: small, 20000, 20000, 15000 and one small one.
        limit = self.check_limit(a)
        assert_equal(limit, 4 * 15_000)
        assert_equal(self.check_limit(b), limit)

        self.log.info("Validation uses the raised limit")
        over = self.block_of_size(a, limit + 1)
        for node in self.nodes:
            assert_equal(node.submitblock(ToHex(over)), "bad-blk-size")
        self.submit(self.block_of_size(a, limit))
        limit = self.check_limit(a)
        assert_equal(limit, 4 * 20_000)

        self.log.info("A restarted node computes the same limit")
        self.restart_node(1)
        assert_equal(self.check_limit(b), limit)
        self.connect_nodes(0, 1)
        assert_equal(self.check_limit(b), limit)
        self.submit(self.block_of_size(a, limit))
        limit = self.check_limit(a)
        assert_equal(self.check_limit(b), limit)
        assert limit > FLOOR

        self.log.info("Two branches: each block is limited by its own chain")
        self.disconnect_nodes(0, 1)
        fork_limit = limit
        fork_height = a.getblockcount()
        # Node a stays on large blocks, node b mines empty ones until most of
        # its window is small and its limit is back at the floor.
        self.submit(self.block_of_size(a, fork_limit), [a])
        large_tip = a.getbestblockhash()
        self.generate(b, 4, sync_fun=self.no_op)
        assert_equal(self.check_limit(b), FLOOR)
        assert self.check_limit(a) > FLOOR
        # A block valid on a's branch is over the limit on b's.
        on_a = self.block_of_size(a, FLOOR + 1)
        assert_equal(a.submitblock(ToHex(on_a)), None)
        on_b = self.block_of_size(b, FLOOR + 1)
        assert_equal(b.submitblock(ToHex(on_b)), "bad-blk-size")

        self.log.info("After the reorganisation node a applies b's limit")
        self.generate(b, 1, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(a.getbestblockhash(), b.getbestblockhash())
        assert large_tip != a.getbestblockhash()
        assert_equal(self.check_limit(a), FLOOR)
        assert_equal(self.check_limit(b), FLOOR)
        over = self.block_of_size(a, FLOOR + 1)
        for node in self.nodes:
            assert_equal(node.submitblock(ToHex(over)), "bad-blk-size")

        self.log.info("And back: reorganising to the large branch restores its limit")
        self.disconnect_nodes(0, 1)
        a.invalidateblock(a.getblockhash(fork_height + 1))
        assert_equal(a.getbestblockhash(), on_a.hash_hex)
        assert self.check_limit(a) > FLOOR

        self.log.info("A built block fills the limit; -blockmaxsize lowers it")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-acceptnonstdtxn=1"])
        self.wallet.rescan_utxos()
        limit = self.check_limit(a)
        for _ in range(limit // 5_000 + 4):
            self.send_padded(a)
        pending = a.getmempoolinfo()["bytes"]
        assert pending > limit
        block_hash = self.generate(a, 1, sync_fun=self.no_op)[0]
        size = a.getblockheader(block_hash)["size"]
        assert size <= limit, (size, limit)
        # The block is full: not one more of the pending transactions fits.
        # What bounds it is its cost capacity, twice the size limit in cost
        # units. A transaction costs 2 units per byte and 320 for the coin it
        # spends, so the transactions exhaust the capacity a little before
        # their bytes reach the size limit. What is left is less than one
        # more transaction and the room kept beside them: the header, the
        # transaction count and the largest coinbase, framed.
        kept_room = 134 + 4 + 3 + 10_000
        capacity = 2 * limit
        mined = len(a.getblock(block_hash)["tx"]) - 1
        assert mined > 0
        left = capacity - mined * self.padded_cost
        assert 0 <= left < self.padded_cost + 2 * kept_room, (mined, left, limit)
        assert size > limit - kept_room - 5_100 - mined * 320 // 2, (size, limit)

        self.restart_node(
            0,
            extra_args=self.extra_args[0]
            + ["-acceptnonstdtxn=1", "-blockmaxsize=40000"],
        )
        assert self.check_limit(a) > 40_000
        self.refill(a)
        assert a.getmempoolinfo()["bytes"] > 40_000
        block_hash = self.generate(a, 1, sync_fun=self.no_op)[0]
        size = a.getblockheader(block_hash)["size"]
        # The room kept beside the transactions and one more of them is left.
        assert 40_000 - kept_room - 5_100 < size <= 40_000, size

    def send_padded(self, node):
        """A transaction of about 5,000 bytes into the node's mempool.

        It pays what its cost owes in a block filled to its cost capacity,
        so that the node can fill a block with such transactions: a block's
        fee floor rises with how full the block is, and a transaction that
        paid less would only fit a block that stays partly empty."""
        coin = self.wallet.get_utxo(confirmed_only=True)
        tx = self.wallet.create_self_transfer_multi(
            utxos_to_spend=[coin], fee_per_output=0
        )["tx"]
        tx.vout.append(CTxOut(0, CScript([OP_RETURN, b"x" * 4_900])))
        capacity = node.getfeerateinfo()["block_cost_capacity"]
        self.padded_cost = tx_cost(tx)
        tx.vout[0].nValue -= block_floor_fee(node, self.padded_cost, capacity)
        # No fee rate limit: the fee is far above what relay asks.
        node.sendrawtransaction(ToHex(tx), 0)

    def refill(self, node):
        self.wallet.rescan_utxos()
        for _ in range(5):
            self.send_padded(node)


if __name__ == "__main__":
    BlockSizeLimitTest().main()
