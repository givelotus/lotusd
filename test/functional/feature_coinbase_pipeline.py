#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block's coinbase coins enter the committed coin tree with the next block.

The coin tree root a block commits in its state root (`utxo_root` of
getblockmonetarystate) holds the coins of its parent's coinbase and not those
of its own. So:

- block 1 commits the empty tree, the root the genesis block commits, and
  block 2 is the first block whose tree holds a coin;
- a block's coinbase coin can be looked up (gettxout) as soon as the block is
  connected, a block before the tree holds it;
- two blocks on one parent with the same transactions and different
  coinbases commit the same coin tree root and the same state root;
- a reorganisation from the genesis block up, three blocks deep, and the way
  back give every block the roots it had;
- a restart and a reindex give every block the roots it had, and the node
  then mines a block its peer accepts.
"""

from test_framework.address import (
    ADDRESS_ECREG_P2SH_OP_TRUE,
    ADDRESS_ECREG_UNSPENDABLE,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class CoinbasePipelineTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0", "-noparkdeepreorg"]] * 2

    def setup_network(self):
        self.setup_nodes()

    def roots(self, node, block_hash):
        state = node.getblockmonetarystate(block_hash)
        return (
            node.getblockheader(block_hash)["stateroot"],
            state["utxo_root"],
        )

    def chain_roots(self, node):
        return [
            self.roots(node, node.getblockhash(height))
            for height in range(node.getblockcount() + 1)
        ]

    def coinbase_of(self, node, block_hash):
        return node.getblock(block_hash)["tx"][0]

    def run_test(self):
        node, peer = self.nodes

        self.log.info("Block 1 commits the empty tree; block 2 holds block 1's coinbase")
        genesis = node.getblockhash(0)
        empty_root = node.getblockmonetarystate(genesis)["utxo_root"]
        first = self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        assert_equal(self.roots(node, first)[1], empty_root)
        # The coin exists all the same.
        first_coinbase = self.coinbase_of(node, first)
        assert node.gettxout(first_coinbase, 0) is not None
        assert_equal(node.gettxoutsetinfo()["txouts"], 1)
        second = self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        second_root = self.roots(node, second)[1]
        assert second_root != empty_root
        third = self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        assert self.roots(node, third)[1] != second_root
        branch_a = self.chain_roots(node)
        hashes_a = [node.getblockhash(h) for h in range(4)]

        self.log.info("A reorganisation from the genesis block up and back")
        # The peer builds four blocks of its own on the genesis block, paying
        # another address.
        self.generatetoaddress(
            peer, 4, ADDRESS_ECREG_UNSPENDABLE, sync_fun=self.no_op
        )
        branch_b = self.chain_roots(peer)
        hashes_b = [peer.getblockhash(h) for h in range(5)]
        # Its block 1 commits the empty tree too, and the same state root as
        # the node's block 1 if both carry the same target.
        assert_equal(branch_b[1][1], empty_root)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), hashes_b[4])
        assert_equal(self.chain_roots(node), branch_b)
        # Back to the first branch, three blocks deep, down to the genesis
        # block.
        node.invalidateblock(hashes_b[1])
        assert_equal(node.getbestblockhash(), hashes_a[3])
        assert_equal(self.chain_roots(node), branch_a)
        assert node.gettxout(first_coinbase, 0) is not None
        # And forward again.
        node.reconsiderblock(hashes_b[1])
        assert_equal(node.getbestblockhash(), hashes_b[4])
        assert_equal(self.chain_roots(node), branch_b)
        assert node.gettxout(first_coinbase, 0) is None

        self.log.info("Different coinbases, the same roots")
        wallet = MiniWallet(node)
        self.generate(wallet, 1, sync_fun=self.sync_blocks)
        self.generatetoaddress(
            node, 100, ADDRESS_ECREG_UNSPENDABLE, sync_fun=self.sync_blocks
        )
        payment = wallet.send_self_transfer(from_node=node)
        self.sync_mempools()
        self.disconnect_nodes(0, 1)
        ours = self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        theirs = self.generatetoaddress(
            peer, 1, ADDRESS_ECREG_UNSPENDABLE, sync_fun=self.no_op
        )[0]
        assert ours != theirs
        our_block = node.getblock(ours)
        their_block = peer.getblock(theirs)
        assert_equal(our_block["previousblockhash"], their_block["previousblockhash"])
        assert_equal(our_block["tx"][1:], their_block["tx"][1:])
        assert_equal(our_block["tx"][1:], [payment["txid"]])
        assert our_block["tx"][0] != their_block["tx"][0]
        assert our_block["merkleroot"] != their_block["merkleroot"]
        assert_equal(self.roots(node, ours), self.roots(peer, theirs))
        # The blocks that follow differ: each takes in its parent's coinbase.
        our_next = self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        their_next = self.generatetoaddress(
            peer, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )[0]
        assert self.roots(node, our_next)[1] != self.roots(peer, their_next)[1]

        self.log.info("The peer follows the node's longer branch")
        self.generatetoaddress(
            node, 2, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.no_op
        )
        self.connect_nodes(0, 1)
        self.sync_blocks()
        before = self.chain_roots(node)
        assert_equal(self.chain_roots(peer), before)
        tip_coinbase = self.coinbase_of(node, node.getbestblockhash())
        coins = node.gettxoutsetinfo()

        self.log.info("A restart keeps the roots and the tip's coinbase coin")
        self.restart_node(0, self.extra_args[0])
        assert_equal(self.chain_roots(node), before)
        assert node.gettxout(tip_coinbase, 0) is not None
        after = node.gettxoutsetinfo()
        for field in ("height", "bestblock", "txouts", "hash_serialized"):
            assert_equal(after[field], coins[field])
        self.connect_nodes(0, 1)
        self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.sync_blocks
        )
        self.generatetoaddress(
            peer, 1, ADDRESS_ECREG_UNSPENDABLE, sync_fun=self.sync_blocks
        )
        before = self.chain_roots(node)
        coins = node.gettxoutsetinfo()

        self.log.info("A reindex gives every block the roots it had")
        self.restart_node(0, self.extra_args[0] + ["-reindex"])
        self.wait_until(lambda: node.getblockcount() == len(before) - 1)
        assert_equal(self.chain_roots(node), before)
        after = node.gettxoutsetinfo()
        for field in ("height", "bestblock", "txouts", "hash_serialized"):
            assert_equal(after[field], coins[field])
        self.connect_nodes(0, 1)
        self.generatetoaddress(
            node, 1, ADDRESS_ECREG_P2SH_OP_TRUE, sync_fun=self.sync_blocks
        )
        assert_equal(self.chain_roots(peer), self.chain_roots(node))


if __name__ == "__main__":
    CoinbasePipelineTest().main()
