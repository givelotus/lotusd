#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""-reindex reads back blocks and transactions larger than its read buffer.

The block file scanner reads through a 2 MiB buffer. Neither a block nor a
transaction is bounded by it: this test mines a block of about 6 MB that
holds four transactions of about 1.5 MB each, restarts the node with
-reindex, and requires the same chain, the same block and the same
transactions afterwards.
"""

from decimal import Decimal

from test_framework.messages import CTxOut, ToHex
from test_framework.messages import id_order
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SCAN_BUFFER = 2 * 1024 * 1024
TX_BYTES = 1_500_000
TX_COUNT = 4


class ReindexLargeBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 240

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 110)

        self.log.info("Mine one block of four 1.5 MB transactions")
        txs = []
        for _ in range(TX_COUNT):
            tx = wallet.create_self_transfer(fee=Decimal("100"))["tx"]
            tx.vout.append(CTxOut(0, CScript([OP_RETURN, b"x" * TX_BYTES])))
            txs.append(tx)
        # A block lists its transactions in the order of their ids.
        txs.sort(key=lambda tx: id_order(tx.txid_hex))
        raws = [ToHex(tx) for tx in txs]
        assert all(len(raw) // 2 > TX_BYTES for raw in raws)
        big = self.generateblock(
            node, output=wallet.get_descriptor(), transactions=raws
        )["hash"]
        header = node.getblockheader(big)
        assert header["size"] > 2 * SCAN_BUFFER, header["size"]
        txids = node.getblock(big)["tx"]
        assert_equal(len(txids), TX_COUNT + 1)

        self.log.info("Blocks after it, so the scan has to go on past it")
        self.generate(wallet, 5)
        tip = node.getbestblockhash()
        height = node.getblockcount()
        raw_block = node.getblock(big, 0)

        self.log.info("Reindex")
        self.restart_node(0, extra_args=["-reindex"])
        self.wait_until(lambda: node.getblockcount() == height, timeout=240)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getblock(big)["tx"], txids)
        assert_equal(node.getblock(big, 0), raw_block)
        assert_equal(node.getblockheader(big)["size"], header["size"])
        assert_equal(node.verifychain(4, 10), True)


if __name__ == "__main__":
    ReindexLargeBlockTest().main()
