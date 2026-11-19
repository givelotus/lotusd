#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lotus V2 consensus has no transaction byte cap.

The parabolic transaction cost prices a large transaction (C24, P05), so a
transaction above the inherited 1,000,000-byte MAX_TX_SIZE that is otherwise
valid is valid in a block.
"""

from decimal import Decimal

from feature_v2_block_size import padded_tx

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import ToHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class V2TxSizeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]]

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 110)

        self.log.info("A transaction above 1 MB is valid in a block")
        big = padded_tx(wallet, 120, fee=Decimal("5"))
        assert len(big.serialize()) > 1_000_000
        tip = node.getbestblockhash()
        block = create_block(
            int(tip, 16),
            create_coinbase(node.getblockcount() + 1),
            node.getblockheader(tip)["time"] + 1,
            txlist=[big],
        )
        block.solve()
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.getrawtransaction(big.txid_hex, True, block.hash_hex)["size"], len(big.serialize()))


if __name__ == "__main__":
    V2TxSizeTest().main()
