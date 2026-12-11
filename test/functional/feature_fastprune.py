# Copyright (c) 2023 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test fastprune mode."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class FeatureFastpruneTest(BitcoinTestFramework):
    num_nodes = 1
    extra_args = [["-fastprune"]]

    def run_test(self):
        self.log.info("ensure that large blocks don't crash or freeze in -fastprune")
        wallet = MiniWallet(self.nodes[0])
        tx = wallet.create_self_transfer()["tx"]
        pad_tx(tx, 0x10001)
        self.generateblock(
            self.nodes[0], output="raw(55)", transactions=[tx.serialize().hex()]
        )
        assert_equal(self.nodes[0].getblockcount(), 201)

        self.log.info("a block larger than a block file is read back and reindexed")
        node = self.nodes[0]
        tip = node.getbestblockhash()
        raw = node.getblock(tip, 0)
        assert len(raw) // 2 > 0x10000
        # A further block goes to another file and leaves that one complete.
        self.generate(node, 1)
        self.restart_node(0, extra_args=["-fastprune", "-reindex"])
        self.wait_until(lambda: node.getblockcount() == 202)
        assert_equal(node.getblockhash(201), tip)
        assert_equal(node.getblock(tip, 0), raw)


if __name__ == "__main__":
    FeatureFastpruneTest().main()
