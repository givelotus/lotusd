#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Exercise active-chain lookups across prune, extension, reorg and restart."""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet


class ActiveChainReadsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-avalanche=0", "-noparkdeepreorg"],
            ["-avalanche=0", "-noparkdeepreorg", "-prune=1", "-fastprune"],
        ]

    def run_test(self):
        ordinary, pruned = self.nodes
        wallet = MiniWallet(ordinary)
        for _ in range(5):
            self.generate(wallet, 200)
        old_hash = ordinary.getblockhash(2)
        next_hash = ordinary.getblockhash(3)
        old_tx = ordinary.getblock(old_hash)["tx"][0]
        assert_equal(pruned.getrawtransaction(old_tx, True, old_hash)["confirmations"], 999)
        assert_equal(pruned.getblockchaininfo()["pruneheight"], 0)
        raw_header = pruned.getblockheader(old_hash, False)

        last_pruned = pruned.pruneblockchain(700)
        assert last_pruned >= 2
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        assert_equal(pruned.getblockhash(2), old_hash)
        assert_equal(pruned.getblockheader(old_hash, False), raw_header)
        assert_equal(pruned.getblockheader(old_hash)["nextblockhash"], next_hash)
        assert_raises_rpc_error(-1, "Block not available", pruned.getrawtransaction, old_tx, True, old_hash)
        assert_equal(ordinary.getrawtransaction(old_tx, True, old_hash)["in_active_chain"], True)

        self.disconnect_nodes(0, 1)
        shorter = self.generate(pruned, 1, sync_fun=self.no_op)[0]
        losing_tx = pruned.getblock(shorter)["tx"][0]
        assert_equal(pruned.getblockheader(shorter)["confirmations"], 1)
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        longer = self.generate(wallet, 2, sync_fun=self.no_op)
        assert longer[0] != shorter
        self.connect_nodes(0, 1)
        self.sync_blocks()

        assert_equal(pruned.getblockhash(1001), longer[0])
        assert_equal(pruned.getblockheader(shorter)["confirmations"], -1)
        assert "nextblockhash" not in pruned.getblockheader(shorter)
        tx = pruned.getrawtransaction(losing_tx, True, shorter)
        assert_equal(tx["in_active_chain"], False)
        assert_equal(tx["confirmations"], 0)
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)

        self.restart_node(1)
        assert_equal(pruned.getblockchaininfo()["bestblockhash"], longer[-1])
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        assert_equal(pruned.getblockheader(old_hash, False), raw_header)


if __name__ == "__main__":
    ActiveChainReadsTest().main()
