# Copyright (c) 2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test bitcoind aborts if can't disconnect a block.

- Start a single node and generate 3 blocks.
- Delete the undo data.
- Mine a fork that requires disconnecting the tip.
- Verify that bitcoind AbortNode's.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import get_datadir_path


class AbortNodeTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 2
    extra_args = [["-noparkdeepreorg"], []]

    # We'll connect the nodes later
    topology = "none"

    def run_test(self):
        self.generatetoaddress(
            self.nodes[0],
            3,
            self.nodes[0].get_deterministic_native_address(),
            sync_fun=self.no_op,
        )
        datadir = get_datadir_path(self.options.tmpdir, 0)

        # Deleting the undo file will result in reorg failure
        os.unlink(os.path.join(datadir, self.chain, "blocks", "rev00000.dat"))

        # Connecting to a node with a more work chain will trigger a reorg
        # attempt.
        self.generatetoaddress(
            self.nodes[1],
            3,
            self.nodes[1].get_deterministic_native_address(),
            sync_fun=self.no_op,
        )
        with self.nodes[0].assert_debug_log(["Failed to disconnect block"]):
            self.connect_nodes(0, 1)
            self.generatetoaddress(
                self.nodes[1],
                1,
                self.nodes[1].get_deterministic_native_address(),
                sync_fun=self.no_op,
            )

            # Check that node0 aborted
            self.log.info("Waiting for crash")
            self.nodes[0].wait_until_stopped(
                timeout=5,
                expect_error=True,
                expected_stderr="Error: A fatal internal error occurred, see debug.log for details",
            )
        self.log.info("Node crashed - now verifying restart fails")
        self.nodes[0].assert_start_raises_init_error()


if __name__ == "__main__":
    AbortNodeTest().main()
