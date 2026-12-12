#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A node running Chronik starts again after kill -9 with no extra flag.

Chronik commits each block it is told about, so the node makes the block
durable first. A launch-rule node with -chronik is killed with SIGKILL right
after connecting blocks, after its validation queue has drained, and a few
seconds later, both before and after its chain state first reached disk;
each time it restarts with the same arguments, at the tip it had, and goes
on connecting blocks.
"""

import os
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7

ARGS = ["-testdisablehighbandwidthshorttx=0", "-coinbaseversion=7", "-gbtwithoutpeers=1", "-chronik"]


class LaunchChronikCrashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_chronik()

    def crash_and_restart(self, drain, wait):
        node = self.nodes[0]
        self.generate(self.wallet, 3)
        tip = node.getbestblockhash()
        if drain:
            node.syncwithvalidationinterfacequeue()
        time.sleep(wait)
        node.kill_process()
        self.start_node(0, ARGS)
        assert_equal(node.getbestblockhash(), tip)
        self.generate(self.wallet, 1)
        node.syncwithvalidationinterfacequeue()

    def preserved_indexes(self):
        indexes = os.path.join(self.nodes[0].datadir, self.chain, "indexes")
        return sorted(d for d in os.listdir(indexes) if ".before-recovery-" in d)

    def run_test(self):
        self.wallet = MiniWalletV7(self.nodes[0])
        self.generate(self.wallet, 110)
        self.log.info("Kill before the chain state has ever reached disk")
        self.crash_and_restart(drain=False, wait=0)
        # Nothing of the node's chain was on disk, so the index was set
        # aside and rebuilt.
        assert_equal(len(self.preserved_indexes()), 1)

        self.log.info("After a clean restart, the index is rewound, not rebuilt")
        self.restart_node(0, ARGS)
        preserved = self.preserved_indexes()
        self.log.info("Kill right after a block")
        self.crash_and_restart(drain=False, wait=0)
        self.log.info("Kill after Chronik has indexed the block")
        self.crash_and_restart(drain=True, wait=0)
        self.log.info("Kill 5 seconds after a block")
        self.crash_and_restart(drain=True, wait=5)
        assert_equal(self.preserved_indexes(), preserved)

if __name__ == "__main__":
    LaunchChronikCrashTest().main()
