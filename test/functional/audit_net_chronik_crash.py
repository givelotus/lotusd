#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A Chronik node killed with SIGKILL starts again without a reindex.

A launch-rule node with Chronik is killed right after a block, and again
some seconds after one. Each time it starts with the same options, with no
reindex. It may have lost blocks it had not yet written (a lone node has
nobody to fetch them from again), but its chain and Chronik's agree, and
Chronik follows the blocks mined after the restart. A node without Chronik
starts the same way.
"""

import time

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.v7tx import MiniWalletV7

LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]
CHRONIK = LAUNCH + ["-chronik"]


class NetChronikCrashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [CHRONIK]

    def skip_test_if_missing_module(self):
        self.skip_if_no_chronik()

    def chronik_height(self):
        return self.nodes[0].get_chronik_client().blockchain_info().ok().tip_height

    def crash_and_restart(self, args, wait):
        node = self.nodes[0]
        self.generate(self.mw, 3, sync_fun=self.no_op)
        tip = node.getblockcount()
        node.syncwithvalidationinterfacequeue()
        time.sleep(wait)
        node.kill_process()
        self.start_node(0, args)
        self.log.info(f"restarted at height {node.getblockcount()}, was {tip}")
        assert node.getblockcount() <= tip
        self.generatetoaddress(node, 1, V2_OP_TRUE_ADDRESS, sync_fun=self.no_op)

    def run_test(self):
        node = self.nodes[0]
        self.mw = MiniWalletV7(node)
        self.generate(self.mw, 110, sync_fun=self.no_op)
        for wait in (0, 5):
            self.log.info(f"SIGKILL {wait}s after a block, then a plain start")
            self.crash_and_restart(CHRONIK, wait)
            self.wait_until(lambda: self.chronik_height() == node.getblockcount())

        self.log.info("The same without Chronik")
        self.restart_node(0, LAUNCH)
        self.crash_and_restart(LAUNCH, 0)


if __name__ == "__main__":
    NetChronikCrashTest().main()
