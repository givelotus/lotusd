#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two connected nodes mining at the same moment stay on one chain.

Two launch-rule nodes mine two blocks each at the same time, forty times.
Two chains of equal work may each keep its own tip for a while; the next
block on either settles it, and both nodes then follow one chain, with no
chain parked.
"""

import threading

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-coinbaseversion=7", "-wallettxversion=7", "-gbtwithoutpeers=1"]


class TwoMinersRapidTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        a, b = self.nodes
        addrs = [
            n.get_wallet_rpc(self.default_wallet_name).getnewaddress()
            for n in self.nodes
        ]
        self.generatetoaddress(a, 10, addrs[0])
        ties = 0
        for _ in range(40):
            threads = [
                threading.Thread(
                    target=lambda i=i: self.nodes[i].cli.generatetoaddress(2, addrs[i])
                )
                for i in range(2)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            try:
                self.sync_blocks(timeout=5)
            except AssertionError:
                # Equal work on both sides: one more block settles it.
                ties += 1
                assert_equal(a.getblockcount(), b.getblockcount())
                self.generatetoaddress(a, 1, addrs[0], sync_fun=self.no_op)
                self.sync_blocks(timeout=30)
        self.log.info(f"40 rounds, {ties} settled by a further block")
        for n in self.nodes:
            assert "parked" not in [t["status"] for t in n.getchaintips()]
        assert_equal(a.getbestblockhash(), b.getbestblockhash())


if __name__ == "__main__":
    TwoMinersRapidTest().main()
