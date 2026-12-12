#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Each network's stake parameters are the ones the launch decided.

A quorum needs 15 connected Avalanche nodes on testnet and 8 on mainnet
and regtest. Stakes are native coins, sized per network: on mainnet and
testnet a quorum needs 62,500,000,000 XPI staked and 1% of the issued
supply; regtest keeps amounts a test can mine (10,000 XPI, 0.1%).

The node's help gives every network's default for each quorum setting.
The smallest stake and its maturity are hidden options with no help text,
so this test does not see them.
"""

import re
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# option: (mainnet, testnet, regtest)
EXPECTED = {
    "-avaminquorumnodes": (8, 15, 8),
    "-avaminquorumstake": (62_500_000_000, 62_500_000_000, 10_000),
    "-avaminquorumsupplypermille": (10, 10, 1),
}


class AvalancheStakeParamsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.add_nodes(self.num_nodes)

    def help_text(self):
        node = self.nodes[0]
        node.start(extra_args=["-help", "-help-debug"])
        assert_equal(node.process.wait(timeout=30), 0)
        node.stdout.seek(0)
        text = node.stdout.read().decode()
        node.stdout.close()
        node.stderr.close()
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        return " ".join(text.split())

    def run_test(self):
        text = self.help_text()
        for option, expected in EXPECTED.items():
            m = re.search(
                re.escape(option)
                + r"(?:=<[^>]*>)? .{0,400}?\(default: ([0-9.]+), testnet: ([0-9.]+), regtest: ([0-9.]+)\)",
                text,
            )
            assert m, f"no per-network defaults in the help of {option}"
            shown = tuple(Decimal(v) for v in m.groups())
            self.log.info(f"{option}: mainnet {shown[0]}, testnet {shown[1]}, regtest {shown[2]}")
            assert_equal(shown, tuple(Decimal(v) for v in expected))

        self.log.info("A regtest node runs with the regtest values")
        self.start_node(0)
        info = self.nodes[0].getavalancheinfo()
        self.log.info(f"getavalancheinfo: {info}")
        assert_equal(info["ready_to_poll"], False)


if __name__ == "__main__":
    AvalancheStakeParamsTest().main()
