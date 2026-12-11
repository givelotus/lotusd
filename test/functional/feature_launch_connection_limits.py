# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The connection limits of a default node.

Snowstorm is on by default and draws its polls from outbound peers, so a
default node allows 500 connections and aims for 250 outbound ones. An
explicit -maxconnections still wins.
"""

from test_framework.test_framework import BitcoinTestFramework


class LaunchConnectionLimitsTest(BitcoinTestFramework):
    num_nodes = 1
    setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("A default node: 500 connections, 250 of them outbound")
        with node.assert_debug_log(
            [
                "Using at most 500 automatic connections",
                "Snowstorm: aiming for 250 outbound connections (98 full "
                "relay, 2 block relay only, 150 Avalanche); inbound "
                "connections may exceed outbound ones by 64",
            ]
        ):
            self.restart_node(0)

        self.log.info("An explicit -maxconnections wins")
        with node.assert_debug_log(
            [
                "Using at most 200 automatic connections",
                "Snowstorm: aiming for 200 outbound connections (50 full "
                "relay, 0 block relay only, 150 Avalanche)",
            ]
        ):
            self.restart_node(0, extra_args=["-maxconnections=200"])

        self.log.info("Without Snowstorm the limits are the old ones")
        with node.assert_debug_log(
            ["Using at most"],
            unexpected_msgs=[
                "Using at most 500 automatic connections",
                "Snowstorm: aiming for",
            ],
        ):
            self.restart_node(0, extra_args=["-snowstorm=0"])


if __name__ == "__main__":
    LaunchConnectionLimitsTest().main()
