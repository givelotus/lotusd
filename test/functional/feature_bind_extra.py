# Copyright (c) 2014-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Test starting bitcoind with -bind and/or -bind=...=onion and confirm
that bind happens on the expected ports.
"""

import sys

from test_framework.netutil import addr_to_hex, get_bind_addrs
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port, rpc_port


class BindExtraTest(BitcoinTestFramework):
    setup_clean_chain = True
    # Avoid any -bind= on the command line. Force the framework to avoid
    # adding -bind=127.0.0.1.
    bind_to_localhost_only = False
    num_nodes = 2

    def setup_network(self):
        # Due to OS-specific network stats queries, we only run on Linux.
        self.log.info("Checking for Linux")
        if not sys.platform.startswith("linux"):
            raise SkipTest("This test can only be run on Linux.")

        loopback_ipv4 = addr_to_hex("127.0.0.1")

        # Start custom ports by reusing unused p2p ports
        port = p2p_port(self.num_nodes)
        self.onion_port = port
        port += 1

        # Array of tuples [command line arguments, expected bind addresses].
        self.expected = []

        # Node0, single explicit -bind=...
        self.expected.append(
            [[f"-bind=127.0.0.1:{port}"], [(loopback_ipv4, port)]],
        )
        port += 1

        # Node1, multiple explicit -bind=... addresses
        self.expected.append(
            [
                [f"-bind=127.0.0.1:{port}", f"-bind=127.0.0.1:{port + 1}"],
                [(loopback_ipv4, port), (loopback_ipv4, port + 1)],
            ],
        )
        port += 2

        self.extra_args = [e[0] for e in self.expected]
        self.setup_nodes()

    def run_test(self):
        for i, (args, expected_services) in enumerate(self.expected):
            self.log.info(f"Checking listening ports of node {i} with {args}")
            pid = self.nodes[i].process.pid
            binds = set(get_bind_addrs(pid))
            # Remove IPv6 addresses because on some CI environments "::1" is not configured
            # on the system (so our test_ipv6_local() would return False), but it is
            # possible to bind on "::". This makes it unpredictable whether to expect
            # that bitcoind has bound on "::1" (for RPC) and "::" (for P2P).
            ipv6_addr_len_bytes = 32
            binds = set(filter(lambda e: len(e[0]) != ipv6_addr_len_bytes, binds))
            # Remove RPC ports. They are not relevant for this test.
            binds = set(filter(lambda e: e[1] != rpc_port(i), binds))
            assert_equal(binds, set(expected_services))

        # Lotus uses WebSocket-only peering (-p2prawlisten=0), so -bind=...=onion
        # must be rejected at startup.
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            extra_args=[f"-bind=127.0.0.1:{self.onion_port}=onion"],
            expected_msg=(
                "Error: -bind=...=onion is the target of a Tor onion service, "
                "which carries raw P2P, so it cannot be used with -p2prawlisten=0"
            ),
        )
        self.start_node(0, extra_args=self.expected[0][0])


if __name__ == "__main__":
    BindExtraTest().main()
