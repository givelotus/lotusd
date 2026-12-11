# Copyright (c) 2017 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Exercise command line options: -maxaddrtosend and -blockmaxsize.
"""

import time

from test_framework.messages import msg_getaddr
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

MAX_PCT_ADDR_TO_SEND = 23


class AddrCounter(P2PInterface):
    def __init__(self):
        super().__init__()
        self.addr_count = 0

    def on_addr(self, message):
        self.addr_count = len(message.addrs)

    def addr_received(self):
        return self.addr_count > 0


class ABC_CmdLine_Test(BitcoinTestFramework):
    num_nodes = 1

    def maxaddrtosend_test(self, max_addr_to_send):
        node = self.nodes[0]
        self.restart_node(0, extra_args=[f"-maxaddrtosend={max_addr_to_send}"])

        self.log.info(f"Testing -maxaddrtosend={max_addr_to_send}")

        # Fill addrman with enough entries
        for i in range(10000):
            addr = f"{(i >> 8) % 256}.{i % 256}.1.1"
            node.addpeeraddress(addr, 8333)

        assert_greater_than(
            len(node.getnodeaddresses(0)),
            int(max_addr_to_send / (MAX_PCT_ADDR_TO_SEND / 100)),
        )

        mock_time = int(time.time())

        peer = node.add_p2p_connection(AddrCounter())
        peer.send_without_ping(msg_getaddr())

        mock_time += 5 * 60
        node.setmocktime(mock_time)

        peer.wait_until(peer.addr_received)
        assert_equal(peer.addr_count, max_addr_to_send)

    def blockmaxsize_test(self):
        self.log.info("Testing -blockmaxsize")
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            ["-blockmaxsize=0"],
            "Error: Max generated block size must be greater than 0",
        )
        self.nodes[0].assert_start_raises_init_error(
            ["-blockmaxsize=-1"],
            "Error: Max generated block size must be greater than 0",
        )
        # More than the block size limit is accepted: the node then builds
        # up to the limit.
        self.start_node(0, ["-blockmaxsize=1000000000000"])
        self.stop_node(0)

        self.log.info("The block size limit is not a node setting")
        self.nodes[0].assert_start_raises_init_error(
            ["-excessiveblocksize=2000000"],
            "Error: Error parsing command line arguments: Invalid parameter "
            "-excessiveblocksize=2000000",
        )

        # Make sure we leave the test with a node running as this is what the
        # framework expects.
        self.start_node(0, [])

    def run_test(self):
        # Run tests on -maxaddrtosend option
        for max_addr_to_send in [10, 100, 1000]:
            self.maxaddrtosend_test(max_addr_to_send)

        self.blockmaxsize_test()


if __name__ == "__main__":
    ABC_CmdLine_Test().main()
