#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An owned loopback refusal keeps manual-connection diagnostics typed."""

import json
import socket

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class SocketFailureLoggingTest(BitcoinTestFramework):
    num_nodes = 1
    setup_clean_chain = True
    wallet_names = []
    extra_args = [["-logformat=json", "-avalanche=0"]]

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockcount(), 0)
        # A bound, non-listening TCP port times out on macOS. Take a port the
        # kernel says is free and close it before connecting, so the kernel
        # refuses the connection instead. A port derived from the test's seed
        # can be in use by a test with many nodes running at the same time.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        destination = f"127.0.0.1:{port}"
        node.addnode(destination, "onetry")
        self.wait_until(
            lambda: (
                f"connect() to {destination} failed" in node.debug_log_path.read_text()
            ),
            timeout=5,
        )
        self.stop_node(0)
        rows = [
            json.loads(line)
            for line in node.debug_log_path.read_text().splitlines()
            if line.strip()
        ]
        by_event = {row.get("event"): row for row in rows}
        row = by_event["network_manual_connection_failed"]
        assert_equal(row["level"], "info")
        assert f"connect() to {destination} failed" in row["error"]
        assert_equal(row["message"], row["error"])
        assert "fields_truncated" not in row
        assert "peer_id" not in row


if __name__ == "__main__":
    SocketFailureLoggingTest().main()
