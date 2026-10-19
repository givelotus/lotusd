# Copyright (c) 2024 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Chronik pings idle WebSocket clients. It keeps those that answer and closes
those that do not, on its own listener and on /chronik/ws of the RPC port.
"""

import base64
import os
import socket
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, chronik_sub_to_blocks, rpc_port


def connect_without_answering(port, path):
    """Upgrade to a WebSocket on a raw socket, so that nothing answers pings"""
    sock = socket.create_connection(("127.0.0.1", port), timeout=60)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    assert sock.recv(4096).startswith(b"HTTP/1.1 101")
    return sock


def wait_until_closed(sock, timeout):
    """Read what the server sends, without answering, until it closes"""
    deadline = time.time() + timeout
    try:
        while sock.recv(4096):
            assert time.time() < deadline, "Unanswered WebSocket is still open"
    except ConnectionError:
        pass
    sock.close()


class ChronikWsPingTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 1
    extra_args = [["-chronik"]]
    supports_cli = False

    requires = {"chronik"}

    def run_test(self):
        node = self.nodes[0]

        from test_framework.chronik.client import ChronikClient, ChronikWs, pb

        class PingChronikWs(ChronikWs):
            pings = 0

            def on_ping(self, ws, message):
                self.pings += 1

        silent = [
            connect_without_answering(node.chronik_port, "/ws"),
            connect_without_answering(rpc_port(node.index), "/chronik/ws"),
        ]

        # Connect and subscribe to blocks.
        # Disable pinging from the testing framework, otherwise they cancel Chronik's ping timeout.
        clients = [
            PingChronikWs(client, ping_interval=None, ping_timeout=None)
            for client in (
                node.get_chronik_client(),
                ChronikClient("127.0.0.1/chronik", rpc_port(node.index)),
            )
        ]
        for ws in clients:
            chronik_sub_to_blocks(ws, node)

        # Sanity WS check: mine and expect a CONNECTED msg
        self.generate(node, 1)
        for ws in clients:
            assert_equal(ws.recv().block.msg_type, pb.BLK_CONNECTED)

        # Wait for pings while doing nothing but answering them. The ping
        # interval is 5s on regtest, and interacting with the WS would reset
        # the ping timer.
        self.wait_until(lambda: all(ws.pings >= 4 for ws in clients))

        # A client that answers pings stays connected, however long it is idle
        for ws in clients:
            assert ws.is_open
        self.generate(node, 1)
        for ws in clients:
            assert_equal(ws.recv().block.msg_type, pb.BLK_CONNECTED)
            ws.close()

        # A client that answers none of them is closed
        for sock in silent:
            wait_until_closed(sock, 30 * self.options.timeout_factor)


if __name__ == "__main__":
    ChronikWsPingTest().main()
