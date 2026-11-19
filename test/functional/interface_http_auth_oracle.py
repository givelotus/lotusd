#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The HTTP body limit is not a password oracle.

Valid RPC credentials raise the request body limit (submitblock takes any
block a peer can relay), so the server checks them as a request's header
arrives. The answer to a header must not tell a wrong password from a right
one before the RPC brute-force delay: a request with credentials gets no 413
and no 100 Continue before it, and a wrong password then gets the 401 (and
the failed-authentication log line) the RPC server gives. The larger limit
applies to the RPC paths only.

A chunked body declares no length, so the limit is found only as the body
arrives: then too a wrong password gets the 401 after the delay, not a 413.
"""

import base64
import socket
import time
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# The RPC server's delay after a failed authentication (RPC_AUTH_BRUTE_FORCE_DELAY).
AUTH_DELAY = 0.25
# Above the 32 MiB limit without credentials, within the one with them.
DECLARED = 40_000_000
# The body limit without credentials (MIN_SUPPORTED_BODY_SIZE).
UNAUTHORIZED_LIMIT = 0x02000000


class HTTPAuthOracleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def setup_network(self):
        self.setup_nodes()

    def send_header(self, path, password, expect=True):
        url = urllib.parse.urlparse(self.nodes[0].url)
        lines = [f"POST {path} HTTP/1.1", f"Host: {url.hostname}"]
        if password is not None:
            auth = base64.b64encode(f"{url.username}:{password}".encode()).decode()
            lines.append(f"Authorization: Basic {auth}")
        lines.append(f"Content-Length: {DECLARED}")
        if expect:
            lines.append("Expect: 100-continue")
        sock = socket.create_connection((url.hostname, url.port))
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        start = time.monotonic()
        return sock, start

    def send_chunked(self, path, password):
        """A chunked body just over the limit without credentials. Returns
        the socket and when the last of it was sent."""
        url = urllib.parse.urlparse(self.nodes[0].url)
        lines = [f"POST {path} HTTP/1.1", f"Host: {url.hostname}"]
        if password is not None:
            auth = base64.b64encode(f"{url.username}:{password}".encode()).decode()
            lines.append(f"Authorization: Basic {auth}")
        lines.append("Transfer-Encoding: chunked")
        sock = socket.create_connection((url.hostname, url.port))
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        size = UNAUTHORIZED_LIMIT + 1
        piece = 1 << 20
        sent = 0
        try:
            while sent < size:
                n = min(piece, size - sent)
                sock.sendall(f"{n:x}\r\n".encode() + b" " * n + b"\r\n")
                sent += n
        except (BrokenPipeError, ConnectionResetError):
            pass
        return sock, time.monotonic()

    def status(self, sock, start):
        """The first status line, and when it arrived (seconds after the header)."""
        sock.settimeout(30)
        data = b""
        while b"\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        elapsed = time.monotonic() - start
        sock.close()
        return int(data.split(b" ")[1]), elapsed

    def run_test(self):
        url = urllib.parse.urlparse(self.nodes[0].url)

        self.log.info("A wrong password gets 401 after the delay, not an early 413")
        with self.nodes[0].assert_debug_log(["incorrect password attempt"]):
            status, elapsed = self.status(*self.send_header("/", "wrong"))
        assert_equal(status, 401)
        assert elapsed >= AUTH_DELAY, elapsed

        self.log.info("Without Expect: 100-continue, the same")
        with self.nodes[0].assert_debug_log(["incorrect password attempt"]):
            status, elapsed = self.status(*self.send_header("/", "wrong", expect=False))
        assert_equal(status, 401)
        assert elapsed >= AUTH_DELAY, elapsed

        self.log.info("A right password gets 100 Continue, also only after the delay")
        status, elapsed = self.status(*self.send_header("/", url.password))
        assert_equal(status, 100)
        assert elapsed >= AUTH_DELAY, elapsed

        self.log.info("Without credentials the 32 MiB limit answers 413 at once")
        status, _ = self.status(*self.send_header("/", None))
        assert_equal(status, 413)

        self.log.info("A chunked body over the limit: 401 after the delay for a wrong password")
        with self.nodes[0].assert_debug_log(["incorrect password attempt"]):
            status, elapsed = self.status(*self.send_chunked("/", "wrong"))
        assert_equal(status, 401)
        assert elapsed >= AUTH_DELAY, elapsed

        self.log.info("A right password is still reading the body: no early answer")
        sock, start = self.send_chunked("/", url.password)
        sock.settimeout(2 * AUTH_DELAY)
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = None
        sock.close()
        assert data is None, data

        self.log.info("Without credentials a chunked body over the limit gets 413")
        status, _ = self.status(*self.send_chunked("/", None))
        assert_equal(status, 413)

        self.log.info("The larger limit is for the RPC paths only")
        status, _ = self.status(*self.send_header("/rest/tx/00.json", url.password))
        assert_equal(status, 413)


if __name__ == "__main__":
    HTTPAuthOracleTest().main()
