#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A pool job asked for while the chain moves is refused as "ask again".

A job pays the unpaid shares as the chain has them at the block the job
builds on. When a block arrives between the node taking its template and
working out those payments, the node gives no job. That refusal is not an
error of the request, and both routes must say so in a way a client can act
on without reading the message:

  getminingjob   RPC error -28
  GET /pool/jobs HTTP 503 with a Retry-After header and "code": "retry"

The window is a few instructions wide, so the test mines blocks from one
thread while it asks for jobs, until each route has refused once. Every
answer in that time must be a job or this refusal, nothing else.
"""

import base64
import http.client
import json
import threading
import time
import urllib.parse

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_rpc_proxy
from test_framework.xpiaddr import encode

RETRY_MESSAGE = "Mining template snapshot unavailable"
RPC_RETRY = -28


class MiningPoolJobRetryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-pooladdress={encode('rxpi', bytes(32), 0)}"]]

    def get_job(self):
        url = urllib.parse.urlparse(self.nodes[0].url)
        auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
        connection.request(
            "GET", "/pool/jobs?worker=http", None, {"Authorization": f"Basic {auth}"}
        )
        reply = connection.getresponse()
        answer = reply.status, reply.getheader("Retry-After"), reply.read()
        connection.close()
        return answer

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 2)

        stop = threading.Event()
        miner_error = []

        def mine():
            # A connection of its own: the test's is in use by this thread's
            # caller.
            rpc = get_rpc_proxy(node.url, 0, timeout=120, coveragedir=None)
            address = node.get_deterministic_priv_key().address
            try:
                while not stop.is_set():
                    rpc.generatetoaddress(1, address)
            except Exception as e:  # pylint: disable=broad-except
                miner_error.append(e)

        miner = threading.Thread(target=mine)
        miner.start()
        refused = {"rpc": 0, "http": 0}
        jobs = {"rpc": 0, "http": 0}
        try:
            deadline = time.time() + 240
            while not (refused["rpc"] and refused["http"]):
                assert time.time() < deadline, f"no refusal seen: {refused}, {jobs}"
                assert not miner_error, miner_error
                try:
                    node.getminingjob("rpc")
                    jobs["rpc"] += 1
                except JSONRPCException as e:
                    assert_equal(e.error["code"], RPC_RETRY)
                    assert_equal(e.error["message"], RETRY_MESSAGE)
                    refused["rpc"] += 1

                status, retry_after, payload = self.get_job()
                if status == 200:
                    jobs["http"] += 1
                    continue
                if status == 429:
                    # More requests than one address may make in a minute.
                    time.sleep(int(retry_after))
                    continue
                assert_equal(status, 503)
                assert_equal(retry_after, "1")
                assert_equal(
                    json.loads(payload), {"error": RETRY_MESSAGE, "code": "retry"}
                )
                refused["http"] += 1
        finally:
            stop.set()
            miner.join()
        assert not miner_error, miner_error
        self.log.info(f"jobs given {jobs}, refused as ask-again {refused}")

        # With the chain at rest both routes give a job again.
        node.getminingjob("rpc")
        assert_equal(self.get_job()[0], 200)


if __name__ == "__main__":
    MiningPoolJobRetryTest().main()
