#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Node-owned pool runtime options, private routing and restart state."""

import base64
import http.client
import json
import os
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from mining_pool_unpaid_shares import find_nonce
from test_framework.messages import CBlockHeader, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_auth_cookie,
    p2p_port,
    rpc_port,
)
from test_framework.xpiaddr import encode


class MiningPoolLifecycleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.public_port = p2p_port(40)
        self.add_nodes(2, [[f"-publicbind=127.0.0.1:{self.public_port}"], []])
        with open(self.nodes[1].bitcoinconf, "a", encoding="utf-8") as config:
            config.write("\nminingpool=0\n")
        for node in self.nodes:
            with open(node.bitcoinconf, "a", encoding="utf-8") as config:
                config.write(f"\npooladdress={encode('rxpi', bytes(32), 0)}\n")
        self.start_nodes()

    def request(self, node, method, path, body=None, *, public=False):
        url = urllib.parse.urlparse(node.url)
        auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        connection = http.client.HTTPConnection(
            url.hostname, self.public_port if public else url.port, timeout=15
        )
        connection.request(
            method,
            path,
            body,
            {"Authorization": f"Basic {auth}", "Content-Type": "application/json"},
        )
        reply = connection.getresponse()
        status, payload = reply.status, reply.read()
        connection.close()
        return status, payload

    def run_test(self):
        a, b = self.nodes
        assert_equal(a.getpoolinfo()["enabled"], True)  # Default with RPC enabled.
        assert_equal(a.getpoolinfo()["unpaid_recipients"], 0)
        calls = [
            ("getpoolinfo", []),
            ("getpoolworker", ["disabled"]),
            ("getminingjob", ["disabled"]),
            ("submitminingshare", ["1", "disabled", 0]),
        ]
        for name, args in calls:
            assert_raises_rpc_error(
                -1, "mining pool is disabled", getattr(b, name), *args
            )
        for method, route, body in [
            ("GET", "/pool/jobs", None),
            ("POST", "/pool/submit", "{}"),
            ("GET", "/pool/stats", None),
        ]:
            status, payload = self.request(b, method, route, body)
            assert_equal(status, 503)
            assert_equal(json.loads(payload)["error"], "mining-pool-disabled")
            assert_equal(json.loads(payload)["code"], "disabled")
            if route != "/pool/jobs":  # A job would make a worker of "default".
                # A public listener serves the pool's routes as the RPC port
                # does.
                assert_equal(
                    self.request(a, method, route, body, public=True),
                    self.request(a, method, route, body),
                )

        a.getminingjob("node-a")
        assert_equal(a.getpoolinfo()["active_workers"], 1)
        status, payload = self.request(a, "GET", "/pool/stats")
        assert_equal(status, 200)
        assert_equal(json.loads(payload)["active_workers"], 1)
        # Both forms of the route give the unpaid weight as a decimal string,
        # as the RPCs do: a weight can be too large for a JSON number.
        for path in ("/pool/stats", "/pool/stats?worker=node-a"):
            status, payload = self.request(a, "GET", path)
            assert_equal(status, 200)
            weight = json.loads(payload)["unpaid_weight"]
            assert isinstance(weight, str) and weight.isdecimal(), weight
        self.restart_node(1, ["-miningpool=1"])  # CLI overrides config opt-out.
        assert_equal(b.getpoolinfo()["enabled"], True)
        assert_equal(b.getpoolinfo()["active_workers"], 0)
        b.getminingjob("node-b")
        assert_equal(a.getpoolinfo()["active_workers"], 1)
        self.restart_node(0, [f"-publicbind=127.0.0.1:{self.public_port}"])
        assert_equal(
            a.getpoolinfo()["active_workers"], 0
        )  # Intentional in-memory reset.
        assert_equal(b.getpoolinfo()["active_workers"], 1)
        self.restart_node(1)  # Configuration opt-out takes effect again.
        assert_raises_rpc_error(-1, "mining pool is disabled", b.getpoolinfo)

        # A browser sends a share's fields in the query, with no body, and
        # they reach share validation as the same fields in a body do.
        status, payload = self.request(a, "GET", "/pool/jobs?worker=http-rig")
        assert_equal(status, 200)
        job_id = json.loads(payload)["job_id"]
        for path, body in [
            (f"/pool/submit?worker=http-rig&job_id={job_id}&nonce=7", None),
            (
                "/pool/submit",
                json.dumps({"worker": "http-rig", "job_id": job_id, "nonce": 8}),
            ),
        ]:
            status, payload = self.request(a, "POST", path, body)
            assert_equal(status, 200)
            assert json.loads(payload)["reason"] in (
                "accepted",
                "high-hash",
                "job-not-found",
            ), payload
        # A share is a few short fields: a body larger than 4 KiB is not
        # one, and is refused before it is parsed.
        fields = json.dumps({"worker": "http-rig", "job_id": job_id, "nonce": 9})
        for size, expected in [(4096, 200), (4097, 413)]:
            body = fields + " " * (size - len(fields))
            status, payload = self.request(a, "POST", "/pool/submit", body)
            assert_equal(status, expected)
        assert_equal(json.loads(payload)["reason"], "body-too-large")

        self.test_many_requests_from_one_address()
        for rigs in (16, 100):
            self.test_rigs_with_one_worker_name(rigs)
        self.test_no_pool_during_startup()

    def test_many_requests_from_one_address(self):
        self.log.info("Many GPUs behind one address are all answered")
        start = time.time()
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.public_port, timeout=60
        )

        def ask(method, path):
            connection.request(method, path)
            reply = connection.getresponse()
            payload = reply.read()
            assert_equal((path, reply.status, payload[:80]), (path, 200, payload[:80]))
            return json.loads(payload)

        shares = 0
        for i in range(400):
            worker = f"gpu-{i % 40}"
            job_id = ask("GET", f"/pool/jobs?worker={worker}")["job_id"]
            share = ask(
                "POST", f"/pool/submit?worker={worker}&job_id={job_id}&nonce={i}"
            )
            shares += share["accepted"]
            stats = ask("GET", f"/pool/stats?worker={worker}")
            assert_equal("last_share_time" in stats, stats["accepted_shares"] > 0)
            if share["accepted"]:
                assert int(start) <= stats["last_share_time"] <= time.time()
        connection.close()
        took = time.time() - start
        self.log.info(f"1200 requests, {shares} accepted shares, {took:.1f} s")

    def test_rigs_with_one_worker_name(self, rigs):
        self.log.info(f"{rigs} rigs with one worker name, each on its own job")
        # No worker has a share when a node has started. The proxy is as in
        # front of a pool: one address may otherwise have 64 connections.
        self.restart_node(
            0,
            [
                f"-publicbind=127.0.0.1:{self.public_port}",
                "-trustedproxy=127.0.0.1",
            ],
        )
        node = self.nodes[0]
        now = int(time.time())
        node.setmocktime(now)
        name = f"farm-{rigs}"

        def ask(rig, method, path):
            rig.request(method, path)
            reply = rig.getresponse()
            assert_equal(reply.status, 200)
            return json.loads(reply.read())

        def get_job(rig, query=""):
            return ask(rig, "GET", f"/pool/jobs?worker={name}{query}")

        def submit(rig, job, want_block=False):
            nonce = find_nonce(job, want_block)
            query = f"worker={name}&job_id={job['job_id']}&nonce={nonce}"
            return ask(rig, "POST", f"/pool/submit?{query}")

        def share_reasons(jobs):
            # No two rigs search the same work: they have the name's nonce
            # prefix in common, but not the rest of the header.
            assert_equal(len({job["nonce_prefix"] for job in jobs}), 1)
            headers = set()
            for job in jobs:
                header = FromHex(CBlockHeader(), job["header_hex"])
                header.nNonce = 0
                headers.add(header.hash_int)
            assert_equal(len(headers), rigs)
            reasons = Counter(
                share["reason"] for share in threads.map(submit, senders, jobs)
            )
            self.log.info(f"  shares: {dict(reasons)}")
            return reasons

        # A rig waits for a new block's job on one connection and sends its
        # shares on another.
        connections = []
        for _ in range(2 * rigs):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.public_port, timeout=60
            )
            connection.connect()
            connections.append(connection)
        waiters, senders = connections[:rigs], connections[rigs:]
        with ThreadPoolExecutor(2 * rigs) as threads:
            jobs = list(threads.map(get_job, senders))
            # They all wait for the next block, and are all handed a job at
            # once when it comes.
            query = f"&longpoll=1&since_tip={jobs[0]['prev_block_hash']}"
            waiting = [threads.submit(get_job, rig, query) for rig in waiters]
            node.setmocktime(now + 119)
            before = share_reasons(jobs)
            block = submit(senders[0], get_job(senders[0]), want_block=True)
            assert block["block_found"], block
            jobs = [job.result() for job in waiting]
            assert_equal({job["prev_block_hash"] for job in jobs}, {block["block_hash"]})
            node.setmocktime(now + 238)
            after = share_reasons(jobs)
        for connection in connections:
            connection.close()
        assert_equal((before, after), ({"accepted": rigs}, {"accepted": rigs}))
        node.setmocktime(0)

    def test_no_pool_during_startup(self):
        self.log.info("The pool does not run before the chain is loaded")
        if os.name == "nt":
            return  # No named pipes to hold the startup with.
        node = self.nodes[0]
        self.stop_node(0)
        # Reading this file, after the HTTP server starts and before the chain
        # is loaded, waits until the pipe is opened for writing. It holds no
        # asmap, so the node then stops.
        pipe = os.path.join(node.datadir, "held_asmap")
        os.mkfifo(pipe)
        node.start([f"-asmap={pipe}"])
        try:
            node.wait_for_cookie_credentials()
            user, password = get_auth_cookie(node.datadir, self.chain)
            node.url = f"http://{user}:{password}@127.0.0.1:{rpc_port(0)}"

            def http_is_up():
                try:
                    self.request(node, "GET", "/")
                except ConnectionError:
                    return False
                return True

            self.wait_until(http_is_up)
            for route in ("/pool/jobs", "/pool/stats"):
                status, payload = self.request(node, "GET", route)
                assert_equal(status, 503)
                assert_equal(json.loads(payload)["error"], "mining-pool-unavailable")
        finally:
            with open(pipe, "wb"):
                pass
        node.wait_until_stopped(
            expected_ret_code=1,
            expected_stderr=f'Error: Could not parse asmap file "{pipe}"',
        )


if __name__ == "__main__":
    MiningPoolLifecycleTest().main()
