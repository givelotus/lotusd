#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test /pool/jobs long-poll push, since_tip validation, reorg wakeups, and
non-starvation under >20 concurrent long-pollers."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import resource
import time
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    get_rpc_proxy,
    p2p_port,
)
from test_framework.xpiaddr import encode


class MiningPoolLongpollTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.supports_cli = False

    def setup_network(self):
        self.add_nodes(1, [["-rpcworkqueue=16", "-rpcthreads=4"]])
        with open(self.nodes[0].bitcoinconf, "a", encoding="utf-8") as config:
            config.write(f"\npooladdress={encode('rxpi', bytes(32), 0)}\n")
        self.start_nodes()

    def request(self, node, method, path, body=None, timeout=20):
        url = urllib.parse.urlparse(node.url)
        auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)
        headers = {
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
            "Connection": "close",
        }
        conn.request(method, path, body, headers)
        reply = conn.getresponse()
        status = reply.status
        resp_headers = {k.lower(): v for k, v in reply.getheaders()}
        payload = reply.read()
        conn.close()
        return status, resp_headers, payload

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 1)
        tip0 = node.getbestblockhash()
        height0 = node.getblockcount()

        # 1. since_tip mismatch returns immediately (<100ms) even with timeout_ms=15000.
        mismatched = "a" * 64
        assert mismatched != tip0
        t0 = time.monotonic()
        status, _, payload = self.request(
            node,
            "GET",
            f"/pool/jobs?worker=mismatch&longpoll=1&since_tip={mismatched}&timeout_ms=15000",
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert_equal(status, 200)
        assert elapsed_ms < 3000, f"expected immediate return, took {elapsed_ms:.1f}ms"
        assert_equal(json.loads(payload)["prev_block_hash"], tip0)

        # Malformed since_tip fails safe with immediate non-longpoll return.
        for bad in ["", "nothex", "1234", f"0x{tip0}", f"{tip0}00"]:
            t0 = time.monotonic()
            status, _, payload = self.request(
                node,
                "GET",
                f"/pool/jobs?worker=bad&longpoll=1&since_tip={bad}&timeout_ms=15000",
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            assert_equal(status, 200)
            assert elapsed_ms < 3000, f"malformed {bad!r} took {elapsed_ms:.1f}ms"
            assert_equal(json.loads(payload)["prev_block_hash"], tip0)

        # 2. 30 concurrent long-pollers (> 16+4=20 workqueue+threads) must NOT
        # starve /pool/stats, /pool/submit, or JSON-RPC getblockcount.
        num_waiters = 30
        with ThreadPoolExecutor(max_workers=num_waiters) as pool:
            futures = []
            for i in range(num_waiters):
                futures.append(
                    pool.submit(
                        self.request,
                        node,
                        "GET",
                        f"/pool/jobs?worker=w{i}&longpoll=1&since_tip={tip0}&timeout_ms=15000",
                    )
                )
                # The queue of 16 is for those that do not wait yet: 30 at
                # the same moment could overfill it.
                time.sleep(0.05)
            # Let all 30 requests reach suspended long-poll state.
            time.sleep(2)
            assert all(not f.done() for f in futures)

            # /pool/stats must respond promptly with 200.
            status, _, stats_payload = self.request(node, "GET", "/pool/stats", timeout=5)
            assert_equal(status, 200)
            assert_equal(json.loads(stats_payload)["enabled"], True)

            # JSON-RPC getblockcount must respond promptly while all 30 sleep.
            quick = get_rpc_proxy(node.url, 0, timeout=5)
            assert_equal(quick.getblockcount(), height0)

            # /pool/submit must respond promptly with 200 (not 503). Use a
            # deterministic non-matching nonce prefix so regtest's 50% PoW
            # target never accidentally seals a block before generate() below.
            job_status, _, job_payload = self.request(
                node, "GET", "/pool/jobs?worker=submitter", timeout=5
            )
            assert_equal(job_status, 200)
            job = json.loads(job_payload)
            submit_status, _, submit_payload = self.request(
                node,
                "POST",
                "/pool/submit",
                json.dumps(
                    {
                        "job_id": job["job_id"],
                        "worker": "submitter",
                        "nonce": str((int(job["nonce_prefix"]) + 1) << 40),
                    }
                ),
                timeout=5,
            )
            assert_equal(submit_status, 200)
            submit_json = json.loads(submit_payload)
            assert_equal(submit_json["accepted"], False)
            assert_equal(submit_json["reason"], "nonce-prefix-mismatch")
            assert all(not f.done() for f in futures)

            # Mining a new block wakes all 30 waiters quickly with the new tip.
            t_wake = time.monotonic()
            tip1 = self.generate(node, 1)[0]
            for f in futures:
                st, _, body = f.result(timeout=5)
                assert_equal(st, 200)
                assert_equal(json.loads(body)["prev_block_hash"], tip1)
            wake_ms = (time.monotonic() - t_wake) * 1000.0
            assert wake_ms < 5000, f"30 waiters took {wake_ms:.1f}ms to wake"

        # 3. Reorg (invalidateblock) also wakes a sleeping long-poller promptly.
        with ThreadPoolExecutor(max_workers=1) as pool:
            reorg_fut = pool.submit(
                self.request,
                node,
                "GET",
                f"/pool/jobs?worker=reorg&longpoll=1&since_tip={tip1}&timeout_ms=15000",
            )
            time.sleep(2)
            assert not reorg_fut.done()
            t_reorg = time.monotonic()
            node.invalidateblock(tip1)
            st, _, body = reorg_fut.result(timeout=5)
            reorg_ms = (time.monotonic() - t_reorg) * 1000.0
            assert_equal(st, 200)
            assert_equal(json.loads(body)["prev_block_hash"], tip0)
            assert reorg_ms < 5000, f"reorg wakeup took {reorg_ms:.1f}ms"
        node.reconsiderblock(tip1)

        # 4. -poolmaxlongpoll cap returns 200 immediately with X-Pool-Longpoll: busy.
        self.restart_node(0, ["-rpcworkqueue=16", "-rpcthreads=4", "-poolmaxlongpoll=2"])
        tip = node.getbestblockhash()
        with ThreadPoolExecutor(max_workers=2) as pool:
            capped = [
                pool.submit(
                    self.request,
                    node,
                    "GET",
                    f"/pool/jobs?worker=cap{i}&longpoll=1&since_tip={tip}&timeout_ms=15000",
                )
                for i in range(2)
            ]
            time.sleep(2)
            assert all(not f.done() for f in capped)

            t0 = time.monotonic()
            st, headers, body = self.request(
                node,
                "GET",
                f"/pool/jobs?worker=overflow&longpoll=1&since_tip={tip}&timeout_ms=15000",
            )
            overflow_ms = (time.monotonic() - t0) * 1000.0
            assert_equal(st, 200)
            assert_equal(headers.get("x-pool-longpoll"), "busy")
            assert overflow_ms < 3000, f"overflow took {overflow_ms:.1f}ms"
            assert_equal(json.loads(body)["prev_block_hash"], tip)

            tip_next = self.generate(node, 1)[0]
            for f in capped:
                st, _, body = f.result(timeout=5)
                assert_equal(st, 200)
                assert_equal(json.loads(body)["prev_block_hash"], tip_next)

        self.test_every_miner_is_answered_when_a_block_arrives()

    def test_every_miner_is_answered_when_a_block_arrives(self):
        """300 miners behind a trusted proxy, as a public pool has them, wait
        for a block. When it arrives each takes the new job, asks to wait for
        the next block and sends a share, all at the same moment. The node has
        its default limits, and refuses none of it."""
        miners = 300
        # For this process and, inherited, the node: each has 600 connections.
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 2048:
            resource.setrlimit(resource.RLIMIT_NOFILE, (2048, hard))
        port = p2p_port(self.num_nodes)
        self.restart_node(
            0,
            [f"-publicbind=127.0.0.1:{port}", "-trustedproxy=127.0.0.1"],
        )
        node = self.nodes[0]
        tip = node.getbestblockhash()

        def ask_all(requests):
            """Send (miner, method, path, body) all at once, on connections
            that are open already. Returns the connections."""
            connections = [
                http.client.HTTPConnection("127.0.0.1", port, timeout=60)
                for _ in requests
            ]
            for connection in connections:
                connection.connect()
            for connection, (miner, method, path, body) in zip(connections, requests):
                connection.request(
                    method,
                    path,
                    body,
                    {
                        "Content-Type": "application/json",
                        "X-Forwarded-For": f"10.0.{miner // 250}.{miner % 250 + 1}",
                        "Connection": "close",
                    },
                )
            return connections

        def answers(connections):
            replies = [connection.getresponse() for connection in connections]
            return [(reply.status, reply.read()) for reply in replies]

        def jobs(miner, since_tip, timeout_ms):
            path = (
                f"/pool/jobs?worker=miner{miner}&longpoll=1"
                f"&since_tip={since_tip}&timeout_ms={timeout_ms}"
            )
            return miner, "GET", path, None

        waiting = ask_all([jobs(miner, tip, 30000) for miner in range(miners)])
        time.sleep(2)
        next_tip = self.generate(node, 1)[0]
        requests = []
        for miner, (status, payload) in enumerate(answers(waiting)):
            assert_equal(status, 200)
            job = json.loads(payload)
            assert_equal(job["prev_block_hash"], next_tip)
            requests.append(jobs(miner, next_tip, 1000))
            # Another miner's nonce prefix: an answer, and never a block.
            share = {
                "job_id": job["job_id"],
                "worker": f"miner{miner}",
                "nonce": str((int(job["nonce_prefix"]) + 1) << 40),
            }
            requests.append((miner, "POST", "/pool/submit", json.dumps(share)))
        statuses = [status for status, _ in answers(ask_all(requests))]
        assert_equal(Counter(statuses), {200: 2 * miners})


if __name__ == "__main__":
    MiningPoolLongpollTest().main()
