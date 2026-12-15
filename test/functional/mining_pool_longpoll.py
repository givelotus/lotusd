#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test /pool/jobs long-poll push, since_tip validation, reorg wakeups, and
non-starvation under >20 concurrent long-pollers."""

import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import time
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, get_rpc_proxy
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
        assert elapsed_ms < 250, f"expected immediate return, took {elapsed_ms:.1f}ms"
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
            assert elapsed_ms < 250, f"malformed {bad!r} took {elapsed_ms:.1f}ms"
            assert_equal(json.loads(payload)["prev_block_hash"], tip0)

        # 2. 30 concurrent long-pollers (> 16+4=20 workqueue+threads) must NOT
        # starve /pool/stats, /pool/submit, or JSON-RPC getblockcount.
        num_waiters = 30
        with ThreadPoolExecutor(max_workers=num_waiters) as pool:
            futures = [
                pool.submit(
                    self.request,
                    node,
                    "GET",
                    f"/pool/jobs?worker=w{i}&longpoll=1&since_tip={tip0}&timeout_ms=15000",
                )
                for i in range(num_waiters)
            ]
            # Let all 30 requests reach suspended long-poll state.
            time.sleep(0.3)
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
            assert wake_ms < 2000, f"30 waiters took {wake_ms:.1f}ms to wake"

        # 3. Reorg (invalidateblock) also wakes a sleeping long-poller promptly.
        with ThreadPoolExecutor(max_workers=1) as pool:
            reorg_fut = pool.submit(
                self.request,
                node,
                "GET",
                f"/pool/jobs?worker=reorg&longpoll=1&since_tip={tip1}&timeout_ms=15000",
            )
            time.sleep(0.2)
            assert not reorg_fut.done()
            t_reorg = time.monotonic()
            node.invalidateblock(tip1)
            st, _, body = reorg_fut.result(timeout=5)
            reorg_ms = (time.monotonic() - t_reorg) * 1000.0
            assert_equal(st, 200)
            assert_equal(json.loads(body)["prev_block_hash"], tip0)
            assert reorg_ms < 1000, f"reorg wakeup took {reorg_ms:.1f}ms"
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
            time.sleep(0.2)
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
            assert overflow_ms < 250, f"overflow took {overflow_ms:.1f}ms"
            assert_equal(json.loads(body)["prev_block_hash"], tip)

            tip_next = self.generate(node, 1)[0]
            for f in capped:
                st, _, body = f.result(timeout=5)
                assert_equal(st, 200)
                assert_equal(json.loads(body)["prev_block_hash"], tip_next)

        assert_greater_than(node.getblockcount(), 0)


if __name__ == "__main__":
    MiningPoolLongpollTest().main()
