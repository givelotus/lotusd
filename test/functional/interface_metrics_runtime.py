#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the runtime metrics at /metrics: the RPC work queue (depth,
capacity, in-flight and suspended requests, refusals) and the standard
process_* metrics."""

from concurrent.futures import ThreadPoolExecutor

from test_framework.metrics import m, scrape
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy


class RuntimeMetricsTest(BitcoinTestFramework):
    num_nodes = 1
    extra_args = [["-metrics", "-rpcworkqueue=7"]]

    def start_long_poll(self, executor, height, timeout_ms):
        proxy = get_rpc_proxy(self.nodes[0].url, 0, timeout=60)
        return executor.submit(proxy.waitforblockheight, height, timeout_ms)

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Process metrics, without the namespace")
        s = scrape(node)
        assert s.value("process_resident_memory_bytes") > 1e6
        assert s.value("process_virtual_memory_bytes") >= s.value(
            "process_resident_memory_bytes"
        )
        assert s.value("process_open_fds") > 10
        assert s.value("process_max_fds") >= s.value("process_open_fds")
        assert s.value("process_start_time_seconds") > 1e9

        self.log.info("Work queue capacity, and the scrape itself in flight")
        assert_equal(s.value(m("rpc_work_queue_capacity")), 7)
        assert s.value(m("rpc_work_in_flight")) >= 1
        assert_equal(s.value(m("rpc_work_suspended")), 0)
        assert_equal(s.value(m("rpc_work_queue_rejected_total")), 0)

        with ThreadPoolExecutor(max_workers=2) as executor:
            self.log.info("A long poll is suspended without a worker")
            height = node.getblockcount()
            waiting = self.start_long_poll(executor, height + 100, 4000)
            self.wait_until(lambda: scrape(node).value(m("rpc_work_suspended")) == 1)
            waiting.result()
            self.wait_until(lambda: scrape(node).value(m("rpc_work_suspended")) == 0)

            self.log.info("The suspension limit leaves room for ordinary RPCs")
            self.restart_node(0, ["-metrics", "-rpcworkqueue=2", "-rpcthreads=1"])
            # The queue takes two requests arriving together, such as a long
            # poll and a scrape, so the long polls start one at a time.
            waiting = []
            for count in (1, 2):
                waiting.append(self.start_long_poll(executor, height + 100, 10000))
                self.wait_until(
                    lambda: scrape(node).value(m("rpc_work_suspended")) == count
                )
            assert_raises_rpc_error(
                -1,
                "Too many RPC requests waiting for a block",
                node.waitforblockheight,
                height + 100,
                1_000,
            )
            assert_equal(node.getblockcount(), height)
            s = scrape(node)
            assert_equal(s.value(m("rpc_work_queue_rejected_total")), 0)
            assert_equal(s.value(m("rpc_work_queue_capacity")), 2)
            assert_equal(s.value(m("rpc_work_suspended")), 2)
            for long_poll in waiting:
                long_poll.result()
            self.wait_until(lambda: scrape(node).value(m("rpc_work_suspended")) == 0)


if __name__ == "__main__":
    RuntimeMetricsTest().main()
