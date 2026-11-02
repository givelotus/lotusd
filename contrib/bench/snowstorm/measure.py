#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Latency and resource use of Snowstorm on a regtest mesh.

Starts isolated regtest nodes, submits a burst of independent transactions over
RPC to one or more of them, and reports:

- time until every mempool holds the burst, and until every node froze it
- the host's own admit-to-freeze percentiles
- how long a block built on the set takes to reach the slowest peer
- traffic per message type, CPU seconds and peak RSS for each node

--mode=ordinary runs the same burst through ordinary relay, as a baseline.
It turns off the test framework's -checkmempool=1 and -debug, because the first
scans the whole mempool after each admission and the two together swamp the
result. --framework-checks puts them back, to see what they cost.

--origins, --rate and --extra change the burst's shape and the nodes' settings, and
--profile-at runs the macOS sample tool on nodes 0 and 1 during the burst. All
nodes share this machine and loopback, so this measures the software's costs, not
a network. Latency is bounded below by polling and doesn't model propagation.

From the source tree:

    contrib/bench/snowstorm/measure.py \\
        --configfile=<build>/test/config.ini --tmpdir=<scratch> \\
        --txs=1000 --nodes=8 --mode=snowstorm --json=<result.json>
"""
import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "test", "functional"))

from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import get_rpc_proxy  # noqa: E402
from test_framework.wallet import MiniWallet  # noqa: E402

COMMON = ["-maxmempool=1000", "-datacarriersize=223"]
SNOWSTORM = COMMON + [
    "-snowstorm=1",
    "-txreconfull=0",
    "-txreconinterval=0",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
]
ORDINARY = COMMON + ["-snowstorm=0"]
# A coin split into at most this many outputs, the V2 limit is 128.
FAN_OUT = 100


def process_usage(pid):
    """(cpu seconds, RSS KiB) from ps, the same way on macOS and Linux"""
    out = subprocess.check_output(
        ["ps", "-o", "time=,rss=", "-p", str(pid)], text=True).split()
    seconds = 0.0
    for part in out[0].replace("-", ":").split(":"):
        seconds = seconds * 60 + float(part)
    return seconds, int(out[1])


class Measure(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--txs", type=int, default=1000)
        parser.add_argument("--nodes", type=int, default=8)
        parser.add_argument("--mode", choices=("snowstorm", "ordinary"),
                            default="snowstorm")
        parser.add_argument("--submitters", type=int, default=4,
                            help="threads submitting transactions")
        parser.add_argument("--idle-seconds", type=int, default=10)
        parser.add_argument("--timeout", type=int, default=600)
        parser.add_argument("--json", default=None)
        parser.add_argument("--series-seconds", type=float, default=5,
                            help="seconds between time-series points")
        parser.add_argument("--origins", type=int, default=1,
                            help="nodes the burst is submitted to, shared evenly")
        parser.add_argument("--rate", type=float, default=0,
                            help="transactions per second in total, 0 for no pacing")
        parser.add_argument("--extra", action="append", default=[],
                            help="an extra argument for every node, repeatable")
        parser.add_argument("--framework-checks", action="store_true",
                            help="keep the test framework's -checkmempool=1 and full "
                                 "-debug, which a measurement otherwise turns off")
        parser.add_argument("--profile-at", type=float, default=0,
                            help="seconds into the burst to run the macOS sample tool")
        parser.add_argument("--profile-seconds", type=int, default=20)
        parser.add_argument("--profile-out", default="",
                            help="path prefix for the sample tool's output")

    def set_test_params(self):
        self.num_nodes = self.options.nodes
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        args = SNOWSTORM if self.options.mode == "snowstorm" else ORDINARY
        # The framework scans the whole mempool after every admission and logs every
        # message, which outweighs everything this tool is here to measure.
        production = [] if self.options.framework_checks else [
            "-checkmempool=0", "-debug=0"]
        self.extra_args = [list(args) + production + self.options.extra
                           for _ in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        if self.options.mode == "snowstorm":
            self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.connect_nodes(a, b)

    def snowstorm(self):
        return self.options.mode == "snowstorm"

    def usage(self):
        return [process_usage(n.process.pid) for n in self.nodes]

    def traffic(self):
        totals = {}
        for node in self.nodes:
            for peer in node.getpeerinfo():
                for name, count in peer["bytessent_per_msg"].items():
                    totals[name] = totals.get(name, 0) + count
        return totals

    def traffic_delta(self, before):
        now = self.traffic()
        return {k: v - before.get(k, 0) for k, v in sorted(now.items())
                if v != before.get(k, 0)}

    def make_utxos(self, wallet, count):
        """Enough independent coins for one burst, all confirmed"""
        node = self.nodes[0]
        needed = count // FAN_OUT + 1
        self.generate(wallet, 110 + needed, sync_fun=self.no_op)
        self.wait_until(lambda: all(
            n.getbestblockhash() == node.getbestblockhash() for n in self.nodes),
            timeout=300)
        for _ in range(needed):
            wallet.send_self_transfer_multi(from_node=node, num_outputs=FAN_OUT)
        # A block may only take the part of them that has frozen.
        while node.getmempoolinfo()["size"]:
            self.generate(node, 1, sync_fun=self.no_op)
        self.wait_until(lambda: all(
            n.getbestblockhash() == node.getbestblockhash() for n in self.nodes),
            timeout=300)
        wallet.rescan_utxos()

    def run_test(self):
        options = self.options
        result = {"mode": options.mode, "txs": options.txs, "nodes": options.nodes,
                  "submitters": options.submitters, "load_at_start": os.getloadavg()}
        node0 = self.nodes[0]
        wallet = MiniWallet(node0)
        self.make_utxos(wallet, options.txs)
        self.log.info("Coins ready")

        if self.snowstorm():
            self.wait_until(lambda: all(
                n.getsnowstorminfo()["host"]["peers"] == self.num_nodes - 1
                and n.getsnowstorminfo()["tip"] == n.getbestblockhash()
                for n in self.nodes), timeout=120)

        self.log.info("Idle for %ds", options.idle_seconds)
        usage = self.usage()
        traffic = self.traffic()
        time.sleep(options.idle_seconds)
        result["idle"] = {
            "seconds": options.idle_seconds,
            "cpu_seconds_per_node": [
                round(now[0] - then[0], 3) for now, then in zip(self.usage(), usage)],
            "bytes_sent": self.traffic_delta(traffic),
        }

        self.log.info("Signing %d transactions", options.txs)
        txs = [wallet.create_self_transfer() for _ in range(options.txs)]
        txids = {tx["txid"] for tx in txs}
        result["tx_bytes"] = sum(len(tx["hex"]) // 2 for tx in txs)

        usage = self.usage()
        traffic = self.traffic()
        batches = [txs[i::options.submitters] for i in range(options.submitters)]
        submit_ends = []
        # (position in the burst, seconds), to see whether admission slows as the
        # mempool grows.
        submit_times = []
        spacing = options.submitters / options.rate if options.rate else 0
        def submit(index, batch):
            # An RPC connection can't be shared between threads.
            target = self.nodes[index % options.origins]
            rpc = get_rpc_proxy(target.url, target.index, timeout=600)
            began = time.time()
            for position, tx in enumerate(batch):
                if spacing:
                    delay = began + position * spacing - time.time()
                    if delay > 0:
                        time.sleep(delay)
                before = time.time()
                rpc.sendrawtransaction(tx["hex"])
                submit_times.append(
                    (position * options.submitters, time.time() - before))
            submit_ends.append(time.time())

        self.log.info("Submitting")
        start = time.time()
        threads = [threading.Thread(target=submit, args=(i, b))
                   for i, b in enumerate(batches)]
        for thread in threads:
            thread.start()
        pending = set(range(self.num_nodes))
        frozen = set()
        spread_at = None
        frozen_at = None
        peak_rss = [0] * self.num_nodes
        deadline = start + options.timeout
        samples = []
        series = []
        next_series = start
        profiler = []
        if options.profile_at:
            def profile():
                time.sleep(options.profile_at)
                for i in (0, 1):
                    profiler.append(subprocess.Popen(
                        ["sample", str(self.nodes[i].process.pid),
                         str(options.profile_seconds), "-file",
                         f"{options.profile_out}node{i}.txt"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            threading.Thread(target=profile).start()
        while time.time() < deadline:
            if time.time() >= next_series:
                next_series += options.series_seconds
                point = {"t": round(time.time() - start, 1),
                         "mempool": [n.getmempoolinfo()["size"] for n in self.nodes]}
                if self.snowstorm():
                    infos = [n.getsnowstorminfo() for n in self.nodes]
                    point["frozen"] = [i["frozen"]["overlay_size"] for i in infos]
                    point["load"] = os.getloadavg()[0]
                    point["epoch"] = [i["epoch"] for i in infos]
                    point["core_bytes_sent"] = [
                        i["host"]["bytes_sent"] for i in infos]
                    point["owner_busy_s"] = [
                        round(i["diag"]["owner_busy_us"] / 1e6, 1) for i in infos]
                    point["admission_busy_s"] = [
                        round(i["diag"]["admission_busy_us"] / 1e6, 1) for i in infos]
                    point["live_fetches"] = [i["fetches"]["live"] for i in infos]
                    point["replies_over_limit"] = [
                        i["host"]["replies_over_limit"] for i in infos]
                    point["root"] = [i["working_root"][:8] for i in infos]
                    point["prefix"] = [i["prefix_root"][:8] for i in infos]
                    point["run"] = [i["root_run_length"] for i in infos]
                    point["bodies"] = [i["bodies"] for i in infos]
                    point["core"] = [
                        {k: i["core"][k] for k in ("items", "exclusions", "records",
                                                   "probation", "local_rejected",
                                                   "root_changes", "cuts_performed",
                                                   "stale_replies", "catchup_rounds",
                                                   "prefix_isolated_rounds")}
                        for i in infos]
                    point["received"] = [
                        {"match": i["diag"]["received"]["match"]["frames"],
                         "diff": i["diag"]["received"]["diff"]["frames"],
                         "reply": i["diag"]["received"]["reply"]["frames"],
                         "behind": i["diag"]["received"]["abstain_behind_epoch"],
                         "prefix": i["diag"]["received"]["abstain_prefix_mismatch"],
                         "limited": i["diag"]["received"]["abstain_resource_limited"]}
                        for i in infos]
                series.append(point)
            for node in list(pending):
                if self.nodes[node].getmempoolinfo()["size"] >= options.txs:
                    pending.discard(node)
            for i, (_, rss) in enumerate(self.usage()):
                peak_rss[i] = max(peak_rss[i], rss)
            if not pending and spread_at is None:
                spread_at = time.time() - start
                self.log.info("All mempools full at %.3fs", spread_at)
            # getsnowstorminfo copies the core's statistics on the owner thread,
            # so asking often would be measured too. Ask only once it can matter;
            # the host's own admit-to-freeze figures have the finer resolution.
            if self.snowstorm() and not pending:
                sizes = [n.getsnowstorminfo()["frozen"]["overlay_size"]
                         for n in self.nodes]
                samples.append((round(time.time() - start, 3), sizes))
                if min(sizes) >= options.txs:
                    frozen_at = time.time() - start
                    self.log.info("All nodes froze at %.3fs", frozen_at)
                    break
            elif not self.snowstorm() and spread_at is not None:
                break
            time.sleep(0.25)
        for thread in threads:
            thread.join()
        for process in profiler:
            process.wait()
        result["submit_seconds"] = round(max(submit_ends) - start, 3)
        result["series"] = series
        result["load_at_end"] = os.getloadavg()
        tenth = max(options.txs // 10, 1)
        by_decile = {}
        for position, seconds in submit_times:
            by_decile.setdefault(position // tenth, []).append(seconds)
        result["submit_ms_by_decile"] = [
            round(1000 * sum(v) / len(v), 2) for _, v in sorted(by_decile.items())]
        result["all_mempools_seconds"] = spread_at and round(spread_at, 3)
        result["all_frozen_seconds"] = frozen_at and round(frozen_at, 3)
        result["spread_bytes_sent"] = self.traffic_delta(traffic)
        result["spread_cpu_seconds_per_node"] = [
            round(now[0] - then[0], 3) for now, then in zip(self.usage(), usage)]
        result["peak_rss_kib_per_node"] = peak_rss
        if self.snowstorm():
            infos = [n.getsnowstorminfo() for n in self.nodes]
            result["admit_to_freeze_us"] = [i["admit_to_freeze"] for i in infos]
            result["frozen_sizes"] = [i["frozen"]["overlay_size"] for i in infos]
            result["frozen_roots"] = len({i["frozen"]["overlay_root"] for i in infos})
            result["epochs"] = [i["epoch"] for i in infos]
            result["replies_over_limit"] = [i["host"]["replies_over_limit"] for i in infos]
            result["reply_bytes_dropped"] = [i["host"]["reply_bytes_dropped"] for i in infos]
            result["reply_bytes_peak_second"] = [
                i["host"]["reply_bytes_peak_second"] for i in infos]
            result["host"] = infos[0]["host"]
            result["diag_node0"] = infos[0]["diag"]
            result["diag_node1"] = infos[1]["diag"]
            result["fetches_node0"] = infos[0]["fetches"]
            result["fetches_node1"] = infos[1]["fetches"]
            result["core_node1"] = infos[1]["core"]
            result["freeze_samples_tail"] = samples[-5:]
            result["mempool_sizes"] = [
                n.getmempoolinfo()["size"] for n in self.nodes]

        self.log.info("Mining on the set")
        traffic = self.traffic()
        block_start = time.time()
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        mined_at = time.time()
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.nodes), timeout=options.timeout)
        result["block_tx_count"] = len(node0.getblock(block)["tx"]) - 1
        result["block_generate_seconds"] = round(mined_at - block_start, 3)
        result["block_to_slowest_peer_seconds"] = round(time.time() - mined_at, 3)
        result["block_bytes_sent"] = self.traffic_delta(traffic)
        if self.snowstorm():
            result["receipt_node1"] = self.nodes[1].getsnowstorminfo()["receipt"]
            result["template_node0"] = node0.getsnowstorminfo()["template"]

        print(json.dumps(result, indent=1))
        if options.json:
            with open(options.json, "w", encoding="utf8") as out:
                json.dump(result, out, indent=1)

        assert txids <= set(node0.getblock(block)["tx"]) or not self.snowstorm() \
            or frozen_at is None


if __name__ == "__main__":
    Measure().main()
