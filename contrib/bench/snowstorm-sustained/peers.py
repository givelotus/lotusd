#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""One real node against synthetic Snowstorm peers (benchmark D1).

`snowstorm-peers run` (src/bench/snowstorm_peers.cpp) runs the peers: real
instances of the unchanged Snowstorm core behind a minimal host loop. They
poll each other in process, and the node dials each of them over its own P2P
transport (addnode onetry), so the node has --peers pollable outbound
Snowstorm peers. The same tool offers the load to the node as an ordinary
inbound peer: version 7 spends of native OP_TRUE outputs, one chain per fixture
coin, so script checks cost next to nothing. A block is mined on the node every
--block-interval seconds; the tool fetches it from the node over P2P and
resets every core to the new tip.

With --build-fixture this builds the fixture instead: version 7 coinbases to
the native OP_TRUE program, split twice FANOUT ways by `snowstorm-peers fanout`,
mined, and the datadir copied to --fixture with coins.txt.

Every second the driver records, from ps, CPU seconds and RSS of the node and
of the tool, and from the node getsnowstorminfo and getmempoolinfo; every
--thread-every seconds the node's per-thread CPU by thread name (proc_pidinfo).
The result is JSON with the series and a summary.

    peers.py --configfile=<build>/test/config.ini --tmpdir=<scratch>/fx-build \\
        --tool=<build>/src/bench/snowstorm-peers --fixture=<scratch>/fx --build-fixture
    peers.py --configfile=<build>/test/config.ini --tmpdir=<scratch>/run \\
        --tool=<build>/src/bench/snowstorm-peers --fixture=<scratch>/fx \\
        --rates=100000:300 --json=<result.json>
"""
import ctypes
import ctypes.util
import json
import math
import os
import queue
import shutil
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "test", "functional"))

from test_framework.currency import RpcCurrency  # noqa: E402
from test_framework.messages import lotus_v2_branch_leaf  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import get_rpc_proxy, p2p_port  # noqa: E402
from test_framework.xpiaddr import encode  # noqa: E402

FANOUT = 128
MATURITY = 100
BATCH = 500
PER_BLOCK = 4000


def usage(pid):
    """(cpu seconds, RSS KiB) of one process, from ps"""
    out = subprocess.check_output(["ps", "-o", "time=,rss=", "-p", str(pid)],
                                  text=True).split()
    # [[DD-]HH:]MM:SS.ss
    days, _, clock = out[0].rpartition("-")
    seconds = 0.0
    for part in clock.split(":"):
        seconds = seconds * 60 + float(part)
    return seconds + 86400 * int(days or 0), int(out[1])


class _ThreadInfo(ctypes.Structure):
    _fields_ = [("user", ctypes.c_uint64), ("system", ctypes.c_uint64),
                ("cpu_usage", ctypes.c_int32), ("policy", ctypes.c_int32),
                ("run_state", ctypes.c_int32), ("flags", ctypes.c_int32),
                ("sleep_time", ctypes.c_int32), ("curpri", ctypes.c_int32),
                ("priority", ctypes.c_int32), ("maxpriority", ctypes.c_int32),
                ("name", ctypes.c_char * 64)]


_libproc = None


def thread_cpu(pid):
    """CPU seconds of each thread of a process, summed by thread name (macOS proc_pidinfo)"""
    global _libproc
    if _libproc is None:
        _libproc = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib")
    handles = (ctypes.c_uint64 * 8192)()
    n = _libproc.proc_pidinfo(pid, 6, ctypes.c_uint64(0), handles, ctypes.sizeof(handles))
    out = {}
    for i in range(max(0, n) // 8):
        info = _ThreadInfo()
        if _libproc.proc_pidinfo(pid, 5, ctypes.c_uint64(handles[i]), ctypes.byref(info),
                                 ctypes.sizeof(info)) > 0:
            name = info.name.decode(errors="replace") or "(unnamed)"
            out[name] = out.get(name, 0.0) + (info.user + info.system) / 1e9
    return out


def clone(src, dst):
    if subprocess.run(["cp", "-cR", src, dst], capture_output=True).returncode != 0:
        shutil.copytree(src, dst)


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, int(math.ceil(p / 100 * len(values))) - 1)]


class Peers(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--tool", required=True)
        parser.add_argument("--fixture", required=True)
        parser.add_argument("--build-fixture", action="store_true")
        parser.add_argument("--coins", type=int, default=3_000_000)
        parser.add_argument("--fanout-fee", type=int, default=200_000)
        parser.add_argument("--rates", default="100000:300",
                            help="offered tx/s for seconds: R:S[,R:S...]")
        parser.add_argument("--peers", type=int, default=37)
        parser.add_argument("--cores", type=int, default=0,
                            help="core instances behind the peers (0: one per peer)")
        parser.add_argument("--workers", type=int, default=12)
        parser.add_argument("--gen-threads", type=int, default=2)
        parser.add_argument("--feed-conns", type=int, default=4)
        parser.add_argument("--fee", type=int, default=2000)
        parser.add_argument("--maxset", type=int, default=65536)
        parser.add_argument("--block-interval", type=float, default=2)
        parser.add_argument("--dbcache", type=int, default=2000)
        parser.add_argument("--maxmempool", type=int, default=4000)
        parser.add_argument("--drain-seconds", type=float, default=30)
        parser.add_argument("--thread-every", type=float, default=10)
        parser.add_argument("--model", action="append", default=[],
                            help="key=value passed to the tool (prop_min_ms, miss_ppm, ...)")
        parser.add_argument("--extra", action="append", default=[])
        parser.add_argument("--stream",
                            help="prebuilt signed stream (snowstorm-sustained stream) to offer; "
                                 "made with --sign-tool if missing. Without it, the tool "
                                 "builds OP_TRUE chains over the fixture's coins")
        parser.add_argument("--sign-tool", help="snowstorm-sustained, to make --stream")
        parser.add_argument("--shape", choices=("pay", "chain"), default="pay",
                            help="stream shape")
        parser.add_argument("--sign-threads", type=int, default=12)
        parser.add_argument("--label", default="")
        parser.add_argument("--json")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 900
        o = self.options
        if o.build_fixture:
            self.extra_args = [["-maxmempool=1000", "-persistmempool=0", "-checkmempool=0",
                                "-blockmaxsize=32000000", "-debug=0", "-txindex=0",
                                "-dbcache=300"]]
        else:
            self.extra_args = [[f"-dbcache={o.dbcache}", f"-maxmempool={o.maxmempool}",
                                "-persistmempool=0", "-checkmempool=0", "-debug=0",
                                "-whitelist=noban@127.0.0.1", "-snowstorm=1",
                                f"-snowstormmaxset={o.maxset}", "-blockmaxsize=32000000",
                                "-maxtipage=100000000", "-avalanche=0"] + o.extra]

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        if not self.options.build_fixture:
            src = os.path.join(self.options.fixture, self.chain)
            dst = os.path.join(self.nodes[0].datadir, self.chain)
            os.makedirs(dst, exist_ok=True)
            for part in os.listdir(src):
                if os.path.isdir(os.path.join(src, part)):
                    shutil.rmtree(os.path.join(dst, part), ignore_errors=True)
                    clone(os.path.join(src, part), os.path.join(dst, part))
        self.start_nodes()

    def run_test(self):
        self.burn = encode("rxpi", lotus_v2_branch_leaf(b"\x4e"))
        if self.options.build_fixture:
            self.build_fixture()
        else:
            self.bench()

    # ------------------------------------------------------------------ fixture
    def submit(self, path):
        node = self.nodes[0]
        with open(path) as f:
            txs = [line.strip() for line in f if line.strip()]
        for start in range(0, len(txs), BATCH):
            for t in txs[start:start + BATCH]:
                node.sendrawtransaction(t)
            if node.getmempoolinfo()["size"] >= PER_BLOCK:
                self.generatetoaddress(node, 1, self.burn, sync_fun=self.no_op,
                                       coinbase_version=7)
        while node.getmempoolinfo()["size"]:
            self.generatetoaddress(node, 1, self.burn, sync_fun=self.no_op, coinbase_version=7)

    def build_fixture(self):
        node = self.nodes[0]
        o = self.options
        coinbases = math.ceil(o.coins / FANOUT / FANOUT)
        self.log.info("Mining %d coinbases to the native OP_TRUE program", coinbases)
        hashes = []
        while len(hashes) < coinbases:
            hashes += self.generatetoaddress(node, min(1000, coinbases - len(hashes)),
                                             self.burn, sync_fun=self.no_op, coinbase_version=7)
        self.generatetoaddress(node, MATURITY, self.burn, sync_fun=self.no_op,
                               coinbase_version=7)
        work = os.path.join(o.tmpdir, "work")
        os.makedirs(work, exist_ok=True)
        current = os.path.join(work, "coins0.txt")
        currency = RpcCurrency.from_node(node)
        with open(current, "w") as f:
            for h in hashes:
                cb = node.getblock(h, 2)["tx"][0]
                for out in cb["vout"]:
                    if out["value"] > 0:
                        f.write(f"{cb['txid']} {out['n']} {currency.to_atoms(out['value'])}\n")
                        break
        for level in (1, 2):
            txs = os.path.join(work, f"txs{level}.txt")
            coins = os.path.join(work, f"coins{level}.txt")
            subprocess.run([o.tool, "fanout", current, str(FANOUT), str(o.fanout_fee), txs,
                            coins], check=True)
            self.submit(txs)
            current = coins
        with open(current) as f:
            lines = f.readlines()[:o.coins]
        self.log.info("%d coins of %s atoms each", len(lines), lines[0].split()[2])
        info = node.gettxoutsetinfo("none")
        tip, height = node.getbestblockhash(), node.getblockcount()
        self.stop_node(0)
        if os.path.exists(o.fixture):
            raise AssertionError(f"{o.fixture} exists")
        shutil.copytree(os.path.join(node.datadir, self.chain),
                        os.path.join(o.fixture, self.chain),
                        ignore=shutil.ignore_patterns("debug.log", "*.lock", "settings.json",
                                                      "mempool.dat", "peers.dat"))
        with open(os.path.join(o.fixture, "coins.txt"), "w") as f:
            f.writelines(lines)
        with open(os.path.join(o.fixture, "fixture.json"), "w") as f:
            json.dump({"coins": len(lines), "fanout": FANOUT, "program": "native OP_TRUE",
                       "tip": tip, "height": height, "utxo_txouts": info["txouts"]}, f,
                      indent=1)

    # ------------------------------------------------------------------ bench
    def read_tool(self):
        for line in self.tool.stdout:
            line = line.strip()
            if line:
                self.tool_lines.put(line)
                if line.startswith(("ERROR", "DISCONNECTED")):
                    self.log.warning("tool: %s", line)
        self.tool_lines.put("EOF")

    def expect(self, prefix, timeout=120):
        deadline = time.time() + timeout
        while True:
            try:
                line = self.tool_lines.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                raise AssertionError(f"no {prefix} from the tool")
            if line.startswith(prefix):
                return line
            if line == "EOF":
                raise AssertionError(f"tool exited before {prefix}")
            self.other_lines.append(line)

    def send(self, line):
        self.tool.stdin.write(line + "\n")
        self.tool.stdin.flush()

    def wait_tip_ack(self, h, timeout=120):
        line = self.expect("TIP ", timeout)
        assert line.split()[1] == h, line

    def sample(self, t0):
        rpc = get_rpc_proxy(self.nodes[0].url, 0, timeout=600, coveragedir=None)
        pid, tool_pid = self.nodes[0].process.pid, self.tool.pid
        last_threads = 0
        while not self.stop_sampling.is_set():
            at = time.time() - t0
            row = {"t": round(at, 2)}
            try:
                row["node"] = usage(pid)
                row["tool"] = usage(tool_pid)
            except Exception as e:
                row["ps_error"] = str(e)
            try:
                row["mempool"] = rpc.getmempoolinfo()["size"]
                info = rpc.getsnowstorminfo()
                core = info.get("core", {})
                host = info.get("host", {})
                row["on"] = info.get("snowstorm_on")
                row["epoch"] = info.get("epoch")
                row["frozen"] = info.get("frozen")
                row["admit_to_freeze"] = info.get("admit_to_freeze")
                row["core"] = {k: v for k, v in core.items() if not isinstance(v, list)}
                row["host"] = {k: v for k, v in host.items() if not isinstance(v, (list, dict))}
                diag = info.get("diag", host.get("diag", {}))
                if isinstance(diag, dict):
                    row["apply"] = diag.get("apply")
                    row["owner_busy_us"] = diag.get("owner_busy_us")
                    row["inbox_lag_max_us"] = diag.get("inbox_lag_max_us")
                    row["wire_sent"] = diag.get("sent")
                    row["wire_received"] = diag.get("received")
                row["fetches"] = info.get("fetches")
                row["template"] = info.get("template")
            except Exception as e:
                row["rpc_error"] = str(e)
            if at - last_threads >= self.options.thread_every:
                last_threads = at
                try:
                    row["node_threads"] = thread_cpu(pid)
                except Exception as e:
                    row["thread_error"] = str(e)
            self.rows.append(row)
            self.stop_sampling.wait(max(0.0, 1.0 - (time.time() - t0 - at)))

    def mine(self, t0):
        rpc = get_rpc_proxy(self.nodes[0].url, 0, timeout=1800, coveragedir=None)
        height = rpc.getblockcount()
        while not self.stop_mining.wait(self.options.block_interval):
            started = time.time()
            try:
                h = rpc.generatetoaddress(1, self.burn, coinbase_version=7)[0]
                header = rpc.getblockheader(h)
            except Exception as e:
                self.blocks.append({"t": round(started - t0, 2), "error": str(e)})
                continue
            height = header["height"]
            self.send(f"tip {h} {height}")
            n = header.get("nTx", 0) - 1
            self.mined += n
            self.blocks.append({"t": round(started - t0, 2), "height": height, "txs": n,
                                "generate_s": round(time.time() - started, 3)})

    def bench(self):
        o = self.options
        node = self.nodes[0]
        fixture = json.load(open(os.path.join(o.fixture, "fixture.json")))
        assert node.getblockcount() == fixture["height"]
        stats = os.path.join(o.tmpdir, "tool-stats.json")
        load = [f"coins={os.path.join(o.fixture, 'coins.txt')}"]
        if o.stream:
            count = int(sum(float(p.split(":")[0]) * float(p.split(":")[1])
                            for p in o.rates.split(",")))
            if not (os.path.exists(o.stream) and os.path.getsize(o.stream) > 0):
                assert o.sign_tool, "--stream is missing and no --sign-tool to make it"
                assert "seed" in fixture, "--sign-tool needs a fixture.py fixture"
                self.log.info("Signing %d %s transactions over %d coins", count, o.shape,
                              fixture["coins"])
                subprocess.run([o.sign_tool, "stream", fixture["seed"],
                                os.path.join(o.fixture, "coins.txt"), str(count), str(o.fee),
                                str(o.sign_threads), o.stream, o.shape], check=True,
                               stderr=subprocess.DEVNULL)
            load = [f"stream={o.stream}"]
        args = [o.tool, "run"] + load + [
                f"node_port={p2p_port(0)}", f"tip={fixture['tip']}",
                f"height={fixture['height']}", f"rates={o.rates}", f"peers={o.peers}",
                f"cores={o.cores or o.peers}", f"workers={o.workers}",
                f"gen_threads={o.gen_threads}", f"feed_conns={o.feed_conns}", f"fee={o.fee}",
                f"maxset={o.maxset}", f"stats={stats}"] + o.model
        self.log.info("Tool: %s", " ".join(args))
        self.tool_lines, self.other_lines = queue.Queue(), []
        self.tool = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=open(os.path.join(o.tmpdir, "tool.err"), "w"),
                                     text=True, bufsize=1)
        threading.Thread(target=self.read_tool, daemon=True).start()
        try:
            self.drive(fixture, stats)
        finally:
            if self.tool.poll() is None:
                try:
                    self.send("quit")
                    self.tool.wait(timeout=60)
                except Exception:
                    self.tool.kill()

    def drive(self, fixture, stats):
        o = self.options
        node = self.nodes[0]
        ports = self.expect("LISTEN").split()[1].split(",")
        for port in ports:
            node.addnode(f"127.0.0.1:{port}", "onetry")
        self.expect("FEED_READY")
        self.wait_until(lambda: node.getsnowstorminfo()["host"]["pollable_peers"] >= o.peers,
                        timeout=120)
        self.log.info("%d pollable peers", node.getsnowstorminfo()["host"]["pollable_peers"])
        tip = self.generatetoaddress(node, 1, self.burn, sync_fun=self.no_op,
                                     coinbase_version=7)[0]
        self.send(f"tip {tip} {fixture['height'] + 1}")
        self.wait_tip_ack(tip)
        self.wait_until(lambda: node.getsnowstorminfo()["snowstorm_on"], timeout=60)
        self.rows, self.blocks, self.mined = [], [], 0
        usage0 = (usage(node.process.pid), usage(self.tool.pid))
        threads0 = thread_cpu(node.process.pid)
        t0 = time.time()
        self.stop_sampling, self.stop_mining = threading.Event(), threading.Event()
        sampler = threading.Thread(target=self.sample, args=(t0,))
        miner = threading.Thread(target=self.mine, args=(t0,))
        sampler.start()
        miner.start()
        self.send("start")
        seconds = sum(float(p.split(":")[1]) for p in o.rates.split(","))
        self.log.info("Offering %s for %.0fs", o.rates, seconds)
        try:
            fed = self.expect("FEED_DONE", timeout=seconds + 180)
        except AssertionError as e:
            fed = f"FEED_DONE ? ({e})"
        fed_at = time.time() - t0
        self.log.info("%s at %.0fs", fed, fed_at)
        time.sleep(o.drain_seconds)
        usage1 = (usage(node.process.pid), usage(self.tool.pid))
        threads1 = thread_cpu(node.process.pid)
        self.stop_mining.set()
        miner.join()
        self.stop_sampling.set()
        sampler.join()
        self.send(f"stats {stats}")
        self.expect("STATS", timeout=120)
        tool_stats = json.load(open(stats))
        info = node.getsnowstorminfo()
        mempool = node.getmempoolinfo()["size"]
        elapsed = time.time() - t0
        result = {
            "label": o.label,
            "settings": {k: getattr(o, k) for k in (
                "rates", "peers", "cores", "workers", "gen_threads", "feed_conns", "fee",
                "maxset", "block_interval", "dbcache", "maxmempool", "model", "extra", "stream",
                "shape")},
            "fixture": fixture,
            "fed": fed, "fed_at_s": round(fed_at, 2), "elapsed_s": round(elapsed, 2),
            "node_cpu_s": round(usage1[0][0] - usage0[0][0], 2),
            "tool_cpu_s": round(usage1[1][0] - usage0[1][0], 2),
            "node_rss_kib_end": usage1[0][1], "tool_rss_kib_end": usage1[1][1],
            "node_thread_cpu_s": {k: round(v - threads0.get(k, 0.0), 2)
                                  for k, v in sorted(threads1.items(),
                                                     key=lambda kv: -kv[1])},
            "mined": self.mined, "mempool_end": mempool,
            "blocks": self.blocks, "series": self.rows, "tool": tool_stats,
            "snowstorminfo_end": info, "loadavg": os.getloadavg(),
            "tool_lines": self.other_lines[-50:],
        }
        result["summary"] = self.summarize(result)
        self.log.info("Summary: %s", json.dumps(result["summary"], indent=1))
        if o.json:
            with open(o.json, "w") as f:
                json.dump(result, f)

    def summarize(self, r):
        rows = [x for x in r["series"] if "node" in x]
        sent = r["tool"]["feed"]["sent"]
        seconds = sum(float(p.split(":")[1]) for p in self.options.rates.split(","))
        out = {"offered": sent, "offered_rate": round(sent / seconds, 1),
               "accepted_mined_plus_mempool": r["mined"] + r["mempool_end"],
               "mined": r["mined"],
               "node_cpu_s_per_s": round(r["node_cpu_s"] / r["elapsed_s"], 2),
               "tool_cpu_s_per_s": round(r["tool_cpu_s"] / r["elapsed_s"], 2)}
        if rows:
            out["node_rss_kib"] = {"start": rows[0]["node"][1],
                                   "max": max(x["node"][1] for x in rows),
                                   "end": rows[-1]["node"][1]}
        lat = [x["admit_to_freeze"] for x in rows if isinstance(x.get("admit_to_freeze"), dict)]
        for key in ("p50_us", "p90_us", "max_us"):
            vals = [x.get(key) for x in lat if x.get(key) is not None]
            if vals:
                out[f"admit_to_freeze_{key}"] = {"p50_of_samples": percentile(vals, 50),
                                                 "p90_of_samples": percentile(vals, 90),
                                                 "max_of_samples": max(vals)}
        frozen = [(x["t"], x["frozen"]["batches"], x["frozen"]["bodies"]) for x in rows
                  if isinstance(x.get("frozen"), dict) and "batches" in x["frozen"]]
        if len(frozen) > 1:
            span = frozen[-1][0] - frozen[0][0]
            out["freezes_per_s"] = round((frozen[-1][1] - frozen[0][1]) / span, 2)
            out["frozen_bodies_per_s"] = round((frozen[-1][2] - frozen[0][2]) / span, 1)
        return out


if __name__ == "__main__":
    Peers().main()
