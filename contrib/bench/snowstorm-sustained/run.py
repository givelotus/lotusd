#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Sustained load on regtest nodes that start from a fixture's UTXO set.

Every node starts from a copy (an APFS clone where possible) of the fixture's
chain, so its UTXO set holds the fixture's coins and its dbcache decides how
much of it is in memory. `snowstorm-sustained stream` signs the load ahead of
time; `snowstorm-sustained feed` offers it over P2P at a fixed rate to the
entry nodes. A block is mined on node 0 every --block-interval seconds.

Every second the driver records, for each node, CPU seconds and RSS from ps,
and for node 0 the mempool size, the transactions mined so far and, with
Snowstorm on, the host's epoch, frozen overlay size and admit-to-freeze figures
(the host's ring of its last 4096 freezes). The result is JSON with the series
and a summary.

    contrib/bench/snowstorm-sustained/run.py --configfile=<build>/test/config.ini \\
        --tmpdir=<scratch>/run --tool=<build>/src/bench/snowstorm-sustained \\
        --fixture=<fx> --nodes=38 --snowstorm=1 --rate=2000 --seconds=300 \\
        --json=<result.json>
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "test", "functional"))

from test_framework.messages import lotus_v2_branch_leaf  # noqa: E402
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import get_rpc_proxy, p2p_port  # noqa: E402
from test_framework.xpiaddr import encode  # noqa: E402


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


def clone(src, dst):
    """Copy a directory tree, by APFS clone when the filesystem can"""
    if subprocess.run(["cp", "-cR", src, dst], capture_output=True).returncode != 0:
        shutil.copytree(src, dst)


class Sustained(SnowstormMesh, BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--tool", required=True)
        parser.add_argument("--fixture", required=True)
        parser.add_argument("--nodes", type=int, default=1)
        parser.add_argument("--snowstorm", type=int, default=0)
        parser.add_argument("--rate", type=float, required=True, help="offered tx/s")
        parser.add_argument("--seconds", type=float, default=300)
        parser.add_argument("--entries", type=int, default=1,
                            help="nodes the load enters at (0..entries-1)")
        parser.add_argument("--per-entry", type=int, default=2,
                            help="feed connections per entry node")
        parser.add_argument("--block-interval", type=float, default=30)
        parser.add_argument("--fee", type=int, default=2000, help="atoms per transaction")
        parser.add_argument("--stream", help="signed stream to reuse or create")
        parser.add_argument("--shape", choices=("chain", "pay"), default="pay",
                            help="pay: one-input two-output payments; chain: one output each")
        parser.add_argument("--sign-threads", type=int, default=12)
        parser.add_argument("--dbcache", type=int, default=16, help="MiB per node")
        parser.add_argument("--maxmempool", type=int, default=2000, help="MB per node")
        parser.add_argument("--drain-seconds", type=float, default=120)
        parser.add_argument("--extra", action="append", default=[])
        parser.add_argument("--label", default="",
                            help="recorded with the result, e.g. the tree the binary "
                                 "was built from")
        parser.add_argument("--json")

    def set_test_params(self):
        self.num_nodes = self.options.nodes
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        o = self.options
        args = [f"-dbcache={o.dbcache}", f"-maxmempool={o.maxmempool}",
                "-persistmempool=0", "-checkmempool=0", "-debug=0",
                "-whitelist=noban@127.0.0.1", f"-snowstorm={o.snowstorm}"] + o.extra
        if o.nodes > 1:
            # The mesh settings without their small dbcache and mempool.
            args = [a for a in MESH_ARGS if not a.startswith(("-dbcache", "-maxmempool"))] + args
        self.extra_args = [list(args) for _ in range(self.num_nodes)]

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        src = os.path.join(self.options.fixture, self.chain)
        for node in self.nodes:
            dst = os.path.join(node.datadir, self.chain)
            os.makedirs(dst, exist_ok=True)
            # The block files, the UTXO set and the V2 native state, whatever
            # the fixture node kept.
            for part in os.listdir(src):
                if not os.path.isdir(os.path.join(src, part)):
                    continue
                shutil.rmtree(os.path.join(dst, part), ignore_errors=True)
                clone(os.path.join(src, part), os.path.join(dst, part))
        self.start_nodes()

    def setup_network(self):
        self.setup_nodes()
        if self.num_nodes > 1:
            self.connect_mesh()

    def stream(self, coins):
        o = self.options
        path = o.stream or os.path.join(self.options.tmpdir, "stream.bin")
        count = int(o.rate * o.seconds)
        if os.path.exists(path) and os.path.getsize(path) > 0:
            self.log.info("Reusing the stream %s", path)
            return path
        self.log.info("Signing %d transactions over %d coins", count, coins)
        started = time.time()
        signed = subprocess.run([o.tool, "stream", self.seed, os.path.join(o.fixture, "coins.txt"),
                                 str(count), str(o.fee), str(o.sign_threads), path, o.shape],
                                stderr=subprocess.PIPE, text=True)
        if signed.returncode:
            # "coin too small for its fee" means the fixture's coins can't fund this
            # stream: a fixture limit, not a node result.
            if os.path.exists(path):
                os.remove(path)
            raise AssertionError("stream signing failed: " + signed.stderr.strip()[-500:])
        self.log.info("Signed in %.0fs", time.time() - started)
        return path

    def sample(self, t0):
        rows = []
        rpc = get_rpc_proxy(self.nodes[0].url, 0, timeout=600, coveragedir=None)
        while not self.stop_sampling.is_set():
            at = time.time() - t0
            row = {"t": round(at, 2), "nodes": []}
            for node in self.nodes:
                try:
                    row["nodes"].append(usage(node.process.pid))
                except Exception:
                    row["nodes"].append(None)
            try:
                row["mempool"] = rpc.getmempoolinfo()["size"]
                row["mined"] = self.mined
                if self.options.snowstorm:
                    info = rpc.getsnowstorminfo()
                    row["epoch"] = info.get("epoch")
                    row["frozen"] = info.get("frozen", {}).get("overlay_size")
                    row["admit_to_freeze"] = info.get("admit_to_freeze")
                    row["on"] = info.get("snowstorm_on")
            except Exception as e:
                row["error"] = str(e)
            rows.append(row)
            self.stop_sampling.wait(max(0.0, 1.0 - (time.time() - t0 - at)))
        self.rows = rows

    def mine(self, t0):
        rpc = get_rpc_proxy(self.nodes[0].url, 0, timeout=1800, coveragedir=None)
        self.blocks = []
        while not self.stop_mining.wait(self.options.block_interval):
            started = time.time()
            try:
                h = rpc.generatetoaddress(1, self.burn, coinbase_version=7)[0]
                block = rpc.getblock(h, 1)
            except Exception as e:
                self.blocks.append({"t": round(started - t0, 2), "error": str(e)})
                continue
            n = len(block["tx"]) - 1
            self.mined += n
            self.blocks.append({"t": round(started - t0, 2), "txs": n,
                                "size": block["size"],
                                "generate_s": round(time.time() - started, 3)})

    def run_test(self):
        o = self.options
        fixture = json.load(open(os.path.join(o.fixture, "fixture.json")))
        self.seed = fixture["seed"]
        self.burn = encode("rxpi", lotus_v2_branch_leaf(b"\x4e"))
        node0 = self.nodes[0]
        assert node0.getblockcount() == fixture["height"]
        if o.snowstorm:
            self.turn_snowstorm_on(miner=node0)
        stream = self.stream(fixture["coins"])
        self.mined = 0
        ports = ",".join(str(p2p_port(i)) for i in range(o.entries))
        if fixture["coins"] % (o.entries * o.per_entry):
            self.log.warning("coins aren't a multiple of the connections: chains cross links")
        usage0 = [usage(n.process.pid) for n in self.nodes]
        t0 = time.time()
        self.stop_sampling, self.stop_mining = threading.Event(), threading.Event()
        sampler = threading.Thread(target=self.sample, args=(t0,))
        miner = threading.Thread(target=self.mine, args=(t0,))
        sampler.start()
        miner.start()
        feed_json = os.path.join(self.options.tmpdir, "feed.json")
        self.log.info("Offering %.0f tx/s for %.0fs to node(s) %s", o.rate, o.seconds, ports)
        feed = subprocess.run([o.tool, "feed", stream, "127.0.0.1", ports, str(o.rate),
                               str(o.per_entry), str(o.seconds), feed_json],
                              capture_output=True, text=True)
        fed_at = time.time() - t0
        self.log.info("Feed ended at %.0fs: %s", fed_at, feed.stderr.strip()[-200:])
        # Let the nodes finish what they were offered, then stop.
        sent = json.load(open(feed_json)).get("sent", 0) if os.path.exists(feed_json) else 0
        deadline = time.time() + o.drain_seconds
        while time.time() < deadline:
            time.sleep(2)
            if self.mined + node0.getmempoolinfo()["size"] >= sent:
                break
        self.stop_mining.set()
        miner.join()
        self.stop_sampling.set()
        sampler.join()
        usage1 = [usage(n.process.pid) for n in self.nodes]
        result = {
            "settings": {k: getattr(o, k) for k in (
                "nodes", "snowstorm", "rate", "seconds", "entries", "per_entry",
                "block_interval", "fee", "dbcache", "maxmempool", "extra", "shape")},
            "label": o.label,
            "fixture": fixture,
            "feed": json.load(open(feed_json)) if os.path.exists(feed_json) else
            {"error": feed.stderr[-2000:]},
            "fed_at_s": round(fed_at, 2),
            "node_cpu_s": [round(b[0] - a[0], 2) for a, b in zip(usage0, usage1)],
            "node_rss_kib_end": [b[1] for b in usage1],
            "blocks": self.blocks,
            "series": self.rows,
            "loadavg": os.getloadavg(),
        }
        if o.json:
            with open(o.json, "w") as f:
                json.dump(result, f)
        accepted = self.mined + (self.rows[-1].get("mempool") or 0)
        self.log.info("Sent %s, accepted by node 0 %d (mined %d), node 0 CPU %.0fs",
                      result["feed"].get("sent"), accepted, self.mined,
                      result["node_cpu_s"][0])


if __name__ == "__main__":
    Sustained().main()
