#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Profile the state path a real regtest lotusd runs when it connects blocks.

Stages, each a subcommand, so a long run can stop and resume:

  grow     Node A mines and fans out OP_TRUE coins until the set holds
           --coins coins (1 coinbase -> 255 -> 65,025 -> up to 255 each).
  blocks   Node A builds measured blocks of --txs one-input one-output
           payments, each spending a random coin of the grown set.
  dump     Node A writes every block of its chain to <dir>/blocks/.
  replay   Node B, a fresh node without A's mempool, receives every block
           through submitblock, as a peer's block would arrive. It records
           the wall time of each call and the node's resident memory after it.

Node B is the measurement: it runs ConnectBlock and ComputeV2BlockStateRoot
on blocks it has never seen, so no mempool overlay shortcut applies.
"""

import argparse
import base64
import http.client
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

FUNCTIONAL = Path(os.environ.get("LOTUS_FUNCTIONAL", ""))
sys.path.insert(0, str(FUNCTIONAL))
from test_framework.messages import COutPoint, CTransaction, FromHex, ToHex  # noqa: E402
from test_framework.messages import lotus_v2_branch_leaf  # noqa: E402
from test_framework.v7tx import (  # noqa: E402
    MiniWalletV7,
    regtest_native_address,
    v2_op_true_txout,
    v7_input,
)

V2_OP_TRUE = b"\x4e"
ADDRESS = regtest_native_address(lotus_v2_branch_leaf(V2_OP_TRUE))
USER, PASSWORD = "profile", "profile"
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


class Rpc:
    def __init__(self, port, timeout=3600):
        self.port, self.timeout, self.conn, self.id = port, timeout, None, 0

    def __call__(self, method, *params):
        self.id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method,
                           "params": list(params)})
        for attempt in range(3):
            if self.conn is None:
                self.conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                                       timeout=self.timeout)
            try:
                self.conn.request("POST", "/", body, {"Authorization": AUTH,
                                                      "Content-Type": "application/json"})
                reply = json.loads(self.conn.getresponse().read())
                if reply.get("error"):
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]
            except (http.client.HTTPException, ConnectionError, OSError):
                self.conn = None
                if attempt == 2:
                    raise


def start(binary, datadir, port, extra):
    datadir.mkdir(parents=True, exist_ok=True)
    cmd = [binary, "-regtest", f"-datadir={datadir}", f"-rpcport={port}",
           f"-port={port + 1}", "-listen=0", "-discover=0", "-dnsseed=0",
           "-natpmp=0", "-listenonion=0", "-server=1", f"-rpcuser={USER}",
           f"-rpcpassword={PASSWORD}", "-rpcthreads=8", "-rpcworkqueue=256",
           "-debug=bench", "-printtoconsole=0"] + extra
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=open(datadir / "stderr.log", "a"))
    rpc = Rpc(port)
    for _ in range(600):
        if proc.poll() is not None:
            raise RuntimeError(f"lotusd exited: {(datadir / 'stderr.log').read_text()}")
        try:
            rpc("getblockcount")
            return proc, rpc
        except Exception:
            time.sleep(0.5)
    raise TimeoutError("lotusd did not answer")


def stop(proc, rpc):
    rpc("stop")
    proc.wait(timeout=1800)


def rss_kib(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                         capture_output=True, text=True).stdout.strip()
    return int(out or 0)


def coinbase_coin(rpc, height):
    block = rpc("getblock", rpc("getblockhash", height), 2)
    tx = FromHex(CTransaction(), block["tx"][0]["hex"])
    for n, out in enumerate(tx.vout):
        if MiniWalletV7.is_own_output(out.nValue, out.scriptPubKey.hex()):
            return tx.txid_int, n, out.nValue
    raise RuntimeError("no OP_TRUE coinbase output")


def payment(prev, outputs, fee):
    txid, index, value = prev
    tx = CTransaction()
    tx.nVersion = 7
    tx.fHasV2Lock = True
    tx.nV2Lock = 0
    tx.nLockTime = 0
    tx.vin = [v7_input(COutPoint(txid, index), V2_OP_TRUE)]
    each = (value - fee) // outputs
    out = v2_op_true_txout(each)
    tx.vout = [out] * outputs
    return tx, each


def submit(rpc, hexes, chunk=500):
    for i in range(0, len(hexes), chunk):
        result = rpc("submitrawtxbatch", hexes[i:i + chunk])
        if not result.get("accepted", True):
            raise RuntimeError(f"batch refused: {json.dumps(result)[:2000]}")


def mine(rpc):
    return rpc("generatetoaddress", 1, ADDRESS)[0]


def grow(args, rpc, proc):
    state = Path(args.dir) / "coins.json"
    wanted = (args.coins + 254) // 255
    coinbases = (wanted + 254) // 255
    rpc("generatetoaddress", coinbases + 101, ADDRESS)
    fee = args.fanout_fee
    level1 = [payment(coinbase_coin(rpc, h), 255, fee) for h in range(1, coinbases + 1)]
    submit(rpc, [ToHex(t) for t, _ in level1])
    mine(rpc)
    # txid_int is recomputed (about 30 ms for 255 outputs) on every access.
    ids = [(tx.txid_int, each) for tx, each in level1]
    sources = [(txid, i, each) for txid, each in ids for i in range(255)]
    fanouts = []
    per_block = args.fanouts_per_block
    t0 = time.time()
    for start_at in range(0, min(wanted, len(sources)), per_block):
        batch = []
        for prev in sources[start_at:start_at + per_block][:wanted - start_at]:
            tx, each3 = payment(prev, 255, fee)
            batch.append(tx)
            fanouts.append((f"{tx.txid_int:064x}", each3))
        submit(rpc, [ToHex(t) for t in batch])
        mine(rpc)
        print(f"grow: {len(fanouts) * 255} coins at height {rpc('getblockcount')}"
              f" ({time.time() - t0:.0f} s, node rss {rss_kib(proc.pid) // 1024} MiB)",
              flush=True)
    state.write_text(json.dumps({"fanouts": fanouts}))


def blocks(args, rpc):
    state = json.loads((Path(args.dir) / "coins.json").read_text())
    spent = set(map(tuple, json.loads((Path(args.dir) / "spent.json").read_text()))) \
        if (Path(args.dir) / "spent.json").exists() else set()
    rng = random.Random(args.seed)
    fanouts = state["fanouts"]
    made = []
    for _ in range(args.count):
        txs = []
        while len(txs) < args.txs:
            f = rng.randrange(len(fanouts))
            i = rng.randrange(255)
            if (f, i) in spent:
                continue
            spent.add((f, i))
            txid, value = fanouts[f]
            tx, _ = payment((int(txid, 16), i, value), 1, args.fee)
            txs.append(ToHex(tx))
        submit(rpc, txs, 1000)
        made.append(mine(rpc))
        print(f"blocks: {args.txs}-transaction block {made[-1]}", flush=True)
    (Path(args.dir) / "spent.json").write_text(json.dumps(sorted(spent)))
    with open(Path(args.dir) / "measured.txt", "a") as out:
        for h in made:
            out.write(f"{h} {args.txs}\n")


def dump(args, rpc):
    out = Path(args.dir) / "blocks"
    out.mkdir(exist_ok=True)
    tip = rpc("getblockcount")
    for height in range(1, tip + 1):
        path = out / f"{height:06d}.hex"
        if not path.exists():
            path.write_text(rpc("getblock", rpc("getblockhash", height), 0))
    print(f"dump: {tip} blocks", flush=True)


def replay(args, rpc, proc):
    measured = {}
    path = Path(args.dir) / "measured.txt"
    if path.exists():
        for line in path.read_text().splitlines():
            h, n = line.split()
            measured[h] = int(n)
    rows = []
    files = sorted((Path(args.dir) / "blocks").glob("*.hex"))
    start_height = rpc("getblockcount")
    for f in files:
        height = int(f.stem)
        if height <= start_height:
            continue
        hexblock = f.read_text()
        t = time.perf_counter()
        result = rpc("submitblock", hexblock)
        elapsed = time.perf_counter() - t
        if result not in (None, "duplicate"):
            raise RuntimeError(f"block {height}: {result}")
        info = rpc("gettxoutsetinfo", "none") if args.coinstats else {}
        tip = rpc("getbestblockhash")
        rows.append({"height": height, "seconds": round(elapsed, 4),
                     "rss_kib": rss_kib(proc.pid), "bytes": len(hexblock) // 2,
                     "txs": measured.get(tip, 0), "txouts": info.get("txouts")})
        print(json.dumps(rows[-1]), flush=True)
    with open(Path(args.dir) / f"replay-{args.label}.jsonl", "a") as out:
        for r in rows:
            out.write(json.dumps(r) + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("stage", choices=["grow", "blocks", "dump", "replay", "run"])
    p.add_argument("--binary", required=True)
    p.add_argument("--dir", required=True)
    p.add_argument("--node", default="a")
    p.add_argument("--port", type=int, default=32110)
    p.add_argument("--coins", type=int, default=1_000_000)
    p.add_argument("--fanouts-per-block", type=int, default=2500)
    p.add_argument("--txs", type=int, default=10_000)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--fee", type=int, default=1_000)
    p.add_argument("--fanout-fee", type=int, default=24_000)
    p.add_argument("--label", default="run")
    p.add_argument("--coinstats", action="store_true")
    p.add_argument("--extra", default="")
    p.add_argument("--keep", action="store_true", help="leave node running (run stage)")
    args = p.parse_args()
    extra = ["-maxmempool=4000", "-blockmaxsize=32000000", "-coinbaseversion=7"] + args.extra.split()
    proc, rpc = start(args.binary, Path(args.dir) / args.node, args.port, extra)
    try:
        if args.stage == "grow":
            grow(args, rpc, proc)
        elif args.stage == "blocks":
            blocks(args, rpc)
        elif args.stage == "dump":
            dump(args, rpc)
        elif args.stage == "replay":
            replay(args, rpc, proc)
        elif args.stage == "run":
            print(f"pid {proc.pid}", flush=True)
            if args.keep:
                proc.wait()
    finally:
        if proc.poll() is None and not args.keep:
            stop(proc, rpc)


if __name__ == "__main__":
    main()
