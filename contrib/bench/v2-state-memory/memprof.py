#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Restart a node on its data, report memory idle and after one more block.

Usage: memprof.py <lotusd> <datadir> <block hex file> <out prefix> [lotusd args]
The binary must carry the getv2statememory diagnostic (apply.py). Writes
<out prefix>-idle.json after 120 s idle and <out prefix>-block.json 10 s
after submitting the block. Run it on a copy of the datadir (APFS: cp -c -R).
"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_profile as npf  # noqa: E402

binary, datadir, block, prefix = sys.argv[1:5]
extra = ["-maxmempool=4000", "-blockmaxsize=32000000", "-coinbaseversion=7"] + sys.argv[5:]
t0 = time.time()
proc, rpc = npf.start(binary, Path(datadir), 32210, extra)
print(f"started in {time.time() - t0:.1f} s, height {rpc('getblockcount')}", flush=True)
try:
    time.sleep(120)
    idle = rpc("getv2statememory")
    idle["ps_rss_kib"] = npf.rss_kib(proc.pid)
    Path(prefix + "-idle.json").write_text(json.dumps(idle, indent=1))
    print("idle", idle["rss"], flush=True)
    t = time.perf_counter()
    result = rpc("submitblock", Path(block).read_text())
    print(f"submitblock {result} {time.perf_counter() - t:.3f} s", flush=True)
    time.sleep(10)
    after = rpc("getv2statememory")
    after["ps_rss_kib"] = npf.rss_kib(proc.pid)
    after["height"] = rpc("getblockcount")
    Path(prefix + "-block.json").write_text(json.dumps(after, indent=1))
    print("after", after["rss"], after["height"], flush=True)
finally:
    npf.stop(proc, rpc)
