#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Summarize run.py results: one JSON summary per result file.

    contrib/bench/snowstorm-sustained/summarize.py result1.json [result2.json ...]

Columns, all over the window from 10 s after the load started until the feed
ended (the warm-up is left out):
- offered: the rate the feeder was asked for; sent: what it sent per second.
- accepted: node 0's mempool plus mined transactions, per second.
- node CPU: CPU seconds per second of node 0 (ps), and the mean and maximum
  over all nodes.
- RSS: node 0 at the start and end of the window and its peak; the largest
  node's peak.
- freeze (Snowstorm on): node 0's host admit-to-freeze p50 and p90 over its
  ring of its last 4096 freezes, as the median and the worst of the per-second
  samples, and node 0's first and last epoch in the window.
- blocks: count, median and largest transaction count, slowest generate call.
"""
import json
import statistics
import sys

WARMUP = 10.0


def window(rows, end):
    return [r for r in rows if WARMUP <= r["t"] <= end and r.get("mempool") is not None]


def rate(rows, key):
    if len(rows) < 2:
        return None
    a, b = rows[0], rows[-1]
    return (key(b) - key(a)) / (b["t"] - a["t"])


def cpu_per_s(rows, i):
    pts = [(r["t"], r["nodes"][i][0]) for r in rows if r["nodes"][i]]
    if len(pts) < 2:
        return None
    return (pts[-1][1] - pts[0][1]) / (pts[-1][0] - pts[0][0])


def summarize(path):
    r = json.load(open(path))
    s = r["settings"]
    rows = window(r["series"], r["fed_at_s"])
    feed = r["feed"]
    sent = feed.get("per_second") or []
    sent_rate = statistics.mean(sent[int(WARMUP):-1]) if len(sent) > WARMUP + 1 else None
    # Mempool plus mined counts every transaction once. A block mined between
    # the two reads can make one sample off by up to a block.
    accepted = rate(rows, lambda x: x["mempool"] + x["mined"])
    n = len(r["node_cpu_s"])
    cpus = [cpu_per_s(rows, i) for i in range(n)]
    cpus_ok = [c for c in cpus if c is not None]
    rss0 = [x["nodes"][0][1] for x in rows if x["nodes"][0]]
    peak_any = max((x["nodes"][i][1] for x in rows for i in range(n) if x["nodes"][i]),
                   default=0)
    out = {
        "file": path, "label": r.get("label", ""),
        "shape": s.get("shape", "chain"), "fixture_shape": r["fixture"].get("shape", "fanout"),
        "nodes": s["nodes"], "snowstorm": s["snowstorm"], "utxo_coins": r["fixture"]["coins"],
        "offered": s["rate"], "seconds": s["seconds"],
        "sent_per_s": sent_rate, "accepted_per_s": accepted,
        "node0_cpu_per_s": cpus[0],
        "mean_node_cpu_per_s": statistics.mean(cpus_ok) if cpus_ok else None,
        "max_node_cpu_per_s": max(cpus_ok) if cpus_ok else None,
        "node0_rss_mib": (rss0[0] / 1024, rss0[-1] / 1024, max(rss0) / 1024) if rss0 else None,
        "largest_node_peak_rss_mib": peak_any / 1024,
        "load_end": r.get("loadavg"),
    }
    blocks = [b for b in r["blocks"] if "txs" in b]
    out["blocks"] = {"count": len(blocks), "errors": len(r["blocks"]) - len(blocks),
                     "median_txs": (statistics.median([b["txs"] for b in blocks])
                                    if blocks else None),
                     "max_txs": max((b["txs"] for b in blocks), default=None),
                     "slowest_generate_s": max((b["generate_s"] for b in blocks), default=None)}
    if s["snowstorm"]:
        lat = [x["admit_to_freeze"] for x in rows
               if (x.get("admit_to_freeze") or {}).get("p50_us")]
        if lat:
            p50 = [x["p50_us"] / 1e6 for x in lat]
            p90 = [x["p90_us"] / 1e6 for x in lat]
            mx = [x["max_us"] / 1e6 for x in lat]
            out["admit_to_freeze_s"] = {"p50_median": statistics.median(p50),
                                        "p50_worst": max(p50),
                                        "p90_median": statistics.median(p90),
                                        "p90_worst": max(p90),
                                        "max_worst": max(mx)}
        frozen = [x for x in rows if x.get("frozen") is not None]
        out["epochs"] = (frozen[0].get("epoch"), frozen[-1].get("epoch")) if frozen else None
    return out


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return
    for path in sys.argv[1:]:
        print(json.dumps(summarize(path), indent=1))


if __name__ == "__main__":
    main()
