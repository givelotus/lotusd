#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Build a regtest chain whose UTXO set holds a few million signed-spendable coins.

Mines version 7 coinbases to the fixture key's native BIP340 program and lets
them mature. Then, by --shape:
- fanout: splits each coinbase twice, FANOUT ways each time
  (`snowstorm-sustained fanout`). Every coin is an output of a FANOUT-output
  transaction, which is quick to build but unlike real use.
- payments: splits each coinbase once, FANOUT ways, into seed coins, then runs
  --rounds rounds of one-input two-output transactions over every coin, each
  split 45-55% at random so no coin is left much smaller than the rest
  (`snowstorm-sustained split`), so the coin set doubles each round and every
  coin is an output of a two-output transaction, as payments leave them.
The coins are mined into blocks. The node is stopped and its datadir copied to
--out, with coins.txt listing the spendable coins (txid, index, atoms) and
fixture.json the settings.

    contrib/bench/snowstorm-sustained/fixture.py \\
        --configfile=<build>/test/config.ini --tmpdir=<scratch>/fx-build \\
        --tool=<build>/src/bench/snowstorm-sustained --out=<scratch>/fx --coins=3000000
"""
import json
import math
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "..", "test", "functional"))

from test_framework.currency import RpcCurrency  # noqa: E402
from test_framework.messages import lotus_v2_branch_leaf  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.xpiaddr import encode  # noqa: E402

FANOUT = 128
# A version 7 coinbase matures after this many blocks.
MATURITY = 100
# Bulk submission: transactions per RPC batch and per mined block.
BATCH = 500
PER_BLOCK = 4000


class Fixture(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--tool", required=True)
        parser.add_argument("--out", required=True)
        parser.add_argument("--coins", type=int, default=3_000_000)
        parser.add_argument("--seed", default="snowstorm-sustained-1")
        parser.add_argument("--fanout-fee", type=int, default=200_000,
                            help="atoms per split transaction")
        parser.add_argument("--shape", choices=("fanout", "payments"), default="payments")
        parser.add_argument("--rounds", type=int, default=6,
                            help="two-output rounds for --shape=payments")
        parser.add_argument("--fee", type=int, default=2000,
                            help="atoms per two-output transaction")
        parser.add_argument("--sign-threads", type=int, default=12)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        self.extra_args = [["-maxmempool=1000", "-persistmempool=0", "-checkmempool=0",
                            "-blockmaxsize=32000000", "-debug=0", "-txindex=0",
                            "-dbcache=300"]]

    def tool(self, *args):
        return subprocess.run([self.options.tool, *map(str, args)], check=True,
                              capture_output=True, text=True).stdout

    def submit(self, path):
        node = self.nodes[0]
        if path.endswith(".bin"):
            txs = []
            with open(path, "rb") as f:
                while header := f.read(4):
                    txs.append(f.read(int.from_bytes(header, "little")).hex())
        else:
            with open(path) as f:
                txs = [line.strip() for line in f if line.strip()]
        mined = 0
        for start in range(0, len(txs), BATCH):
            batch = txs[start:start + BATCH]
            replies = node.batch([node.sendrawtransaction.get_request(t) for t in batch])
            errors = [r["error"] for r in replies if r["error"]]
            if errors:
                raise AssertionError(f"sendrawtransaction: {errors[0]}")
            if node.getmempoolinfo()["size"] >= PER_BLOCK:
                self.generatetoaddress(node, 1, self.burn, sync_fun=self.no_op,
                                       coinbase_version=7)
                mined += 1
        while node.getmempoolinfo()["size"]:
            self.generatetoaddress(node, 1, self.burn, sync_fun=self.no_op,
                                   coinbase_version=7)
            mined += 1
        self.log.info("%d transactions in %d blocks", len(txs), mined)

    def run_test(self):
        node = self.nodes[0]
        o = self.options
        program = bytes.fromhex(self.tool("program", o.seed).strip())
        address = encode("rxpi", lotus_v2_branch_leaf(program))
        # Later blocks pay an OP_TRUE program nobody here spends.
        self.burn = encode("rxpi", lotus_v2_branch_leaf(b"\x4e"))
        seeds = o.coins if o.shape == "fanout" else math.ceil(o.coins / 2 ** o.rounds)
        coinbases = math.ceil(seeds / FANOUT / (FANOUT if o.shape == "fanout" else 1))
        self.log.info("Mining %d coinbases to the fixture key", coinbases)
        hashes = []
        while len(hashes) < coinbases:
            hashes += self.generatetoaddress(node, min(1000, coinbases - len(hashes)),
                                             address, sync_fun=self.no_op,
                                             coinbase_version=7)
        self.generatetoaddress(node, MATURITY, self.burn, sync_fun=self.no_op,
                               coinbase_version=7)
        work = os.path.join(self.options.tmpdir, "work")
        os.makedirs(work, exist_ok=True)
        level0 = os.path.join(work, "coins0.txt")
        currency = RpcCurrency.from_node(node)
        with open(level0, "w") as f:
            for h in hashes:
                cb = node.getblock(h, 2)["tx"][0]
                for out in cb["vout"]:
                    if out["value"] > 0:
                        atoms = currency.to_atoms(out["value"])
                        f.write(f"{cb['txid']} {out['n']} {atoms}\n")
                        break
        current = level0
        for level in ((1, 2) if o.shape == "fanout" else (1,)):
            txs = os.path.join(work, f"txs{level}.txt")
            coins = os.path.join(work, f"coins{level}.txt")
            started = time.time()
            self.tool("fanout", o.seed, current, FANOUT, o.fanout_fee, txs, coins)
            self.log.info("Level %d signed in %.1fs", level, time.time() - started)
            self.submit(txs)
            current = coins
        if o.shape == "payments":
            with open(current) as f:
                lines = f.readlines()[:seeds]
            current = os.path.join(work, "seeds.txt")
            with open(current, "w") as f:
                f.writelines(lines)
            txs = os.path.join(work, "split.bin")
            coins = os.path.join(work, "coins-split.txt")
            started = time.time()
            subprocess.run([o.tool, "split", o.seed, current, str(o.rounds), str(o.fee),
                            str(o.sign_threads), txs, coins], check=True)
            self.log.info("%d rounds of two-output transactions signed in %.1fs", o.rounds,
                          time.time() - started)
            self.submit(txs)
            current = coins
        with open(current) as f:
            lines = f.readlines()[:o.coins]
        values = sorted(int(line.split()[2]) for line in lines)
        self.log.info("%d coins of %d to %d atoms (median %d)", len(lines), values[0],
                      values[-1], values[len(values) // 2])
        info = node.gettxoutsetinfo("none")
        self.log.info("UTXO set: %d outputs, %s bytes on disk", info["txouts"],
                      info.get("disk_size"))
        tip = node.getbestblockhash()
        height = node.getblockcount()
        self.stop_node(0)
        if os.path.exists(o.out):
            raise AssertionError(f"{o.out} exists")
        shutil.copytree(os.path.join(node.datadir, self.chain), os.path.join(o.out, self.chain),
                        ignore=shutil.ignore_patterns("debug.log", "*.lock", "settings.json",
                                                      "mempool.dat", "peers.dat"))
        with open(os.path.join(o.out, "coins.txt"), "w") as f:
            f.writelines(lines)
        with open(os.path.join(o.out, "fixture.json"), "w") as f:
            json.dump({"seed": o.seed, "coins": len(lines), "shape": o.shape,
                       "fanout": FANOUT, "rounds": o.rounds if o.shape == "payments" else 0,
                       "tip": tip, "height": height, "utxo_txouts": info["txouts"],
                       "utxo_disk_size": info.get("disk_size")}, f, indent=1)


if __name__ == "__main__":
    Fixture().main()
