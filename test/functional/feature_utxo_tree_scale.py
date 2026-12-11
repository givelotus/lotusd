#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Starting a node does not get slower as its chain gets longer.

A node reads the UTXO tree of its tip from its store when it starts; it does
not go through the blocks. This test measures a start at about 2,000 blocks
and again at about 22,000:

- from launching the process to its first answer over RPC (the test asks
  every quarter of a second, so this is coarse);
- from the first line the process logs to the line that says the tree of the
  tip was loaded, and to the line that says loading is done.

It then gives the node about 200,000 coins and measures the memory the
process holds (resident set size, which counts the pages of the store's file
the process has touched) before a restart, right after it, and after it
connected blocks again.

The numbers are logged. The test fails when a start derives the tree from
blocks, when the longer chain makes the start several times slower, or when
a restarted node holds as much memory as the one that made the coins: it
must not load the tree to start.

A long test: test_runner.py runs it only with --extended or when it is named.
"""

import os
import re
import statistics
import subprocess
import time
from datetime import datetime

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LOADED = re.compile(
    r"^(\S+) .*UTXO tree store: state of tip \w+ \(height (\d+)\) loaded; "
    r"(\d+) block states, (\d+) tree nodes stored",
    re.MULTILINE,
)
DONE = re.compile(r"^(\S+) .*init message: Done loading", re.MULTILINE)
REBUILDING = "UTXO tree store: no state for tip"
SHORT_CHAIN = 2000
LONG_CHAIN = 22000
COINS = 200_000
# A transaction may have 256 outputs.
OUTPUTS_PER_TRANSACTION = 250


def logged_at(stamp):
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")


class UtxoTreeScaleTest(BitcoinTestFramework):
    extended = True

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]]
        self.rpc_timeout = 600

    def memory_mib(self):
        """Resident memory of the node's process."""
        rss_kib = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(self.node.process.pid)], text=True
        )
        return int(rss_kib) / 1024

    def restart_timed(self):
        """Restarts the node. Seconds to the first RPC answer, seconds of
        the process's own log up to the loaded tree and up to the end of
        loading, and what the store holds."""
        self.stop_node(0)
        offset = os.path.getsize(self.node.debug_log_path)
        launched = time.monotonic()
        self.node.start()
        self.node.wait_for_rpc_connection()
        to_rpc = time.monotonic() - launched
        with open(self.node.debug_log_path, encoding="utf-8") as log:
            log.seek(offset)
            said = log.read()
        assert REBUILDING not in said, "the start went through blocks"
        loaded = LOADED.search(said)
        assert loaded, "the start did not load the tree of the tip"
        assert_equal(int(loaded.group(2)), self.node.getblockcount())
        first_line = logged_at(said.split(maxsplit=1)[0])
        to_tree = (logged_at(loaded.group(1)) - first_line).total_seconds()
        to_done = (logged_at(DONE.search(said).group(1)) - first_line).total_seconds()
        return to_rpc, to_tree, to_done, int(loaded.group(3)), int(loaded.group(4))

    def measure_starts(self):
        starts = [self.restart_timed() for _ in range(5)]

        def spread(column):
            values = [start[column] for start in starts]
            return (
                f"{min(values):.3f}-{max(values):.3f} s "
                f"(median {statistics.median(values):.3f} s)"
            )

        self.log.info(
            f"  {self.node.getblockcount()} blocks, {starts[0][3]} block states and "
            f"{starts[0][4]} tree nodes stored, 5 starts: to first RPC answer "
            f"{spread(0)}, to tree loaded {spread(1)}, to done loading {spread(2)}"
        )
        return [statistics.median(start[column] for start in starts) for column in range(3)]

    def mine_to(self, height):
        """Mostly empty blocks, and every so often one that moves coins."""
        while self.node.getblockcount() < height:
            for _ in range(3):
                self.wallet.send_self_transfer_multi(from_node=self.node, num_outputs=2)
            count = min(250, height - self.node.getblockcount())
            self.generate(self.node, count, sync_fun=self.no_op)

    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(
            self.wallet, COINS // OUTPUTS_PER_TRANSACTION + 500, sync_fun=self.no_op
        )

        self.log.info("Start time against the length of the chain")
        self.mine_to(SHORT_CHAIN)
        short = self.measure_starts()
        self.mine_to(LONG_CHAIN)
        long = self.measure_starts()
        # Eleven times the blocks. The block index still grows with the
        # chain, so allow for that, but not for going through the blocks.
        for before, after in zip(short, long):
            assert after < 3 * before + 2, (short, long)

        self.log.info(f"Memory with {COINS} coins")
        self.log.info(f"  before the coins: {self.memory_mib():.0f} MiB")
        sources = self.wallet.get_utxos(
            mark_as_spent=False, include_immature_coinbase=False
        )
        sources = [coin for coin in sources if coin["coinbase"]]
        made = 0
        for coin in sources:
            if made >= COINS:
                break
            self.wallet.send_self_transfer_multi(
                from_node=self.node,
                utxos_to_spend=[coin],
                num_outputs=OUTPUTS_PER_TRANSACTION,
            )
            made += OUTPUTS_PER_TRANSACTION
            if made % (10 * OUTPUTS_PER_TRANSACTION) == 0:
                self.generate(self.node, 1, sync_fun=self.no_op)
            if made % 50_000 == 0:
                self.log.info(f"  {made} coins: {self.memory_mib():.0f} MiB")
        while self.node.getrawmempool():
            self.generate(self.node, 1, sync_fun=self.no_op)
        assert made >= COINS
        coins = self.node.gettxoutsetinfo()["txouts"]
        assert coins >= COINS
        before = self.memory_mib()
        to_rpc, to_tree, to_done, states, nodes = self.restart_timed()
        after_start = self.memory_mib()
        assert after_start < before / 2, (before, after_start)
        # Connect blocks that spend coins all over the tree.
        spendable = self.wallet.get_utxos(
            mark_as_spent=False, include_immature_coinbase=False
        )
        for _ in range(5):
            for coin in spendable[:: max(1, len(spendable) // 100)][:100]:
                self.wallet.send_self_transfer(from_node=self.node, utxo_to_spend=coin)
            self.generate(self.node, 1, sync_fun=self.no_op)
            spendable = spendable[1:]
        after_blocks = self.memory_mib()
        self.log.info(
            f"  {coins} coins, {nodes} tree nodes stored: {before:.0f} MiB before "
            f"the restart, {after_start:.0f} MiB after it "
            f"({to_tree:.3f} s to the tree, {to_done:.3f} s to done loading), "
            f"{after_blocks:.0f} MiB after five more blocks of 100 spends"
        )


if __name__ == "__main__":
    UtxoTreeScaleTest().main()
