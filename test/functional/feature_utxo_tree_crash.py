#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node killed at any moment resumes with the UTXO tree of its chain.

The node writes its UTXO tree when it flushes its chain state: the coins
first, then the tree of the block the coins are at. One node is killed with
SIGKILL again and again while a peer that is never killed keeps mining blocks
that spend and create coins:

- while blocks stream in from the peer;
- right after it connected a block;
- during a flush of the chain state, and right after one (the chain is longer
  than the number of block state records the store retains, so every flush
  also drops old records);
- as soon as the coins database was written, before the tree is: the node
  then starts with a tree that is behind its coins;
- inside the write of the coins database (-dbcrashratio);
- while it starts, while it derives a removed store again from its blocks,
  and while it reindexes.

After every kill the node is started with its ordinary arguments. It has to
come up, follow the peer to the same best block, state root and coin set, mine
a block the peer accepts and accept one the peer mines. A node that came up
with a tree other than its chain's would fail the last two: its block would
carry a state root the peer rejects.

The test also reports how each start found the tree: read from the store as
it was, brought forward from an older stored tree by applying blocks, or
derived again from all blocks.
"""

import os
import random
import re
import shutil
import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LOADED = re.compile(
    r"UTXO tree store: tree of tip block \w+ \(height (\d+)\) loaded"
)
BEHIND = re.compile(
    r"UTXO tree store: tree is at block \w+ \(height (\d+)\), the coins at "
    r"block \w+ \(height (\d+)\); deriving the tree of the tip"
)
REBUILDING = re.compile(
    r"UTXO tree store: no stored tree; deriving the tree of tip block \w+ "
    r"\(height (\d+)\) from the blocks"
)
BROUGHT = re.compile(r"UTXO tree store: tree brought to tip block")
TIP = re.compile(r"UpdateTip: new best=\w+ height=(\d+)")
DROPPED = re.compile(
    r"UTXO tree store: flushed at .* those below height [1-9]\d* dropped"
)

# More blocks than the store retains states for.
CHAIN_LENGTH = 2100


class UtxoTreeCrashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]] * 2
        self.rpc_timeout = 120

    def store_dir(self):
        return os.path.join(
            self.victim.datadir, self.chain, "chainstate", "utxo_tree"
        )

    def mine(self, blocks, transactions=4):
        """The peer mines blocks that spend and create coins."""
        for _ in range(blocks):
            for i in range(transactions):
                if i % 2:
                    self.wallet.send_self_transfer_multi(
                        from_node=self.peer, num_outputs=3
                    )
                else:
                    self.wallet.send_self_transfer(from_node=self.peer)
            block_hash = self.generate(self.peer, 1, sync_fun=self.no_op)[0]
            assert_equal(self.peer.getblock(block_hash)["nTx"], transactions + 1)

    def kill(self):
        self.victim.kill_process()
        self.kills += 1
        self.log_offset = os.path.getsize(self.victim.debug_log_path)
        # How far the node had come, from what it last logged.
        with open(self.victim.debug_log_path, "rb") as log:
            log.seek(max(0, self.log_offset - (1 << 20)))
            tips = TIP.findall(log.read().decode("utf-8", errors="replace"))
        self.height_at_kill = int(tips[-1]) if tips else None

    def recover(self, where):
        """Start the killed node as usual and hold it to the peer's chain."""
        self.start_node(0)
        resumed_at = self.victim.getblockcount()
        # The node writes its log from a thread of its own, so the lines of
        # its start can reach the file after it answers. A start that says
        # how it got its tree ends with one of two lines; a resumed reindex
        # has neither, and is given a moment before that is concluded.
        deadline = time.time() + (5 if where == "reindex" else 60)
        while True:
            with open(self.victim.debug_log_path, encoding="utf-8") as log:
                log.seek(self.log_offset)
                started = log.read()
            if (
                BROUGHT.search(started)
                or LOADED.search(started)
                or time.time() > deadline
            ):
                break
            time.sleep(0.1)
        if rebuilding := REBUILDING.search(started):
            assert BROUGHT.search(started), "a rebuild that did not finish"
            path = "rebuilt"
            self.rebuilt_states.append(int(rebuilding.group(1)))
        elif behind := BEHIND.search(started):
            # The coins were written and the tree was not.
            assert BROUGHT.search(started), "a tree that did not reach the tip"
            path = "brought forward"
            self.brought_forward.append(
                int(behind.group(2)) - int(behind.group(1))
            )
        elif LOADED.search(started):
            path = "loaded"
        else:
            # A node that resumes a reindex has no chain yet to load a tree
            # for; it builds chain and tree from its blocks.
            assert where == "reindex", "no word of the store at start"
            path = "reindexed"
        self.paths[where][path] = self.paths[where].get(path, 0) + 1
        self.log.info(
            f"  kill {self.kills} ({where}): last logged tip {self.height_at_kill}, "
            f"resumed at height {resumed_at}, tree {path}"
        )
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.check_agreement()

    def check_agreement(self):
        best = self.peer.getbestblockhash()
        assert_equal(self.victim.getbestblockhash(), best)
        assert_equal(
            self.victim.getblockheader(best)["stateroot"],
            self.peer.getblockheader(best)["stateroot"],
        )
        ours = self.victim.gettxoutsetinfo()
        theirs = self.peer.gettxoutsetinfo()
        for field in ("height", "bestblock", "txouts", "hash_serialized"):
            assert_equal(ours[field], theirs[field])
        # Each mines on the tree it has; the other checks the state root.
        self.generate(self.victim, 1)
        self.mine(1)
        self.sync_blocks()
        assert_equal(self.victim.getbestblockhash(), self.peer.getbestblockhash())

    def run_test(self):
        self.victim, self.peer = self.nodes
        self.wallet = MiniWallet(self.peer)
        self.kills = 0
        self.paths = {}
        self.rebuilt_states = []
        self.brought_forward = []
        rng = random.Random(2016)

        self.generate(self.wallet, 200)
        self.mine(10)
        while self.peer.getblockcount() < CHAIN_LENGTH:
            self.generate(self.peer, 100, sync_fun=self.no_op)
        self.sync_blocks(timeout=300)
        self.victim.gettxoutsetinfo()

        def dropped_old_states():
            with open(self.victim.debug_log_path, encoding="utf-8") as log:
                return DROPPED.search(log.read()) is not None

        self.wait_until(dropped_old_states, timeout=30)

        self.log.info("Killed while blocks stream in from the peer")
        self.paths["block stream"] = {}
        for _ in range(10):
            self.disconnect_nodes(0, 1)
            self.mine(12)
            self.connect_nodes(0, 1)
            time.sleep(rng.uniform(0, 0.25))
            self.kill()
            self.recover("block stream")

        self.log.info("Killed right after connecting a block")
        self.paths["after block"] = {}
        for _ in range(6):
            self.mine(1)
            tip = self.peer.getbestblockhash()
            self.wait_until(lambda: self.victim.getbestblockhash() == tip)
            self.kill()
            self.recover("after block")

        self.log.info("Killed during a flush, which also drops old states")
        self.paths["during flush"] = {}
        for _ in range(12):
            self.mine(3)
            self.sync_blocks()

            def flush():
                try:
                    self.victim.gettxoutsetinfo()
                except Exception:
                    # The node died under the call, as intended.
                    pass

            flusher = threading.Thread(target=flush)
            flusher.start()
            time.sleep(rng.uniform(0, 0.03))
            self.kill()
            flusher.join()
            self.recover("during flush")

        self.log.info("Killed once the coins are written, before the tree is")
        self.paths["between coins and tree"] = {}
        coins_file = os.path.join(
            self.victim.datadir, self.chain, "chainstate", "mdbx.dat"
        )
        # The kill has to land between two writes, which on a fast disk it
        # often does not: go on past the first 12 kills until one does.
        kills = 0
        while kills < 12 or (
            kills < 60
            and not self.paths["between coins and tree"].get("brought forward")
        ):
            kills += 1
            self.mine(3)
            self.sync_blocks()
            written = os.stat(coins_file).st_mtime_ns
            flusher = threading.Thread(target=flush)
            flusher.start()
            deadline = time.time() + 30
            while (
                os.stat(coins_file).st_mtime_ns == written
                and time.time() < deadline
            ):
                pass
            self.kill()
            flusher.join()
            self.recover("between coins and tree")
        hit = self.paths["between coins and tree"].get("brought forward", 0)
        self.log.info(
            f"  {hit} of {kills} kills left the tree behind the coins; the tree was "
            f"then brought forward over {self.brought_forward} blocks"
        )
        assert hit > 0

        self.log.info("Killed right after a flush")
        self.paths["after flush"] = {}
        for _ in range(4):
            self.mine(2)
            self.sync_blocks()
            self.victim.gettxoutsetinfo()
            self.kill()
            self.recover("after flush")

        self.log.info("Dies inside the write of the coins database")
        self.paths["coins write"] = {}
        crash_args = self.extra_args[0] + ["-dbcrashratio=2", "-dbbatchsize=1"]
        died_in_write = 0
        for _ in range(8):
            self.stop_node(0)
            self.mine(3)
            self.log_offset = os.path.getsize(self.victim.debug_log_path)
            try:
                self.start_node(0, extra_args=crash_args)
                self.connect_nodes(0, 1)
                self.sync_blocks()
                self.victim.gettxoutsetinfo()
                # The flush survived; the one at shutdown may not.
                self.stop_node(0)
            except Exception:
                self.wait_for_node_exit(0, timeout=30)
            with open(self.victim.debug_log_path, encoding="utf-8") as log:
                log.seek(self.log_offset)
                died_in_write += "Simulating a crash" in log.read()
            self.log_offset = os.path.getsize(self.victim.debug_log_path)
            self.height_at_kill = self.peer.getblockcount()
            self.kills += 1
            self.recover("coins write")
        self.log.info(f"  {died_in_write} of 8 runs died inside the coins write")
        assert died_in_write > 0

        self.log.info("Killed while starting")
        self.paths["start"] = {}
        for _ in range(5):
            self.mine(2)
            self.sync_blocks()
            self.kill()
            self.victim.start()
            time.sleep(rng.uniform(0.05, 1.5))
            self.kill()
            self.recover("start")

        self.log.info("Killed while deriving a removed store from its blocks")
        self.paths["rebuild"] = {}
        for _ in range(5):
            self.stop_node(0)
            shutil.rmtree(self.store_dir())
            self.log_offset = os.path.getsize(self.victim.debug_log_path)
            self.victim.start()

            def rebuilding():
                with open(self.victim.debug_log_path, encoding="utf-8") as log:
                    log.seek(self.log_offset)
                    return REBUILDING.search(log.read()) is not None

            self.wait_until(rebuilding, timeout=60)
            time.sleep(rng.uniform(0, 0.4))
            self.kill()
            self.recover("rebuild")
        assert self.paths["rebuild"].get("rebuilt", 0) > 0

        self.log.info("Killed while reindexing")
        self.paths["reindex"] = {}
        for delay in (0.3, 0.8, 1.5):
            self.stop_node(0)
            self.victim.start(extra_args=self.extra_args[0] + ["-reindex"])
            time.sleep(delay)
            self.kill()
            # The node remembers that it was reindexing and carries on.
            self.recover("reindex")
        assert self.paths["reindex"].get("reindexed", 0) > 0

        self.log.info(f"{self.kills} kills, every one recovered. How the tree was found:")
        for where, paths in self.paths.items():
            self.log.info(f"  {where}: {paths}")
        self.log.info(f"  height of each tree rebuilt from all blocks: {self.rebuilt_states}")
        self.log.info(f"  blocks each older tree was brought forward: {self.brought_forward}")
        assert self.kills >= 60


if __name__ == "__main__":
    UtxoTreeCrashTest().main()
