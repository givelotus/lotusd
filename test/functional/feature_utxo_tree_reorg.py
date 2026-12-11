#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reorganisations across what the node has flushed keep the right UTXO tree.

A node flushes its chain state, connects more blocks and is then made to
leave its branch for another that forks off below the flushed block:

- by invalidateblock and reconsiderblock;
- by a longer branch from a peer, whose transactions spend the same coins
  differently;
- the same, with the node killed in the middle of the reorganisation;
- by a branch that forks off deeper than the number of block states the node
  keeps in memory;
- by a branch that forks off below the oldest block state the node still
  stores. The node cannot follow that one as it runs. It must say so and stay
  on a block whose tree it has, rather than go on with a wrong tree; after a
  restart it derives the missing states from its blocks and follows.

After each, the node has the best block, state root and coin set of the
peer, mines a block the peer accepts and accepts one the peer mines.
"""

import os
import random
import re
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

TIP = re.compile(r"UpdateTip: new best=\w+ height=(\d+)")
REBUILDING = re.compile(
    r"UTXO tree store: no state for tip \w+ \(height (\d+)\); rebuilding (\d+) block states"
)
DROPPED = re.compile(r"UTXO tree store: dropped (\d+) block states below height (\d+)")
# Block states a node keeps in memory, and block states it stores.
STATES_IN_MEMORY = 64
STATES_STORED = 2016


class UtxoTreeReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0", "-noparkdeepreorg"]] * 2
        self.rpc_timeout = 240

    def log_since(self, offset):
        with open(self.victim.debug_log_path, "rb") as log:
            log.seek(offset)
            return log.read().decode("utf-8", errors="replace")

    def agree_and_mine(self):
        self.sync_blocks(timeout=240)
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
        self.wallet.rescan_utxos()
        self.generate(self.victim, 1)
        self.wallet.send_self_transfer(from_node=self.peer)
        self.generate(self.peer, 1)
        self.wallet.rescan_utxos()

    def fork(self, ours, theirs, flush_after):
        """Splits the two nodes onto branches of `ours` and `theirs` blocks
        that spend the same coins differently. The node flushes after
        `flush_after` blocks of its branch."""
        self.disconnect_nodes(0, 1)
        coins = sorted(
            self.wallet.get_utxos(mark_as_spent=False, include_immature_coinbase=False),
            key=lambda coin: coin["value"],
            reverse=True,
        )[:40]
        for i in range(ours):
            if i < 10:
                for coin in coins[4 * i : 4 * i + 4]:
                    tx = self.wallet.create_self_transfer(utxo_to_spend=coin)
                    self.victim.sendrawtransaction(tx["hex"])
            self.generate(self.victim, 1, sync_fun=self.no_op)
            if i + 1 == flush_after:
                self.victim.gettxoutsetinfo()
        for i in range(theirs):
            if i < 10:
                for coin in coins[4 * i : 4 * i + 4]:
                    tx = self.wallet.create_self_transfer_multi(
                        utxos_to_spend=[coin], num_outputs=3
                    )
                    self.peer.sendrawtransaction(tx["hex"])
            self.generate(self.peer, 1, sync_fun=self.no_op)

    def run_test(self):
        self.victim, self.peer = self.nodes
        self.wallet = MiniWallet(self.peer)
        rng = random.Random(64)

        self.generate(self.wallet, 400)
        for _ in range(10):
            for _ in range(4):
                self.wallet.send_self_transfer_multi(from_node=self.peer, num_outputs=2)
            self.generate(self.peer, 1)

        self.log.info("invalidateblock and reconsiderblock across a flush")
        self.victim.gettxoutsetinfo()
        flushed = self.victim.getblockcount()
        for _ in range(8):
            for _ in range(4):
                self.wallet.send_self_transfer(from_node=self.peer)
            self.generate(self.peer, 1)
        below = self.victim.getblockhash(flushed - 4)
        self.victim.invalidateblock(below)
        assert_equal(self.victim.getblockcount(), flushed - 5)
        # On the shorter chain it mines on the tree of that chain.
        aside = self.generate(self.victim, 1, sync_fun=self.no_op)[0]
        self.victim.gettxoutsetinfo()
        self.victim.reconsiderblock(below)
        self.agree_and_mine()
        assert self.peer.getblockheader(aside)["confirmations"] == -1

        self.log.info("A longer branch from the peer, forking below the flushed block")
        self.fork(ours=10, theirs=14, flush_after=6)
        self.connect_nodes(0, 1)
        self.agree_and_mine()

        self.log.info("Killed in the middle of such a reorganisation")
        in_the_middle = 0
        for _ in range(10):
            self.fork(ours=120, theirs=150, flush_after=70)
            own_tip = self.victim.getblockcount()
            offset = os.path.getsize(self.victim.debug_log_path)
            self.connect_nodes(0, 1, wait_for_connect=False)
            # Kill it as soon as it logs that its tip moved, and a little
            # later each time, to fall on different blocks.
            self.wait_until(
                lambda: TIP.search(self.log_since(offset)) is not None,
                timeout=60,
                check_interval=0.001,
            )
            time.sleep(rng.uniform(0, 0.02))
            self.victim.kill_process()
            tip_at_kill = int(TIP.findall(self.log_since(offset))[-1])
            under_way = tip_at_kill != own_tip + 30
            in_the_middle += under_way
            self.start_node(0)
            self.log.info(
                f"  killed with its tip at {tip_at_kill} (own branch {own_tip - 120}"
                f"..{own_tip}, the peer's up to {own_tip + 30}), "
                f"resumed at {self.victim.getblockcount()}"
            )
            self.connect_nodes(0, 1)
            self.agree_and_mine()
        self.log.info(f"  {in_the_middle} of 10 kills fell inside the reorganisation")
        assert in_the_middle >= 3

        self.log.info("A branch forking deeper than the block states kept in memory")
        self.fork(ours=3 * STATES_IN_MEMORY, theirs=3 * STATES_IN_MEMORY + 10, flush_after=100)
        self.connect_nodes(0, 1)
        self.agree_and_mine()
        self.fork(ours=3 * STATES_IN_MEMORY, theirs=3 * STATES_IN_MEMORY + 10, flush_after=150)
        self.connect_nodes(0, 1)
        time.sleep(0.2)
        self.victim.kill_process()
        self.start_node(0)
        self.connect_nodes(0, 1)
        self.agree_and_mine()

        self.log.info("A branch forking below the oldest stored block state")
        fork_height = self.victim.getblockcount()
        self.disconnect_nodes(0, 1)
        ours = STATES_STORED + 60
        for _ in range(ours // 100):
            self.generate(self.victim, 100, sync_fun=self.no_op)
        self.generate(self.victim, ours % 100, sync_fun=self.no_op)
        offset = os.path.getsize(self.victim.debug_log_path)
        self.victim.gettxoutsetinfo()
        self.wait_until(lambda: DROPPED.search(self.log_since(offset)) is not None)
        oldest_stored = int(DROPPED.search(self.log_since(offset)).group(2))
        assert oldest_stored > fork_height
        for _ in range(ours // 100 + 1):
            self.generate(self.peer, 100, sync_fun=self.no_op)
        offset = os.path.getsize(self.victim.debug_log_path)
        self.connect_nodes(0, 1)
        self.outcome_beyond_retention(fork_height, offset)

    def outcome_beyond_retention(self, fork_height, offset):
        """The node gives up its branch, finds that it has no tree to connect
        the peer's branch to, and stops saying so."""
        node = self.victim
        code = node.process.wait(timeout=120)
        node.stderr.seek(0)
        stderr = node.stderr.read().decode("utf-8", errors="replace")
        node.stdout.close()
        node.stderr.close()
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        assert_equal(code, 1)
        assert "A fatal internal error occurred" in stderr, stderr
        said = self.log_since(offset)
        assert re.search(
            rf"\*\*\* The UTXO tree state of block \w+ \(height {fork_height}\) is not stored",
            said,
        ), "the node did not say why it stopped"
        assert "bad-blk-stateroot" not in said

        self.log.info("  the node stopped, naming the block whose state it lacks")
        offset = os.path.getsize(node.debug_log_path)
        self.start_node(0)
        rebuilt = REBUILDING.search(self.log_since(offset))
        assert rebuilt, "the restarted node did not derive the missing states"
        assert_equal(int(rebuilt.group(1)), fork_height)
        self.log.info(
            f"  restarted at the fork, it derived {rebuilt.group(2)} block states again"
        )
        self.connect_nodes(0, 1)
        self.agree_and_mine()
        for tip in node.getchaintips():
            assert tip["status"] != "invalid", tip


if __name__ == "__main__":
    UtxoTreeReorgTest().main()
