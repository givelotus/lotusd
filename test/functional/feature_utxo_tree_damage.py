#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A damaged UTXO tree store never makes a node run with a wrong tree.

While a node is stopped its store (<datadir>/chainstate/utxo_tree/mdbx.dat) is damaged
in many ways: single bytes flipped all over the used part of the file, the
record of a coin that is about to be spent altered, the file truncated,
emptied, replaced by an older copy of itself, its lock file removed. The node
is then started and made to follow and to mine on the chain of a peer whose
store is intact, with blocks that spend most of the coins there are.

Each time exactly one of these may happen:

- the node refuses to start, saying that the store cannot be used;
- the node stops by itself with an error that names the store;
- the node runs, and then its best block, state root and coin set are the
  peer's, the peer accepts a block it mines and it accepts the peer's.

When the node meets the damage while it answers a peer's request for the
coin set, the request goes unanswered and the peer is not blamed.

It may never run with another tree than the peer's (it would mine a block the
peer rejects for its state root), and never call a block of the peer invalid
because of what happened to its own files. Whatever the damage, removing the
store brings the node back: it derives the tree again from its blocks.
"""

import os
import random
import re
import shutil
import struct

from p2p_v2_fast_sync_and_reverse_peel import FastSyncPeer, block_hash_to_v2_id
from test_framework.messages import msg_getutxoroots
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import FailedToStartError
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LOADED = "UTXO tree store: tree of tip block"
REBUILDING = re.compile(
    r"UTXO tree store: no stored tree; deriving the tree of tip block \w+ "
    r"\(height \d+\) from the blocks"
)
BEHIND = re.compile(
    r"UTXO tree store: tree is at block \w+ \(height (\d+)\), the coins at "
    r"block \w+ \(height (\d+)\); deriving the tree of the tip"
)
REFUSAL = "The UTXO tree store cannot be used"
PAGE = 4096
# The store's record of an interior node, as MDBX keeps it: 32-byte key, then
# a type byte, the node's depth and the summaries of its two children.
SUMMARY = 32 + 32 + 2 + 8 + 16 + 4
INTERIOR_RECORD = 1 + 2 + 2 * SUMMARY

REFUSED = "refused to start"
STOPPED = "stopped with a store error"
CORRECT = "ran with the right tree"


class UtxoTreeDamageTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-avalanche=0", "-snapsync=0"]] * 2
        self.rpc_timeout = 120

    def store_dir(self):
        return os.path.join(
            self.victim.datadir, self.chain, "chainstate", "utxo_tree"
        )

    def store_file(self):
        return os.path.join(self.store_dir(), "mdbx.dat")

    def log_since(self, offset):
        with open(self.victim.debug_log_path, "rb") as log:
            log.seek(offset)
            return log.read().decode("utf-8", errors="replace")

    def spendable(self):
        return self.wallet.get_utxos(
            mark_as_spent=False, include_immature_coinbase=False
        )

    def spend_everything(self):
        """The peer mines blocks that spend every coin its wallet may spend,
        splitting some and joining others."""
        coins = self.spendable()
        while coins:
            if len(coins) >= 3:
                self.wallet.send_self_transfer_multi(
                    from_node=self.peer, utxos_to_spend=coins[:2], num_outputs=1
                )
                self.wallet.send_self_transfer_multi(
                    from_node=self.peer, utxos_to_spend=coins[2:3], num_outputs=2
                )
            else:
                for coin in coins[:3]:
                    self.wallet.send_self_transfer(
                        from_node=self.peer, utxo_to_spend=coin
                    )
            coins = coins[3:]
            if len(coins) % 60 < 3:
                self.generate(self.peer, 1, sync_fun=self.no_op)

    def coin_records(self, coin):
        """Where the store file holds the record of a coin."""
        txid = bytes.fromhex(coin["txid"])
        with open(self.store_file(), "rb") as store:
            data = store.read()
        places = [
            m.start()
            for needle in (txid, txid[::-1])
            for m in re.finditer(re.escape(needle), data)
        ]
        assert places, "the coin's record is not in the store"
        return places

    def depth_of_leaf_in_parent(self):
        """The bytes where interior nodes record, for the leaf of a spendable
        coin, the depth of that leaf (256). Such a record is a summary of the
        child: its digest, its key (for output 0 the coin's txid), its depth.
        A node away from the top of the tree is chosen, so that only the
        coins below it lead to it."""
        with open(self.store_file(), "rb") as store:
            data = store.read()
        header = struct.pack("<IHH", INTERIOR_RECORD, 0, 32)
        for coin in sorted(self.spendable(), key=lambda c: c["txid"]):
            if coin["vout"] != 0:
                continue
            txid = bytes.fromhex(coin["txid"])
            offsets = []
            for needle in (txid, txid[::-1]):
                for m in re.finditer(re.escape(needle), data):
                    key = m.start()
                    if data[key + 32:key + 34] != b"\x00\x01":
                        continue
                    for child in (0, 1):
                        record = key - 32 - 3 - SUMMARY * child
                        if (
                            data[record - 40:record - 32] == header
                            and data[record] == 1
                            and struct.unpack("<H", data[record + 1:record + 3])[0] >= 4
                        ):
                            offsets.append(key + 32)
            if offsets:
                return coin, offsets
        raise AssertionError("no leaf of a spendable coin is named below the top")

    def take_exit(self):
        """Tidy up after the node's process ended by itself."""
        node = self.victim
        code = node.process.wait(timeout=60)
        node.stderr.seek(0)
        stderr = node.stderr.read().decode("utf-8", errors="replace")
        node.stdout.close()
        node.stderr.close()
        node.running = False
        node.process = None
        node.rpc_connected = False
        node.rpc = None
        del node.p2ps[:]
        return code, stderr

    def relay_before_mining(self):
        """The peer relays a transaction for every coin its wallet may spend,
        and mines none of them yet: the node gathers them all in its pool
        before a block makes it read its tree."""
        coins = self.spendable()
        # Enough for the pool to price them in one batch on several threads.
        assert len(coins) >= 64, len(coins)
        for coin in coins:
            self.wallet.send_self_transfer(from_node=self.peer, utxo_to_spend=coin)
        self.wait_until(
            lambda: self.victim.getmempoolinfo()["size"] >= len(coins)
        )

    def start_and_follow(self, relay_first=False):
        """Start the node on its damaged store; say which of the three
        permitted things happened."""
        node = self.victim
        offset = os.path.getsize(node.debug_log_path)
        node.start()
        try:
            node.wait_for_rpc_connection()
        except FailedToStartError:
            code, stderr = self.take_exit()
            assert code != 0
            assert REFUSAL in stderr, f"an unclear refusal: {stderr}"
            return REFUSED
        try:
            self.connect_nodes(0, 1)
            self.sync_blocks()
            if relay_first:
                self.relay_before_mining()
            self.spend_everything()
            self.sync_blocks()
            self.agree_and_mine()
        except Exception:
            if node.process.poll() is None:
                try:
                    node.process.wait(timeout=30)
                except Exception:
                    # Still running: it neither followed the peer nor
                    # stopped. That is the failure this test is about.
                    raise AssertionError("the node runs on a damaged store") from None
            code, stderr = self.take_exit()
            said = self.log_since(offset)
            assert code > 0, f"the node crashed (exit code {code}) instead of stopping"
            assert "utxo tree" in said.lower(), (
                "the node stopped without naming the store"
            )
            assert "A fatal internal error occurred" in stderr, stderr
            return STOPPED
        self.stop_node(0)
        return CORRECT

    def agree_and_mine(self):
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
        self.generate(self.victim, 1)
        self.wallet.send_self_transfer(from_node=self.peer)
        self.generate(self.peer, 1)
        for node in self.nodes:
            for tip in node.getchaintips():
                assert tip["status"] != "invalid", tip

    def heal(self):
        """Without its store the node derives the tree again; leaves it
        stopped, with a sound store, for the next damage."""
        shutil.rmtree(self.store_dir())
        offset = os.path.getsize(self.victim.debug_log_path)
        self.start_node(0)
        assert REBUILDING.search(self.log_since(offset))
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.agree_and_mine()
        self.stop_node(0)

    def trial(self, what, damage, relay_first=False):
        """`damage` alters the store of the stopped node."""
        damage()
        outcome = self.start_and_follow(relay_first)
        self.outcomes.setdefault(outcome, []).append(what)
        self.log.info(f"  {what}: {outcome}")
        self.heal()
        return outcome

    def met_by_call(self, what, damage, call, extra_args=None):
        """`damage` alters the store of the stopped node; the node is started
        alone and `call` is the first to read what was damaged. The call must
        not be answered as if nothing happened: the node stops, naming the
        store."""
        damage()
        offset = os.path.getsize(self.victim.debug_log_path)
        self.victim.start(extra_args=extra_args)
        self.victim.wait_for_rpc_connection()
        try:
            answer = call()
        except JSONRPCException as e:
            self.log.debug(f"{what}: answered {e.error}")
        else:
            raise AssertionError(f"{what}: answered over a damaged store: {answer}")
        outcome, said = self.stopped(offset)
        assert not REJECTED.search(said)
        self.outcomes.setdefault(outcome, []).append(what)
        self.log.info(f"  {what}: {outcome}")
        self.heal()

    def used_bytes(self):
        """Offsets of the bytes MDBX has written beyond its three meta pages."""
        with open(self.store_file(), "rb") as store:
            data = store.read()
        end = len(data.rstrip(b"\x00"))
        return [i for i in range(3 * PAGE, end) if data[i]]

    def flip(self, offsets):
        with open(self.store_file(), "r+b") as store:
            for offset in offsets:
                store.seek(offset)
                byte = store.read(1)[0]
                store.seek(offset)
                store.write(bytes([byte ^ 0xFF]))

    def run_test(self):
        self.victim, self.peer = self.nodes
        self.wallet = MiniWallet(self.peer)
        self.outcomes = {}
        rng = random.Random(4096)

        self.generate(self.wallet, 160)
        self.spend_everything()
        self.sync_blocks()
        self.agree_and_mine()
        self.stop_node(0)

        self.log.info("A damaged node first met while the pool prices its transactions")
        # The depth an interior node records for the leaf of a coin, 256,
        # becomes 511. The node is read when a transaction spending the coin
        # is priced: here among many relayed before any block, which the
        # node prices together, on several threads.
        coin, offsets = self.depth_of_leaf_in_parent()
        outcome = self.trial(
            f"coin {coin['txid'][:12]}, depth of its leaf in its parent",
            lambda: self.flip(offsets),
            relay_first=True,
        )
        assert_equal(outcome, STOPPED)

        self.log.info("A byte flipped somewhere in what the store has written")
        for _ in range(10):
            offsets = [rng.choice(self.used_bytes())]
            self.trial(f"byte {offsets[0]} flipped", lambda: self.flip(offsets))

        self.log.info("Many bytes flipped")
        for count in (16, 256):
            offsets = rng.sample(self.used_bytes(), count)
            self.trial(f"{count} bytes flipped", lambda: self.flip(offsets))

        self.log.info("A byte flipped in or next to the record of a coin")
        detected = 0
        for shift in (-40, -37, -34, -20, -5, 0, 13, 31, 32, 35, 36, 38, 41, 44, 50, 60):
            coin = rng.choice(self.spendable())
            # The file may hold older copies of the record; damage them all.
            offsets = [place + shift for place in self.coin_records(coin)]
            outcome = self.trial(
                f"coin {coin['txid'][:12]}, byte {shift:+d} from its id",
                lambda: self.flip(offsets),
            )
            detected += outcome != CORRECT
        # The coin's own bytes are covered by the hash it is stored under.
        assert detected >= 8, detected

        self.log.info("A damaged coin met while answering a peer")
        coin = rng.choice(self.spendable())
        # Damage only the coin's leaf record, not interior nodes that also
        # carry its key in a child summary: startup inserts the tip's pending
        # coinbase and loads interior nodes along that path, never leaves, so
        # the damage is met only when getutxoroots reads every leaf.
        self.flip([place + 36 for place in self.leaf_records(coin)])
        offset = os.path.getsize(self.victim.debug_log_path)
        self.start_node(0)
        asker = self.victim.add_p2p_connection(FastSyncPeer())
        # The whole coin set of the tip: the node reads every coin's record.
        asker.send_and_ping(
            msg_getutxoroots(block_hash_to_v2_id(self.victim.getbestblockhash()))
        )
        self.wait_until(
            lambda: "HandleGetUtxoRoots: utxo tree" in self.log_since(offset)
        )
        # No answer, and nothing held against the peer that asked.
        asker.sync_with_ping()
        assert asker.last_utxoroots is None
        assert asker.is_connected
        assert_equal(len(self.victim.getpeerinfo()), 1)
        assert_equal(self.victim.getbestblockhash(), self.peer.getbestblockhash())
        self.victim.disconnect_p2ps()
        self.stop_node(0)
        self.log.info("  the request went unanswered, the peer was kept, the node ran on")
        self.heal()

        self.log.info("The file cut short")
        size = len(open(self.store_file(), "rb").read().rstrip(b"\x00"))
        for length in (size // 2, 3 * PAGE + 100, 100, 0):
            self.trial(
                f"file truncated to {length} bytes",
                lambda: os.truncate(self.store_file(), length),
            )

        self.log.info("An older copy of the store, as after a power failure")
        old_copy = os.path.join(self.options.tmpdir, "older_store")
        shutil.copytree(self.store_dir(), old_copy)
        self.start_node(0)
        self.connect_nodes(0, 1)
        for _ in range(7):
            self.wallet.send_self_transfer_multi(from_node=self.peer, num_outputs=3)
            self.generate(self.peer, 1)
        self.victim.gettxoutsetinfo()
        self.stop_node(0)

        def roll_back():
            shutil.rmtree(self.store_dir())
            shutil.copytree(old_copy, self.store_dir())

        offset = os.path.getsize(self.victim.debug_log_path)
        roll_back()
        assert_equal(self.start_and_follow(), CORRECT)
        behind = BEHIND.search(self.log_since(offset))
        assert behind, "the node did not notice its store is behind its chain"
        assert_equal(int(behind.group(2)) - int(behind.group(1)), 7)
        self.log.info("  older copy: brought forward over 7 blocks, then " + CORRECT)

        self.log.info("The lock file removed")
        os.remove(os.path.join(self.store_dir(), "mdbx.lck"))
        offset = os.path.getsize(self.victim.debug_log_path)
        assert_equal(self.start_and_follow(), CORRECT)
        said = self.log_since(offset)
        assert LOADED in said and not REBUILDING.search(said)
        assert not BEHIND.search(said)
        self.log.info("  no lock file: " + CORRECT)

        self.log.info("What the damage led to:")
        for outcome, trials in self.outcomes.items():
            self.log.info(f"  {outcome}: {len(trials)}")


if __name__ == "__main__":
    UtxoTreeDamageTest().main()
