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
coin set, it stops as anywhere else, and the peer is not blamed; a request
for a state the node does not hold is no failure and goes unanswered.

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
from test_framework.messages import msg_getutxoroots, msg_getutxoshard
from test_framework.authproxy import JSONRPCException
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
# What the node logs when it finds a block invalid: the reason of a block
# found invalid starts with "bad-"; a failure of the node's own storage does
# not.
REJECTED = re.compile(r"ConnectBlock \w+ failed, bad-[^\n]*|state=bad-[^\n]*")
PAGE = 4096
# The store's record of an interior node: a type byte, the node's depth and
# the summaries of its two children (digest, key, depth, count, value, earliest
# expiry). The store keeps it followed by an 8-byte check.
SUMMARY = 32 + 32 + 2 + 8 + 16 + 4
INTERIOR_RECORD = 1 + 2 + 2 * SUMMARY
STORED_INTERIOR = INTERIOR_RECORD + 8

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

    def leaf_records(self, coin):
        """Where the store file holds the leaf record of a coin, excluding
        interior nodes that also carry its key in a child summary."""
        txid = bytes.fromhex(coin["txid"])
        vout = struct.pack("<I", coin["vout"])
        with open(self.store_file(), "rb") as store:
            data = store.read()
        places = []
        for needle in (txid, txid[::-1]):
            for m in re.finditer(re.escape(needle), data):
                pos = m.start()
                if pos < 41 or data[pos - 1] != 0:
                    continue
                if data[pos + 32:pos + 36] != vout:
                    continue
                size, flags, key_size = struct.unpack(
                    "<IHH", data[pos - 41:pos - 33]
                )
                if flags == 0 and key_size == 32 and size > 45:
                    places.append(pos)
        assert places, "the coin's leaf record is not in the store"
        return places

    def interior_records(self):
        """Every copy of an interior node's record in the file: where its
        value starts, and the value."""
        with open(self.store_file(), "rb") as store:
            data = store.read()
        # MDBX puts an 8-byte header before a node's key: the value's size
        # (u32), flags (u16), the key's size (u16).
        header = struct.pack("<IHH", STORED_INTERIOR, 0, 32)
        for m in re.finditer(re.escape(header), data):
            value = m.start() + 8 + 32
            if data[value] == 1:
                yield value, data[value:value + INTERIOR_RECORD]

    def depth_of_first_child_of_top(self):
        """The bytes where the top of the tree keeps the depth of its first
        child, in the top of the tree of every block the file still holds:
        the stored tree's among them."""
        offsets = []
        depths = set()
        for value, record in self.interior_records():
            if struct.unpack("<H", record[1:3])[0] != 0:
                continue
            at = 3 + 64
            child_depth = struct.unpack("<H", record[at:at + 2])[0]
            if child_depth < 128:
                offsets.append(value + at)
                depths.add(child_depth)
        assert offsets, "no top of a tree in the file"
        return sorted(depths), offsets

    def depth_of_leaf_in_parent(self):
        """The bytes where interior nodes record, for the leaf of a spendable
        coin, the depth of that leaf (256). Such a record is a summary of the
        child: its digest, its key (for output 0 the coin's txid), its depth.
        A node away from the top of the tree is chosen, so that only the
        coins below it lead to it."""
        records = [
            (value, record)
            for value, record in self.interior_records()
            if struct.unpack("<H", record[1:3])[0] >= 4
        ]
        # Startup inserts the tip's pending coinbase into the tip's tree; pick
        # a coin on the opposite half of the tree (bit 0 of the key) so startup
        # never loads its parent interior node.
        tip_cb = bytes.fromhex(
            self.peer.getblock(self.peer.getbestblockhash(), 1)["tx"][0]
        )
        for coin in sorted(self.spendable(), key=lambda c: c["txid"]):
            if coin["vout"] != 0:
                continue
            txid = bytes.fromhex(coin["txid"])
            offsets = []
            for value, record in records:
                for child in (0, 1):
                    at = 3 + SUMMARY * child + 32
                    key = record[at:at + 32]
                    if key == txid:
                        cb_bit = tip_cb[0] & 1
                    elif key == txid[::-1]:
                        cb_bit = tip_cb[-1] & 1
                    else:
                        continue
                    if (
                        (key[0] & 1) != cb_bit
                        and record[at + 32:at + 34] == b"\x00\x01"
                    ):
                        offsets.append(value + at + 32)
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

    def state_of_block(self, height):
        """Every copy, in the file, of where the stored state of the block at
        `height` begins: after its key (the block's hash) and its height."""
        block = bytes.fromhex(self.peer.getblockhash(height))[::-1]
        with open(self.store_file(), "rb") as store:
            data = store.read()
        places = [
            m.start() + 32 + 8
            for m in re.finditer(re.escape(block + struct.pack("<Q", height)), data)
        ]
        assert places, f"the state of block {height} is not in the store"
        return places

    def relay_one(self, coin):
        """The peer relays one transaction, spending `coin`, and mines
        nothing: the node admits it alone, on its admission thread."""
        self.wallet.send_self_transfer(from_node=self.peer, utxo_to_spend=coin)
        self.wait_until(lambda: self.victim.getmempoolinfo()["size"] >= 1)

    def start_and_follow(self, relay_first=False):
        """Start the node on its damaged store; say which of the three
        permitted things happened."""
        outcome, said = self.start_and_follow_once(relay_first)
        # Whatever it did, it called no block of the peer invalid.
        rejected = REJECTED.search(said)
        assert not rejected, f"{outcome}, after rejecting a block: {rejected.group(0)}"
        return outcome

    def start_and_follow_once(self, relay_first):
        node = self.victim
        offset = os.path.getsize(node.debug_log_path)
        node.start()
        try:
            node.wait_for_rpc_connection()
        except FailedToStartError:
            code, stderr = self.take_exit()
            assert code != 0
            assert REFUSAL in stderr, f"an unclear refusal: {stderr}"
            return REFUSED, self.log_since(offset)
        except JSONRPCException as e:
            # The damage was met answering the first call: that is an answer,
            # and the node stops as on any other thread.
            self.log.debug(f"first call answered: {e.error}")
            return self.stopped(offset)
        try:
            self.connect_nodes(0, 1)
            self.sync_blocks()
            if callable(relay_first):
                relay_first()
            elif relay_first:
                self.relay_before_mining()
            self.spend_everything()
            self.sync_blocks()
            self.agree_and_mine()
        except Exception:
            return self.stopped(offset)
        self.stop_node(0)
        return CORRECT, self.log_since(offset)

    def stopped(self, offset):
        """The node met the damage: it must stop by itself, naming the store."""
        node = self.victim
        if node.process.poll() is None:
            try:
                node.process.wait(timeout=30)
            except Exception:
                # Still running: it neither followed the peer nor stopped.
                # That is the failure this test is about.
                rejected = REJECTED.search(self.log_since(offset))
                raise AssertionError(
                    "the node runs on a damaged store"
                    + (f", after rejecting a block: {rejected.group(0)}" if rejected else "")
                ) from None
        code, stderr = self.take_exit()
        said = self.log_since(offset)
        assert code > 0, f"the node crashed (exit code {code}) instead of stopping"
        assert "utxo tree" in said.lower(), (
            "the node stopped without naming the store"
        )
        assert "A fatal internal error occurred" in stderr, stderr
        return STOPPED, said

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
        # What the peer relayed to a node that then stopped is mined, so
        # that the two pools agree again.
        if self.peer.getmempoolinfo()["size"]:
            self.generate(self.peer, 1, sync_fun=self.no_op)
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

        self.log.info("A damaged summary of a node first met while following blocks")
        # A node near the top of the tree records its child deeper than it
        # is. Blocks add coins below that child: the way down is chosen from
        # the depth its parent recorded, before the child itself is read.
        depths, offsets = self.depth_of_first_child_of_top()
        outcome = self.trial(
            f"depth {depths} of the top's first child recorded as {[d ^ 0xFF for d in depths]}",
            lambda: self.flip(offsets),
        )
        assert outcome in (REFUSED, STOPPED), outcome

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

        self.log.info("A damaged block state first met pricing one transaction")
        # The indexed fee is the lowest rate of the last blocks: pricing a
        # transaction reads the state of each of them. The state of a block
        # below the tip is damaged, and the peer relays one transaction.
        height = self.peer.getblockcount() - 3
        offsets = [place + 4 for place in self.state_of_block(height)]
        outcome = self.trial(
            f"state of block {height}, one transaction",
            lambda: self.flip(offsets),
            relay_first=lambda: self.relay_one(self.spendable()[0]),
        )
        assert_equal(outcome, STOPPED)

        # The same damage, first met by a call that used to answer it as "the
        # fee cannot be priced" and run on.
        self.log.info("A damaged block state first met by getfeerateinfo")
        height = self.peer.getblockcount() - 3
        offsets = [place + 4 for place in self.state_of_block(height)]
        self.met_by_call(
            f"state of block {height}, getfeerateinfo",
            lambda: self.flip(offsets),
            lambda: self.victim.getfeerateinfo(),
        )
        if self.is_wallet_compiled():
            self.log.info("A damaged block state first met by a wallet's fee")
            self.start_node(0)
            self.victim.createwallet("fees")
            address = self.victim.getnewaddress()
            self.stop_node(0)
            height = self.peer.getblockcount() - 3
            offsets = [place + 4 for place in self.state_of_block(height)]
            self.met_by_call(
                f"state of block {height}, a wallet's send",
                lambda: self.flip(offsets),
                lambda: self.victim.sendtoaddress(address, 1),
                extra_args=self.extra_args[0] + ["-wallet=fees"],
            )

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
        # the damage is met only when a reply reads the coin's leaf: the
        # shard that holds it.
        self.flip([place + 36 for place in self.leaf_records(coin)])
        offset = os.path.getsize(self.victim.debug_log_path)
        self.start_node(0)
        asker = self.victim.add_p2p_connection(FastSyncPeer())
        # A state the node does not hold is not a failure: a request for a
        # block it does not know goes unanswered and the node runs on.
        asker.send_and_ping(msg_getutxoroots(bytes(32)))
        assert asker.last_utxoroots is None
        assert_equal(self.victim.getbestblockhash(), self.peer.getbestblockhash())
        # Every depth-8 shard of the tip, so that the node reads every coin's
        # leaf: it meets the damage in the coin's shard and stops, naming the
        # store, as it does wherever it meets it. The peer is not blamed.
        tip_id = block_hash_to_v2_id(self.victim.getbestblockhash())
        for prefix in range(256):
            try:
                asker.send_without_ping(msg_getutxoshard(tip_id, 8, prefix))
            except IOError:
                break  # It has stopped.
        outcome, said = self.stopped(offset)
        # The coin's shard was not answered.
        assert len(asker.utxoshards) < 256, len(asker.utxoshards)
        assert not REJECTED.search(said)
        assert "Misbehaving" not in said and "Discouraging" not in said, said
        self.log.info(f"  answering a peer: {outcome}")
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
