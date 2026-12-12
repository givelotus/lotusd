#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that joined from a UTXO snapshot keeps its tree in the store too.

A node joins from headers and the snapshot of a pivot block, follows the
chain above the pivot and verifies the blocks below it backwards, one at a
time. Blocks below and above the pivot spend and create coins. The test
checks that

- the snapshot's tree is in the node's store
  (<datadir>/chainstate/utxo_tree) when the node has joined, and a restart
  resumes from the stored tree without going through all blocks again;
- the node survives being killed with SIGKILL right after joining, between
  two steps of the backwards verification and in the middle of one: started
  again it knows how far it had come, derives the tree of that block from
  the stored one with the undo data, and carries on from there;
- in the end it has the best block, the state root and the coin set of the
  node that connected every block from genesis, mines a block that node
  accepts and accepts that node's next block.
"""

import os
import re
import threading
import time

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
    build_v2_op_true_tx,
)
from test_framework.messages import msg_getblockundo, msg_getutxoroots, msg_getutxoshard
from test_framework.p2p import p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PIVOT = 160
TIP = 190
ATOMS = 10**6
# The tree of the tip as the store had it, or brought forward from an older
# stored tree when the node was killed between writing its coins and its tree.
LOADED = re.compile(
    r"UTXO tree store: tree (?:of|brought to) tip block (\w+) \(height (\d+)\)"
    r"(?: loaded)?; (\d+) block states, (\d+) tree nodes stored"
)
REBUILDING = "UTXO tree store: no stored tree"


class UtxoTreeFastSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-checkblockindex=1"]] * 2

    def setup_network(self):
        # The second node joins from headers and a snapshot, not from blocks.
        self.setup_nodes()

    def mine(self, node, count=1):
        return self.generatetoaddress(
            node, count, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )

    def spend_coinbase(self, node, height, outputs):
        """Spends the coinbase of `height` into `outputs` coins."""
        coinbase = self.source.getblock(self.source.getblockhash(height), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)
        share = (value - value // 10) // outputs
        tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [share] * outputs)
        return node.sendrawtransaction(tx.serialize().hex(), 0)

    def log_since(self, offset):
        with open(self.joiner.debug_log_path, "rb") as log:
            log.seek(offset)
            return log.read().decode("utf-8", errors="replace")

    def start_and_check_store(self):
        """Starts the joined node; it must find the tree of its tip in the
        store."""
        offset = os.path.getsize(self.joiner.debug_log_path)
        self.start_node(1)
        said = self.log_since(offset)
        loaded = LOADED.search(said)
        assert loaded, "the tree of the tip was not read from the store"
        assert REBUILDING not in said
        # The node may have connected blocks it has on disk since.
        height = int(loaded.group(2))
        assert_equal(loaded.group(1), self.joiner.getblockhash(height))
        assert int(loaded.group(4)) > 0
        return int(loaded.group(3)), int(loaded.group(4))

    def kill_and_restart(self, where):
        self.joiner.kill_process()
        states, nodes = self.start_and_check_store()
        info = self.joiner.getblockchaininfo()
        assert_equal(info["fast_sync_active"], True)
        self.log.info(
            f"  killed {where}: back at height {info['blocks']}, verified down to "
            f"{info['earliest_verified_height']}, {states} block states and "
            f"{nodes} tree nodes stored"
        )

    def history(self, height):
        """What a peer serves to verify block `height` backwards."""
        block_hash = self.source.getblockhash(height)
        block_id = block_hash_to_v2_id(block_hash)
        self.peer.send_and_ping(msg_getblockundo(block_id))
        with p2p_lock:
            undo = self.peer.blockundos[block_id]
        return block_hash, undo.raw_payload.hex(), self.source.getblock(block_hash, 0)

    def verify_back_to(self, lowest):
        earliest = self.joiner.getblockchaininfo()["earliest_verified_height"]
        for height in range(earliest, lowest, -1):
            result = self.joiner.peelfastsyncblock(*self.history(height))
            assert_equal(result["earliest_verified_height"], height - 1)

    def follow(self, height):
        block = self.source.getblock(self.source.getblockhash(height), 0)
        assert_equal(self.joiner.submitblock(block), None)
        assert_equal(self.joiner.getblockcount(), height)

    def run_test(self):
        self.source, self.joiner = source, joiner = self.nodes

        self.log.info("Build a chain that spends and creates coins below the pivot")
        self.mine(source, 110)
        for height in range(1, 9):
            self.spend_coinbase(source, height, outputs=1 + height % 3)
            if height % 2 == 0:
                self.mine(source)
        self.mine(source, PIVOT - source.getblockcount())

        self.log.info("Fetch the pivot's UTXO snapshot")
        pivot_hash = source.getblockhash(PIVOT)
        pivot_id = block_hash_to_v2_id(pivot_hash)
        self.peer = peer = source.add_p2p_connection(FastSyncPeer())
        peer.send_and_ping(msg_getutxoroots(pivot_id))
        with p2p_lock:
            roots = peer.last_utxoroots
        assert roots is not None
        shards = [index for index, (tag, _) in enumerate(roots.shards) if tag != 0]
        for index in shards:
            peer.send_without_ping(msg_getutxoshard(pivot_id, 8, index))
        peer.sync_with_ping()
        with p2p_lock:
            shard_hex = [peer.utxoshards[(8, index)].raw_payload.hex() for index in shards]

        self.log.info("And above it")
        for height in range(9, 17):
            self.spend_coinbase(source, height, outputs=1 + height % 3)
            if height % 2 == 0:
                self.mine(source)
        self.mine(source, TIP - source.getblockcount())

        self.log.info("Join from headers and the snapshot")
        for height in range(1, PIVOT + 1):
            joiner.submitheader(source.getblockheader(source.getblockhash(height), False))
        # The pivot's own coinbase coins are not in its coin tree: they
        # come from the pivot block.
        joined = joiner.setfastsyncpivot(
            pivot_hash,
            roots.raw_payload.hex(),
            shard_hex,
            source.getblock(pivot_hash, 0),
        )
        assert_equal(joined["earliest_verified_height"], PIVOT)
        assert os.path.isfile(
            os.path.join(
                joiner.datadir, self.chain, "chainstate", "utxo_tree", "mdbx.dat"
            )
        )
        self.kill_and_restart("right after joining")
        assert_equal(joiner.getbestblockhash(), pivot_hash)
        for height in range(PIVOT + 1, PIVOT + 6):
            self.follow(height)

        self.log.info("Verify backwards, killed between steps and inside one")
        for lowest in (150, 141, 120):
            self.verify_back_to(lowest)
            self.kill_and_restart(f"after verifying down to {lowest}")
            assert_equal(joiner.getblockchaininfo()["earliest_verified_height"], lowest)
            self.follow(joiner.getblockcount() + 1)
        for delay in (0.0, 0.002, 0.005, 0.01, 0.02, 0.05):
            height = joiner.getblockchaininfo()["earliest_verified_height"]
            step = self.history(height)

            def verify_one():
                try:
                    joiner.peelfastsyncblock(*step)
                except Exception:
                    # The node died under the call, as intended.
                    pass

            caller = threading.Thread(target=verify_one)
            caller.start()
            time.sleep(delay)
            self.kill_and_restart(f"{delay * 1000:.0f} ms into verifying block {height}")
            caller.join()
            # Whether or not that step was recorded, the next one fits.
            assert joiner.getblockchaininfo()["earliest_verified_height"] in (
                height,
                height - 1,
            )
            self.verify_back_to(height - 4)

        self.log.info("A clean restart half way")
        self.verify_back_to(60)
        self.stop_node(1)
        self.start_and_check_store()
        assert_equal(joiner.getblockchaininfo()["earliest_verified_height"], 60)

        self.log.info("Down to genesis, and up to the tip")
        self.verify_back_to(0)
        info = joiner.getblockchaininfo()
        assert_equal(info["earliest_verified_height"], 0)
        assert_equal(info["fast_sync_active"], False)
        for height in range(joiner.getblockcount() + 1, TIP + 1):
            self.follow(height)

        self.log.info("The joined node agrees with the node that connected every block")
        best = source.getbestblockhash()
        assert_equal(joiner.getbestblockhash(), best)
        assert_equal(
            joiner.getblockheader(best)["stateroot"],
            source.getblockheader(best)["stateroot"],
        )
        ours = joiner.gettxoutsetinfo()
        theirs = source.gettxoutsetinfo()
        for field in ("height", "bestblock", "txouts", "hash_serialized"):
            assert_equal(ours[field], theirs[field])

        self.log.info("It restarts from the store, also after a kill, and mines on")
        self.stop_node(1)
        states, nodes = self.start_and_check_store()
        self.log.info(f"  {states} block states and {nodes} tree nodes stored")
        joiner.kill_process()
        self.start_and_check_store()
        assert_equal(joiner.getbestblockhash(), best)
        spent = self.spend_coinbase(joiner, 20, outputs=3)
        mined = self.mine(joiner)[0]
        assert spent in joiner.getblock(mined)["tx"]
        assert_equal(source.submitblock(joiner.getblock(mined, 0)), None)
        assert_equal(source.getbestblockhash(), mined)
        spent = self.spend_coinbase(source, 21, outputs=2)
        mined = self.mine(source)[0]
        assert spent in source.getblock(mined)["tx"]
        assert_equal(joiner.submitblock(source.getblock(mined, 0)), None)
        assert_equal(joiner.getbestblockhash(), mined)


if __name__ == "__main__":
    UtxoTreeFastSyncTest().main()
