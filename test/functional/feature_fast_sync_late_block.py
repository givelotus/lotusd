#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A snapshot-joined node accepts new blocks while it verifies history.

A node that joins from a UTXO snapshot at a pivot block verifies the blocks
below the pivot backwards, one at a time, while it follows the chain above
the pivot. A block verified backwards has its data stored but stays unlinked
from genesis until the verification reaches genesis.

The node's block index has to record such a block the way it records any
block whose ancestors are missing. It did not, and the consistency check of
the block index, which runs when a block is accepted, stopped the node the
first time a new block arrived after the backwards verification had started.

This test accepts a new block
- after part of the history is verified,
- after a restart in that state, which loads the block index from disk,
- after more of the history is verified following the restart,
- and after the verification has reached genesis,
and then mines on the joined node.
"""

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
)
from test_framework.messages import msg_getblockundo, msg_getutxoroots, msg_getutxoshard
from test_framework.p2p import p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PIVOT = 120
TIP = 126


class FastSyncLateBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # The block index check is the subject; ask for it by name.
        self.extra_args = [["-checkblockindex=1"]] * 2

    def setup_network(self):
        # The second node joins from headers and a snapshot, not from blocks.
        self.setup_nodes()

    def run_test(self):
        source, joiner = self.nodes
        self.generatetoaddress(
            source, PIVOT, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )

        self.log.info("Fetch the pivot's UTXO snapshot")
        pivot_hash = source.getblockhash(PIVOT)
        pivot_id = block_hash_to_v2_id(pivot_hash)
        peer = source.add_p2p_connection(FastSyncPeer())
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
        self.generatetoaddress(
            source,
            TIP - PIVOT,
            V2_OP_TRUE_ADDRESS,
            coinbase_version=7,
            sync_fun=self.no_op,
        )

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

        def follow(height):
            block = source.getblock(source.getblockhash(height), 0)
            assert_equal(joiner.submitblock(block), None)
            assert_equal(joiner.getblockcount(), height)

        def verify_back_to(lowest):
            earliest = joiner.getblockchaininfo()["earliest_verified_height"]
            for height in range(earliest, lowest, -1):
                block_hash = source.getblockhash(height)
                block_id = block_hash_to_v2_id(block_hash)
                peer.send_and_ping(msg_getblockundo(block_id))
                with p2p_lock:
                    undo = peer.blockundos[block_id]
                result = joiner.peelfastsyncblock(
                    block_hash, undo.raw_payload.hex(), source.getblock(block_hash, 0)
                )
                assert_equal(result["earliest_verified_height"], height - 1)

        follow(PIVOT + 1)

        self.log.info("A new block is accepted after part of the history is verified")
        verify_back_to(80)
        follow(PIVOT + 2)

        self.log.info("And after a restart in that state")
        self.restart_node(1)
        info = joiner.getblockchaininfo()
        assert_equal(info["earliest_verified_height"], 80)
        assert_equal(info["fast_sync_active"], True)
        assert_equal(info["blocks"], PIVOT + 2)
        follow(PIVOT + 3)
        verify_back_to(40)
        follow(PIVOT + 4)

        self.log.info("And after the verification has reached genesis")
        verify_back_to(0)
        info = joiner.getblockchaininfo()
        assert_equal(info["earliest_verified_height"], 0)
        assert_equal(info["fast_sync_active"], False)
        for height in range(PIVOT + 5, TIP + 1):
            follow(height)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        self.log.info("The joined node restarts cleanly and mines on")
        self.restart_node(1)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())
        mined = self.generatetoaddress(
            joiner, 1, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )[0]
        assert_equal(source.submitblock(joiner.getblock(mined, 0)), None)
        assert_equal(source.getbestblockhash(), mined)


if __name__ == "__main__":
    FastSyncLateBlockTest().main()
