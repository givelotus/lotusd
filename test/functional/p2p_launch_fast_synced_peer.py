#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A node that joined from a coin set does not claim history it lacks.

A launch-rule node joins at a pivot from the coin set and follows the chain
above it. Until it has worked back to the genesis block it advertises
NODE_NETWORK_LIMITED without NODE_NETWORK, also after a restart. Once its
history is complete it advertises NODE_NETWORK, and a new node whose only
peer it is downloads the whole chain from it.
"""

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
)
from test_framework.messages import (
    NODE_NETWORK,
    NODE_NETWORK_LIMITED,
    msg_getblockundo,
    msg_getutxoroots,
    msg_getutxoshard,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PIVOT = 330
TIP = 345
LAUNCH = ["-testdisablehighbandwidthshorttx=0", "-acceptnonstdtxn=0"]


class LaunchFastSyncedPeerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [LAUNCH] * 3

    def setup_network(self):
        self.setup_nodes()

    def advertised(self, node):
        """The services `node` tells a peer that connects now."""
        peer = node.add_p2p_connection(P2PInterface())
        services = peer.nServices
        peer.peer_disconnect()
        peer.wait_for_disconnect()
        return services

    def run_test(self):
        source, joiner, fresh = self.nodes
        self.generatetoaddress(
            source, PIVOT, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )
        pivot_hash = source.getblockhash(PIVOT)
        pivot_id = block_hash_to_v2_id(pivot_hash)
        peer = source.add_p2p_connection(FastSyncPeer())
        peer.send_and_ping(msg_getutxoroots(pivot_id))
        with p2p_lock:
            roots = peer.last_utxoroots
        shards = [i for i, (tag, _) in enumerate(roots.shards) if tag != 0]
        for i in shards:
            peer.send_without_ping(msg_getutxoshard(pivot_id, 8, i))
        peer.sync_with_ping()
        with p2p_lock:
            shard_hex = [peer.utxoshards[(8, i)].raw_payload.hex() for i in shards]
        self.generatetoaddress(
            source, TIP - PIVOT, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )

        self.log.info("A node joins at the pivot and follows the chain above it")
        assert self.advertised(joiner) & NODE_NETWORK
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
        assert_equal(joined["fast_sync_active"], True)
        for height in range(PIVOT + 1, TIP + 1):
            block = source.getblock(source.getblockhash(height), 0)
            assert_equal(joiner.submitblock(block), None)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        self.log.info("It advertises limited history, also after a restart")
        for _ in range(2):
            services = self.advertised(joiner)
            assert services & NODE_NETWORK_LIMITED
            assert not services & NODE_NETWORK
            assert "NETWORK" not in joiner.getnetworkinfo()["localservicesnames"]
            self.restart_node(1)

        self.log.info("A new node whose only peer it is knows the peer is limited")
        self.connect_nodes(2, 1)
        self.wait_until(lambda: fresh.getblockchaininfo()["headers"] == TIP)
        assert "NETWORK" not in fresh.getpeerinfo()[0]["servicesnames"]
        self.disconnect_nodes(2, 1)

        self.log.info("With its history complete it advertises the whole chain")
        for height in range(PIVOT, 0, -1):
            block_hash = source.getblockhash(height)
            block_id = block_hash_to_v2_id(block_hash)
            peer.send_and_ping(msg_getblockundo(block_id))
            with p2p_lock:
                undo = peer.blockundos.pop(block_id)
            joiner.peelfastsyncblock(
                block_hash, undo.raw_payload.hex(), source.getblock(block_hash, 0)
            )
        assert_equal(joiner.getblockchaininfo()["fast_sync_active"], False)
        assert self.advertised(joiner) & NODE_NETWORK
        assert "NETWORK" in joiner.getnetworkinfo()["localservicesnames"]

        self.log.info("And the new node downloads the chain from it alone")
        self.stop_node(0)
        self.connect_nodes(2, 1)
        self.sync_blocks([joiner, fresh])
        assert_equal(fresh.getblockcount(), TIP)


if __name__ == "__main__":
    LaunchFastSyncedPeerTest().main()
