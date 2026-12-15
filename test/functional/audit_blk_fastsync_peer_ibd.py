#!/usr/bin/env python3
"""Audit: a fresh node whose only peer joined from a snapshot (not peeled)."""
import time

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
)
from test_framework.messages import msg_getutxoroots, msg_getutxoshard
from test_framework.p2p import p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PIVOT = 400
TIP = 420


class FastSyncPeerIBD(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-regtestlaunchissuance", "-acceptnonstdtxn=1"]] * 3

    def setup_network(self):
        self.setup_nodes()

    def mine(self, count):
        self.generatetoaddress(
            self.nodes[0], count, V2_OP_TRUE_ADDRESS, coinbase_version=7,
            sync_fun=self.no_op,
        )

    def run_test(self):
        source, joiner, fresh = self.nodes
        self.mine(PIVOT)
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
        self.mine(TIP - PIVOT)
        for height in range(1, PIVOT + 1):
            joiner.submitheader(source.getblockheader(source.getblockhash(height), False))
        joined = joiner.setfastsyncpivot(pivot_hash, roots.raw_payload.hex(), shard_hex)
        assert_equal(joined["fast_sync_active"], True)
        for height in range(PIVOT + 1, TIP + 1):
            assert_equal(joiner.submitblock(source.getblock(source.getblockhash(height), 0)), None)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        info = joiner.getnetworkinfo()
        self.log.info(f"joiner services: {info['localservicesnames']}")
        self.log.info(f"joiner chain: {{k: v for k in ()}}")
        bci = joiner.getblockchaininfo()
        self.log.info(
            f"joiner pruned={bci['pruned']} fast_sync_active={bci['fast_sync_active']} "
            f"earliest_verified_height={bci['earliest_verified_height']} ibd={bci['initialblockdownload']}"
        )

        self.log.info("The source goes away; a fresh node has only the joined node")
        self.stop_node(0)
        self.connect_nodes(2, 1)
        deadline = time.time() + 90
        last = None
        while time.time() < deadline:
            st = (fresh.getblockcount(), fresh.getblockchaininfo()["headers"], len(fresh.getpeerinfo()))
            if st != last:
                self.log.info(f"fresh: blocks={st[0]} headers={st[1]} peers={st[2]} t={90-(deadline-time.time()):.0f}s")
                last = st
            if st[0] == TIP:
                break
            time.sleep(1)
        self.log.info(f"RESULT fresh node: blocks={fresh.getblockcount()} of {TIP}, peers={len(fresh.getpeerinfo())}")
        self.log.info(f"joiner after restart services follow")
        self.restart_node(1)
        self.log.info(f"joiner services after restart: {joiner.getnetworkinfo()['localservicesnames']} "
                      f"fast_sync_active={joiner.getblockchaininfo()['fast_sync_active']}")


if __name__ == "__main__":
    FastSyncPeerIBD().main()
