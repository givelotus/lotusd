#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Snowstorm in the situations a network actually gets into.

Each scenario starts on a fresh tip with empty mempools: a node without the
feature beside one with it, sets that diverge while nodes are apart, a node that
arrives late, chained transactions, conflicting spends, a competing block while a
header is parked, journal overflow, a set over the capacity limit, and admission
through the parallel path with mempool eviction.

Where the core's vote rules decide the result, the test logs what happened and
asserts only what must hold under any rule: the node survives, its picture of the
mempool stays exact, no node holds both sides of a conflict, and the next block
clears everything.
"""
import threading
import time

from test_framework.authproxy import JSONRPCException
from test_framework.messages import NODE_NETWORK, NODE_TXRELAY_SHORTIDS
from test_framework.p2p import P2PInterface
from test_framework.snowstorm import MESH_ARGS, MESH_SIZE, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    get_rpc_proxy,
)
from test_framework.v7tx import ADDRESS_NATIVE_UNSPENDABLE
from test_framework.wallet import MiniWallet

SILENT = [
    "-txreconfull=0",
    "-txreconinterval=0",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
]
SNOWSTORM = MESH_ARGS + [
    # A restarted mesh takes its mempools back from disk.
    "-persistmempool=1",
    "-snowstorm=1",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
    "-snowstormfetchtimeoutms=1000",
]
# Nodes 0-38 are a mesh, one more than Snowstorm needs: several scenarios take one
# node away and expect the others to carry on, with the 37 outbound peers they
# need. Node 39 hangs off node 0 and doesn't have the feature.
MESH = MESH_SIZE + 1
OFF = MESH
TXRELAY_SNOWSTORM = 1 << 16
SHORT_ID_PEER = NODE_NETWORK | NODE_TXRELAY_SHORTIDS
FRAMES = ("snowstorm", "ssgetbody", "ssbody", "ssstate")


class InvShortPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.flags = None

    def on_sendinvshort(self, message):
        self.flags = message.flags


class SnowstormScenariosTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = MESH + 1
        self.setup_clean_chain = True
        # Node 0 keeps ordinary relay, which only the node without the feature
        # may receive.
        self.mesh_args = [SNOWSTORM + (["-txreconfull=0", "-txreconinterval=0"]
                                       if i == 0 else SILENT)
                          for i in range(MESH)]
        self.extra_args = self.mesh_args + [MESH_ARGS + ["-snowstorm=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        # Neither side of a link counts the other until both have left
        # initial block download.
        self.connect_mesh(range(MESH))
        self.connect_nodes(OFF, 0)

    def join_mesh(self):
        self.connect_mesh(range(MESH))
        self.wait_for_peers()

    def disconnect_mesh(self):
        self.disconnect_between(range(MESH))

    def wait_for_peers(self):
        self.wait_for_pollable(range(MESH), MESH - 1)

    def rate(self, atoms):
        return self.wallet._currency.from_atoms(atoms)

    def mesh(self):
        return self.nodes[:MESH]

    def log_state(self, label, nodes=None):
        for i, n in enumerate(nodes or self.mesh()):
            info = self.info(n)
            self.log.info(
                "%s node%d: mempool=%d bodies=%s frozen=%d/%s fetches=%s/%s/%s epoch=%d "
                "round=%s k=%d", label, i, n.getmempoolinfo()["size"],
                info["bodies"]["total"], info["frozen"]["overlay_size"],
                info["frozen"]["overlay_root"][:12], info["fetches"]["admitted"],
                info["fetches"]["refused"], info["fetches"]["not_found"], info["epoch"],
                info["core"]["round_open"], info["core"]["round_k"])

    def clear(self):
        """Blocks until every mempool is empty, and a settled state on the tip"""
        for _ in range(20):
            tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
            self.wait_until(lambda: all(
                n.getbestblockhash() == tip and self.info(n)["tip"] == tip
                for n in self.mesh()), timeout=60)
            self.assert_shadow_is_mempool(self.mesh())
            if not any(n.getmempoolinfo()["size"] for n in self.mesh()):
                return
        raise AssertionError("mempools didn't drain")

    def assert_shadow_is_mempool(self, nodes):
        self.wait_until(lambda: all(
            self.info(n)["host"]["shadow_size"] ==
            n.getmempoolinfo()["size"] + self.info(n)["host"]["held_size"]
            for n in nodes), timeout=60)
        for n in nodes:
            assert_equal(self.info(n)["host"]["ghost_removals"], 0)

    def wait_frozen(self, size, nodes=None):
        nodes = nodes or self.mesh()
        def frozen():
            return all(self.info(n)["frozen"]["overlay_size"] == size for n in nodes)
        try:
            self.wait_until(frozen, timeout=60)
        except AssertionError:
            self.log_state("timeout", nodes)
            raise
        roots = {self.info(n)["frozen"]["overlay_root"] for n in nodes}
        assert_equal(len(roots), 1)

    def assert_tokens_settled(self, nodes=None):
        def settled():
            return all(self.info(n)["fetches"]["live"] == 0
                       and self.info(n)["fetches"]["registered"]
                       == self.info(n)["fetches"]["completed"]
                       for n in nodes or self.mesh())
        self.wait_until(settled, timeout=60)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 700)
        self.sync_blocks()
        self.wait_for_peers()
        self.turn_snowstorm_on(range(MESH))
        self.scenario_feature_off()
        self.scenario_divergent_sets()
        self.scenario_late_arrival()
        self.scenario_chained_transactions()
        self.scenario_conflict()
        self.scenario_competing_block_while_parked()
        self.scenario_initial_block_download()
        self.scenario_journal_overflow()
        self.scenario_capacity()
        self.scenario_parallel_admission_and_eviction()

    def scenario_feature_off(self):
        self.log.info("A node without the feature keeps its ordinary behaviour")
        node0 = self.nodes[0]
        off = self.nodes[OFF]
        assert_equal(self.info(off)["enabled"], False)
        assert_equal(self.info(off)["compiled"], True)

        # Relay features are offered only to a peer that advertises them.
        peer = off.add_p2p_connection(InvShortPeer(), services=SHORT_ID_PEER)
        peer.wait_until(lambda: peer.flags is not None)
        assert_equal(peer.flags & TXRELAY_SNOWSTORM, 0)
        off.disconnect_p2ps()
        peer = node0.add_p2p_connection(InvShortPeer(), services=SHORT_ID_PEER)
        peer.wait_until(lambda: peer.flags is not None)
        assert_equal(peer.flags & TXRELAY_SNOWSTORM, TXRELAY_SNOWSTORM)
        node0.disconnect_p2ps()

        self.log.info("Transactions cross between the two relay methods")
        from_mesh = self.wallet.send_self_transfer(from_node=node0)["txid"]
        self.wait_until(lambda: from_mesh in off.getrawmempool(), timeout=60)
        from_off = self.wallet.send_self_transfer(from_node=off)["txid"]
        self.wait_until(lambda: from_off in node0.getrawmempool(), timeout=60)
        self.wait_frozen(2)
        self.log.info("Blocks do too")
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: off.getbestblockhash() == block, timeout=60)
        assert_equal(off.getrawmempool(), [])
        # The framework has keys for the first nodes only.
        block = self.generatetoaddress(off, 1, ADDRESS_NATIVE_UNSPENDABLE,
                                       sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.nodes), timeout=60)

        for peerinfo in off.getpeerinfo():
            for frame in FRAMES:
                assert frame not in peerinfo["bytesrecv_per_msg"]
                assert frame not in peerinfo["bytessent_per_msg"]
        self.assert_frames_from_mesh_only()

    def assert_frames_from_mesh_only(self):
        quiet = [p for p in self.nodes[0].getpeerinfo()
                 if not any(f in p["bytesrecv_per_msg"] for f in FRAMES)]
        assert_equal(len(quiet), 1)

    def scenario_divergent_sets(self):
        self.log.info("Different sets held while apart converge when they connect")
        self.disconnect_mesh()
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] == 0 for n in self.mesh()))
        txids = set()
        for n in self.mesh():
            for _ in range(2):
                txids.add(self.wallet.send_self_transfer(from_node=n)["txid"])
        for n in self.mesh():
            assert_equal(n.getmempoolinfo()["size"], 2)
        start = time.time()
        self.join_mesh()
        self.wait_until(lambda: all(
            txids <= set(n.getrawmempool()) for n in self.mesh()), timeout=60)
        self.wait_frozen(len(txids))
        self.log.info("%d transactions converged and froze %.2fs after connecting",
                      len(txids), time.time() - start)
        self.assert_tokens_settled()
        self.clear()

    def scenario_late_arrival(self):
        self.log.info("A node arriving after the set froze")
        late = self.nodes[MESH - 1]
        others = self.nodes[:MESH - 1]
        self.disconnect_between([late.index], range(MESH - 1))
        # The rest are left with the 37 outbound peers each that a round needs.
        self.wait_until(lambda: self.info(late)["host"]["peers"] == 0)
        txids = {self.wallet.send_self_transfer(from_node=others[0])["txid"]
                 for _ in range(4)}
        self.wait_frozen(len(txids), others)
        self.log_state("before-arrival")
        self.join_mesh()
        time.sleep(5)
        self.log.info("5s after connecting, the late node holds %d of %d, frozen %d",
                      len(txids & set(late.getrawmempool())), len(txids),
                      self.info(late)["frozen"]["overlay_size"])
        self.log_state("after-arrival")

        self.log.info("A block leaving them unconfirmed puts it back in step")
        self.generateblock(self.nodes[0], output=ADDRESS_NATIVE_UNSPENDABLE,
                           transactions=[], sync_fun=self.no_op)
        tip = self.nodes[0].getbestblockhash()
        self.wait_until(lambda: all(
            n.getbestblockhash() == tip for n in self.mesh()), timeout=60)
        self.wait_until(lambda: txids <= set(late.getrawmempool()), timeout=60)
        self.wait_frozen(len(txids))
        self.assert_tokens_settled()
        self.clear()

    def scenario_chained_transactions(self):
        self.log.info("A chain of transactions, where a child can arrive first")
        node0 = self.nodes[0]
        utxo = self.wallet.get_utxo()
        txids = []
        for _ in range(20):
            sent = self.wallet.send_self_transfer(from_node=node0, utxo_to_spend=utxo)
            txids.append(sent["txid"])
            utxo = sent["new_utxo"]
        before = [self.info(n)["fetches"]["parent_waits"] for n in self.mesh()]
        try:
            self.wait_until(lambda: all(
                set(txids) <= set(n.getrawmempool()) for n in self.mesh()), timeout=60)
            self.wait_frozen(len(txids))
        finally:
            self.log_state("chain")
        self.log.info("parent waits per node: %s", [
            self.info(n)["fetches"]["parent_waits"] - b
            for n, b in zip(self.mesh(), before)])
        self.assert_tokens_settled()

        self.log.info("A set with dependencies makes a block")
        before = self.info(node0)["template"]["frozen"]
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert_equal(self.info(node0)["template"]["frozen"], before + 1)
        assert_equal(len(node0.getblock(block)["tx"]), len(txids) + 1)
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.mesh()), timeout=60)
        self.wait_until(lambda: all(
            self.info(n)["tip"] == block for n in self.mesh()), timeout=60)

    def scenario_conflict(self):
        self.log.info("Two spends of one coin on different sides of a partition")
        self.disconnect_mesh()
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] == 0 for n in self.mesh()))
        utxo = self.wallet.get_utxo()
        one = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(300000))
        two = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(600000))
        assert one["txid"] != two["txid"]
        for n in self.mesh()[:4]:
            n.sendrawtransaction(one["hex"])
        for n in self.mesh()[4:]:
            n.sendrawtransaction(two["hex"])
        unrelated = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.join_mesh()
        time.sleep(15)
        self.log_state("conflict")
        pools = [set(n.getrawmempool()) for n in self.mesh()]
        self.log.info("Holders: first spend %s, second spend %s, unrelated %s",
                      [one["txid"] in p for p in pools],
                      [two["txid"] in p for p in pools],
                      [unrelated in p for p in pools])
        roots = [self.info(n)["frozen"]["overlay_root"][:12] for n in self.mesh()]
        self.log.info("Frozen roots: %s", roots)
        for pool in pools:
            assert not (one["txid"] in pool and two["txid"] in pool)
        self.assert_shadow_is_mempool(self.mesh())
        self.assert_tokens_settled()
        for n in self.mesh():
            self.log.info("anomalies=%d rejected=%d local_rejected=%d",
                          self.info(n)["host"]["anomalies"],
                          self.info(n)["core"]["rejected"],
                          self.info(n)["core"]["local_rejected"])

        # Each node holds both bodies by now, one of them outside its mempool. How
        # this side resolves is the core's: feature_snowstorm_conflict.py requires it.
        churn = [(self.info(n)["core"]["cuts_performed"],
                  self.info(n)["core"]["root_changes"]) for n in self.mesh()]
        time.sleep(2)
        self.log.info("Over 2s of the conflict, cuts and root changes per node: %s", [
            (self.info(n)["core"]["cuts_performed"] - cuts,
             self.info(n)["core"]["root_changes"] - changes)
            for n, (cuts, changes) in zip(self.mesh(), churn)])

        self.log.info("Does a later transaction get past the open conflict?")
        later = self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        time.sleep(5)
        self.log.info("After 5s: holders %s, frozen sizes %s",
                      [later in n.getrawmempool() for n in self.mesh()],
                      [self.info(n)["frozen"]["overlay_size"] for n in self.mesh()])

        self.log.info("A block from the frozen set")
        frozen_size = self.info(self.nodes[0])["frozen"]["overlay_size"]
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.log.info("Block held %d transactions, %d frozen",
                      len(self.nodes[0].getblock(block)["tx"]) - 1, frozen_size)
        self.wait_until(lambda: all(
            n.getbestblockhash() == block and self.info(n)["tip"] == block
            for n in self.mesh()), timeout=60)
        self.assert_shadow_is_mempool(self.mesh())
        self.log.info("Holders on the new tip: first spend %s, second spend %s",
                      [one["txid"] in n.getrawmempool() for n in self.mesh()],
                      [two["txid"] in n.getrawmempool() for n in self.mesh()])

        # If a side froze, that block carried it, and nothing is left to settle.
        if not {one["txid"], two["txid"]} & set(self.nodes[0].getblock(block)["tx"]):
            self.log.info("A block made by ordinary selection settles it")
            block = self.generateblock(
                self.nodes[0], output=ADDRESS_NATIVE_UNSPENDABLE,
                transactions=[one["hex"]], sync_fun=self.no_op)["hash"]
            self.wait_until(lambda: all(
                n.getbestblockhash() == block and self.info(n)["tip"] == block
                for n in self.mesh()), timeout=60)
        for n in self.mesh():
            pool = set(n.getrawmempool())
            assert one["txid"] not in pool
            assert two["txid"] not in pool
        self.assert_shadow_is_mempool(self.mesh())
        self.wallet.rescan_utxos()
        self.clear()

    def scenario_competing_block_while_parked(self):
        self.log.info("A competing block arrives while a header is parked")
        node0 = self.nodes[0]
        parked_node = self.nodes[MESH - 1]
        self.disconnect_between([MESH - 1], range(MESH - 1))
        self.restart_node(MESH - 1, self.mesh_args[MESH - 1]
                          + ["-snowstormparkms=120000"])
        # Only node 0, so it has no population to freeze with.
        self.connect_nodes(0, MESH - 1)
        others = self.nodes[:MESH - 1]
        self.wait_until(lambda: self.info(parked_node)["host"]["peers"] == 1)
        self.wait_for_pollable(range(MESH - 1))
        txids = {self.wallet.send_self_transfer(from_node=node0)["txid"]
                 for _ in range(3)}
        self.wait_frozen(len(txids), others)
        before = self.info(parked_node)["receipt"]
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_until(
            lambda: self.info(parked_node)["receipt"]["parked_now"] == 1, timeout=30)
        assert parked_node.getbestblockhash() != block

        self.log.info("Message handling isn't stalled by a parked header")
        peer = parked_node.add_p2p_connection(P2PInterface())
        started = time.time()
        peer.sync_with_ping()
        self.log.info("A ping crossed in %.3fs while parked", time.time() - started)
        parked_node.disconnect_p2ps()

        competing = self.generateblock(
            parked_node, output=ADDRESS_NATIVE_UNSPENDABLE, transactions=[],
            sync_fun=self.no_op)["hash"]
        assert_equal(parked_node.getbestblockhash(), competing)
        self.wait_until(
            lambda: self.info(parked_node)["receipt"]["parked_now"] == 0, timeout=30)
        after = self.info(parked_node)["receipt"]
        assert_equal(after["parked_purged"], before["parked_purged"] + 1)
        assert_equal(after["parked_timeouts"], before["parked_timeouts"])

        self.log.info("The stronger chain still wins on that node")
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: parked_node.getbestblockhash() == block, timeout=60)

        self.join_mesh()
        self.restart_node(MESH - 1, self.mesh_args[MESH - 1])
        self.join_mesh()
        self.clear()

    def scenario_journal_overflow(self):
        self.log.info("Journal overflow is repaired from a capture of the mempool")
        node0 = self.nodes[0]
        self.restart_node(0, self.mesh_args[0] + ["-snowstormjournalcap=1"])
        self.join_mesh()
        self.connect_nodes(OFF, 0)
        # It came back to a tip it had no peers for.
        self.turn_snowstorm_on(range(MESH))
        # A reorg moves its transactions back in one burst that the owner thread
        # can't drain record by record.
        txids = {self.wallet.send_self_transfer(from_node=node0)["txid"]
                 for _ in range(40)}
        self.wait_frozen(len(txids))
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.mesh()), timeout=60)
        for n in self.mesh():
            n.invalidateblock(block)
        before = self.info(node0)["host"]
        self.log.info("Overflows so far: %d", before["journal_overflows"])
        self.wait_frozen(len(txids))
        host = self.info(node0)["host"]
        self.log.info("journal_overflows=%d resyncs=%d captures=%d repairs=%d",
                      host["journal_overflows"], host["resyncs"], host["captures"],
                      host["repairs"])
        assert host["journal_overflows"] > 0
        assert_equal(host["shadow_size"], len(txids))
        assert_equal(set(node0.getrawmempool()), txids)
        self.assert_shadow_is_mempool(self.mesh())
        for n in self.mesh():
            n.reconsiderblock(block)
        self.wait_until(lambda: all(
            n.getbestblockhash() == block and self.info(n)["tip"] == block
            for n in self.mesh()), timeout=60)
        self.assert_shadow_is_mempool(self.mesh())
        self.restart_node(0, self.mesh_args[0])
        self.join_mesh()
        self.connect_nodes(OFF, 0)
        self.clear()

    def scenario_initial_block_download(self):
        self.log.info("A node in initial block download sits out reconciliation, then rejoins")
        self.clear()
        self.wallet.rescan_utxos()
        behind = self.nodes[MESH - 1]
        rest = self.nodes[:MESH - 1]
        # Time runs ahead of the tip, so this node starts out believing it's behind.
        ahead = int(time.time()) + 100000
        self.restart_node(MESH - 1, self.mesh_args[MESH - 1] + [
            "-maxtipage=1000", f"-mocktime={ahead}"])
        assert behind.getblockchaininfo()["initialblockdownload"]
        self.connect_mesh(range(MESH))
        # It can't answer for bodies, so neither side counts the other as a peer.
        self.wait_until(lambda: all(
            self.info(n)["host"]["pollable_peers"] == MESH - 2 for n in rest), timeout=60)
        self.wait_until(lambda: all(
            p["bytesrecv_per_msg"].get("ssstate", 0) > 0 for p in behind.getpeerinfo()),
            timeout=60)
        assert_equal(self.info(behind)["host"]["peers"], 0)

        # The others don't depend on it: each still has 37 outbound peers.
        txids = [self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
                 for _ in range(5)]
        self.wait_until(lambda: all(
            set(txids) <= set(n.getrawmempool()) for n in rest), timeout=60)
        self.wait_frozen(5, rest)
        assert_equal(self.info(behind)["fetches"]["registered"], 0)
        assert_equal(behind.getmempoolinfo()["size"], 0)
        self.log_state("during download")
        assert behind.getblockchaininfo()["initialblockdownload"]

        # A new tip it believes is recent ends the download, and it follows again.
        behind.setmocktime(0)
        self.clear()
        assert not behind.getblockchaininfo()["initialblockdownload"]
        # It had no Snowstorm peers for that tip, so it needs the next.
        self.wait_for_peers()
        self.turn_snowstorm_on(range(MESH))
        self.log.info("Bodies reach it once it has left the download")
        txids = [self.wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
                 for _ in range(5)]
        self.wait_until(lambda: all(
            set(txids) <= set(n.getrawmempool()) for n in self.mesh()), timeout=60)
        self.wait_frozen(5)
        self.assert_tokens_settled()
        self.clear()
        self.restart_node(MESH - 1, self.mesh_args[MESH - 1])
        self.join_mesh()

    def restart_mesh(self, extra):
        for i in range(MESH):
            self.restart_node(i, self.mesh_args[i] + extra)
        self.join_mesh()
        self.connect_nodes(OFF, 0)
        self.turn_snowstorm_on(range(MESH))

    def scenario_capacity(self):
        self.log.info("A mempool larger than the limit on the frozen set")
        self.restart_mesh(["-snowstormmaxset=16"])
        node0 = self.nodes[0]
        txids = {self.wallet.send_self_transfer(from_node=node0)["txid"]
                 for _ in range(40)}
        time.sleep(10)
        self.log_state("over-capacity")
        for n in self.mesh():
            info = self.info(n)
            self.log.info(
                "mempool=%d frozen=%d over_capacity=%d capacity_errors=%d shadow=%d "
                "untracked=%d", n.getmempoolinfo()["size"],
                info["frozen"]["overlay_size"], info["core"]["over_capacity_admissions"],
                info["host"]["capacity_errors"], info["host"]["shadow_size"],
                info["host"]["shadow_untracked"])
            assert info["frozen"]["overlay_size"] <= 16
        assert_equal(set(node0.getrawmempool()), txids)
        self.log.info("Blocks hold the frozen part, and the rest follows")
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.mesh()), timeout=60)
        assert_equal(len(node0.getblock(block)["tx"]) - 1, 16)
        self.restart_mesh([])
        self.clear()

    def admit_in_parallel(self, node, count):
        txs = [self.wallet.create_self_transfer() for _ in range(count)]
        batches = [txs[i::4] for i in range(4)]
        def send(batch):
            # An RPC connection can't be shared between threads.
            rpc = get_rpc_proxy(node.url, node.index, timeout=120)
            for tx in batch:
                rpc.sendrawtransaction(tx["hex"])
        threads = [threading.Thread(target=send, args=(batch,)) for batch in batches]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return {tx["txid"] for tx in txs}

    def scenario_parallel_admission_and_eviction(self):
        node0 = self.nodes[0]
        for setting in (0, 1):
            self.log.info("Concurrent submissions with -parallelmempool=%d", setting)
            self.restart_mesh([f"-parallelmempool={setting}",
                               "-parallelmempoolthreads=4"])
            txids = self.admit_in_parallel(node0, 200)
            self.wait_until(lambda: all(
                txids <= set(n.getrawmempool()) for n in self.mesh()), timeout=120)
            self.wait_frozen(len(txids))
            self.assert_shadow_is_mempool(self.mesh())
            self.assert_tokens_settled()
            for n in self.mesh():
                assert_equal(set(n.getrawmempool()), txids)
            self.clear()

        self.log.info("Eviction from a full mempool during reconciliation")
        self.restart_mesh(["-maxmempool=5", "-parallelmempool=1",
                           "-parallelmempoolthreads=4", "-acceptnonstdtxn=1"])
        self.wallet.rescan_utxos()
        refused = 0
        for i in range(60):
            # Confirmed coins only, because an evicted parent would strand a child.
            try:
                self.wallet.send_self_transfer(from_node=node0, target_size=100000,
                                               fee_rate=self.rate(300000 + i * 3000),
                                               confirmed_only=True)
                # Each 100 kB body goes to 38 peers, which on one machine is
                # slower than submitting the next, so let the pool fill with
                # frozen bodies.
                self.wait_until(lambda: self.info(node0)["frozen"]["overlay_size"]
                                >= node0.getmempoolinfo()["size"], timeout=60)
            except JSONRPCException as e:
                # Frozen bodies are spared by the trim until the tip, so once
                # they fill the pool an arrival can find no room.
                assert "mempool full" in e.error["message"], e.error
                refused += 1
                # Each arrival pays more than every resident and spends only
                # confirmed coins, so it is refused only when every resident
                # is frozen: none has an ancestor to be exempt through.
                pool = node0.getmempoolinfo()
                info = self.info(node0)
                assert_greater_than_or_equal(info["frozen"]["overlay_size"], pool["size"])
                # Nothing is held here, so the mempool part has the whole
                # pool's memory, and exempt bodies never exceed it.
                assert_equal(info["host"]["held_size"], 0)
                assert_greater_than_or_equal(pool["maxmempool"], pool["usage"])
        self.log.info("arrivals refused for a pool of frozen bodies: %d", refused)
        assert_greater_than(refused, 0)
        pool = node0.getmempoolinfo()
        assert_greater_than_or_equal(pool["maxmempool"], pool["usage"])
        time.sleep(5)
        self.log_state("eviction")
        host = self.info(node0)["host"]
        self.log.info("mempool=%d shadow=%d untracked=%d",
                      node0.getmempoolinfo()["size"], host["shadow_size"],
                      host["shadow_untracked"])
        self.assert_shadow_is_mempool(self.mesh())
        self.assert_tokens_settled()

        self.log.info("Frozen members stay in the pool, and a block follows")
        before = self.info(node0)["template"]
        block = self.generate(node0, 1, sync_fun=self.no_op)[0]
        after = self.info(node0)["template"]
        self.log.info("Template counters %s -> %s, block held %d", before, after,
                      len(node0.getblock(block)["tx"]) - 1)
        self.wait_until(lambda: all(
            n.getbestblockhash() == block for n in self.mesh()), timeout=120)


if __name__ == "__main__":
    SnowstormScenariosTest().main()
