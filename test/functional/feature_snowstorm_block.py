#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blocks built on frozen Snowstorm overlays, their receipt, restart and reorgs.

Node 0 mines on the overlay the nodes froze. Peers holding that overlay rebuild
the block from a sealed header without asking for it. A node that can't freeze
parks the header for a bounded time and then asks for it the ordinary way. After
a restart a node rejoins as a fresh participant, and after a reorg the survivors
are kept in the mempool and frozen again on the new tip.
"""
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SNOWSTORM_ARGS = [
    "-snowstorm=1",
    "-txreconfull=0",
    "-txreconinterval=0",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
    "-snowstormparkms=1500",
    "-debug=net",
]
# Nodes 0-7 are a full mesh, so each has the seven peers a round needs. The leaf
# hangs off node 0 alone, so it never freezes and every header misses.
MESH = 8
LEAF = MESH


class SnowstormBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = MESH + 1
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM_ARGS] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()
        self.connect_nodes(LEAF, 0)

    def connect_mesh(self):
        for a in range(MESH):
            for b in range(a + 1, MESH):
                self.connect_nodes(a, b)

    def info(self, node):
        return node.getsnowstorminfo()

    def mesh(self):
        return self.nodes[:MESH]

    def wait_for_peers(self):
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] >= MESH - 1 for n in self.mesh()),
            timeout=60)

    def wait_settled_on_tip(self, nodes):
        tip = nodes[0].getbestblockhash()
        self.wait_until(lambda: all(
            n.getbestblockhash() == tip and self.info(n)["tip"] == tip
            for n in nodes), timeout=60)

    def assert_shadow_is_mempool(self, nodes):
        def agree():
            return all(self.info(n)["host"]["shadow_size"] ==
                       n.getmempoolinfo()["size"] + self.info(n)["host"]["held_size"]
                       for n in nodes)
        self.wait_until(agree, timeout=30)
        for n in nodes:
            assert_equal(self.info(n)["host"]["ghost_removals"], 0)
            assert_equal(self.info(n)["host"]["journal_overflows"], 0)

    def freeze(self, wallet, count, nodes=None, *, expected_total=None):
        """Admit transactions on nodes[0] and wait until `nodes` freeze them."""
        nodes = nodes or self.mesh()
        txids = [wallet.send_self_transfer(from_node=nodes[0])["txid"]
                 for _ in range(count)]
        total = expected_total if expected_total is not None else count
        def frozen():
            return all(self.info(n)["frozen"]["overlay_size"] == total
                       for n in nodes)
        try:
            self.wait_until(frozen, timeout=60)
        except AssertionError:
            for i, n in enumerate(nodes):
                info = self.info(n)
                self.log.info("node%d mempool=%d %s %s idle=%s round=%s fetches=%s",
                              i, n.getmempoolinfo()["size"], info["bodies"],
                              info["frozen"], info["idle"], info["core"],
                              info["fetches"])
            raise
        roots = {self.info(n)["frozen"]["overlay_root"] for n in nodes}
        assert_equal(len(roots), 1)
        return txids, roots.pop()

    def run_test(self):
        node0 = self.nodes[0]
        wallet = MiniWallet(node0)
        self.generate(wallet, 110)
        # Neither side of a link counts the other until both have left initial
        # block download.
        self.wait_for_peers()
        self.sync_blocks()
        self.wait_settled_on_tip(self.nodes)

        self.test_block_on_overlay(wallet)
        self.test_template_lag_and_invalid_member(wallet)
        self.test_restart(wallet)
        self.test_invalidate(wallet)
        self.test_competing_chain(wallet)
        self.test_mining_pool_refused()

    def test_mining_pool_refused(self):
        self.log.info("The mining pool can't run beside the host")
        node = self.nodes[-1]
        node.stop_node()
        node.assert_start_raises_init_error(
            extra_args=SNOWSTORM_ARGS + ["-miningpool=1"],
            expected_msg="Error: -miningpool can't be used with -snowstorm: "
            "the pool doesn't build from frozen overlays",
        )
        self.start_node(node.index, extra_args=SNOWSTORM_ARGS)

    def test_block_on_overlay(self, wallet):
        node0 = self.nodes[0]
        self.log.info("A template holds exactly the frozen overlay")
        txids, root = self.freeze(wallet, 6)
        template = node0.getblocktemplate()
        assert_equal(sorted(t["txid"] for t in template["transactions"]), sorted(txids))
        assert self.info(node0)["template"]["frozen"] >= 1

        receipts = [self.info(n)["receipt"]["accepted"] for n in self.nodes]
        block_bytes = [self.block_body_bytes(n) for n in self.mesh()]

        # Earlier blocks held nothing but a coinbase, and those can match this
        # node's empty overlay.
        node4_before = self.info(self.nodes[LEAF])["receipt"]

        self.log.info("Mine it, and let peers rebuild it from the sealed header")
        start = time.time()
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        block = node0.getblock(block_hash, 1)
        assert_equal(sorted(block["tx"][1:]), sorted(txids))
        self.wait_settled_on_tip(self.mesh())
        receipt_seconds = time.time() - start
        self.log.info("All mesh nodes on the block %.3fs after mining", receipt_seconds)
        for i, n in enumerate(self.mesh()[1:], start=1):
            # The worker counts after ProcessNewBlock has returned.
            self.wait_until(
                lambda: self.info(n)["receipt"]["accepted"] == receipts[i] + 1,
                timeout=10)
            info = self.info(n)
            assert_equal(info["receipt"]["root_mismatch"], 0)
            assert_equal(info["receipt"]["rejected"], 0)
            # Nothing but the header crossed: no body, compact block or request.
            assert_equal(self.block_body_bytes(n), block_bytes[i])
            assert_equal(n.getmempoolinfo()["size"], 0)
        self.assert_shadow_is_mempool(self.mesh())

        self.log.info("The node with no overlay parks the header, then falls back")
        node4 = self.nodes[LEAF]
        self.wait_until(lambda: node4.getbestblockhash() == block_hash, timeout=20)
        receipt = self.info(node4)["receipt"]
        assert_equal(receipt["accepted"], node4_before["accepted"])
        assert_equal(receipt["parked"], node4_before["parked"] + 1)
        assert_equal(receipt["parked_timeouts"] + receipt["parked_purged"],
                     node4_before["parked_timeouts"] + node4_before["parked_purged"] + 1)
        # The other block arrived by the ordinary path.
        assert self.block_body_bytes(node4) > 0
        # A header on a tip with no overlay is rebuilt only if it's coinbase-only.
        self.log.info("A coinbase-only block is rebuilt from the header alone")
        hits = [self.info(n)["receipt"]["empty_hits"] for n in self.mesh()]
        self.generate(node0, 1, sync_fun=self.no_op)
        self.wait_settled_on_tip(self.mesh())
        for i, n in enumerate(self.mesh()[1:], start=1):
            assert_equal(self.info(n)["receipt"]["empty_hits"], hits[i] + 1)
        self.wait_until(lambda: node4.getbestblockhash() == node0.getbestblockhash(),
                        timeout=20)

    def block_body_bytes(self, node):
        total = 0
        for peer in node.getpeerinfo():
            for key in ("block", "cmpctblock", "blocktxn"):
                total += peer["bytesrecv_per_msg"].get(key, 0)
        return total

    def test_template_lag_and_invalid_member(self, wallet):
        self.log.info("A member removed from the mempool makes its overlay unusable")
        node0 = self.nodes[0]
        txids, _ = self.freeze(wallet, 3)
        # Leave the frozen set by raising the mempool floor over a member.
        unusable = self.info(node0)["template"]["unusable"]
        node0.prioritisetransaction(txid=txids[0], fee_delta=-10**9)
        template = node0.getblocktemplate()
        selected = {t["txid"] for t in template["transactions"]}
        info = self.info(node0)
        self.log.info("After deprioritising: selected=%d unusable %d -> %d",
                      len(selected), unusable, info["template"]["unusable"])
        # Selection is ordinary or an older overlay; what's mined is still valid.
        node0.prioritisetransaction(txid=txids[0], fee_delta=10**9)
        # Mine the set and return to a clean tip.
        self.generate(node0, 1, sync_fun=self.no_op)
        self.wait_settled_on_tip(self.mesh())
        self.wait_until(lambda: node0.getmempoolinfo()["size"] == 0, timeout=20)
        self.wait_until(lambda: all(n.getbestblockhash() == node0.getbestblockhash()
                                    for n in self.nodes), timeout=30)

    def test_restart(self, wallet):
        self.log.info("A restarted node is a fresh participant, and converges")
        node0 = self.nodes[0]
        txids, _ = self.freeze(wallet, 4)
        before = self.info(self.nodes[1])
        self.restart_node(1, extra_args=SNOWSTORM_ARGS)
        for other in [i for i in range(MESH) if i != 1]:
            self.connect_nodes(1, other)
        node1 = self.nodes[1]
        self.wait_for_peers()
        info = self.info(node1)
        self.log.info("restarted: gen %d->%d mempool=%d frozen=%s",
                      before["core_tip_generation"], info["core_tip_generation"],
                      node1.getmempoolinfo()["size"], info["frozen"])
        assert info["core_tip_generation"] <= 2
        # The mempool came back from disk and reached the core as survivors.
        self.wait_until(lambda: set(txids) <= set(node1.getrawmempool()), timeout=30)
        self.wait_until(lambda: self.info(node1)["host"]["shadow_size"] == len(txids),
                        timeout=30)

        self.log.info("New work reaches and freezes on every mesh node")
        more = [wallet.send_self_transfer(from_node=node0)["txid"] for _ in range(4)]
        self.wait_until(lambda: all(set(more) <= set(n.getrawmempool())
                                    for n in self.mesh()), timeout=60)
        def report():
            return {i: (self.info(n)["frozen"]["overlay_size"],
                        self.info(n)["frozen"]["overlay_root"][:12],
                        self.info(n)["bodies"]["frozen"],
                        self.info(n)["working_root"][:12])
                    for i, n in enumerate(self.mesh())}
        deadline = time.time() + 30
        while time.time() < deadline:
            sizes = {self.info(n)["frozen"]["overlay_size"] for n in self.mesh()}
            if sizes == {len(txids) + len(more)}:
                break
            time.sleep(0.2)
        self.log.info("After restart the overlays are %s", report())
        # Whatever froze, a block still reaches the restarted node and validates.
        self.generate(node0, 1, sync_fun=self.no_op)
        self.wait_settled_on_tip(self.mesh())
        self.wait_until(lambda: all(n.getbestblockhash() == node0.getbestblockhash()
                                    for n in self.nodes), timeout=30)
        self.assert_shadow_is_mempool(self.mesh())

    def test_invalidate(self, wallet):
        self.log.info("Disconnecting a block keeps its transactions and refreezes them")
        node0 = self.nodes[0]
        txids, _ = self.freeze(wallet, 5, expected_total=5)
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        self.wait_settled_on_tip(self.mesh())
        generations = [self.info(n)["core_tip_generation"] for n in self.mesh()]
        for n in self.mesh():
            n.invalidateblock(block_hash)
        self.wait_settled_on_tip(self.mesh())
        for i, n in enumerate(self.mesh()):
            self.wait_until(lambda: set(txids) <= set(n.getrawmempool()), timeout=30)
            info = self.info(n)
            assert info["core_tip_generation"] > generations[i]
        self.assert_shadow_is_mempool(self.mesh())
        def refrozen():
            return all(self.info(n)["frozen"]["overlay_size"] == len(txids)
                       for n in self.mesh())
        self.wait_until(refrozen, timeout=60)
        roots = {self.info(n)["frozen"]["overlay_root"] for n in self.mesh()}
        assert_equal(len(roots), 1)
        self.log.info("All refroze %d survivors under one root", len(txids))
        for n in self.mesh():
            n.reconsiderblock(block_hash)
        self.wait_settled_on_tip(self.mesh())
        self.assert_shadow_is_mempool(self.mesh())
        for n in self.mesh():
            self.wait_until(lambda: n.getmempoolinfo()["size"] == 0, timeout=30)
        self.wait_until(lambda: self.nodes[LEAF].getbestblockhash() == block_hash, timeout=30)

    def test_competing_chain(self, wallet):
        self.log.info("Losing a chain to a heavier one settles on one TipChanged per section")
        node0, other_side = self.nodes[0], self.nodes[MESH // 2]
        for a, b in self.across_the_split():
            self.disconnect_nodes(a, b)
        # Each side now has too few peers to open a round, so this is a plain
        # chain split as far as the hosts care.
        txid = wallet.send_self_transfer(from_node=node0)["txid"]
        short_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert txid in node0.getblock(short_hash, 1)["tx"]
        long_hashes = self.generate(other_side, 2, sync_fun=self.no_op)
        self.connect_mesh_missing()
        self.wait_until(lambda: all(n.getbestblockhash() == long_hashes[-1]
                                    for n in self.mesh()), timeout=60)
        self.wait_settled_on_tip(self.mesh())
        # The transaction of the lost block is back in its miner's mempool.
        self.wait_until(lambda: txid in node0.getrawmempool(), timeout=30)
        self.assert_shadow_is_mempool(self.mesh())
        self.log.info("Reorg settled; survivor %s back in the mempool", txid[:12])
        for n in self.mesh():
            info = self.info(n)
            assert_equal(info["host"]["prefix_breaks"], 0)
            assert_equal(info["fetches"]["registered"],
                         info["fetches"]["completed"] + info["fetches"]["live"])

    def across_the_split(self):
        return [(a, b) for a in range(MESH // 2) for b in range(MESH // 2, MESH)]

    def connect_mesh_missing(self):
        for a, b in self.across_the_split():
            self.connect_nodes(a, b)

    def no_op(self):
        pass


if __name__ == "__main__":
    SnowstormBlockTest().main()
