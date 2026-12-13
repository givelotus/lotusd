#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block holds the frozen overlay one behind the newest.

Eight nodes in a full mesh, each with its full sample of seven, freeze on
every tip: no part of the network freezes without the rest. All freeze batch
A, then batch B. Node 0 mines at once: the block holds exactly A, and every
other node, which froze B too, rebuilds it from its sealed header without
asking for it, and keeps B. B, frozen alone on the new tip, makes the next
block, which every node rebuilds from its newest overlay.
"""

from test_framework.metrics import m, scrape
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SIZE = 7
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    f"-snowstormsamplesize={SIZE}",
    "-metrics",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
]


class SnowstormTemplateLagTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = SIZE + 1
        self.setup_clean_chain = True
        self.extra_args = [ARGS] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

    def overlay_size(self, node):
        return self.info(node)["frozen"]["overlay_size"]

    def sealed(self, node, outcome):
        return scrape(node).total(m("sealed_headers_total"), outcome=outcome)

    def getdata_sent(self, node):
        return sum(p["bytessent_per_msg"].get("getdata", 0) for p in node.getpeerinfo())

    def rebuilt_by_the_others(self, block_hash, before, getdata_before):
        """Every node but node 0 rebuilds `block_hash` and asks for nothing"""
        others = self.nodes[1:]
        self.wait_until(lambda: all(n.getbestblockhash() == block_hash for n in others))
        for i, node in enumerate(others, start=1):
            self.wait_until(lambda: self.sealed(node, "rebuilt") == before[i][0] + 1)
            assert_equal(self.sealed(node, "fallback"), before[i][1])
            assert_equal(self.getdata_sent(node), getdata_before[i])

    def counts(self):
        return ({i: (self.sealed(n, "rebuilt"), self.sealed(n, "fallback"))
                 for i, n in enumerate(self.nodes)},
                {i: self.getdata_sent(n) for i, n in enumerate(self.nodes)})

    def run_test(self):
        node0 = self.nodes[0]
        wallet = MiniWallet(node0)
        self.generate(wallet, 110)
        self.turn_snowstorm_on(count=SIZE)
        # With its full sample a node freezes whatever the network-size estimate.
        assert all(self.info(n)["host"]["rounds_may_open"] for n in self.nodes)

        self.log.info("Every node freezes batch A, then batch B")
        batch_a = {wallet.send_self_transfer(from_node=node0)["txid"] for _ in range(3)}
        self.wait_until(lambda: all(self.overlay_size(n) == len(batch_a) for n in self.nodes))
        # One transaction, so that B is one batch: A may have frozen as more.
        batch_b = {wallet.send_self_transfer(from_node=node0)["txid"]}
        total = len(batch_a) + len(batch_b)
        self.wait_until(lambda: all(self.overlay_size(n) == total for n in self.nodes))

        self.log.info("The template, and the block mined at once, hold exactly A")
        template = node0.getblocktemplate()
        assert_equal({t["txid"] for t in template["transactions"]}, batch_a)
        before, getdata_before = self.counts()
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert_equal(set(node0.getblock(block_hash)["tx"][1:]), batch_a)

        self.log.info("Every other node, which froze B as well, rebuilds it and keeps B")
        self.rebuilt_by_the_others(block_hash, before, getdata_before)
        for node in self.nodes:
            assert_equal(set(node.getrawmempool()), batch_b)

        self.log.info("B, frozen alone on the new tip, makes the next block")
        assert all(self.info(n)["host"]["rounds_may_open"] for n in self.nodes)
        self.wait_until(lambda: all(self.overlay_size(n) == len(batch_b) for n in self.nodes))
        before, getdata_before = self.counts()
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert_equal(set(node0.getblock(block_hash)["tx"][1:]), batch_b)
        self.rebuilt_by_the_others(block_hash, before, getdata_before)
        for node in self.nodes:
            assert_equal(node.getmempoolinfo()["size"], 0)


if __name__ == "__main__":
    SnowstormTemplateLagTest(__file__).main()
