#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block holds the frozen overlay one behind the newest.

Three nodes in a full mesh freeze batch A. Node 2 then leaves, and nodes 0 and
1 freeze batch B, so nodes 0 and 1 hold B as the newest overlay and node 2
holds only A.
Node 0 mines at once: the block holds exactly A. Node 1, which froze B too,
and node 2, which never saw B, both rebuild the block from its sealed header
without asking for it.
"""

from test_framework.messages import CBlock, CBlockHeader, FromHex
from test_framework.metrics import m, scrape
from test_framework.p2p import P2PInterface
from test_framework.snowstorm import SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ARGS = [
    "-snowstorm=1",
    "-metrics",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
]


class msg_sealedheader:
    msgtype = b"sealedheader"

    def __init__(self, block):
        self.block = block

    def serialize(self):
        return CBlockHeader(self.block).serialize() + self.block.vtx[0].serialize()


class Announcer(P2PInterface):
    """Records the blocks it is asked for."""

    def __init__(self):
        super().__init__()
        self.asked = set()

    def on_getdata(self, message):
        for inv in message.inv:
            self.asked.add(inv.hash)


class SnowstormTemplateLagTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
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

    def run_test(self):
        node0, node1, node2 = self.nodes
        wallet = MiniWallet(node0)
        self.generate(wallet, 110)
        self.turn_snowstorm_on(count=2)

        self.log.info("All three nodes freeze batch A")
        batch_a = {wallet.send_self_transfer(from_node=node0)["txid"] for _ in range(3)}
        self.wait_until(lambda: all(self.overlay_size(n) == len(batch_a) for n in self.nodes))

        self.log.info("Node 2 leaves; nodes 0 and 1 freeze batch B")
        self.disconnect_between([2], [0, 1])
        # One transaction, so that B is one batch: A may have frozen as more.
        batch_b = {wallet.send_self_transfer(from_node=node0)["txid"]}
        total = len(batch_a) + len(batch_b)
        self.wait_until(lambda: all(self.overlay_size(n) == total for n in (node0, node1)))
        assert_equal(self.overlay_size(node2), len(batch_a))

        self.log.info("The template, and the block mined at once, hold exactly A")
        template = node0.getblocktemplate()
        assert_equal({t["txid"] for t in template["transactions"]}, batch_a)
        before = {i: (self.sealed(self.nodes[i], "rebuilt"),
                      self.sealed(self.nodes[i], "fallback")) for i in (1, 2)}
        getdata_before = self.getdata_sent(node1)
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert_equal(set(node0.getblock(block_hash)["tx"][1:]), batch_a)

        self.log.info("Node 1, which froze B as well, rebuilds it and asks for nothing")
        self.wait_until(lambda: node1.getbestblockhash() == block_hash)
        self.wait_until(lambda: self.sealed(node1, "rebuilt") == before[1][0] + 1)
        assert_equal(self.sealed(node1, "fallback"), before[1][1])
        assert_equal(self.getdata_sent(node1), getdata_before)
        assert_equal(set(node1.getrawmempool()), batch_b)

        self.log.info("Node 2, which never saw B, rebuilds it from A")
        block = FromHex(CBlock(), node0.getblock(block_hash, 0))
        announcer = node2.add_p2p_connection(Announcer())
        announcer.send_and_ping(msg_sealedheader(block))
        self.wait_until(lambda: node2.getbestblockhash() == block_hash)
        assert_equal(announcer.asked, set())
        self.wait_until(lambda: self.sealed(node2, "rebuilt") == before[2][0] + 1)
        assert_equal(self.sealed(node2, "fallback"), before[2][1])
        assert_equal(node2.getmempoolinfo()["size"], 0)


if __name__ == "__main__":
    SnowstormTemplateLagTest(__file__).main()
