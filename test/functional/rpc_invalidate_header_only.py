# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""invalidateblock and reconsiderblock on headers whose blocks the node lacks.

A node may know a header long before it has the block, or without ever
getting it. Marking such a header invalid, clearing the mark again, and then
processing headers that build on it must leave the block index consistent.
"""

from test_framework.blocktools import create_block
from test_framework.messages import CBlockHeader
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class InvalidateHeaderOnlyTest(BitcoinTestFramework):
    num_nodes = 1
    setup_clean_chain = True

    def header_chain(self, prev_hash, prev_height, prev_time, length):
        """Solved headers that build on a block, without publishing them."""
        headers = []
        for i in range(length):
            block = create_block(
                int(prev_hash, 16),
                ntime=prev_time + 1 + i,
                tmpl={"height": prev_height + 1 + i},
            )
            block.solve()
            headers.append(block)
            prev_hash = block.hash_hex
        return headers

    def submit(self, block):
        self.nodes[0].submitheader(hexdata=CBlockHeader(block).serialize().hex())

    def status(self, blockhash):
        for tip in self.nodes[0].getchaintips():
            if tip["hash"] == blockhash:
                return tip["status"]
        return None

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 5)
        tip = node.getbestblockhash()
        height = node.getblockcount()
        ntime = node.getblockheader(tip)["time"]

        def fresh(length):
            nonlocal ntime
            # A different time gives a different chain each call.
            ntime += 100
            return self.header_chain(tip, height, ntime, length)

        self.log.info("Invalidate a header, then submit it and a child again")
        a, a_child = fresh(2)
        self.submit(a)
        assert_equal(self.status(a.hash_hex), "headers-only")
        node.invalidateblock(a.hash_hex)
        assert_equal(self.status(a.hash_hex), "invalid")
        # The header is known and invalid.
        assert_raises_rpc_error(-25, "duplicate", self.submit, a)
        assert_raises_rpc_error(-25, "bad-prevblk", self.submit, a_child)
        assert_equal(self.status(a.hash_hex), "invalid")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Invalidate, reconsider, then submit it and a child again")
        b, b_child, b_grandchild = fresh(3)
        self.submit(b)
        node.invalidateblock(b.hash_hex)
        assert_equal(self.status(b.hash_hex), "invalid")
        node.reconsiderblock(b.hash_hex)
        assert_equal(self.status(b.hash_hex), "headers-only")
        self.submit(b)
        self.submit(b_child)
        self.submit(b_grandchild)
        assert_equal(self.status(b.hash_hex), None)
        assert_equal(self.status(b_grandchild.hash_hex), "headers-only")
        # And once more around, now with descendants.
        node.invalidateblock(b.hash_hex)
        assert_equal(self.status(b_grandchild.hash_hex), "invalid")
        node.reconsiderblock(b.hash_hex)
        assert_equal(self.status(b_grandchild.hash_hex), "headers-only")
        (b_great,) = self.header_chain(
            b_grandchild.hash_hex, height + 3, b_grandchild.nTime, 1
        )
        self.submit(b_great)
        assert_equal(self.status(b_great.hash_hex), "headers-only")

        self.log.info("Invalidate a header that has header-only descendants")
        c = fresh(4)
        for header in c:
            self.submit(header)
        assert_equal(self.status(c[-1].hash_hex), "headers-only")
        node.invalidateblock(c[1].hash_hex)
        assert_equal(self.status(c[-1].hash_hex), "invalid")
        (c_more,) = self.header_chain(c[-1].hash_hex, height + 4, c[-1].nTime, 1)
        assert_raises_rpc_error(-25, "bad-prevblk", self.submit, c_more)
        # Reconsidering a descendant clears the mark on its ancestors too.
        node.reconsiderblock(c[-1].hash_hex)
        assert_equal(self.status(c[-1].hash_hex), "headers-only")
        self.submit(c_more)
        assert_equal(self.status(c_more.hash_hex), "headers-only")

        self.log.info("The node is still on its chain and still mines")
        assert_equal(node.getbestblockhash(), tip)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), height + 1)
        self.restart_node(0)
        assert_equal(node.getblockcount(), height + 1)


if __name__ == "__main__":
    InvalidateHeaderOnlyTest().main()
