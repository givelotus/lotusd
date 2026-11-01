#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node must keep following a peer whose sealed headers it could not use.

A block is announced once, by a sealed header, so a header the node drops or
cannot connect is not repeated. Whenever that happens the node must ask for
headers, or it stops following until the next block or a reconnect:

- a burst of blocks goes over the receiver's per-peer rate limit, more than once;
- a sealed header arrives whose parent the node has never seen.
"""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, msg_block, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class msg_sealedheader:
    msgtype = b"sealedheader"

    def __init__(self, block):
        self.block = block

    def serialize(self):
        return CBlockHeader(self.block).serialize() + self.block.vtx[0].serialize()


class SealedHeaderBurstTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def test_burst(self):
        self.log.info("Bursts over the rate limit, with no block after them")
        for _ in range(2):
            # Well over MAX_SYNC_MESSAGES_PER_WINDOW.
            hashes = self.generate(self.nodes[0], 200, sync_fun=self.no_op)
            self.sync_blocks(timeout=30)
            assert_equal(self.nodes[1].getbestblockhash(), hashes[-1])

    def test_unknown_parent(self):
        self.log.info("A sealed header whose parent is unknown asks for headers")
        node = self.nodes[1]
        peer = node.add_p2p_connection(P2PInterface())
        # Answer the initial getheaders, or a new one waits for its timeout.
        peer.wait_for_getheaders(timeout=10)
        peer.send_and_ping(msg_headers())
        tip = node.getblock(node.getbestblockhash())
        missing = create_block(
            int(tip["hash"], 16),
            create_coinbase(tip["height"] + 1),
            tip["time"] + 1,
        )
        missing.solve()
        announced = create_block(
            missing.sha256,
            create_coinbase(tip["height"] + 2),
            tip["time"] + 2,
        )
        announced.solve()

        peer.last_message.pop("getheaders", None)
        peer.send_and_ping(msg_sealedheader(announced))
        peer.wait_for_getheaders(timeout=10)

        self.log.info("Following resumes from the headers the peer then sends")
        peer.send_and_ping(msg_headers([CBlockHeader(missing), CBlockHeader(announced)]))
        peer.wait_until(lambda: "getdata" in peer.last_message, timeout=10)
        peer.send_without_ping(msg_block(missing))
        peer.send_and_ping(msg_block(announced))
        self.wait_until(lambda: node.getbestblockhash() == announced.hash)

    def run_test(self):
        self.test_burst()
        self.test_unknown_parent()


if __name__ == "__main__":
    SealedHeaderBurstTest().main()
