#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A notfound for a block is an ordinary miss, and block sizes are 64-bit.

A notfound for a requested block is a miss: the request stays in flight from
that peer until the block download timeout, which disconnects the peer as a
staller, so a peer cannot hold its slot by answering every getdata with
notfound.

A block message is framed by a 64-bit length, so a block whose header commits
to far more than 4 GiB is asked for like any other.
"""

import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    MSG_BLOCK,
    MSG_TYPE_MASK,
    CBlockHeader,
    CInv,
    msg_block,
    msg_headers,
    msg_notfound,
)
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework

# A declared block size far above what a 32-bit length could frame.
WIDE = 2**62


class NotFoundPeer(P2PDataStore):
    """Answers every block getdata with notfound."""

    def on_getdata(self, message):
        for inv in message.inv:
            self.getdata_requests.append(inv.hash)
        self.send_without_ping(
            msg_notfound(
                vec=[
                    CInv(inv.type, inv.hash)
                    for inv in message.inv
                    if (inv.type & MSG_TYPE_MASK) == MSG_BLOCK
                ]
            )
        )

    def on_getheaders(self, message):
        pass


class ServingPeer(P2PDataStore):
    def on_getheaders(self, message):
        pass


class BlockNotFoundTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # Lets a header declare 2^62 bytes: the limit is at least that.
        self.extra_args = [
            [f"-regtestblocksizefloor={WIDE}", "-regtestblocksizewindow=1"]
        ]

    def make_block(self, prev_hash, height, block_time, size=None, txlist=None):
        block = create_block(
            int(prev_hash, 16), create_coinbase(height), block_time, txlist=txlist
        )
        if size is not None:
            # Only the header is sent: its committed size is what counts.
            block.nSize = size
        block.solve()
        return block

    def run_test(self):
        node = self.nodes[0]
        self.mocktime = int(time.time())
        node.setmocktime(self.mocktime)
        tip = node.getbestblockhash()
        block_time = node.getblock(tip)["time"] + 1
        first = self.make_block(tip, 1, block_time)
        second = self.make_block(first.hash_hex, 2, block_time + 1)

        self.log.info("A notfound for a frameable block is a miss")
        missing = node.add_outbound_p2p_connection(
            NotFoundPeer(), p2p_idx=0, connection_type="outbound-full-relay"
        )
        missing.send_without_ping(msg_headers([CBlockHeader(first)]))
        self.wait_until(lambda: first.hash_int in missing.getdata_requests)
        missing.sync_with_ping()

        serving = node.add_outbound_p2p_connection(
            ServingPeer(), p2p_idx=1, connection_type="outbound-full-relay"
        )
        serving.block_store[first.hash_int] = first
        serving.block_store[second.hash_int] = second
        serving.send_without_ping(
            msg_headers([CBlockHeader(first), CBlockHeader(second)])
        )
        serving.sync_with_ping()
        # The block stays in flight from the first peer: nobody else is asked.
        time.sleep(2)
        missing.sync_with_ping()
        serving.sync_with_ping()
        assert first.hash_int not in serving.getdata_requests

        self.log.info("Past the download timeout the peer is a staller")
        self.mocktime += 15 * 60
        node.setmocktime(self.mocktime)
        missing.wait_for_disconnect()
        self.wait_until(lambda: first.hash_int in serving.getdata_requests)
        serving.send_without_ping(msg_block(first))
        self.wait_until(lambda: node.getblockcount() >= 1)
        self.wait_until(lambda: second.hash_int in serving.getdata_requests)
        serving.send_without_ping(msg_block(second))
        self.wait_until(lambda: node.getbestblockhash() == second.hash_hex)

        self.log.info("A block of far more than 4 GiB is asked for")
        wide = self.make_block(second.hash_hex, 3, block_time + 2, size=WIDE)
        serving.send_without_ping(msg_headers([CBlockHeader(wide)]))
        self.wait_until(lambda: wide.hash_int in serving.getdata_requests)


if __name__ == "__main__":
    BlockNotFoundTest().main()
