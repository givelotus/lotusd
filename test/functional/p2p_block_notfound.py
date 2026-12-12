#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No block is requested that no peer can send; any other notfound is a miss.

A block message is framed by a 64-bit length, so only a block whose header
commits to more than MAX_SOLICITED_PAYLOAD_LENGTH (within a message header of
2^64 bytes) cannot be sent by any peer (an honest peer answers a request for
it with notfound). The node never asks for one: that is decided from the
header alone, with no per-peer state. No machine can hold such a block; the
rule is there so that the arithmetic has no case left over.

A notfound for any other block is an ordinary miss: the request stays in
flight from that peer until the block download timeout, which disconnects
the peer as a staller, so a peer cannot hold its slot by answering every
getdata with notfound.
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
from test_framework.util import assert_equal

# The 64-bit message length less the 28-byte message header.
MAX_SOLICITED_PAYLOAD_LENGTH = 2**64 - 1 - 28
# Four times this saturates the block size limit at 2^64 - 1.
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
        # The headers here declare sizes up to 2^64 - 1. The limit is four
        # times the previous block's declared size (a window of one block),
        # at least 2^62: a header declaring 2^62 makes any size valid for
        # the header after it.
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

        self.log.info("A block no frame can carry is never requested")
        # A header of 2^62 bytes: far above 4 GiB, framed, and asked for.
        wide = self.make_block(second.hash_hex, 3, block_time + 2, size=WIDE)
        unframeable = self.make_block(
            wide.hash_hex, 4, block_time + 3, size=MAX_SOLICITED_PAYLOAD_LENGTH + 1
        )
        # Its child, of the largest frameable size, is still asked for.
        framed = self.make_block(
            unframeable.hash_hex, 5, block_time + 4, size=MAX_SOLICITED_PAYLOAD_LENGTH
        )
        serving.send_without_ping(
            msg_headers(
                [CBlockHeader(wide), CBlockHeader(unframeable), CBlockHeader(framed)]
            )
        )
        self.wait_until(lambda: framed.hash_int in serving.getdata_requests)
        serving.sync_with_ping()
        assert_equal(
            node.getblockheader(unframeable.hash_hex)["hash"], unframeable.hash_hex
        )
        assert wide.hash_int in serving.getdata_requests
        assert unframeable.hash_int not in serving.getdata_requests


if __name__ == "__main__":
    BlockNotFoundTest().main()
