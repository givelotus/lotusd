#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No block is requested that no peer can send; any other notfound is a miss.

A block message is framed by a u32 length, so a block whose header commits
to more than MAX_SOLICITED_PAYLOAD_LENGTH cannot be sent by any peer (an
honest peer answers a request for it with notfound). The node never asks for
one: that is decided from the header alone, with no per-peer state.

The same holds when such a block is announced as a compact block: neither
its missing transactions nor its body are asked for.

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
    COutPoint,
    CBlockHeader,
    CInv,
    CTransaction,
    CTxIn,
    CTxOut,
    HeaderAndShortIDs,
    msg_block,
    msg_cmpctblock,
    msg_headers,
    msg_notfound,
)
from test_framework.script import OP_TRUE, CScript
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# The u32 message length less the 24-byte message header.
MAX_SOLICITED_PAYLOAD_LENGTH = 0xFFFFFFFF - 24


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
        # The headers here declare sizes around 4 GiB. The block size limit
        # of a real chain reaches that only after weeks of large blocks, so
        # the test chain starts with a floor above it.
        self.extra_args = [["-regtestblocksizefloor=8589934592"]]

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
        unframeable = self.make_block(
            second.hash_hex, 3, block_time + 2, size=MAX_SOLICITED_PAYLOAD_LENGTH + 1
        )
        # Its child, of the largest frameable size, is still asked for.
        framed = self.make_block(
            unframeable.hash_hex, 4, block_time + 3, size=MAX_SOLICITED_PAYLOAD_LENGTH
        )
        serving.send_without_ping(
            msg_headers([CBlockHeader(unframeable), CBlockHeader(framed)])
        )
        self.wait_until(lambda: framed.hash_int in serving.getdata_requests)
        serving.sync_with_ping()
        assert_equal(
            node.getblockheader(unframeable.hash_hex)["hash"], unframeable.hash_hex
        )
        assert unframeable.hash_int not in serving.getdata_requests

        self.log.info("Nor when it is announced as a compact block")
        # Near the tip, so that a frameable block would be fetched at once.
        tip = self.generate(node, 1)[0]
        tip_time = node.getblock(tip)["time"]
        # A transaction the node does not have, so only blocktxn (or the
        # block) could complete it.
        unknown = CTransaction()
        unknown.vin = [CTxIn(COutPoint(0x1234, 0))]
        unknown.vout = [CTxOut(1000, CScript([OP_TRUE]))]
        compact = self.make_block(
            tip,
            node.getblockcount() + 1,
            tip_time + 1,
            size=MAX_SOLICITED_PAYLOAD_LENGTH + 1,
            txlist=[unknown],
        )
        cmpct = HeaderAndShortIDs()
        cmpct.initialize_from_block(compact)
        serving.send_and_ping(msg_cmpctblock(cmpct.to_p2p()))
        assert_equal(
            node.getblockheader(compact.hash_hex)["hash"], compact.hash_hex
        )
        assert "getblocktxn" not in serving.last_message
        assert compact.hash_int not in serving.getdata_requests
        assert_equal(node.getbestblockhash(), tip)


if __name__ == "__main__":
    BlockNotFoundTest().main()
