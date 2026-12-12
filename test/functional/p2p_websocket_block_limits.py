#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Requested large blocks traverse WebSocket; unsolicited messages keep 2 MiB.

Large-block transfer design 6.3 and 8: no message's bound follows a block size
or a node setting. A reply to a request may be large; anything else is
bounded by MAX_PROTOCOL_MESSAGE_LENGTH.
"""

from abc_p2p_fullblocktest import FullBlockTest, PreviousSpendableOutput
from test_framework.messages import MAX_PROTOCOL_MESSAGE_LENGTH
from test_framework.p2p import (
    MESSAGE_HEADER_SIZE,
    NetworkThread,
    P2PDataStore,
    P2PInterface,
)
from test_framework.util import assert_equal


class WebSocketBlockLimitsTest(FullBlockTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 2
        # Both nodes take the 100 MB block as valid (the floor of the block
        # size limit is raised for the test). What a node builds itself
        # (-blockmaxsize) is not a transport rule.
        floor = f"-regtestblocksizefloor={self.excessive_block_size + 1}"
        self.extra_args = [[floor], [floor, "-blockmaxsize=2000000"]]

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        node, default_node = self.nodes
        peer = node.add_p2p_connection(P2PDataStore())
        self.genesis_hash = int(node.getbestblockhash(), 16)
        self.block_heights[self.genesis_hash] = 0
        # A block of this size owes about twice one block's subsidy in fees,
        # so it spends three coinbases, and all three must have matured.
        maturity = [self.next_block(i) for i in range(102)]
        peer.send_blocks_and_test(maturity, node, timeout=120)
        self.log.info("A requested 100 MB block is accepted over WebSocket")
        coins = [PreviousSpendableOutput(block.vtx[0], 0) for block in maturity[:3]]
        block = self.next_block(
            "requested-100mb",
            spend=coins[0],
            block_size=100000000,
            fee_coins=coins[1:],
        )
        assert_equal(len(block.serialize()), 100000000)
        peer.send_blocks_and_test([block], node, timeout=180)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.getblock(block.hash_hex)["size"], 100000000)

        self.log.info(
            "A node that requested nothing rejects a frame header above the "
            "unsolicited bound before its body"
        )
        small_peer = default_node.add_p2p_connection(P2PInterface())
        limit = MAX_PROTOCOL_MESSAGE_LENGTH + MESSAGE_HEADER_SIZE
        header = b"\x82\xff" + (limit + 1).to_bytes(8, "big") + b"\x00" * 4
        with default_node.assert_debug_log(["WebSocket peer error: message too large"]):
            NetworkThread.network_event_loop.call_soon_threadsafe(
                lambda: small_peer._transport.write(header)
            )
            small_peer.wait_for_disconnect()

        self.log.info("An unsolicited message above 2 MiB disconnects the peer")
        invalid_peer = default_node.add_p2p_connection(P2PInterface())

        class OversizedTx:
            msgtype = b"tx"

            def serialize(self):
                return b"\x00" * (2 * 1024 * 1024 + 1)

        with default_node.assert_debug_log(["Header error: Size too large"]):
            invalid_peer.send_without_ping(OversizedTx())
            invalid_peer.wait_for_disconnect()


if __name__ == "__main__":
    WebSocketBlockLimitsTest().main()
