#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Inbound peers cannot take every download slot of an announced block.

A block announced by a sealed header that the node cannot rebuild is requested
from the announcing peer, from at most three peers at once. Inbound peers are
cheap to create, so the last of those slots is kept for an outbound peer:
otherwise three inbound peers that announce a block and never deliver it would
hold it back until their requests time out.

- two inbound peers that announce the block are each asked for it;
- a third inbound peer is not;
- an outbound peer that announces it next is asked at once, and its block
  becomes the tip while the inbound requests are still outstanding;
- with the block in flight from an outbound peer, nothing is held back: a
  third inbound announcer is asked too.
"""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, msg_block
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class msg_sealedheader:
    msgtype = b"sealedheader"

    def __init__(self, block):
        self.block = block

    def serialize(self):
        return CBlockHeader(self.block).serialize() + self.block.vtx[0].serialize()


class Announcer(P2PInterface):
    """Records which blocks it is asked for and delivers none of them."""

    def __init__(self):
        super().__init__()
        self.asked = set()

    def on_getdata(self, message):
        for inv in message.inv:
            self.asked.add(inv.hash)


class SealedHeaderSlotsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def next_block(self):
        """A block the node cannot rebuild: it holds a transaction the node
        has never seen."""
        node = self.nodes[0]
        tip = node.getblock(node.getbestblockhash())
        tx = self.wallet.create_self_transfer()["tx"]
        block = create_block(
            int(tip["hash"], 16),
            create_coinbase(tip["height"] + 1),
            tip["time"] + 1,
            txlist=[tx],
        )
        block.solve()
        return block

    def announce(self, peer, block):
        peer.send_and_ping(msg_sealedheader(block))
        return block.hash_int in peer.asked

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 2)
        self.generate(node, 100)
        outbound_count = 0

        def add_outbound():
            nonlocal outbound_count
            peer = node.add_outbound_p2p_connection(
                Announcer(), p2p_idx=outbound_count
            )
            outbound_count += 1
            return peer

        self.log.info("Two of three inbound announcers are asked for the block")
        block = self.next_block()
        inbound = [node.add_p2p_connection(Announcer()) for _ in range(3)]
        assert self.announce(inbound[0], block)
        assert self.announce(inbound[1], block)
        assert not self.announce(inbound[2], block)

        self.log.info("An outbound announcer is asked at once and delivers")
        outbound = add_outbound()
        assert self.announce(outbound, block)
        assert node.getbestblockhash() != block.hash_hex
        outbound.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), block.hash_hex)
        # Nobody was asked for it a second time in the meantime.
        assert block.hash_int not in inbound[2].asked

        self.log.info("With an outbound request in flight no slot is held back")
        block = self.next_block()
        assert self.announce(outbound, block)
        assert self.announce(inbound[0], block)
        assert self.announce(inbound[1], block)
        # All three slots are taken now.
        assert not self.announce(inbound[2], block)
        assert not self.announce(add_outbound(), block)
        outbound.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), block.hash_hex)


if __name__ == "__main__":
    SealedHeaderSlotsTest().main()
