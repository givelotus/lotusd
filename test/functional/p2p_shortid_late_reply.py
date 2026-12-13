#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A short-id request answered late still delivers its transaction.

The node asks one announcer at a time for a transaction it learned by short
id (getshorttx). The short interval (2 s of node time) only decides when it
may ask another announcer:

1. A prompt answer enters the mempool.
2. With two announcers and the first silent, the second is asked once the
   short interval has passed, and not before; the first's answer, arriving
   after that, still enters the mempool.
3. With a single announcer, the request stays valid for the long interval
   (60 s, as for a getdata), so an answer after 3 s enters the mempool.

The request clock is mockable, so the test moves the node's clock.
"""

from test_framework.messages import (
    NODE_NETWORK,
    NODE_TXRELAY_SHORTIDS,
    TXRELAY_INVSHORT,
    msg_invshort,
    msg_sendinvshort,
    ser_compact_size,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.siphash import siphash256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CAPABLE = NODE_NETWORK | NODE_TXRELAY_SHORTIDS
LIVE_MEMPOOL = 1


class msg_shorttx:
    """Transactions answering a getshorttx: scope, context id, bodies."""

    msgtype = b"shorttx"

    def __init__(self, context_id, txs):
        self.context_id = context_id
        self.txs = txs

    def serialize(self):
        return (
            LIVE_MEMPOOL.to_bytes(1, "little")
            + ser_uint256(self.context_id)
            + ser_compact_size(len(self.txs))
            + b"".join(tx.serialize() for tx in self.txs)
        )

    def __repr__(self):
        return f"msg_shorttx(n={len(self.txs)})"


class Announcer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.offered = None
        self.requests = []

    def on_sendinvshort(self, message):
        self.offered = message.flags
        self.send_without_ping(msg_sendinvshort(flags=TXRELAY_INVSHORT))

    def on_getshorttx(self, message):
        self.requests.append(message)

    def asked_for(self, short_id):
        return [r for r in self.requests if short_id in r.short_ids]


class ShortIdLateReplyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.wallet.rescan_utxos()
        self.generate(node, 1)
        self.now = int(node.getblock(node.getbestblockhash())["time"]) + 10
        node.setmocktime(self.now)

        first = self.connect()
        self.log.info("Learn the relay epoch's short-id key from a request")
        self.epoch = int(node.getbestblockhash(), 16)
        first.send_and_ping(msg_invshort(self.epoch, [0x1234567890ABCDEF]))
        self.tick(1, first)
        self.wait_until(lambda: len(first.asked_for(0x1234567890ABCDEF)) == 1)
        req = first.asked_for(0x1234567890ABCDEF)[0]
        assert_equal(req.context_id, self.epoch)
        self.k0, self.k1 = req.salt_k0, req.salt_k1

        self.log.info("A prompt answer enters the mempool")
        tx = self.wallet.create_self_transfer()["tx"]
        self.announce(first, tx)
        first.send_and_ping(msg_shorttx(self.epoch, [tx]))
        assert tx.txid_hex in node.getrawmempool()

        self.log.info("Two announcers, the first silent: the second is asked")
        second = self.connect()
        tx = self.wallet.create_self_transfer()["tx"]
        sid = self.short_id(tx)
        for peer in (first, second):
            peer.send_and_ping(msg_invshort(self.epoch, [sid]))
        self.tick(1, first, second)
        self.wait_until(
            lambda: len(first.asked_for(sid)) + len(second.asked_for(sid)) == 1
        )
        asked, other = (first, second) if first.asked_for(sid) else (second, first)
        # Before the short interval has passed, nobody else is asked.
        self.tick(1, asked, other)
        assert_equal(other.asked_for(sid), [])
        # After it, the other announcer is.
        self.tick(2, asked, other)
        self.wait_until(lambda: len(other.asked_for(sid)) == 1)
        self.log.info("...and the first's late answer still enters the mempool")
        asked.send_and_ping(msg_shorttx(self.epoch, [tx]))
        assert tx.txid_hex in node.getrawmempool()

        self.log.info("A single announcer's answer after 3 s enters the mempool")
        tx = self.wallet.create_self_transfer()["tx"]
        self.announce(first, tx)
        self.tick(3, first)
        first.send_and_ping(msg_shorttx(self.epoch, [tx]))
        assert tx.txid_hex in node.getrawmempool()

        self.log.info("...and so does one after its request has expired")
        tx = self.wallet.create_self_transfer()["tx"]
        self.announce(first, tx)
        self.tick(60, first)
        first.send_and_ping(msg_shorttx(self.epoch, [tx]))
        assert tx.txid_hex in node.getrawmempool()

        self.log.info("Two announcers, both asked and expired: either's answer")
        tx = self.wallet.create_self_transfer()["tx"]
        sid = self.short_id(tx)
        for peer in (first, second):
            peer.send_and_ping(msg_invshort(self.epoch, [sid]))
        self.tick(1, first, second)
        self.wait_until(
            lambda: len(first.asked_for(sid)) + len(second.asked_for(sid)) == 1
        )
        self.tick(2, first, second)
        self.wait_until(
            lambda: len(first.asked_for(sid)) + len(second.asked_for(sid)) == 2
        )
        self.tick(60, first, second)
        first.send_and_ping(msg_shorttx(self.epoch, [tx]))
        assert tx.txid_hex in node.getrawmempool()

    def connect(self):
        peer = self.nodes[0].add_p2p_connection(Announcer(), services=CAPABLE)
        self.wait_until(lambda: peer.offered is not None)
        peer.sync_with_ping()
        return peer

    def short_id(self, tx):
        return siphash256(self.k0, self.k1, tx.txid_int) or 1

    def announce(self, peer, tx):
        """Announce tx and wait for the node to ask for it."""
        sid = self.short_id(tx)
        peer.send_and_ping(msg_invshort(self.epoch, [sid]))
        self.tick(1, peer)
        self.wait_until(lambda: len(peer.asked_for(sid)) == 1)

    def tick(self, seconds, *peers):
        """Move the node's clock and let it run its request schedule."""
        self.now += seconds
        self.nodes[0].setmocktime(self.now)
        for peer in peers:
            peer.sync_with_ping()


if __name__ == "__main__":
    ShortIdLateReplyTest().main()
