#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check that a Lotus node with default options speaks only what earlier
Lotus releases speak.

Lotus 12.7.2, 11.6.x and other Lotus nodes use the raw Bitcoin ABC P2P
protocol. The engine underneath also has Snowstorm reconciliation, short-id
transaction relay, SnapSync and UTXO shard serving, WebSocket and
WebTransport P2P, and Avalanche transaction pre-consensus. With default
options none of these may be advertised, listened for or sent to peers.
"""

from test_framework.messages import (
    NODE_BLOOM,
    NODE_NETWORK,
    NODE_NETWORK_LIMITED,
    CTransaction,
    FromHex,
    msg_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# Messages a 12.7.2 node sends to a peer that relays transactions.
LOTUS_12_7_MESSAGES = {
    "addr",
    "addrv2",
    "block",
    "blocktxn",
    "cmpctblock",
    "feefilter",
    "getaddr",
    "getblocktxn",
    "getdata",
    "getheaders",
    "headers",
    "inv",
    "merkleblock",
    "notfound",
    "ping",
    "pong",
    "sendaddrv2",
    "sendcmpct",
    "sendheaders",
    "tx",
    "verack",
    "version",
}


class RecordingPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.received = set()

    def on_message(self, message):
        self.received.add(message.msgtype.decode())
        super().on_message(message)


class LotusWireDefaultsTest(BitcoinTestFramework):
    num_nodes = 2

    def add_nodes(self, num_nodes, *args, **kwargs):
        super().add_nodes(num_nodes, *args, **kwargs)
        # Test the node's own defaults, not the framework's -avalanche=1.
        for node in self.nodes:
            node.default_args.remove("-avalanche=1")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Only the service bits of earlier Lotus releases")
        info = node.getnetworkinfo()
        assert_equal(
            int(info["localservices"], 16),
            NODE_NETWORK | NODE_BLOOM | NODE_NETWORK_LIMITED,
        )
        assert_equal(
            info["localservicesnames"], ["NETWORK", "BLOOM", "NETWORK_LIMITED"]
        )

        self.log.info("Snowstorm, WebTransport and SnapSync are off")
        assert_equal(node.getsnowstorminfo()["enabled"], False)
        assert_equal(node.getwebtransportinfo()["enabled"], False)
        assert_equal(node.getfastsyncinfo()["fast_sync_active"], False)

        self.log.info("A peer sees only messages earlier releases send")
        peer = node.add_p2p_connection(RecordingPeer())
        self.generate(node, 101)
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        peer.sync_with_ping()
        # Relay a transaction from the peer too, and let announcements go out.
        self.sync_all()
        tx = FromHex(CTransaction(), node.getrawtransaction(txid))
        peer.send_and_ping(msg_tx(tx))
        self.generate(node, 1)
        peer.sync_with_ping()
        unexpected = peer.received - LOTUS_12_7_MESSAGES
        assert not unexpected, f"unexpected messages: {sorted(unexpected)}"


if __name__ == "__main__":
    LotusWireDefaultsTest().main()
