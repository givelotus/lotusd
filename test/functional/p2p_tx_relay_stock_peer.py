#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A peer that doesn't advertise NODE_TXRELAY_SHORTIDS sees a stock protocol.

1. Inbound and outbound P2P peers behaving as stock nodes record every message
   the node sends them, through the handshake, transaction relay and a block.
   None may be a message stock Bitcoin ABC doesn't know. They get ordinary INVs.
2. With -stockbitcoind=<path> (or the STOCK_BITCOIND environment variable), a real
   stock node syncs blocks and transactions with this node in both directions,
   and reports no unknown message received. Without a stock binary this part is
   skipped and says so.
"""
import os

from test_framework.messages import NODE_TXRELAY_SHORTIDS
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

# Every message this tier adds to the stock protocol.
PRIVATE_MESSAGES = {
    b"avabatch",
    b"blockundo",
    b"getblockundo",
    b"getmerklixbuck",
    b"getshorttx",
    b"getutxoroots",
    b"getutxoshard",
    b"invshort",
    b"merklixbuck",
    b"merklixsync",
    b"sendinvshort",
    b"shorttx",
    b"utxoroots",
    b"utxoshard",
}


class StockPeer(P2PInterface):
    """Records message types; P2PInterface already rejects unknown ones."""

    def __init__(self):
        super().__init__()
        self.received = set()
        self.invs = []

    def on_message(self, message):
        self.received.add(message.msgtype)
        super().on_message(message)

    def on_inv(self, message):
        self.invs += [i.hash for i in message.inv]
        super().on_inv(message)


class TxRelayStockPeerTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument(
            "--stockbitcoind",
            dest="stockbitcoind",
            default=os.environ.get("STOCK_BITCOIND"),
            help="stock Bitcoin ABC bitcoind to test against",
        )

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        stock = self.options.stockbitcoind
        self.add_nodes(
            2,
            [[], []],
            binary=[self.options.bitcoind, stock or self.options.bitcoind],
        )
        self.nodes[1].writes_json_log = False
        self.start_node(0)

    def run_test(self):
        self.test_simulated_stock_peers()
        self.test_real_stock_node()

    def test_simulated_stock_peers(self):
        node = self.nodes[0]
        self.log.info("Stock peers are sent no message they don't know")
        assert (
            int(node.getnetworkinfo()["localservices"], 16) & NODE_TXRELAY_SHORTIDS
        ), "node should advertise short-id relay"
        inbound = node.add_p2p_connection(StockPeer())
        outbound = node.add_outbound_p2p_connection(
            StockPeer(), p2p_idx=0, connection_type="outbound-full-relay"
        )
        wallet = MiniWallet(node)
        self.generate(wallet, 101, sync_fun=self.no_op)
        for peer in (inbound, outbound):
            peer.sync_with_ping()
        txid = wallet.send_self_transfer(from_node=node)["txid"]
        for peer in (inbound, outbound):
            self.wait_until(lambda p=peer: int(txid, 16) in p.invs)
        self.generate(wallet, 1, sync_fun=self.no_op)
        for peer in (inbound, outbound):
            peer.sync_with_ping()
            assert_equal(peer.received & PRIVATE_MESSAGES, set())
        node.disconnect_p2ps()

    def test_real_stock_node(self):
        if not self.options.stockbitcoind:
            self.log.warning(
                "SKIPPED the real stock node part: set STOCK_BITCOIND or "
                "--stockbitcoind"
            )
            return
        self.log.info(f"Real stock node: {self.options.stockbitcoind}")
        self.start_node(1)
        node, stock = self.nodes
        assert not (
            int(stock.getnetworkinfo()["localservices"], 16) & NODE_TXRELAY_SHORTIDS
        ), "the stock binary advertises short-id relay: is it really stock?"

        wallet = MiniWallet(node)
        wallet.rescan_utxos()
        for a, b in ((node, stock), (stock, node)):
            self.log.info(f"Connect {a.index} to {b.index}")
            self.connect_nodes(a.index, b.index)
            self.sync_blocks([node, stock])

            self.log.info("Blocks both ways")
            self.generate(node, 1, sync_fun=self.no_op)
            self.sync_blocks([node, stock])
            self.generate(stock, 1, sync_fun=self.no_op)
            self.sync_blocks([node, stock])

            self.log.info("A transaction reaches the stock mempool")
            tx = wallet.send_self_transfer(from_node=node)
            self.wait_until(lambda t=tx["txid"]: t in stock.getrawmempool())

            self.log.info("And one from the stock node reaches this node")
            tx = wallet.create_self_transfer()
            stock.sendrawtransaction(tx["hex"])
            self.wait_until(lambda t=tx["txid"]: t in node.getrawmempool())

            self.generate(stock, 1, sync_fun=self.no_op)
            self.sync_blocks([node, stock])
            wallet.rescan_utxos()

            self.log.info("The stock node received nothing it doesn't know")
            info = stock.getpeerinfo()
            assert_equal(len(info), 1)
            assert_equal(info[0]["bytesrecv_per_msg"].get("*other*", 0), 0)
            assert_equal(info[0]["bytesrecv_per_msg"].get("sendinvshort", 0), 0)
            assert_equal(
                [p["services"] for p in node.getpeerinfo()],
                [info_services(stock)],
            )
            self.disconnect_nodes(a.index, b.index)


def info_services(node):
    return node.getnetworkinfo()["localservices"]


if __name__ == "__main__":
    TxRelayStockPeerTest().main()
