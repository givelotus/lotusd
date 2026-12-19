#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Verify that tx messages sent before the version handshake completes are refused."""

from test_framework.messages import msg_tx
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class NoAutoVerackPeer(P2PInterface):
    """Sends version on connect, but suppresses the automatic verack reply."""

    def on_version(self, message):
        pass


class P2PTxBeforeVerackTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 101, sync_fun=self.no_op)
        transfer = wallet.create_self_transfer()
        tx_msg = msg_tx(transfer["tx"])

        self.log.info("1. Sending tx before version must disconnect and reject tx")
        pre_version = node.add_p2p_connection(
            P2PInterface(), send_version=False, wait_for_verack=False
        )
        with node.assert_debug_log(["non-version message before version handshake"]):
            pre_version.send_without_ping(tx_msg)
            pre_version.wait_for_disconnect()
        assert_equal(node.getrawmempool(), [])

        self.log.info("2. Sending tx after version but before verack must disconnect and reject tx")
        pre_verack = node.add_p2p_connection(
            NoAutoVerackPeer(), send_version=True, wait_for_verack=False
        )
        pre_verack.wait_for_verack()
        with node.assert_debug_log(["non-verack message before version handshake"]):
            # Send two tx messages back-to-back to exercise any tx-batching fast path.
            pre_verack.send_without_ping(tx_msg)
            pre_verack.send_without_ping(tx_msg)
            pre_verack.wait_for_disconnect()
        assert_equal(node.getrawmempool(), [])

        self.log.info("3. Same tx is accepted after a completed handshake")
        good_peer = node.add_p2p_connection(P2PInterface())
        good_peer.send_and_ping(tx_msg)
        self.wait_until(lambda: node.getrawmempool() == [transfer["txid"]], timeout=15)


if __name__ == "__main__":
    P2PTxBeforeVerackTest().main()
