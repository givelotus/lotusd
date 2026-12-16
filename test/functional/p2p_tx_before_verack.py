#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Verify that tx messages sent before the version handshake completes are refused."""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.currency import RpcCurrency
from test_framework.messages import msg_tx
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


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
        currency = RpcCurrency.from_node(node)

        # Mine enough blocks to have a mature spendable v2 coinbase.
        self.generatetoaddress(
            node, 102, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )
        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        value = currency.to_atoms(cb["vout"][0]["value"])
        tx = build_v2_op_true_tx(int(cb["txid"], 16), 0, [value - 10_000])
        tx_msg = msg_tx(tx)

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
        self.wait_until(lambda: len(node.getrawmempool()) == 1, timeout=15)


if __name__ == "__main__":
    P2PTxBeforeVerackTest().main()
