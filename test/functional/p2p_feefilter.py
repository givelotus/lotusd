# Copyright (c) 2016-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test processing of feefilter messages.

A node prices transactions by their cost, at the indexed rate getfeerateinfo
reports, and has no fee rate per kilobyte of its own to announce. It sends a
fee filter in two situations only: while it is still syncing, when it wants
no transactions at all and sends the largest filter there is, and after its
mempool evicted transactions (mempool_limit.py). This test uses the first to
check who is sent a filter. A filter received from a peer is still a rate
per kilobyte, and the node honours it when it announces transactions.
"""

from decimal import Decimal

from test_framework.fees import legacy_cost, relay_fee
from test_framework.messages import MSG_TX, msg_feefilter
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, uint256_hex
from test_framework.wallet import MiniWallet


class FeefilterConn(P2PInterface):
    feefilter_received = False

    def on_feefilter(self, message):
        self.feefilter_received = True

    def assert_feefilter_received(self, recv: bool):
        # Everything the node sent on connecting has arrived.
        self.sync_with_ping()
        with p2p_lock:
            assert_equal(self.feefilter_received, recv)


class TestP2PConn(P2PInterface):
    def __init__(self):
        super().__init__()
        self.txinvs = []

    def on_inv(self, message):
        for i in message.inv:
            if i.type == MSG_TX:
                self.txinvs.append(uint256_hex(i.hash))

    def wait_for_invs_to_match(self, invs_expected):
        invs_expected.sort()
        self.wait_until(lambda: invs_expected == sorted(self.txinvs))

    def clear_invs(self):
        with p2p_lock:
            self.txinvs = []


# With this option a node expects a chain with far more work than the test
# chain has, and considers itself still syncing.
SYNCING = "-minimumchainwork=0x1000000000000"


class FeeFilterTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    num_nodes = 2
    noban_tx_relay = True

    def run_test(self):
        self.test_feefilter_forcerelay()
        self.test_feefilter()
        self.test_feefilter_blocksonly()

    def test_feefilter_forcerelay(self):
        self.log.info(
            "Check that a synced node whose mempool evicted nothing sends no"
            " feefilter message"
        )
        self.nodes[0].add_p2p_connection(FeefilterConn()).assert_feefilter_received(
            False
        )

        self.log.info(
            "Check that peers without forcerelay permission (default) get a feefilter"
            " message from a node that is syncing"
        )
        self.restart_node(0, extra_args=[SYNCING])
        self.nodes[0].add_p2p_connection(FeefilterConn()).assert_feefilter_received(
            True
        )

        self.log.info(
            "Check that peers with forcerelay permission do not get a feefilter message"
        )
        self.restart_node(0, extra_args=[SYNCING, "-whitelist=forcerelay@127.0.0.1"])
        self.nodes[0].add_p2p_connection(FeefilterConn()).assert_feefilter_received(
            False
        )

        # Restart to disconnect peers and load default extra_args
        self.restart_node(0)
        self.connect_nodes(1, 0)

    def test_feefilter(self):
        node1 = self.nodes[1]
        node0 = self.nodes[0]
        miniwallet = MiniWallet(node1)

        conn = self.nodes[0].add_p2p_connection(TestP2PConn())

        # The wallet's transactions are 100 bytes and spend one coin. `low`
        # is the fee rate per kilobyte, in atoms, at which such a transaction
        # pays exactly what the nodes ask to relay it; the test pays that,
        # one and a half times that, and twice that, and sets the peer's
        # filter in the middle.
        low = 10 * relay_fee(node1, legacy_cost(100), margin=1)
        middle = low * 3 // 2
        high = 2 * low

        def send(rate, from_node, count=3):
            """`count` transactions paying `rate` atoms per kilobyte."""
            # The wallet takes its fee rate in XEC (100 atoms) per kilobyte.
            return [
                miniwallet.send_self_transfer(
                    fee_rate=Decimal(rate) / 100, from_node=from_node
                )["txid"]
                for _ in range(count)
            ]

        self.log.info("Test txs paying the high rate are received by test connection")
        txids = send(high, node1)
        conn.wait_for_invs_to_match(txids)
        conn.clear_invs()

        # Set a fee filter of the middle rate on test connection
        conn.send_and_ping(msg_feefilter(middle))

        self.log.info(
            "Test txs paying exactly the filter's rate are received by test connection"
        )
        txids = send(middle, node1)
        conn.wait_for_invs_to_match(txids)
        conn.clear_invs()

        self.log.info(
            "Test txs paying less than the filter are no longer received by test"
            " connection"
        )
        txids = send(low, node1)
        self.sync_mempools()  # must be sure node 0 has received all txs

        # Send one transaction from node0 that should be received, so that we
        # we can sync the test on receipt (if node1's txs were relayed, they'd
        # be received by the time this node0 tx is received). This is
        # unfortunately reliant on the current relay behavior where we batch up
        # to 35 entries in an inv, which means that when this next transaction
        # is eligible for relay, the prior transactions from node1 are eligible
        # as well.
        txids = send(high, node0, count=1)
        conn.wait_for_invs_to_match(txids)
        conn.clear_invs()
        # must be sure node 1 has received all txs
        self.sync_mempools()

        self.log.info("Remove fee filter and check txs are received again")
        conn.send_and_ping(msg_feefilter(0))
        txids = send(low, node1)
        conn.wait_for_invs_to_match(txids)
        conn.clear_invs()

    def test_feefilter_blocksonly(self):
        """Test that we don't send fee filters to block-relay-only peers and
        when we're in blocksonly mode."""
        self.log.info("Check that we don't send fee filters to block-relay-only peers.")
        # The node is syncing, so that it has a filter to send: an ordinary
        # peer gets it.
        self.restart_node(0, [SYNCING])
        self.nodes[0].add_p2p_connection(FeefilterConn()).assert_feefilter_received(
            True
        )
        feefilter_peer = self.nodes[0].add_outbound_p2p_connection(
            FeefilterConn(), p2p_idx=0, connection_type="block-relay-only"
        )
        feefilter_peer.sync_with_ping()
        feefilter_peer.assert_feefilter_received(False)

        self.log.info("Check that we don't send fee filters when in blocksonly mode.")
        self.restart_node(0, [SYNCING, "-blocksonly"])
        feefilter_peer = self.nodes[0].add_p2p_connection(FeefilterConn())
        feefilter_peer.sync_with_ping()
        feefilter_peer.assert_feefilter_received(False)


if __name__ == "__main__":
    FeeFilterTest().main()
