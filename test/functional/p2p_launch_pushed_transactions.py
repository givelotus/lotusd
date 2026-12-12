#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Transactions pushed to a peer unrequested enter like any other.

With -txrelaypushhb a node sends a burst of transactions to a
high-bandwidth peer as bodies the peer did not ask for. The receiver takes
them through the entry every transaction from a peer uses, and relays them
on to a third node.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7

LAUNCH = [
    "-testdisablehighbandwidthshorttx=0",
    "-coinbaseversion=7",
    "-gbtwithoutpeers=1",
]
PUSH = LAUNCH + ["-highbandwidthtx=1", "-txrelaypushhb=1"]
BURST = 40


class LaunchPushedTransactionsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [PUSH, PUSH, LAUNCH]

    def run_test(self):
        sender, receiver, far = self.nodes
        wallet = MiniWalletV7(sender)
        self.generate(wallet, 100 + BURST)

        self.log.info("A burst is pushed as bodies and admitted by the receiver")
        # A node pushes bodies when 16 or more transactions leave for a peer
        # on one relay tick, and a tick is 10 ms. The sender takes the whole
        # burst while it has no peer, so every transaction is waiting when
        # the receiver connects and all of them leave on the first tick.
        self.disconnect_nodes(0, 1)
        txids = []
        for _ in range(BURST):
            tx = wallet.create_self_transfer()
            txids.append(sender.sendrawtransaction(tx.serialize().hex()))
        self.connect_nodes(0, 1)
        self.sync_mempools()
        assert_equal(sorted(far.getrawmempool()), sorted(txids))

        pushed = asked = 0
        with open(sender.debug_log_path, encoding="utf-8") as log:
            for line in log:
                pushed += "sending shorttx (" in line
                asked += "received: getshorttx" in line
        self.log.info(f"shorttx messages sent: {pushed}, requests for them: {asked}")
        assert pushed > asked, "the sender pushed no bodies"
        # The shared entry logs each transaction it takes from a peer.
        taken = 0
        with open(receiver.debug_log_path, encoding="utf-8") as log:
            for line in log:
                # Only the sender has transactions to give the receiver.
                taken += "AcceptToMemoryPool: peer=" in line and ": accepted" in line
        assert_equal(taken, BURST)
        assert_equal(len(receiver.getpeerinfo()), 2)


if __name__ == "__main__":
    LaunchPushedTransactionsTest().main()
