#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A chain that stopped for two days starts again after its nodes restart.

An old tip is not by itself initial block download. Two launch-rule nodes
are restarted two days after their last block: neither is in initial block
download, both hand out a block template, a payment relays between them and
the next block is mined and accepted. A node that only has the genesis
block, or that knows a header chain ahead of its tip, is still downloading.
"""

import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-testdisablehighbandwidthshorttx=0", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class LaunchStalledChainTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def downloading(self, node):
        return node.getblockchaininfo()["initialblockdownload"]

    def run_test(self):
        node, peer, fresh = self.nodes
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        self.generatetoaddress(node, 110, address, sync_fun=lambda: self.sync_blocks([node, peer]))

        self.log.info("Two days pass without a block and every node restarts")
        clock = int(time.time()) + 2 * 24 * 3600
        later = ["-mocktime=%d" % clock]
        for i in range(3):
            self.restart_node(i, LAUNCH + later)
        self.connect_nodes(0, 1)
        assert_equal(self.downloading(node), False)
        assert_equal(self.downloading(peer), False)
        assert_equal(peer.getblocktemplate()["height"], 111)

        self.log.info("A payment relays and the next block is accepted")
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        dest = wallet.getnewaddress("payment", "native")
        prepared = wallet.walletcreatefundednativepsbt([{dest: Decimal("1")}])
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        txid = node.sendrawtransaction(node.finalizepsbt(signed["psbt"])["hex"])


        def relayed():
            # The clock is fixed by -mocktime, and the peer asks for the
            # payment only once its clock has moved. Its request is good for
            # two seconds of that clock: a reply that arrives later is
            # dropped as unasked for, and nobody announces the payment again.
            # So move the clock one second at a time, and give the reply
            # real time to arrive before moving it again.
            nonlocal clock
            clock += 1
            node.setmocktime(clock)
            peer.setmocktime(clock)
            deadline = time.time() + 2
            while time.time() < deadline:
                if txid in peer.getrawmempool():
                    return True
                time.sleep(0.05)
            return False

        self.wait_until(relayed)
        block = self.generatetoaddress(peer, 1, address, sync_fun=lambda: self.sync_blocks([node, peer]))[0]
        assert txid in node.getblock(block)["tx"]

        self.log.info("A node with only the genesis block is downloading until it has the chain")
        assert_equal(self.downloading(fresh), True)
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert_equal(self.downloading(fresh), False)

        self.log.info("A node restarted with an old tip and a better header is downloading")
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(2, 0)
        ahead = self.generatetoaddress(node, 1, address, sync_fun=self.no_op)[0]
        peer.submitheader(node.getblockheader(ahead, False))
        much_later = ["-mocktime=%d" % (clock + 2 * 24 * 3600)]
        self.restart_node(1, LAUNCH + much_later)
        assert_equal(self.downloading(peer), True)
        self.connect_nodes(1, 0)
        self.sync_blocks([node, peer])
        self.wait_until(lambda: not self.downloading(peer))


if __name__ == "__main__":
    LaunchStalledChainTest().main()
