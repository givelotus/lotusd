#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A version 7 child before its parent, and one orphan sent again and again.

A peer sends a launch-rule node a version 7 transaction whose parent the
node does not have, then the parent: the node ends with both in its
mempool, and mines both. A peer that sends one such orphan 300 times in a
row makes the node check it once: the node drops the peer at the first
repeat, and another peer is unaffected.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import MiniWalletV7

LAUNCH = ["-coinbaseversion=7", "-gbtwithoutpeers=1"]


class RawTx:
    msgtype = b"tx"

    def __init__(self, raw):
        self.raw = raw

    def serialize(self):
        return self.raw

    def __repr__(self):
        return f"RawTx({len(self.raw)} bytes)"


class Peer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.getdata_hashes = []

    def on_getdata(self, message):
        for inv in message.inv:
            self.getdata_hashes.append(inv.hash)


class NetOrphanV7Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH] * 2

    def count_log(self, node, needle):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return sum(needle in line for line in f)

    def pair(self):
        """A parent and its child, both version 7, neither sent anywhere."""
        parent = self.mw.create_self_transfer()
        child = self.mw.create_self_transfer(
            {"txid": parent.txid_hex, "vout": 0, "value": parent.vout[0].nValue}
        )
        return parent, child

    def run_test(self):
        n0, n1 = self.nodes
        self.mw = MiniWalletV7(n0)
        self.generate(self.mw, 110)
        self.disconnect_nodes(0, 1)

        self.log.info("The child first, then the parent")
        parent, child = self.pair()
        peer = n1.add_p2p_connection(Peer())
        peer.send_without_ping(RawTx(child.serialize()))
        peer.sync_with_ping()
        assert_equal(n1.getrawmempool(), [])
        self.log.info(
            f"parent asked of the sender: {int(parent.txid_hex, 16) in peer.getdata_hashes}"
        )
        peer.send_without_ping(RawTx(parent.serialize()))
        peer.sync_with_ping()
        self.wait_until(
            lambda: sorted(n1.getrawmempool()) == sorted([parent.txid_hex, child.txid_hex])
        )
        block = self.generatetoaddress(n1, 1, V2_OP_TRUE_ADDRESS, sync_fun=self.no_op)[0]
        mined = n1.getblock(block)["tx"]
        assert parent.txid_hex in mined and child.txid_hex in mined

        self.log.info("One orphan, sent 300 times")
        bystander = n1.add_p2p_connection(Peer())
        _, orphan = self.pair()
        needle = "tx-admission-precheck txid=" + orphan.txid_hex
        before = self.count_log(n1, needle)
        with n1.assert_debug_log(["refused transaction sent again"]):
            for _ in range(300):
                try:
                    peer.send_without_ping(RawTx(orphan.serialize()))
                except IOError:
                    # The node has dropped the peer.
                    break
            peer.wait_for_disconnect()
        bystander.sync_with_ping()
        checks = self.count_log(n1, needle) - before
        self.log.info(f"checks of the orphan: {checks}")
        assert_equal(checks, 1)
        assert orphan.txid_hex not in n1.getrawmempool()


if __name__ == "__main__":
    NetOrphanV7Test().main()
