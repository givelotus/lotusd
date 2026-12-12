#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Transactions totalling more than one message can carry reach a peer.

A peer accepts no shorttx message above 2 MiB and disconnects the sender of
one. A launch-rule node holding several megabytes of pending transactions is
connected to a second node, which asks for all of them at once. The first
node answers in as many shorttx messages as the bytes need, each within the
limit; the second node receives every transaction and the two stay connected.
"""

from test_framework.messages import COutPoint
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    new_v7_tx,
    v2_op_true_txout,
    v7_input,
)

MAX_MESSAGE = 2 * 1024 * 1024
TXS = 420
OUTPUTS = 256


class LaunchLargeRepliesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
            ]
        ] * 2

    def run_test(self):
        holder, asker = self.nodes
        wallet = MiniWalletV7(holder)
        self.generate(wallet, 100 + TXS)
        self.disconnect_nodes(0, 1)

        self.log.info("One node takes several megabytes of transactions alone")
        total = 0
        txids = []
        for _ in range(TXS):
            utxo = wallet.get_utxo()
            tx = new_v7_tx()
            tx.vin = [
                v7_input(COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE)
            ]
            share = utxo["value"] // (2 * OUTPUTS)
            tx.vout = [v2_op_true_txout(share) for _ in range(OUTPUTS)]
            raw = tx.serialize().hex()
            total += len(raw) // 2
            txids.append(holder.sendrawtransaction(raw, 0))
        assert total > 2 * MAX_MESSAGE, total

        self.log.info("A peer that connects receives all of them")
        self.connect_nodes(0, 1)
        self.wait_until(lambda: len(asker.getrawmempool()) == TXS, timeout=120)
        assert_equal(sorted(asker.getrawmempool()), sorted(txids))
        assert_equal(len(holder.getpeerinfo()), 1)
        assert_equal(len(asker.getpeerinfo()), 1)

        sizes = []
        with open(holder.debug_log_path, encoding="utf-8") as log:
            for line in log:
                if "sending shorttx (" in line:
                    sizes.append(int(line.split("sending shorttx (")[1].split()[0]))
        self.log.info(f"shorttx messages sent: {sizes}")
        assert len(sizes) > 1 and max(sizes) <= MAX_MESSAGE, sizes


if __name__ == "__main__":
    LaunchLargeRepliesTest().main()
