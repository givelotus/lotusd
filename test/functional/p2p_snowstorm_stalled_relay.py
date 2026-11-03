#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A stalled body is announced once to each connection, past its age.

In exclusive mode a node announces what it admits only to peers that don't
reconcile. Node 7 cuts so rarely here that nothing it admits spreads through
rounds, so its reconciling peers learn of a transaction only from the stalled
relay of contract v5.11, §1.5 item 13. Contract v5.12 makes the once per
connection: a plain peer, announced to at admission, has had its once and hears
nothing more, while a new connection hears of it on the next pass. A relay made
while node 7 was cut off reached nobody, so it relays across when the links heal.
"""
import time

from test_framework.messages import MSG_TX
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

NODES = 8
SLOW = NODES - 1
AFTER = 8


class InvCounter(P2PInterface):
    def __init__(self):
        super().__init__()
        self.announced = {}

    def on_inv(self, message):
        for inv in message.inv:
            if inv.type & MSG_TX:
                self.announced[inv.hash] = self.announced.get(inv.hash, 0) + 1

    def times(self, txid):
        with p2p_lock:
            return self.announced.get(int(txid, 16), 0)


class SnowstormStalledRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        common = ["-snowstorm=1", "-snowstormidlepollms=100", "-txrelayfanoutmin=0",
                  "-txrelayfanoutmax=0"]
        self.extra_args = [common] * NODES
        self.extra_args[SLOW] = common + ["-snowstormmincutms=3600000",
                                          f"-snowstormstalledrelaysecs={AFTER}"]

    def setup_network(self):
        self.setup_nodes()
        for a in range(NODES):
            for b in range(a + 1, NODES):
                self.connect_nodes(a, b)

    def info(self, node):
        return node.getsnowstorminfo()

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.sync_blocks)
        self.wait_until(lambda: all(self.info(n)["host"]["exclusive_relay"]
                                    for n in self.nodes), timeout=60)
        slow = self.nodes[SLOW]
        plain = slow.add_p2p_connection(InvCounter())

        tx = self.wallet.create_self_transfer(utxo_to_spend=self.wallet.get_utxo())
        txid = slow.sendrawtransaction(tx["hex"])
        sent = time.time()
        self.wait_until(lambda: plain.times(txid) == 1, timeout=30)
        self.log.info("The plain peer heard at admission, and the reconciling ones didn't")
        time.sleep(3)
        assert all(txid not in n.getrawmempool() for n in self.nodes[:SLOW])

        self.log.info("Past the age, the stalled relay reaches them")
        self.wait_until(lambda: all(txid in n.getrawmempool() for n in self.nodes[:SLOW]),
                        timeout=AFTER + 30)
        took = time.time() - sent
        self.log.info("Everywhere after %.1fs; relayed %d", took,
                      self.info(slow)["host"]["stalled_relay_bodies"])
        assert took >= AFTER - 1

        self.log.info("The plain peer had its once at admission")
        time.sleep(5)
        assert plain.times(txid) == 1

        self.log.info("A new connection hears of it on the next pass")
        late = slow.add_p2p_connection(InvCounter())
        self.wait_until(lambda: late.times(txid) == 1, timeout=10)
        time.sleep(3)
        assert late.times(txid) == 1
        assert plain.times(txid) == 1

        self.log.info("Past the age while cut off, it relays across once healed")
        for i in range(SLOW):
            self.disconnect_nodes(SLOW, i)
        cut_off = self.wallet.create_self_transfer(utxo_to_spend=self.wallet.get_utxo())
        cut_off_id = slow.sendrawtransaction(cut_off["hex"])
        time.sleep(AFTER + 3)
        assert all(cut_off_id not in n.getrawmempool() for n in self.nodes[:SLOW])
        for i in range(SLOW):
            self.connect_nodes(SLOW, i)
        self.wait_until(lambda: all(cut_off_id in n.getrawmempool()
                                    for n in self.nodes[:SLOW]), timeout=30)


if __name__ == "__main__":
    SnowstormStalledRelayTest().main()
