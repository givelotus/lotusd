#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""How many transactions peers agree on between two blocks has no fixed limit.

Eight nodes on one tip each take a different eighth of 70,000 transactions,
more than the 65,536 a node once tracked. They agree on every one of them, and
one block holds them all. --waves=4 repeats it on the same tip, and then the
total passes the 262,112 IDs one message can list as well.
"""
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODES = 8
FAN_OUT = 250
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    "-snowstormidlepollms=100",
    "-snowstormsamplesize=7",
    "-maxmempool=2000",
    "-blockmaxsize=32000000",
]


class SnowstormAgreedSetTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.extra_args = [ARGS] * NODES
        self.rpc_timeout = 240

    def add_options(self, parser):
        parser.add_argument("--waiting", type=int, default=70_000,
                            help="How many transactions arrive at once (default: %(default)s)")
        parser.add_argument("--waves", type=int, default=1,
                            help="How many times, on one tip (default: %(default)s)")

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def pay(self, utxo):
        return self.wallet.create_self_transfer(utxo_to_spend=utxo, fee=utxo["value"] / 2)

    def wait_agreed(self, count, *, timeout):
        try:
            self.wait_until(lambda: all(
                self.info(n)["frozen"]["overlay_size"] == count for n in self.nodes),
                timeout=timeout, check_interval=2)
        finally:
            for i, node in enumerate(self.nodes):
                info = self.info(node)
                self.log.info("node%d: mempool %d, frozen %d in %d batches, untracked %d, "
                              "refused for room %d", i, node.getmempoolinfo()["size"],
                              info["frozen"]["overlay_size"], len(info["batches"]),
                              info["host"]["shadow_untracked"],
                              info["core"]["over_capacity_admissions"])
        assert_equal(len({self.info(n)["frozen"]["overlay_root"] for n in self.nodes}), 1)

    def run_test(self):
        wave = self.options.waiting
        waiting = wave * self.options.waves
        self.wallet = MiniWallet(self.nodes[0])
        # One coin for each transaction, and one more for the closing one.
        coins = -(-(waiting + 1) // FAN_OUT)
        self.generate(self.wallet, coins + 101, sync_fun=self.no_op)
        fans = [self.wallet.send_self_transfer_multi(
            from_node=self.nodes[0], num_outputs=FAN_OUT) for _ in range(coins)]
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        utxos = [utxo for fan in fans for utxo in fan["new_utxos"]]
        for i in range(1, NODES):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        self.connect_mesh()
        self.turn_snowstorm_on(count=NODES - 1)

        self.log.info("Make %d transactions", waiting)
        # The fee a block asks of its transactions rises with its size.
        txs = [self.pay(utxo) for utxo in utxos[:waiting]]

        self.log.info("Each node takes a different eighth of them, and all are agreed")

        for start in range(0, waiting, wave):
            arriving = txs[start:start + wave]

            def submit(i, node):
                mine = arriving[i::NODES]
                for at in range(0, len(mine), 500):
                    for reply in node.batch([node.sendrawtransaction.get_request(tx["hex"], 0)
                                             for tx in mine[at:at + 500]]):
                        assert_equal(reply["error"], None)
            self.on_each_node(submit)
            self.wait_agreed(start + wave, timeout=900)

        self.log.info("One block holds them all")
        # A template takes the overlay behind the newest.
        self.nodes[0].sendrawtransaction(self.pay(utxos[waiting])["hex"], 0)
        self.wait_agreed(waiting + 1, timeout=120)
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_on_tip(tip=block)
        assert_equal(set(self.nodes[0].getblock(block)["tx"][1:]), {tx["txid"] for tx in txs})


if __name__ == "__main__":
    SnowstormAgreedSetTest().main()
