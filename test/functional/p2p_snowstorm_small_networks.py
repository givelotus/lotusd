#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node with fewer peers than its sample size polls every one of them.

The sample size is 37 here (regtest's default), and no network in this test
reaches it, so every round polls every pollable peer the node has.

- Two nodes: each polls its one peer, and a payment freezes at both.
- Four nodes, each with three peers: the payment freezes.
- Below 7 polled peers a freeze takes every one of them. Each of four nodes
  gets a fourth peer, a test peer that answers every poll without agreeing:
  rounds go on and nothing freezes. Then a test peer that answers nothing:
  no round is a success, and nothing freezes. Once the test peers leave, the
  payment freezes.
- From 7 up the existing threshold applies to the number polled: eight nodes,
  each with seven peers and one silent test peer, poll eight a round, need 6
  of them (success_threshold(8)) and freeze with one silent.

Whether a round is a success is decided at its end from the replies, so the
cases that must not freeze count rounds (the polls a test peer gets, one a
round), not seconds.
"""

from test_framework.snowstorm import (
    ABSTAIN_RESOURCE_LIMITED,
    MESH_ARGS,
    SnowstormMesh,
    SnowstormPeer,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

#: regtest's sample size, which no network here reaches.
K = 37
#: Rounds in a row in which n polled peers must all agree for the root to freeze
#: (snowstorm::v2::unanimous_run_length at the default epsilon), n below 7.
UNANIMOUS_ROUNDS = {1: 41, 2: 21, 3: 14, 4: 11, 5: 9, 6: 7}
NODES = 8
ARGS = MESH_ARGS + [
    "-snowstorm=1", "-snowstormidlepollms=100",
    "-txrelayfanoutmin=0", "-txrelayfanoutmax=0",
    # A silent test peer stays: the cases below need it there.
    "-snowstormsilentpolllimit=1000000",
]


class SnowstormSmallNetworksTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.extra_args = [ARGS] * NODES

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def frozen(self, i):
        return self.info(self.nodes[i])["bodies"]["frozen"]

    def core(self, i):
        return self.info(self.nodes[i])["core"]

    def network(self, indices):
        """Only `indices` linked, each to each, and Snowstorm on for a new tip"""
        self.disconnect_between(range(self.num_nodes))
        self.connect_mesh(indices)
        for i in set(range(self.num_nodes)) - set(indices):
            self.wait_until(lambda: self.info(self.nodes[i])["host"]["pollable_peers"] == 0)
        self.turn_snowstorm_on(indices, count=len(indices) - 1)
        for i in indices:
            host = self.info(self.nodes[i])["host"]
            assert_equal(host["sample_size"], K)
            assert_equal(host["pollable_peers"], len(indices) - 1)
            assert_equal(host["polled_per_round"], len(indices) - 1)
            assert host["in_rounds"]

    def pay(self, indices):
        txid = self.wallet.send_self_transfer(from_node=self.nodes[indices[0]])["txid"]
        self.wait_until(lambda: all(txid in self.nodes[i].getrawmempool() for i in indices))
        return txid

    def mine(self, indices):
        """Mine what is waiting, so the next case starts with nothing frozen"""
        tip = self.generate(self.nodes[indices[0]], 1, sync_fun=self.no_op)[0]
        self.wait_on_tip(indices, tip=tip)

    def wait_frozen(self, indices, n):
        self.wait_until(lambda: all(self.frozen(i) >= 1 for i in indices), timeout=120)
        for i in indices:
            core = self.core(i)
            assert_equal(core["round_k"], n)
            # Below 7 the threshold is every polled peer.
            assert_equal(core["round_threshold"], n)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.no_op)
        # Every node leaves initial block download from node 0 first: a node
        # still downloading asks one peer for headers, and one that is itself
        # downloading never answers.
        for i in range(1, NODES):
            self.connect_nodes(i, 0)
        self.sync_blocks()

        self.log.info("Two nodes: each polls its one peer, and a payment freezes at both")
        pair = [0, 1]
        self.network(pair)
        self.pay(pair)
        self.wait_frozen(pair, 1)
        for i in pair:
            # The freeze took the unanimous run of one peer.
            assert self.info(self.nodes[i])["batches"]
        self.mine(pair)

        self.log.info("Four nodes, three peers each: the payment freezes")
        four = [0, 1, 2, 3]
        self.network(four)
        self.pay(four)
        self.wait_frozen(four, 3)
        self.mine(four)

        for label, peer in (("answers without agreeing",
                             lambda: SnowstormPeer(abstain=ABSTAIN_RESOURCE_LIMITED)),
                            ("answers nothing", SnowstormPeer)):
            self.log.info(f"Four peers, one of which {label}: no freeze")
            extra = [self.add_outbound_snowstorm_peer(self.nodes[i], peer()) for i in four]
            for i in four:
                self.wait_until(lambda: self.info(self.nodes[i])["host"]["pollable_peers"] == 4)
            self.mine(four)
            for i in four:
                assert_equal(self.info(self.nodes[i])["host"]["polled_per_round"], 4)
            self.pay(four)
            # Rounds that polled the payment: each round polls every peer once.
            # An abstention ends a round at once, so many rounds are cheap; a
            # silent peer holds each round to its deadline, which doubles, so
            # a few rounds show it: none is a success, and no run grows.
            rounds = 2 * UNANIMOUS_ROUNDS[4] if peer is not SnowstormPeer else 4
            start = [p.polls for p in extra]
            self.wait_until(lambda: all(p.polls >= s + rounds for p, s in zip(extra, start)),
                            timeout=300)
            for i in four:
                info = self.info(self.nodes[i])
                # The payment was there to freeze: polled, and in no batch.
                assert info["bodies"]["active"] >= 1
                assert_equal(info["bodies"]["frozen"], 0)
                assert_equal(info["root_run_length"], 0)
                assert_equal(self.core(i)["round_k"], 4)
                assert_equal(self.core(i)["round_threshold"], 4)

            self.log.info("Without it, the same payment freezes at all four")
            for p in extra:
                p.peer_disconnect()
                p.wait_for_disconnect()
            for i in four:
                self.wait_until(lambda: self.info(self.nodes[i])["host"]["pollable_peers"] == 3)
            self.wait_frozen(four, 3)
            self.mine(four)

        self.log.info("Eight nodes, eight peers each with one silent: polls 8, needs 6, freezes")
        every = list(range(NODES))
        self.network(every)
        silent = [self.add_outbound_snowstorm_peer(n, SnowstormPeer()) for n in self.nodes]
        for i in every:
            self.wait_until(lambda: self.info(self.nodes[i])["host"]["pollable_peers"] == NODES)
        self.mine(every)
        self.pay(every)
        self.wait_until(lambda: all(self.frozen(i) >= 1 for i in every), timeout=120)
        for i in every:
            core = self.core(i)
            assert_equal(core["round_k"], NODES)
            # success_threshold(8): 6 of 8.
            assert_equal(core["round_threshold"], 6)
        # The silent peers were polled all along and never answered.
        assert all(p.polls > 0 for p in silent)


if __name__ == "__main__":
    SnowstormSmallNetworksTest().main()
