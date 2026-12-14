#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""-snowstormsamplesize sets how many outbound peers a node polls each round.

Ten nodes at a sample size of 9, each with the other nine as outbound peers,
poll exactly the sample size: the case where nothing changed when nodes below
their sample size began polling every peer. A payment spreads through rounds
alone and freezes in one batch at every node. A node at the default of 37 among
the same nine peers opens no round: the minimum polled peers is the sample
size. With -snowstormminpolled=9 (regtest only) it polls all nine, with the
same threshold. The size is odd, so that no round of it can be a tie, and from
7 to 63; the minimum is from 1 to the sample size: any other value stops the
node at startup.
"""
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SIZE = 9
NODES = SIZE + 1


class SnowstormSampleSizeTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.common = MESH_ARGS + ["-snowstorm=1", "-snowstormidlepollms=100",
                                   "-txrelayfanoutmin=0", "-txrelayfanoutmax=0"]
        self.extra_args = [self.common + [f"-snowstormsamplesize={SIZE}"]] * NODES

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.connect_mesh()

    def frozen(self, node):
        info = self.info(node)
        return info["bodies"]["frozen"], [b["overlay_root"] for b in info["batches"]]

    def run_test(self):
        wallet = MiniWallet(self.nodes[0])
        self.generate(wallet, 200, sync_fun=self.sync_blocks)

        self.log.info("Nine outbound peers turn Snowstorm on at a sample size of 9")
        self.turn_snowstorm_on(count=SIZE)
        for node in self.nodes:
            info = self.info(node)
            assert_equal(info["host"]["sample_size"], SIZE)
            assert_equal(info["host"]["pollable_peers"], SIZE)
            assert info["host"]["in_rounds"]
            assert info["host"]["exclusive_relay"]

        self.log.info("A payment spreads by rounds and freezes at every node")
        assert_equal([self.frozen(n) for n in self.nodes], [(0, [])] * NODES)
        txid = wallet.send_self_transfer(from_node=self.nodes[0])["txid"]
        self.wait_until(lambda: all(txid in n.getrawmempool() for n in self.nodes),
                        timeout=120)
        self.wait_until(lambda: all(self.frozen(n)[0] >= 1 for n in self.nodes),
                        timeout=120)
        # One batch of one body, the same at every node.
        batches = [self.info(n)["batches"] for n in self.nodes]
        assert_equal([len(b) for b in batches], [1] * NODES)
        assert_equal([b[0]["size"] for b in batches], [1] * NODES)
        assert_equal(len({b[0]["overlay_root"] for b in batches}), 1)
        for node in self.nodes:
            core = self.info(node)["core"]
            assert_equal(core["round_k"], SIZE)
            # success_threshold(9): 6 of 9.
            assert_equal(core["round_threshold"], 6)

        self.log.info("The payment is mined from the frozen batch")
        tip = self.generate(self.nodes[1], 1, sync_fun=self.no_op)[0]
        assert txid in self.nodes[1].getblock(tip, 1)["tx"]
        # The block is still on its way to the other nodes.
        self.wait_on_tip(tip=tip)

        self.log.info("A node at the default of 37 among the same peers opens no round")
        last = NODES - 1
        self.restart_node(last, extra_args=self.common)
        self.connect_mesh()
        self.wait_for_pollable([last], SIZE)
        tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_until(lambda: self.info(self.nodes[last])["tip"] == tip)
        info = self.info(self.nodes[last])
        assert_equal(info["host"]["min_polled"], 37)
        assert not info["snowstorm_on"]
        assert not info["host"]["rounds_may_open"]
        assert_equal(info["host"]["rounds_closed"], "polled 9 of minimum 37")

        self.log.info("With the minimum lowered to nine it polls all nine")
        self.restart_node(last, extra_args=self.common + ["-snowstormminpolled=9"])
        self.connect_mesh()
        self.wait_for_pollable([last], SIZE)
        self.mine_until_on(miner=0)
        info = self.info(self.nodes[last])
        assert_equal(info["host"]["min_polled"], SIZE)
        assert_equal(info["host"]["sample_size"], 37)
        assert_equal(info["host"]["polled_per_round"], SIZE)
        assert info["snowstorm_on"]
        assert info["host"]["in_rounds"]
        assert_equal(self.frozen(self.nodes[last]), (0, []))
        wallet.send_self_transfer(from_node=self.nodes[0])
        self.wait_until(lambda: self.frozen(self.nodes[last])[0] >= 1, timeout=120)
        core = self.info(self.nodes[last])["core"]
        assert_equal(core["round_k"], SIZE)
        assert_equal(core["round_threshold"], 6)

        self.log.info("An even or out-of-range size stops the node at startup")
        self.stop_node(last)
        for value, why in ((8, "is even: it must be odd, so that no round can be a tie"),
                           (36, "is even: it must be odd, so that no round can be a tie"),
                           (5, "is out of range: it must be from 7 to 63"),
                           (64, "is out of range: it must be from 7 to 63"),
                           (65, "is out of range: it must be from 7 to 63")):
            self.nodes[last].assert_start_raises_init_error(
                extra_args=self.common + [f"-snowstormsamplesize={value}"],
                expected_msg=f"Error: -snowstormsamplesize={value} {why}")
        for args, value, size in (([], 0, 37), ([], 38, 37),
                                  ([f"-snowstormsamplesize={SIZE}"], 10, SIZE)):
            self.nodes[last].assert_start_raises_init_error(
                extra_args=self.common + args + [f"-snowstormminpolled={value}"],
                expected_msg=f"Error: -snowstormminpolled={value} is out of range: "
                             f"it must be from 1 to the sample size, {size}")


if __name__ == "__main__":
    SnowstormSampleSizeTest().main()
