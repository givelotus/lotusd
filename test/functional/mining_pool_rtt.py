#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The built-in pool and the real time target.

Once a node has a finalized tip it parks a block whose hash is above the real
time target at the moment the block arrives. The pool finds its blocks at the
network target (nBits), so a block found soon after its parent would be
parked by the pool's own node. The pool holds such a block and submits it in
the second the real time target reaches its hash.

The node's getblocktemplate is the oracle for the target: rtt.nexttarget is
what a block received now must meet.
"""

import time

from mining_pool_native_payouts import native_identity
from test_framework.avatools import can_find_inv_in_poll, get_ava_p2p_interface
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, FromHex, ToHex, uint256_from_compact
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

QUORUM_NODE_COUNT = 16


class MiningPoolRTTTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.noban_tx_relay = True
        self.extra_args = [
            [
                f"-pooladdress={native_identity(1)[0]}",
                "-gbtwithoutpeers=1",
                "-enablertt",
                "-avaproofstakeutxodustthreshold=100",
                "-avaproofstakeutxoconfirmations=1",
                "-avacooldown=0",
                "-avaminquorumstake=0",
                "-avaminavaproofsnodecount=0",
                "-persistavapeers=0",
            ],
        ]

    def bump(self, seconds):
        self.now += seconds
        self.nodes[0].setmocktime(self.now)

    def rtt_target(self):
        """The hash target a block received by the node now must meet."""
        gbt = self.nodes[0].getblocktemplate()
        assert_equal(gbt["previousblockhash"], self.nodes[0].getbestblockhash())
        assert_equal(gbt["rtt"]["nodetime"], self.now)
        return uint256_from_compact(int(gbt["rtt"]["nexttarget"], 16))

    def new_job(self):
        """A job for a worker that has no shares yet, so that its share
        target is the pool's first one whatever came before."""
        self.workers += 1
        worker = f"worker{self.workers}"
        return worker, self.nodes[0].getminingjob(worker)

    def find_share(self, job, low, high):
        """A nonce of the job whose hash is a share in (low, high], and the
        header it makes."""
        header = FromHex(CBlockHeader(), job["header_hex"])
        share = int(job["share_target"], 16)
        for local_nonce in range(1, 200_000):
            header.nNonce = (job["nonce_prefix"] << 40) | local_nonce
            if low < header.hash_int <= min(high, share):
                return header
        raise AssertionError("No nonce found")

    def submit(self, worker, job, header):
        result = self.nodes[0].submitminingshare(job["job_id"], worker, header.nNonce)
        assert result["accepted"], result
        assert_equal(result["share_hash"], header.hash_hex)
        return result

    def rtt_parkings(self):
        """How many blocks the node has parked for the real time target."""
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return log.read().count("policy-bad-rtt")

    def parked_tips(self):
        return {
            tip["hash"]
            for tip in self.nodes[0].getchaintips()
            if tip["status"] == "parked"
        }

    def run_test(self):
        node = self.nodes[0]
        self.workers = 0
        self.now = int(time.time())
        node.setmocktime(self.now)

        self.log.info("The node gets a finalized tip, so it enforces the target")
        self.generate(node, 6)
        node.add_p2p_connection(P2PInterface())
        quorum = []
        for _ in range(QUORUM_NODE_COUNT):
            # Each member mines a block for its proof, 120 seconds after
            # the last: the node has received 17 blocks and more.
            self.bump(120)
            quorum.append(get_ava_p2p_interface(self, node))
        assert node.getavalancheinfo()["ready_to_poll"] is True
        tip = node.getbestblockhash()

        def finalized():
            can_find_inv_in_poll(quorum, int(tip, 16))
            return node.isfinalblock(tip)

        self.wait_until(finalized)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpoolinfo()["block_held"], False)
        assert_equal(self.parked_tips(), set())

        self.log.info("A share that is a block by nBits, 10 seconds after the tip")
        self.bump(10)
        worker, job = self.new_job()
        network = int(job["network_target"], 16)
        at_10 = self.rtt_target()
        assert_greater_than(network, at_10 * 50)
        # While the time since the tip is what limits it, the target grows
        # as that time to the fifth power: 2.49 times at 12 seconds, 3.71
        # times at 13. A hash between is allowed from the 13th second.
        held = self.find_share(job, at_10 * 26 // 10, at_10 * 36 // 10)
        result = self.submit(worker, job, held)
        # The worker has its share; the pool has no block yet.
        assert_equal(result["block_found"], False)
        assert_equal(result["accepted_shares"], 1)
        info = node.getpoolinfo()
        assert_equal(info["block_held"], True)
        assert_equal(info["blocks_found"], 0)
        assert_equal(info["total_accepted_shares"], 1)
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Control: the same block submitted now is parked")
        # What the pool did before it held blocks: a block at the network
        # target, built on the tip, handed to the node at once.
        control = create_block(
            int(tip, 16), create_coinbase(node.getblockcount() + 1), self.now
        )
        control.solve()
        while control.hash_int <= at_10:
            control.nNonce += 1
            control.solve()
        assert_equal(self.rtt_parkings(), 0)
        assert_equal(node.submitblock(ToHex(control)), None)
        self.wait_until(lambda: self.rtt_parkings() == 1)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.parked_tips(), {control.hash_hex})

        self.log.info("The pool's block waits until the target reaches its hash")
        self.bump(2)
        at_12 = self.rtt_target()
        assert_greater_than(held.hash_int, at_12)
        # A second later it will still constrain blocks at nBits.
        assert_greater_than(network, at_12 * 2)
        # The pool looks every second: give it three to do nothing.
        time.sleep(3)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpoolinfo()["block_held"], True)

        # One second on the target has reached the hash: the block is
        # released by the pool's timer alone, and the node, which
        # enforces the target, connects it.
        self.bump(1)
        self.wait_until(lambda: node.getpoolinfo()["blocks_found"] == 1)
        assert_equal(node.getbestblockhash(), held.hash_hex)
        info = node.getpoolinfo()
        assert_equal(info["block_held"], False)
        assert_equal(info["blocks_found"], 1)
        assert_equal(info["payout_round"], 1)
        assert_equal(node.getpoolworker(worker)["worker_blocks_found"], 1)
        assert_equal(node.getblockheader(held.hash_hex)["confirmations"], 1)
        assert_equal(self.rtt_parkings(), 1)
        assert_equal(self.parked_tips(), {control.hash_hex})

        self.log.info("Workers submit every share; no block of the pool is parked")
        # On regtest the network target is the proof of work limit and the
        # share target is above it: every other share is a block by nBits.
        # Before the pool held blocks, each of those found in the first
        # seconds after a block was submitted at once and parked.
        first_height = node.getblockcount()
        shares = 1
        held_shares = 0
        mine = set()
        for step in (1, 1, 2, 1, 3, 1, 1, 5, 1, 2, 8, 1, 1, 1, 13, 1, 2, 1, 21, 1):
            for _ in range(4):
                self.bump(step)
                # The pool's timer may release a held block at any
                # moment after the clock moves: the job says which tip
                # it is for.
                worker, job = self.new_job()
                share = self.find_share(job, 0, 1 << 256)
                result = self.submit(worker, job, share)
                shares += 1
                best = node.getbestblockhash()
                if share.hash_int <= network:
                    mine.add(share.hash_hex)
                    if result["block_found"]:
                        # Found and on the chain in the same call.
                        assert_equal(result["block_hash"], share.hash_hex)
                        assert_equal(
                            node.getblockheader(share.hash_hex)["previousblockhash"],
                            job["prev_block_hash"],
                        )
                    elif best == job["prev_block_hash"]:
                        held_shares += 1
                        assert_equal(node.getpoolinfo()["block_held"], True)
                else:
                    assert_equal(result["block_found"], False)
                assert_equal(self.parked_tips(), {control.hash_hex})
        # Whatever is still held is released or dropped by the timer.
        self.bump(600)
        self.wait_until(lambda: not node.getpoolinfo()["block_held"])
        # Every block since is a share of the pool's, on the chain: the pool
        # counts exactly those, and none was parked.
        blocks = node.getblockcount() - first_height
        block = node.getbestblockhash()
        for _ in range(blocks):
            assert block in mine, block
            block = node.getblockheader(block)["previousblockhash"]
        assert_equal(block, held.hash_hex)
        self.log.info(
            f"{shares} shares, {blocks} blocks, {held_shares} blocks held when found"
        )
        info = node.getpoolinfo()
        assert_equal(info["blocks_found"], 1 + blocks)
        assert_equal(info["payout_round"], 1 + blocks)
        assert_equal(info["total_accepted_shares"], shares)
        assert_equal(self.parked_tips(), {control.hash_hex})
        # The node parked the control for its real time target and nothing
        # since.
        assert_equal(self.rtt_parkings(), 1)
        # Both happened: blocks were found, and blocks were held first.
        assert_greater_than(blocks, 3)
        assert_greater_than(held_shares, 3)

        self.test_held_block_outlives_the_node()

    def held_file(self, block_hash):
        return self.nodes[0].chain_path / "pool_held_blocks" / f"{block_hash}.dat"

    def hold_block(self):
        """Hold a block that is allowed 13 seconds after the tip, and
        return its hash. The target counts from the times this run of the
        node received the last 17 blocks, so there are that many new ones.
        All but the last of them are flushed to disk."""
        node = self.nodes[0]
        for _ in range(17):
            self.bump(120)
            self.generate(node, 1, sync_fun=self.no_op)
        node.gettxoutsetinfo()
        self.bump(120)
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]
        self.bump(10)
        worker, job = self.new_job()
        assert_equal(job["prev_block_hash"], tip)
        at_10 = self.rtt_target()
        held = self.find_share(job, at_10 * 26 // 10, at_10 * 36 // 10)
        assert_equal(self.submit(worker, job, held)["block_found"], False)
        assert_equal(node.getpoolinfo()["block_held"], True)
        assert self.held_file(held.hash_hex).exists()
        return held.hash_hex

    def check_released(self, held, count):
        """Not at 12 seconds after the tip, by the pool's timer at 13."""
        node = self.nodes[0]
        self.bump(2)
        time.sleep(3)
        assert_equal(node.getpoolinfo()["block_held"], True)
        self.bump(1)
        self.wait_until(lambda: node.getpoolinfo()["blocks_found"] == 1)
        assert_equal(node.getbestblockhash(), held)
        assert_equal(node.getblockcount(), count)
        info = node.getpoolinfo()
        assert_equal(info["block_held"], False)
        return info["payout_round"]

    def test_held_block_outlives_the_node(self):
        node = self.nodes[0]
        rounds = node.getpoolinfo()["payout_round"]

        self.log.info("A held block outlives a clean restart")
        held = self.hold_block()
        count = node.getblockcount()
        self.restart_node(0, [*self.extra_args[0], f"-mocktime={self.now}"])
        assert_equal(node.getblockcount(), count)
        assert_equal(node.getpoolinfo()["block_held"], True)
        assert_equal(self.check_released(held, count + 1), rounds + 1)

        self.log.info("And a kill, after which the node has lost its last block")
        held = self.hold_block()
        count = node.getblockcount()
        tip = node.getblock(node.getbestblockhash(), 0)
        node.kill_process()
        self.start_node(0, [*self.extra_args[0], f"-mocktime={self.now}"])
        assert_equal(node.getblockcount(), count - 1)
        # The pool looks every second. The block waits for its parent.
        time.sleep(3)
        assert_equal(node.getpoolinfo()["block_held"], True)
        assert_equal(node.submitblock(tip), None)
        assert_equal(node.getblockcount(), count)
        assert_equal(self.check_released(held, count + 1), rounds + 2)

        self.log.info("It is dropped once another block has its place")
        held = self.hold_block()
        self.stop_node(0)
        saved = self.held_file(held).read_bytes()
        self.start_node(0, [*self.extra_args[0], f"-mocktime={self.now}"])
        self.generate(node, 1, sync_fun=self.no_op)
        self.wait_until(lambda: not node.getpoolinfo()["block_held"])
        self.wait_until(lambda: not self.held_file(held).exists())

        self.log.info("A damaged file is ignored, and the pool starts")
        self.stop_node(0)
        self.held_file(held).write_bytes(saved[: len(saved) // 2])
        with node.assert_debug_log(["Ignoring the pool's file of a held block"]):
            self.start_node(0, [*self.extra_args[0], f"-mocktime={self.now}"])
        assert_equal(node.getpoolinfo()["enabled"], True)
        assert_equal(node.getpoolinfo()["block_held"], False)
        self.new_job()


if __name__ == "__main__":
    MiningPoolRTTTest().main()
