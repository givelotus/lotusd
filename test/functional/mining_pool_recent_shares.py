#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A pool with more workers than a coinbase has outputs.

Every job pays the most recent shares, as many recipients as fit. Its blocks
are valid, and as shares come in the payments go round the workers.
"""

import time

from mining_pool_native_payouts import native_identity
from test_framework.messages import CBlockHeader, CTransaction, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

WORKERS = 230
MAX_COINBASE_BYTES = 10_000
MAX_TX_OUTPUTS = 256


def find_nonce(job, want_block):
    """A nonce that meets the share target and, or but not, the network's."""
    header = FromHex(CBlockHeader(), job["header_hex"])
    network = int(job["network_target"], 16)
    share = int(job["share_target"], 16)
    for local_nonce in range(1, 10_000):
        header.nNonce = (job["nonce_prefix"] << 40) | local_nonce
        if header.hash_int <= share and (header.hash_int <= network) == want_block:
            return header.nNonce
    raise AssertionError("No nonce found")


class MiningPoolRecentSharesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.operator = native_identity(1)
        self.workers = [native_identity(1000 + i)[0] for i in range(WORKERS)]
        self.extra_args = [
            [f"-pooladdress={self.operator[0]}", "-gbtwithoutpeers=1"],
            ["-miningpool=0"],
        ]

    def let_time_pass(self):
        """Move the nodes' clocks a minute on. The pool raises a worker's
        share difficulty, and so the weight of its next share, when its
        shares come faster than the pool's target spacing. With a minute
        between a worker's shares every share keeps the starting weight,
        whatever the speed of the machine running the test."""
        self.mocktime += 60
        for node in self.nodes:
            node.setmocktime(self.mocktime)

    def submit_shares(self, workers):
        """Each worker submits a share that is not a block."""
        node = self.nodes[0]
        self.let_time_pass()
        for worker in workers:
            job = node.getminingjob(worker)
            result = node.submitminingshare(
                job["job_id"], worker, find_nonce(job, want_block=False)
            )
            assert result["accepted"] and not result["block_found"], result

    def payments(self, job):
        """What a job's coinbase pays each worker, having checked it."""
        coinbase = FromHex(CTransaction(), job["coinbase_tx_hex"])
        assert len(coinbase.serialize()) <= MAX_COINBASE_BYTES
        assert len(coinbase.vout) <= MAX_TX_OUTPUTS
        paid = {}
        for output in job["coinbase_outputs"]:
            worker = self.root_worker.get(output["branch_root"])
            if worker is not None:
                assert worker not in paid
                paid[worker] = output["value_sats"]
        # The workers' outputs are the whole worker reward.
        assert_equal(sum(paid.values()), job["worker_reward_sats"])
        assert_equal(
            sum(output["value_sats"] for output in job["coinbase_outputs"]),
            job["worker_reward_sats"] + job["operator_commission_sats"],
        )
        return paid

    def pool_block(self, worker):
        """The pool finds a block on a job of `worker`, and the other node
        takes it. Returns what its coinbase paid, by worker."""
        node = self.nodes[0]
        self.let_time_pass()
        job = node.getminingjob(worker)
        paid = self.payments(job)
        # What the pool tells each worker is what the block pays it. (With
        # no share yet, it tells each what a job of its own would pay.)
        shares = node.getpoolinfo()["pplns_window_shares"]
        for w in self.workers if shares else [worker]:
            stats = node.getpoolworker(w)
            assert_equal(stats["in_payout_window"], w in paid)
            assert_equal(stats["expected_payment_sats"], paid.get(w, 0))
        result = node.submitminingshare(
            job["job_id"], worker, find_nonce(job, want_block=True)
        )
        assert result["accepted"] and result["block_found"], result
        self.sync_blocks()
        assert_equal(self.nodes[1].getbestblockhash(), result["block_hash"])
        assert_equal(
            self.nodes[1].getblock(result["block_hash"])["tx"][0],
            FromHex(CTransaction(), job["coinbase_tx_hex"]).txid_hex,
        )
        return paid

    def run_test(self):
        node = self.nodes[0]
        self.mocktime = int(time.time())

        self.log.info("Before any share a job pays the worker asking for it")
        assert "in_payout_window" not in node.getpoolworker(self.workers[0])
        self.root_worker = {}
        for worker in self.workers:
            job = node.getminingjob(worker)
            assert_equal(len(job["coinbase_outputs"]), 2)
            self.root_worker[job["coinbase_outputs"][0]["branch_root"]] = worker
            stats = node.getpoolworker(worker)
            assert_equal(stats["in_payout_window"], True)
            assert_equal(stats["expected_payment_sats"], job["worker_reward_sats"])
        assert_equal(len(self.root_worker), WORKERS)

        self.log.info("More workers than fit: the newest shares are paid")
        self.submit_shares(self.workers)
        paid = self.pool_block(self.workers[0])
        outputs = len(paid)
        assert_greater_than(WORKERS, outputs)
        assert_greater_than(outputs, 200)
        assert_equal(set(paid), set(self.workers[WORKERS - outputs :]))
        # Equal work is paid equally, but for the atoms left over.
        assert max(paid.values()) - min(paid.values()) < outputs
        ever_paid = set(paid)

        self.log.info("As shares come in the payments go round the workers")
        # The block's own share put worker 0 in; then the workers the first
        # block had no room for submit again.
        late = self.workers[: WORKERS - outputs]
        self.submit_shares(late)
        paid = self.pool_block(self.workers[-1])
        assert_equal(len(paid), outputs)
        assert set(late) <= set(paid)
        # The oldest shares paid by the first block are outside the window.
        assert self.workers[WORKERS - outputs] not in paid
        ever_paid |= set(paid)
        assert_equal(ever_paid, set(self.workers))

        # A worker with twice the shares in the window is paid twice as much.
        self.submit_shares(self.workers[:10])
        paid = self.pool_block(self.workers[100])
        assert_equal(len(paid), outputs)
        assert abs(paid[self.workers[5]] - 2 * paid[self.workers[50]]) <= 1

        self.log.info("Nothing is kept: a restarted pool starts from no shares")
        self.restart_node(0)
        self.connect_nodes(0, 1)
        assert_equal(node.getpoolinfo()["pplns_window_shares"], 0)
        paid = self.pool_block(self.workers[7])
        assert_equal(list(paid), [self.workers[7]])


if __name__ == "__main__":
    MiningPoolRecentSharesTest().main()
