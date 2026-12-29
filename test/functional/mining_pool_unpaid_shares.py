#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A pool with more workers than a coinbase has outputs.

The pool keeps the shares it has not paid. Each block pays every worker for an
eighth of its own, those with the most first when they do not all fit, and
takes what it paid for: every share is paid once. The unpaid shares outlive a restart and follow the chain through
a reorganisation, and a node does not start its pool on a damaged file.
"""

import time

from mining_pool_native_payouts import native_identity
from test_framework.messages import CBlockHeader, CTransaction, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than

WORKERS = 230
MAX_COINBASE_BYTES = 10_000
MAX_TX_OUTPUTS = 256
POW_LIMIT = (1 << 255) - 1


def share_weight(job):
    """The weight the pool gives a share of the job: the difficulty of the
    worker's share target, in units of 1/65536."""
    return min(max(1, POW_LIMIT // max(1, int(job["share_target"], 16) >> 16)), 1 << 48)


def unpaid_weight(stats):
    """The unpaid weight in pool statistics: a decimal string, as weights
    can be too large for a JSON number."""
    text = stats["unpaid_weight"]
    assert isinstance(text, str) and text.isdecimal() and text == str(int(text)), text
    return int(text)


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


class MiningPoolUnpaidSharesTest(BitcoinTestFramework):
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
        """Move the nodes' clocks a minute on, so that the pool does not
        take the workers' shares for fast ones and raise their difficulty
        at a rate that depends on the machine running the test."""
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
            self.submitted[worker] += share_weight(job)

    def unpaid(self):
        """The unpaid weight of each worker, having checked the pool's
        totals against it."""
        node = self.nodes[0]
        unpaid = {w: unpaid_weight(node.getpoolworker(w)) for w in self.workers}
        info = node.getpoolinfo()
        assert_equal(unpaid_weight(info), sum(unpaid.values()))
        assert_equal(info["unpaid_recipients"], sum(1 for u in unpaid.values() if u))
        return unpaid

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

    def pool_block(self, worker, sync=True):
        """The pool finds a block on a job of `worker`. Returns its hash and
        what its coinbase paid, by worker, having checked that it paid for
        work that was unpaid and that the work is unpaid no longer."""
        node = self.nodes[0]
        self.let_time_pass()
        before = self.unpaid()
        job = node.getminingjob(worker)
        paid = self.payments(job)
        # What the pool tells each worker is what the block pays it.
        for w in self.workers:
            stats = node.getpoolworker(w)
            assert_equal(stats["paid_next_block"], w in paid)
            assert_equal(stats["expected_payment_sats"], paid.get(w, 0))
        result = node.submitminingshare(
            job["job_id"], worker, find_nonce(job, want_block=True)
        )
        assert result["accepted"] and result["block_found"], result
        self.submitted[worker] += share_weight(job)
        if sync:
            self.sync_blocks()
            assert_equal(self.nodes[1].getbestblockhash(), result["block_hash"])
            assert_equal(
                self.nodes[1].getblock(result["block_hash"])["tx"][0],
                FromHex(CTransaction(), job["coinbase_tx_hex"]).txid_hex,
            )

        # The work the block took: of those it paid and of nobody else, and
        # each was paid by the weight of its work taken.
        before[worker] += share_weight(job)
        after = self.unpaid()
        taken = {w: before[w] - after[w] for w in self.workers}
        assert all(t >= 0 for t in taken.values())
        assert_equal({w for w, t in taken.items() if t}, set(paid))
        total = sum(taken.values())
        reward = job["worker_reward_sats"]
        most = max(paid, key=lambda w: taken[w])
        for w, amount in paid.items():
            exact = reward * taken[w] // total
            assert amount == exact or (
                taken[w] == taken[most] and 0 < amount - exact < len(paid)
            ), (amount, exact)
            self.taken[w] += taken[w]
            self.paid[w] += amount
        return result["block_hash"], paid, share_weight(job)

    def run_test(self):
        node, peer = self.nodes
        self.mocktime = int(time.time())
        self.submitted = {w: 0 for w in self.workers}
        self.taken = {w: 0 for w in self.workers}
        self.paid = {w: 0 for w in self.workers}
        unpaid_file = node.chain_path / "pool_unpaid_shares.dat"

        self.log.info("Before any share a job pays the worker asking for it")
        self.root_worker = {}
        for worker in self.workers:
            job = node.getminingjob(worker)
            assert_equal(len(job["coinbase_outputs"]), 2)
            self.root_worker[job["coinbase_outputs"][0]["branch_root"]] = worker
            stats = node.getpoolworker(worker)
            assert_equal(stats["unpaid_weight"], "0")
            assert_equal(stats["paid_next_block"], True)
            assert_equal(stats["expected_payment_sats"], job["worker_reward_sats"])
        assert_equal(len(self.root_worker), WORKERS)
        assert_equal(node.getpoolinfo()["unpaid_recipients"], 0)

        self.log.info("Shares are kept unpaid")
        self.submit_shares(self.workers)
        assert_equal(self.unpaid(), self.submitted)
        submitted = dict(self.submitted)

        self.log.info("A block pays as many recipients as fit and takes their work")
        _, paid, _ = self.pool_block(self.workers[0])
        outputs = len(paid)
        assert_greater_than(WORKERS, outputs)
        assert_greater_than(outputs, 200)
        assert_equal(node.getpoolinfo()["payout_round"], 1)
        # It paid each for an eighth of its unpaid work.
        for worker in paid:
            assert_equal(self.taken[worker], (submitted[worker] + 7) // 8)
        # The workers it had no room for are paid by the next.
        late = set(self.workers) - set(paid)
        _, paid, _ = self.pool_block(self.workers[1])
        assert late <= set(paid)

        self.log.info("The unpaid shares outlive a restart")
        self.submit_shares(self.workers[10:20])
        before = self.unpaid()
        info = node.getpoolinfo()
        self.restart_node(0)
        self.connect_nodes(0, 1)
        assert_equal(self.unpaid(), before)
        assert_equal(node.getpoolinfo()["payout_round"], info["payout_round"])
        _, paid, _ = self.pool_block(self.workers[2])
        assert_greater_than(len(paid), 1)

        self.log.info("A pool block reorganised out gives its shares back")
        self.disconnect_nodes(0, 1)
        totals = dict(self.taken), dict(self.paid)
        before = self.unpaid()
        orphan, _, weight = self.pool_block(self.workers[3], sync=False)
        with_orphan = self.unpaid()
        # The share that found the block is unpaid work either way.
        before[self.workers[3]] += weight
        assert before != with_orphan
        longer = peer.rpc.generatetoaddress(2, self.operator[0], 1_000_000, 7)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), longer[-1])
        assert_equal(self.unpaid(), before)

        self.log.info("And takes them again when the chain returns to it")
        node.invalidateblock(longer[0])
        assert_equal(node.getbestblockhash(), orphan)
        assert_equal(self.unpaid(), with_orphan)
        node.reconsiderblock(longer[0])
        assert_equal(node.getbestblockhash(), longer[-1])
        assert_equal(self.unpaid(), before)
        self.taken, self.paid = totals

        self.log.info("Everyone is paid, and no share twice")
        finder = self.workers[0]
        waiting = set(self.workers)
        for _ in range(20):
            _, paid, _ = self.pool_block(finder)
            waiting -= set(paid)
        assert not waiting, waiting
        for worker, unpaid in self.unpaid().items():
            assert_equal(self.taken[worker] + unpaid, self.submitted[worker])

        self.log.info("A node does not start its pool on a damaged file")
        unpaid = self.unpaid()
        self.stop_node(0)
        saved = unpaid_file.read_bytes()
        for damaged in [saved[: len(saved) // 2], b"", saved[:-1] + bytes([saved[-1] ^ 1])]:
            unpaid_file.write_bytes(damaged)
            node.assert_start_raises_init_error(
                expected_msg="Cannot use the file of unpaid pool shares",
                match=ErrorMatch.PARTIAL_REGEX,
            )
            assert_equal(unpaid_file.read_bytes(), damaged)
        # It says so before it loads or reindexes the chain: this asmap file,
        # which is not there, is looked for between the two.
        node.assert_start_raises_init_error(
            extra_args=[*self.extra_args[0], "-asmap=missing", "-reindex"],
            expected_msg="Cannot use the file of unpaid pool shares",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        unpaid_file.write_bytes(saved)
        self.start_node(0)
        assert_equal(self.unpaid(), unpaid)


if __name__ == "__main__":
    MiningPoolUnpaidSharesTest().main()
