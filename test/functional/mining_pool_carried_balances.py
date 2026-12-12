#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A pool with more workers than a coinbase has outputs.

Every worker is credited by every pool block and paid by the blocks that
have room for it. What is still owed is carried in a ledger that outlives a
restart and follows the chain through a reorganisation.
"""

from mining_pool_native_payouts import native_identity
from test_framework.messages import CBlockHeader, CTransaction, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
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


class MiningPoolCarriedBalancesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.operator = native_identity(1)
        self.workers = [native_identity(1000 + i)[0] for i in range(WORKERS)]
        self.extra_args = [
            [f"-pooladdress={self.operator[0]}", "-gbtwithoutpeers=1"],
            ["-miningpool=0"],
        ]

    def balances(self):
        """What the pool owes each worker; negative when it was paid ahead."""
        node = self.nodes[0]
        result = {}
        for worker in self.workers:
            stats = node.getpoolworker(worker)
            assert stats["owed_sats"] == 0 or stats["paid_ahead_sats"] == 0
            result[worker] = stats["owed_sats"] - stats["paid_ahead_sats"]
        info = node.getpoolinfo()
        assert_equal(
            info["ledger_owed_sats"], sum(max(b, 0) for b in result.values())
        )
        assert_equal(
            info["ledger_creditors"], sum(b > 0 for b in result.values())
        )
        assert_equal(
            info["ledger_paid_ahead"], sum(b < 0 for b in result.values())
        )
        # The pool holds nothing: what is owed was paid ahead to others.
        assert_equal(sum(result.values()), 0)
        return result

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

    def submit_shares(self):
        """Every worker submits a share that is not a block."""
        node = self.nodes[0]
        for worker in self.workers:
            job = node.getminingjob(worker)
            result = node.submitminingshare(
                job["job_id"], worker, find_nonce(job, want_block=False)
            )
            assert result["accepted"] and not result["block_found"], result

    def pool_block(self, worker):
        """The pool finds a block on a job of `worker`. Returns the block,
        what its coinbase paid and what it credited, by worker."""
        node = self.nodes[0]
        before = self.balances()
        job = node.getminingjob(worker)
        paid = self.payments(job)
        result = node.submitminingshare(
            job["job_id"], worker, find_nonce(job, want_block=True)
        )
        assert result["accepted"] and result["block_found"], result
        assert_equal(node.getbestblockhash(), result["block_hash"])
        assert_equal(
            node.getblock(result["block_hash"])["tx"][0],
            FromHex(CTransaction(), job["coinbase_tx_hex"]).txid_hex,
        )
        after = self.balances()
        credited = {
            w: after[w] - before[w] + paid.get(w, 0) for w in self.workers
        }
        # The block credits its whole worker reward, to workers only, and a
        # balance moves by nothing but its credit and its payment.
        assert all(credit >= 0 for credit in credited.values())
        assert_equal(sum(credited.values()), job["worker_reward_sats"])
        for w in self.workers:
            self.credited[w] += credited[w]
            self.paid[w] += paid.get(w, 0)
            assert_equal(self.credited[w] - self.paid[w], after[w])
        return result["block_hash"], paid, credited

    def run_test(self):
        node, peer = self.nodes
        self.credited = {w: 0 for w in self.workers}
        self.paid = {w: 0 for w in self.workers}

        self.log.info("Before any share a job pays the worker asking for it")
        self.root_worker = {}
        for worker in self.workers:
            outputs = node.getminingjob(worker)["coinbase_outputs"]
            assert_equal(len(outputs), 2)
            self.root_worker[outputs[0]["branch_root"]] = worker
        assert_equal(len(self.root_worker), WORKERS)
        assert_equal(node.getpoolinfo()["ledger_creditors"], 0)

        self.log.info("More workers than fit still get a job")
        self.submit_shares()
        job = node.getminingjob(self.workers[0])
        first_paid = self.payments(job)
        outputs = len(first_paid)
        assert_greater_than(WORKERS, outputs)
        assert_greater_than(outputs, 200)
        # A job alone changes nothing.
        assert_equal(node.getpoolinfo()["ledger_creditors"], 0)

        self.log.info("Its blocks credit everyone and pay those that fit")
        _, paid, credited = self.pool_block(self.workers[0])
        assert_equal(paid, first_paid)
        assert all(credit > 0 for credit in credited.values())
        unpaid = [w for w in self.workers if w not in paid]
        balances = self.balances()
        for worker in unpaid:
            assert_equal(balances[worker], credited[worker])
        assert_equal(node.getpoolinfo()["ledger_creditors"], len(unpaid))

        _, paid, _ = self.pool_block(self.workers[1])
        # The workers the first block had no room for come first, and are
        # paid everything they are owed.
        balances = self.balances()
        for worker in unpaid:
            assert_greater_than(paid[worker], 0)
            assert balances[worker] <= 0
        self.sync_blocks()

        self.log.info("What is owed outlives a restart")
        before = self.balances()
        info = node.getpoolinfo()
        assert_greater_than(info["ledger_creditors"], 0)
        self.restart_node(0)
        assert_equal(self.balances(), before)
        for key in ["ledger_owed_sats", "ledger_creditors", "ledger_paid_ahead"]:
            assert_equal(node.getpoolinfo()[key], info[key])
        # The shares are gone with the old process: the worker asking is
        # credited the whole reward, and those owed are paid from it.
        owed = {w: b for w, b in before.items() if b > 0}
        asking = min(self.workers, key=lambda w: before[w])
        _, paid, credited = self.pool_block(asking)
        assert_equal(credited[asking], sum(credited.values()))
        for worker, amount in owed.items():
            assert_equal(paid[worker], amount)
        self.connect_nodes(0, 1)
        self.sync_blocks()

        self.log.info("A pool block reorganised out is taken back")
        self.submit_shares()
        self.disconnect_nodes(0, 1)
        before = self.balances()
        totals = dict(self.credited), dict(self.paid)
        orphan, _, _ = self.pool_block(self.workers[2])
        with_orphan = self.balances()
        assert before != with_orphan
        longer = peer.rpc.generatetoaddress(2, self.operator[0], 1_000_000, 7)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), longer[-1])
        assert_equal(self.balances(), before)
        self.credited, self.paid = totals

        self.log.info("And entered again when the chain returns to it")
        node.invalidateblock(longer[0])
        assert_equal(node.getbestblockhash(), orphan)
        assert_equal(self.balances(), with_orphan)
        node.reconsiderblock(longer[0])
        assert_equal(node.getbestblockhash(), longer[-1])
        assert_equal(self.balances(), before)

        self.log.info("The next pool block pays as if it had never been")
        self.pool_block(self.workers[3])
        self.restart_node(0)
        assert_equal(
            self.balances(),
            {w: self.credited[w] - self.paid[w] for w in self.workers},
        )
        for worker in self.workers:
            # Every worker has been paid, and nothing twice: what it was
            # paid and what it is owed are what it was credited.
            assert_greater_than(self.paid[worker], 0)

        self.log.info("A node does not start its pool on a damaged ledger")
        owed = self.balances()
        assert_greater_than(node.getpoolinfo()["ledger_creditors"], 0)
        self.stop_node(0)
        ledger = node.chain_path / "pool_ledger.dat"
        saved = ledger.read_bytes()
        for damaged in [saved[: len(saved) // 2], b"", saved[:-1] + b"\x00"]:
            ledger.write_bytes(damaged)
            node.assert_start_raises_init_error(
                expected_msg="Cannot use the pool ledger",
                match=ErrorMatch.PARTIAL_REGEX,
            )
            assert_equal(ledger.read_bytes(), damaged)
        ledger.write_bytes(saved)
        self.start_node(0)
        assert_equal(self.balances(), owed)


if __name__ == "__main__":
    MiningPoolCarriedBalancesTest().main()
