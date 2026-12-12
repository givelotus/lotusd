#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Costly transactions never stop a miner on the launch issuance rules.

A block's coinbase may claim the subsidy plus half of the fees its
transactions paid. What a transaction costs to verify sets the fee it owes:
the relay fee a node asks, and the fee floor of the block that holds it,
which rises steeply as the block's cost nears its capacity of 2 cost units
per byte of the block size limit.

An earlier form of the rules took a burn that grew with the square of a
block's cost from the coinbase. A mempool of transactions that had each paid
the relay fee could together owe more than the coinbase could give, so no
valid coinbase existed and every block template failed. The fee floor is
owed by each transaction instead, and the miner's template takes only as many
as can pay it together, so a template always exists.

This test fills the mempool with that set: 190 transactions of 16 inputs,
each input running a script of two nested 256-round loops. One block's
scripts may be charged at most 2 cost units per byte of the block size
limit, 64,000,000 at 32 MB: eight of these transactions would fit. Each paid
the relay fee of a quiet chain, four times the base rate, which covers the
floor of a block that only a few of them fill. It checks that
- a block template holds as many as meet the fee floor together, by the
  rule's own formula, and fewer than the script budget has room for;
- getblocktemplate offers them to an external miner with the same claim;
- each coinbase claims exactly the subsidy plus half of the fees paid in
  its block;
- a second node accepts every block;
- the node mines all 190 and mining continues afterwards.
"""

import re

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS, build_v2_op_true_tx
from test_framework.authproxy import JSONRPCException
from test_framework.messages import COutPoint, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.v7tx import new_v7_tx, v2_op_true_txout, v2_txout, v7_input

ATOMS = 10**6
COIN_ATOMS = 6000 * ATOMS
INPUTS = 16
TRANSACTIONS = 190
# How many of them one block's script budget has room for.
SCRIPT_BUDGET_ROOM = 8
N256 = bytes.fromhex("00010000000000000000000000000000")
# Two nested loops of 256 rounds.
HEAVY = (
    b"\x10" + N256 + b"\x69" + b"\x10" + N256 + b"\x69"
    + bytes.fromhex("7960606060")
    + bytes.fromhex("6a796a4e")
)


class LaunchCostlyBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-testdisablehighbandwidthshorttx=0", "-acceptnonstdtxn=0"]] * 2

    def mine(self, count):
        return self.generatetoaddress(
            self.nodes[0],
            count,
            V2_OP_TRUE_ADDRESS,
            coinbase_version=7,
            sync_fun=self.sync_blocks,
        )

    def send_at_relay_fee(self, build, coins_removed=0):
        """Send build(fee) at the smallest fee the node relays. Returns
        (txid, fee). The transaction spends `coins_removed` more coins than
        it creates."""
        node = self.nodes[0]
        try:
            node.sendrawtransaction(build(0).serialize().hex(), 0)
        except JSONRPCException as refusal:
            assert "indexed-fee-too-low" in refusal.error["message"]
            fee = int(re.search(r"required=(\d+)", refusal.error["message"]).group(1))
            # The cost the node priced: the fee is ceil(cost * rate / 1000)
            # less the dust limit for each coin removed.
            rate = int(re.search(r"rate=(\d+)", refusal.error["message"]).group(1))
            cost_fee = fee + coins_removed * node.getfeerateinfo()["indexed_dust_limit_accepted"]
            self.last_cost = cost_fee * 1000 // rate
            assert_equal(-(-self.last_cost * rate // 1000), cost_fee)
        else:
            raise AssertionError("the node relayed a transaction that pays nothing")
        return node.sendrawtransaction(build(fee).serialize().hex(), 0), fee

    def per_block(self, cost, fees):
        """How many of the pending transactions, all of one cost and paying
        `fees`, the block built on the tip can hold: the longest run of the
        best payers in which the last still meets the fee floor,
        ceil(c * (base * K^10 + 2000 * S * C^9) / (1000 * K^10)), at the
        run's total cost C."""
        node = self.nodes[0]
        state = node.getblockmonetarystate(node.getbestblockhash())
        base, subsidy = state["next_fee_floor_base_per_kcu"], int(state["next_subsidy"])
        capacity = node.getfeerateinfo()["block_cost_capacity"]
        best = sorted(fees, reverse=True)[:SCRIPT_BUDGET_ROOM]
        count = 0
        for n in range(1, len(best) + 1):
            numerator = base * capacity**10 + 2000 * subsidy * (n * cost) ** 9
            if -(-cost * numerator // (1000 * capacity**10)) > best[n - 1]:
                break
            count = n
        return count

    def subsidy_and_claim(self, block_hash):
        """The subsidy of a block, from the monetary states it and its parent
        commit to, and what its coinbase claims."""
        node = self.nodes[0]
        block = node.getblock(block_hash, 2)
        parent = node.getblockmonetarystate(block["previousblockhash"])
        state = node.getblockmonetarystate(block_hash)
        subsidy = (
            int(parent["bootstrap_reserve"])
            - int(state["bootstrap_reserve"])
            + int(parent["tail_subsidy"])
        )
        claim = sum(int(out["value"] * ATOMS) for out in block["tx"][0]["vout"])
        return subsidy, claim

    def run_test(self):
        node, other = self.nodes
        funding = -(-TRANSACTIONS * INPUTS // 255)
        self.mine(100 + funding + 2)

        self.log.info("Fund coins locked by the costly script")
        leaf = lotus_v2_branch_leaf(HEAVY)
        coins = []
        for height in range(1, funding + 1):
            coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
            value = int(coinbase["vout"][0]["value"] * ATOMS)

            def fund(fee, coinbase=coinbase, value=value):
                tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [1])
                tx.vout = [v2_txout(COIN_ATOMS, leaf) for _ in range(255)]
                tx.vout.append(v2_op_true_txout(value - 255 * COIN_ATOMS - fee))
                return tx

            txid, _ = self.send_at_relay_fee(fund)
            coins += [(txid, index) for index in range(255)]
        self.mine(1)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Fill the mempool with costly transactions at the relay fee")
        sent = {}
        for number in range(TRANSACTIONS):
            spent = coins[number * INPUTS : (number + 1) * INPUTS]

            def spend(fee, spent=spent):
                tx = new_v7_tx()
                tx.vin = [
                    v7_input(COutPoint(int(txid, 16), index), HEAVY)
                    for txid, index in spent
                ]
                tx.vout = [v2_op_true_txout(INPUTS * COIN_ATOMS - fee)]
                return tx

            txid, fee = self.send_at_relay_fee(spend, INPUTS - 1)
            sent[txid] = fee
        assert_equal(len(node.getrawmempool()), TRANSACTIONS)
        # Each of these costs far more to verify than a payment does, and
        # the relay fee says so: about 109 XPI, where a payment owes 0.012.
        assert_greater_than(min(sent.values()), 100 * ATOMS)

        self.log.info("A template holds what meets the fee floor together")
        self.connect_nodes(0, 1)
        self.sync_blocks()
        # The cost of one of them, as the node priced it for the relay fee.
        cost = self.last_cost
        # Eight would fill nine tenths of the block's capacity.
        assert_greater_than(SCRIPT_BUDGET_ROOM * cost, 58_000_000)
        expected = self.per_block(cost, sent.values())
        assert 1 <= expected < SCRIPT_BUDGET_ROOM, expected
        template = node.getblocktemplate()
        assert_equal(len(template["transactions"]), expected)

        self.log.info("Each block claims half the fees of the transactions in it")
        left = dict(sent)
        first = True
        while left:
            expected = self.per_block(cost, left.values())
            mined = self.mine(1)[0]
            block = node.getblock(mined)
            assert_equal(block["nTx"], expected + 1)
            fees = sum(left.pop(txid) for txid in block["tx"][1:])
            subsidy, claim = self.subsidy_and_claim(mined)
            assert_equal(claim, subsidy + fees // 2)
            if first:
                # The template offered to an external miner named the same
                # transactions and the same claim.
                assert_equal(
                    sorted(tx["txid"] for tx in template["transactions"]),
                    sorted(block["tx"][1:]),
                )
                assert_equal(template["coinbasevalue"], claim)
                first = False
            assert_equal(other.getbestblockhash(), mined)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Mining continues")
        after = self.mine(2)[-1]
        subsidy, claim = self.subsidy_and_claim(after)
        assert_equal(claim, subsidy)
        assert_equal(other.getbestblockhash(), after)


if __name__ == "__main__":
    LaunchCostlyBlockTest().main()
