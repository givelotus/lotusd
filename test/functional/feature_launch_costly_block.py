#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Costly transactions never stop a miner on the launch issuance rules.

A block's coinbase may claim the subsidy plus half of the fees its
transactions paid. What a transaction costs to verify sets the fee a node asks
before it relays it, and nothing else: no rule compares a block's cost with
what the block burns.

An earlier form of the rules did. A block then owed a burn that grew with the
square of its cost, taken from the coinbase. A mempool of transactions that
had each paid the relay fee could together owe more than the coinbase could
give, so no valid coinbase existed and every block template failed.

This test fills the mempool with that set: 190 transactions of 16 inputs,
each input running a script of two nested 256-round loops. One block's
scripts may be charged at most 2 cost units per byte of the block size
limit, 64,000,000 at 32 MB, and a block is built up to that limit: eight of
these transactions fit and a ninth does not. It checks that
- a block template holds the eight that fit, never more;
- getblocktemplate offers them to an external miner with the same claim;
- each coinbase claims exactly the subsidy plus half of the fees paid in
  its block;
- a second node accepts every block;
- the node mines all 190, eight to a block, and mining continues afterwards.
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
PER_BLOCK = 8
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
        self.extra_args = [["-regtestlaunchissuance", "-acceptnonstdtxn=1"]] * 2

    def mine(self, count):
        return self.generatetoaddress(
            self.nodes[0],
            count,
            V2_OP_TRUE_ADDRESS,
            coinbase_version=7,
            sync_fun=self.sync_blocks,
        )

    def send_at_relay_fee(self, build):
        """Send build(fee) at the smallest fee the node relays. Returns
        (txid, fee)."""
        node = self.nodes[0]
        try:
            node.sendrawtransaction(build(0).serialize().hex(), 0)
        except JSONRPCException as refusal:
            assert "indexed-fee-too-low" in refusal.error["message"]
            fee = int(re.search(r"required=(\d+)", refusal.error["message"]).group(1))
        else:
            raise AssertionError("the node relayed a transaction that pays nothing")
        return node.sendrawtransaction(build(fee).serialize().hex(), 0), fee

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

            txid, fee = self.send_at_relay_fee(spend)
            sent[txid] = fee
        assert_equal(len(node.getrawmempool()), TRANSACTIONS)
        # Each of these costs far more to verify than a payment does, and
        # the relay fee says so: about 109 XPI, where a payment owes 0.012.
        assert_greater_than(min(sent.values()), 100 * ATOMS)

        self.log.info("A template holds what the script budget has room for")
        self.connect_nodes(0, 1)
        self.sync_blocks()
        template = node.getblocktemplate()
        assert_equal(len(template["transactions"]), PER_BLOCK)

        self.log.info("Each block claims half the fees of the transactions in it")
        left = dict(sent)
        first = True
        while left:
            mined = self.mine(1)[0]
            block = node.getblock(mined)
            assert_equal(block["nTx"], min(PER_BLOCK, len(left)) + 1)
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
