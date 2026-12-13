#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""The consensus fee floor of a block, on two nodes.

Every transaction of a block pays, beyond its token burn, at least its cost
at a rate fixed by the whole block:

    ceil(c * (base * K^10 + 2000 * S * C^9) / (1000 * K^10)) atoms

for a transaction of cost c, where K is the block's capacity (2 cost units
for each byte of its size limit), C the cost of its transactions other than
the coinbase, S its subsidy and base the indexed base rate per 1,000 cost
units. The nodes run the launch rules with a block size limit of 100,000
bytes, so K is 200,000 cost units and a few large transactions fill a
quarter or a half of a block.

- a quiet block is cheap: a payment alone in its block owes little more than
  the base rate, a quarter of the relay fee, to the atom;
- a block a quarter full and a block half full need the fees the formula
  gives, to the atom: with every transaction paying exactly the floor the
  block is mined and the other node accepts it, and with one transaction one
  atom short no block can be built;
- the same transactions, paying what a quiet block asks, cannot fill a block:
  the miner's own template leaves out what the floor does not allow, and a
  block built to hold them all is refused;
- a miner cannot pad its own block for nothing: its zero-fee transactions are
  refused in a block it builds, and by the other node in a block it submits;
- the relay rate follows recent fullness: after half-full blocks the node
  asks more than the quiet rate;
- a coinbase of more than 10,000 bytes is refused.
"""

import re

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import COutPoint, CTxOut, id_order, lotus_v2_branch_leaf
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.txtools import pad_tx
from test_framework.util import assert_equal, assert_greater_than
from test_framework.v7tx import (
    V2_OP_TRUE,
    MiniWalletV7,
    new_v7_tx,
    regtest_native_address,
    v2_op_true_txout,
    v7_input,
)

SIZE_LIMIT = 100_000
CAPACITY = 2 * SIZE_LIMIT
MAX_COINBASE_BYTES = 10_000
# Outputs of the large transactions: about 9,000 bytes each.
WIDE = 200


def floor_fee(cost, block_cost, base, subsidy):
    """What a transaction of `cost` owes in a block of `block_cost`."""
    numerator = base * CAPACITY**10 + 2000 * subsidy * block_cost**9
    return -(-cost * numerator // (1000 * CAPACITY**10))


class LaunchFeeFloorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
                f"-regtestblocksizefloor={SIZE_LIMIT}",
            ]
        ] * 2
        self.rpc_timeout = 240

    def build(self, utxo, fee, outputs=1):
        tx = new_v7_tx()
        tx.vin = [v7_input(COutPoint(int(utxo["txid"], 16), utxo["vout"]), V2_OP_TRUE)]
        each = (utxo["value"] - fee) // outputs
        tx.vout = [v2_op_true_txout(each) for _ in range(outputs - 1)]
        tx.vout.append(v2_op_true_txout(utxo["value"] - fee - each * (outputs - 1)))
        return tx

    def cost_of(self, tx):
        """The cost the node prices a transaction at, read back from the fee
        it asks: the relay fee is ceil(cost * rate / 1000) for a transaction
        that makes no token output and removes no coin."""
        refused = self.nodes[0].testmempoolaccept([tx.serialize().hex()], 0)[0]
        assert_equal(refused["allowed"], False)
        details = refused.get("reject-details", refused["reject-reason"])
        required = int(re.search(r"required=(\d+)", details).group(1))
        rate = int(re.search(r"rate=(\d+)", details).group(1))
        cost = required * 1000 // rate
        assert_equal(-(-cost * rate // 1000), required)
        assert_greater_than(rate, 1000)
        return cost

    def next_block(self):
        """The base rate and subsidy of the block built on the tip."""
        node = self.nodes[0]
        state = node.getblockmonetarystate(node.getbestblockhash())
        info = node.getfeerateinfo()
        assert_equal(info["block_cost_capacity"], CAPACITY)
        return state["next_fee_floor_base_per_kcu"], int(state["next_subsidy"])

    @staticmethod
    def in_order(txs):
        """Raw transactions in the order a block holds them, by txid."""
        return [tx.serialize().hex() for tx in sorted(txs, key=lambda tx: id_order(tx.txid_hex))]

    def mine_only(self, txs):
        """A block holding exactly these transactions, on both nodes."""
        return self.generateblock(
            self.nodes[0],
            output=self.address,
            transactions=self.in_order(txs),
        )["hash"]

    def refused(self, txs, reason="bad-txns-fee-below-floor"):
        """No block can be built that holds these transactions."""
        tip = self.nodes[0].getbestblockhash()
        try:
            self.generateblock(
                self.nodes[0],
                output=self.address,
                transactions=self.in_order(txs),
                sync_fun=self.no_op,
            )
        except JSONRPCException as e:
            assert reason in e.error["message"], e.error
        else:
            raise AssertionError("a block below the fee floor was mined")
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)

    def run_test(self):
        node, peer = self.nodes
        wallet = MiniWalletV7(node)
        self.address = regtest_native_address(lotus_v2_branch_leaf(V2_OP_TRUE))
        self.generate(wallet, 130)
        quiet = node.getfeerateinfo()
        self.log.info(f"Quiet chain: {quiet}")
        assert_equal(peer.getfeerateinfo(), quiet)
        base, subsidy = self.next_block()
        # At launch the base is 3,700 and falls slowly with the bootstrap.
        assert 3_690 <= base <= 3_700
        # The floor rate is the base, rounded up over the little the last
        # blocks held, and the relay rate four times the base.
        assert_equal(quiet["floor_feerate_per_kcu"], base + 1)
        assert_equal(quiet["indexed_feerate_per_kcu"], 4 * base)
        assert_greater_than(1_000, quiet["recent_block_cost"])

        self.log.info("A quiet block is cheap")
        utxo = wallet.get_utxo()
        small = self.cost_of(self.build(utxo, 1))
        alone = floor_fee(small, small, base, subsidy)
        # 3.7 atoms per cost unit: a quarter of the relay fee.
        assert_equal(alone, -(-small * base // 1000) + (small * base % 1000 == 0))
        relay = -(-small * quiet["indexed_feerate_accepted_per_kcu"] // 1000)
        assert alone * 4 - 4 <= relay <= alone * 4
        self.refused([self.build(utxo, alone - 1)])
        self.refused([self.build(utxo, 0)])
        block = self.mine_only([self.build(utxo, alone)])
        assert_equal(len(node.getblock(block)["tx"]), 2)
        assert_equal(peer.getbestblockhash(), block)

        wide = self.cost_of(self.build(wallet.get_utxo(), 1, WIDE))
        self.log.info(f"A payment costs {small}, a wide transaction {wide}")
        for share, count in (("a quarter", -(-CAPACITY // (4 * wide))),
                             ("half", -(-CAPACITY // (2 * wide)))):
            base, subsidy = self.next_block()
            block_cost = count * wide
            owed = floor_fee(wide, block_cost, base, subsidy)
            quiet_fee = floor_fee(wide, wide, base, subsidy)
            self.log.info(
                f"A block {share} full ({count} transactions, {block_cost} of "
                f"{CAPACITY} cost units) asks {owed} atoms of each, "
                f"{count * owed / subsidy:.6f} of a block reward in all; "
                f"alone each would owe {quiet_fee}"
            )
            assert_greater_than(owed, quiet_fee)
            coins = [wallet.get_utxo() for _ in range(count)]

            def paying(fees):
                return [self.build(coin, fee, WIDE) for coin, fee in zip(coins, fees)]

            # What a quiet block asks does not fill a block.
            self.refused(paying([quiet_fee] * count))
            # One transaction one atom short.
            self.refused(paying([owed] * (count - 1) + [owed - 1]))
            # A miner's own transactions paying nothing, beside paying ones.
            self.refused(paying([owed] * (count - 1) + [0]))
            # The miner's own template takes what the floor allows: here the
            # transactions pay the relay fee of a quiet chain, far below the
            # fuller block's floor, so only some of them are taken.
            relay_fee = -(-wide * node.getfeerateinfo()["indexed_feerate_per_kcu"] // 1000)
            if relay_fee < owed:
                pending = paying([relay_fee] * count)
                for tx in pending:
                    node.sendrawtransaction(tx.serialize().hex(), 0)
                template = node.getblocktemplate()["transactions"]
                taken = len(template)
                assert 0 < taken < count, (taken, count)
                assert floor_fee(wide, taken * wide, base, subsidy) <= relay_fee
                assert floor_fee(wide, (taken + 1) * wide, base, subsidy) > relay_fee
                mined = self.generatetoaddress(node, 1, self.address)[0]
                assert_equal(len(node.getblock(mined)["tx"]), 1 + taken)
                # Its coinbase claims the subsidy and the unburned half of
                # the fees.
                coinbase = node.getblock(mined, 2)["tx"][0]
                claimed = sum(int(out["value"] * 10**6) for out in coinbase["vout"])
                assert_equal(claimed, subsidy + taken * relay_fee // 2)
                assert_equal(len(node.getrawmempool()), count - taken)
                # Clear the rest, a block at a time, for the exact block below.
                while node.getrawmempool():
                    self.generatetoaddress(node, 1, self.address)
                coins = [wallet.get_utxo() for _ in range(count)]
                base, subsidy = self.next_block()
                owed = floor_fee(wide, block_cost, base, subsidy)
            # Exactly the floor: mined, and accepted by the other node.
            block = self.mine_only(paying([owed] * count))
            assert_equal(len(node.getblock(block)["tx"]), 1 + count)
            assert_equal(peer.getbestblockhash(), block)

        self.log.info("The relay rate follows recent fullness")
        loaded = node.getfeerateinfo()
        self.log.info(f"After fuller blocks: {loaded}")
        assert_greater_than(loaded["recent_block_cost"], quiet["recent_block_cost"])
        assert_greater_than(loaded["indexed_feerate_per_kcu"], quiet["indexed_feerate_per_kcu"])
        assert_greater_than(loaded["floor_feerate_per_kcu"], quiet["floor_feerate_per_kcu"])
        assert_equal(peer.getfeerateinfo(), loaded)
        # And comes back once the window of ten tips holds quiet blocks only.
        self.generatetoaddress(node, 20, self.address)
        assert_equal(node.getfeerateinfo()["indexed_feerate_per_kcu"], 4 * self.next_block()[0])

        self.log.info("A coinbase over 10,000 bytes is refused")
        height = node.getblockcount() + 1
        tip = int(node.getbestblockhash(), 16)
        tip_time = node.getblockheader(node.getbestblockhash())["time"]

        def block_with_coinbase_of(size):
            coinbase = create_coinbase(height)
            pad_tx(coinbase)
            coinbase.vout[0].nValue = 0
            while len(coinbase.serialize()) + 2_600 < size:
                coinbase.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(2_000)])))
            # An output with d >= 256 bytes of data is d + 15 bytes.
            coinbase.vout.append(
                CTxOut(0, CScript([OP_RETURN, bytes(size - len(coinbase.serialize()) - 15)]))
            )
            assert_equal(len(coinbase.serialize()), size)
            block = create_block(tip, coinbase, tip_time + 1, height=height)
            block.solve()
            return block

        over = block_with_coinbase_of(MAX_COINBASE_BYTES + 1)
        assert_equal(node.submitblock(over.serialize().hex()), "bad-cb-size")
        assert_equal(node.getblockcount(), height - 1)
        exact = block_with_coinbase_of(MAX_COINBASE_BYTES)
        # A block is announced to peers with its coinbase. The largest
        # coinbase a block may hold is announced like any other: the second
        # node takes the block from that announcement at once, with no later
        # block to bring it along.
        other = self.nodes[1]
        with other.assert_debug_log(
            ["received: sealedheader", f"UpdateTip: new best={exact.hash_hex}"],
            timeout=10,
        ):
            assert_equal(node.submitblock(exact.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), exact.hash_hex)
        assert_equal(other.getbestblockhash(), exact.hash_hex)
        assert_equal(other.getblockcount(), height)


if __name__ == "__main__":
    LaunchFeeFloorTest().main()
