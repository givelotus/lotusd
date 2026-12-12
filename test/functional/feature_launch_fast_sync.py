#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that joins from a UTXO snapshot needs no fee history to check blocks.

On the launch issuance rules a block is checked against its parent's monetary
state and its own size limit alone: every transaction pays the block's fee
floor for its cost, and the coinbase claims at most the subsidy plus half of
the fees the block's transactions paid. The relay fee, four times that floor
on a quiet chain, is policy, priced from the chain tip; no block is invalid
for holding a transaction that pays less than it, down to the floor.

So a node that starts from a snapshot at a pivot block, and does not hold
those older states, checks every block in full: the blocks it connects above
the pivot and the blocks it verifies backwards below it.

This test builds a chain holding, below the pivot and above it, a transaction
that paid the relay fee, one that paid exactly the fee floor of its block (a
quarter of the relay fee) and one that paid half the relay fee. A second node
joins from the snapshot, follows the chain above the pivot and verifies it
back to genesis. The relay fee is priced by the state of the tip and the
sizes the last headers declare, so the joined node publishes the same rate
and asks the same fee as soon as it follows the chain.
"""

import re

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
    build_v2_op_true_tx,
)
from test_framework.messages import msg_getblockundo, msg_getutxoroots, msg_getutxoshard
from test_framework.p2p import p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ATOMS = 10**6
PIVOT = 180
TIP = 215


class LaunchFastSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-testdisablehighbandwidthshorttx=0", "-acceptnonstdtxn=0"]] * 2

    def setup_network(self):
        # The other node joins from headers and a snapshot, not from blocks.
        self.setup_nodes()

    def mine(self, count):
        self.generatetoaddress(
            self.nodes[0],
            count,
            V2_OP_TRUE_ADDRESS,
            coinbase_version=7,
            sync_fun=self.no_op,
        )

    def spend_coinbase(self, height, fee_of):
        """Spend the coinbase of `height`; fee_of(value, size) is the fee."""
        node = self.nodes[0]
        txid = node.getblock(node.getblockhash(height), 1)["tx"][0]
        value, size = self.coinbase_value_and_size(height)
        return build_v2_op_true_tx(int(txid, 16), 0, [value - fee_of(value, size)])

    def pay(self, height):
        """Spend the coinbase of `height`, leaving a tenth of it as the fee."""
        tx = self.spend_coinbase(height, lambda value, size: value // 10)
        return self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)

    def mine_unpaid(self, height, share):
        """Put a transaction the mempool refuses into a block of its own. It
        pays the fee floor of that block when `share` is 0, or `share` of
        the relay fee."""
        node = self.nodes[0]
        refused = node.testmempoolaccept(
            [self.spend_coinbase(height, lambda value, size: 0).serialize().hex()], 0
        )[0]
        details = refused.get("reject-details", refused["reject-reason"])
        relay = int(re.search(r"required=(\d+)", details).group(1))
        rate = int(re.search(r"rate=(\d+)", details).group(1))
        # The relay fee is ceil(cost * rate / 1000).
        cost = relay * 1000 // rate
        assert_equal(-(-cost * rate // 1000), relay)
        parent = node.getblockmonetarystate(node.getbestblockhash())
        # The floor of a block holding this transaction alone:
        # ceil(c * (base * K^10 + 2000 * S * c^9) / (1000 * K^10)).
        capacity = node.getfeerateinfo()["block_cost_capacity"]
        floor = -(
            -cost
            * (
                parent["next_fee_floor_base_per_kcu"] * capacity**10
                + 2000 * int(parent["next_subsidy"]) * cost**9
            )
            // (1000 * capacity**10)
        )
        fee = max(floor, int(relay * share))
        assert floor <= fee < relay
        tx = self.spend_coinbase(height, lambda value, size: fee)
        assert_raises_rpc_error(
            -26,
            "indexed-fee-too-low",
            node.sendrawtransaction,
            tx.serialize().hex(),
            0,
        )
        # One atom below the floor no block can hold.
        short = self.spend_coinbase(height, lambda value, size: floor - 1)
        assert_raises_rpc_error(
            -25,
            "bad-txns-fee-below-floor",
            self.generateblock,
            node,
            V2_OP_TRUE_ADDRESS,
            [short.serialize().hex()],
            coinbase_version=7,
            sync_fun=self.no_op,
        )
        # The miner takes it when told to; the block carries the real state
        # root, which the backwards verification below compares against.
        mined = self.generateblock(
            node,
            V2_OP_TRUE_ADDRESS,
            [tx.serialize().hex()],
            coinbase_version=7,
            sync_fun=self.no_op,
        )["hash"]
        assert_equal(node.getbestblockhash(), mined)
        assert tx.txid_hex in node.getblock(mined)["tx"]
        # generateblock adds the transaction to an empty template, so its
        # coinbase claims the subsidy alone: what left the bootstrap reserve
        # plus the parent's tail. A coinbase may claim less than its share of
        # the fees.
        state = node.getblockmonetarystate(mined)
        subsidy = (
            int(parent["bootstrap_reserve"])
            - int(state["bootstrap_reserve"])
            + int(parent["tail_subsidy"])
        )
        assert_equal(self.claim(mined), subsidy)
        return node.getblockcount()

    def claim(self, block_hash):
        coinbase = self.nodes[0].getblock(block_hash, 2)["tx"][0]
        return sum(int(out["value"] * ATOMS) for out in coinbase["vout"])

    def coinbase_value_and_size(self, height):
        node = self.nodes[0]
        coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)
        size = len(build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [value]).serialize())
        return value, size

    def run_test(self):
        source, joiner = self.nodes

        self.log.info("Build a chain with transactions at and below the relay fee below the pivot")
        self.mine(160)
        below = self.pay(1)
        self.mine(1)
        paid_below = source.getblockcount()
        assert below in source.getblock(source.getbestblockhash())["tx"]
        unpaid_heights = [
            self.mine_unpaid(3, 0),
            self.mine_unpaid(4, 0.5),
        ]
        self.mine(PIVOT - source.getblockcount())
        assert_equal(source.getblockcount(), PIVOT)

        self.log.info("Fetch the pivot's UTXO snapshot")
        pivot_hash = source.getblockhash(PIVOT)
        pivot_id = block_hash_to_v2_id(pivot_hash)
        peer = source.add_p2p_connection(FastSyncPeer())
        peer.send_and_ping(msg_getutxoroots(pivot_id))
        with p2p_lock:
            roots = peer.last_utxoroots
        assert roots is not None
        shards = [index for index, (tag, _) in enumerate(roots.shards) if tag != 0]
        for index in shards:
            peer.send_without_ping(msg_getutxoshard(pivot_id, 8, index))
        peer.sync_with_ping()
        with p2p_lock:
            shard_hex = [peer.utxoshards[(8, index)].raw_payload.hex() for index in shards]

        self.log.info("Extend the chain with the same three kinds above the pivot")
        self.mine(4)
        above = self.pay(2)
        self.mine(1)
        assert above in source.getblock(source.getbestblockhash())["tx"]
        unpaid_heights += [
            self.mine_unpaid(5, 0),
            self.mine_unpaid(6, 0.5),
        ]
        assert unpaid_heights[1] < PIVOT < unpaid_heights[2]
        self.mine(TIP - source.getblockcount())

        self.log.info("Join from headers and the snapshot")
        for height in range(1, PIVOT + 1):
            joiner.submitheader(
                source.getblockheader(source.getblockhash(height), False)
            )
        # The pivot's own coinbase coins are not in its coin tree: they
        # come from the pivot block.
        joined = joiner.setfastsyncpivot(
            pivot_hash,
            roots.raw_payload.hex(),
            shard_hex,
            source.getblock(pivot_hash, 0),
        )
        assert_equal(joined["earliest_verified_height"], PIVOT)
        assert_equal(joined["fast_sync_active"], True)

        self.log.info("Follow the chain above the pivot")
        for height in range(PIVOT + 1, TIP + 1):
            block = source.getblock(source.getblockhash(height), 0)
            assert_equal(joiner.submitblock(block), None)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        # The relay fee of the next block is priced by the state of the tip
        # alone, which this node holds as soon as it follows the chain: it
        # publishes the same rate as the node that has the whole history and
        # asks the same fee, before it has verified anything below the pivot.
        assert_equal(
            joiner.getfeerateinfo()["indexed_feerate_per_kcu"],
            source.getfeerateinfo()["indexed_feerate_per_kcu"],
        )
        assert_equal(joiner.getfeerateinfo()["indexed_feerate_height"], TIP)
        underpaid = self.spend_coinbase(7, lambda value, size: size)
        assert_raises_rpc_error(
            -26,
            "indexed-fee-too-low",
            joiner.sendrawtransaction,
            underpaid.serialize().hex(),
            0,
        )

        def history(height):
            """What a peer serves to verify block `height` backwards."""
            block_hash = source.getblockhash(height)
            block_id = block_hash_to_v2_id(block_hash)
            peer.send_and_ping(msg_getblockundo(block_id))
            with p2p_lock:
                undo = peer.blockundos[block_id]
            return block_hash, undo.raw_payload.hex(), source.getblock(block_hash, 0)

        self.log.info("Verify backwards to genesis, across the transactions below the relay fee")
        for height in range(PIVOT, 0, -1):
            result = joiner.peelfastsyncblock(*history(height))
            assert_equal(result["earliest_verified_height"], height - 1)
        info = joiner.getblockchaininfo()
        assert_equal(info["fast_sync_active"], False)
        assert_equal(info["earliest_verified_height"], 0)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        self.log.info("The joined node asks the relay fee and mines on")
        cheap = self.spend_coinbase(7, lambda value, size: size)
        assert_raises_rpc_error(
            -26,
            "indexed-fee-too-low",
            joiner.sendrawtransaction,
            cheap.serialize().hex(),
            0,
        )
        paid = self.spend_coinbase(7, lambda value, size: value // 10)
        txid = joiner.sendrawtransaction(paid.serialize().hex(), 0)
        mined = self.generatetoaddress(
            joiner, 1, V2_OP_TRUE_ADDRESS, coinbase_version=7, sync_fun=self.no_op
        )[0]
        assert txid in joiner.getblock(mined)["tx"]
        assert_equal(source.submitblock(joiner.getblock(mined, 0)), None)
        assert_equal(source.getbestblockhash(), mined)


if __name__ == "__main__":
    LaunchFastSyncTest().main()
