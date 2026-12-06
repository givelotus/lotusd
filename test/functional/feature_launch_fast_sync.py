#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node that joins from a UTXO snapshot enforces the indexed byte-fee floor.

On the launch issuance rules the byte fee of block g is priced by the monetary
state COINBASE_MATURITY blocks before its parent. A node that starts from a
snapshot at a pivot block does not hold that state for the blocks around the
pivot: not for the blocks it verifies backwards below the pivot, and not for
the first COINBASE_MATURITY blocks it connects above it. It accepts those
blocks with the byte-fee floor left open, and closes it when the backwards
verification authenticates the pricing state: verifying block h authenticates
the state of block h - 1, and the node then checks the byte fees of block
h + COINBASE_MATURITY again before it records the step.

This test follows a valid chain through both cases: a fee-paying transaction
below the pivot and one above it, each checked again as the pricing state is
reached, down to genesis.

It then gives a second joining node a block above the pivot holding a
transaction below the byte-fee floor. The node cannot tell while the floor is
open and connects it. Its backwards verification stops at the step that
authenticates the pricing state, before and after a restart, so that node
never reports the chain as verified.
"""

from p2p_v2_fast_sync_and_reverse_peel import (
    V2_OP_TRUE_ADDRESS,
    FastSyncPeer,
    block_hash_to_v2_id,
    build_v2_op_true_tx,
)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import msg_getblockundo, msg_getutxoroots, msg_getutxoshard
from test_framework.p2p import p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

COINBASE_MATURITY = 100
ATOMS = 10**6
PIVOT = 180
TIP = 215


class LaunchFastSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-regtestlaunchissuance", "-acceptnonstdtxn=1"]] * 3

    def setup_network(self):
        # The other nodes join from headers and a snapshot, not from blocks.
        self.setup_nodes()

    def mine(self, count):
        self.generatetoaddress(
            self.nodes[0],
            count,
            V2_OP_TRUE_ADDRESS,
            coinbase_version=7,
            sync_fun=self.no_op,
        )

    def pay(self, height):
        """Spend the coinbase of `height`, leaving a tenth of it as the fee."""
        node = self.nodes[0]
        coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
        value = int(coinbase["vout"][0]["value"] * ATOMS)
        tx = build_v2_op_true_tx(int(coinbase["txid"], 16), 0, [value - value // 10])
        return node.sendrawtransaction(tx.serialize().hex(), 0)

    def run_test(self):
        source, joiner, misled = self.nodes

        self.log.info("Build a chain with a fee-paying transaction below the pivot")
        self.mine(160)
        below = self.pay(1)
        self.mine(1)
        paid_below = source.getblockcount()
        assert below in source.getblock(source.getbestblockhash())["tx"]
        self.mine(PIVOT - paid_below)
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

        self.log.info("Extend the chain with a fee-paying transaction above the pivot")
        self.mine(4)
        above = self.pay(2)
        self.mine(1)
        paid_above = source.getblockcount()
        assert above in source.getblock(source.getbestblockhash())["tx"]
        self.mine(TIP - paid_above)

        self.log.info("Join from headers and the snapshot")
        for node in (joiner, misled):
            for height in range(1, PIVOT + 1):
                node.submitheader(
                    source.getblockheader(source.getblockhash(height), False)
                )
            joined = node.setfastsyncpivot(
                pivot_hash, roots.raw_payload.hex(), shard_hex
            )
            assert_equal(joined["earliest_verified_height"], PIVOT)
            assert_equal(joined["fast_sync_active"], True)

        self.log.info("Follow the chain above the pivot before the pricing states are held")
        for height in range(PIVOT + 1, TIP + 1):
            block = source.getblock(source.getblockhash(height), 0)
            assert_equal(joiner.submitblock(block), None)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        def history(height):
            """What a peer serves to verify block `height` backwards."""
            block_hash = source.getblockhash(height)
            block_id = block_hash_to_v2_id(block_hash)
            peer.send_and_ping(msg_getblockundo(block_id))
            with p2p_lock:
                undo = peer.blockundos[block_id]
            return block_hash, undo.raw_payload.hex(), source.getblock(block_hash, 0)

        self.log.info("Verify backwards to genesis; deferred byte fees are checked on the way")
        rechecked = []
        for height in range(PIVOT, 0, -1):
            arguments = history(height)
            deferred = height + COINBASE_MATURITY
            # The block priced by the genesis state was checked when first seen.
            if deferred <= TIP and height > 1:
                with joiner.assert_debug_log(
                    [
                        f"Checked the byte fees of block {deferred} against "
                        f"the state of block {height - 1}"
                    ]
                ):
                    result = joiner.peelfastsyncblock(*arguments)
                rechecked.append(deferred)
            else:
                result = joiner.peelfastsyncblock(*arguments)
            assert_equal(result["earliest_verified_height"], height - 1)
        assert paid_below in rechecked and paid_above in rechecked
        info = joiner.getblockchaininfo()
        assert_equal(info["fast_sync_active"], False)
        assert_equal(info["earliest_verified_height"], 0)
        assert_equal(joiner.getbestblockhash(), source.getbestblockhash())

        self.log.info("A block below the byte-fee floor connects while the floor is open")
        coinbase_3 = source.getblock(source.getblockhash(3), 2)["tx"][0]
        value = int(coinbase_3["vout"][0]["value"] * ATOMS)
        # One atom per byte was the fixed floor; the indexed floor is far higher.
        cheap = build_v2_op_true_tx(int(coinbase_3["txid"], 16), 0, [value])
        cheap = build_v2_op_true_tx(
            int(coinbase_3["txid"], 16), 0, [value - len(cheap.serialize())]
        )
        assert_raises_rpc_error(
            -26,
            "indexed fee floor not met",
            source.sendrawtransaction,
            cheap.serialize().hex(),
        )
        bad_height = PIVOT + 1
        coinbase = create_coinbase(bad_height)
        coinbase.vout[0].nValue = 1000
        bad = create_block(
            int(pivot_hash, 16),
            coinbase,
            source.getblockheader(pivot_hash)["time"] + 1,
            txlist=[cheap],
            height=bad_height,
        )
        bad.solve()
        assert_equal(misled.submitblock(bad.serialize().hex()), None)
        assert_equal(misled.getbestblockhash(), bad.hash_hex)

        self.log.info("Its backwards verification stops where the pricing state is reached")
        priced_by = bad_height - 1 - COINBASE_MATURITY
        for height in range(PIVOT, priced_by + 1, -1):
            result = misled.peelfastsyncblock(*history(height))
            assert_equal(result["earliest_verified_height"], height - 1)
        failure = f"Block {bad_height} ({bad.hash_hex}) fails the fee rules"
        for attempt in range(2):
            assert_raises_rpc_error(
                -25, failure, misled.peelfastsyncblock, *history(priced_by + 1)
            )
            info = misled.getblockchaininfo()
            assert_equal(info["earliest_verified_height"], priced_by + 1)
            assert_equal(info["fast_sync_active"], True)
            if attempt == 0:
                self.restart_node(2)
        with misled.assert_debug_log(["bad-txns-fee-floor"]):
            assert_raises_rpc_error(
                -25, failure, misled.peelfastsyncblock, *history(priced_by + 1)
            )


if __name__ == "__main__":
    LaunchFastSyncTest().main()
