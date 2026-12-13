#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""On a Snowstorm node, Avalanche decides no transactions; it still finalizes blocks.

Snowstorm and Avalanche pre-consensus are competing ways of deciding between
mempool transactions: Avalanche could finalize one side of a double spend
while Snowstorm freezes the other. Snowstorm is on by default, so on a node
where it is on (by default or explicitly):

1. -avalanchepreconsensus and -avalanchepreconsensusmining are refused at
   startup, and so is -txrelayshortids=0 (Snowstorm needs it); with
   -snowstorm=0 the node starts with pre-consensus.
2. finalizetransaction is refused and finalizes nothing; with -snowstorm=0 it
   is not refused (abc_rpc_finalizetransaction.py, with -snowstorm=0, shows
   it finalizing as before).
3. An Avalanche mempool batch (avabatch) is not registered: a poll for it is
   answered "unknown" (abc_p2p_avalanche_batch_and_treasury.py shows a
   -snowstorm=0 node registering and finalizing one).
4. Avalanche still finalizes blocks.
"""

import time

from test_framework.avatools import (
    assert_response,
    can_find_inv_in_poll,
    get_ava_p2p_interface,
)
from test_framework.key import ECPubKey
from test_framework.messages import (
    MSG_AVA_MEMPOOL_BATCH,
    NODE_AVALANCHE,
    NODE_MERKLIX_EPOCH,
    NODE_NETWORK,
    AvalancheTxVoteError,
    AvalancheVote,
    AvalancheVoteError,
    msg_avabatch,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

QUORUM_NODE_COUNT = 16
AVA_ARGS = [
    "-avacooldown=0",
    "-avaproofstakeutxoconfirmations=1",
    "-avaproofstakeutxodustthreshold=100",
    "-avaminquorumstake=0",
    "-avaminavaproofsnodecount=0",
    # Preferred peers (no request delay) while the clock is mocked.
    "-whitelist=noban,relay@127.0.0.1",
]
REFUSED = (
    "Error: Avalanche transaction pre-consensus "
    r"\(-avalanchepreconsensus, -avalanchepreconsensusmining\) cannot run "
    "while Snowstorm decides transactions on this node.*-snowstorm=0"
)


class SnowstormAvalancheTxsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [AVA_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.wallet.rescan_utxos()
        self.test_startup()
        self.test_finalizetransaction()
        self.test_batch_and_block_finality()

    def test_startup(self):
        node = self.nodes[0]
        self.log.info("Snowstorm is on by default")
        assert node.getsnowstorminfo()["enabled"]
        self.stop_node(0)
        self.log.info("Pre-consensus is refused with Snowstorm on by default")
        for arg in ("-avalanchepreconsensus=1", "-avalanchepreconsensusmining=1"):
            node.assert_start_raises_init_error(
                AVA_ARGS + [arg], REFUSED, match=ErrorMatch.PARTIAL_REGEX
            )
            self.log.info(f"...and with an explicit -snowstorm ({arg})")
            node.assert_start_raises_init_error(
                AVA_ARGS + ["-snowstorm=1", arg],
                REFUSED,
                match=ErrorMatch.PARTIAL_REGEX,
            )
        self.log.info("Short-id relay off is refused with Snowstorm on by default")
        node.assert_start_raises_init_error(
            AVA_ARGS + ["-txrelayshortids=0"],
            "Error: Snowstorm needs -txrelayshortids=1.*-snowstorm=0",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        self.log.info("With -snowstorm=0 the node starts with pre-consensus")
        self.start_node(
            0,
            AVA_ARGS
            + [
                "-snowstorm=0",
                "-avalanchepreconsensus=1",
                "-avalanchepreconsensusmining=1",
            ],
        )
        assert not node.getsnowstorminfo()["enabled"]

    def test_finalizetransaction(self):
        node = self.nodes[0]
        self.log.info("With -snowstorm=0, finalizetransaction is not refused")
        # (Here it finalizes nothing: no block is Avalanche-finalized yet.
        # abc_rpc_finalizetransaction.py, with -snowstorm=0, finalizes.)
        txid = self.wallet.send_self_transfer(from_node=node)["txid"]
        assert_equal(node.finalizetransaction(txid), [])
        self.generate(node, 1)

        self.log.info("On a Snowstorm node it is refused and finalizes nothing")
        self.restart_node(0, AVA_ARGS)
        assert node.getsnowstorminfo()["enabled"]
        txid = self.wallet.send_self_transfer(from_node=node)["txid"]
        assert_raises_rpc_error(
            -1,
            "finalizetransaction can't be used while Snowstorm decides "
            "transactions on this node",
            node.finalizetransaction,
            txid,
        )
        assert_equal(node.getfinaltransactions(), [])
        assert txid in node.getrawmempool()

    def test_batch_and_block_finality(self):
        node = self.nodes[0]
        now = int(time.time())
        node.setmocktime(now)
        quorum = [
            get_ava_p2p_interface(
                self,
                node,
                services=NODE_NETWORK | NODE_AVALANCHE | NODE_MERKLIX_EPOCH,
            )
            for _ in range(QUORUM_NODE_COUNT)
        ]
        self.wait_until(lambda: node.getavalancheinfo()["ready_to_poll"] is True)

        self.log.info("A Snowstorm node still finalizes blocks by Avalanche")
        tip = self.generate(node, 1, sync_fun=self.no_op)[0]

        def finalize_tip():
            can_find_inv_in_poll(
                quorum,
                int(tip, 16),
                response=AvalancheTxVoteError.ACCEPTED,
                other_response=AvalancheTxVoteError.UNKNOWN,
            )
            return node.isfinalblock(tip)

        self.wait_until(finalize_tip)

        self.log.info("...but registers no Avalanche mempool batch")
        avakey = ECPubKey()
        avakey.set(bytes.fromhex(node.getavalanchekey()))
        batch = msg_avabatch(
            prev_block_hash=int(tip, 16),
            epoch_seq=1,
            parent_batch_id=0,
            subtree_a_root=0x1111,
            utxo_root=0x2222,
            tx_count=32,
            short_ids_hash=0x3333,
        )
        poll_node = quorum[0]
        poll_node.send_and_ping(batch)
        poll_node.send_poll([batch.batch_id()], inv_type=MSG_AVA_MEMPOOL_BATCH)
        assert_response(
            poll_node,
            avakey,
            [AvalancheVote(AvalancheVoteError.UNKNOWN, batch.batch_id())],
        )


if __name__ == "__main__":
    SnowstormAvalancheTxsTest().main()
