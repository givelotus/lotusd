#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A template the block assembler keeps pays the payees as they are now.

While a Snowstorm host runs, getblocktemplate gives the template the block
assembler built and kept for the tip. A staking reward winner set after it
was built, on the same tip, is paid by the coinbase the template gives, with
the merkle root and header that go with it, and a block built from it is
accepted.
"""

import time
from io import BytesIO

from test_framework.avatools import get_ava_p2p_interface
from test_framework.messages import CBlock, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

QUORUM_NODE_COUNT = 16


class MiningTemplatePayeesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.noban_tx_relay = True
        self.extra_args = [
            [
                "-snowstorm=1",
                "-avaproofstakeutxodustthreshold=100",
                "-avaproofstakeutxoconfirmations=1",
                "-avacooldown=0",
                "-avaminquorumstake=0",
                "-avaminavaproofsnodecount=0",
                "-avalanchestakingrewards=1",
            ],
        ]

    def block_of(self, gbt):
        """The block a reply describes."""
        raw = bytes.fromhex(gbt["headerhex"])
        txs = [bytes.fromhex(gbt["coinbasetxhex"])]
        txs += [bytes.fromhex(t["data"]) for t in gbt["transactions"]]
        raw += len(txs).to_bytes(4, "little")
        for tx in txs:
            raw += ser_compact_size(len(tx)) + tx
        block = CBlock()
        block.deserialize(BytesIO(raw))
        return block

    def run_test(self):
        node = self.nodes[0]
        now = int(time.time())
        node.setmocktime(now)
        self.quorum = [
            get_ava_p2p_interface(self, node) for _ in range(QUORUM_NODE_COUNT)
        ]
        assert node.getavalancheinfo()["ready_to_poll"]
        now += 90 * 60 + 1
        node.setmocktime(now)
        tip = self.generate(node, 1)[-1]

        winner = "76a914000000000000000000000000000000000000000788ac"
        first = node.getblocktemplate()
        assert_equal(first["previousblockhash"], tip)
        first_outputs = [
            o["scriptPubKey"]["hex"]
            for o in node.decoderawtransaction(first["coinbasetxhex"])["vout"]
        ]
        assert winner not in first_outputs

        self.log.info("A winner set on the same tip is paid by the kept template")
        assert node.setstakingreward(tip, winner)
        second = node.getblocktemplate()
        # The same template: nothing was assembled again.
        assert_equal(second["templateid"], first["templateid"])
        assert_equal(
            second["coinbasetxn"]["stakingrewards"]["payoutscript"]["hex"], winner
        )
        vout = node.decoderawtransaction(second["coinbasetxhex"])["vout"]
        paid = [o for o in vout if o["scriptPubKey"]["hex"] == winner]
        assert_equal(len(paid), 1)
        block = self.block_of(second)
        assert_equal(f"{block.hashMerkleRoot:064x}", second["merkleroot"])
        assert_equal(block.calc_merkle_root(), block.hashMerkleRoot)

        self.log.info("A block built from it is accepted")
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        coinbase = node.getblock(block.hash, 2)["tx"][0]
        assert winner in [o["scriptPubKey"]["hex"] for o in coinbase["vout"]]


if __name__ == "__main__":
    MiningTemplatePayeesTest().main()
