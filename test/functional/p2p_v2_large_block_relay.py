#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block larger than any configured block size relays between nodes.

P2P message limits no longer follow the node's block size settings
(large-block transfer note, section 6.3): unsolicited messages keep the fixed
control bound, and only a reply to this node's own request may be large.
No honest node sends a message its peer must refuse, so peers stay connected
through every relay: the same connections, none of them penalised.
"""

from feature_v2_block_size import LARGE, padded_tx

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import MAX_PROTOCOL_MESSAGE_LENGTH, CTxOut, ToHex
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


class V2LargeBlockRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        # Node 2 keeps a small block size setting: it must still follow.
        # Every node announces new blocks by sealed header to high-bandwidth
        # peers.
        common = [
            "-avalanche=0",
            "-snapsync=0",
            # The 33 MB block of this test is valid.
            "-regtestblocksizefloor=64000000",
            "-highbandwidthtx=1",
            "-testdisablehighbandwidthshorttx=0",
        ]
        self.extra_args = [
            common,
            common,
            common + ["-blockmaxsize=2000000"],
        ]

    def connections(self):
        """Each node's peer ids."""
        return [sorted(p["id"] for p in node.getpeerinfo()) for node in self.nodes]

    def assert_no_penalties(self):
        for node in self.nodes:
            with open(node.debug_log_path, encoding="utf-8") as log:
                text = log.read()
            for bad in ("Misbehaving", "Header error", "answers no request"):
                assert bad not in text, f"node{node.index}: {bad}"

    def relay(self, block):
        before = self.connections()
        for peers in before:
            assert peers, "node has no peers"
        assert_equal(self.nodes[0].submitblock(ToHex(block)), None)
        self.sync_blocks(timeout=600)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), block.hash_hex)
        # Nobody was disconnected or penalised for the block's size.
        assert_equal(self.connections(), before)
        self.assert_no_penalties()

    def run_test(self):
        a, b, c = self.nodes
        wallet = MiniWallet(a)
        self.generate(wallet, 150)

        self.log.info("Peers fetch a block above every node's block size setting")
        tip = a.getbestblockhash()
        block = create_block(
            int(tip, 16),
            create_coinbase(a.getblockcount() + 1),
            a.getblockheader(tip)["time"] + 1,
            txlist=[padded_tx(wallet, 90) for _ in range(37)],
        )
        block.solve()
        assert len(block.serialize()) > LARGE
        self.relay(block)

        self.log.info("A coinbase too large for a sealed header still relays")
        # A sealed header carries the coinbase. Above the unsolicited bound
        # it cannot be pushed, and the block is announced another way.
        tip = a.getbestblockhash()
        coinbase = create_coinbase(a.getblockcount() + 1)
        coinbase.vout.extend(
            CTxOut(0, CScript([OP_RETURN, b"x" * 9990])) for _ in range(220)
        )
        assert len(coinbase.serialize()) > MAX_PROTOCOL_MESSAGE_LENGTH
        block = create_block(
            int(tip, 16), coinbase, a.getblockheader(tip)["time"] + 1
        )
        block.solve()
        self.relay(block)


if __name__ == "__main__":
    V2LargeBlockRelayTest().main()
