# Copyright (c) 2019 The Bitcoin Core developers
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A peer cannot fill the block tree with headers that cost it little work.

Two rules keep the tree of stored headers small, and both are checked here
with headers mined on regtest:

- A header must carry exactly the difficulty the chain's rule gives it from
  its parent. One that claims any other difficulty is refused
  ("bad-diffbits"), is not stored, and its sender is disconnected. No network
  has a rule that lets a header claim the minimum difficulty.

- Headers that connect are stored only if the chain they end has about as
  much work as the node's own: at least the work of its tip less 144 blocks
  of the tip's difficulty (and at least the network's minimum chain work).
  A branch off an old block that falls short is ignored, however many such
  branches a peer sends; a branch off a recent block is stored. Ignoring a
  branch is not a fault of the peer, which stays connected.
"""

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# Height of the node's chain. Headers are stored from a chain with the work
# of CHAIN_HEIGHT - 144 blocks or more.
CHAIN_HEIGHT = 200
# Branches off the genesis block, and headers in each.
OLD_BRANCHES = 20
OLD_BRANCH_LENGTH = 5
# Regtest never retargets: every header carries this.
REGTEST_BITS = 0x207FFFFF


class HeaderTreeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def make_branch(self, parent_hash, parent_height, parent_time, length, salt=0):
        """Mine `length` headers on the block `parent_hash`."""
        headers = []
        prev = parent_hash
        for i in range(length):
            height = parent_height + 1 + i
            block = create_block(
                int(prev, 16),
                create_coinbase(height),
                # A different time gives each branch different headers.
                parent_time + 1 + i + salt,
                height=height,
            )
            block.solve()
            headers.append(CBlockHeader(block))
            prev = block.hash_hex
        return headers

    def run_test(self):
        node = self.nodes[0]
        genesis_hash = node.getblockhash(0)
        genesis_time = node.getblockheader(genesis_hash)["time"]
        self.generate(node, CHAIN_HEIGHT)
        tip_hash = node.getbestblockhash()
        tip_time = node.getblockheader(tip_hash)["time"]
        assert_equal(len(node.getchaintips()), 1)

        self.log.info("Branches off an old block are not stored")
        peer = node.add_p2p_connection(P2PInterface())
        for branch in range(OLD_BRANCHES):
            headers = self.make_branch(
                genesis_hash, 0, genesis_time, OLD_BRANCH_LENGTH, salt=branch
            )
            with node.assert_debug_log(
                [f"Ignoring low-work chain (height={OLD_BRANCH_LENGTH})"]
            ):
                peer.send_and_ping(msg_headers(headers))
            for header in headers:
                assert not self.header_known(header)
        assert_equal(len(node.getchaintips()), 1)
        assert peer.is_connected

        self.log.info("A branch off a recent block is stored")
        fork_height = CHAIN_HEIGHT - 10
        fork_hash = node.getblockhash(fork_height)
        fork_time = node.getblockheader(fork_hash)["time"]
        recent = self.make_branch(fork_hash, fork_height, fork_time, 3, salt=1000)
        peer.send_and_ping(msg_headers(recent))
        assert {
            "height": fork_height + 3,
            "hash": recent[-1].hash_hex,
            "branchlen": 3,
            "status": "headers-only",
        } in node.getchaintips()
        assert_equal(len(node.getchaintips()), 2)

        self.log.info("A header with another difficulty than the rule's is refused")
        block = create_block(
            int(tip_hash, 16),
            create_coinbase(CHAIN_HEIGHT + 1),
            tip_time + 1,
            height=CHAIN_HEIGHT + 1,
        )
        # A harder target than the rule gives: its proof of work is valid for
        # what it claims, but the claim is not the chain's.
        block.nBits = REGTEST_BITS - 1
        block.solve()
        with node.assert_debug_log(["bad-diffbits"]):
            peer.send_without_ping(msg_headers([CBlockHeader(block)]))
            peer.wait_for_disconnect()
        assert not self.header_known(block)
        assert_equal(len(node.getchaintips()), 2)

    def header_known(self, header):
        """Whether the node has this header in its block tree."""
        try:
            self.nodes[0].getblockheader(header.hash_hex)
            return True
        except JSONRPCException:
            return False


if __name__ == "__main__":
    HeaderTreeTest().main()
