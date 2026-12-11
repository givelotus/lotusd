#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blocks larger than 32 MB are stored, read back and taken over RPC.

The block size limit decides what is valid (feature_block_size_limit.py).
This test raises its floor so that 33 MB blocks are valid, and checks what
has nothing to do with validity: the block files hold such a block and
-reindex reads it back, and submitblock carries it.
"""

from decimal import Decimal
import http.client
import urllib.parse

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CTxOut, ToHex
from test_framework.script import OP_RETURN, CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

# More than the default floor of the block size limit.
LARGE = 32_000_000 + 256 * 1024


def padded_tx(wallet, outputs, fee=Decimal("2")):
    """A spend of a wallet coin padded with ~10 kB OP_RETURN outputs."""
    tx = wallet.create_self_transfer(fee=fee)["tx"]
    tx.vout.extend(CTxOut(0, CScript([OP_RETURN, b"x" * 9990])) for _ in range(outputs))
    return tx


class V2BlockSizeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        self.extra_args = [
            ["-avalanche=0", "-snapsync=0", "-regtestblocksizefloor=64000000"]
        ]

    def mine(self, node, txs):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime, txlist=txs)
        block.solve()
        return block

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 180)

        self.log.info("A block of more than 32 MB is accepted")
        block = self.mine(node, [padded_tx(wallet, 90) for _ in range(37)])
        size = len(block.serialize())
        assert size > LARGE, size
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.getblock(block.hash_hex)["size"], size)
        large_hash, large_size = block.hash_hex, size

        self.log.info("submitblock takes a request body above 32 MiB")
        block = self.mine(node, [padded_tx(wallet, 90) for _ in range(37)])
        hex_block = ToHex(block)
        assert len(hex_block) > 0x02000000
        assert_equal(node.submitblock(hex_block), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("Without credentials the body limit stays 32 MiB")
        url = urllib.parse.urlparse(node.url)
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=60)
        conn.putrequest("POST", "/")
        conn.putheader("Content-Length", str(0x02000000 + 1))
        conn.endheaders()
        assert_equal(conn.getresponse().status, 413)
        conn.close()

        self.log.info("-reindex reads the large blocks back from the block files")
        tip = node.getbestblockhash()
        height = node.getblockcount()
        with node.wait_for_debug_log([b"Reindexing finished"], timeout=600):
            self.restart_node(0, extra_args=self.extra_args[0] + ["-reindex"])
        self.wait_until(lambda: node.getblockcount() >= height)
        assert_equal(node.getblockcount(), height)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getblock(large_hash)["size"], large_size)


if __name__ == "__main__":
    V2BlockSizeTest().main()
