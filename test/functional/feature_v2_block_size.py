#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Lotus V2 block validity has no node-local block size limit.

Block size is priced by the transaction cost and the fee-burn floor (C25,
P04, P05), so a block larger than the inherited 32 MB default, and larger
than any `-excessiveblocksize` setting, is valid.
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

# The inherited default, and the old block-message headroom above it.
OLD_DEFAULT_LIMIT = 32_000_000 + 256 * 1024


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
        self.extra_args = [["-avalanche=0", "-snapsync=0"]]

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
        self.generate(wallet, 150)

        self.log.info("A V2 block above the old 32 MB default is valid")
        block = self.mine(node, [padded_tx(wallet, 90) for _ in range(37)])
        size = len(block.serialize())
        assert size > OLD_DEFAULT_LIMIT, size
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert_equal(node.getblock(block.hash_hex)["size"], size)
        large_hash, large_size = block.hash_hex, size

        self.log.info("-excessiveblocksize does not make a V2 block invalid")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-excessiveblocksize=2000000", "-blockmaxsize=2000000"])
        wallet.rescan_utxos()
        block = self.mine(node, [padded_tx(wallet, 90) for _ in range(3)])
        assert len(block.serialize()) > 2_000_000
        assert_equal(node.submitblock(ToHex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("submitblock takes a block above every size setting")
        # The HTTP body limit followed -excessiveblocksize (32 MiB plus twice
        # the setting): this block's hex was refused with 413.
        block = self.mine(node, [padded_tx(wallet, 90) for _ in range(37)])
        hex_block = ToHex(block)
        assert len(hex_block) > 0x02000000 + 2 * 2_000_000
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
