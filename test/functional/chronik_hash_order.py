#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Chronik names every hash by its bytes in digest order.

The hashes are derived from raw serialized bytes (see rpc_hash_order.py).
The protobuf bytes fields carry those bytes; the hex in a URL path, in a
WebSocket subscription and in an error message is the hex of the same bytes.
The byte-reversed form, which the routes inherited from eCash used to take,
names nothing.
"""

import hashlib

from test_framework.messages import V2_REGTEST_CHAIN_ID, blake3_single_chunk
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


def tagged(tag: str, payload: bytes) -> bytes:
    return blake3_single_chunk(tag.encode("ascii") + b"\x00" + payload)


def block_id(raw_header: bytes) -> bytes:
    assert_equal(len(raw_header), 134)
    body = tagged("Lotus/header/body", V2_REGTEST_CHAIN_ID + raw_header[50:])
    work = tagged("Lotus/header/work", raw_header[32:50] + body)
    return tagged("Lotus/blockid", raw_header[:32] + work)


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def reverse(digest: bytes) -> str:
    rev = digest[::-1].hex()
    assert rev != digest.hex()
    return rev


class ChronikHashOrderTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-chronik"]]

    def run_test(self):
        node = self.nodes[0]
        chronik = node.get_chronik_client()
        wallet = MiniWallet(node)

        height = node.getblockcount()
        raw_header = bytes.fromhex(node.getblockheader(node.getbestblockhash(), False))
        tip = block_id(raw_header)
        node.syncwithvalidationinterfacequeue()

        self.log.info("Blocks by hash")
        assert_equal(chronik.blockchain_info().ok().tip_hash, tip)
        by_hash = chronik.block(tip.hex()).ok()
        assert_equal(by_hash.block_info.hash, tip)
        assert_equal(by_hash.block_info.prev_hash, raw_header[:32])
        assert_equal(by_hash.block_info.height, height)
        assert_equal(chronik.block(height).ok(), by_hash)
        assert_equal(chronik.block_header(tip.hex()).ok().raw_header, raw_header)
        assert_equal(
            chronik.block_txs(tip.hex()).ok(), chronik.block_txs(height).ok()
        )
        assert_equal(chronik.blocks(height, height).ok().blocks[0].hash, tip)

        old_tip = reverse(tip)
        for lookup in (chronik.block, chronik.block_txs, chronik.block_header):
            assert_equal(
                lookup(old_tip).err(404).msg, f"404: Block not found: {old_tip}"
            )

        self.log.info("A subscription by transaction id")
        tx = wallet.create_self_transfer()
        raw_tx = bytes.fromhex(tx["hex"])
        txid = sha256d(raw_tx)
        old_txid = reverse(txid)

        ws = chronik.ws()
        ws.sub_txid(txid.hex())
        other_ws = chronik.ws()
        other_ws.sub_txid(old_txid)

        self.log.info("A transaction in the mempool")
        broadcast = chronik.broadcast_tx(raw_tx).ok()
        assert_equal(broadcast.txid, txid)
        assert_equal(node.getrawmempool(), [txid.hex()])
        assert_equal(ws.recv().tx.txid, txid)

        proto_tx = chronik.tx(txid.hex()).ok()
        assert_equal(proto_tx.txid, txid)
        # The input names the coin by the bytes the transaction carries.
        assert_equal(proto_tx.inputs[0].prev_out.txid, raw_tx[5:37])
        assert_equal(chronik.raw_tx(txid.hex()).ok().raw_tx, raw_tx)
        assert_equal(
            [unconfirmed.txid for unconfirmed in chronik.unconfirmed_txs().ok().txs],
            [txid],
        )
        assert_equal(
            chronik.tx(old_txid).err(404).msg,
            f"404: Transaction {old_txid} not found in the index",
        )
        assert_equal(
            chronik.raw_tx(old_txid).err(404).msg,
            f"404: Transaction {old_txid} not found in the index",
        )

        self.log.info("The same transaction in a block")
        [mined] = self.generate(node, 1)
        tip = block_id(bytes.fromhex(node.getblockheader(mined, False)))
        assert_equal(mined, tip.hex())
        node.syncwithvalidationinterfacequeue()
        assert_equal(ws.recv().tx.txid, txid)
        confirmed = chronik.tx(txid.hex()).ok()
        assert_equal(confirmed.block.hash, tip)
        assert txid in [t.txid for t in chronik.block_txs(tip.hex()).ok().txs]
        assert_equal(
            chronik.tx(old_txid).err(404).msg,
            f"404: Transaction {old_txid} not found in the index",
        )

        self.log.info("A token named by its id")
        # No token has this id; the answer must name it as it was given.
        assert_equal(
            chronik.token_info(txid.hex()).err(404).msg,
            f"404: Token {txid.hex()} not found in the index",
        )

        # Nothing was sent for the reversed id: the first message the other
        # connection gets is the next block, subscribed to only now.
        other_ws.sub_to_blocks()
        [after] = self.generate(node, 1)
        message = other_ws.recv()
        assert message.HasField("block"), message
        assert_equal(message.block.block_hash, bytes.fromhex(after))
        ws.close()
        other_ws.close()


if __name__ == "__main__":
    ChronikHashOrderTest().main()
