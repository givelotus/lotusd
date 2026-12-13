#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Chronik uses raw bytes in protobuf and reversed hashes on text surfaces.

The hashes are derived from raw serialized bytes (see rpc_hash_order.py).
Binary protobuf `bytes` fields carry raw digest bytes; URL paths, WebSocket
string subscriptions, error messages, and Proto3 JSON fields reverse the
bytes before encoding. The digest-order text form names nothing.
"""

import base64
import hashlib
import http.client
import json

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


def rev_hex(digest: bytes) -> str:
    rev = digest[::-1].hex()
    assert rev != digest.hex()
    return rev


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class ChronikHashOrderTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-chronik"]]

    def chronik_json(self, path: str, expected_status: int = 200):
        conn = http.client.HTTPConnection("127.0.0.1", self.nodes[0].chronik_port)
        conn.request("GET", path, headers={"Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        assert_equal(resp.status, expected_status)
        return json.loads(body.decode("utf-8"))

    def run_test(self):
        node = self.nodes[0]
        chronik = node.get_chronik_client()
        wallet = MiniWallet(node)

        height = node.getblockcount()
        raw_header = bytes.fromhex(node.getblockheader(node.getbestblockhash(), False))
        tip = block_id(raw_header)
        tip_rev = rev_hex(tip)
        tip_raw_hex = tip.hex()
        node.syncwithvalidationinterfacequeue()

        self.log.info("Blocks by hash (binary protobuf stays raw; URLs are reversed)")
        assert_equal(chronik.blockchain_info().ok().tip_hash, tip)
        by_hash = chronik.block(tip_rev).ok()
        assert_equal(by_hash.block_info.hash, tip)
        assert_equal(by_hash.block_info.prev_hash, raw_header[:32])
        assert_equal(by_hash.block_info.height, height)
        assert_equal(chronik.block(height).ok(), by_hash)
        assert_equal(chronik.block_header(tip_rev).ok().raw_header, raw_header)
        assert_equal(
            chronik.block_txs(tip_rev).ok(), chronik.block_txs(height).ok()
        )
        assert_equal(chronik.blocks(height, height).ok().blocks[0].hash, tip)

        for lookup in (chronik.block, chronik.block_txs, chronik.block_header):
            assert_equal(
                lookup(tip_raw_hex).err(404).msg,
                f"404: Block not found: {tip_raw_hex}",
            )

        self.log.info("Explorer URL paths and Proto3 JSON reverse standalone hashes")
        self.wait_until(lambda: self.chronik_json("/status")["ready"], timeout=20)
        status = self.chronik_json("/status")
        assert_equal(status["indexed_anchor"]["block_id"], b64(tip[::-1]))
        assert_equal(status["binding"]["chain_id"], b64(V2_REGTEST_CHAIN_ID))
        exp_block = self.chronik_json(f"/explorer/blocks/{tip_rev}")
        assert_equal(exp_block["block"]["summary"]["block_id"], b64(tip[::-1]))
        assert_equal(exp_block["block"]["header_wire"], b64(raw_header))
        self.chronik_json(f"/explorer/blocks/{tip_raw_hex}", expected_status=404)

        self.log.info("A subscription by transaction id")
        tx = wallet.create_self_transfer()
        raw_tx = bytes.fromhex(tx["hex"])
        txid = sha256d(raw_tx)
        txid_rev = rev_hex(txid)
        txid_raw_hex = txid.hex()

        ws = chronik.ws()
        ws.sub_txid(txid_rev)
        other_ws = chronik.ws()
        other_ws.sub_txid(txid_raw_hex)

        self.log.info("A transaction in the mempool")
        broadcast = chronik.broadcast_tx(raw_tx).ok()
        assert_equal(broadcast.txid, txid)
        assert_equal(node.getrawmempool(), [txid_rev])
        assert_equal(ws.recv().tx.txid, txid)

        proto_tx = chronik.tx(txid_rev).ok()
        assert_equal(proto_tx.txid, txid)
        # Binary protobuf input keeps raw wire bytes.
        assert_equal(proto_tx.inputs[0].prev_out.txid, raw_tx[5:37])
        assert_equal(chronik.raw_tx(txid_rev).ok().raw_tx, raw_tx)
        assert_equal(
            [unconfirmed.txid for unconfirmed in chronik.unconfirmed_txs().ok().txs],
            [txid],
        )
        assert_equal(
            chronik.tx(txid_raw_hex).err(404).msg,
            f"404: Transaction {txid_raw_hex} not found in the index",
        )
        assert_equal(
            chronik.raw_tx(txid_raw_hex).err(404).msg,
            f"404: Transaction {txid_raw_hex} not found in the index",
        )

        self.log.info("The same transaction in a block")
        [mined] = self.generate(node, 1)
        tip = block_id(bytes.fromhex(node.getblockheader(mined, False)))
        tip_rev = rev_hex(tip)
        assert_equal(mined, tip_rev)
        node.syncwithvalidationinterfacequeue()
        assert_equal(ws.recv().tx.txid, txid)
        confirmed = chronik.tx(txid_rev).ok()
        assert_equal(confirmed.block.hash, tip)
        assert txid in [t.txid for t in chronik.block_txs(tip_rev).ok().txs]
        assert_equal(
            chronik.tx(txid_raw_hex).err(404).msg,
            f"404: Transaction {txid_raw_hex} not found in the index",
        )

        self.log.info("A token named by its id")
        # No token has this id; the answer must name it as it was given.
        assert_equal(
            chronik.token_info(txid_rev).err(404).msg,
            f"404: Token {txid_rev} not found in the index",
        )

        # Nothing was sent for the digest-order id: the first message the other
        # connection gets is the next block, subscribed to only now.
        other_ws.sub_to_blocks()
        [after] = self.generate(node, 1)
        message = other_ws.recv()
        assert message.HasField("block"), message
        assert_equal(message.block.block_hash, bytes.fromhex(after)[::-1])
        ws.close()
        other_ws.close()


if __name__ == "__main__":
    ChronikHashOrderTest().main()
