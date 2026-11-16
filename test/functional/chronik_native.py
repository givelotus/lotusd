#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test how Chronik indexes native (version 7) transactions.

A native coin is spent by a native transaction, and the test follows it
through Chronik:
- the protobuf /tx, /raw-tx, /block and /block-txs endpoints, for the spend
  and for the version 7 coinbases;
- websocket notifications for the transaction and its block;
- the native branch queries (/v2/branches/utxos and /v2/branches/outputs),
  which find a native output by a root of its branches, and the explorer's
  transaction, input and output records.
"""

import json
import urllib.request

from test_framework.messages import XEC, lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    chronik_port,
    chronik_sub_to_blocks,
    chronik_sub_txid,
)
from test_framework.v7tx import ADDRESS_NATIVE_UNSPENDABLE, V2_OP_TRUE
from test_framework.wallet import NativeMiniWallet


def wire_id(rpc_hex):
    """Chronik's /v2 routes name ids in native wire order, which RPC reverses."""
    return bytes.fromhex(rpc_hex)[::-1].hex()


class ChronikNativeTest(BitcoinTestFramework):
    num_nodes = 1
    extra_args = [["-chronik"]]
    requires = {"chronik"}

    def http(self, path, body=None):
        url = f"http://127.0.0.1:{chronik_port(0)}{path}"
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)

    def wait_for_v2_index(self):
        node = self.nodes[0]
        self.wait_until(
            lambda: (
                (self.http("/v2/explorer/v1/status").get("indexed_anchor") or {}).get(
                    "block_id"
                )
                == wire_id(node.getbestblockhash())
            )
        )

    def check_coinbase(self, chronik, block_hash):
        node = self.nodes[0]
        rpc_block = node.getblock(block_hash, 2)
        rpc_cb = rpc_block["tx"][0]
        assert_equal(rpc_cb["version"], 7)
        cb = chronik.tx(rpc_cb["txid"]).ok()
        assert_equal(cb.version, 7)
        assert_equal(cb.is_coinbase, True)
        assert_equal(len(cb.inputs), 1)
        assert_equal(
            cb.inputs[0].input_script, bytes.fromhex(rpc_cb["vin"][0]["coinbase"])
        )
        assert_equal(
            [(o.sats, o.output_script, o.is_legacy) for o in cb.outputs],
            [
                (
                    int(v["value"] * XEC),
                    bytes.fromhex(v["scriptPubKey"]["hex"]),
                    False,
                )
                for v in rpc_cb["vout"]
            ],
        )
        assert_equal(cb.block.hash, bytes.fromhex(block_hash)[::-1])
        assert_equal(cb.block.height, rpc_block["height"])
        assert_equal(cb.size, rpc_cb["size"])

    def run_test(self):
        from test_framework.chronik.client import pb

        node = self.nodes[0]
        chronik = node.get_chronik_client()
        wallet = NativeMiniWallet(node)
        ws = chronik.ws()
        chronik_sub_to_blocks(ws, node)

        self.log.info("Chronik shows a version 7 coinbase as the node does")
        self.check_coinbase(chronik, node.getbestblockhash())

        self.log.info("A native spend of a native coin, before broadcast")
        utxo = wallet.get_utxo(confirmed_only=True)
        coin_tx = node.getrawtransaction(
            utxo["txid"], True, node.getblockhash(utxo["height"])
        )
        coin_script = bytes.fromhex(
            coin_tx["vout"][utxo["vout"]]["scriptPubKey"]["hex"]
        )
        coin_sats = int(utxo["value"] * XEC)
        spend = wallet.create_self_transfer(utxo_to_spend=utxo)
        raw = bytes.fromhex(spend["hex"])
        txid = spend["txid"]
        decoded = node.decoderawtransaction(spend["hex"])
        assert_equal(decoded["size"], len(raw))

        def check_spend(tx):
            assert_equal(tx.txid, bytes.fromhex(txid)[::-1])
            assert_equal(tx.version, 7)
            assert_equal(tx.is_coinbase, False)
            assert_equal(len(tx.inputs), 1)
            txin = tx.inputs[0]
            assert_equal(txin.prev_out.txid, bytes.fromhex(utxo["txid"])[::-1])
            assert_equal(txin.prev_out.out_idx, utxo["vout"])
            assert_equal(txin.is_legacy, False)
            assert_equal(txin.sats, coin_sats)
            assert_equal(txin.output_script, coin_script)
            # Chronik reports a tx's serialized size, the size of its wire
            # form as the node reports it.
            assert_equal(tx.size, decoded["size"])
            assert_equal(
                [(o.sats, o.output_script, o.is_legacy) for o in tx.outputs],
                [
                    (
                        int(v["value"] * XEC),
                        bytes.fromhex(v["scriptPubKey"]["hex"]),
                        False,
                    )
                    for v in decoded["vout"]
                ],
            )

        check_spend(chronik.validate_tx(raw).ok())

        self.log.info("Broadcast: the mempool and a txid subscription see it")
        chronik_sub_txid(ws, node, txid)
        assert_equal(chronik.broadcast_tx(raw).ok().txid, bytes.fromhex(txid)[::-1])
        msg = ws.recv()
        assert_equal(msg.tx.msg_type, pb.TX_ADDED_TO_MEMPOOL)
        assert_equal(msg.tx.txid, bytes.fromhex(txid)[::-1])
        unconfirmed = chronik.tx(txid).ok()
        check_spend(unconfirmed)
        assert not unconfirmed.HasField("block")
        assert_equal(
            chronik.tx(utxo["txid"]).ok().outputs[utxo["vout"]].spent_by.txid,
            bytes.fromhex(txid)[::-1],
        )
        assert_equal(chronik.raw_tx(txid).ok().raw_tx, raw)

        self.log.info("Mining the spend confirms it in Chronik")
        [block_hash] = self.generatetoaddress(node, 1, ADDRESS_NATIVE_UNSPENDABLE)
        height = node.getblockcount()
        msgs = [ws.recv(), ws.recv()]
        blocks = [m.block for m in msgs if m.HasField("block")]
        txs = [m.tx for m in msgs if m.HasField("tx")]
        assert_equal(len(blocks), 1)
        assert_equal(blocks[0].msg_type, pb.BLK_CONNECTED)
        assert_equal(blocks[0].block_hash, bytes.fromhex(block_hash)[::-1])
        assert_equal(blocks[0].block_height, height)
        assert_equal(len(txs), 1)
        assert_equal(txs[0].msg_type, pb.TX_CONFIRMED)
        assert_equal(txs[0].txid, bytes.fromhex(txid)[::-1])

        confirmed = chronik.tx(txid).ok()
        check_spend(confirmed)
        assert_equal(confirmed.block.hash, bytes.fromhex(block_hash)[::-1])
        assert_equal(confirmed.block.height, height)
        block = chronik.block(block_hash).ok()
        assert_equal(block.block_info.hash, bytes.fromhex(block_hash)[::-1])
        assert_equal(block.block_info.height, height)
        assert_equal(block.block_info.num_txs, 2)
        block_txs = chronik.block_txs(block_hash).ok().txs
        assert_equal(
            [t.txid for t in block_txs],
            [bytes.fromhex(t)[::-1] for t in node.getblock(block_hash)["tx"]],
        )
        check_spend(block_txs[1])
        self.check_coinbase(chronik, block_hash)

        self.log.info("The branch queries find native outputs by branch root")
        self.wait_for_v2_index()
        root = lotus_v2_branch_leaf(V2_OP_TRUE).hex()
        spent = (wire_id(utxo["txid"]), utxo["vout"])
        created = (wire_id(txid), spend["new_utxo"]["vout"])

        def outpoints(route):
            """Every outpoint a /v2 branch query returns for the root, all pages."""
            found = []
            body = {"any_branch": [root]}
            while True:
                page = self.http(route, body)
                assert_equal(page["confirmed_only"], True)
                found += [
                    (o["record"]["txid"], int(o["record"]["out_idx"]))
                    for o in page["outputs"]
                ]
                if page["cursor"] is None:
                    return set(found)
                body["cursor"] = page["cursor"]

        utxos = outpoints("/v2/branches/utxos")
        assert created in utxos
        assert spent not in utxos
        history = outpoints("/v2/branches/outputs")
        assert created in history
        assert spent in history

        self.log.info("The explorer describes the spend and its input")
        detail = self.http(f"/v2/explorer/v1/transactions/by-id/{wire_id(txid)}")
        assert_equal(detail["data"]["txid"], wire_id(txid))
        assert_equal(detail["data"]["input_count"], "1")
        assert_equal(detail["data"]["output_count"], str(len(decoded["vout"])))
        assert_equal(detail["data"]["location"]["block_id"], wire_id(block_hash))
        inputs = self.http(f"/v2/explorer/v1/transactions/by-id/{wire_id(txid)}/inputs")
        [txin] = inputs["data"]["items"]
        assert_equal(txin["kind"], "spend")
        assert_equal(txin["prev_txid"], wire_id(utxo["txid"]))
        assert_equal(txin["resolved_coin"]["output"]["value"], str(coin_sats))
        coin = txin["resolved_coin"]["output"]
        assert "legacy_script" not in coin
        assert_equal(coin["branches"], [root])
        record = self.http(f"/v2/explorer/v1/outputs/{spent[0]}/{spent[1]}")["data"]
        assert_equal(record["spend"]["transaction"]["txid"], wire_id(txid))
        assert_equal(record["spend"]["input_index"], "0")
        assert_equal(record["branches"], [root])

        self.log.info("The indexes survive a restart")
        ws.close()
        self.restart_node(0)
        check_spend(chronik.tx(txid).ok())
        self.check_coinbase(chronik, block_hash)
        self.wait_for_v2_index()
        assert created in outpoints("/v2/branches/utxos")


if __name__ == "__main__":
    ChronikNativeTest().main()
