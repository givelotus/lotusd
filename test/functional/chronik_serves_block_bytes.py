#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Chronik serves each transaction as it is in its block.

The node's block holds each transaction's bytes. Every Chronik surface that
returns a transaction's bytes, its fields or ranges into its wire must agree
with those bytes: the core routes (/raw-tx, /tx, /block-txs) and the native
explorer routes (/explorer/transactions/by-id/:txid and its /inputs,
/outputs, /witnesses and /wire, and /explorer/blocks/:id with its header and
transaction list). The test mines a chain holding a coinbase with coinbase
data (every mined block), the genesis coinbase, a payment, a token mint, a
token transfer and an expired spend, parses each transaction from the bytes
of getblock at verbosity 0, and compares every field and range each surface
gives with what the bytes say. Every difference is listed before the test
fails; the transaction ids must be the node's.
"""

import base64
import http.client
import json
import os
import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, chronik_sub_script
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
MINT_SCRIPT = b"\x79\x4e"
FEE = 100_000
PAYMENT_FEE = 30_000
SWEEP_FEE = 2_000_000
HEADER_SIZE = 134
MINT_FLAG = 3


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def spend_input(txid: bytes, vout: int, script: bytes, sequence=0xFFFFFFFF) -> bytes:
    out = txid + struct.pack("<IIB", vout, sequence, 1)
    return out + ser_compact_size(0) + ser_compact_size(1) + witness(script)


def mint_input(token_id: bytes, script: bytes) -> bytes:
    return token_id + struct.pack("<IIB", 0, 0xFFFFFFFF, 3) + witness(script)


def expired_input(txid: bytes, vout: int) -> bytes:
    return txid + struct.pack("<IIB", vout, 0xFFFFFFFF, 4)


def output(value: int, root: bytes, token_id: bytes = None) -> bytes:
    out = struct.pack("<BQ", 1 if token_id else 0, value)
    if token_id:
        out += token_id
    out += ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        assert self.pos + n <= len(self.data)
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def int(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def cs(self) -> int:
        first = self.int(1)
        if first < 0xFD:
            return first
        return self.int({0xFD: 2, 0xFE: 4, 0xFF: 8}[first])

    def payload(self):
        """A CompactSize-prefixed payload: (offset, length) of its bytes."""
        length = self.cs()
        offset = self.pos
        self.take(length)
        return offset, length


def parse_witness(r: Reader) -> dict:
    script = r.payload()
    siblings_offset = r.pos
    siblings = r.cs()
    r.take(32 * siblings)
    siblings_table = (siblings_offset, r.pos - siblings_offset)
    arguments_offset = r.pos
    arguments = r.cs()
    for _ in range(arguments):
        r.payload()
    return {
        "script": script,
        "siblings": (siblings, siblings_table),
        "arguments": (arguments, (arguments_offset, r.pos - arguments_offset)),
    }


def parse_v7(wire: bytes) -> dict:
    """The fields of a version 7 transaction, read from its bytes."""
    r = Reader(wire)
    tx = {"version": r.int(4), "lock": r.int(8)}
    n_in, n_out = r.int(2), r.int(2)
    tx["inputs"] = []
    for _ in range(n_in):
        txin = {
            "prev_txid": r.take(32),
            "prev_index": r.int(4),
            "sequence": r.int(4),
            "flags": r.int(1),
            "path_index": 0,
            "witnesses": [],
            "coinbase_data": None,
        }
        if txin["flags"] == 1:
            txin["path_index"] = r.cs()
            for _ in range(r.cs()):
                txin["witnesses"].append(parse_witness(r))
        elif txin["flags"] == 2:
            if r.cs() == 1:
                txin["coinbase_data"] = r.payload()
        elif txin["flags"] == MINT_FLAG:
            txin["witnesses"].append(parse_witness(r))
        tx["inputs"].append(txin)
    tx["outputs"] = []
    for _ in range(n_out):
        start = r.pos
        flags = r.int(1)
        txout = {"flags": flags, "value": r.int(8), "token_id": b"\0" * 32}
        if flags & 1:
            txout["token_id"] = r.take(32)
        if flags & 4:
            r.take(32)
        txout["branches"] = [r.take(32) for _ in range(r.cs())]
        txout["paths"] = [[r.cs() for _ in range(r.cs())] for _ in range(r.cs())]
        txout["wire"] = wire[start : r.pos]
        tx["outputs"].append(txout)
    assert_equal(r.pos, len(wire))
    return tx


def served_value(served) -> tuple:
    """(native sats, token id hex, token quantity) of a served output, input
    or coin: a token's quantity is never in `sats`."""
    if served.HasField("token"):
        return served.sats, served.token.token_id, served.token.atoms
    return served.sats, "", 0


def node_value(value: int, token_id) -> tuple:
    """The same triple from the node's value and token id (None: native)."""
    return (0, token_id[::-1].hex(), value) if token_id else (value, "", 0)


def frame_token_id(script: bytes):
    """The token id of a version 7 output frame, or None."""
    r = Reader(script)
    flags = r.int(1)
    r.int(8)
    return r.take(32) if flags & 1 else None


def b64(field) -> bytes:
    return base64.b64decode(field) if field else b""


KIND = {1: "spend", 2: "coinbase", 3: "mint", 4: "expired_spend"}


class ChronikServesBlockBytesTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        self.extra_args = [["-acceptnonstdtxn=0", "-coinbaseversion=7", "-chronik"]]

    def get_json(self, path):
        chronik = self.nodes[0].get_chronik_client()
        connection = http.client.HTTPConnection(chronik.host, chronik.port, timeout=60)
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        body = response.read()
        assert response.status == 200, (path, response.status, body)
        return json.loads(body)

    def mine(self, count):
        while count > 0:
            step = min(count, 500)
            self.generatetoaddress(self.nodes[0], step, self.address)
            count -= step
        self.nodes[0].syncwithvalidationinterfacequeue()

    def block_transactions(self, block_hash: str):
        """(header bytes, [transaction bytes]) of a block, from its own bytes."""
        raw = bytes.fromhex(self.nodes[0].getblock(block_hash, 0))
        r = Reader(raw)
        header = r.take(HEADER_SIZE)
        txs = []
        for _ in range(r.int(4)):
            length = r.cs()
            txs.append(r.take(length))
        assert_equal(r.pos, len(raw))
        return header, txs

    def differ(self, where, served, mined):
        if served != mined:
            self.differences.append(f"{where}: served {served!r}, block has {mined!r}")

    def check_tx(self, block_hash, index, wire):
        node = self.nodes[0]
        chronik = node.get_chronik_client()
        tx = parse_v7(wire)
        txid = node.getblock(block_hash, 1)["tx"][index]
        name = f"{block_hash[:8]}/{index} {txid[:8]}"
        ins, outs = tx["inputs"], tx["outputs"]

        # The node's own reading of the same bytes (the genesis block's
        # transaction is not one the node looks up).
        if node.getblock(block_hash)["height"] > 0:
            assert_equal(node.getrawtransaction(txid, False, block_hash), wire.hex())

        # Core routes.
        self.differ(f"{name} /raw-tx", chronik.raw_tx(txid).ok().raw_tx, wire)
        core = chronik.tx(txid).ok()
        self.differ(f"{name} /tx txid", core.txid[::-1].hex(), txid)
        self.differ(f"{name} /tx version", core.version, tx["version"])
        self.differ(f"{name} /tx size", core.size, len(wire))
        # Every input, in the node's order; a mint input is marked and has
        # no spent coin. The node's own view: getblock verbosity 3.
        node_vin = node.getblock(block_hash, 3)["tx"][index]["vin"]
        self.differ(f"{name} node vin count", len(node_vin), len(ins))
        self.check_core_inputs(name, "/tx", core, ins, node_vin)
        self.differ(f"{name} /tx output count", len(core.outputs), len(outs))
        # A core output script is the node's scriptPubKey of the output: its
        # wire bytes, 0x6a-prefixed for a burn.
        vout = node.getblock(block_hash, 2)["tx"][index]["vout"]
        for i, (served, mined) in enumerate(zip(core.outputs, outs)):
            self.differ(
                f"{name} /tx output {i} value",
                served_value(served),
                node_value(mined["value"], mined["flags"] & 1 and mined["token_id"]),
            )
            self.differ(
                f"{name} /tx output {i} output_script",
                served.output_script.hex(),
                vout[i]["scriptPubKey"]["hex"],
            )
            burn = b"\x6a" if mined["flags"] & 2 else b""
            self.differ(
                f"{name} node scriptPubKey {i}", vout[i]["scriptPubKey"]["hex"], (burn + mined["wire"]).hex()
            )
        block_core = [t for t in chronik.block_txs(block_hash).ok().txs if t.txid[::-1].hex() == txid]
        self.differ(f"{name} /block-txs entry", len(block_core), 1)
        if block_core:
            core.ClearField("block")
            listed = block_core[0]
            listed.ClearField("block")
            self.differ(f"{name} /block-txs is /tx", listed == core, True)

        # Native explorer routes.
        base = f"/explorer/transactions/by-id/{txid}"
        detail = self.get_json(base)["tx"]
        summary = detail["summary"]
        self.differ(f"{name} explorer txid", b64(summary["txid"]).hex(), txid)
        self.differ(
            f"{name} explorer txhash",
            b64(summary["txhash"]).hex(),
            node.getblock(block_hash, 2)["tx"][index]["hash"],
        )
        self.differ(f"{name} explorer input_count", summary["input_count"], len(ins))
        self.differ(f"{name} explorer output_count", summary["output_count"], len(outs))
        self.differ(f"{name} explorer wire_size", int(summary["wire_size"]), len(wire))
        self.differ(f"{name} explorer lock", int(detail["lock"]), tx["lock"])

        inputs = self.get_json(f"{base}/inputs")["items"]
        self.differ(f"{name} explorer inputs count", len(inputs), len(ins))
        for i, (served, mined) in enumerate(zip(inputs, ins)):
            where = f"{name} explorer input {i}"
            self.differ(f"{where} prev_txid", b64(served["prev_txid"])[::-1].hex(), mined["prev_txid"].hex())
            self.differ(f"{where} prev_index", served["prev_index"], mined["prev_index"])
            self.differ(f"{where} sequence", served["sequence"], mined["sequence"])
            self.differ(f"{where} kind", served["kind"], KIND[mined["flags"]])
            if mined["flags"] == 1:
                self.differ(f"{where} path_index", served.get("path_index"), mined["path_index"])
            self.differ(f"{where} witness_count", served["witness_count"], len(mined["witnesses"]))
            data = served.get("coinbase_data", {})
            if mined["coinbase_data"] is None:
                self.differ(f"{where} coinbase data present", data.get("present", False), False)
            else:
                ref = data.get("wire_ref", {})
                self.differ(f"{where} coinbase data present", data.get("present", False), True)
                self.differ(
                    f"{where} coinbase data range",
                    (int(ref.get("offset", 0)), int(ref.get("length", 0))),
                    mined["coinbase_data"],
                )

        outputs = self.get_json(f"{base}/outputs")["items"]
        self.differ(f"{name} explorer outputs count", len(outputs), len(outs))
        for i, (served, mined) in enumerate(zip(outputs, outs)):
            where = f"{name} explorer output {i}"
            self.differ(f"{where} flags", served["flags"], mined["flags"])
            self.differ(f"{where} value", int(served["value"]), mined["value"])
            self.differ(f"{where} token_id", b64(served["token_id"])[::-1], mined["token_id"])
            self.differ(f"{where} branches", [b64(b)[::-1] for b in served["branches"]], mined["branches"])
            self.differ(
                f"{where} paths", [p.get("indices", []) for p in served["paths"]], mined["paths"]
            )

        def rng(ref):
            return (int(ref.get("offset", 0)), int(ref.get("length", 0)))

        for k, mined_input in enumerate(ins):
            if not mined_input["witnesses"]:
                continue
            witnesses = self.get_json(f"{base}/witnesses?input_index={k}")["items"]
            self.differ(
                f"{name} explorer input {k} witness count",
                len(witnesses),
                len(mined_input["witnesses"]),
            )
            for i, (served, mined) in enumerate(zip(witnesses, mined_input["witnesses"])):
                where = f"{name} explorer input {k} witness {i}"
                self.differ(f"{where} script", rng(served["script"]), mined["script"])
                self.differ(
                    f"{where} siblings",
                    (served["siblings"].get("count", 0), rng(served["siblings"]["table_ref"])),
                    mined["siblings"],
                )
                self.differ(
                    f"{where} arguments",
                    (served["arguments"].get("count", 0), rng(served["arguments"]["table_ref"])),
                    mined["arguments"],
                )

        served_wire = b""
        offset = 0
        token = None
        while True:
            path = f"{base}/wire?offset={offset}"
            if token:
                path += f"&snapshot_token={token}"
            page = self.get_json(path)
            token = page["snapshot_token"]
            served_wire += b64(page["wire_bytes"])
            if "next_offset" not in page:
                break
            offset = int(page["next_offset"])
        self.differ(f"{name} explorer /wire", served_wire, wire)
        return txid

    def check_core_inputs(self, name, route, core, ins, node_vin):
        """A core Tx's inputs against the bytes and the node's vin."""
        self.differ(f"{name} {route} input count", len(core.inputs), len(ins))
        for i, (served, mined, rpc) in enumerate(zip(core.inputs, ins, node_vin)):
            where = f"{name} {route} input {i}"
            self.differ(
                f"{where} prev_out",
                (served.prev_out.txid.hex(), served.prev_out.out_idx),
                (mined["prev_txid"].hex(), mined["prev_index"]),
            )
            if "coinbase" not in rpc:
                self.differ(
                    f"{where} node prev_out",
                    (served.prev_out.txid[::-1].hex(), served.prev_out.out_idx),
                    (rpc["txid"], rpc["vout"]),
                )
            self.differ(f"{where} sequence", served.sequence_no, mined["sequence"])
            self.differ(f"{where} node sequence", served.sequence_no, rpc["sequence"])
            self.differ(f"{where} is_mint", served.is_mint, mined["flags"] == MINT_FLAG)
            if mined["flags"] == MINT_FLAG:
                # Spends no coin: nothing about a spent coin is served, and
                # the node has none either.
                self.differ(f"{where} mint output_script", served.output_script, b"")
                self.differ(f"{where} mint sats", served.sats, 0)
                self.differ(f"{where} node mint prevout", "prevout" in rpc, False)
            elif "prevout" in rpc:
                spk = bytes.fromhex(rpc["prevout"]["scriptPubKey"]["hex"])
                self.differ(
                    f"{where} spent value",
                    served_value(served),
                    node_value(
                        int(rpc["prevout"]["value"] * XEC),
                        None if served.is_legacy else frame_token_id(spk),
                    ),
                )
                self.differ(
                    f"{where} spent output_script",
                    served.output_script.hex(),
                    rpc["prevout"]["scriptPubKey"]["hex"],
                )

    def run_test(self):
        from test_framework.chronik.client import pb

        node = self.nodes[0]
        self.differences = []
        root = lotus_v2_branch_leaf(OP_TRUE)
        self.address = regtest_native_address(root)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        self.mine(110)

        def coinbase_coin(height):
            cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
            return bytes.fromhex(cb["txid"])[::-1], int(cb["vout"][0]["value"] * XEC)

        self.log.info("A payment, a mint and a token transfer")
        (cb1, v1), (cb2, v2), (cb3, v3) = (coinbase_coin(h) for h in (1, 2, 3))
        # Twenty coins share the fee, so each one's rent runs out soon.
        share = (v1 - PAYMENT_FEE) // 20
        payment = node.sendrawtransaction(
            v7(
                [spend_input(cb1, 0, OP_TRUE)],
                [output(share, root)] + [output(share, os.urandom(32)) for _ in range(19)],
            )
        )
        # The mint input comes first, so a missing input shifts the spend.
        cb2_script = bytes.fromhex(
            node.getblock(node.getblockhash(2), 2)["tx"][0]["vout"][0]["scriptPubKey"]["hex"]
        )
        chronik = node.get_chronik_client()
        ws = chronik.ws()
        chronik_sub_script(ws, node, "other", cb2_script)
        mint_hex = v7(
            [mint_input(token_id, MINT_SCRIPT), spend_input(cb2, 0, OP_TRUE)],
            [output(v2 - FEE, root), output(1000, root, token_id)],
        )
        mint = node.sendrawtransaction(mint_hex)
        node.syncwithvalidationinterfacequeue()
        mint_ins = parse_v7(bytes.fromhex(mint_hex))["inputs"]
        self.log.info("The unconfirmed mint: every input on /tx, history and WS")
        node_vin = node.getrawtransaction(mint, True)["vin"]
        assert_equal(len(node_vin), 2)
        assert_equal(node.decoderawtransaction(mint_hex)["vin"], node_vin)
        self.check_core_inputs("mempool mint", "/tx", chronik.tx(mint).ok(), mint_ins, node_vin)
        listed = [
            t
            for t in chronik.script("other", cb2_script.hex()).unconfirmed_txs().ok().txs
            if t.txid[::-1].hex() == mint
        ]
        assert_equal(len(listed), 1)
        self.check_core_inputs("mempool mint", "history", listed[0], mint_ins, node_vin)
        # The spent coin's script subscription hears of the mint: its spend
        # is a member though a mint input comes before it.
        while True:
            msg = ws.recv()
            if msg.tx.txid[::-1].hex() == mint:
                assert_equal(msg.tx.msg_type, pb.TX_ADDED_TO_MEMPOOL)
                break
        ws.close()
        transfer = node.sendrawtransaction(
            v7(
                [spend_input(cb3, 0, OP_TRUE), spend_input(bytes.fromhex(mint)[::-1], 1, OP_TRUE)],
                [output(v3 - FEE, root), output(1000, root, token_id)],
            )
        )
        self.mine(1)
        first_block = node.getbestblockhash()
        self.log.info("The mined mint on the script's history")
        mined_vin = [
            t["vin"] for t in node.getblock(first_block, 3)["tx"] if t["txid"] == mint
        ][0]
        listed = [
            t
            for t in chronik.script("other", cb2_script.hex()).history(page_size=200).ok().txs
            if t.txid[::-1].hex() == mint
        ]
        assert_equal(len(listed), 1)
        self.check_core_inputs("mined mint", "history", listed[0], mint_ins, mined_vin)
        # Chronik's num_inputs counts every input of every tx, the coinbase's
        # too (getblockstats "ins" leaves the coinbase out).
        self.differ(
            "first block num_inputs",
            chronik.block(first_block).ok().block_info.num_inputs,
            sum(len(t["vin"]) for t in node.getblock(first_block, 2)["tx"]),
        )

        self.log.info("Mine to the payment's expiry and take its coin")
        expiry = node.gettxout(payment, 0)["expiryheight"]
        self.mine(expiry - node.getblockcount() - 1)
        sweep = node.sendrawtransaction(
            v7([expired_input(bytes.fromhex(payment)[::-1], 0)], [output(share - SWEEP_FEE, root)]),
            0,
        )
        self.mine(1)
        second_block = node.getbestblockhash()

        self.log.info("Compare every surface with the block's bytes")
        seen = set()
        for block_hash in (node.getblockhash(0), node.getblockhash(1), first_block, second_block):
            header, txs = self.block_transactions(block_hash)
            block = self.get_json(f"/explorer/blocks/{block_hash}")["block"]
            self.differ(f"{block_hash[:8]} header_wire", b64(block["header_wire"]), header)
            listed = self.get_json(f"/explorer/blocks/{block_hash}/transactions")["items"]
            self.differ(f"{block_hash[:8]} tx list", len(listed), len(txs))
            for index, wire in enumerate(txs):
                txid = self.check_tx(block_hash, index, wire)
                self.differ(
                    f"{block_hash[:8]}/{index} tx list txid", b64(listed[index]["txid"]).hex(), txid
                )
                self.differ(
                    f"{block_hash[:8]}/{index} tx list wire_size",
                    int(listed[index]["wire_size"]),
                    len(wire),
                )
                seen.add(txid)
        assert {payment, mint, transfer, sweep} <= seen

        for difference in self.differences:
            self.log.info(f"DIFFERENCE {difference}")
        assert_equal(self.differences, [])


if __name__ == "__main__":
    ChronikServesBlockBytesTest().main()
