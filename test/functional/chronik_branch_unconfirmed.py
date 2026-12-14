#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A native address's unconfirmed transactions and coins on Chronik.

A native address pays one branch root: a type 0 address names the root, a
type 1 (keyhash) address names a key hash whose root is the branch leaf of
its keyhash program. Chronik serves the root's history and coins on
/script/branch/:root/{history,confirmed-txs,unconfirmed-txs,utxos}, the same
routes and the same index (group history and UTXOs with their mempool parts)
as a script, the same script type the WebSocket "branch" subscription takes,
and the same rows on /script/batch/{utxos,summary}. The native service's
/branches/{utxos,outputs} list the root's mempool outputs apart from the
confirmed pages, in `unconfirmed_items` on the first page, and mark a coin a
mempool tx spends with `unconfirmed_spend`.

Every tx and coin carries a status: TX_STATUS_UNCONFIRMED in the mempool,
TX_STATUS_FROZEN once Snowstorm froze it at the node answering, and
TX_STATUS_CONFIRMED in a block.

1. Two nodes: node 1 links out to node 0 and polls it; node 0, with no
   outbound peer, is off. Avalanche has no quorum. A payment made on node 1 shows in
   node 0's unconfirmed view of the address; a conflicting block mined by
   node 0 takes it out of both views; node 1 cannot freeze with node 0 off,
   so it is unconfirmed at both. Then node 0 links out to node 1 as well,
   Snowstorm is on at both for the next tip, with the minimum polled peers
   lowered to one (snowstorm_on_both), and another
   payment, to a keyhash address of its own, is frozen at both once they
   freeze it and confirmed once mined; a spend of that confirmed coin marks
   the coin spent by an unconfirmed (here frozen) tx, on every page, while
   its own output is listed apart on the first.
2. Node 0 alone, Snowstorm off, once for each address type: the test pays
   the address, spends that coin before it is mined (a keyhash coin with a
   signature), mints a token to it, lets a conflicting block take a third
   payment out of the mempool, mines, and disconnects the block again.

At each step every served field is compared with the node's own view
(getrawtransaction, gettxout with the mempool). A token coin is served with
native sats 0 and its token id and quantity in `token`; the token shows on
/script/asset/:token_id.

Order. unconfirmed-txs: oldest first seen first. confirmed-txs: by block, and
in a block in the block's order. history: the unconfirmed newest first seen
first, then the confirmed newest block first, and in a block the
transactions never seen unconfirmed first, then newest first seen first, a
tie in the reverse of the block's order.
"""

import base64
import json
import struct
import urllib.error
import urllib.request

from test_framework.key import ECKey
from test_framework.messages import (
    XEC,
    CTransaction,
    FromHex,
    blake3_single_chunk,
    lotus_v2_branch_leaf,
    ser_compact_size,
)
from test_framework.snowstorm import SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, chronik_port
from test_framework.v7tx import (
    bip340_sign,
    coin_of,
    keyhash_program,
    regtest_native_address,
    signing_message,
)

OP_TRUE = b"\x4e"
# Push 2, drop it, push 1: true, and a branch of its own.
WALLET_SCRIPT = b"\x4f\x79\x4e"
# One mint script, so one token, per run of the scenario.
MINT_SCRIPTS = {0: b"\x79\x4e", 1: b"\x79\x4f\x79\x4e"}
FEE = 100_000
UNCONFIRMED = "TX_STATUS_UNCONFIRMED"
FROZEN = "TX_STATUS_FROZEN"
CONFIRMED = "TX_STATUS_CONFIRMED"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def json_status(message) -> str:
    # A reader may leave out the default, TX_STATUS_UNCONFIRMED.
    return message.get("tx_status", UNCONFIRMED)


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def spend_input(txid: str, vout: int, script: bytes) -> bytes:
    out = bytes.fromhex(txid)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
    return out + ser_compact_size(0) + ser_compact_size(1) + witness(script)


def mint_input(token_id: bytes, script: bytes) -> bytes:
    return token_id + struct.pack("<IIB", 0, 0xFFFFFFFF, 3) + witness(script)


def output(value: int, root: bytes, token_id: bytes = None) -> bytes:
    out = struct.pack("<BQ", 1 if token_id else 0, value)
    if token_id:
        out += token_id
    out += ser_compact_size(1) + root
    return out + ser_compact_size(1) + ser_compact_size(1) + ser_compact_size(0)


def v7(inputs: list, outputs: list) -> str:
    raw = struct.pack("<IQHH", 7, 0, len(inputs), len(outputs))
    return (raw + b"".join(inputs) + b"".join(outputs)).hex()


def served_value(served) -> tuple:
    """(native sats, token id hex, token quantity) of a served output, input
    or coin."""
    if served.HasField("token"):
        assert_equal(served.token.entry_idx, -1)
        assert not served.token.HasField("token_type")
        return served.sats, served.token.token_id, served.token.atoms
    return served.sats, "", 0


def node_value(value, fields) -> tuple:
    """The same triple from the node: a value and its output fields."""
    atoms = int(value * XEC)
    if fields.get("has_token"):
        return 0, fields["token_id"], atoms
    return atoms, "", 0


class NativeWallet:
    """The coins of one native address, of type 0 or 1."""

    def __init__(self, address_type: int, secret: int = 7):
        self.address_type = address_type
        if address_type == 0:
            self.script = WALLET_SCRIPT
            self.root = lotus_v2_branch_leaf(WALLET_SCRIPT)
            self.address = regtest_native_address(self.root)
        else:
            self.key = ECKey()
            self.key.set(bytes([secret] * 32), True)
            self.xonly = self.key.get_pubkey().get_bytes()[1:]
            self.script = keyhash_program(self.xonly)
            self.root = lotus_v2_branch_leaf(self.script)
            self.address = regtest_native_address(
                blake3_single_chunk(self.xonly), address_type=1
            )

    def spend(self, node, txid: str, vout: int, outputs: list) -> str:
        """A transaction spending the address's coin txid:vout."""
        raw = v7([spend_input(txid, vout, self.script)], outputs)
        if self.address_type == 0:
            return raw
        tx = FromHex(CTransaction(), raw)
        prev = FromHex(CTransaction(), node.getrawtransaction(txid))
        msg = signing_message(tx, [coin_of(prev.vout[vout])], 0, 0)
        sig = bip340_sign(self.key.get_bytes(), msg)
        tx.vin[0].vWitnesses = [(self.script, [], [sig, self.xonly])]
        return tx.serialize().hex()


class ChronikBranchUnconfirmedTest(SnowstormMesh, BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Two nodes: the minimum polled peers lowered to one (regtest only).
        self.extra_args = [["-coinbaseversion=7", "-chronik", "-txindex",
                            "-snowstormminpolled=1"]] * 2

    def coinbase_coin(self, node, height):
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return cb["txid"], int(cb["vout"][0]["value"] * XEC)

    def served(self, node, script_type, member):
        payload = member[::-1].hex() if script_type in ("branch", "taproot", "asset") else member.hex()
        return node.get_chronik_client().script(script_type, payload)

    def coin(self, node, txid, n):
        """(value triple, scriptPubKey hex) of a coin as the node has it
        (mempool included), or None if spent."""
        txout = node.gettxout(txid, n, True)
        if txout is None:
            return None
        return (
            node_value(txout["value"], txout["output"]),
            txout["scriptPubKey"]["hex"],
        )

    def check_tx(self, node, served_tx, spent):
        """A served tx against getrawtransaction; `spent` = the node's coins
        of its inputs (see coin), read before they were spent, None for a
        mint input."""
        rpc = node.getrawtransaction(served_tx.txid[::-1].hex(), True)
        assert_equal(served_tx.size, rpc["size"])
        assert_equal(served_tx.version, rpc["version"])
        assert_equal(len(served_tx.inputs), len(rpc["vin"]))
        for served, vin, coin in zip(served_tx.inputs, rpc["vin"], spent):
            assert_equal(
                (served.prev_out.txid[::-1].hex(), served.prev_out.out_idx),
                (vin["txid"], vin["vout"]),
            )
            assert_equal(served.sequence_no, vin["sequence"])
            if coin is None:
                assert served.is_mint
                assert_equal((served.sats, served.output_script), (0, b""))
                assert not served.HasField("token")
            else:
                assert not served.is_mint
                assert_equal((served_value(served), served.output_script.hex()), coin)
        assert_equal(len(served_tx.outputs), len(rpc["vout"]))
        for served, vout in zip(served_tx.outputs, rpc["vout"]):
            assert_equal(served_value(served), node_value(vout["value"], vout["output"]))
            assert_equal(served.output_script.hex(), vout["scriptPubKey"]["hex"])
        if "blockhash" in rpc and rpc.get("confirmations", 0) > 0:
            assert_equal(served_tx.tx_status, self.pb.TX_STATUS_CONFIRMED)
            assert_equal(served_tx.block.hash[::-1].hex(), rpc["blockhash"])
            assert_equal(
                served_tx.block.height, node.getblock(rpc["blockhash"])["height"]
            )
        else:
            assert served_tx.tx_status != self.pb.TX_STATUS_CONFIRMED
            assert not served_tx.HasField("block")

    def check_utxo(self, node, utxo, txid, n):
        txout = node.gettxout(txid, n, True)
        assert_equal(served_value(utxo), node_value(txout["value"], txout["output"]))
        assert_equal(utxo.is_coinbase, txout["coinbase"])
        if txout["confirmations"] == 0:
            assert utxo.tx_status != self.pb.TX_STATUS_CONFIRMED
            assert_equal(utxo.block_height, -1)
            assert not utxo.HasField("expiry_height")
        else:
            tip = node.getblockcount()
            assert_equal(utxo.tx_status, self.pb.TX_STATUS_CONFIRMED)
            assert_equal(utxo.block_height, tip - txout["confirmations"] + 1)
            assert_equal(utxo.expiry_height, txout["expiryheight"])

    def check_utxos(self, node, script_type, member, expected):
        """The served coins are `expected` [(txid, n)], each as gettxout has
        it, on the single route and as a batch row."""
        from test_framework.chronik.client import pb

        utxos = self.served(node, script_type, member).utxos().ok()
        assert_equal(utxos.script, member)
        served = sorted(
            (u.outpoint.txid[::-1].hex(), u.outpoint.out_idx, u) for u in utxos.utxos
        )
        assert_equal([(t, n) for t, n, _ in served], sorted(expected))
        for txid, n, utxo in served:
            self.check_utxo(node, utxo, txid, n)
        ref = pb.ScriptRef(script_type=script_type, payload=member)
        batch = node.get_chronik_client().script_batch_utxos(
            [(script_type, member.hex())]
        ).ok()
        assert_equal(len(batch.rows), 1)
        assert_equal(batch.rows[0].script, ref)
        assert_equal(batch.rows[0].utxos, utxos)

    def wait_for_history(
        self, node, script_type, member, unconfirmed, confirmed, confirmed_history=None
    ):
        """Wait until Chronik serves exactly these txids in the module's
        order: `unconfirmed` oldest first seen first, `confirmed` in block
        order, `confirmed_history` as history lists them (default: the
        reverse of `confirmed`). The batch summary row agrees."""
        from test_framework.chronik.client import pb

        chronik = node.get_chronik_client()
        client = self.served(node, script_type, member)
        ref = pb.ScriptRef(script_type=script_type, payload=member)

        def served():
            unconf = [t.txid[::-1].hex() for t in client.unconfirmed_txs().ok().txs]
            conf = [t.txid[::-1].hex() for t in client.confirmed_txs().ok().txs]
            history = [t.txid[::-1].hex() for t in client.history().ok().txs]
            [row] = chronik.script_batch_summary([(script_type, member.hex())]).ok().rows
            assert_equal(row.script, ref)
            latest = row.latest_tx.txid[::-1].hex() if row.HasField("latest_tx") else None
            return unconf, conf, history, row.num_txs, latest

        if confirmed_history is None:
            confirmed_history = list(reversed(confirmed))
        history = list(reversed(unconfirmed)) + list(confirmed_history)
        expected = (
            unconfirmed,
            confirmed,
            history,
            len(history),
            history[0] if history else None,
        )
        try:
            self.wait_until(lambda: served() == expected, timeout=20)
        except AssertionError:
            self.log.info(f"served {served()}, expected {expected}")
            raise

    def branches(self, node, route, root, page_size=None):
        """POST /branches/{route} for the root, as JSON, every page:
        (confirmed items, unconfirmed items), each sorted
        [(txid, n, status, unconfirmed spend)], an unconfirmed spend being
        (txid, input index, status) or None. Only the first page lists
        unconfirmed items."""
        url = f"http://127.0.0.1:{chronik_port(node.index)}/branches/{route}"
        body = {"any_branch": [b64(root[::-1])]}
        if page_size is not None:
            body["page_size"] = page_size

        def entry(item, confirmed):
            record = item["record"]
            assert_equal(item["matching_positions"], [0])
            assert_equal("creation" in record, confirmed)
            assert_equal(json_status(record) == CONFIRMED, confirmed)
            spend = record.get("unconfirmed_spend")
            if spend is not None:
                spend = (
                    base64.b64decode(spend["txid"]).hex(),
                    spend.get("input_index", 0),
                    json_status(spend),
                )
            return (
                base64.b64decode(record["txid"]).hex(),
                record.get("out_idx", 0),
                json_status(record),
                spend,
            )

        confirmed, unconfirmed = [], None
        while True:
            request = urllib.request.Request(
                url,
                data=json.dumps(body).encode(),
                headers={"Accept": "application/json", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                page = json.load(response)
            if unconfirmed is None:
                unconfirmed = [entry(i, False) for i in page.get("unconfirmed_items", [])]
            else:
                assert_equal(page.get("unconfirmed_items", []), [])
            confirmed += [entry(i, True) for i in page.get("items", [])]
            if not page.get("next_cursor"):
                return sorted(confirmed), sorted(unconfirmed)
            body["cursor"] = page["next_cursor"]

    def wait_for_branches(self, node, root, utxos, outputs=None, page_size=None):
        """Until /branches/utxos serves `utxos` and /branches/outputs serves
        `outputs` (default: the same), each (confirmed, unconfirmed) as
        branches() returns them."""
        expected = {
            "utxos": tuple(sorted(x) for x in utxos),
            "outputs": tuple(sorted(x) for x in (outputs or utxos)),
        }

        def served():
            try:
                return {r: self.branches(node, r, root, page_size) for r in expected}
            except urllib.error.HTTPError as e:
                # 503 while the confirmed index catches up with the tip.
                assert_equal(e.code, 503)
                return None

        try:
            self.wait_until(lambda: served() == expected, timeout=20)
        except AssertionError:
            self.log.info(f"served {served()}, expected {expected}")
            raise

    def snowstorm_on_both(self, a, b):
        """Snowstorm on for the tip at both nodes, each with the other as its
        outbound peer: mine until a tip arrives with it."""
        self.connect_nodes(0, 1)
        self.wait_until(lambda: b.getsnowstorminfo()["host"]["pollable_peers"] == 1)
        self.mine_until_on(miner=1, address=self.payer_address)

    def freeze(self, node, txids):
        """Until Snowstorm at `node` froze its whole mempool, `txids` among
        it: the one step that needs two fresh regtest nodes to freeze."""
        def frozen():
            mempool = node.getrawmempool()
            ss = node.getsnowstorminfo()
            return set(txids) <= set(mempool) and len(mempool) <= ss["frozen"]["overlay_size"]
        try:
            self.wait_until(frozen, timeout=60)
        except AssertionError:
            ss = node.getsnowstorminfo()
            self.log.info(f"mempool {node.getrawmempool()}, snowstorm {ss}")
            raise

    def check_statuses(self, node, statuses):
        """The core surfaces give each txid its status: /tx, and the branch
        coins it created."""
        for txid, status in statuses.items():
            assert_equal(self.pb.TxStatus.Name(node.get_chronik_client().tx(txid).ok().tx_status), status)

    def run_test(self):
        from test_framework.chronik.client import pb

        self.pb = pb
        payer = lotus_v2_branch_leaf(OP_TRUE)
        self.payer_address = regtest_native_address(payer)
        self.payer = payer
        a, b = self.nodes[1], self.nodes[0]
        self.generatetoaddress(b, 110, self.payer_address)
        self.next_coinbase = 1
        self.two_nodes(a, b)

        self.disconnect_nodes(0, 1)
        for address_type in (0, 1):
            self.scenario(self.nodes[0], NativeWallet(address_type))

    def take_coinbase(self, node):
        txid, value = self.coinbase_coin(node, self.next_coinbase)
        self.next_coinbase += 1
        return txid, value

    def two_nodes(self, a, b):
        self.log.info("Two nodes: node 1 (A) links out to node 0 (B), which is off")
        self.wait_until(lambda: a.getsnowstorminfo()["host"]["pollable_peers"] == 1)
        self.generatetoaddress(b, 1, self.payer_address)
        # A is on or off as the network-size estimate allows; with B off it
        # freezes nothing either way.
        assert_equal(b.getsnowstorminfo()["snowstorm_on"], False)
        for node in (a, b):
            assert_equal(node.getsnowstorminfo()["enabled"], True)
            assert_equal(node.getavalancheinfo()["ready_to_poll"], False)

        # A keyhash address of its own, apart from the scenario's.
        wallet = NativeWallet(1, secret=8)
        root = wallet.root
        cb, value = self.take_coinbase(b)
        cb_coin = self.coin(b, cb, 0)
        self.log.info("A payment made on A shows in B's unconfirmed view")
        pay = a.sendrawtransaction(v7([spend_input(cb, 0, OP_TRUE)], [output(value - FEE, root)]))
        for node in (a, b):
            self.wait_for_history(node, "branch", root, [pay], [])
            self.check_tx(node, node.get_chronik_client().tx(pay).ok(), [cb_coin])
            self.check_utxos(node, "branch", root, [(pay, 0)])
            # A cannot freeze with B off: unconfirmed at both.
            self.wait_for_branches(node, root, ([], [(pay, 0, UNCONFIRMED, None)]))
            self.check_statuses(node, {pay: UNCONFIRMED})

        self.log.info("A conflicting block mined by B takes it out of A's view")
        conflict = v7([spend_input(cb, 0, OP_TRUE)], [output(value - 2 * FEE, self.payer)])
        block = self.generateblock(b, self.payer_address, [conflict])["hash"]
        assert_equal(a.getbestblockhash(), block)
        for node in (a, b):
            assert pay not in node.getrawmempool()
            self.wait_for_history(node, "branch", root, [], [])
            node.get_chronik_client().tx(pay).err(404)
            self.check_utxos(node, "branch", root, [])
            self.wait_for_branches(node, root, ([], []))

        self.log.info("Snowstorm on at both: a payment frozen at both")
        self.snowstorm_on_both(a, b)
        cb, value = self.take_coinbase(b)
        half = (value - FEE) // 2
        pay = a.sendrawtransaction(
            v7([spend_input(cb, 0, OP_TRUE)], [output(half, root), output(half, root)])
        )
        for node in (a, b):
            self.freeze(node, [pay])
        for node, status in ((b, FROZEN), (a, FROZEN)):
            self.wait_for_branches(node, root, ([], [(pay, 0, status, None), (pay, 1, status, None)]))
            self.check_statuses(node, {pay: status})
            for utxo in self.served(node, "branch", root).utxos().ok().utxos:
                assert_equal(self.pb.TxStatus.Name(utxo.tx_status), status)

        self.log.info("Confirmed at both once mined")
        self.generatetoaddress(a, 1, self.payer_address)
        mined = [(pay, 0, CONFIRMED, None), (pay, 1, CONFIRMED, None)]
        for node in (a, b):
            self.wait_for_branches(node, root, (mined, []))
            self.check_statuses(node, {pay: CONFIRMED})

        self.log.info("An unconfirmed spend marks the confirmed coin, on every page")
        spend = a.sendrawtransaction(wallet.spend(a, pay, 0, [output(half - FEE, root)]))
        self.wait_for_history(b, "branch", root, [spend], [pay])
        for node in (a, b):
            self.freeze(node, [spend])
        for node, status in ((b, FROZEN), (a, FROZEN)):
            confirmed = [(pay, 0, CONFIRMED, (spend, 0, status)), (pay, 1, CONFIRMED, None)]
            outputs = (confirmed, [(spend, 0, status, None)])
            for page_size in (None, 1):
                self.wait_for_branches(node, root, outputs, page_size=page_size)
            self.check_statuses(node, {pay: CONFIRMED, spend: status})
            # The core view leaves the spent coin out.
            self.check_utxos(node, "branch", root, [(pay, 1), (spend, 0)])

        self.generatetoaddress(a, 1, self.payer_address)
        mined = [(pay, 1, CONFIRMED, None), (spend, 0, CONFIRMED, None)]
        for node in (a, b):
            self.wait_for_branches(
                node, root, (mined, []), ([(pay, 0, CONFIRMED, None)] + mined, [])
            )
        self.ws_status_events(a, b, root)

    def ws_status_events(self, a, b, root):
        """A subscriber to the address and one to the txid each get the
        freeze as it happens, the end of it when a block wipes the layer and
        leaves the payment unconfirmed, the next freeze, and then the
        ordinary confirmation alone: no event for leaving the frozen state
        on the way into a block. Events can be missed (a dropped connection);
        a client that reconnects reloads tx_status over HTTP."""
        self.log.info("WebSocket: status changes reach address and txid subscribers")
        pb = self.pb
        chronik = a.get_chronik_client()
        cb, value = self.take_coinbase(b)
        raw = v7([spend_input(cb, 0, OP_TRUE)], [output(value - FEE, root)])
        txid = a.decoderawtransaction(raw)["txid"]
        by_address, by_txid = chronik.ws(), chronik.ws()
        with a.assert_debug_log([f"WS subscribe to branch {root[::-1].hex()}"]):
            by_address.sub_script("branch", root)
        with a.assert_debug_log([f"WS subscribe to txid {txid}"]):
            by_txid.sub_txid(txid)

        def expect(msg_type, status=None):
            msg = pb.MsgTx(msg_type=msg_type, txid=bytes.fromhex(txid)[::-1])
            if status is not None:
                msg.tx_status = status
            for ws in (by_address, by_txid):
                assert_equal(ws.recv().tx, msg)

        assert_equal(a.sendrawtransaction(raw), txid)
        expect(pb.TX_ADDED_TO_MEMPOOL)
        expect(pb.TX_STATUS_CHANGED, pb.TX_STATUS_FROZEN)
        self.check_statuses(a, {txid: FROZEN})

        # A block without it starts the tip's frozen set over.
        self.generateblock(a, self.payer_address, [])
        assert txid in a.getrawmempool()
        expect(pb.TX_STATUS_CHANGED, pb.TX_STATUS_UNCONFIRMED)
        # Snowstorm freezes it again on the new tip.
        expect(pb.TX_STATUS_CHANGED, pb.TX_STATUS_FROZEN)

        self.generatetoaddress(a, 1, self.payer_address)
        assert txid not in a.getrawmempool()
        expect(pb.TX_CONFIRMED)
        self.check_statuses(a, {txid: CONFIRMED})
        by_address.close()
        by_txid.close()
        self.ws_carried_status(a, b, root)

    def ws_carried_status(self, a, b, root):
        """Two payments to the address frozen in two layers: the miner builds
        on the one behind the newest, so its block holds the first, and the
        second stays frozen across it. The address's subscriber gets the
        first's confirmation and then the second's, with no status event for
        the second in between. (A session drops a message equal to the one it
        sent last, so a subscriber of the second's txid alone can't tell.)"""
        self.log.info("WebSocket: a payment kept frozen across a block sends no status event")
        pb = self.pb
        chronik = a.get_chronik_client()
        ws = chronik.ws()
        with a.assert_debug_log([f"WS subscribe to branch {root[::-1].hex()}"]):
            ws.sub_script("branch", root)
        txids = []

        def expect(i, msg_type, status=None):
            msg = pb.MsgTx(msg_type=msg_type, txid=bytes.fromhex(txids[i])[::-1])
            if status is not None:
                msg.tx_status = status
            assert_equal(ws.recv().tx, msg)

        for i in range(2):
            cb, value = self.take_coinbase(b)
            raw = v7([spend_input(cb, 0, OP_TRUE)], [output(value - FEE, root)])
            txids.append(a.decoderawtransaction(raw)["txid"])
            assert_equal(a.sendrawtransaction(raw), txids[i])
            expect(i, pb.TX_ADDED_TO_MEMPOOL)
            # Frozen alone, so the next payment freezes in a layer of its own.
            expect(i, pb.TX_STATUS_CHANGED, pb.TX_STATUS_FROZEN)
            self.freeze(a, [txids[i]])

        carried = a.getsnowstorminfo()["frozen"]["carried"]
        block = self.generatetoaddress(a, 1, self.payer_address)[0]
        assert_equal(a.getblock(block)["tx"][1:], [txids[0]])
        self.wait_until(lambda: a.getsnowstorminfo()["frozen"]["carried"] == carried + 1)
        self.check_statuses(a, {txids[0]: CONFIRMED, txids[1]: FROZEN})
        expect(0, pb.TX_CONFIRMED)

        block = self.generatetoaddress(a, 1, self.payer_address)[0]
        assert_equal(a.getblock(block)["tx"][1:], [txids[1]])
        # The next event is its confirmation: none came across the first block.
        expect(1, pb.TX_CONFIRMED)
        self.check_statuses(a, {txids[1]: CONFIRMED})
        ws.close()

    def scenario(self, node, wallet):
        from test_framework.chronik.client import pb

        no_sync = self.no_op
        root = wallet.root
        mint_script = MINT_SCRIPTS[wallet.address_type]
        token_id = lotus_v2_branch_leaf(mint_script)
        chronik = node.get_chronik_client()
        self.log.info(f"Type {wallet.address_type} address {wallet.address}")
        info = node.validateaddress(wallet.address)
        assert_equal(info["type"], wallet.address_type)
        assert_equal(info["scriptPubKey"], output(0, root).hex())
        self.wait_for_history(node, "branch", root, [], [])

        ws = chronik.ws()
        with node.assert_debug_log([f"WS subscribe to branch {root[::-1].hex()}"]):
            ws.sub_script("branch", root)

        self.log.info("A payment to the address, before it is mined")
        cb1, v1 = self.take_coinbase(node)
        cb1_coin = self.coin(node, cb1, 0)
        t = int(node.getblock(node.getbestblockhash())["time"]) + 1
        node.setmocktime(t)
        pay = node.sendrawtransaction(
            v7([spend_input(cb1, 0, OP_TRUE)], [output(v1 - FEE, root)])
        )
        self.wait_for_history(node, "branch", root, [pay], [])
        assert_equal(ws.recv().tx, pb.MsgTx(msg_type=pb.TX_ADDED_TO_MEMPOOL, txid=bytes.fromhex(pay)[::-1]))
        self.check_tx(node, chronik.tx(pay).ok(), [cb1_coin])
        self.check_tx(node, self.served(node, "branch", root).unconfirmed_txs().ok().txs[0], [cb1_coin])
        self.check_utxos(node, "branch", root, [(pay, 0)])
        self.wait_for_branches(node, root, ([], [(pay, 0, UNCONFIRMED, None)]))

        self.log.info("Its coin spent before it is mined: a chain of two")
        pay_coin = self.coin(node, pay, 0)
        node.setmocktime(t + 1)
        spend = node.sendrawtransaction(
            wallet.spend(node, pay, 0, [output(v1 - 2 * FEE, root)])
        )
        self.wait_for_history(node, "branch", root, [pay, spend], [])
        self.check_tx(node, chronik.tx(spend).ok(), [pay_coin])
        self.check_utxos(node, "branch", root, [(spend, 0)])
        chain = [(pay, 0, UNCONFIRMED, (spend, 0, UNCONFIRMED)), (spend, 0, UNCONFIRMED, None)]
        self.wait_for_branches(node, root, ([], chain))

        self.log.info("A token minted to the address: native sats 0, its token apart")
        cb2, v2 = self.take_coinbase(node)
        cb2_coin = self.coin(node, cb2, 0)
        node.setmocktime(t + 2)
        mint = node.sendrawtransaction(
            v7(
                [mint_input(token_id, mint_script), spend_input(cb2, 0, OP_TRUE)],
                [output(v2 - FEE, self.payer), output(1000, root, token_id)],
            )
        )
        self.wait_for_history(node, "branch", root, [pay, spend, mint], [])
        self.wait_for_history(node, "asset", token_id, [mint], [])
        self.check_tx(node, chronik.tx(mint).ok(), [None, cb2_coin])
        self.check_utxos(node, "branch", root, [(spend, 0), (mint, 1)])
        self.check_utxos(node, "asset", token_id, [(mint, 1)])
        token_coin = self.served(node, "asset", token_id).utxos().ok().utxos[0]
        assert_equal(served_value(token_coin), (0, token_id[::-1].hex(), 1000))
        # The coin's own script (its output frame) on the script index.
        token_frame = output(1000, root, token_id)
        self.check_utxos(node, "other", token_frame, [(mint, 1)])
        unconfirmed = chain + [(mint, 1, UNCONFIRMED, None)]
        self.wait_for_branches(node, root, ([], unconfirmed))

        self.log.info("A payment a conflicting block takes out of the mempool")
        cb3, v3 = self.take_coinbase(node)
        cb3_coin = self.coin(node, cb3, 0)
        node.setmocktime(t + 3)
        doomed = node.sendrawtransaction(
            v7([spend_input(cb3, 0, OP_TRUE)], [output(v3 - FEE, root)])
        )
        self.wait_for_history(node, "branch", root, [pay, spend, mint, doomed], [])
        self.check_tx(node, chronik.tx(doomed).ok(), [cb3_coin])
        conflict = v7([spend_input(cb3, 0, OP_TRUE)], [output(v3 - 2 * FEE, self.payer)])
        conflict_block = self.generateblock(
            node, self.payer_address, [conflict], sync_fun=no_sync
        )["hash"]
        assert doomed not in node.getrawmempool()
        self.wait_for_history(node, "branch", root, [pay, spend, mint], [])
        chronik.tx(doomed).err(404)
        self.check_utxos(node, "branch", root, [(spend, 0), (mint, 1)])
        self.wait_for_branches(node, root, ([], unconfirmed))

        self.log.info("Mined: the same transactions, now confirmed, in block order")
        block = self.generatetoaddress(node, 1, self.payer_address, sync_fun=no_sync)[0]
        assert_equal(node.getrawmempool(), [])
        in_block = [txid for txid in node.getblock(block)["tx"] if txid in (pay, spend, mint)]
        assert_equal(sorted(in_block), sorted([pay, spend, mint]))
        # One block, each first seen unconfirmed: newest first seen first.
        self.wait_for_history(node, "branch", root, [], in_block, [mint, spend, pay])
        self.wait_for_history(node, "asset", token_id, [], [mint])
        for txid, spent in ((pay, [cb1_coin]), (spend, [pay_coin]), (mint, [None, cb2_coin])):
            self.check_tx(node, chronik.tx(txid).ok(), spent)
        for served_tx in self.served(node, "branch", root).confirmed_txs().ok().txs:
            assert_equal(served_tx.block.hash[::-1].hex(), block)
        self.check_utxos(node, "branch", root, [(spend, 0), (mint, 1)])
        self.check_utxos(node, "asset", token_id, [(mint, 1)])
        self.check_utxos(node, "other", token_frame, [(mint, 1)])
        coins = [(spend, 0, CONFIRMED, None), (mint, 1, CONFIRMED, None)]
        self.wait_for_branches(node, root, (coins, []), ([(pay, 0, CONFIRMED, None)] + coins, []))
        self.check_statuses(node, {pay: CONFIRMED, spend: CONFIRMED, mint: CONFIRMED})

        self.log.info("The block disconnected: unconfirmed again")
        node.invalidateblock(block)
        self.wait_until(lambda: sorted(node.getrawmempool()) == sorted([pay, spend, mint]))
        self.wait_until(
            lambda: sorted(
                t.txid[::-1].hex() for t in self.served(node, "branch", root).unconfirmed_txs().ok().txs
            )
            == sorted([pay, spend, mint])
        )
        client = self.served(node, "branch", root)
        assert_equal(len(client.confirmed_txs().ok().txs), 0)
        history = [t.txid[::-1].hex() for t in client.history().ok().txs]
        assert_equal(sorted(history), sorted([pay, spend, mint]))
        for txid, spent in ((pay, [cb1_coin]), (spend, [pay_coin]), (mint, [None, cb2_coin])):
            self.check_tx(node, chronik.tx(txid).ok(), spent)
        self.check_utxos(node, "branch", root, [(spend, 0), (mint, 1)])
        self.check_utxos(node, "asset", token_id, [(mint, 1)])
        assert_equal(node.getbestblockhash(), conflict_block)
        self.wait_for_branches(node, root, ([], unconfirmed))
        self.check_statuses(node, {pay: UNCONFIRMED, spend: UNCONFIRMED, mint: UNCONFIRMED})
        ws.close()

        # Leave an empty mempool for the next run.
        node.reconsiderblock(block)
        assert_equal(node.getrawmempool(), [])
        node.setmocktime(0)


if __name__ == "__main__":
    ChronikBranchUnconfirmedTest().main()
