#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A native address's unconfirmed transactions and coins on Chronik.

A native address pays one branch root. Chronik serves the root's history and
coins on /script/branch/:root/{history,confirmed-txs,unconfirmed-txs,utxos},
the same routes and the same index (group history and UTXOs with their
mempool parts) as a script, and the same script type the WebSocket "branch"
subscription takes. The test pays the address, spends that coin before it is
mined, lets a conflicting block take a third payment out of the mempool,
mines, and disconnects the block again; at each step every served field is
compared with the node's own view (getrawtransaction, gettxout with the
mempool). The token the address receives shows on /script/asset/:token_id.
"""

import struct

from test_framework.messages import XEC, lotus_v2_branch_leaf, ser_compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import regtest_native_address

OP_TRUE = b"\x4e"
# Push 2, drop it, push 1: true, and a branch of its own.
WALLET_SCRIPT = b"\x4f\x79\x4e"
MINT_SCRIPT = b"\x79\x4e"
FEE = 100_000


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


def witness(script: bytes) -> bytes:
    return ser_bytes(script) + ser_compact_size(0) + ser_compact_size(0)


def spend_input(txid: str, vout: int, script: bytes) -> bytes:
    out = bytes.fromhex(txid) + struct.pack("<IIB", vout, 0xFFFFFFFF, 1)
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


class ChronikBranchUnconfirmedTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        # One node: a payment is mined when this test mines it.
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7", "-chronik", "-txindex"]]

    def coinbase_coin(self, height):
        cb = self.nodes[0].getblock(self.nodes[0].getblockhash(height), 2)["tx"][0]
        return cb["txid"], int(cb["vout"][0]["value"] * XEC)

    def served(self, script_type, member):
        chronik = self.nodes[0].get_chronik_client()
        return chronik.script(script_type, member.hex())

    def check_tx(self, served_tx, spent):
        """A served tx against getrawtransaction; `spent` = the node's coins
        (value, scriptPubKey hex) of its inputs, read before they were spent."""
        node = self.nodes[0]
        rpc = node.getrawtransaction(served_tx.txid.hex(), True)
        assert_equal(served_tx.size, rpc["size"])
        assert_equal(served_tx.version, rpc["version"])
        assert_equal(len(served_tx.inputs), len(rpc["vin"]))
        for served, vin, coin in zip(served_tx.inputs, rpc["vin"], spent):
            assert_equal(
                (served.prev_out.txid.hex(), served.prev_out.out_idx),
                (vin["txid"], vin["vout"]),
            )
            assert_equal(served.sequence_no, vin["sequence"])
            if coin is None:
                assert served.is_mint
                assert_equal((served.sats, served.output_script), (0, b""))
            else:
                assert not served.is_mint
                assert_equal((served.sats, served.output_script.hex()), coin)
        assert_equal(len(served_tx.outputs), len(rpc["vout"]))
        for served, vout in zip(served_tx.outputs, rpc["vout"]):
            assert_equal(served.sats, int(vout["value"] * XEC))
            assert_equal(served.output_script.hex(), vout["scriptPubKey"]["hex"])
        if "blockhash" in rpc and rpc.get("confirmations", 0) > 0:
            assert_equal(served_tx.block.hash.hex(), rpc["blockhash"])
            assert_equal(
                served_tx.block.height, node.getblock(rpc["blockhash"])["height"]
            )
        else:
            assert not served_tx.HasField("block")

    def coin(self, txid, n):
        """(value, scriptPubKey hex) of a coin as the node has it (mempool
        included), or None if spent."""
        txout = self.nodes[0].gettxout(txid, n, True)
        if txout is None:
            return None
        return int(txout["value"] * XEC), txout["scriptPubKey"]["hex"]

    def check_utxos(self, script_type, member, expected):
        """The served coins are `expected` [(txid, n)], each as gettxout has it."""
        node = self.nodes[0]
        utxos = self.served(script_type, member).utxos().ok()
        assert_equal(utxos.script, member)
        served = sorted(
            (u.outpoint.txid.hex(), u.outpoint.out_idx, u) for u in utxos.utxos
        )
        assert_equal([(t, n) for t, n, _ in served], sorted(expected))
        tip = node.getblockcount()
        for txid, n, utxo in served:
            txout = node.gettxout(txid, n, True)
            assert_equal(utxo.sats, int(txout["value"] * XEC))
            assert_equal(utxo.is_coinbase, txout["coinbase"])
            if txout["confirmations"] == 0:
                assert_equal(utxo.block_height, -1)
                assert not utxo.HasField("expiry_height")
            else:
                assert_equal(utxo.block_height, tip - txout["confirmations"] + 1)
                assert_equal(utxo.expiry_height, txout["expiryheight"])

    def wait_for_history(self, script_type, member, unconfirmed, confirmed):
        """Wait until Chronik serves exactly these txids, each once: the
        unconfirmed ones oldest first, then the whole history with the
        unconfirmed newest first before the confirmed ones (Chronik's own
        order within a block is not checked here)."""
        client = self.served(script_type, member)

        def served():
            unconf = [t.txid.hex() for t in client.unconfirmed_txs().ok().txs]
            conf = [t.txid.hex() for t in client.confirmed_txs().ok().txs]
            history = [t.txid.hex() for t in client.history().ok().txs]
            n = len(unconf)
            return unconf, sorted(conf), history[:n], sorted(history[n:])

        expected = (
            unconfirmed,
            sorted(confirmed),
            list(reversed(unconfirmed)),
            sorted(confirmed),
        )
        try:
            self.wait_until(lambda: served() == expected, timeout=20)
        except AssertionError:
            self.log.info(f"served {served()}, expected {expected}")
            raise

    def run_test(self):
        from test_framework.chronik.client import pb

        node = self.nodes[0]
        payer = lotus_v2_branch_leaf(OP_TRUE)
        wallet = lotus_v2_branch_leaf(WALLET_SCRIPT)
        token_id = lotus_v2_branch_leaf(MINT_SCRIPT)
        payer_address = regtest_native_address(payer)
        self.generatetoaddress(node, 110, payer_address)
        chronik = node.get_chronik_client()
        assert_equal(len(self.served("branch", wallet).history().ok().txs), 0)

        ws = chronik.ws()
        with node.assert_debug_log([f"WS subscribe to branch {wallet.hex()}"]):
            ws.sub_script("branch", wallet)

        self.log.info("A payment to the address, before it is mined")
        cb1, v1 = self.coinbase_coin(1)
        cb1_coin = self.coin(cb1, 0)
        t = int(node.getblock(node.getbestblockhash())["time"]) + 1
        node.setmocktime(t)
        pay = node.sendrawtransaction(
            v7([spend_input(cb1, 0, OP_TRUE)], [output(v1 - FEE, wallet)])
        )
        self.wait_for_history("branch", wallet, [pay], [])
        assert_equal(ws.recv().tx, pb.MsgTx(msg_type=pb.TX_ADDED_TO_MEMPOOL, txid=bytes.fromhex(pay)))
        self.check_tx(chronik.tx(pay).ok(), [cb1_coin])
        self.check_tx(self.served("branch", wallet).unconfirmed_txs().ok().txs[0], [cb1_coin])
        self.check_utxos("branch", wallet, [(pay, 0)])

        self.log.info("Its coin spent before it is mined: a chain of two")
        pay_coin = self.coin(pay, 0)
        node.setmocktime(t + 1)
        spend = node.sendrawtransaction(
            v7([spend_input(pay, 0, WALLET_SCRIPT)], [output(v1 - 2 * FEE, wallet)])
        )
        self.wait_for_history("branch", wallet, [pay, spend], [])
        self.check_tx(chronik.tx(spend).ok(), [pay_coin])
        self.check_utxos("branch", wallet, [(spend, 0)])

        self.log.info("A token minted to the address: the asset's view too")
        cb2, v2 = self.coinbase_coin(2)
        cb2_coin = self.coin(cb2, 0)
        node.setmocktime(t + 2)
        mint = node.sendrawtransaction(
            v7(
                [mint_input(token_id, MINT_SCRIPT), spend_input(cb2, 0, OP_TRUE)],
                [output(v2 - FEE, payer), output(1000, wallet, token_id)],
            )
        )
        self.wait_for_history("branch", wallet, [pay, spend, mint], [])
        self.wait_for_history("asset", token_id, [mint], [])
        self.check_tx(chronik.tx(mint).ok(), [None, cb2_coin])
        self.check_utxos("branch", wallet, [(spend, 0), (mint, 1)])
        self.check_utxos("asset", token_id, [(mint, 1)])

        self.log.info("A payment a conflicting block takes out of the mempool")
        cb3, v3 = self.coinbase_coin(3)
        cb3_coin = self.coin(cb3, 0)
        node.setmocktime(t + 3)
        doomed = node.sendrawtransaction(
            v7([spend_input(cb3, 0, OP_TRUE)], [output(v3 - FEE, wallet)])
        )
        self.wait_for_history("branch", wallet, [pay, spend, mint, doomed], [])
        self.check_tx(chronik.tx(doomed).ok(), [cb3_coin])
        conflict = v7([spend_input(cb3, 0, OP_TRUE)], [output(v3 - 2 * FEE, payer)])
        conflict_block = self.generateblock(node, payer_address, [conflict])["hash"]
        assert doomed not in node.getrawmempool()
        self.wait_for_history("branch", wallet, [pay, spend, mint], [])
        chronik.tx(doomed).err(404)
        self.check_utxos("branch", wallet, [(spend, 0), (mint, 1)])

        self.log.info("Mined: the same transactions, now confirmed, once each")
        block = self.generatetoaddress(node, 1, payer_address)[0]
        assert_equal(node.getrawmempool(), [])
        in_block = [txid for txid in node.getblock(block)["tx"] if txid in (pay, spend, mint)]
        assert_equal(sorted(in_block), sorted([pay, spend, mint]))
        self.wait_for_history("branch", wallet, [], in_block)
        self.wait_for_history("asset", token_id, [], [mint])
        for txid, spent in ((pay, [cb1_coin]), (spend, [pay_coin]), (mint, [None, cb2_coin])):
            self.check_tx(chronik.tx(txid).ok(), spent)
        for served_tx in self.served("branch", wallet).confirmed_txs().ok().txs:
            assert_equal(served_tx.block.hash.hex(), block)
        self.check_utxos("branch", wallet, [(spend, 0), (mint, 1)])
        self.check_utxos("asset", token_id, [(mint, 1)])

        self.log.info("The block disconnected: unconfirmed again")
        node.invalidateblock(block)
        self.wait_until(lambda: sorted(node.getrawmempool()) == sorted([pay, spend, mint]))
        self.wait_until(
            lambda: sorted(
                t.txid.hex() for t in self.served("branch", wallet).unconfirmed_txs().ok().txs
            )
            == sorted([pay, spend, mint])
        )
        client = self.served("branch", wallet)
        assert_equal(len(client.confirmed_txs().ok().txs), 0)
        history = [t.txid.hex() for t in client.history().ok().txs]
        assert_equal(sorted(history), sorted([pay, spend, mint]))
        for txid, spent in ((pay, [cb1_coin]), (spend, [pay_coin]), (mint, [None, cb2_coin])):
            self.check_tx(chronik.tx(txid).ok(), spent)
        self.check_utxos("branch", wallet, [(spend, 0), (mint, 1)])
        self.check_utxos("asset", token_id, [(mint, 1)])
        assert_equal(node.getbestblockhash(), conflict_block)
        ws.close()


if __name__ == "__main__":
    ChronikBranchUnconfirmedTest().main()
