#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Chronik tells a wallet when each of its coins expires, and who took one.

Every coin has an expiry height, set when the coin is created: the network's
minimum lifespan plus the blocks its share of its transaction's fee pays rent
for. Chronik reports that height wherever it returns an unspent coin, and
takes it from the node's own record of the coin. GET /status publishes the
lifespan bounds, the rent and the block interval, so that a wallet can turn a
height into a time and plan ahead. From its expiry height a coin can be spent
by anyone, with an expired-spend input; its owner's script still spends it
until someone does.

This test creates a coin with a known fee and checks that:

- /status carries the node's lifespan bounds, rent and tip height;
- the expiry height Chronik reports on /outputs, on the transaction's output
  list and on the script's UTXO list is the one the node's gettxout and
  scantxoutset report, and is the creation height plus the minimum lifespan
  plus the blocks the fee share buys at the published rent;
- a coinbase coin is reported with the maximum lifespan;
- a coin still in the mempool has no expiry height yet;
- the owner can spend the coin below its expiry height and at it;
- when a stranger takes the coin at its expiry height, Chronik reports the
  spend as an expired spend: on the coin's record (which transaction and
  input took it), on the taking transaction's input list (kind
  "expired_spend", with the coin it took) and on the transaction itself;
  a spend by the coin's own script is reported as before.
"""

import base64
import http.client
import json
import os
import struct
from decimal import Decimal

from test_framework.address import ADDRESS_ECREG_P2SH_OP_TRUE, P2SH_OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ATOMS = 10**6  # atoms per XPI
# What the stranger pays to take the coin: above any fee floor here.
SWEEP_FEE = 2_000_000


def wire_hex(field: str) -> str:
    """A bytes field of a JSON reply (base64), as hex."""
    return base64.b64decode(field).hex()


def expired_spend_tx(txid: str, vout: int, value: int, root: bytes) -> str:
    """A version 7 transaction whose one input is an expired spend of the
    coin (the outpoint, the sequence and input kind 4, nothing else) and
    whose one output pays `value` atoms to the branch root `root`."""
    tx_input = bytes.fromhex(txid)[::-1] + struct.pack("<IIB", vout, 0xFFFFFFFF, 4)
    tx_output = struct.pack("<BQ", 0, value) + b"\x01" + root + b"\x01\x01\x00"
    return (struct.pack("<IQHH", 7, 0, 1, 1) + tx_input + tx_output).hex()
# The script hash of the MiniWallet's coins.
SCRIPT_HASH = bytes(P2SH_OP_TRUE)[2:22].hex()


class ChronikCoinExpiryTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-acceptnonstdtxn=0",
                "-coinbaseversion=7",
                "-chronik",
            ]
        ]

    def get_json(self, path, expect=200):
        chronik = self.nodes[0].get_chronik_client()
        connection = http.client.HTTPConnection(chronik.host, chronik.port, timeout=60)
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        body = response.read()
        assert_equal(response.status, expect)
        return json.loads(body)

    def lifespan(self):
        node = self.nodes[0]
        node.syncwithvalidationinterfacequeue()
        status = self.get_json("/status")
        life = status["coin_lifespan"]
        assert_equal(int(life["height"]), node.getblockcount())
        # The rent of the block built on the tip: atoms per block of
        # lifespan, times 2^32.
        assert_equal(int(status["fee_rate"]["height"]), node.getblockcount())
        life["rent_q32"] = int(status["rent_atoms_per_block_q32"])
        return life

    def output_record(self, txid, index):
        """The coin's record on GET /outputs, which names transactions in wire
        order."""
        wire = bytes.fromhex(txid)[::-1].hex()
        return self.get_json(f"/outputs/{wire}/{index}")["output"]

    def mine(self, wallet, count):
        # In batches, so no single call outlasts the RPC timeout.
        while count > 0:
            step = min(count, 500)
            self.generate(wallet, step)
            count -= step
        self.nodes[0].syncwithvalidationinterfacequeue()

    def run_test(self):
        node = self.nodes[0]
        chronik = node.get_chronik_client()
        wallet = MiniWallet(node)
        self.mine(wallet, 110)

        self.log.info("/status publishes the lifespan rule and the tip height")
        life = self.lifespan()
        min_blocks = int(life["min_blocks"])
        max_blocks = int(life["max_blocks"])
        assert_equal(life["target_block_interval_seconds"], 120)
        assert 1 <= min_blocks <= max_blocks
        assert life["rent_q32"] >= 1
        self.log.info(f"coins live {min_blocks} to {max_blocks} blocks")

        def spend(utxo, paying):
            return wallet.create_self_transfer(
                utxo_to_spend=utxo,
                fee=Decimal(paying) / ATOMS,
                fee_rate=Decimal(0),
            )

        self.log.info("A coinbase coin lives the maximum lifespan")
        coinbase = wallet.get_utxo(confirmed_only=True)
        coinbase_out = node.gettxout(coinbase["txid"], coinbase["vout"])
        coinbase_height = node.getblockcount() - coinbase_out["confirmations"] + 1
        assert_equal(coinbase_out["expiryheight"], coinbase_height + max_blocks)
        assert_equal(
            int(self.output_record(coinbase["txid"], coinbase["vout"])["expiry_height"]),
            coinbase_height + max_blocks,
        )

        self.log.info("Create a coin with a known fee")
        refusal = chronik.broadcast_tx(bytes.fromhex(spend(coinbase, 1)["hex"])).err(400).msg
        fee = int(refusal.split("required=")[1].split()[0])
        created = spend(coinbase, fee)
        txid = created["txid"]
        chronik.broadcast_tx(bytes.fromhex(created["hex"])).ok()
        node.syncwithvalidationinterfacequeue()

        self.log.info("A coin in the mempool has no expiry height yet")
        assert "expiryheight" not in node.gettxout(txid, 0)
        unconfirmed = [
            utxo
            for utxo in chronik.script("p2sh", SCRIPT_HASH).utxos().ok().utxos
            if utxo.outpoint.txid[::-1].hex() == txid
        ]
        assert_equal(len(unconfirmed), 1)
        assert_equal(unconfirmed[0].block_height, -1)
        assert not unconfirmed[0].HasField("expiry_height")

        # The rent of the block that will create the coin.
        rent_q32 = self.lifespan()["rent_q32"]
        self.mine(wallet, 1)
        creation = node.getblockcount()
        # The transaction made one coin, so the whole fee is its fee share.
        expiry = creation + min_blocks + (fee << 32) // rent_q32
        self.log.info(
            f"coin {txid}:0 created at {creation} paying {fee} atoms expires at {expiry}"
        )

        self.log.info("The node and every Chronik route report the same height")
        assert_equal(node.gettxout(txid, 0)["expiryheight"], expiry)
        assert_equal(node.gettxout(txid, 0, False)["expiryheight"], expiry)
        scan = node.scantxoutset("start", [f"addr({ADDRESS_ECREG_P2SH_OP_TRUE})"])
        [scanned] = [u for u in scan["unspents"] if u["txid"] == txid]
        assert_equal(scanned["expiryheight"], expiry)

        record = self.output_record(txid, 0)
        assert_equal(int(record["expiry_height"]), expiry)
        assert "spend" not in record
        wire = bytes.fromhex(txid)[::-1].hex()
        listed = self.get_json(f"/explorer/transactions/by-id/{wire}/outputs")
        assert_equal(int(listed["items"][0]["expiry_height"]), expiry)
        [utxo] = [
            utxo
            for utxo in chronik.script("p2sh", SCRIPT_HASH).utxos().ok().utxos
            if utxo.outpoint.txid[::-1].hex() == txid
        ]
        assert_equal(utxo.block_height, creation)
        assert utxo.HasField("expiry_height")
        assert_equal(utxo.expiry_height, expiry)

        self.log.info("The spent coinbase coin's record has a spend and no expiry")
        spent = self.output_record(coinbase["txid"], coinbase["vout"])
        assert "expiry_height" not in spent
        assert not spent["spend"].get("expired", False)

        self.log.info("Mine to two blocks below the expiry height")
        coin = wallet.get_utxo(txid=txid)
        self.mine(wallet, expiry - 2 - node.getblockcount())
        assert_equal(node.getblockcount(), expiry - 2)
        assert_equal(int(self.lifespan()["height"]), expiry - 2)
        assert_equal(int(self.output_record(txid, 0)["expiry_height"]), expiry)

        def required_fee(utxo):
            msg = chronik.broadcast_tx(bytes.fromhex(spend(utxo, 1)["hex"])).err(400).msg
            return int(msg.split("required=")[1].split()[0])

        self.log.info("The coin can be spent in the block below its expiry height")
        last_chance = spend(coin, required_fee(coin))
        accepted = node.testmempoolaccept([last_chance["hex"]])[0]
        assert accepted["allowed"], accepted

        self.mine(wallet, 1)
        assert_equal(node.getblockcount(), expiry - 1)
        self.log.info("The owner can still spend it in the block at its expiry height")
        # The coin is still in the node's set, and Chronik still reports it.
        assert_equal(node.gettxout(txid, 0)["expiryheight"], expiry)
        assert_equal(int(self.output_record(txid, 0)["expiry_height"]), expiry)
        still = node.testmempoolaccept([spend(coin, required_fee(coin))["hex"]])[0]
        assert still["allowed"], still

        self.log.info("From that height anyone can: a stranger takes the coin")
        value = int(node.gettxout(txid, 0)["value"] * ATOMS)
        sweep = expired_spend_tx(txid, 0, value - SWEEP_FEE, os.urandom(32))
        sweep_txid = node.sendrawtransaction(sweep, 0)
        node.syncwithvalidationinterfacequeue()
        pending = chronik.tx(sweep_txid).ok()
        assert_equal(len(pending.inputs), 1)
        assert pending.inputs[0].expired_spend
        self.mine(wallet, 1)
        assert_equal(node.getblockcount(), expiry)
        assert node.gettxout(txid, 0) is None

        self.log.info("Chronik reports who took the coin, and that it expired")
        sweep_wire = bytes.fromhex(sweep_txid)[::-1].hex()
        taken = self.output_record(txid, 0)
        assert "expiry_height" not in taken
        assert_equal(taken["spend"]["expired"], True)
        assert_equal(wire_hex(taken["spend"]["transaction"]["txid"]), sweep_wire)
        assert_equal(taken["spend"].get("input_index", 0), 0)
        [taking] = self.get_json(
            f"/explorer/transactions/by-id/{sweep_wire}/inputs"
        )["items"]
        assert_equal(taking["kind"], "expired_spend")
        assert_equal(taking["flags"], 6)
        assert_equal(wire_hex(taking["prev_txid"]), wire)
        assert_equal(wire_hex(taking["resolved_coin"]["output"]["txid"]), wire)
        assert_equal(int(taking["resolved_coin"]["output"]["value"]), value)
        confirmed = chronik.tx(sweep_txid).ok()
        assert confirmed.inputs[0].expired_spend
        assert_equal(confirmed.inputs[0].prev_out.txid[::-1].hex(), txid)
        assert_equal(confirmed.inputs[0].sats, value)
        # The stranger's new coin has an expiry height of its own.
        assert int(self.output_record(sweep_txid, 0)["expiry_height"]) > expiry

        self.log.info("A spend by the coin's own script is not an expired spend")
        [owned] = self.get_json(f"/explorer/transactions/by-id/{wire}/inputs")["items"]
        assert_equal(owned["kind"], "legacy_spend")
        assert not chronik.tx(txid).ok().inputs[0].expired_spend


if __name__ == "__main__":
    ChronikCoinExpiryTest().main()
