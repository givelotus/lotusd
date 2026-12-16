#!/usr/bin/env python3
# Copyright (c) 2026 The Lotusia Stewardship
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the ADR 004 signing and building surfaces.

Every signer and transaction builder inside the node produces a marker
transaction with anchored signatures once the gate is crossed, and refuses
what the node would refuse:

- Wallet sends (sendtoaddress/sendmany), fundrawtransaction and
  walletcreatefundedpsbt append the split marker after every other output,
  including change. The wallet's append rides the same gate as the anchor;
  only its presence is gated, and the marker rules themselves activate at
  that gate.
- signrawtransactionwithwallet, signrawtransactionwithkey,
  walletprocesspsbt and lotus-tx sign with the chain anchor and refuse
  SIGHASH_NONE / SIGHASH_SINGLE with an error naming the rule; lotus-tx
  takes an explicit -chainanchor=<hash> beside -forkid and adds the marker
  with the splitmarker command.
- When the gate is crossed, transactions in the mempool that fail the new
  rules are evicted: an unmarked ADR-003-only transaction, and a marker
  transaction signed pre-gate without the anchor.
"""

import json
import os
import subprocess
from decimal import Decimal

from test_framework.address import key_to_p2pkh
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    ToHex,
)
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import bytes_to_wif

# The ADR 004 split marker.
MARKER_SCRIPT_HEX = "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
MARKER_SCRIPT = CScript(bytes.fromhex(MARKER_SCRIPT_HEX))
MARKER_VALUE = -2

# The gate for this test, crossed explicitly with setmocktime below. Both the
# split-marker activation and the replay-protection activation take it, so
# the mainnet shape (fork id and anchor together) is exercised, matching
# chain_anchor.py; split_marker.py covers the other combination.
ACTIVATION_TIME = 2000000000

# The chain-specific fork id committed once replay protection is active.
# Must match CHAIN_FORK_ID in src/script/sighashtype.h.
CHAIN_FORK_ID_HEX = "0x4c4f54"

FEE = 1000

# Every refusal below must name the rule.
RULE_ERROR = "refused by the chain anchor rule"


def marker_out():
    return CTxOut(MARKER_VALUE, MARKER_SCRIPT)


def is_marker_output(out):
    # -2 satoshis displays as -0.000002 on this chain (1 XPI = 1e6 sat).
    return (Decimal(str(out["value"])) == Decimal("-0.000002")
            and out["scriptPubKey"]["hex"] == MARKER_SCRIPT_HEX)


class ChainAnchorSigningSurfacesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[
            "-whitelist=noban@127.0.0.1",
            "-secondkingsactivationtime={}".format(ACTIVATION_TIME),
            "-replayprotectionactivationtime={}".format(ACTIVATION_TIME),
        ]] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_lotus_tx(self, binary, args, expect_error=None):
        result = subprocess.run([binary] + args, capture_output=True,
                                text=True)
        if expect_error is None:
            assert_equal(result.returncode, 0)
            return result.stdout.strip()
        assert_equal(result.returncode, 1)
        assert expect_error in result.stderr, result.stderr
        return result.stderr.strip()

    def build_tx(self, utxo, outputs):
        """A raw transaction hex with explicit outputs (marker-capable)."""
        tx = CTransaction()
        tx.vin.append(
            CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b""))
        tx.vout.extend(outputs)
        return ToHex(tx)

    def build_outputs_tx(self, outputs):
        """An input-less raw transaction hex (for fundrawtransaction)."""
        tx = CTransaction()
        tx.vout.extend(outputs)
        return ToHex(tx)

    def mined_txids(self, node, n, address):
        block_hash = node.generatetoaddress(n, address, invalid_call=False)[0]
        return node.getblock(block_hash)["tx"]

    def assert_marker_last(self, decoded, expect_change=True):
        """The marker is the very last output, and no other output is it."""
        outs = decoded["vout"]
        assert is_marker_output(outs[-1]), \
            "last output is not the marker: {}".format(outs[-1])
        marker_count = sum(1 for out in outs if is_marker_output(out))
        assert_equal(marker_count, 1)
        if expect_change:
            # Change always lands before the marker.
            assert any(not is_marker_output(out) for out in outs[:-1])

    def run_test(self):
        node = self.nodes[0]
        dest = node.getnewaddress()

        assert node.getblockchaininfo()["mediantime"] < ACTIVATION_TIME

        self.log.info("Pre-gate: mature coinbases")
        node.generatetoaddress(110, dest, invalid_call=False)

        self.pregate_wallet_builders()
        self.pregate_fundraw_and_psbt()
        self.mempool_coherence_on_gate_crossing()
        self.postgate_wallet_sends()
        self.postgate_fundraw_and_psbt()
        self.postgate_signing_surfaces()
        self.postgate_lotus_tx()
        self.reorg_back_below_gate_mempool()

    # ------------------------------------------------------------------
    # Pre-gate: the builders append the marker without knowing the gate
    # ------------------------------------------------------------------
    def pregate_wallet_builders(self):
        node = self.nodes[0]
        dest = node.getnewaddress()

        self.log.info(
            "Pre-gate: the wallet does not append the marker yet; its "
            "append rides the same gate as the anchor")
        txid = node.sendtoaddress(dest, 10)
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        assert not any(is_marker_output(out) for out in decoded["vout"]), \
            "pre-gate wallet sends carry no marker"
        assert txid in node.getrawmempool()

        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Pre-gate: sendmany is unmarked as well")
        txid = node.sendmany(
            '', {node.getnewaddress(): 3, node.getnewaddress(): 2})
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        assert not any(is_marker_output(out) for out in decoded["vout"])
        assert txid in self.mined_txids(node, 1, dest)

    def pregate_fundraw_and_psbt(self):
        node = self.nodes[0]
        dest = node.getnewaddress()
        recipient_script = bytes.fromhex(
            node.getaddressinfo(dest)["scriptPubKey"])

        self.log.info(
            "Pre-gate: fundrawtransaction does not append the marker yet")
        raw = node.createrawtransaction([], {dest: 5})
        funded = node.fundrawtransaction(raw)
        decoded = node.decoderawtransaction(funded["hex"])
        assert not any(is_marker_output(out) for out in decoded["vout"])

        self.log.info(
            "Pre-gate: a caller-supplied trailing marker is never "
            "double-appended, gated or not")
        with_marker = self.build_outputs_tx(
            [CTxOut(4 * COIN, recipient_script), marker_out()])
        funded = node.fundrawtransaction(with_marker)
        decoded = node.decoderawtransaction(funded["hex"])
        self.assert_marker_last(decoded)

        self.log.info(
            "Pre-gate: a marker anywhere but the last output is refused")
        mid_marker = self.build_outputs_tx(
            [marker_out(), CTxOut(4 * COIN, recipient_script)])
        assert_raises_rpc_error(
            -8, "must be the last output",
            node.fundrawtransaction, mid_marker)

        self.log.info(
            "Pre-gate: changePosition may not place change after the marker")
        with_marker = self.build_outputs_tx(
            [CTxOut(4 * COIN, recipient_script), marker_out()])
        assert_raises_rpc_error(
            -8, "changePosition out of bounds",
            node.fundrawtransaction, with_marker,
            {"changePosition": 2})
        funded = node.fundrawtransaction(with_marker, {"changePosition": 0})
        decoded = node.decoderawtransaction(funded["hex"])
        assert funded["changepos"] == 0
        assert not is_marker_output(decoded["vout"][0])
        self.assert_marker_last(decoded)

        self.log.info(
            "Pre-gate: the fee cannot be subtracted from the marker")
        assert_raises_rpc_error(
            -8, "split marker output carries no fee",
            node.fundrawtransaction, with_marker,
            {"subtractFeeFromOutputs": [1]})

        self.log.info(
            "Pre-gate: walletcreatefundedpsbt does not append the marker "
            "yet, and the PSBT outputs vector stays in step")
        psbt = node.walletcreatefundedpsbt([], {dest: 3})
        decoded_psbt = node.decodepsbt(psbt["psbt"])
        assert not any(is_marker_output(out)
                       for out in decoded_psbt["tx"]["vout"])
        # Without the marker every output sums into range, so the fee is
        # reported.
        assert "fee" in decoded_psbt
        assert_equal(len(decoded_psbt["outputs"]),
                     len(decoded_psbt["tx"]["vout"]))
        processed = node.walletprocesspsbt(psbt["psbt"])
        assert_equal(processed["complete"], True)
        finalized = node.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)
        txid = node.sendrawtransaction(finalized["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Pre-gate: NONE|FORKID still signs (the refusal is "
                      "gated, like the anchor)")
        utxo = node.listunspent()[0]
        marker_hex = self.build_tx(
            utxo,
            [CTxOut(int(Decimal(utxo["amount"]) * COIN) - FEE,
                    recipient_script), marker_out()])
        result = node.signrawtransactionwithwallet(marker_hex, [],
                                                   "NONE|FORKID")
        assert_equal(result["complete"], True)

    # ------------------------------------------------------------------
    # Mempool coherence on gate crossing
    # ------------------------------------------------------------------
    def mempool_coherence_on_gate_crossing(self):
        node = self.nodes[0]
        node1 = self.nodes[1]
        dest = node.getnewaddress()
        recipient_script = bytes.fromhex(
            node.getaddressinfo(dest)["scriptPubKey"])

        self.log.info(
            "Pre-gate: put an unmarked pre-anchor transaction in the "
            "mempool")
        utxo = node.listunspent()[0]
        # Lock the coin first so the wallet's next send cannot conflict with
        # the unmarked transaction about to sit in the mempool.
        node.lockunspent(False,
                         [{"txid": utxo["txid"], "vout": utxo["vout"]}])
        amount = int(Decimal(utxo["amount"]) * COIN)
        unmarked_hex = node.createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {dest: (amount - FEE) / COIN})
        unmarked_signed = node.signrawtransactionwithwallet(unmarked_hex)
        assert_equal(unmarked_signed["complete"], True)
        node.sendrawtransaction(unmarked_signed["hex"])

        self.log.info(
            "Pre-gate: put a marker transaction signed without the anchor "
            "in the mempool")
        marker_utxo = node.listunspent()[0]
        node.lockunspent(False, [{"txid": marker_utxo["txid"],
                                  "vout": marker_utxo["vout"]}])
        marker_amount = int(Decimal(marker_utxo["amount"]) * COIN)
        marker_hex = self.build_tx(
            marker_utxo,
            [CTxOut(marker_amount - FEE, recipient_script), marker_out()])
        marker_signed = node.signrawtransactionwithwallet(marker_hex)
        assert_equal(marker_signed["complete"], True)
        decoded = node.decoderawtransaction(marker_signed["hex"])
        self.assert_marker_last(decoded)
        marker_txid = node.decoderawtransaction(marker_signed["hex"])["txid"]
        marker_hex = marker_signed["hex"]
        node.sendrawtransaction(marker_hex)

        mempool = node.getrawmempool()
        assert utxo["txid"] not in mempool  # spent input, not the tx itself
        unmarked_txid = node.decoderawtransaction(
            unmarked_signed["hex"])["txid"]
        assert unmarked_txid in mempool
        assert marker_txid in mempool
        self.sync_all()
        assert set(node1.getrawmempool()) >= {unmarked_txid, marker_txid}

        self.log.info("Cross the gate")
        for n in (node, node1):
            n.setmocktime(ACTIVATION_TIME)
        # Empty blocks: the mempool must stay untouched so the doomed
        # transactions are still in it when the gate crosses, exactly the
        # coherence scenario a live upgrade would face.
        for _ in range(12):
            node.generateblock(dest, [], invalid_call=False)
        assert node.getblockchaininfo()["mediantime"] >= ACTIVATION_TIME
        self.sync_all()

        self.log.info(
            "Both invalid transactions are evicted: the mempool holds no "
            "transaction that fails the rules")
        for n in (node, node1):
            mempool = n.getrawmempool()
            assert unmarked_txid not in mempool
            assert marker_txid not in mempool
            # The mempool holds zero invalid transactions after the gate.
            assert_equal(mempool, [])

        self.log.info(
            "Neither transaction re-enters the mempool after the gate")
        result = node.testmempoolaccept([unmarked_signed["hex"]])[0]
        assert_equal(result["allowed"], False)
        assert "bad-txns-split-marker-missing" in result["reject-reason"], \
            result["reject-reason"]
        result = node.testmempoolaccept([marker_hex])[0]
        assert_equal(result["allowed"], False)
        assert "mandatory-script-verify-flag-failed" in \
            result["reject-reason"], result["reject-reason"]

    # ------------------------------------------------------------------
    # Post-gate: every builder surface, accepted and mined
    # ------------------------------------------------------------------
    def postgate_wallet_sends(self):
        node = self.nodes[0]
        dest = node.getnewaddress()

        self.log.info("Post-gate: sendtoaddress")
        txid = node.sendtoaddress(dest, 4)
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        self.assert_marker_last(decoded)
        assert txid in self.mined_txids(node, 1, dest)
        assert node.gettxout(txid, len(decoded["vout"]) - 1) is None

        self.log.info("Post-gate: sendmany")
        dest1 = self.nodes[1].getnewaddress()
        txid = node.sendmany('', {dest1: 1, dest: 1})
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        self.assert_marker_last(decoded)
        self.sync_all()
        assert txid in self.mined_txids(node, 1, dest)

        # The wallet balance still adds up: the marker's -2 is excluded from
        # the value sums.
        spendable = node.getbalance()
        assert spendable > 0

        self.log.info(
            "Post-gate: sendmany with subtractfeefromamount keeps the fee "
            "off the marker and off the other recipient")
        dest_a = node.getnewaddress()
        dest_b = node.getnewaddress()
        script_a = node.getaddressinfo(dest_a)["scriptPubKey"]
        script_b = node.getaddressinfo(dest_b)["scriptPubKey"]
        txid = node.sendmany('', {dest_a: 2, dest_b: 1}, 1, "", [dest_a])
        fee = Decimal(node.gettransaction(txid)["fee"])
        assert fee < 0
        decoded = node.decoderawtransaction(node.gettransaction(txid)["hex"])
        self.assert_marker_last(decoded)
        outs = {out["scriptPubKey"]["hex"]: Decimal(str(out["value"]))
                for out in decoded["vout"]}
        assert outs[script_a] == 2 + fee, \
            "subtract recipient did not carry exactly the fee"
        assert outs[script_b] == 1, \
            "the fee leaked into the non-subtract recipient"
        # The marker's -2 is excluded from the value sums, so it never
        # shifted any recipient value by 2 satoshis: the exact equalities
        # above would catch that.
        assert txid in self.mined_txids(node, 1, dest)

    def postgate_fundraw_and_psbt(self):
        node = self.nodes[0]
        dest = node.getnewaddress()

        self.log.info("Post-gate: fundrawtransaction + "
                      "signrawtransactionwithwallet")
        raw = node.createrawtransaction([], {dest: 3})
        funded = node.fundrawtransaction(raw)
        decoded = node.decoderawtransaction(funded["hex"])
        self.assert_marker_last(decoded)
        signed = node.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Post-gate: walletcreatefundedpsbt + walletprocesspsbt "
                      "+ finalizepsbt")
        psbt = node.walletcreatefundedpsbt([], {dest: 2})
        decoded_psbt = node.decodepsbt(psbt["psbt"])
        self.assert_marker_last(decoded_psbt["tx"])
        # decodepsbt excludes the marker output from the fee sum like
        # every other value sum (its -2 is outside the money range), so a
        # marker PSBT reports its fee exactly, to the satoshi the funding
        # surface chose, instead of omitting it.
        assert_equal(Decimal(str(decoded_psbt["fee"])),
                     Decimal(str(psbt["fee"])))
        assert_equal(len(decoded_psbt["outputs"]),
                     len(decoded_psbt["tx"]["vout"]))
        # Change lands before the marker.
        assert psbt["changepos"] < len(decoded_psbt["tx"]["vout"]) - 1
        processed = node.walletprocesspsbt(psbt["psbt"])
        assert_equal(processed["complete"], True)
        finalized = node.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)
        txid = node.sendrawtransaction(finalized["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Post-gate: analyzepsbt treats a marker PSBT as "
                      "valid with the exact fee")
        # A complete wallet PSBT carrying the marker: the analysis must not
        # turn the -2 output into an invalid amount, and the fee it reports
        # is the funded fee to the satoshi.
        analysis = node.analyzepsbt(processed["psbt"])
        assert "error" not in analysis, analysis
        assert_equal(analysis["next"], "extractor")
        assert all(part["has_utxo"] for part in analysis["inputs"])
        assert_equal(Decimal(str(analysis["fee"])), Decimal(str(psbt["fee"])))

    # ------------------------------------------------------------------
    # Post-gate: every signing surface, accepted and mined
    # ------------------------------------------------------------------
    def postgate_signing_surfaces(self):
        node = self.nodes[0]
        dest = node.getnewaddress()
        recipient_script = bytes.fromhex(
            node.getaddressinfo(dest)["scriptPubKey"])

        self.log.info("Post-gate: signrawtransactionwithwallet")
        utxo = node.listunspent()[0]
        amount = int(Decimal(utxo["amount"]) * COIN)
        marker_hex = self.build_tx(
            utxo, [CTxOut(amount - FEE, recipient_script), marker_out()])
        signed = node.signrawtransactionwithwallet(marker_hex)
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Post-gate: signrawtransactionwithkey")
        key = ECKey()
        key.generate()
        wif = bytes_to_wif(key.get_bytes(), key.is_compressed)
        key_address = key_to_p2pkh(key.get_pubkey().get_bytes())
        key_script = node.getaddressinfo(key_address)["scriptPubKey"]
        fund_txid = node.sendtoaddress(key_address, 5)
        self.mined_txids(node, 1, dest)
        funded_tx = node.decoderawtransaction(
            node.gettransaction(fund_txid)["hex"])
        vout = next(out for out in funded_tx["vout"]
                    if out["scriptPubKey"]["hex"] == key_script)
        marker_hex = self.build_tx(
            {"txid": fund_txid, "vout": vout["n"]},
            [CTxOut(int(Decimal(str(vout["value"])) * COIN) - FEE,
                    recipient_script), marker_out()])
        prevtxs = [{
            "txid": fund_txid,
            "vout": vout["n"],
            "scriptPubKey": vout["scriptPubKey"]["hex"],
            "amount": float(Decimal(str(vout["value"]))),
        }]
        signed = node.signrawtransactionwithkey(marker_hex, [wif], prevtxs)
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info("Post-gate: walletprocesspsbt signs the marker "
                      "transaction")
        utxo = node.listunspent()[0]
        amount = int(Decimal(utxo["amount"]) * COIN)
        marker_hex = self.build_tx(
            utxo, [CTxOut(amount - FEE, recipient_script), marker_out()])
        psbt = node.converttopsbt(marker_hex)
        processed = node.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        finalized = node.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)
        txid = node.sendrawtransaction(finalized["hex"])
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info(
            "Post-gate: NONE and SINGLE are refused with an error naming "
            "the rule; ALL and ALL|ANYONECANPAY still sign")
        utxo = node.listunspent()[0]
        marker_hex = self.build_tx(
            utxo, [CTxOut(int(Decimal(utxo["amount"]) * COIN) - FEE,
                          recipient_script), marker_out()])
        psbt = node.converttopsbt(marker_hex)

        # A second coin locked to the raw key from the signrawtransactionwithkey
        # section above, so that surface has something it can actually sign.
        key_fund_txid = node.sendtoaddress(key_address, 2)
        self.mined_txids(node, 1, dest)
        key_funded_tx = node.decoderawtransaction(
            node.gettransaction(key_fund_txid)["hex"])
        key_vout = next(out for out in key_funded_tx["vout"]
                        if out["scriptPubKey"]["hex"] == key_script)
        key_marker_hex = self.build_tx(
            {"txid": key_fund_txid, "vout": key_vout["n"]},
            [CTxOut(int(Decimal(str(key_vout["value"])) * COIN) - FEE,
                    recipient_script), marker_out()])
        key_prevtxs = [{
            "txid": key_fund_txid,
            "vout": key_vout["n"],
            "scriptPubKey": key_vout["scriptPubKey"]["hex"],
            "amount": float(Decimal(str(key_vout["value"]))),
        }]

        refused = ["NONE|FORKID", "SINGLE|FORKID", "NONE|FORKID|ANYONECANPAY",
                   "SINGLE|FORKID|ANYONECANPAY", "NONE|LOTUS", "SINGLE|LOTUS"]
        for sighash in refused:
            assert_raises_rpc_error(-8, RULE_ERROR,
                                    node.signrawtransactionwithwallet,
                                    marker_hex, [], sighash)
            assert_raises_rpc_error(-8, RULE_ERROR,
                                    node.signrawtransactionwithkey,
                                    key_marker_hex, [wif], key_prevtxs,
                                    sighash)
            assert_raises_rpc_error(-8, RULE_ERROR,
                                    node.walletprocesspsbt, psbt, True,
                                    sighash)
            self.log.info("  %s refused on all three RPC signers", sighash)
        for sighash in ["ALL|FORKID", "ALL|FORKID|ANYONECANPAY"]:
            assert_equal(node.signrawtransactionwithwallet(
                marker_hex, [], sighash)["complete"], True)
            assert_equal(node.signrawtransactionwithkey(
                key_marker_hex, [wif], key_prevtxs, sighash)["complete"],
                True)
            processed = node.walletprocesspsbt(psbt, True, sighash)
            finalized = node.finalizepsbt(processed["psbt"])
            assert_equal(finalized["complete"], True)
            self.log.info("  %s still signs on all three RPC signers",
                          sighash)

    # ------------------------------------------------------------------
    # Post-gate: lotus-tx with the explicit chain anchor
    # ------------------------------------------------------------------
    def postgate_lotus_tx(self):
        node = self.nodes[0]
        dest = node.getnewaddress()
        binary = os.path.join(self.config["environment"]["BUILDDIR"], "src",
                              "lotus-tx")
        assert os.path.isfile(binary), "lotus-tx binary not built: " + binary
        genesis_hash = node.getblockhash(0)

        self.log.info("lotus-tx: invalid -chainanchor values are refused")
        for invalid in ["xyz", "00", "zz" * 64, "12" * 31]:
            self.run_lotus_tx(
                binary,
                ["-regtest", "-chainanchor={}".format(invalid), "-create",
                 "nversion=2"],
                expect_error="invalid chain anchor")

        self.log.info(
            "lotus-tx: build a marker transaction and sign it with the "
            "explicit anchor")
        # lotus-tx's outaddr parses VALUE:ADDRESS by colons, so the recipient
        # uses a plain p2pkh address (no cashaddr prefix), as tool_lotus_tx
        # does; the recipient key is throwaway and not wallet-owned.
        dest_key = ECKey()
        dest_key.generate()
        dest = key_to_p2pkh(dest_key.get_pubkey().get_bytes())
        key = ECKey()
        key.generate()
        wif = bytes_to_wif(key.get_bytes(), key.is_compressed)
        key_address = key_to_p2pkh(key.get_pubkey().get_bytes())
        fund_txid = node.sendtoaddress(key_address, 4)
        self.mined_txids(node, 1, dest)
        funded_tx = node.decoderawtransaction(node.gettransaction(fund_txid)["hex"])
        key_script = node.getaddressinfo(key_address)["scriptPubKey"]
        vout = next(out for out in funded_tx["vout"]
                    if out["scriptPubKey"]["hex"] == key_script)
        amount = Decimal(str(vout["value"]))
        recipient_script = bytes.fromhex(
            node.getaddressinfo(dest)["scriptPubKey"])

        unsigned = self.run_lotus_tx(binary, [
            "-regtest",
            "-create",
            "in={}:{}".format(fund_txid, vout["n"]),
            "outaddr={}:{}".format(amount - Decimal(FEE) / COIN, dest),
            "splitmarker",
        ])
        # The splitmarker command appended the marker as the last output.
        self.assert_marker_last(node.decoderawtransaction(unsigned))

        prevtxs = json.dumps([{
            "txid": fund_txid,
            "vout": vout["n"],
            "scriptPubKey": vout["scriptPubKey"]["hex"],
            "amount": float(amount),
        }])
        registers = [
            "set=privatekeys:{}".format(json.dumps([wif])),
            "set=prevtxs:{}".format(prevtxs),
        ]

        self.log.info(
            "lotus-tx: without -chainanchor the signature misses the "
            "anchor and the node refuses it")
        unanchored = self.run_lotus_tx(binary, [
            "-regtest",
            "-forkid={}".format(CHAIN_FORK_ID_HEX),
            unsigned,
        ] + registers + ["sign=ALL|FORKID"])
        # Checked while the input is still unspent, so the rejection names
        # the missing anchor instead of a conflict with the anchored twin.
        result = node.testmempoolaccept([unanchored])[0]
        assert_equal(result["allowed"], False)
        assert "mandatory-script-verify-flag-failed" in \
            result["reject-reason"], result["reject-reason"]

        anchored = self.run_lotus_tx(binary, [
            "-regtest",
            "-chainanchor={}".format(genesis_hash),
            "-forkid={}".format(CHAIN_FORK_ID_HEX),
            unsigned,
        ] + registers + ["sign=ALL|FORKID"])
        result = node.testmempoolaccept([anchored])[0]
        assert_equal(result["allowed"], True)
        txid = node.sendrawtransaction(anchored)
        assert txid in self.mined_txids(node, 1, dest)

        self.log.info(
            "lotus-tx matches signrawtransactionwithkey byte for byte")
        node_signed = node.signrawtransactionwithkey(
            unsigned, [wif], json.loads(prevtxs))
        assert_equal(node_signed["complete"], True)
        assert_equal(anchored, node_signed["hex"])

        self.log.info(
            "lotus-tx: NONE and SINGLE are refused under -chainanchor, and "
            "only then")
        for sighash in ["NONE|FORKID", "SINGLE|FORKID",
                        "NONE|FORKID|ANYONECANPAY", "SINGLE|LOTUS"]:
            stderr = self.run_lotus_tx(binary, [
                "-regtest",
                "-chainanchor={}".format(genesis_hash),
                unsigned,
            ] + registers + ["sign={}".format(sighash)],
                expect_error=RULE_ERROR)
            self.log.info("  -chainanchor sign=%s -> %s", sighash, stderr)
            # Without the anchor option the same sighash still signs.
            self.run_lotus_tx(binary, [
                "-regtest",
                unsigned,
            ] + registers + ["sign={}".format(sighash)])
        anchored_acp = self.run_lotus_tx(binary, [
            "-regtest",
            "-chainanchor={}".format(genesis_hash),
            unsigned,
        ] + registers + ["sign=ALL|FORKID|ANYONECANPAY"])
        assert len(anchored_acp) > 0

        self.log.info(
            "lotus-tx: splitmarker is a plain append, so malformed orders "
            "build but the node refuses them with the shape rule")
        # Two splitmarker commands append two markers: the first is then not
        # the last output, which the node rejects with bad-txns-split-marker
        # (documented builder behavior: the tool does not police the order).
        double_marker = self.run_lotus_tx(binary, [
            "-regtest",
            "-create",
            "in={}:{}".format(fund_txid, vout["n"]),
            "outaddr={}:{}".format(amount - Decimal(FEE) / COIN, dest),
            "splitmarker",
            "splitmarker",
        ])
        decoded = node.decoderawtransaction(double_marker)
        marker_count = sum(1 for out in decoded["vout"]
                           if is_marker_output(out))
        assert_equal(marker_count, 2)
        result = node.testmempoolaccept([double_marker])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-split-marker")

        # outaddr after splitmarker: the marker is no longer the last
        # output, same refusal.
        marker_then_out = self.run_lotus_tx(binary, [
            "-regtest",
            "-create",
            "in={}:{}".format(fund_txid, vout["n"]),
            "outaddr={}:{}".format(amount - Decimal(FEE) / COIN, dest),
            "splitmarker",
            "outaddr={}:{}".format(amount - Decimal(2 * FEE) / COIN, dest),
        ])
        decoded = node.decoderawtransaction(marker_then_out)
        assert is_marker_output(decoded["vout"][-2])
        assert not is_marker_output(decoded["vout"][-1])
        result = node.testmempoolaccept([marker_then_out])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-split-marker")

    # ------------------------------------------------------------------
    # Reorg back below the gate: the mempool re-adds exactly what the
    # pre-gate rules accept, and forward again nothing stale survives
    # ------------------------------------------------------------------
    def reorg_back_below_gate_mempool(self):
        node = self.nodes[0]

        def gate_crossing_block():
            """The lowest block on the active chain whose median time past
            crossed the gate."""
            block_hash = node.getbestblockhash()
            crossing = None
            while block_hash:
                info = node.getblock(block_hash)
                if info["mediantime"] >= ACTIVATION_TIME:
                    crossing = block_hash
                    block_hash = info["previousblockhash"]
                else:
                    break
            return crossing

        self.log.info(
            "Reorg back below the gate: rewind to the gate-crossing block")
        crossing = gate_crossing_block()
        assert crossing is not None
        node.invalidateblock(crossing)
        assert node.getblockchaininfo()["mediantime"] < ACTIVATION_TIME

        self.log.info(
            "Pre-gate again: an unmarked transaction and a marker "
            "transaction signed without the anchor are valid")
        unmarked = node.createrawtransaction(
            [{"txid": node.listunspent()[0]["txid"],
              "vout": node.listunspent()[0]["vout"]}],
            {node.getnewaddress(): Decimal(
                int(Decimal(node.listunspent()[0]["amount"]) * COIN
                    - FEE)) / COIN})
        unmarked = node.signrawtransactionwithwallet(unmarked)["hex"]
        marker_pregate_utxo = node.listunspent()[1]
        marker_pregate = self.build_tx(marker_pregate_utxo, [
            CTxOut(int(Decimal(marker_pregate_utxo["amount"]) * COIN) - FEE,
                   bytes.fromhex(node.getaddressinfo(
                       node.getnewaddress())["scriptPubKey"])),
            marker_out(),
        ])
        marker_pregate = node.signrawtransactionwithwallet(
            marker_pregate)["hex"]
        for hex_tx in (unmarked, marker_pregate):
            assert_equal(node.testmempoolaccept([hex_tx])[0]["allowed"], True)
        node.sendrawtransaction(unmarked)
        node.sendrawtransaction(marker_pregate)
        unmarked_txid = node.decoderawtransaction(unmarked)["txid"]
        marker_pregate_txid = node.decoderawtransaction(marker_pregate)["txid"]

        self.log.info(
            "Mine them into the new gate-crossing block: the block itself "
            "is validated under the pre-gate rules")
        crossing2 = node.generatetoaddress(
            1, node.getnewaddress(), invalid_call=False)[0]
        block = node.getblock(crossing2)
        assert unmarked_txid in block["tx"]
        assert marker_pregate_txid in block["tx"]
        assert node.getblockchaininfo()["mediantime"] >= ACTIVATION_TIME

        self.log.info(
            "Post-gate: a marker transaction and an anchored-signature "
            "attempt sit in the mempool")
        locked = node.listunspent()[0]
        node.lockunspent(False, [{"txid": locked["txid"],
                                  "vout": locked["vout"]}])
        anchored = self.build_tx(locked, [
            CTxOut(int(Decimal(locked["amount"]) * COIN) - FEE,
                   bytes.fromhex(node.getaddressinfo(
                       node.getnewaddress())["scriptPubKey"])),
            marker_out(),
        ])
        anchored = node.signrawtransactionwithwallet(anchored)["hex"]
        node.sendrawtransaction(anchored)
        anchored_txid = node.decoderawtransaction(anchored)["txid"]
        wallet_marker_txid = node.sendtoaddress(node.getnewaddress(), 3)
        mempool = set(node.getrawmempool())
        assert_equal(mempool, {anchored_txid, wallet_marker_txid})

        self.log.info(
            "invalidateblock back below the gate: the mempool is re-added "
            "from scratch and keeps exactly the pre-gate-valid transactions")
        node.invalidateblock(crossing2)
        assert node.getblockchaininfo()["mediantime"] < ACTIVATION_TIME
        mempool = set(node.getrawmempool())
        assert_equal(mempool, {unmarked_txid, marker_pregate_txid})
        assert anchored_txid not in mempool
        assert wallet_marker_txid not in mempool

        self.log.info(
            "reconsiderblock forward: nothing stale resurrects, and the "
            "two stay evicted")
        node.reconsiderblock(crossing2)
        assert_equal(node.getbestblockhash(), crossing2)
        assert_equal(node.getrawmempool(), [])
        assert node.getblockchaininfo()["mediantime"] >= ACTIVATION_TIME
        # They stay evicted from the mempool but remain individually valid:
        # resubmission is accepted (the gate eviction was not a blocklist).
        for hex_tx in (anchored, node.gettransaction(
                wallet_marker_txid)["hex"]):
            assert_equal(node.testmempoolaccept([hex_tx])[0]["allowed"], True)
        # The unmarked transaction and the pre-gate marker are confirmed
        # again in the reconnected block.
        assert unmarked_txid in node.getblock(crossing2)["tx"]
        assert marker_pregate_txid in node.getblock(crossing2)["tx"]

        self.log.info(
            "Return to the pre-invalidation chain and leave a clean "
            "mempool")
        node.reconsiderblock(crossing)
        assert_equal(node.getbestblockhash(),
                     self.nodes[1].getbestblockhash())
        assert_equal(node.getrawmempool(), [])
        self.sync_all()


if __name__ == '__main__':
    ChainAnchorSigningSurfacesTest().main()
