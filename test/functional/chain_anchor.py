#!/usr/bin/env python3
# Copyright (c) 2026 The Lotusia Stewardship
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the chain anchor and SIGHASH_ALL rules (ADR 004, rules 2 and 3).

From the gate, every signature preimage ends with the validating chain's
anchor block hash, and SIGHASH_NONE / SIGHASH_SINGLE are refused at the
sighash dispatch. The anchor is read from the chain, not compiled in: on
regtest it is the genesis block, seeded from the block index at startup.

The rules ride the 2nd Kings activation, not the ADR 003 replay-protection
gate: the replay-protection flag follows its own override, while these rules
follow the 2nd Kings instant. On the default parameters the two instants
coincide (MTP 1797886200), and on regtest both are set here to the same
instant to exercise that shape; the split_marker.py test covers the other
combination (anchor rule without replay protection).
"""

from decimal import Decimal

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
from test_framework.util import assert_equal, assert_raises_rpc_error

# The ADR 004 split marker.
MARKER_SCRIPT_HEX = "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
MARKER_SCRIPT = CScript(bytes.fromhex(MARKER_SCRIPT_HEX))
MARKER_VALUE = -2

# The gate for this test, crossed explicitly with setmocktime below. Both the
# 2nd Kings activation and the replay-protection activation take it, so
# the mainnet shape (fork id and anchor together) is exercised.
ACTIVATION_TIME = 2000000000

FEE = 1000


class ChainAnchorTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-whitelist=noban@127.0.0.1",
            "-secondkingsactivationtime={}".format(ACTIVATION_TIME),
            "-replayprotectionactivationtime={}".format(ACTIVATION_TIME),
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def build_tx(self, utxo, outputs):
        tx = CTransaction()
        tx.vin.append(
            CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b""))
        tx.vout.extend(outputs)
        return ToHex(tx)

    def sign(self, hex_tx, sighashtype=None):
        if sighashtype is None:
            result = self.nodes[0].signrawtransactionwithkey(
                hex_tx, [self.wif])
        else:
            result = self.nodes[0].signrawtransactionwithkey(
                hex_tx, [self.wif], [], sighashtype)
        return result

    def sign_and_expect(self, hex_tx, sighashtype=None):
        result = self.sign(hex_tx, sighashtype)
        assert_equal(result["complete"], True)
        return result["hex"]

    def assert_reject(self, hex_tx, reason):
        result = self.nodes[0].testmempoolaccept([hex_tx])
        assert_equal(len(result), 1)
        assert_equal(result[0]["allowed"], False)
        # Script failures carry the offending rule in parentheses.
        assert result[0]["reject-reason"].startswith(reason), \
            result[0]["reject-reason"]

    def run_test(self):
        node = self.nodes[0]
        addr = node.getnewaddress()
        self.wif = node.dumpprivkey(addr)
        script = bytes.fromhex(node.getaddressinfo(addr)["scriptPubKey"])

        # Mature coinbases to spend.
        self.generatetoaddress(node, 110, addr)
        utxo = node.listunspent()[0]
        amount = int(Decimal(utxo["amount"]) * COIN)
        recipient_amount = amount - FEE

        assert node.getblockchaininfo()["mediantime"] < ACTIVATION_TIME

        self.log.info("Before the gate, NONE|FORKID signs normally")
        plain_hex = self.build_tx(utxo, [CTxOut(recipient_amount, script)])
        self.sign_and_expect(plain_hex, "NONE|FORKID")

        self.log.info("Before the gate, a marker transaction signs (no "
                      "anchor in the digest yet) and is accepted")
        marker_hex = self.build_tx(utxo, [
            CTxOut(recipient_amount, script),
            CTxOut(MARKER_VALUE, MARKER_SCRIPT),
        ])
        pregate_signed = self.sign_and_expect(marker_hex)
        assert_equal(
            node.testmempoolaccept([pregate_signed])[0]["allowed"], True)

        self.log.info("Cross the gate (split marker and chain anchor "
                      "activate together, the mainnet shape)")
        node.setmocktime(ACTIVATION_TIME)
        self.generatetoaddress(node, 12, addr)
        assert node.getblockchaininfo()["mediantime"] >= ACTIVATION_TIME

        self.log.info("After the gate, the pre-gate signature fails: the "
                      "digest now commits the chain anchor")
        self.assert_reject(pregate_signed,
                           "mandatory-script-verify-flag-failed")

        self.log.info("The same transaction signed after the gate verifies "
                      "and mines: signing and verifying agree on the anchor")
        postgate_signed = self.sign_and_expect(marker_hex)
        txid = node.sendrawtransaction(postgate_signed)
        block_hash = self.generatetoaddress(node, 1, addr)[0]
        block = node.getblock(block_hash)
        assert txid in block["tx"]
        # The marker (-2) never becomes a coin.
        assert node.gettxout(txid, 1) is None

        self.log.info("After the gate, NONE and SINGLE are refused at "
                      "signing, and ALL|ANYONECANPAY is still accepted")
        next_utxo = node.listunspent()[0]
        next_amount = int(Decimal(next_utxo["amount"]) * COIN)
        refusal_hex = self.build_tx(next_utxo, [
            CTxOut(next_amount - FEE, script),
            CTxOut(MARKER_VALUE, MARKER_SCRIPT),
        ])
        # The refusal is a clear RPC error naming the rule, not a per-input
        # signing failure.
        for refused in ("NONE|FORKID", "SINGLE|FORKID"):
            assert_raises_rpc_error(
                -8, "refused by the chain anchor rule",
                self.sign, refusal_hex, refused)
        for accepted in ("ALL|FORKID", "ALL|FORKID|ANYONECANPAY"):
            self.sign_and_expect(refusal_hex, accepted)

        self.log.info("After the gate, a second spend also verifies on-chain")
        txid2 = node.sendrawtransaction(self.sign_and_expect(refusal_hex))
        block_hash2 = self.generatetoaddress(node, 1, addr)[0]
        assert txid2 in node.getblock(block_hash2)["tx"]


if __name__ == '__main__':
    ChainAnchorTest().main()
