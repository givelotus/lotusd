#!/usr/bin/env python3
# Copyright (c) 2026 The Lotusia Stewardship
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the UTXO-set invariants of the split marker across disconnect and
reconnect (ADR 004, rule 1).

The marker is never a coin: AddCoin skips it, and the disconnect path mirrors
that skip because the coin was never added (see CCoinsViewCache::AddCoin and
DisconnectBlock in src/coins.cpp and src/validation.cpp). If either half of
that pair ever drifted, a disconnect/reconnect cycle would either report an
unclean disconnect or leave the UTXO set poisoned with a -2 satoshi entry.

This pins the pair end to end: blocks carrying marker transactions are
disconnected (invalidateblock) and reconnected (reconsiderblock), the UTXO
set totals must be identical before and after, verifychain at level 4 (which
reconnects blocks) must pass, and the debug log must carry no disconnect
errors.
"""

import os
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
from test_framework.util import assert_equal

# The ADR 004 split marker.
MARKER_SCRIPT_HEX = "76a9143cef0aa1e78a891f8aa34e08831605e085fbc67488ac"
MARKER_SCRIPT = CScript(bytes.fromhex(MARKER_SCRIPT_HEX))
MARKER_VALUE = -2

# The 2nd Kings gate for this test, crossed explicitly with setmocktime
# below. The replay-protection gate is kept far away so this test exercises
# the marker rules alone, like split_marker.py does.
ACTIVATION_TIME = 2000000000
REPLAY_PROTECTION_OFF_TIME = ACTIVATION_TIME + 1000000000

FEE = 1000

# Every debug-log line here would mean the AddCoin-skip / undo-mirror pair
# drifted: an unclean disconnect is exactly what the mirror prevents.
DISCONNECT_FAILURE_STRINGS = [
    "disconnect_undo_read_failed",
    "disconnect_block_undo_inconsistent",
    "disconnect_transaction_undo_inconsistent",
]


class ChainAnchorVerifyDbTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-whitelist=noban@127.0.0.1",
            "-secondkingsactivationtime={}".format(ACTIVATION_TIME),
            "-replayprotectionactivationtime={}".format(
                REPLAY_PROTECTION_OFF_TIME),
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mined_block_with_marker_tx(self, node, amount):
        """Build and sign a raw marker transaction (the wallet append
        surface is another port) and mine one block containing it. Returns
        (block_hash, txid)."""
        utxo = node.listunspent()[0]
        script = bytes.fromhex(
            node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        tx = CTransaction()
        tx.vin.append(
            CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b""))
        tx.vout.extend([
            CTxOut(amount, script),
            CTxOut(MARKER_VALUE, MARKER_SCRIPT),
        ])
        signed = node.signrawtransactionwithkey(ToHex(tx), [self.wif])
        assert signed["complete"]
        # The spent coinbase is the whole input, so the fee is the rest of
        # the coin, far past the default absurd-fee cap; lift the cap.
        txid = node.sendrawtransaction(signed["hex"], 0)
        block_hash = self.generatetoaddress(node, 1, node.getnewaddress())[0]
        block = node.getblock(block_hash)
        assert txid in block["tx"], \
            "marker transaction {} not mined into {}".format(txid, block_hash)
        return block_hash, txid

    def run_test(self):
        node = self.nodes[0]
        addr = node.getnewaddress()
        self.wif = node.dumpprivkey(addr)

        # Mature coinbases to spend.
        self.generatetoaddress(node, 110, addr)
        assert node.getblockchaininfo()["mediantime"] < ACTIVATION_TIME

        self.log.info("Cross the gate")
        node.setmocktime(ACTIVATION_TIME)
        self.generatetoaddress(node, 12, addr)
        assert node.getblockchaininfo()["mediantime"] >= ACTIVATION_TIME

        self.log.info("Mine two blocks containing marker transactions")
        block1, txid1 = self.mined_block_with_marker_tx(node, 3 * COIN)
        block2, txid2 = self.mined_block_with_marker_tx(node, 2 * COIN)
        for txid, block_hash in ((txid1, block1), (txid2, block2)):
            decoded = node.getrawtransaction(txid, True, block_hash)
            marker_out = decoded["vout"][-1]
            assert_equal(Decimal(str(marker_out["value"])) * 1000000, -2)
            # The marker is never a coin: no UTXO exists at its outpoint.
            assert node.gettxout(txid, len(decoded["vout"]) - 1) is None

        utxo_set_before = node.gettxoutsetinfo()

        self.log.info("Disconnect and reconnect the marker blocks")
        # invalidateblock rewinds to block1's parent, disconnecting both
        # marker blocks through DisconnectBlock/ApplyBlockUndo; the marker
        # outputs were never coins, so the undo must mirror the skip.
        node.invalidateblock(block1)
        assert node.getbestblockhash() == node.getblockhash(
            node.getblock(block1)["height"] - 1)
        utxo_set_during = node.gettxoutsetinfo()
        assert utxo_set_during["bestblock"] != utxo_set_before["bestblock"]

        node.reconsiderblock(block1)
        assert node.getbestblockhash() == utxo_set_before["bestblock"]

        utxo_set_after = node.gettxoutsetinfo()
        for field in ("total_amount", "transactions", "txouts", "bogosize",
                      "height", "bestblock", "hash_serialized"):
            # Exact equality: any AddCoin-skip / undo-mirror drift would move
            # at least one of these across the disconnect/reconnect cycle.
            assert utxo_set_after[field] == utxo_set_before[field], \
                "UTXO set {} drifted: {} != {}".format(
                    field, utxo_set_after[field], utxo_set_before[field])

        self.log.info("verifychain at level 4 (reconnects every block)")
        assert node.verifychain(checklevel=4, nblocks=0)

        self.log.info("The debug log carries no disconnect errors")
        debug_log = os.path.join(node.datadir, node.chain, 'debug.log')
        with open(debug_log, encoding='utf-8') as dl:
            log_text = dl.read()
        for failure_string in DISCONNECT_FAILURE_STRINGS:
            assert failure_string not in log_text, \
                "disconnect failure in debug log: {}".format(failure_string)


if __name__ == '__main__':
    ChainAnchorVerifyDbTest().main()
