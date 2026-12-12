#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Back up the key of a native address and spend with only that key.

A wallet makes a native keyhash address and receives a coin there.
dumpprivkey returns the address's key, and dumpwallet lists the address next
to it. A new wallet holding only that key, imported with importprivkey, owns
the address, finds its coin by rescanning, and spends it, before and after a
restart. A wallet restored from the dump finds the coin and the label too.
"""

import os
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ATOMS = 10**6  # atoms per XPI


class WalletNativeKeyBackupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                # The values a public network has; the framework's regtest
                # config selects the inherited ones.
                "-coinbaseversion=7",
                "-wallettxversion=7",
                "-acceptnonstdtxn=0",
            ]
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("origin", descriptors=False)
        origin = node.get_wallet_rpc("origin")
        miner = origin.getnewaddress("miner", "native")
        node.rpc.generatetoaddress(101, miner)

        self.log.info("Fund a native address")
        address = origin.getnewaddress("savings", "native")
        txid = origin.sendtoaddress(address, 5)
        node.rpc.generatetoaddress(1, miner)
        assert_equal(origin.getreceivedbyaddress(address), Decimal("5"))

        self.log.info("dumpprivkey returns the native address's key")
        wif = origin.dumpprivkey(address)
        pubkey = origin.getaddressinfo(address)["pubkey"]
        # A native m-of-n address names a policy, not one key.
        other = origin.getaddressinfo(origin.getnewaddress("", "native"))["pubkey"]
        multi = node.createmultisig(1, [pubkey, other], "native")["address"]
        assert_raises_rpc_error(
            -3, "does not refer to a key", origin.dumpprivkey, multi
        )
        # A keyhash address names one key, which this wallet does not hold.
        node.createwallet("stranger", descriptors=False)
        stranger = node.get_wallet_rpc("stranger").getnewaddress("", "native")
        assert_raises_rpc_error(
            -4,
            f"Private key for address {stranger} is not known",
            origin.dumpprivkey,
            stranger,
        )

        self.log.info("dumpwallet lists the native address next to its key")
        dump = os.path.join(self.options.tmpdir, "origin.dump")
        origin.dumpwallet(dump)
        with open(dump, encoding="utf8") as f:
            [line] = [line for line in f if line.startswith(wif + " ")]
        assert f" # addr={address} " in line, line
        assert "label=savings" in line, line

        self.log.info("A wallet holding only that key owns and spends the coin")
        node.createwallet("restored", descriptors=False, blank=True)
        restored = node.get_wallet_rpc("restored")
        restored.importprivkey(wif, "savings")
        info = restored.getaddressinfo(address)
        assert_equal(info["ismine"], True)
        assert_equal(info["solvable"], True)
        assert_equal(info["spendable"], True)
        assert_equal(info["labels"], ["savings"])
        [coin] = restored.listunspent(1, 9999999, [address])
        assert_equal((coin["txid"], coin["amount"]), (txid, 5))
        assert_equal(coin["label"], "savings")
        assert_equal(coin["spendable"], True)
        assert_equal(restored.getbalance(), Decimal("5"))
        recipient = origin.getnewaddress("", "native")
        # A wallet with one key has no keypool to take a change key from.
        assert_raises_rpc_error(
            -12, "Keypool ran out", restored.sendtoaddress, recipient, 1
        )
        # It spends the whole coin, which leaves no change.
        spent = restored.sendtoaddress(
            address=recipient, amount=5, subtractfeefromamount=True
        )
        fee = -restored.gettransaction(spent)["fee"]
        assert fee > 0
        node.rpc.generatetoaddress(1, miner)
        assert_equal(origin.getreceivedbyaddress(recipient), Decimal("5") - fee)
        assert_equal(restored.getbalance(), Decimal("0"))

        self.log.info("The imported key still spends after a restart")
        origin.sendtoaddress(address, 3)
        node.rpc.generatetoaddress(1, miner)
        self.restart_node(0)
        node.loadwallet("origin")
        node.loadwallet("restored")
        origin = node.get_wallet_rpc("origin")
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.getaddressinfo(address)["spendable"], True)
        assert_equal(restored.getbalance(), Decimal("3"))
        spent = restored.sendtoaddress(
            address=recipient, amount=3, subtractfeefromamount=True
        )
        second_fee = -restored.gettransaction(spent)["fee"]
        node.rpc.generatetoaddress(1, miner)
        assert_equal(
            origin.getreceivedbyaddress(recipient),
            Decimal("8") - fee - second_fee,
        )

        self.log.info("A wallet restored from the dump finds coins and labels")
        origin.sendtoaddress(address, 2)
        node.rpc.generatetoaddress(1, miner)
        node.createwallet("fromdump", descriptors=False, blank=True)
        fromdump = node.get_wallet_rpc("fromdump")
        # The first dump lacks the keys the wallet has made since.
        dump = os.path.join(self.options.tmpdir, "origin.second.dump")
        origin.dumpwallet(dump)
        fromdump.importwallet(dump)
        assert_equal(fromdump.getaddressinfo(address)["labels"], ["savings"])
        assert address in fromdump.getaddressesbylabel("savings")
        assert_equal(fromdump.getaddressinfo(miner)["labels"], ["miner"])
        assert_equal(fromdump.getbalance(), origin.getbalance())
        [coin] = fromdump.listunspent(1, 9999999, [address])
        assert_equal(coin["amount"], Decimal("2"))
        assert_equal(coin["spendable"], True)


if __name__ == "__main__":
    WalletNativeKeyBackupTest().main()
