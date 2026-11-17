#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Back up the key of one native address, and spend from it with only that key.

A legacy wallet makes a native keyhash address and receives a coin there.
dumpprivkey returns the address's key, and dumpwallet lists the address next
to it. A new wallet holding only that key, imported with importprivkey, owns
the address and spends the coin, before and after a restart.
"""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class NativeKeyBackupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("origin", descriptors=False)
        origin = node.get_wallet_rpc("origin")
        miner = origin.getnewaddress("miner", "native")
        self.generatetoaddress(node, 101, miner)

        self.log.info("Fund a native address")
        address = origin.getnewaddress("savings", "native")
        txid = origin.sendtoaddress(address, 5)
        self.generatetoaddress(node, 1, miner)
        assert_equal(origin.getreceivedbyaddress(address), 5)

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
        assert f"native={address}" in line, line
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
        assert_equal(restored.getbalance(), 5)
        recipient = origin.getnewaddress("", "native")
        # A wallet with one key has no keypool, so change returns to the
        # address itself.
        sent = restored.send({recipient: 1}, options={"change_address": address})
        assert_equal(sent["complete"], True)
        self.generatetoaddress(node, 1, miner)
        assert_equal(origin.getreceivedbyaddress(recipient), 1)
        assert_equal(restored.getbalance() < 4, True)
        assert_equal(restored.getbalance() > 3, True)

        self.log.info("The imported key still spends after a restart")
        self.restart_node(0)
        node.loadwallet("origin")
        node.loadwallet("restored")
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.getaddressinfo(address)["spendable"], True)
        sent = restored.send({recipient: 1}, options={"change_address": address})
        assert_equal(sent["complete"], True)
        self.generatetoaddress(node, 1, miner)
        assert_equal(
            node.get_wallet_rpc("origin").getreceivedbyaddress(recipient), 2
        )


if __name__ == "__main__":
    NativeKeyBackupTest().main()
