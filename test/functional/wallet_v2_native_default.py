#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The wallet's receiving and change addresses are native by default.

getnewaddress and getrawchangeaddress return native keyhash addresses
unless asked for a legacy one. Coins mined and sent to those defaults are
native coins that the wallet spends, and its change returns to a native
change address.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class NativeDefaultAddressTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_native(self, wallet, address, *, change):
        assert_equal(wallet.validateaddress(address).get("native"), True)
        info = wallet.getaddressinfo(address)
        assert_equal(info["native"], True)
        assert_equal(info["ismine"], True)
        assert_equal(info["spendable"], True)
        assert_equal(info["ischange"], change)

    def run_test(self):
        node = self.nodes[0]
        for descriptors in [False, True]:
            name = f"descriptors_{descriptors}"
            self.log.info(f"Default addresses of a wallet with {name}")
            node.createwallet(name, descriptors=descriptors)
            wallet = node.get_wallet_rpc(name)
            self.check_defaults(wallet)

    def check_defaults(self, wallet):
        node = self.nodes[0]
        receive = wallet.getnewaddress()
        self.check_native(wallet, receive, change=False)
        change = wallet.getrawchangeaddress()
        self.check_native(wallet, change, change=True)

        # A native address reports the HD origin of the key it pays.
        receive_info = wallet.getaddressinfo(receive)
        change_info = wallet.getaddressinfo(change)
        assert receive_info["timestamp"] > 0
        assert receive_info["hdkeypath"].startswith("m/")
        assert change_info["hdkeypath"].startswith("m/")
        assert receive_info["hdkeypath"] != change_info["hdkeypath"]
        assert_equal(
            receive_info["hdmasterfingerprint"],
            change_info["hdmasterfingerprint"],
        )

        # A legacy address is still available by name.
        legacy = wallet.getnewaddress("", "legacy")
        assert "native" not in wallet.validateaddress(legacy)
        legacy_change = wallet.getrawchangeaddress("legacy")
        assert "native" not in wallet.validateaddress(legacy_change)
        assert_equal(wallet.getaddressinfo(legacy_change)["ischange"], True)
        assert_raises_rpc_error(
            -5, "Unknown address type 'p2sh'", wallet.getrawchangeaddress, "p2sh"
        )

        self.log.info("Mined coins pay native outputs and spend natively")
        self.generatetoaddress(node, 101, receive)
        assert_equal(wallet.getbalances()["mine"]["immature"] > 0, True)
        coins = wallet.listunspent()
        assert len(coins) > 0
        assert all(coin["address"] == receive for coin in coins)

        payee = wallet.getnewaddress()
        txid = wallet.sendtoaddress(payee, 1)
        tx = wallet.gettransaction(txid, True, True)["decoded"]
        assert_equal(tx["version"], 7)
        self.generatetoaddress(node, 1, receive)
        assert_equal(wallet.getreceivedbyaddress(payee), 1)
        outputs = [c for c in wallet.listunspent() if c["txid"] == txid]
        assert_equal(len(outputs), 2)
        infos = [wallet.getaddressinfo(c["address"]) for c in outputs]
        assert all(info["native"] for info in infos)
        assert_equal(sorted(info["ischange"] for info in infos), [False, True])


if __name__ == "__main__":
    NativeDefaultAddressTest().main()
