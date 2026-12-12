#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The addresses a wallet hands out, for receiving and for change.

On a public network every address is native. A testnet node, without peers,
gives a native address from getnewaddress and from getrawchangeaddress, for a
legacy wallet and for a descriptor wallet, refuses the legacy type in both,
labels the native address of an imported key, and names the native address
in a wallet dump.

Regtest still has the inherited form. A regtest wallet hands out the form
its own transactions pay: native by default, and the inherited form by name,
or by default when it is set to send in the inherited format
(-wallettxversion=2, as the framework sets for the inherited tests). With the
values of a public network a regtest wallet receives, mines to and spends
native addresses: getaddressinfo reports a native address as spendable, a
change address as change, and the HD origin of the key; listunspent reports
native coins as spendable; the inherited builder does not take them.
"""

import json
import os
import subprocess
import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, rpc_port

ONLY_NATIVE = "Unknown address_type; this network has only native addresses"


class WalletNativeDefaultTest(BitcoinTestFramework):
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

    def check_native(self, wallet, address, *, change):
        assert_equal(wallet.validateaddress(address).get("native"), True)
        info = wallet.getaddressinfo(address)
        assert_equal(info["native"], True)
        assert_equal(info["ismine"], True)
        assert_equal(info["spendable"], True)
        assert_equal(info["solvable"], True)
        assert_equal(info["ischange"], change)
        return info

    def run_test(self):
        node = self.nodes[0]
        for descriptors in (False, True):
            name = f"descriptors_{descriptors}"
            self.log.info(f"Regtest addresses of a wallet with {name}")
            node.createwallet(name, descriptors=descriptors)
            self.check_addresses(node.get_wallet_rpc(name))

        self.log.info("Mined coins pay native outputs and spend natively")
        wallet = node.get_wallet_rpc("descriptors_False")
        receive = wallet.getnewaddress("mining")
        node.rpc.generatetoaddress(101, receive)
        assert wallet.getbalances()["mine"]["immature"] > 0
        coins = wallet.listunspent()
        assert len(coins) > 0
        for coin in coins:
            assert_equal(coin["address"], receive)
            assert_equal(coin["label"], "mining")
            assert_equal(coin["spendable"], True)
            assert_equal(coin["solvable"], True)

        payee = wallet.getnewaddress("payee")
        txid = wallet.sendtoaddress(payee, 1)
        assert_equal(wallet.gettransaction(txid, True, True)["decoded"]["version"], 7)
        node.rpc.generatetoaddress(1, receive)
        assert_equal(wallet.getreceivedbyaddress(payee), Decimal("1"))
        outputs = [c for c in wallet.listunspent() if c["txid"] == txid]
        assert_equal(len(outputs), 2)
        infos = [wallet.getaddressinfo(c["address"]) for c in outputs]
        assert all(info["native"] for info in infos)
        assert all(info["spendable"] for info in infos)
        assert_equal(sorted(info["ischange"] for info in infos), [False, True])
        assert all(c["spendable"] for c in outputs)

        self.log.info("The coin lists name native coins by their address")
        # A change coin is listed under the address its funds came from.
        listed = wallet.dumpcoins()
        assert_equal(sorted(listed), sorted([receive, payee]))
        assert_equal([(c["txid"], c["value"]) for c in listed[payee]], [(txid, 1)])
        assert txid in [c["txid"] for c in listed[receive]]

        self.log.info("The inherited builder does not take native coins")
        self.restart_node(
            0, ["-coinbaseversion=7", "-wallettxversion=2", "-acceptnonstdtxn=0"]
        )
        node.loadwallet("descriptors_False")
        wallet = node.get_wallet_rpc("descriptors_False")
        assert wallet.getbalance() > 0
        assert all(c["spendable"] for c in wallet.listunspent())
        # A wallet set to the inherited format hands out its addresses.
        assert "native" not in wallet.validateaddress(wallet.getnewaddress())
        assert "native" not in wallet.validateaddress(wallet.getrawchangeaddress())
        self.check_native(wallet, wallet.getnewaddress("", "native"), change=False)
        assert_raises_rpc_error(
            -6,
            "Insufficient funds",
            wallet.sendtoaddress,
            wallet.getnewaddress("", "legacy"),
            1,
        )

        self.log.info("A testnet node, without peers")
        self.stop_node(0)
        self.check_public_network()

    def check_addresses(self, wallet):
        receive = wallet.getnewaddress()
        receive_info = self.check_native(wallet, receive, change=False)
        change = wallet.getrawchangeaddress()
        change_info = self.check_native(wallet, change, change=True)
        assert_equal(change_info["labels"], [])
        self.check_native(wallet, wallet.getnewaddress("", "native"), change=False)
        self.check_native(wallet, wallet.getrawchangeaddress("native"), change=True)

        # A native address reports the HD origin of the key it pays.
        assert receive_info["timestamp"] > 0
        assert receive_info["hdkeypath"].startswith("m/")
        assert change_info["hdkeypath"].startswith("m/")
        assert receive_info["hdkeypath"] != change_info["hdkeypath"]
        assert_equal(
            receive_info["hdmasterfingerprint"],
            change_info["hdmasterfingerprint"],
        )

        # Regtest still has the inherited form, by name.
        legacy = wallet.getnewaddress("", "legacy")
        assert "native" not in wallet.validateaddress(legacy)
        legacy_change = wallet.getrawchangeaddress("legacy")
        assert "native" not in wallet.validateaddress(legacy_change)
        assert_equal(wallet.getaddressinfo(legacy_change)["ischange"], True)
        assert_raises_rpc_error(
            -8,
            "Unknown address_type; use legacy or native",
            wallet.getrawchangeaddress,
            "p2sh",
        )

    def check_public_network(self):
        datadir = os.path.join(self.options.tmpdir, "testnet-node")
        os.makedirs(datadir)
        common = ["-testnet", f"-datadir={datadir}", f"-rpcport={rpc_port(1)}"]
        daemon = subprocess.Popen(
            [
                self.options.bitcoind,
                *common,
                "-listen=0",
                "-connect=0",
                "-dnsseed=0",
                "-server",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        def cli(wallet, method, *params):
            """(result, None) of a call that succeeds, (None, error message)
            of one that fails."""
            arguments = [
                param if isinstance(param, str) else json.dumps(param)
                for param in params
            ]
            done = subprocess.run(
                [
                    self.options.bitcoincli,
                    *common,
                    *([f"-rpcwallet={wallet}"] if wallet else []),
                    method,
                    *arguments,
                ],
                capture_output=True,
                text=True,
            )
            if done.returncode != 0:
                return None, done.stderr
            try:
                return json.loads(done.stdout), None
            except json.JSONDecodeError:
                return done.stdout.strip(), None

        def call(wallet, method, *params):
            result, error = cli(wallet, method, *params)
            assert error is None, f"{method}: {error}"
            return result

        try:
            deadline = time.time() + 60
            while True:
                assert daemon.poll() is None, daemon.stderr.read().decode()
                if cli(None, "getblockchaininfo")[1] is None:
                    break
                assert time.time() < deadline
                time.sleep(0.25)
            assert_equal(call(None, "getblockchaininfo")["chain"], "test")
            call(None, "createwallet", "keys")
            call(None, "createwallet", "desc", False, False, "", False, True)

            for wallet in ("keys", "desc"):
                self.log.info(f"Wallet {wallet}: receiving and change are native")
                receive = call(wallet, "getnewaddress")
                change = call(wallet, "getrawchangeaddress")
                for address, is_change in ((receive, False), (change, True)):
                    assert address.startswith("txpi1"), address
                    info = call(wallet, "getaddressinfo", address)
                    assert_equal(info["native"], True)
                    assert_equal(info["ismine"], True)
                    assert_equal(info["spendable"], True)
                    assert_equal(info["ischange"], is_change)
                    assert info["hdkeypath"].startswith("m/")
                assert call(wallet, "getnewaddress", "", "native").startswith("txpi1")
                assert call(wallet, "getrawchangeaddress", "native").startswith("txpi1")
                for method, params in (
                    ("getnewaddress", ("", "legacy")),
                    ("getrawchangeaddress", ("legacy",)),
                ):
                    result, error = cli(wallet, method, *params)
                    assert result is None, f"{method} returned {result}"
                    assert "error code: -8" in error, error
                    assert ONLY_NATIVE in error, error

            self.log.info("A key's backup names its native address, and only it")
            address = call("keys", "getnewaddress", "savings")
            pubkey = call("keys", "getaddressinfo", address)["pubkey"]
            wif = call("keys", "dumpprivkey", address)
            dump = os.path.join(datadir, "keys.dump")
            call("keys", "dumpwallet", dump)
            with open(dump, encoding="utf8") as f:
                lines = [line for line in f if " # addr=" in line]
            [line] = [line for line in lines if line.startswith(wif + " ")]
            assert f" # addr={address} " in line, line
            assert "label=savings" in line, line
            assert len(lines) > 100
            for line in lines:
                assert " # addr=txpi1" in line, line
                assert "lotustest:" not in line, line

            self.log.info("An imported key is labelled at its native address")
            for name, method, key in (
                ("byprivkey", "importprivkey", wif),
                ("bypubkey", "importpubkey", pubkey),
            ):
                blank = name == "byprivkey"
                call(None, "createwallet", name, not blank, blank)
                call(name, method, key, "restored", False)
                assert_equal(
                    call(name, "getaddressesbylabel", "restored"),
                    {address: {"purpose": "receive"}},
                )
                info = call(name, "getaddressinfo", address)
                assert_equal(info["labels"], ["restored"])
                assert_equal(info["ismine"], blank)
                assert_equal(info["iswatchonly"], not blank)
                assert_equal(info["spendable"], blank)
                assert_equal(info["solvable"], True)

            self.log.info("A restored dump keeps the label at the native address")
            call(None, "createwallet", "fromdump", False, True)
            call("fromdump", "importwallet", dump)
            assert_equal(
                call("fromdump", "getaddressesbylabel", "savings"),
                {address: {"purpose": "receive"}},
            )
            assert_equal(call("fromdump", "getaddressinfo", address)["ismine"], True)
        finally:
            cli(None, "stop")
            daemon.wait(timeout=60)
            daemon.stderr.close()


if __name__ == "__main__":
    WalletNativeDefaultTest().main()
