#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The calls of the inherited transaction format on a public network.

Testnet, like mainnet, accepts version 7 transactions only. A node started
there, without peers, refuses every call that can only build, fund, sign or
combine a transaction in the inherited format, with one error that names the
call to use instead. None of them returns a transaction the network would
refuse. Decoding still works, and the address calls give native addresses.

On regtest, which still accepts the inherited format, the same calls work.
"""

import json
import os
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, rpc_port

REFUSAL = (
    "This call works only with transactions in the inherited format, which "
    "this network does not accept. Use {}."
)
FUND = "sendtoaddress, sendmany or walletcreatefundednativepsbt"
BUILD = "walletcreatefundednativepsbt, sendtoaddress or sendmany"
SIGN = "walletprocesspsbt on a native PSBT"
NATIVE_PSBT = "a native PSBT (walletcreatefundednativepsbt)"
INPUT = [{"txid": "b4" * 32, "vout": 1}]
KEYS = [
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
]


class InheritedFormatRefusedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Regtest builds, signs and decodes the inherited format")
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        raw = node.createrawtransaction(INPUT, {})
        assert_equal(node.decoderawtransaction(raw)["version"], 2)
        psbt = node.createpsbt(INPUT, {})
        assert_equal(node.converttopsbt(raw), psbt)
        assert_equal(node.decodepsbt(psbt)["tx"]["version"], 2)
        assert_equal(node.combinepsbt([psbt]), psbt)
        assert_equal(node.utxoupdatepsbt(psbt), psbt)
        assert_equal(node.finalizepsbt(psbt)["complete"], False)
        assert "inputs" in node.analyzepsbt(psbt)
        assert_equal(node.signrawtransactionwithkey(raw, [])["complete"], False)
        assert_equal(wallet.signrawtransactionwithwallet(raw)["complete"], False)
        assert_equal(wallet.walletprocesspsbt(psbt)["complete"], False)
        inherited = node.createmultisig(2, KEYS)
        assert "descriptor" in inherited
        assert not inherited["address"].startswith("rxpi1")
        assert not wallet.getnewaddress().startswith("rxpi1")

        self.log.info("A testnet node, without peers")
        self.stop_node(0)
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

        def cli(method, *params):
            """(result, None) of a call that succeeds, (None, error message)
            of one that fails."""
            arguments = [
                param if isinstance(param, str) else json.dumps(param)
                for param in params
            ]
            done = subprocess.run(
                [self.options.bitcoincli, *common, method, *arguments],
                capture_output=True,
                text=True,
            )
            if done.returncode != 0:
                return None, done.stderr
            try:
                return json.loads(done.stdout), None
            except json.JSONDecodeError:
                return done.stdout.strip(), None

        def call(method, *params):
            result, error = cli(method, *params)
            assert error is None, f"{method}: {error}"
            return result

        try:
            deadline = time.time() + 60
            while True:
                assert daemon.poll() is None, daemon.stderr.read().decode()
                if cli("getblockchaininfo")[1] is None:
                    break
                assert time.time() < deadline
                time.sleep(0.25)
            assert_equal(call("getblockchaininfo")["chain"], "test")
            call("createwallet", "w")

            self.log.info("Every inherited-format call refuses, and says what to use")
            refused = (
                ("createrawtransaction", (INPUT, {}), BUILD),
                ("createrawtransaction", ([], {}), BUILD),
                ("createpsbt", (INPUT, {}), "walletcreatefundednativepsbt"),
                ("signrawtransactionwithkey", (raw, []), SIGN),
                ("signrawtransactionwithwallet", (raw,), SIGN),
                ("combinerawtransaction", ([raw],), "combinepsbt on native PSBTs"),
                ("fundrawtransaction", (raw,), FUND),
                ("walletcreatefundedpsbt", ([], {}), FUND),
                ("send", ({},), FUND),
                (
                    "converttopsbt",
                    (raw,),
                    "a version 7 transaction, or walletcreatefundednativepsbt",
                ),
                ("combinepsbt", ([psbt],), NATIVE_PSBT),
                ("finalizepsbt", (psbt,), NATIVE_PSBT),
                ("utxoupdatepsbt", (psbt,), NATIVE_PSBT),
                ("walletprocesspsbt", (psbt,), NATIVE_PSBT),
                (
                    "joinpsbts",
                    ([psbt, psbt],),
                    "walletcreatefundednativepsbt, which funds one payment",
                ),
                (
                    "analyzepsbt",
                    (psbt,),
                    "decodepsbt and finalizepsbt on a native PSBT",
                ),
            )
            for method, params, instead in refused:
                result, error = cli(method, *params)
                assert result is None, f"{method} returned {result}"
                assert "error code: -1" in error, f"{method}: {error}"
                assert REFUSAL.format(instead) in error, f"{method}: {error}"

            self.log.info("Decoding stays available")
            assert_equal(call("decoderawtransaction", raw)["version"], 2)
            assert_equal(call("decodepsbt", psbt)["tx"]["version"], 2)

            self.log.info("Addresses are native, and only native")
            address = call("getnewaddress")
            assert address.startswith("txpi1")
            multisig = call("createmultisig", 2, KEYS)
            assert multisig["address"].startswith("txpi1")
            assert "descriptor" not in multisig
            assert_equal(
                multisig["redeemScript"],
                "".join("20" + key[2:] for key in KEYS) + "4f50c4",
            )
            assert_equal(call("addmultisigaddress", 2, KEYS), multisig)
            assert_equal(call("getaddressinfo", multisig["address"])["sigsrequired"], 2)
            for method, params in (
                ("getnewaddress", ("", "legacy")),
                ("createmultisig", (2, KEYS, "legacy")),
                ("addmultisigaddress", (2, KEYS, "", "legacy")),
            ):
                result, error = cli(method, *params)
                assert result is None, f"{method} returned {result}"
                assert "this network has only native addresses" in error, error
        finally:
            cli("stop")
            daemon.wait(timeout=60)
        assert_equal(daemon.returncode, 0)

        self.log.info("Regtest with a wallet set to version 7 refuses to fund")
        self.start_node(0, ["-wallettxversion=7"])
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        assert_raises_rpc_error(
            -1, REFUSAL.format(FUND), wallet.fundrawtransaction, raw
        )
        # The chain accepts the format, so the calls that only build still do.
        assert_equal(node.createrawtransaction(INPUT, {}), raw)


if __name__ == "__main__":
    InheritedFormatRefusedTest().main()
