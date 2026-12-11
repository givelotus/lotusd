#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which networks a node starts on.

Testnet starts and serves its genesis block on the launch issuance rules.
Mainnet has not launched: its genesis block and fund address are not set, so
the node refuses to start there and names what is missing.
"""

import json
import os
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, rpc_port

TESTNET_GENESIS = "000000004e70735f8446e6795fca8ca8806d3ee5cdcf55698fc0e50bdd671991"
# R_0 = 42,000,000,000,000 XPI and T_g = 2,400,000 XPI in atoms, the work of
# target 0x1d00ffff, its 19-bit shifted average, E_0 = 2^34 cu, and the
# cumulative chain work.
TESTNET_GENESIS_STATE = (
    "0000687679f9dd460200000000000000"
    "00c025cb2e020000"
    "0100010001000000000000000000000000000000000000000000000000000000"
    "000008000800080000000000000000000000000000000000000000000000000000000000"
    "0000000004000000"
    # The chain work through genesis: the genesis block's own work.
    "0100010001000000000000000000000000000000000000000000000000000000"
)


class NetworkStartupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        self.stop_node(0)

        self.log.info("Mainnet refuses to start")
        node.assert_start_raises_init_error(
            ["-regtest=0", "-coinbaseversion=7"],
            # One refusal names every launch constant that is still unset.
            "Error: Lotus mainnet has not launched, so this node does not "
            "start on it. Not yet set: the fund address \\(the default "
            "destination of the treasury and of the mining pool fee\\); the "
            "genesis block's time and nonce.",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("The launch rule switch is for regtest only")
        node.assert_start_raises_init_error(
            ["-regtest=0", "-testnet", "-regtestlaunchissuance"],
            "Error: -regtestlaunchissuance applies to regtest only.",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("The coinbase version setting is for regtest only")
        node.assert_start_raises_init_error(
            ["-regtest=0", "-testnet", "-coinbaseversion=7"],
            "Error: -coinbaseversion applies to regtest only.",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("Testnet starts and runs")
        datadir = os.path.join(self.options.tmpdir, "testnet-node")
        os.makedirs(datadir)
        port = rpc_port(1)
        common = ["-testnet", f"-datadir={datadir}", f"-rpcport={port}"]
        daemon = subprocess.Popen(
            [self.options.bitcoind, *common, "-listen=0", "-connect=0", "-server"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        def cli(*command):
            return subprocess.run(
                [self.options.bitcoincli, *common, *command],
                capture_output=True,
                text=True,
            )

        try:
            deadline = time.time() + 60
            while True:
                assert daemon.poll() is None, daemon.stderr.read().decode()
                info = cli("getblockchaininfo")
                if info.returncode == 0:
                    break
                assert time.time() < deadline, info.stderr
                time.sleep(0.25)
            info = json.loads(info.stdout)
            assert_equal(info["chain"], "test")
            assert_equal(info["blocks"], 0)
            assert_equal(info["bestblockhash"], TESTNET_GENESIS)
            state = json.loads(cli("getblockmonetarystate", TESTNET_GENESIS).stdout)
            assert_equal(state["core"], TESTNET_GENESIS_STATE)
            assert_equal(state["committed"], TESTNET_GENESIS_STATE + "00" * 32)
            assert_equal(state["tail_formula_version"], 2)
            assert_equal(state["fees_indexed"], True)
            assert_equal(state["next_subsidy"], "12413580322265")
            # It keeps running and builds a template on the launch rules.
            assert_equal(json.loads(cli("getblockcount").stdout), 0)
        finally:
            cli("stop")
            daemon.wait(timeout=60)
        assert_equal(daemon.returncode, 0)


if __name__ == "__main__":
    NetworkStartupTest().main()
