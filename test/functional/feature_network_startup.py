#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Which networks a node starts on.

Mainnet and testnet each start on their own genesis block, and testnet serves
its genesis block on the launch issuance rules.
"""

import json
import os
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, rpc_port

MAINNET_GENESIS = "00000000000079514549e150a0954d6345c16f71b8ce6989332eec5e3601d324"
TESTNET_GENESIS = "00000003bcd153666757a5cfe795200bf7655bc6a97a8b42c05a27855a554150"
# R_0 = 42,000,000,000,000 XPI and T_g = 2,400,000 XPI in atoms, the work of
# target 0x1d050000 and its 19-bit shifted average: the 92-byte record.
TESTNET_GENESIS_STATE = (
    "0000687679f9dd460200000000000000"
    "00c025cb2e020000"
    "3333333300000000000000000000000000000000000000000000000000000000"
    "000098999999010000000000000000000000000000000000000000000000000000000000"
)


class NetworkStartupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        self.stop_node(0)

        self.log.info("The coinbase version setting is for regtest only")
        node.assert_start_raises_init_error(
            ["-regtest=0", "-testnet", "-coinbaseversion=7"],
            "Error: -coinbaseversion applies to regtest only.",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("Mainnet starts on its genesis block")
        info, _ = self.run_network("main", [], port=rpc_port(1))
        assert_equal(info["chain"], "main")
        assert_equal(info["bestblockhash"], MAINNET_GENESIS)

        self.log.info("Testnet starts and runs")
        info, state = self.run_network("test", ["-testnet"], port=rpc_port(2))
        assert_equal(info["chain"], "test")
        assert_equal(info["bestblockhash"], TESTNET_GENESIS)
        assert_equal(state["core"], TESTNET_GENESIS_STATE)
        assert_equal(state["committed"], TESTNET_GENESIS_STATE + "00" * 32)
        assert_equal(state["next_subsidy"], "12413580322265")

    def run_network(self, name, chain_args, *, port):
        """Start a node on a public network, alone, and return what it says
        about its tip and that block's monetary state."""
        datadir = os.path.join(self.options.tmpdir, f"{name}-node")
        os.makedirs(datadir)
        common = [*chain_args, f"-datadir={datadir}", f"-rpcport={port}"]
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
            assert_equal(info["blocks"], 0)
            state = json.loads(
                cli("getblockmonetarystate", info["bestblockhash"]).stdout
            )
            # It keeps running.
            assert_equal(json.loads(cli("getblockcount").stdout), 0)
        finally:
            cli("stop")
            daemon.wait(timeout=60)
        assert_equal(daemon.returncode, 0)
        return info, state


if __name__ == "__main__":
    NetworkStartupTest().main()
