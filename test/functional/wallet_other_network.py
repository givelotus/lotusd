#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A wallet from another network is refused, and the node keeps running.

A regtest wallet holding transactions is backed up and given to a testnet
node with restorewallet. The same transaction has another id on each network,
so none of the wallet's records can be used there. The node used to abort
(Assertion failed: wtx.GetId() == wtxid, ReacceptWalletTransactions).
"""

import json
import os
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, rpc_port


class WalletOtherNetworkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.generatetoaddress(node, 3, node.getnewaddress())
        assert_equal(len(node.listtransactions()), 3)
        backup = os.path.join(self.options.tmpdir, "regtest-wallet.bak")
        node.backupwallet(backup)

        datadir = os.path.join(self.options.tmpdir, "testnet-node")
        os.makedirs(datadir)
        common = ["-testnet", f"-datadir={datadir}", f"-rpcport={rpc_port(1)}"]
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
            while cli("getblockcount").returncode != 0:
                assert daemon.poll() is None, daemon.stderr.read().decode()
                assert time.time() < deadline
                time.sleep(0.25)

            restore = cli("restorewallet", "foreign", backup)
            assert restore.returncode != 0, restore.stdout
            assert "was last used on another network" in restore.stderr, restore.stderr

            self.log.info("The node keeps running and did not load the wallet")
            assert daemon.poll() is None, daemon.stderr.read().decode()
            assert_equal(json.loads(cli("listwallets").stdout), [])
        finally:
            cli("stop")
            daemon.wait(timeout=60)
        assert_equal(daemon.returncode, 0)


if __name__ == "__main__":
    WalletOtherNetworkTest().main()
