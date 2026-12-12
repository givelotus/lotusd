# Copyright (c) 2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the generation of UTXO snapshots using `dumptxoutset`."""

import hashlib
from pathlib import Path

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class DumptxoutsetTest(BitcoinTestFramework):
    setup_clean_chain = True
    num_nodes = 1

    def run_test(self):
        """Test a trivial usage of the dumptxoutset RPC command."""
        node = self.nodes[0]
        mocktime = node.getblockheader(node.getblockhash(0))["time"] + 1
        node.setmocktime(mocktime)
        self.generate(node, COINBASE_MATURITY)

        FILENAME = "txoutset.dat"
        out = node.dumptxoutset(FILENAME, "latest")
        expected_path = Path(node.datadir) / self.chain / FILENAME

        assert expected_path.is_file()

        assert_equal(out["coins_written"], 100)
        assert_equal(out["base_height"], 100)
        assert_equal(out["path"], str(expected_path))
        # Blockhash should be deterministic based on mocked time.
        assert_equal(
            out["base_hash"],
            "525bffcf3a125d309af279444de2a5f1776ed84eaf61631aed2dc74bfcb8766f",
        )

        with open(str(expected_path), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
            # UTXO snapshot hash should be deterministic based on mocked time.
            assert_equal(
                digest,
                "c50981fed260590c5e7b8c7030b9dd039427b3b3362c8520bf2a905d9a242807",
            )

        assert_equal(
            out["txoutset_hash"],
            "1735409a346ec0fe8b6b6d5bd874cf517ab3d9445260f9f429f58f7eb80cdb63",
        )
        assert_equal(out["nchaintx"], 101)

        # Specifying a path to an existing file will fail.
        assert_raises_rpc_error(
            -8, f"{FILENAME} already exists", node.dumptxoutset, FILENAME, "latest"
        )

        self.log.info("Test that dumptxoutset with unknown dump type fails")
        assert_raises_rpc_error(
            -8,
            'Invalid snapshot type "bogus" specified. Please specify "rollback" or "latest"',
            node.dumptxoutset,
            "utxos.dat",
            "bogus",
        )

        self.log.info(
            "Test that dumptxoutset failure does not leave the network activity suspended"
        )
        blockchaininfo_before_rollback = node.getblockchaininfo()
        blocks_path = Path(node.datadir) / self.chain / "blocks"
        rev_file = blocks_path / "rev00000.dat"
        bogus_file = blocks_path / "bogus.dat"
        rev_file.rename(bogus_file)
        assert_raises_rpc_error(
            -1,
            "Could not roll back to requested height.",
            node.dumptxoutset,
            "utxos.dat",
            rollback=99,
        )
        assert_equal(node.getnetworkinfo()["networkactive"], True)
        # Check that the tip ("blocks", "bestblockhash"...) is still the same
        assert_equal(node.getblockchaininfo(), blockchaininfo_before_rollback)

        # Cleanup
        bogus_file.rename(rev_file)


if __name__ == "__main__":
    DumptxoutsetTest().main()
