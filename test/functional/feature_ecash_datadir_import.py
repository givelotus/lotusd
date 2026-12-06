#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test default ecashd datadir isolation and safe read-only import from legacy Bitcoin ABC."""

import hashlib
import os
import pathlib
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    p2p_port,
    rpc_port,
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EcashDatadirImportTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fastprune"], []]
        self.supports_cli = False

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        # 1. Build a real regtest chain on node0 spanning multiple blk*.dat files.
        node0 = self.nodes[0]
        addr = node0.get_deterministic_priv_key().address
        self.generatetoaddress(node0, 350, addr, sync_fun=self.no_op)

        expected_height = node0.getblockcount()
        expected_tip = node0.getbestblockhash()
        assert expected_height == 350

        self.stop_node(0)
        self.stop_node(1)

        node0_blocks_dir = pathlib.Path(node0.datadir) / "regtest" / "blocks"
        src_blk_names = sorted(
            p.name
            for p in node0_blocks_dir.iterdir()
            if p.is_file() and p.name.startswith("blk") and p.name.endswith(".dat")
        )
        assert len(src_blk_names) >= 2, (
            f"Expected >= 2 blk*.dat files with -fastprune, got {src_blk_names}"
        )
        self.log.info(
            f"Built legacy chain of {expected_height} blocks across {len(src_blk_names)} block files: {src_blk_names}"
        )

        # 2. Construct a fake legacy Bitcoin ABC datadir with bitcoin.conf,
        #    blk*.dat files, and sentinel wallets/.
        legacy_dir = pathlib.Path(self.options.tmpdir) / "legacy_bitcoin_datadir"
        legacy_blocks_dir = legacy_dir / "regtest" / "blocks"
        legacy_blocks_dir.mkdir(parents=True)
        for name in src_blk_names:
            shutil.copy2(node0_blocks_dir / name, legacy_blocks_dir / name)

        # Write a legacy bitcoin.conf that configures node1's ports plus a
        # distinctive uacomment to prove ecashd.conf was copied and loaded.
        legacy_conf = legacy_dir / "bitcoin.conf"
        legacy_conf.write_text(
            "\n".join(
                [
                    "regtest=1",
                    "[regtest]",
                    f"port={p2p_port(1)}",
                    f"rpcport={rpc_port(1)}",
                    "server=1",
                    "discover=0",
                    "dnsseed=0",
                    "enablertt=0",
                    "fixedseeds=0",
                    "listenonion=0",
                    "natpmp=0",
                    "connect=0",
                    "usecashaddr=1",
                    "rpcdoccheck=0",
                    "avalanchepreconsensusmining=0",
                    "uacomment=imported-from-legacy",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        # Add sentinel wallet files in both top-level and net-specific wallets/
        # directories to verify wallets are NEVER copied or modified.
        sentinel_wallet_top = legacy_dir / "wallets" / "wallet.dat"
        sentinel_wallet_top.parent.mkdir(parents=True, exist_ok=True)
        sentinel_wallet_top.write_bytes(b"LEGACY_SENTINEL_WALLET_TOP_V1")

        sentinel_wallet_net = legacy_dir / "regtest" / "wallets" / "wallet.dat"
        sentinel_wallet_net.parent.mkdir(parents=True, exist_ok=True)
        sentinel_wallet_net.write_bytes(b"LEGACY_SENTINEL_WALLET_NET_V1")

        # Snapshot hashes and inodes of every file in the legacy directory.
        legacy_files = [
            legacy_conf,
            sentinel_wallet_top,
            sentinel_wallet_net,
            *[legacy_blocks_dir / name for name in src_blk_names],
        ]
        legacy_hashes_before = {p: sha256_file(p) for p in legacy_files}
        legacy_inodes_before = {p: os.stat(p).st_ino for p in legacy_files}

        # 3. Reset node1's datadir to an empty directory (no ecashd.conf, no blocks).
        node1 = self.nodes[1]
        target_dir = pathlib.Path(node1.datadir)
        shutil.rmtree(target_dir)
        target_dir.mkdir(parents=True)
        (target_dir / "stderr").mkdir()
        (target_dir / "stdout").mkdir()

        # 4. Start node1 with -importbitcoindatadir=<legacy_dir> and verify full
        #    config copy, block hardlink/copy, fresh MDBX chainstate, and tip.
        self.start_node(1, extra_args=[f"-importbitcoindatadir={legacy_dir}"])
        self.wait_until(lambda: node1.getblockcount() == expected_height, timeout=60)

        assert_equal(node1.getblockcount(), expected_height)
        assert_equal(node1.getbestblockhash(), expected_tip)

        # Verify ecashd.conf was copied from bitcoin.conf and applied on first boot.
        target_conf = target_dir / "ecashd.conf"
        assert target_conf.is_file(), "ecashd.conf was not copied from bitcoin.conf"
        assert_equal(
            target_conf.read_text(encoding="utf-8"),
            legacy_conf.read_text(encoding="utf-8"),
        )
        assert "imported-from-legacy" in node1.getnetworkinfo()["subversion"]

        # Verify fresh MDBX chainstate and block index exist.
        assert (target_dir / "regtest" / "chainstate" / "mdbx.dat").is_file()
        assert (target_dir / "regtest" / "blocks" / "index" / "mdbx.dat").is_file()

        # Verify wallets were NOT copied.
        assert not (target_dir / "wallets" / "wallet.dat").exists()
        assert not (target_dir / "regtest" / "wallets" / "wallet.dat").exists()

        # Verify finalized blk*.dat files are hardlinked (same inode) and the
        # last blk*.dat file is copied (distinct inode).
        target_blocks_dir = target_dir / "regtest" / "blocks"
        for name in src_blk_names[:-1]:
            src_ino = os.stat(legacy_blocks_dir / name).st_ino
            dst_ino = os.stat(target_blocks_dir / name).st_ino
            assert_equal(
                dst_ino,
                src_ino,
            )
        last_name = src_blk_names[-1]
        assert (
            os.stat(target_blocks_dir / last_name).st_ino
            != os.stat(legacy_blocks_dir / last_name).st_ino
        ), f"Last block file {last_name} must be copied (distinct inode), not hardlinked"

        # Mine additional blocks on node1 so it appends to its last blk*.dat,
        # then verify the legacy directory is STILL 100% untouched.
        self.generatetoaddress(node1, 5, addr, sync_fun=self.no_op)
        assert_equal(node1.getblockcount(), expected_height + 5)

        for p in legacy_files:
            assert_equal(sha256_file(p), legacy_hashes_before[p])
            assert_equal(os.stat(p).st_ino, legacy_inodes_before[p])

        # Verify clear audit log messages in debug.log.
        debug_log = (target_dir / "regtest" / "debug.log").read_text(encoding="utf-8")
        assert "Legacy Bitcoin ABC import: copied configuration file" in debug_log
        assert "Legacy Bitcoin ABC import: wallets in" in debug_log
        assert "were left untouched" in debug_log
        assert "triggering local reindex" in debug_log

        self.stop_node(1)

        # 5. Verify negative / disable flags.
        nonexistent_dir = pathlib.Path(self.options.tmpdir) / "no_such_legacy_dir"
        node1.assert_start_raises_init_error(
            extra_args=[f"-importbitcoindatadir={nonexistent_dir}"],
            expected_msg=(
                f'Error: Specified legacy Bitcoin data directory "{nonexistent_dir}" '
                "does not exist."
            ),
        )

        # Fresh dir with -noimportbitcoindatadir must not copy bitcoin.conf.
        shutil.rmtree(target_dir)
        target_dir.mkdir(parents=True)
        (target_dir / "stderr").mkdir()
        (target_dir / "stdout").mkdir()
        self.start_node(
            1,
            extra_args=[
                "-regtest",
                f"-port={p2p_port(1)}",
                f"-rpcport={rpc_port(1)}",
                "-server=1",
                "-connect=0",
                "-discover=0",
                "-dnsseed=0",
                "-fixedseeds=0",
                "-listenonion=0",
                "-natpmp=0",
                "-noimportbitcoindatadir",
            ],
        )
        assert_equal(node1.getblockcount(), 0)
        assert not (target_dir / "ecashd.conf").exists()
        self.stop_node(1)


if __name__ == "__main__":
    EcashDatadirImportTest().main()
