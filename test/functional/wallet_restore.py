# Copyright (c) 2026 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A failed restore removes only what it created, never an existing wallet."""

import hashlib
import os
from pathlib import Path
from threading import Thread

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy


class WalletRestoreTest(BitcoinTestFramework):
    num_nodes = 1
    setup_clean_chain = True
    requires = {"wallet"}

    def tree(self, root):
        """Every folder and file below root, with the contents of each file."""
        return {
            str(p.relative_to(root)): (
                hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "folder"
            )
            for p in Path(root).rglob("*")
        }

    def test_create_while_restoring(self, wallets, backups, rounds=60):
        """Of two calls making the same wallet one may win, and its wallet stays."""
        node = self.nodes[0]
        link = Path(node.datadir) / "link"
        link.symlink_to(wallets, target_is_directory=True)
        # No option but the kind of wallet, which the tests can choose.
        options = [False, False, "", False, bool(self.options.descriptors)]
        spellings = {
            "the same name": lambda name: name,
            "a link to its folder": lambda name: str(link / name),
        }
        if (wallets / "MINE").exists():
            spellings["other letter case"] = str.upper

        def race(name, other_name, backup, create_first):
            done = []

            def call(method, *args):
                rpc = get_rpc_proxy(node.url, 1, coveragedir=node.coverage_dir)
                try:
                    done.append(getattr(rpc, method)(*args)["name"])
                except JSONRPCException:
                    pass

            threads = [
                Thread(target=call, args=("createwallet", other_name, *options)),
                Thread(target=call, args=("restorewallet", name, str(backup))),
            ]
            for t in threads if create_first else reversed(threads):
                t.start()
            for t in threads:
                t.join()
            assert len(done) <= 1, f"both made {name}"
            assert_equal([n for n in node.listwallets() if n != "mine"], done)
            for made in done:
                address = node.get_wallet_rpc(made).getnewaddress()
                node.unloadwallet(made)
                node.loadwallet(made)
                assert node.get_wallet_rpc(made).getaddressinfo(address)["ismine"]
                node.unloadwallet(made)

        for number, (what, spell) in enumerate(spellings.items()):
            self.log.info(f"Creating and restoring one wallet at once, using {what}")
            for i in range(rounds):
                name = f"race{number}x{i}"
                race(name, spell(name), backups[i % len(backups)], i % 4 < 2)

    def test_nosettings(self, wallets, backup, address):
        """What works stays, even if the node cannot note it for the next start."""
        self.restart_node(0, ["-nosettings"])
        node = self.nodes[0]
        warning = "Wallet load on startup setting could not be updated"
        for name, make in [
            ("kept", lambda: node.restorewallet("kept", str(backup), True)),
            (
                "created",
                lambda: node.createwallet(wallet_name="created", load_on_startup=True),
            ),
        ]:
            assert warning in make()["warning"]
            assert name in node.listwallets()
            assert (wallets / name / self.wallet_data_filename).exists()
            assert warning in node.unloadwallet(name, False)["warning"]
            assert warning in node.loadwallet(name, True)["warning"]
        assert node.get_wallet_rpc("kept").getaddressinfo(address)["ismine"]
        self.restart_node(0)
        node.loadwallet("kept")
        assert node.get_wallet_rpc("kept").getaddressinfo(address)["ismine"]

    def run_test(self):
        node = self.nodes[0]
        files = Path(node.datadir)
        wallets = files / self.chain / "wallets"

        node.createwallet("mine")
        address = node.get_wallet_rpc("mine").getnewaddress()
        backup = files / "mine.bak"
        node.get_wallet_rpc("mine").backupwallet(str(backup))
        node.unloadwallet("mine")
        # Open wallets are flushed now and then, which would change the files.
        node.unloadwallet(self.default_wallet_name)

        corrupt = files / "corrupt.bak"
        corrupt.write_bytes(b"not a wallet" * 1000)
        cut_short = files / "cut_short.bak"
        cut_short.write_bytes(backup.read_bytes()[: backup.stat().st_size // 2])
        folder = files / "folder"
        folder.mkdir()
        locked = files / "locked"
        locked.mkdir()
        (locked / "mine.bak").write_bytes(backup.read_bytes())

        # Looking at the first two fails with an error instead of "no such file".
        bad = {
            "in a locked folder": locked / "mine.bak",
            "a name too long to look up": files / ("x" * 5000),
            "missing": files / "missing.bak",
            "corrupt": corrupt,
            "cut short": cut_short,
            "a folder": folder,
        }
        if os.name != "nt" and os.geteuid() == 0:
            # Nothing is locked for root.
            del bad["in a locked folder"]

        before = self.tree(wallets)
        os.chmod(locked, 0)
        try:
            for what, path in bad.items():
                self.log.info(f"Restoring a backup that is {what}")
                for name in [
                    "mine",
                    "mine/",
                    "./mine",
                    "new/../mine",
                    ".",
                    "",
                    str(wallets),
                ]:
                    assert_raises_rpc_error(
                        None, None, node.restorewallet, name, str(path)
                    )
                    assert_equal(self.tree(wallets), before)
                for name in ["new", "deep/er/new"]:
                    assert_raises_rpc_error(
                        None, None, node.restorewallet, name, str(path)
                    )
                    assert_equal(self.tree(wallets), before)
        finally:
            os.chmod(locked, 0o700)

        self.log.info("A good backup does not replace a wallet either")
        for name in ["mine", "mine/", "new/../mine"]:
            assert_raises_rpc_error(
                -36,
                "Database already exists",
                node.restorewallet,
                name,
                str(backup),
            )
        assert_raises_rpc_error(
            -4, "already exists", node.createwallet, "mine"
        )
        assert_equal(self.tree(wallets), before)

        self.log.info("A failed restore keeps folders that were there before")
        (wallets / "group").mkdir()
        assert_raises_rpc_error(
            None, None, node.restorewallet, "group/new", str(corrupt)
        )
        assert_equal(self.tree(wallets), {**before, "group": "folder"})

        self.log.info("Failing to load a damaged wallet leaves its file alone")
        damaged = wallets / "damaged"
        damaged.mkdir()
        damaged_file = damaged / self.wallet_data_filename
        damaged_file.write_bytes(corrupt.read_bytes())
        assert_raises_rpc_error(None, None, node.loadwallet, "damaged")
        assert_equal(damaged_file.read_bytes(), corrupt.read_bytes())

        self.log.info("The wallet still loads, and the backup restores")
        node.loadwallet("mine")
        assert node.get_wallet_rpc("mine").getaddressinfo(address)["ismine"]
        for name in ["new", "deep/er/new"]:
            assert_equal(node.restorewallet(name, str(backup))["name"], name)
            assert node.get_wallet_rpc(name).getaddressinfo(address)["ismine"]

        for name in ["new", "deep/er/new"]:
            node.unloadwallet(name)
        self.test_create_while_restoring(wallets, [backup, corrupt, cut_short])

        self.log.info("Loading at startup cannot be saved without a settings file")
        self.test_nosettings(wallets, backup, address)


if __name__ == "__main__":
    WalletRestoreTest().main()
