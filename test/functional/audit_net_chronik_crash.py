#!/usr/bin/env python3
"""Audit: kill -9 of a Chronik-enabled node under launch rules, then restart."""
import time
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import FailedToStartError
from test_framework.v7tx import MiniWalletV7

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class T(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [LAUNCH + ["-chronik"]]

    def crash_and_restart(self, label, wait):
        n0 = self.nodes[0]
        self.generate(self.mw, 3, sync_fun=self.no_op)
        tip = n0.getblockcount()
        n0.syncwithvalidationinterfacequeue()
        time.sleep(wait)
        n0.kill_process()
        try:
            self.start_node(0, LAUNCH + ["-chronik"])
            self.log.info(f"{label}: restarted, tip {n0.getblockcount()} (was {tip})")
            return True
        except FailedToStartError:
            import glob
            err = ""
            for f in glob.glob(n0.datadir + "/../stderr/*") + glob.glob(str(n0.stderr_dir) + "/*"):
                try:
                    err += open(f).read()
                except Exception:
                    pass
            self.log.info(f"{label}: REFUSED TO START: {err.strip()[-300:]}")
            n0.process = None; n0.running = False; n0.rpc_connected = False; n0.rpc = None
            return False

    def run_test(self):
        n0 = self.nodes[0]
        self.mw = MiniWalletV7(n0)
        self.generate(self.mw, 110, sync_fun=self.no_op)
        for label, wait in [("kill 0s after a block", 0), ("kill 20s after a block", 20)]:
            if not self.crash_and_restart(label, wait):
                t = time.time()
                self.start_node(0, LAUNCH + ["-chronik", "-chronikreindex"])
                self.log.info(f"  recovered only with -chronikreindex ({time.time()-t:.1f}s for {n0.getblockcount()} blocks)")
        # control: same crash without chronik
        self.restart_node(0, LAUNCH)
        self.generate(self.mw, 3, sync_fun=self.no_op)
        tip = n0.getblockcount()
        n0.kill_process()
        self.start_node(0, LAUNCH)
        self.log.info(f"control without chronik: restarted, tip {n0.getblockcount()} (was {tip})")


if __name__ == "__main__":
    T().main()
