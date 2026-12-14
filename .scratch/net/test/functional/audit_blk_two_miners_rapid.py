#!/usr/bin/env python3
"""Audit: two connected default nodes mining rapid blocks at the same time."""
import threading
import time

from test_framework.test_framework import BitcoinTestFramework


class TwoMinersRapid(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        a, b = self.nodes
        addrs = [
            n.get_wallet_rpc(self.default_wallet_name).getnewaddress("m", "native")
            for n in self.nodes
        ]
        self.generatetoaddress(a, 10, addrs[0])
        self.sync_blocks()
        rounds = 0
        for rounds in range(1, 41):
            ts = [
                threading.Thread(
                    target=lambda i=i: self.nodes[i].cli.generatetoaddress(2, addrs[i])
                )
                for i in range(2)
            ]
            [t.start() for t in ts]
            [t.join() for t in ts]
            time.sleep(1)
            if a.getbestblockhash() != b.getbestblockhash():
                time.sleep(3)
                if a.getbestblockhash() != b.getbestblockhash():
                    break
        self.log.info(f"after {rounds} rounds of 2 simultaneous blocks each:")
        for n in self.nodes:
            tips = [(t["height"], t["status"], t["branchlen"]) for t in n.getchaintips()]
            self.log.info(f"  node{n.index}: height={n.getblockcount()} tips={tips}")
        split = a.getbestblockhash() != b.getbestblockhash()
        if split:
            self.log.info("Both keep mining for 20 more blocks each, one at a time")
            for _ in range(20):
                self.generatetoaddress(a, 1, addrs[0], sync_fun=self.no_op)
                self.generatetoaddress(b, 1, addrs[1], sync_fun=self.no_op)
            time.sleep(3)
            for n in self.nodes:
                tips = [(t["height"], t["status"], t["branchlen"]) for t in n.getchaintips()]
                self.log.info(f"  node{n.index}: height={n.getblockcount()} tips={tips}")
            self.log.info(f"STILL SPLIT: {a.getbestblockhash() != b.getbestblockhash()}")
        else:
            self.log.info("no split observed")


if __name__ == "__main__":
    TwoMinersRapid().main()
