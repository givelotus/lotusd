#!/usr/bin/env python3
"""Audit (finality): default finality state on a small launch-rule network.

1. Snowstorm is enabled but off for the tip, Avalanche has no quorum.
2. Two partitions that each mine more than one block never rejoin: the
   heavier chain is parked by the deep-reorg rule and automatic unparking is
   off by default (Avalanche enabled), with no quorum to vote it back.
3. With the mainnet default -enableminerfund=1, the built-in template pays 32%
   of the reward to the eCash miner fund script, and a block that does not is
   parked by default nodes.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LAUNCH = ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]


class AuditFinSmallNetwork(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        # nodes 0,1: plain defaults. nodes 2,3: mainnet's miner fund default.
        self.extra_args = [LAUNCH, LAUNCH, LAUNCH + ["-enableminerfund=1"],
                           LAUNCH + ["-enableminerfund=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def addr(self, node):
        return node.get_wallet_rpc(self.default_wallet_name).getnewaddress("m", "native")

    def run_test(self):
        a, b, c, d = self.nodes
        a_addr, b_addr = self.addr(a), self.addr(b)
        self.generatetoaddress(a, 10, a_addr, sync_fun=lambda: self.sync_blocks([a, b]))

        self.log.info("1. defaults on a two-node network")
        ss = a.getsnowstorminfo()
        self.log.info("snowstorm enabled=%s snowstorm_on=%s exclusive=%s pollable=%s",
                      ss["enabled"], ss["snowstorm_on"], ss["host"]["exclusive_relay"],
                      ss["host"]["pollable_peers"])
        assert_equal(ss["enabled"], True)
        assert_equal(ss["snowstorm_on"], False)
        assert_equal(ss["host"]["exclusive_relay"], False)
        ava = a.getavalancheinfo()
        self.log.info("avalanche: %s", ava)
        assert_equal(ava["ready_to_poll"], False)

        self.log.info("2. partition, both sides mine, rejoin")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(a, 2, a_addr, sync_fun=self.no_op)
        self.generatetoaddress(b, 6, b_addr, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        import time
        time.sleep(5)
        tips_a = a.getchaintips()
        self.log.info("node a tips after rejoin: %s", tips_a)
        self.log.info("a height %d, b height %d", a.getblockcount(), b.getblockcount())
        # Keep mining on the heavier side: a still does not follow.
        self.generatetoaddress(b, 20, b_addr, sync_fun=self.no_op)
        time.sleep(5)
        self.log.info("after 20 more on b: a height %d best %s, b height %d best %s",
                      a.getblockcount(), a.getbestblockhash(), b.getblockcount(),
                      b.getbestblockhash())
        self.log.info("node a tips: %s", [t for t in a.getchaintips() if t["status"] != "active"])
        split = a.getbestblockhash() != b.getbestblockhash()
        self.log.info("PERMANENT SPLIT REPRODUCED: %s", split)
        # A restart does not heal it either.
        self.restart_node(0)
        self.connect_nodes(0, 1)
        time.sleep(5)
        self.log.info("after restart of a: a height %d, b height %d, split=%s",
                      a.getblockcount(), b.getblockcount(),
                      a.getbestblockhash() != b.getbestblockhash())

        self.log.info("3. miner fund default of mainnet (-enableminerfund=1)")
        from test_framework.authproxy import JSONRPCException
        # c syncs b's chain while in initial block download (no policy there).
        self.connect_nodes(2, 1)
        time.sleep(8)
        self.log.info("fund node syncing a fund-less chain: c height %d of %d, ibd=%s",
                      c.getblockcount(), b.getblockcount(),
                      c.getblockchaininfo()["initialblockdownload"])
        self.log.info("c tips: %s", [t for t in c.getchaintips() if t["status"] != "active"])
        assert c.getblockcount() < b.getblockcount()
        c_addr = self.addr(c)
        for name, call in (
            ("generatetoaddress", lambda: c.generatetoaddress(1, c_addr, invalid_call=False)),
            ("getblocktemplate", lambda: c.getblocktemplate()),
            ("getblocktemplate(compact_template)",
             lambda: c.getblocktemplate({"mode": "compact_template"})),
        ):
            try:
                call()
                self.log.info("%s on fund node: succeeded", name)
            except JSONRPCException as e:
                self.log.info("%s on fund node FAILS: %s", name, e.error)

if __name__ == "__main__":
    AuditFinSmallNetwork().main()
