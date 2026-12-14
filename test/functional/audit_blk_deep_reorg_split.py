#!/usr/bin/env python3
"""Audit: two default-configured launch-rule nodes that each mined two or more
blocks while apart never converge, however much work one side adds."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class DeepReorgSplit(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-regtestlaunchissuance", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def addr(self, node):
        return node.get_wallet_rpc(self.default_wallet_name).getnewaddress(
            "m", "native"
        )

    def run_test(self):
        a, b, c = self.nodes
        addr_a, addr_b = self.addr(a), self.addr(b)
        self.generatetoaddress(a, 20, addr_a)
        self.sync_blocks()
        fork = a.getbestblockhash()

        self.log.info("Partition: A mines 2 blocks, B (with C) mines 3")
        self.disconnect_nodes(0, 1)
        self.wait_until(lambda: len(a.getpeerinfo()) == 0)
        self.generatetoaddress(a, 2, addr_a, sync_fun=self.no_op)
        self.generatetoaddress(b, 3, addr_b, sync_fun=self.no_op)
        self.sync_blocks([b, c])
        tip_a, tip_b = a.getbestblockhash(), b.getbestblockhash()

        self.log.info("Heal the partition")
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        # A learns the longer chain's headers and blocks.
        self.wait_until(
            lambda: any(t["hash"] == tip_b for t in a.getchaintips()), timeout=30
        )
        self.wait_until(
            lambda: [t["status"] for t in a.getchaintips() if t["hash"] == tip_b][0]
            != "headers-only",
            timeout=30,
        )
        tips = {t["hash"]: t["status"] for t in a.getchaintips()}
        self.log.info(f"A tips after heal: {tips}")
        assert_equal(a.getbestblockhash(), tip_a)
        assert_equal(tips[tip_b], "parked")

        self.log.info("B adds 30 more blocks: 33 against A's 2")
        self.generatetoaddress(b, 30, addr_b, sync_fun=self.no_op)
        self.sync_blocks([b, c])
        tip_b2 = b.getbestblockhash()
        self.wait_until(
            lambda: any(
                t["hash"] == tip_b2 and t["status"] != "headers-only"
                for t in a.getchaintips()
            ),
            timeout=60,
        )
        tips = {t["hash"]: (t["height"], t["status"]) for t in a.getchaintips()}
        self.log.info(f"A tips: {tips}")
        self.log.info(
            f"A height {a.getblockcount()} best {a.getbestblockhash()[:16]} "
            f"B height {b.getblockcount()} best {tip_b2[:16]}"
        )
        assert_equal(a.getbestblockhash(), tip_a)
        assert_equal(a.getblockcount(), 22)
        assert_equal(b.getblockcount(), 53)
        assert_equal(tips[tip_b2][1], "parked")

        self.log.info("A keeps mining its own chain; B/C ignore it likewise")
        self.generatetoaddress(a, 1, addr_a, sync_fun=self.no_op)
        assert_equal(a.getblockcount(), 23)
        assert_equal(b.getbestblockhash(), tip_b2)

        self.log.info("A restart does not heal it")
        self.restart_node(0)
        self.connect_nodes(0, 1)
        self.generatetoaddress(b, 1, addr_b, sync_fun=self.no_op)
        import time

        time.sleep(5)
        assert_equal(a.getblockcount(), 23)
        self.log.info(
            f"SPLIT PERSISTS: A at {a.getblockcount()}, B at {b.getblockcount()}, "
            f"fork point {fork[:16]}"
        )


if __name__ == "__main__":
    DeepReorgSplit().main()
