#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two spends of one coin, and every node ending on one side without a block.

Nodes apart take different spends into their mempools, then join. Each node fetches
the other side's body into its holding set, so it can vote for either. Once a side
freezes, each node holding the other in its mempool drops it, with its descendants,
and takes the winner in. All of that has to happen on one tip.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SNOWSTORM = [
    "-snowstorm=1",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
    "-snowstormidlepollms=100",
    "-snowstormfetchtimeoutms=1000",
    "-txreconfull=0",
    "-txreconinterval=0",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
]
# How long one side gets to win, well past what a settled network takes.
SETTLE = 40


class SnowstormConflictTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--meshsize", type=int, default=8,
                            help="Nodes in the mesh, each sampling all the others")
        parser.add_argument("--contestedbound", type=int, default=1000000,
                            help="Rounds before an unresolved pair goes out for the tip. "
                                 "Rounds here take milliseconds, so the default of 30 can "
                                 "fire before a side wins, and then neither does. Set 30 "
                                 "to see that.")

    def set_test_params(self):
        self.num_nodes = self.options.meshsize
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM + [f"-snowstormcontestedbound={self.options.contestedbound}"]
                           ] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.join(wait=False)

    def join(self, *, wait=True):
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.connect_nodes(a, b)
        if wait:
            self.wait_for_peers()

    def part(self):
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.disconnect_nodes(a, b)
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] == 0 for n in self.nodes))

    def wait_for_peers(self):
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] == self.num_nodes - 1 for n in self.nodes),
            timeout=60)

    def info(self, node):
        return node.getsnowstorminfo()

    def rate(self, atoms):
        return self.wallet._currency.from_atoms(atoms)

    def log_state(self, label, families):
        for i, n in enumerate(self.nodes):
            info = self.info(n)
            host = info["host"]
            pool = set(n.getrawmempool())
            self.log.info(
                "%s node%d: families %s, frozen=%d, held=%d, removed=%d/%d steps, "
                "moved=%d stayed=%d, limits=%d budgets=%d frozen_conflicts=%d", label, i,
                [len(pool & set(f)) for f in families], info["frozen"]["overlay_size"],
                host["held_size"], host["losers_removed"], host["loser_steps"],
                host["winners_moved"], host["winners_stay_held"], host["hold_limits"],
                host["hold_budgets"], host["frozen_conflicts"])

    def conflict(self, split, depth=0, label="", same_root=True):
        """Part, spend one coin two ways with `split` nodes on the first, join, settle."""
        self.part()
        utxo = self.wallet.get_utxo()
        first = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(300000))
        second = self.wallet.create_self_transfer(utxo_to_spend=utxo, fee_rate=self.rate(600000))
        assert first["txid"] != second["txid"]
        families = [[first["txid"]], [second["txid"]]]
        for family, nodes, root in ((families[0], self.nodes[:split], first),
                                    (families[1], self.nodes[split:], second)):
            for n in nodes:
                n.sendrawtransaction(root["hex"])
            parent = root
            for _ in range(depth):
                child = self.wallet.create_self_transfer(
                    utxo_to_spend=parent["new_utxo"], fee_rate=self.rate(300000))
                for n in nodes:
                    n.sendrawtransaction(child["hex"])
                family.append(child["txid"])
                parent = child
        height = self.nodes[0].getblockcount()
        self.join()

        def one_side():
            pools = [set(n.getrawmempool()) for n in self.nodes]
            return (all(set(families[0]) <= pool and not pool & set(families[1]) for pool in pools)
                    or all(set(families[1]) <= pool and not pool & set(families[0]) for pool in pools))
        def log_core():
            self.log_state(f"{label} timeout", families)
            for n in self.nodes:
                self.log.info("%s", {k: self.info(n)[k] for k in ("core", "bodies", "frozen")})
        try:
            self.wait_until(one_side, timeout=SETTLE)
        except AssertionError:
            log_core()
            raise
        self.log_state(label, families)

        # No block did this.
        for n in self.nodes:
            assert_equal(n.getblockcount(), height)
        winner = 0 if families[0][0] in self.nodes[0].getrawmempool() else 1
        self.log.info("%s: split %d-%d, won by side %d", label, split,
                      self.num_nodes - split, winner)
        # Every node agrees on what froze.
        try:
            self.wait_until(lambda: not same_root or len(
                {self.info(n)["frozen"]["overlay_root"] for n in self.nodes}) == 1,
                timeout=SETTLE)
        except AssertionError:
            log_core()
            raise
        for n in self.nodes:
            # A parted peer's tokens are stale by design, so only this one counts.
            host = self.info(n)["host"]
            assert_equal(host["ghost_removals"], 0)
            assert_equal(host["contract_errors"], 0)
        return families, winner

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200)
        self.sync_blocks()
        self.wait_for_peers()

        # 5-3 on the default mesh of 8, and about the same shares on another.
        more = (self.num_nodes * 3 + 4) // 5
        fewer = self.num_nodes - more
        self.log.info("A %d-%d start, repeated on one tip", more, fewer)
        tip = self.nodes[0].getbestblockhash()
        for attempt in range(4):
            self.conflict(more, label=f"{more}-{fewer} #{attempt}")
        assert_equal(self.nodes[0].getbestblockhash(), tip)

        self.log.info("A %d-%d start, so the higher fee has the majority", fewer, more)
        for attempt in range(2):
            self.conflict(fewer, label=f"{fewer}-{more} #{attempt}")

        # Frozen sets can differ here with or without a conflict: a chain that some
        # nodes lacked on joining can freeze ahead on a few, which the others don't
        # catch up with on this tip. So this checks what a mempool holds, not the roots.
        self.log.info("A loser's descendants go with it, and a winner's come with it")
        families, winner = self.conflict(more, depth=3, label="descendants", same_root=False)
        for n in self.nodes:
            pool = set(n.getrawmempool())
            assert set(families[winner]) <= pool
            assert not pool & set(families[1 - winner])

        self.log.info("The next block, from the overlay, carries the winner everywhere")
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        assert families[winner][0] in self.nodes[0].getblock(block)["tx"]
        self.wait_until(lambda: all(
            n.getbestblockhash() == block and self.info(n)["tip"] == block
            for n in self.nodes), timeout=60)
        self.wait_until(lambda: all(self.info(n)["host"]["held_size"] == 0
                                    for n in self.nodes), timeout=60)


if __name__ == "__main__":
    SnowstormConflictTest().main()
