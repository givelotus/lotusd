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
import time
from concurrent.futures import ThreadPoolExecutor

from test_framework.authproxy import JSONRPCException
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
# For a mesh too large to run at ordinary settings, such as K=37's 38 nodes.
LIGHT = [
    "-dbcache=4",
    "-par=1",
    "-maxsigcachesize=1",
    "-maxmempool=5",
    "-rpcthreads=2",
    "-persistmempool=0",
    "-debug=0",
    "-checkmempool=0",
    # Saves a proof filter of 3.8 MB per peer.
    "-avalanche=0",
]
# How long one side gets to win, well past what a settled network takes.
SETTLE = 40


class SnowstormConflictTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--meshsize", type=int, default=8,
                            help="Nodes in the mesh, each sampling all the others")
        parser.add_argument("--contestedbound", type=int, default=0,
                            help="Rounds before an unresolved pair goes out for the tip. "
                                 "0 is the contract's default, derived from K.")
        parser.add_argument("--light", action="store_true",
                            help="Use as little memory and as few threads per node as is "
                                 "reasonable")
        parser.add_argument("--splits", default="",
                            help="Comma-separated starts such as 26-12,19-19, each tried "
                                 "--tries times. By default, 3/5 of the mesh each way.")
        parser.add_argument("--tries", type=int, default=0,
                            help="Tries per split, each on the same tip. 0 is the default mix.")

    def set_test_params(self):
        self.num_nodes = self.options.meshsize
        self.setup_clean_chain = True
        self.extra_args = [SNOWSTORM + (LIGHT if self.options.light else []) + [
            f"-snowstormcontestedbound={self.options.contestedbound}"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        self.join(wait=False)

    def on_each_node(self, work):
        """Run work(index, node) on all nodes at once. One thread uses one node's RPC."""
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i: work(i, self.nodes[i]), range(self.num_nodes)))

    def join(self, *, wait=True):
        # One at a time, a full mesh of 38 nodes takes minutes to connect. A
        # one-try connection can lose out, so ask again for whichever are missing.
        def connect(i, node):
            have = {peer["subver"] for peer in node.getpeerinfo()}
            for other in range(i + 1, self.num_nodes):
                if not any(f"testnode-{other}" == part.strip("/()").split(";")[-1].strip()
                           or f"(testnode-{other})" in part for part in have):
                    node.addnode(f"127.0.0.1:{self.nodes[other].p2p_port}", "onetry")

        def joined():
            if all(len(n.getpeerinfo()) == self.num_nodes - 1 for n in self.nodes):
                return True
            self.on_each_node(connect)
            return False
        self.wait_until(joined, timeout=120)
        if wait:
            self.wait_for_peers()

    def part(self):
        def disconnect(_, node):
            for peer in node.getpeerinfo():
                try:
                    node.disconnectnode(nodeid=peer["id"])
                except JSONRPCException:
                    # The other end got there first.
                    pass
        self.on_each_node(disconnect)
        self.wait_until(lambda: all(
            self.info(n)["host"]["peers"] == 0 and not n.getpeerinfo()
            for n in self.nodes), timeout=120)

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
        chains = [[first], [second]]
        for chain in chains:
            for _ in range(depth):
                chain.append(self.wallet.create_self_transfer(
                    utxo_to_spend=chain[-1]["new_utxo"], fee_rate=self.rate(300000)))
        families = [[tx["txid"] for tx in chain] for chain in chains]

        def offer(i, node):
            for tx in chains[0 if i < split else 1]:
                node.sendrawtransaction(tx["hex"])
        height = self.nodes[0].getblockcount()
        self.on_each_node(offer)
        self.join()
        start = time.time()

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
        self.log.info("%s: split %d-%d, won by side %d after %.2fs", label, split,
                      self.num_nodes - split, winner, time.time() - start)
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

        more = (self.num_nodes * 3 + 4) // 5
        fewer = self.num_nodes - more
        if self.options.splits:
            for start in self.options.splits.split(","):
                first, second = (int(side) for side in start.split("-"))
                assert_equal(first + second, self.num_nodes)
                self.log.info("A %s start, repeated on one tip", start)
                for attempt in range(self.options.tries or 1):
                    self.conflict(first, label=f"{start} #{attempt}")
        else:
            # 5-3 on the default mesh of 8, and about the same shares on another.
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
