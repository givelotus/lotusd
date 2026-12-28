#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""How many transactions peers agree on between two blocks has no fixed limit.

Eight nodes on one tip each take a different eighth of 70,000 transactions,
more than the 65,536 a node once tracked. They agree on every one of them, and
one block holds them all. --waves=4 repeats it on the same tip, and then the
total passes the 262,112 IDs one message can list as well.

--old-node=PATH runs --old-nodes of them on a release that speaks only wire
version 3, connected in both directions with the rest. Nobody may be dropped or
faulted. --nodes=4 --waiting=2000 is enough for that. --old-node-behind says
that the old release can't hold this many, so agreement is awaited among the
new nodes only. The block must reach everyone.

--shared=N gives N of them to every node, and splits the rest, while the nodes
are apart. They connect after, and differ by all of the rest at once. With
--nodes=2 --waiting=320000 --shared=220000 no list and no sketch of the difference
fits in one message, so replies must come in several.
"""
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODES = 8
FAN_OUT = 250
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    "-snowstormidlepollms=100",
    "-maxmempool=2000",
    "-blockmaxsize=32000000",
]


class SnowstormAgreedSetTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES  # --nodes, once the options are read
        self.setup_clean_chain = True
        self.rpc_timeout = 240

    def add_options(self, parser):
        parser.add_argument("--waiting", type=int, default=70_000,
                            help="How many transactions arrive at once (default: %(default)s)")
        parser.add_argument("--shared", type=int, default=0,
                            help="How many of a wave every node has before they connect (default: %(default)s)")
        parser.add_argument("--waves", type=int, default=1,
                            help="How many times, on one tip (default: %(default)s)")

        parser.add_argument("--nodes", type=int, default=NODES,
                            help="How many nodes, each polling all the others (default: %(default)s)")
        parser.add_argument("--old-node", help="A release's node binary that speaks only wire version 3")
        parser.add_argument("--old-nodes", type=int, default=2,
                            help="How many nodes run it, with --old-node (default: %(default)s)")
        parser.add_argument("--old-node-behind", action="store_true",
                            help="Await agreement among the new nodes only")

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        count = self.num_nodes = self.options.nodes
        peers = count - 1
        args = ARGS + [f"-snowstormsamplesize={max(peers, 7)}", f"-snowstormminpolled={min(peers, 7)}"]
        # The old nodes are the last ones, so node0 always makes the blocks.
        old = self.options.old_nodes if self.options.old_node else 0
        binaries = [self.options.bitcoind] * (count - old) + [self.options.old_node] * old
        self.add_nodes(count, [args] * count, binary=binaries)
        self.start_nodes()
        self.old = self.nodes[count - old:]
        self.agreeing = self.nodes[:count - old] if self.options.old_node_behind else self.nodes

    def pay(self, utxo):
        return self.wallet.create_self_transfer(utxo_to_spend=utxo, fee=utxo["value"] / 2)

    def wait_agreed(self, count, *, timeout):
        try:
            self.wait_until(lambda: all(
                self.info(n)["frozen"]["overlay_size"] == count for n in self.agreeing),
                timeout=timeout, check_interval=2)
        finally:
            for i, node in enumerate(self.nodes):
                info = self.info(node)
                self.log.info("node%d: mempool %d, frozen %d in %d batches, untracked %d, "
                              "refused for room %d", i, node.getmempoolinfo()["size"],
                              info["frozen"]["overlay_size"], len(info["batches"]),
                              info["host"]["shadow_untracked"],
                              info["core"]["over_capacity_admissions"])
                self.log.info("node%d: %s", i, {name: info[part][name] for part, name in (
                    ("core", "reply_parts_received"), ("core", "replies_left_partial"), ("core", "replies_cut_by_budget"),
                    ("core", "node_budget_abstentions"), ("core", "responder_budget_abstentions"),
                    ("host", "replies_over_limit"), ("host", "reply_bytes_dropped"), ("host", "reply_bytes_peak_second"),
                    ("host", "inbox_drops"), ("host", "outbox_drops")) if name in info[part]})
        assert_equal(len({self.info(n)["frozen"]["overlay_root"] for n in self.agreeing}), 1)

    def run_test(self):
        wave = self.options.waiting
        waiting = wave * self.options.waves
        self.wallet = MiniWallet(self.nodes[0])
        # One coin for each transaction, and one more for the closing one.
        coins = -(-(waiting + 1) // FAN_OUT)
        self.generate(self.wallet, coins + 101, sync_fun=self.no_op)
        fans = [self.wallet.send_self_transfer_multi(
            from_node=self.nodes[0], num_outputs=FAN_OUT) for _ in range(coins)]
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        utxos = [utxo for fan in fans for utxo in fan["new_utxos"]]
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        self.connect_mesh()
        self.turn_snowstorm_on(count=self.num_nodes - 1)

        new = self.nodes[:self.num_nodes - len(self.old)]
        for node in new:
            assert_equal(self.info(node)["host"]["version3_peers"], 2 * len(self.old))
        if self.options.shared:
            self.disconnect_between(range(self.num_nodes))
        links = {node.index: sorted(peer["id"] for peer in node.getpeerinfo()) for node in self.nodes}

        self.log.info("Make %d transactions", waiting)
        # The fee a block asks of its transactions rises with its size.
        txs = [self.pay(utxo) for utxo in utxos[:waiting]]

        self.log.info("Each node takes a different share of them, and all are agreed")

        for start in range(0, waiting, wave):
            shared, arriving = txs[start:start + self.options.shared], txs[start + self.options.shared:start + wave]

            def submit(i, node):
                mine = shared + arriving[i::self.num_nodes]
                for at in range(0, len(mine), 500):
                    for reply in node.batch([node.sendrawtransaction.get_request(tx["hex"], 0)
                                             for tx in mine[at:at + 500]]):
                        assert_equal(reply["error"], None)
            self.on_each_node(submit)
            if self.options.shared:
                self.log.info("The nodes connect, %d apart", len(arriving))
                self.connect_mesh()
                links = {node.index: sorted(peer["id"] for peer in node.getpeerinfo()) for node in self.nodes}
            self.wait_agreed(start + wave, timeout=900)
            held = self.options.shared + len(arriving) // self.num_nodes
            # A list takes 8 bytes for each ID held, and a sketch 24 for each difference.
            if self.options.shared and min(8 * held, 24 * len(arriving)) > 2 * 1024 * 1024:
                self.log.info("Replies came in several messages")
                assert any(self.info(n)["core"]["reply_parts_received"] for n in self.nodes)

        self.log.info("One block holds them all")
        # A template takes the overlay behind the newest.
        self.nodes[0].sendrawtransaction(self.pay(utxos[waiting])["hex"], 0)
        self.wait_agreed(waiting + 1, timeout=120)
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.wait_on_tip(tip=block)
        mined, agreed = set(self.nodes[0].getblock(block)["tx"][1:]), {tx["txid"] for tx in txs}
        if self.options.shared:
            # The nodes agree on nearly all of it as one batch, which a block may be too small for.
            self.log.info("The block holds %d", len(mined))
            assert mined and mined <= agreed
        else:
            assert_equal(mined, agreed)

        self.log.info("Nobody was dropped or faulted")
        for node in self.nodes:
            assert_equal(sorted(peer["id"] for peer in node.getpeerinfo()), links[node.index])
            assert "misbehav" not in node.debug_log_path.read_text(encoding="utf-8", errors="replace").lower()


if __name__ == "__main__":
    SnowstormAgreedSetTest().main()
