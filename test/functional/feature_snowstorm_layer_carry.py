#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block of the first frozen batches keeps the later ones frozen on the new tip.

Contract section 11.3 (the owner's decision of 2026-12-13): when a connected
block holds exactly the members of the first k of the n batches frozen on the
old tip, batches k+1..n stay frozen on the new tip as its epochs 1..n-k, with
no vote. Any other block, a disconnect or a reorg starts every batch over.

Nine nodes in a full mesh with a sample size of 7, so each node polls 7 of its
8 peers and is on for every tip whatever the network-size estimate.

- Two batches frozen, the node's own miner builds on the one behind the newest,
  so its block holds the first: every node keeps the second frozen (the
  carried counter rises, the frozen counter doesn't, so nothing froze it
  again), the next block holds it, and receivers rebuild that block from the
  sealed header with no fallback.
- A block that is not a prefix of the batch chain starts over: a block of the
  second batch alone, a block of the first plus a transaction in no batch, and
  a block of part of a batch.
- A reorg starts over.
- A node that froze one batch fewer (it was cut off when the second froze)
  keeps nothing at the block, and reaches its peers' batch chain on the new tip.
- The block of the first batch reaches a node first from a peer, once as a
  compact block and once as a whole block: it keeps the second batch as every
  node does.
"""

from datetime import datetime

from test_framework.address import ADDRESS_ECREG_UNSPENDABLE
from test_framework.messages import CBlock, FromHex, HeaderAndShortIDs, msg_block, msg_cmpctblock
from test_framework.metrics import m, scrape
from test_framework.p2p import P2PInterface
from test_framework.snowstorm import MESH_ARGS, SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

NODES = 9
K = 7
BEHIND = NODES - 1
ARGS = MESH_ARGS + [
    "-snowstorm=1",
    "-snowstormidlepollms=100",
    f"-snowstormsamplesize={K}",
    "-txrelayfanoutmin=0",
    "-txrelayfanoutmax=0",
    "-metrics",
    "-highbandwidthtx=1",
    "-testdisablehighbandwidthshorttx=0",
]


class SnowstormLayerCarryTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.extra_args = [ARGS] * NODES

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def everyone(self):
        return list(range(NODES))

    def frozen(self, i):
        return self.info(self.nodes[i])["frozen"]

    def counters(self, indices):
        return {i: (self.frozen(i)["batches"], self.frozen(i)["carried"]) for i in indices}

    def batch_chain(self, i):
        """The batch chain on node i's tip: (epoch, size, prefix root, overlay root)"""
        return [(b["epoch"], b["size"], b["prefix_root"], b["overlay_root"])
                for b in self.info(self.nodes[i])["batches"]]

    def pay(self, indices=None):
        indices = self.everyone() if indices is None else indices
        # Confirmed coins only, so that any one payment makes a valid block alone.
        txid = self.wallet.send_self_transfer(
            from_node=self.nodes[indices[0]],
            utxo_to_spend=self.wallet.get_utxo(confirmed_only=True))["txid"]
        self.wait_until(lambda: all(txid in self.nodes[i].getrawmempool() for i in indices))
        return txid

    def wait_chain(self, sizes, indices=None):
        """Until every node of `indices` has frozen batches of `sizes`, one chain"""
        indices = self.everyone() if indices is None else indices
        self.wait_until(lambda: all([b[1] for b in self.batch_chain(i)] == sizes for i in indices),
                        timeout=120)
        chains = {tuple(self.batch_chain(i)) for i in indices}
        assert_equal(len(chains), 1)

    def layers(self, count, indices=None):
        """One payment frozen per batch, `count` batches"""
        txids = []
        for n in range(1, count + 1):
            txids.append(self.pay(indices))
            self.wait_chain([1] * n, indices)
        return txids

    def outside(self):
        """A valid transaction in no mempool, as raw hex"""
        return self.wallet.create_self_transfer(
            utxo_to_spend=self.wallet.get_utxo(confirmed_only=True))["hex"]

    def mine(self, txs, indices=None):
        """node 0 mines a block of exactly `txs` (txids or raw hex); returns its hash"""
        indices = self.everyone() if indices is None else indices
        block = self.generateblock(self.nodes[0], output=ADDRESS_ECREG_UNSPENDABLE,
                                   transactions=txs, sync_fun=self.no_op)["hash"]
        self.wait_on_tip(indices, tip=block)
        return block

    def publish_lag_ms(self, block):
        """For each node, the ms from connecting `block` (UpdateTip) to its
        Snowstorm host publishing the new tip's frozen view (the tip reset's
        last line): the window in which a miner sees no overlay on it."""
        def at(line):
            return datetime.strptime(line[:27], "%Y-%m-%dT%H:%M:%S.%fZ")
        lags = []
        for node in self.nodes:
            connected = published = None
            with open(node.debug_log_path, encoding="utf-8") as log:
                for line in log:
                    if connected is None and f"UpdateTip: new best={block}" in line:
                        connected = at(line)
                    elif connected is not None and f"snowstorm: tip {block}" in line:
                        published = at(line)
                        break
            assert connected is not None and published is not None
            lags.append((published - connected).total_seconds() * 1000)
        return lags

    def assert_started_over(self, before, refrozen_sizes):
        """No batch was carried, and what the block left is frozen again by votes"""
        self.wait_chain(refrozen_sizes)
        for i, (batches, carried) in before.items():
            assert_equal(self.frozen(i)["carried"], carried)
            assert_equal(self.frozen(i)["batches"], batches + len(refrozen_sizes))

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 200, sync_fun=self.no_op)
        for i in range(1, NODES):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        self.connect_mesh()
        self.turn_snowstorm_on(count=NODES - 1)

        self.log.info("Two batches, the miner's block of the first: the second stays frozen")
        first, second = self.layers(2)
        before = self.counters(self.everyone())
        root_two = self.batch_chain(0)[1][3]
        # The miner builds on the batch one behind the newest: the first.
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        assert_equal(self.nodes[0].getblock(block)["tx"][1:], [first])
        self.wait_on_tip(tip=block)
        for i in self.everyone():
            info = self.info(self.nodes[i])
            batches, carried = before[i]
            assert_equal(self.frozen(i)["carried"], carried + 1)
            # No vote froze it again.
            assert_equal(self.frozen(i)["batches"], batches)
            assert_equal(info["epoch"], 2)
            assert_equal(self.frozen(i)["overlay_size"], 1)
            chain = self.batch_chain(i)
            assert_equal([(b[0], b[1]) for b in chain], [(1, 1)])
            # Its root covers its own members only: the overlay root of a batch has no tip input.
            assert chain[0][3] != root_two
            assert_equal(info["bodies"]["frozen"], 1)
            assert second in self.nodes[i].getrawmempool()
        assert_equal(len({tuple(self.batch_chain(i)) for i in self.everyone()}), 1)
        lags = self.publish_lag_ms(block)
        self.log.info(f"Carried view published {min(lags):.2f} to {max(lags):.2f} ms after the block connected")

        self.log.info("The next block holds it, and receivers rebuild it from the sealed header")
        scrapes = {i: scrape(self.nodes[i]) for i in range(1, NODES)}

        def delta(i, outcome):
            return (scrape(self.nodes[i]).total(m("sealed_headers_total"), outcome=outcome)
                    - scrapes[i].total(m("sealed_headers_total"), outcome=outcome))
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        assert_equal(self.nodes[0].getblock(block)["tx"][1:], [second])
        self.wait_on_tip(tip=block)
        self.wait_until(lambda: sum(delta(i, "rebuilt") for i in range(1, NODES)) >= 1)
        for i in range(1, NODES):
            assert_equal(delta(i, "fallback"), 0)

        self.log.info("A block of the second batch alone is no prefix: both start over")
        first, second = self.layers(2)
        before = self.counters(self.everyone())
        self.mine([second])
        self.assert_started_over(before, [1])

        self.log.info("A block of the first batch and a transaction in none: both start over")
        # `first` was frozen again alone; one more payment is the second batch.
        self.pay()
        self.wait_chain([1, 1])
        before = self.counters(self.everyone())
        self.mine([first, self.outside()])
        self.assert_started_over(before, [1])

        self.log.info("A block of part of a batch: it starts over")
        self.mine(self.nodes[0].getrawmempool())
        first, second, third = self.layers(3)
        before = self.counters(self.everyone())
        self.mine([first])
        self.wait_chain([1, 1])
        for i, (batches, carried) in before.items():
            assert_equal(self.frozen(i)["carried"], carried + 2)
            assert_equal(self.frozen(i)["batches"], batches)
        # A block of a transaction in no batch starts both over, and the two
        # survivors go into the new tip's first cut together: one batch of two.
        before = self.counters(self.everyone())
        self.mine([self.outside()])
        self.assert_started_over(before, [2])
        before = self.counters(self.everyone())
        self.mine([second])
        self.assert_started_over(before, [1])

        self.log.info("A reorg starts over")
        self.mine(self.nodes[0].getrawmempool())
        first, second = self.layers(2)
        before = self.counters(self.everyone())
        block = self.mine([first])
        self.wait_chain([1])
        parent = self.nodes[0].getblockheader(block)["previousblockhash"]
        for n in self.nodes:
            n.invalidateblock(block)
        self.wait_on_tip(tip=parent)
        # Both survivors are cut together on the old parent.
        self.wait_chain([2])
        for i, (batches, carried) in before.items():
            assert_equal(self.frozen(i)["carried"], carried + 1)
            assert_equal(self.frozen(i)["batches"], batches + 1)
        before = self.counters(self.everyone())
        for n in self.nodes:
            n.reconsiderblock(block)
        self.wait_on_tip(tip=block)
        # The block is part of that batch now, so nothing is carried.
        self.assert_started_over(before, [1])

        self.log.info("A node that froze one batch fewer reaches its peers' chain")
        self.mine(self.nodes[0].getrawmempool())
        ahead = [i for i in self.everyone() if i != BEHIND]
        (first,) = self.layers(1)
        self.disconnect_between([BEHIND], ahead)
        self.wait_until(lambda: self.info(self.nodes[BEHIND])["host"]["pollable_peers"] == 0)
        # With 7 peers the rest still poll K.
        second = self.pay(ahead)
        self.wait_chain([1, 1], ahead)
        assert second not in self.nodes[BEHIND].getrawmempool()
        assert_equal([b[1] for b in self.batch_chain(BEHIND)], [1])
        behind_before = self.counters([BEHIND])[BEHIND]
        block = self.mine([first], ahead)
        self.wait_chain([1], ahead)
        # It takes the block only once its peers are back, so that it is on for
        # the tip: the header is known and refused until then.
        behind = self.nodes[BEHIND]
        behind.submitheader(self.nodes[0].getblockheader(block, False))
        behind.invalidateblock(block)
        self.connect_mesh()
        self.wait_for_pollable([BEHIND], NODES - 1)
        behind.reconsiderblock(block)
        # A header it already had is not announced again, so hand it the block.
        behind.submitblock(self.nodes[0].getblock(block, 0))
        self.wait_on_tip(tip=block)
        # It kept nothing, fetched the batch's member and froze it by votes, on its peers' chain.
        self.wait_until(lambda: self.batch_chain(BEHIND) == self.batch_chain(0), timeout=120)
        assert_equal(self.frozen(BEHIND)["carried"], behind_before[1])
        assert_equal(self.frozen(BEHIND)["batches"], behind_before[0] + 1)
        assert second in self.nodes[BEHIND].getrawmempool()

        self.log.info("The block of the first batch from a peer, compact or whole: the same carry")
        self.mine(self.nodes[0].getrawmempool())

        def compact(block):
            cmpct = HeaderAndShortIDs()
            cmpct.initialize_from_block(block)
            return msg_cmpctblock(cmpct.to_p2p())
        self.carry_from_peer(1, compact)
        self.carry_from_peer(2, msg_block)

    def carry_from_peer(self, receiver, message):
        """node 0 mines the block of the first of two batches cut off from every
        node, and a peer hands it to `receiver` first, as `message(block)`"""
        first, second = self.layers(2)
        before = self.counters(self.everyone())
        others = [i for i in self.everyone() if i != 0]
        self.disconnect_between([0], others)
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        assert_equal(self.nodes[0].getblock(block)["tx"][1:], [first])
        peer = self.nodes[receiver].add_p2p_connection(P2PInterface())
        peer.send_and_ping(message(FromHex(CBlock(), self.nodes[0].getblock(block, 0))))
        # No node had it but the cut-off miner, so this copy is the one it took.
        assert_equal(self.nodes[receiver].getbestblockhash(), block)
        self.wait_on_tip(others, tip=block)
        for i in others:
            batches, carried = before[i]
            assert_equal(self.frozen(i)["carried"], carried + 1)
            assert_equal(self.frozen(i)["batches"], batches)
            assert_equal([(b[0], b[1]) for b in self.batch_chain(i)], [(1, 1)])
            assert second in self.nodes[i].getrawmempool()
        assert_equal(len({tuple(self.batch_chain(i)) for i in others}), 1)
        self.nodes[receiver].disconnect_p2ps()
        # node 0 took its own block cut off, so it is off for it: it rejoins
        # and a block of the rest puts every node on one tip again.
        self.connect_mesh()
        self.wait_for_pollable([0], NODES - 1)
        self.mine(self.nodes[1].getrawmempool())


if __name__ == "__main__":
    SnowstormLayerCarryTest().main()
