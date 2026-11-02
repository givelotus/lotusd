#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Below 7 eligible peers a node takes no part in rounds and relays normally.

Rounds need at least 8 nodes, each with 7 peers. A node tells its peers whether it
has enough of its own, and doesn't sample one that doesn't, as it wouldn't answer.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

COMMON_ARGS = ["-snowstorm=1", "-snowstormidlepollms=100", "-debug=0"]
FLOOR = 7
# Nodes 0-6 stay in a full mesh, one short of what rounds need. Node 7 completes it.
SEVEN = tuple(range(FLOOR))
EIGHTH = FLOOR
EIGHT = SEVEN + (EIGHTH,)
# Node 8 cuts so rarely that what it admits stays unadvertised for the whole test.
SLOW_CUT = 8


class SnowstormFewPeersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 9
        self.setup_clean_chain = True
        self.extra_args = [COMMON_ARGS] * self.num_nodes
        self.extra_args[SLOW_CUT] = COMMON_ARGS + ["-snowstormmincutms=3600000"]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()

    def info(self, node):
        return node.getsnowstorminfo()

    def link(self, pairs):
        for a, b in pairs:
            self.connect_nodes(a, b)

    def unlink(self, pairs):
        for a, b in pairs:
            self.disconnect_nodes(a, b)

    def wait_for_peers(self, expected):
        self.wait_until(lambda: all(
            self.info(self.nodes[i])["host"]["peers"] == count
            for i, count in expected.items()), timeout=60)

    def wait_for_rounds(self, indices, in_rounds):
        """Peers tell each other in their own time, so this can't be read at once"""
        self.wait_until(lambda: all(
            self.info(self.nodes[i])["host"]["in_rounds"] == in_rounds
            and self.info(self.nodes[i])["host"]["exclusive_relay"] == in_rounds
            for i in indices), timeout=60)

    def fetched(self, indices):
        """Bodies these nodes got through Snowstorm, not ordinary relay"""
        return [self.info(self.nodes[i])["fetches"]["admitted"] for i in indices]

    def frozen(self, i):
        return self.info(self.nodes[i])["frozen"]["overlay_size"]

    def holds(self, indices, txid):
        return all(txid in self.nodes[i].getrawmempool() for i in indices)

    def send(self, from_node=0):
        """An independent transaction, as a chain doesn't always freeze on every node"""
        return self.wallet.send_self_transfer(
            from_node=self.nodes[from_node],
            utxo_to_spend=self.wallet.get_utxo(confirmed_only=True))["txid"]

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.log.info("Bring every node to one tip, then leave seven in a mesh")
        everyone = [(0, i) for i in range(1, self.num_nodes)]
        self.link(everyone)
        self.generate(self.wallet, 120)
        self.sync_blocks()
        self.unlink(everyone)
        self.seven = [(a, b) for a in SEVEN for b in SEVEN if a < b]
        self.eighth = [(EIGHTH, i) for i in SEVEN]
        self.link(self.seven)
        self.wait_for_peers({i: FLOOR - 1 for i in SEVEN})

        self.test_six_peers_is_below_the_floor()
        self.test_seven_peers_reaches_the_floor()
        self.test_dropping_from_seven_to_six_mid_epoch()
        self.test_coming_back_on_the_same_tip()
        self.test_one_lost_link_stops_a_bare_mesh()
        self.test_unspread_transactions_when_peers_leave()
        self.test_leaf_behind_a_reconciling_node()
        self.test_peer_in_download_is_not_counted()

    def test_six_peers_is_below_the_floor(self):
        self.log.info("At six peers a transaction moves by ordinary relay")
        self.wait_for_rounds(SEVEN, False)
        txid = self.send()
        self.wait_until(lambda: self.holds(SEVEN, txid), timeout=60)
        assert_equal(self.fetched(SEVEN), [0] * FLOOR)
        for i in SEVEN:
            assert_equal(self.frozen(i), 0)
            assert_equal(self.info(self.nodes[i])["host"]["takes_part_in_rounds"], False)

    def test_seven_peers_reaches_the_floor(self):
        self.log.info("A seventh peer turns rounds on and ordinary relay off")
        self.link(self.eighth)
        self.wait_for_peers({i: FLOOR for i in EIGHT})
        self.wait_for_rounds(EIGHT, True)
        # What the ordinary path carried reconciles too, so wait for it first.
        self.wait_until(lambda: all(
            self.nodes[i].getmempoolinfo()["size"] == 1 and self.frozen(i) == 1
            for i in EIGHT), timeout=60)
        before = self.fetched(EIGHT)
        txid = self.send()
        self.wait_until(lambda: self.holds(EIGHT, txid) and all(
            self.frozen(i) == 2 for i in EIGHT), timeout=60)
        # Every node but the source got it as a fetched body.
        assert_equal([a - b for a, b in zip(self.fetched(EIGHT), before)],
                     [0] + [1] * FLOOR)

    def test_dropping_from_seven_to_six_mid_epoch(self):
        self.log.info("Falling from seven peers to six, with no new tip, stops rounds")
        tip = self.nodes[0].getbestblockhash()
        # This one is still spreading when the peer goes, or may be.
        in_flight = self.send()
        self.unlink(self.eighth)
        self.wait_for_peers({**{i: FLOOR - 1 for i in SEVEN}, EIGHTH: 0})
        self.wait_for_rounds(EIGHT, False)
        for i in SEVEN:
            assert_equal(self.info(self.nodes[i])["host"]["takes_part_in_rounds"], False)
        self.log.info("Whatever hadn't spread moves by ordinary relay, as does anything new")
        self.wait_until(lambda: self.holds(SEVEN, in_flight), timeout=60)
        before = self.fetched(SEVEN)
        frozen_before = [self.frozen(i) for i in SEVEN]
        txid = self.send()
        self.wait_until(lambda: self.holds(SEVEN, txid), timeout=60)
        assert_equal(self.fetched(SEVEN), before)
        # Nothing freezes without rounds, and what froze stays frozen.
        assert_equal([self.frozen(i) for i in SEVEN], frozen_before)
        assert_equal(self.nodes[0].getbestblockhash(), tip)
        self.dropped = [in_flight, txid]

    def test_coming_back_on_the_same_tip(self):
        self.log.info("Coming back to seven on the same tip starts rounds again")
        tip = self.nodes[0].getbestblockhash()
        self.link(self.eighth)
        self.wait_for_peers({i: FLOOR for i in EIGHT})
        self.wait_for_rounds(EIGHT, True)
        # The eighth node missed what moved by ordinary relay, and rounds bring it.
        self.wait_until(lambda: self.holds((EIGHTH,), self.dropped[-1]), timeout=60)
        size = self.nodes[0].getmempoolinfo()["size"]
        self.wait_until(lambda: all(
            self.frozen(i) == size for i in EIGHT), timeout=60)
        assert_equal(len({self.info(self.nodes[i])["frozen"]["overlay_root"]
                          for i in EIGHT}), 1)
        assert_equal(self.nodes[0].getbestblockhash(), tip)

    def test_one_lost_link_stops_a_bare_mesh(self):
        self.log.info("In a mesh of exactly eight, one lost link stops rounds for all")
        lost = (0, EIGHTH)
        self.unlink([lost])
        others = SEVEN[1:]
        self.wait_for_peers({**{i: FLOOR for i in others}, 0: FLOOR - 1, EIGHTH: FLOOR - 1})
        self.wait_for_rounds(EIGHT, False)
        # The others have their seven, but two of them won't answer.
        for i in others:
            assert_equal(self.info(self.nodes[i])["host"]["takes_part_in_rounds"], True)
        for i in lost:
            assert_equal(self.info(self.nodes[i])["host"]["takes_part_in_rounds"], False)
        before = self.fetched(EIGHT)
        txid = self.send(from_node=1)
        self.wait_until(lambda: self.holds(EIGHT, txid), timeout=60)
        assert_equal(self.fetched(EIGHT), before)
        self.log.info("Getting the link back starts them again")
        self.link([lost])
        self.wait_for_rounds(EIGHT, True)
        size = self.nodes[0].getmempoolinfo()["size"]
        self.wait_until(lambda: all(
            self.frozen(i) == size for i in EIGHT), timeout=60)

    def settle_on_new_tip(self, linked):
        tip = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        self.sync_blocks([self.nodes[i] for i in linked])
        for i in range(self.num_nodes):
            if i not in linked:
                # A node with a link may have it already.
                assert self.nodes[i].submitblock(self.nodes[0].getblock(tip, 0)) in (
                    None, "duplicate")
        self.wait_until(lambda: all(
            self.info(n)["tip"] == tip for n in self.nodes), timeout=60)

    def test_unspread_transactions_when_peers_leave(self):
        self.log.info("What rounds hadn't spread is announced on losing the floor")
        self.unlink(self.eighth)
        self.settle_on_new_tip(SEVEN)
        slow = SLOW_CUT
        spokes = [(slow, i) for i in SEVEN]
        self.link(spokes)
        self.wait_for_peers({slow: FLOOR})
        self.wait_for_rounds(SEVEN + (slow,), True)
        txid = self.send(from_node=slow)
        time.sleep(3)
        self.log.info("Bodies on the slow node after 3s: %s",
                      self.info(self.nodes[slow])["bodies"])
        assert not self.holds(SEVEN, txid)
        self.unlink(spokes[:1])
        self.wait_for_peers({slow: FLOOR - 1})
        self.wait_for_rounds((slow,), False)
        self.wait_until(lambda: self.holds(SEVEN[1:], txid), timeout=60)
        self.unlink(spokes[1:])
        self.wait_for_peers({i: FLOOR - 1 for i in SEVEN})

    def test_leaf_behind_a_reconciling_node(self):
        self.log.info("A node in rounds announces to a peer with too few peers of its own")
        self.link(self.eighth)
        self.settle_on_new_tip(EIGHT)
        self.wait_for_peers({i: FLOOR for i in EIGHT})
        self.wait_for_rounds(EIGHT, True)
        # The mesh freezes something before the leaf joins. The leaf takes no part in
        # its rounds, so only an ordinary announcement can reach it.
        first = self.send()
        self.wait_until(lambda: self.holds(EIGHT, first) and all(
            self.frozen(i) >= 1 for i in EIGHT), timeout=60)
        leaf = SLOW_CUT
        self.link([(leaf, EIGHTH)])
        self.wait_for_peers({**{i: FLOOR for i in SEVEN}, EIGHTH: FLOOR + 1, leaf: 1})
        self.wait_for_rounds(EIGHT, True)
        self.wait_for_rounds((leaf,), False)
        # Each side's ssstate crosses after the host has counted its peers.
        time.sleep(1)
        before = self.fetched((leaf,))
        txid = self.send()
        self.wait_until(lambda: self.holds(EIGHT + (leaf,), txid), timeout=60)
        assert_equal(self.fetched((leaf,)), before)
        self.unlink([(leaf, EIGHTH)] + self.eighth)
        self.wait_for_peers({**{i: FLOOR - 1 for i in SEVEN}, EIGHTH: 0, leaf: 0})

    def test_peer_in_download_is_not_counted(self):
        self.log.info("A peer in initial block download isn't one of the seven")
        self.settle_on_new_tip(SEVEN)
        # Time runs ahead of the tip, so this node starts out believing it's behind.
        behind = EIGHTH
        self.restart_node(behind, COMMON_ARGS + [
            "-maxtipage=1000", f"-mocktime={int(time.time()) + 100000}"])
        assert self.nodes[behind].getblockchaininfo()["initialblockdownload"]
        self.link(self.eighth)
        self.wait_until(lambda: all(
            p["bytesrecv_per_msg"].get("ssstate", 0) > 0
            for p in self.nodes[behind].getpeerinfo()), timeout=60)
        self.wait_for_peers({**{i: FLOOR - 1 for i in SEVEN}, behind: 0})
        self.wait_for_rounds(SEVEN, False)
        txid = self.send()
        self.wait_until(lambda: self.holds(SEVEN, txid), timeout=60)

        self.log.info("It joins once it has left the download")
        self.nodes[behind].setmocktime(0)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_blocks([self.nodes[i] for i in EIGHT])
        assert not self.nodes[behind].getblockchaininfo()["initialblockdownload"]
        self.wait_for_peers({i: FLOOR for i in EIGHT})
        self.wait_for_rounds(EIGHT, True)
        txid = self.send()
        self.wait_until(lambda: all(
            txid in self.nodes[i].getrawmempool() and self.frozen(i) >= 1
            for i in EIGHT), timeout=60)


if __name__ == '__main__':
    SnowstormFewPeersTest().main()
