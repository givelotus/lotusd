#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The metrics the testnet validation needs, at /metrics, against the RPC
fields they copy:

- netsize claims (getnetworksizeinfo, getpeerinfo bytes per message);
- Snowstorm on two nodes that poll each other (getsnowstorminfo);
- how blocks announced by sealed headers are rebuilt: from a frozen
  overlay, from a mempool scan with Snowstorm off, and not at all
  (fallback to a compact block and its missing transactions).

Counters that keep moving (Snowstorm rounds) are checked between two RPC
reads: a scrape is cached for a second, so the test waits until one falls
between them. Nothing sleeps: every wait is on a stated condition.
"""

import random

from test_framework import netsize
from test_framework.address import ADDRESS_ECREG_UNSPENDABLE
from test_framework.messages import NODE_NETWORK_SIZE, msg_netsize
from test_framework.metrics import m, scrape
from test_framework.p2p import P2P_SERVICES, P2PInterface
from test_framework.snowstorm import SnowstormMesh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

ARGS = ["-metrics", "-highbandwidthtx=1", "-testdisablehighbandwidthshorttx=0"]
KINDS = ("poll", "match", "reply", "diff", "abstain", "other")
REBUILT = (
    "frozen_newest",
    "frozen_older",
    "avalanche_epoch",
    "announced",
    "mempool",
    "empty",
)


def close(a, b):
    """Equal but for the RPC's 16 printed digits (it returns a Decimal)"""
    a, b = float(a), float(b)
    return abs(a - b) <= 1e-9 * max(1.0, abs(b))


class SnowstormMetricsTest(SnowstormMesh, BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [ARGS, ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_snowstorm()

    def setup_network(self):
        self.setup_nodes()
        # Each node has the other as an outbound peer, so both poll: a pair
        # with one outbound link has no estimate that covers it.
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 0)

    def wait_scrape(self, node, check):
        """Scrape until check(scrape) holds; return that scrape"""
        found = {}

        def ok():
            s = scrape(node)
            found["s"] = s
            return check(s)

        self.wait_until(ok)
        return found["s"]

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 110)
        self.test_netsize()
        self.test_snowstorm()
        self.test_rebuild_frozen()
        self.test_rebuild_snowstorm_off()

    def netsize_fields(self, s):
        return {
            "sent": s.value(m("netsize_claims_sent_total")),
            "unverified": s.value(m("netsize_claims_received_total"), check="unverified"),
            "verified": s.value(m("netsize_claims_received_total"), check="verified"),
            "bad_proof": s.value(m("netsize_claims_received_total"), check="bad_proof"),
            "received": s.total(m("netsize_claims_received_total")),
            "minimum_changes": s.value(m("netsize_minimum_changes_total")),
            "peers_inbound": s.value(m("netsize_peers"), direction="inbound"),
            "peers_outbound": s.value(m("netsize_peers"), direction="outbound"),
            "sources": s.value(m("netsize_sources")),
        }

    def wait_netsize_agrees(self, node):
        """The metrics equal getnetworksizeinfo's fields; that scrape"""
        keys = (
            "sent", "unverified", "verified", "bad_proof", "received",
            "minimum_changes", "peers_inbound", "peers_outbound", "sources",
        )

        def agrees(s):
            info = node.getnetworksizeinfo()
            got = self.netsize_fields(s)
            return all(got[k] == info[k] for k in keys) and abs(
                s.value(m("netsize_verify_seconds_total")) - info["verify_ns"] / 1e9
            ) < 1e-6

        return self.wait_scrape(node, agrees)

    def test_netsize(self):
        node, other = self.nodes
        self.log.info("netsize: the metrics are getnetworksizeinfo's counters")
        s = self.wait_netsize_agrees(node)
        assert_greater_than(s.value(m("netsize_claims_sent_total")), 0)
        assert_greater_than(s.value(m("netsize_minimum_changes_total")), 0)
        # One connection each way between the two nodes
        assert_equal(s.value(m("netsize_peers"), direction="inbound"), 1)
        assert_equal(s.value(m("netsize_peers"), direction="outbound"), 1)

        self.log.info("netsize: messages and bytes per type, as getpeerinfo")
        # The other node never had a third peer, so getpeerinfo has them all.
        def bytes_agree(s):
            peers = other.getpeerinfo()
            sent = sum(p["bytessent_per_msg"].get("netsize", 0) for p in peers)
            recv = sum(p["bytesrecv_per_msg"].get("netsize", 0) for p in peers)
            info = other.getnetworksizeinfo()
            return (
                sent > 0
                and s.value(m("p2p_sent_bytes_total"), type="netsize") == sent
                and s.value(m("p2p_received_bytes_total"), type="netsize") == recv
                and s.value(m("p2p_sent_messages_total"), type="netsize") == info["sent"]
                and s.value(m("p2p_received_messages_total"), type="netsize")
                == info["received"]
            )

        self.wait_scrape(other, bytes_agree)

        self.log.info("netsize: claims by what checking them took")
        before = node.getnetworksizeinfo()
        peer = node.add_p2p_connection(
            P2PInterface(), services=P2P_SERVICES | NODE_NETWORK_SIZE
        )
        self.wait_until(lambda: node.getnetworksizeinfo()["peers_inbound"] == 2)
        # A block outside the window: dropped unchecked
        peer.send_and_ping(msg_netsize(netsize.make_claim(12345, random.randbytes(32))))
        # A good claim that improves the block with the largest minimum
        info = node.getnetworksizeinfo()
        target = max(
            (b for b in info["blocks"] if "min_id" in b),
            key=lambda b: int(b["min_id"], 16),
        )
        block = bytes.fromhex(target["hash"])[::-1]
        limit = int(target["min_id"], 16)
        while True:
            sk = random.randrange(1, netsize.N)
            if netsize.gamma_id(sk, block) < limit:
                break
        peer.send_and_ping(msg_netsize(netsize.make_claim(sk, block)))
        # The same claim again: no longer an improvement, dropped unchecked
        peer.send_and_ping(msg_netsize(netsize.make_claim(sk, block)))
        after = node.getnetworksizeinfo()
        delta = {k: after[k] - before[k]
                 for k in ("unverified", "verified", "bad_proof", "received")}
        # The other node passes the improvement on over its second
        # connection to this one: another unverified copy, maybe more.
        assert_equal(delta["verified"], 1)
        assert_equal(delta["bad_proof"], 0)
        assert delta["unverified"] >= 2, delta
        assert_equal(delta["received"], delta["unverified"] + delta["verified"])
        assert_greater_than(after["minimum_changes"], before["minimum_changes"])
        # The peer has delivered a checked claim: a source
        assert_greater_than(after["sources"], before["sources"])
        self.wait_netsize_agrees(node)

        self.log.info("netsize: a claim from a peer without the service is not counted")
        stranger = node.add_p2p_connection(P2PInterface())
        before = node.getnetworksizeinfo()
        stranger.send_and_ping(msg_netsize(netsize.make_claim(sk, block)))
        after = node.getnetworksizeinfo()
        for k in ("received", "unverified", "verified", "bad_proof"):
            assert_equal(after[k], before[k])
        stranger.peer_disconnect()
        stranger.wait_for_disconnect()
        self.wait_netsize_agrees(node)

        self.log.info("netsize: a bad proof is counted and punished")
        misbehavior = scrape(node).value(m("p2p_misbehavior_total"), reason="netsize")
        info = node.getnetworksizeinfo()
        target = max(
            (b for b in info["blocks"] if "min_id" in b),
            key=lambda b: int(b["min_id"], 16),
        )
        block = bytes.fromhex(target["hash"])[::-1]
        limit = int(target["min_id"], 16)
        while True:
            sk = random.randrange(1, netsize.N)
            if netsize.gamma_id(sk, block) < limit:
                break
        claim = netsize.make_claim(sk, block)
        s_int = int.from_bytes(claim["s"], "big")
        claim["s"] = ((s_int + 1) % netsize.N or 1).to_bytes(32, "big")
        with node.assert_debug_log(["Misbehaving", "netsize"]):
            peer.send_without_ping(msg_netsize(claim))
            peer.wait_for_disconnect()
        assert_equal(node.getnetworksizeinfo()["bad_proof"], info["bad_proof"] + 1)
        self.wait_until(lambda: node.getnetworksizeinfo()["peers_inbound"] == 1)
        s = self.wait_netsize_agrees(node)
        assert_equal(
            s.value(m("p2p_misbehavior_total"), reason="netsize"), misbehavior + 1
        )

    def snowstorm_check(self, node, s, info, later):
        """s's Snowstorm counters lie between getsnowstorminfo info and later"""
        def between(value, a, b):
            return a <= value <= b

        def rounds(i, result):
            return sum(r[result] for r in i["core"]["rounds"])

        checks = [
            (s.value(m("snowstorm_tips_total"), state="on"),
             info["host"]["tips_on"], later["host"]["tips_on"]),
            (s.total(m("snowstorm_tips_total")),
             info["host"]["tips"], later["host"]["tips"]),
            (s.value(m("snowstorm_tips_total"), state="refused"),
             info["host"]["tips_refused"], later["host"]["tips_refused"]),
            # The RPC prints the estimate to 16 digits
            (s.value(m("snowstorm_network_size_at_tip")),
             float(min(info["host"]["network_size_at_tip"],
                       later["host"]["network_size_at_tip"])) - 1e-9,
             float(max(info["host"]["network_size_at_tip"],
                       later["host"]["network_size_at_tip"])) + 1e-9),
            (s.value(m("snowstorm_tip_polled_peers_count")),
             info["host"]["tips"], later["host"]["tips"]),
            (s.value(m("snowstorm_frozen_batches_total")),
             info["frozen"]["batches"], later["frozen"]["batches"]),
            (s.value(m("snowstorm_frozen_transactions_total")),
             info["frozen"]["bodies"], later["frozen"]["bodies"]),
            (s.total(m("snowstorm_freeze_rounds_count")),
             info["frozen"]["batches"], later["frozen"]["batches"]),
            (s.value(m("snowstorm_run_resets_total")),
             info["core"]["run_resets_polled_change"],
             later["core"]["run_resets_polled_change"]),
            (s.value(m("snowstorm_contested_bounds_total")),
             info["core"]["contested_bounds_reached"],
             later["core"]["contested_bounds_reached"]),
            (s.value(m("snowstorm_prefix_isolated_rounds_total")),
             info["core"]["prefix_isolated_rounds"],
             later["core"]["prefix_isolated_rounds"]),
        ]
        for outcome in ("started", "completed", "aborted", "short_of_reporters"):
            checks.append((
                s.value(m("snowstorm_repairs_total"), outcome=outcome),
                info["core"][f"repairs_{outcome}"],
                later["core"][f"repairs_{outcome}"],
            ))
        for result in ("succeeded", "failed_silent", "failed_abstained", "failed_other"):
            checks.append((
                s.total(m("snowstorm_rounds_total"), result=result),
                rounds(info, result), rounds(later, result),
            ))
        for direction in ("sent", "received"):
            for kind in KINDS:
                for metric, field in (("frames_total", "frames"), ("bytes_total", "bytes")):
                    checks.append((
                        s.value(m(f"snowstorm_{metric}"), direction=direction, kind=kind),
                        info["diag"][direction][kind][field],
                        later["diag"][direction][kind][field],
                    ))
        return all(between(*c) for c in checks)

    def wait_snowstorm_agrees(self, node):
        found = {}

        def ok():
            info = node.getsnowstorminfo()
            s = scrape(node)
            later = node.getsnowstorminfo()
            found["s"] = s
            return self.snowstorm_check(node, s, info, later)

        self.wait_until(ok)
        return found["s"]

    def wait_frozen_everywhere(self):
        """Every node has frozen its whole mempool"""
        def frozen(node):
            info = node.getsnowstorminfo()
            return (
                info["snowstorm_on"]
                and node.getmempoolinfo()["size"] <= info["frozen"]["overlay_size"]
            )

        self.wait_until(lambda: all(frozen(n) for n in self.nodes))

    def test_snowstorm(self):
        self.log.info("Snowstorm: each node polls its one outbound peer")
        # Below the sample size a node is on for a tip only once the
        # network-size estimate covers its peers and itself.
        self.turn_snowstorm_on(count=1)
        for node in self.nodes:
            # The scrape copies the owner's last pass, a second's cache at most
            # behind the RPC: wait for one that agrees with it.
            s = self.wait_scrape(
                node,
                lambda s: s.value(m("snowstorm_polled_peers")) == 1
                and s.value(m("snowstorm_rounds_may_open")) == 1
                and close(
                    s.value(m("snowstorm_network_size_at_tip")),
                    node.getsnowstorminfo()["host"]["network_size_at_tip"],
                ),
            )
            assert node.getsnowstorminfo()["host"]["rounds_may_open"]
            assert_greater_than(s.value(m("snowstorm_network_size_at_tip")), 0)
            assert_equal(s.value(m("snowstorm_pollable_peers")), 1)
            assert_greater_than(s.value(m("snowstorm_tips_total"), state="on"), 0)
            # Initial download and the tips before the peers came had no peer
            assert_greater_than(s.value(m("snowstorm_tips_total"), state="no_peer"), 0)
            # Every series of the labelled families is there
            assert_equal(len(s.series(m("snowstorm_rounds_total"))), 36)
            assert_equal(len(s.series(m("snowstorm_frames_total"))), 12)

        self.log.info("Snowstorm: a transaction freezes on both nodes")
        before = [n.getsnowstorminfo()["frozen"]["batches"] for n in self.nodes]
        self.wallet.send_self_transfer(from_node=self.nodes[0])
        self.sync_mempools()
        self.wait_frozen_everywhere()
        for i, node in enumerate(self.nodes):
            info = node.getsnowstorminfo()
            assert_greater_than(info["frozen"]["batches"], before[i])
            s = self.wait_snowstorm_agrees(node)
            # One polled peer: the freezes and the rounds are at n = 1
            assert_greater_than(s.value(m("snowstorm_freeze_rounds_count"), polled="1"), 0)
            assert_greater_than(s.value(m("snowstorm_freeze_seconds_count"), polled="1"), 0)
            assert_greater_than(
                s.value(m("snowstorm_rounds_total"), polled="1", result="succeeded"), 0
            )
            assert_equal(s.total(m("snowstorm_rounds_total"), polled="37+"), 0)
            # It polled and was polled
            assert_greater_than(
                s.value(m("snowstorm_frames_total"), direction="sent", kind="poll"), 0
            )
            assert_greater_than(
                s.value(m("snowstorm_frames_total"), direction="received", kind="poll"), 0
            )
            # Tips: one sample per tip reset, as host.tips
            assert_equal(
                s.value(m("snowstorm_tip_polled_peers_count")),
                s.total(m("snowstorm_tips_total")),
            )

    def scrape_at_tip(self, node):
        """A scrape rendered after the node connected its tip: a sealed header
        is counted before its block connects, so every block so far is in it.
        (A block's relay time is recorded later, from the validation queue,
        so a relay of an earlier block may still land after this.)"""
        node.syncwithvalidationinterfacequeue()
        return self.wait_scrape(
            node, lambda s: s.value(m("chain_tip_height")) == node.getblockcount()
        )

    def rebuilds(self, s):
        return {
            src: s.total(m("block_rebuilds_total"), source=src)
            for src in REBUILT + ("fallback", "not_requested")
        }

    def wait_rebuilds(self, node, before, expect):
        """Rebuild counts moved by expect from the scrape before; and the
        rebuilt sources sum to the sealed-header outcome"""
        base = self.rebuilds(before)
        rebuilt = before.value(m("sealed_headers_total"), outcome="rebuilt")

        def moved(s):
            now = self.rebuilds(s)
            return all(
                now[k] - base[k] == expect.get(k, 0) for k in now
            ) and s.value(m("sealed_headers_total"), outcome="rebuilt") - rebuilt == sum(
                expect.get(k, 0) for k in REBUILT
            )

        return self.wait_scrape(node, moved)

    def wait_connected_timed(self, node, before, source, count=1):
        """The relay of count or more blocks of source was timed and sized
        (more: an earlier block's relay can be recorded after `before`)"""
        def timed(s):
            return all(
                s.value(m(name), source=source)
                - before.value(m(name), source=source) >= count
                for name in (
                    "block_relay_seconds_count",
                    "block_relay_received_bytes_count",
                )
            )

        return self.wait_scrape(node, timed)

    def test_rebuild_frozen(self):
        miner, receiver = self.nodes
        self.log.info("Rebuild: a block of frozen transactions, from the newest overlay")
        # The estimate is sampled per tip: be on for this one
        self.mine_until_on()
        self.wallet.send_self_transfer(from_node=miner)
        self.sync_mempools()
        self.wait_frozen_everywhere()
        before = self.scrape_at_tip(receiver)
        before_layers = before.value(m("block_rebuild_layers_back_count"))
        self.generate(miner, 1)
        s = self.wait_rebuilds(receiver, before, {"frozen_newest": 1})
        assert_equal(
            s.value(m("block_rebuilds_total"), source="frozen_newest", parent_frozen="true")
            - before.value(
                m("block_rebuilds_total"), source="frozen_newest", parent_frozen="true"
            ),
            1,
        )
        assert_equal(s.value(m("block_rebuild_layers_back_count")) - before_layers, 1)
        s = self.wait_connected_timed(receiver, before, "frozen_newest")
        # Nothing but the sealed header was received for it
        assert_greater_than(
            s.value(m("block_relay_received_bytes_sum"), source="frozen_newest"),
            before.value(m("block_relay_received_bytes_sum"), source="frozen_newest"),
        )
        assert_greater_than(
            s.value(m("block_relay_block_bytes_total"), source="frozen_newest"),
            before.value(m("block_relay_block_bytes_total"), source="frozen_newest"),
        )

        self.log.info("Rebuild: a block found before anything froze on its parent")
        before = self.scrape_at_tip(receiver)
        self.generate(miner, 1)
        s = self.wait_rebuilds(receiver, before, {"empty": 1})
        assert_equal(
            s.value(m("block_rebuilds_total"), source="empty", parent_frozen="false")
            - before.value(m("block_rebuilds_total"), source="empty", parent_frozen="false"),
            1,
        )

    def test_rebuild_snowstorm_off(self):
        miner, receiver = self.nodes
        self.log.info("Restart with Snowstorm off")
        for i in range(self.num_nodes):
            self.restart_node(i, extra_args=ARGS + ["-snowstorm=0"])
        # One connection: each block's sealed header arrives once
        self.connect_nodes(0, 1)
        s = scrape(receiver)
        # No host: zeros
        assert_equal(s.value(m("snowstorm_pollable_peers")), 0)
        assert_equal(s.total(m("snowstorm_rounds_total")), 0)

        self.log.info("Rebuild: Snowstorm off, from a scan of the mempool")
        self.wallet.send_self_transfer(from_node=miner)
        self.sync_mempools()
        before = self.scrape_at_tip(receiver)
        self.generate(miner, 1)

        def scanned(s):
            now = self.rebuilds(s)
            base = self.rebuilds(before)
            return sum(now[k] - base[k] for k in REBUILT) == 1

        s = self.wait_scrape(receiver, scanned)
        source = [
            k for k in REBUILT if self.rebuilds(s)[k] - self.rebuilds(before)[k] == 1
        ][0]
        self.log.info(f"Rebuilt from: {source}")
        assert_equal(source, "mempool")
        assert_equal(
            s.value(m("block_rebuilds_total"), source=source, parent_frozen="false")
            - before.value(m("block_rebuilds_total"), source=source, parent_frozen="false"),
            1,
        )
        self.wait_rebuilds(receiver, before, {source: 1})
        self.wait_connected_timed(receiver, before, source)

        self.log.info("Fallback: a transaction the receiver never saw")
        tx = self.wallet.create_self_transfer()
        before = self.scrape_at_tip(receiver)
        before_bytes = {
            t: sum(p["bytesrecv_per_msg"].get(t, 0) for p in receiver.getpeerinfo())
            for t in ("sealedheader", "cmpctblock", "blocktxn", "block")
        }
        self.generateblock(
            miner, output=ADDRESS_ECREG_UNSPENDABLE, transactions=[tx["hex"]]
        )
        self.wait_rebuilds(receiver, before, {"fallback": 1})
        s = self.wait_connected_timed(receiver, before, "fallback")
        s = self.wait_scrape(
            receiver,
            lambda s: s.value(
                m("block_rebuild_fallback_fetches_total"), fetched="missing_transactions"
            )
            - before.value(
                m("block_rebuild_fallback_fetches_total"), fetched="missing_transactions"
            )
            == 1,
        )
        assert_equal(
            s.total(m("block_rebuild_fallback_fetches_total"))
            - before.total(m("block_rebuild_fallback_fetches_total")),
            1,
        )
        # One transaction was missing
        assert_equal(
            s.value(m("block_rebuild_missing_transactions_count"))
            - before.value(m("block_rebuild_missing_transactions_count")),
            1,
        )
        assert_equal(
            s.value(m("block_rebuild_missing_transactions_sum"))
            - before.value(m("block_rebuild_missing_transactions_sum")),
            1,
        )
        # The payloads counted, without framing, are within what getpeerinfo
        # counted (with framing) for the four message types
        after_bytes = {
            t: sum(p["bytesrecv_per_msg"].get(t, 0) for p in receiver.getpeerinfo())
            for t in before_bytes
        }
        relay = s.value(m("block_relay_received_bytes_sum"), source="fallback") - before.value(
            m("block_relay_received_bytes_sum"), source="fallback"
        )
        framed = sum(after_bytes[t] - before_bytes[t] for t in before_bytes)
        assert_greater_than(relay, 0)
        assert relay <= framed, (relay, framed)
        assert_greater_than(after_bytes["blocktxn"], before_bytes["blocktxn"])


if __name__ == "__main__":
    SnowstormMetricsTest().main()
