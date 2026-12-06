#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Structured P2P handshake events preserve types, text format, and logips privacy."""

import json

from test_framework.messages import msg_feefilter
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class P2PHandshakeLoggingTest(BitcoinTestFramework):
    num_nodes = 2
    setup_clean_chain = True
    topology = "none"
    wallet_names = []
    extra_args = [
        ["-logformat=json", "-debug=net", "-debug=netdebug", "-logips=0"],
        ["-logformat=json", "-debug=net", "-logips=0"],
    ]

    def run_test(self):
        expected = []
        for logips in (False, True):
            if logips:
                self.start_nodes(
                    [
                        [
                            "-logformat=json",
                            "-debug=net",
                            "-debug=netdebug",
                            "-logips=1",
                        ],
                        ["-logformat=json", "-debug=net", "-logips=0"],
                    ]
                )
            self.connect_nodes(0, 1)
            peers = [p for p in self.nodes[0].getpeerinfo() if not p["inbound"]]
            assert_equal(len(peers), 1)
            expected.append(peers[0])
            if logips:
                p2p = self.nodes[0].add_p2p_connection(P2PInterface())
                p2p.send_and_ping(msg_feefilter(150))
            self.stop_nodes()

        by_event = {}
        for line in self.nodes[0].debug_log_path.read_text().splitlines():
            if line.strip():
                row = json.loads(line)
                by_event.setdefault(row.get("event"), []).append(row)

        # Verify peer_version_sent for both logips=0 and logips=1 outbound peers
        sent_rows = [
            r
            for r in by_event["peer_version_sent"]
            if r["peer_id"] in {p["id"] for p in expected}
        ]
        # At least one outbound peer_version_sent per run (peer_id=0 in each run)
        assert len(sent_rows) >= 2
        for row, peer, logips in zip(sent_rows[:2], expected, (False, True), strict=True):
            for field in ("version", "height", "peer_id"):
                assert type(row[field]) is int
            assert type(row["tx_relay"]) is bool
            assert_equal(row["tx_relay"], True)
            assert_equal(row["peer_id"], peer["id"])
            assert "fields_truncated" not in row
            if logips:
                assert type(row["addr"]) is str
                assert_equal(
                    row["message"],
                    f"send version message: version {row['version']}, "
                    f"blocks={row['height']}, them={row['addr']}, "
                    f"txrelay=true, peer={row['peer_id']}",
                )
            else:
                assert "addr" not in row
                assert "them=" not in row["message"]
                assert_equal(
                    row["message"],
                    f"send version message: version {row['version']}, "
                    f"blocks={row['height']}, txrelay=true, peer={row['peer_id']}",
                )

        # Verify peer_version_received for both logips=0 and logips=1 outbound peers
        recv_rows = [
            r
            for r in by_event["peer_version_received"]
            if r["peer_id"] in {p["id"] for p in expected}
        ]
        assert len(recv_rows) >= 2
        for row, peer, logips in zip(recv_rows[:2], expected, (False, True), strict=True):
            for field in ("version", "height", "peer_id"):
                assert type(row[field]) is int
            assert type(row["tx_relay"]) is bool
            assert_equal(row["tx_relay"], True)
            assert_equal(row["version"], peer["version"])
            assert_equal(row["height"], peer["startingheight"])
            assert_equal(row["peer_id"], peer["id"])
            assert_equal(row["user_agent"], peer["subver"])
            assert type(row["addr"]) is str
            assert type(row["local_addr"]) is str
            suffix = f", peeraddr={peer['addr']}" if logips else ""
            assert_equal(row["peer_address_suffix"], suffix)
            assert_equal(
                row["message"],
                f"receive version message: [{row['addr']}] {peer['subver']}: "
                f"version {peer['version']}, blocks={peer['startingheight']}, "
                f"us={row['local_addr']}, txrelay=true, peer={peer['id']}{suffix}",
            )
            assert "fields_truncated" not in row

        # Verify peer_message_received
        msg_rows = by_event["peer_message_received"]
        msg_types = {r["msg_type"] for r in msg_rows}
        assert "version" in msg_types
        assert "verack" in msg_types
        for row in msg_rows[:5]:
            assert type(row["msg_type"]) is str
            assert type(row["bytes"]) is int
            assert type(row["peer_id"]) is int
            assert_equal(
                row["message"],
                f"received: {row['msg_type']} ({row['bytes']} bytes) "
                f"peer={row['peer_id']}",
            )

        # Verify peer_fee_filter_received
        ff_rows = by_event["peer_fee_filter_received"]
        assert len(ff_rows) >= 1
        assert type(ff_rows[-1]["fee_rate"]) is str
        assert type(ff_rows[-1]["peer_id"]) is int


if __name__ == "__main__":
    P2PHandshakeLoggingTest().main()
