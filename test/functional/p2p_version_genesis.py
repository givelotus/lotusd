#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the P2P VERSION handshake genesis-block identity check.

Peers must speak protocol version >= 70018 and include the active chain's
32-byte genesis block hash at the end of their VERSION message. Peers with a
mismatched genesis hash, a missing or truncated genesis hash, or an older
protocol version must be disconnected before VERACK is sent.
"""

from test_framework.messages import msg_version
from test_framework.p2p import (
    P2P_SERVICES,
    P2P_SUBVERSION,
    P2P_VERSION,
    P2P_VERSION_RELAY,
    P2PInterface,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class RawVersionMessage:
    """Arbitrary raw bytes wrapped as a P2P version message."""

    msgtype = b"version"

    def __init__(self, payload: bytes):
        self.payload = payload

    def serialize(self) -> bytes:
        return self.payload


class VersionRecorder(P2PInterface):
    """Records received VERSION messages."""

    def __init__(self):
        super().__init__()
        self.version_received = None

    def on_version(self, message):
        self.version_received = message
        super().on_version(message)


class PassiveOutboundPeer(P2PInterface):
    """Outbound target peer that sends a custom VERSION and records lifecycle."""

    def __init__(self, custom_version):
        super().__init__()
        self.custom_version = custom_version
        self.version_received = None
        self.ever_opened = False
        self.ever_closed = False

    def peer_connect_send_version(self, services):
        self.on_connection_send_msg = self.custom_version

    def on_open(self):
        self.ever_opened = True

    def on_close(self):
        self.ever_closed = True

    def on_version(self, message):
        self.version_received = message


class P2PVersionGenesisTest(BitcoinTestFramework):
    num_nodes = 1
    setup_clean_chain = True
    wallet_names = []

    def build_version(self, *, version=P2P_VERSION, genesis_hash=None):
        vt = msg_version()
        vt.nVersion = version
        vt.nServices = P2P_SERVICES
        vt.strSubVer = P2P_SUBVERSION
        vt.relay = P2P_VERSION_RELAY
        vt.addrTo.ip = "127.0.0.1"
        vt.addrTo.port = 0
        vt.addrFrom.ip = "0.0.0.0"
        vt.addrFrom.port = 0
        vt.genesis_hash = genesis_hash
        return vt

    def run_test(self):
        node = self.nodes[0]
        expected_genesis = int(node.getblockhash(0), 16)
        wrong_genesis = expected_genesis ^ 1

        assert_equal(node.getnetworkinfo()["protocolversion"], 70018)
        assert_equal(P2P_VERSION, 70018)

        self.log.info(
            "1a. Matching genesis hash completes inbound VERSION/VERACK normally"
        )
        good_peer = node.add_p2p_connection(VersionRecorder())
        assert good_peer.version_received is not None
        assert_equal(good_peer.version_received.nVersion, P2P_VERSION)
        assert_equal(good_peer.version_received.genesis_hash, expected_genesis)
        assert_equal(good_peer.message_count["verack"], 1)
        peers = node.getpeerinfo()
        assert_equal(len(peers), 1)
        assert_equal(peers[0]["version"], P2P_VERSION)
        node.disconnect_p2ps()
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "1b. Matching genesis hash completes outbound VERSION/VERACK normally"
        )
        good_outbound = node.add_outbound_p2p_connection(
            VersionRecorder(), p2p_idx=0, connection_type="outbound-full-relay"
        )
        assert good_outbound.version_received is not None
        assert_equal(good_outbound.version_received.nVersion, P2P_VERSION)
        assert_equal(good_outbound.version_received.genesis_hash, expected_genesis)
        assert_equal(good_outbound.message_count["verack"], 1)
        node.disconnect_p2ps()
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "2a. Inbound peer with mismatched genesis hash disconnects before VERSION/VERACK"
        )
        bad_inbound = node.add_p2p_connection(
            VersionRecorder(), send_version=False, wait_for_verack=False
        )
        with node.assert_debug_log(
            expected_msgs=["peer_genesis_mismatch"],
            unexpected_msgs=["send version message"],
        ):
            bad_inbound.send_without_ping(
                self.build_version(genesis_hash=wrong_genesis)
            )
            bad_inbound.wait_for_disconnect()
        assert_equal(bad_inbound.message_count["version"], 0)
        assert_equal(bad_inbound.message_count["verack"], 0)
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "2b. Outbound peer with mismatched genesis hash disconnects before VERACK"
        )
        bad_outbound = PassiveOutboundPeer(
            self.build_version(genesis_hash=wrong_genesis)
        )
        with node.assert_debug_log(expected_msgs=["peer_genesis_mismatch"]):
            bad_outbound.peer_accept_connection(
                connect_cb=lambda addr, port: node.addconnection(
                    f"{addr}:{port}", "outbound-full-relay"
                ),
                connect_id=2,
                net=self.chain,
                timeout_factor=node.timeout_factor,
                genesis_hash=wrong_genesis,
            )()
            bad_outbound.wait_until(
                lambda: bad_outbound.ever_opened and bad_outbound.ever_closed,
                check_connected=False,
            )
        assert_equal(bad_outbound.message_count["verack"], 0)
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "3a. Truncated VERSION (missing trailing 32-byte genesis hash) disconnects before VERACK"
        )
        missing_genesis_peer = node.add_p2p_connection(
            VersionRecorder(), send_version=False, wait_for_verack=False
        )
        with node.assert_debug_log(
            expected_msgs=["version message missing genesis block hash; disconnecting"],
            unexpected_msgs=["send version message"],
        ):
            missing_genesis_peer.send_without_ping(
                self.build_version(genesis_hash=None)
            )
            missing_genesis_peer.wait_for_disconnect()
        assert_equal(missing_genesis_peer.message_count["version"], 0)
        assert_equal(missing_genesis_peer.message_count["verack"], 0)
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "3b. Partially truncated VERSION (16-byte genesis hash) disconnects before VERACK"
        )
        partial_genesis_peer = node.add_p2p_connection(
            VersionRecorder(), send_version=False, wait_for_verack=False
        )
        full_payload = self.build_version(genesis_hash=expected_genesis).serialize()
        with node.assert_debug_log(
            expected_msgs=[
                "sent truncated or malformed version message; disconnecting"
            ],
            unexpected_msgs=["send version message"],
        ):
            partial_genesis_peer.send_without_ping(
                RawVersionMessage(full_payload[:-16])
            )
            partial_genesis_peer.wait_for_disconnect()
        assert_equal(partial_genesis_peer.message_count["version"], 0)
        assert_equal(partial_genesis_peer.message_count["verack"], 0)
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        self.log.info(
            "4. Old protocol version (70017) disconnects before VERACK even with matching genesis"
        )
        old_version_peer = node.add_p2p_connection(
            VersionRecorder(), send_version=False, wait_for_verack=False
        )
        with node.assert_debug_log(
            expected_msgs=["using obsolete version 70017; disconnecting"],
            unexpected_msgs=["send version message"],
        ):
            old_version_peer.send_without_ping(
                self.build_version(version=70017, genesis_hash=expected_genesis)
            )
            old_version_peer.wait_for_disconnect()
        assert_equal(old_version_peer.message_count["version"], 0)
        assert_equal(old_version_peer.message_count["verack"], 0)
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)


if __name__ == "__main__":
    P2PVersionGenesisTest().main()
