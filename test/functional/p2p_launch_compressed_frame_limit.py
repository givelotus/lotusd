#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A small compressed frame cannot make a node decode a block's worth of bytes.

A compressed WebSocket frame of a few kilobytes can declare tens of megabytes
of content. The node reads the first decoded bytes, which name the message
type, and decodes the rest only if the type may be that large. A peer whose
frame declares 30 MB of a message type limited to 2 MiB is disconnected
without the node making room for it, while a frame within the limit is
decoded and another peer is unaffected.
"""

import struct
import subprocess

import zstandard

from test_framework.p2p import NetworkThread, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.ws_transport import (
    OP_BINARY,
    P2P_ZSTD_DICT_VERSION,
    RSV2,
    p2p_zstd_dict,
)

# Few enough that writing them to a connection the node has already closed
# is not reported by the event loop.
FRAMES = 4


def rss_mb(pid):
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])
    return int(out.decode()) / 1024


class LaunchCompressedFrameLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            ["-testdisablehighbandwidthshorttx=0", "-coinbaseversion=7", "-gbtwithoutpeers=1"]
        ]

    def frame(self, name, plain_bytes):
        body = b"\x00" + bytes([len(name)]) + name + bytes(plain_bytes)
        zdict = zstandard.ZstdCompressionDict(
            p2p_zstd_dict(), dict_type=zstandard.DICT_TYPE_RAWCONTENT
        )
        params = zstandard.ZstdCompressionParameters.from_level(
            3, window_log=20, write_content_size=True
        )
        compressed = zstandard.ZstdCompressor(
            dict_data=zdict, compression_params=params
        ).compress(body)
        wire = b"\x01" + struct.pack("<I", P2P_ZSTD_DICT_VERSION) + compressed
        assert len(wire) < 20_000
        return wire

    def send(self, peer, wire, count=1):
        def write():
            for _ in range(count):
                peer._transport.write(peer.ws._frame(OP_BINARY, wire, rsv=RSV2))

        NetworkThread.network_event_loop.call_soon_threadsafe(write)

    def run_test(self):
        node = self.nodes[0]
        bystander = node.add_p2p_connection(P2PInterface())
        pid = node.process.pid

        self.log.info("A frame within the limit of its type is decoded")
        peer = node.add_p2p_connection(P2PInterface())
        assert peer.ws is not None and peer.ws.v2 is not None
        self.send(peer, self.frame(b"audittype", 1_000_000))
        peer.sync_with_ping()

        for name in (b"sealedheader", b"inv", b"audittype"):
            self.log.info(f"30 MB declared as {name.decode()} disconnects the sender")
            before = rss_mb(pid)
            self.send(peer, self.frame(name, 30_000_000), FRAMES)
            peer.wait_for_disconnect()
            bystander.sync_with_ping()
            grown = rss_mb(pid) - before
            # Decoding them would have taken 30 MB each.
            assert grown < 30, f"node grew by {grown:.0f} MB"
            peer = node.add_p2p_connection(P2PInterface())


if __name__ == "__main__":
    LaunchCompressedFrameLimitTest().main()
