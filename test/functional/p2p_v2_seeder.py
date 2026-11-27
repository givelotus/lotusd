#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Crawl an explicit regtest peer over the ordinary P2P port."""

import socket
import struct
import subprocess
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import p2p_port


class SeederTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        config = self.config["environment"]
        self.seeder = (
            Path(config["BUILDDIR"]) / "src" / ("lotus-seeder" + config["EXEEXT"])
        )
        if not self.seeder.is_file():
            raise SkipTest("lotus-seeder was not built")

    def run_test(self):
        # setup_network connects the fresh nodes over their WebSocket port.
        self.wait_until(lambda: self.nodes[0].getconnectioncount() > 0)
        self.generate(self.nodes[0], 1)
        genesis = self.nodes[0].getblockhash(0)
        endpoint = f"127.0.0.1:{p2p_port(0)}"
        home = Path(self.options.tmpdir) / "seeder"
        home.mkdir()
        host = "seed.example.test"
        dns_port = p2p_port(2)

        def crawled_genesis():
            dumps = list(home.glob(f"lotus-seeder-{genesis}-*.dump"))
            if not dumps:
                return False
            assert len(dumps) == 1
            for row in dumps[0].read_text().splitlines():
                fields = row.split()
                if len(fields) >= 3 and fields[0] == endpoint:
                    return int(fields[2]) > 0
            return False

        with (home / "seeder.log").open("wb") as log:
            process = subprocess.Popen(
                [
                    self.seeder,
                    "-regtest",
                    f"-seedpeer={endpoint}",
                    "-threads=1",
                    "-dumpinterval=1",
                    "-dnsthreads=1",
                    "-address=::1",
                    f"-port={dns_port}",
                    f"-host={host}",
                    "-ns=ns.example.test",
                    "-mbox=hostmaster.example.test",
                ],
                cwd=home,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:

                def crawler_ready():
                    assert process.poll() is None, (home / "seeder.log").read_text()
                    return crawled_genesis()

                self.wait_until(crawler_ready, timeout=45)
                self.check_dns(host, dns_port)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def check_dns(self, host, port):
        # Loopback is deliberately ineligible for public A and AAAA answers.
        labels = b"".join(
            bytes([len(label)]) + label.encode() for label in host.split(".")
        )
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
            dns.settimeout(5)
            dns.connect(("::1", port))
            for record_type in (1, 28):
                query_id = record_type
                dns.send(
                    struct.pack("!6H", query_id, 0, 1, 0, 0, 0)
                    + labels
                    + b"\x00"
                    + struct.pack("!2H", record_type, 1)
                )
                reply_id, flags, questions, answers, *_ = struct.unpack(
                    "!6H", dns.recv(4096)[:12]
                )
                assert reply_id == query_id
                assert flags & 0x840F == 0x8400  # Response, authoritative, NOERROR
                assert questions == 1
                assert answers == 0


if __name__ == "__main__":
    SeederTest().main()
