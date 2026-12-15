#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A fresh node syncs from its seed when the seed is the only node.

The testnet's seed list names one public node by its host name, and that
name has no seeder records. A fresh node with no configured peers must sync
from that node even when it is the only one on the network: it knows no
other address and the seed has none to give. Here the seed is named
localhost:<port> with -overridednsseed, which takes the same path as
testnet.lotus.net. The seed itself, given its own name, reaches itself once
and does not dial the name again.
"""

import os
import socket
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

SEED, FRESH = 0, 1


def allow_autoconnect(node):
    conf = os.path.join(node.datadir, "lotusd.conf")
    with open(conf, encoding="utf8") as f:
        lines = [line for line in f if line.strip() != "connect=0"]
    with open(conf, "w", encoding="utf8") as f:
        f.writelines(lines)


class P2PSeedSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        port = p2p_port(SEED)
        self.seed_name = f"localhost:{port}"
        # The seed listens wherever localhost may resolve (it is bound to
        # 127.0.0.1 already), so that every connection to the name reaches it.
        seed_args = []
        try:
            with socket.socket(socket.AF_INET6) as s:
                s.bind(("::1", 0))
            seed_args.append(f"-bind=[::1]:{port}")
        except OSError:
            pass
        self.add_nodes(
            self.num_nodes,
            [seed_args, ["-dnsseed=1", f"-overridednsseed={self.seed_name}"]],
        )
        # The fresh node gets no -connect, -addnode or -seednode.
        allow_autoconnect(self.nodes[FRESH])
        self.start_nodes()

    def run_test(self):
        seed, fresh = self.nodes[SEED], self.nodes[FRESH]
        self.generate(seed, 10, sync_fun=self.no_op)

        self.log.info("The fresh node syncs from the seed with nothing else")
        self.wait_until(
            lambda: fresh.getbestblockhash() == seed.getbestblockhash(), timeout=60
        )
        assert_equal(fresh.getaddednodeinfo(), [])
        peers = fresh.getpeerinfo()
        assert_equal(len(peers), 1)
        assert_equal(peers[0]["addr"], self.seed_name)
        assert_equal(peers[0]["connection_type"], "outbound-full-relay")

        self.log.info("...and follows it")
        self.generate(seed, 1, sync_fun=self.no_op)
        self.wait_until(
            lambda: fresh.getbestblockhash() == seed.getbestblockhash(), timeout=60
        )

        self.log.info("The seed, given its own name, does not keep dialing itself")
        self.stop_node(FRESH)
        allow_autoconnect(seed)
        self.restart_node(
            SEED,
            extra_args=seed.extra_args
            + ["-dnsseed=1", f"-overridednsseed={self.seed_name}"],
        )
        self.wait_until(lambda: self.self_connections(seed) >= 1)
        time.sleep(5)
        assert_equal(self.self_connections(seed), 1)

    def self_connections(self, node):
        log = os.path.join(node.chain_path, "debug.log")
        with open(log, encoding="utf8") as f:
            return sum("connected to self" in line for line in f)


if __name__ == "__main__":
    P2PSeedSyncTest().main()
