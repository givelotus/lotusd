#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A node with no configured peers finds the network from its seed list.

A seed given as an address the address book cannot keep, as the loopback
address here with -overridednsseed, is connected to only to fetch addresses.
A fresh node learns another node's address from it by address gossip, and
connects to that node on its own. (A seed given as a name with no seeder
records, as testnet.lotus.net, or as a routable address, is instead dialed as
an outbound peer: p2p_seed_sync.py.) Restarted with the seed gone and no seed
configured, it reaches that node again from the addresses it saved.

- node0 (S): the seed.
- node2 (A): no -connect, -addnode or -seednode; only the seed. It starts
  first, while the seed knows nobody: the seed's answer to its getaddr is
  empty (a getaddr answer is at most 23% of the addresses a node knows), and
  the connection stays open, as an address fetch does until it is given more
  than one address or five minutes pass.
- node1 (C): a node with a public WebSocket listener and -externaldomain, so
  it advertises a dialable address. It connects to S, announces itself to S,
  and S relays the announcement to A.

A's address fetch ends five minutes after it connects (ten address broadcast
intervals), and nothing reseeds A after that. The relay must reach A inside
that window: a node sends queued addresses to a peer at exponentially
distributed intervals of 30 seconds on average, so everything before the relay
is kept out of the window. C is started before A connects, and only connects
to S once A holds its address fetch. Such an interval has no upper limit, and
the address waits for two of them, one in C and one in S, so any fixed wait
fails now and then. The clocks of C and S therefore run 20 times as fast
meanwhile, and A's does not.
"""

import os
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

SEED, OTHER, FRESH = 0, 1, 2
PUBLIC_PORT_INDEX = 41


def allow_autoconnect(node):
    conf = os.path.join(node.datadir, "lotusd.conf")
    with open(conf, encoding="utf8") as f:
        lines = [line for line in f if line.strip() != "connect=0"]
    with open(conf, "w", encoding="utf8") as f:
        f.writelines(lines)


class P2PSeedFirstPeerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        public = p2p_port(PUBLIC_PORT_INDEX)
        self.other_addr = f"localhost:{public}"
        self.add_nodes(
            self.num_nodes,
            [
                [],
                [
                    f"-publicbind=127.0.0.1:{public}",
                    f"-externaldomain={self.other_addr}",
                ],
                ["-dnsseed=1", f"-overridednsseed=127.0.0.1:{p2p_port(SEED)}"],
            ],
        )
        self.start_node(SEED)
        # Out of initial block download, so the nodes advertise themselves.
        self.generate(self.nodes[SEED], 1, sync_fun=self.no_op)

    def other_peers(self, node):
        return [
            p
            for p in node.getpeerinfo()
            if p["addr"] == self.other_addr and not p["inbound"]
        ]

    def knows_other(self, node):
        return any(
            a["network"] == "wss" and f"{a['address']}:{a['port']}" == self.other_addr
            for a in node.getnodeaddresses(0)
        )

    def run_clocks_fast(self, nodes):
        now = time.time()
        for node in nodes:
            node.setmocktime(int(now + 19 * (now - self.fast_since)))

    def run_test(self):
        seed, other, fresh = self.nodes[SEED], self.nodes[OTHER], self.nodes[FRESH]

        # Started before the fresh node's address fetch opens, so a slow start
        # does not use up the five minutes the fetch stays open. It has no
        # peers until it is told to connect.
        self.start_node(OTHER)

        self.log.info("A fresh node with only the seed connects to the seed")
        allow_autoconnect(fresh)
        with fresh.assert_debug_log(
            expected_msgs=[
                f"Loading addresses from DNS seed 127.0.0.1:{p2p_port(SEED)}"
            ]
        ):
            self.start_node(FRESH)
            self.wait_until(
                lambda: (
                    [p["connection_type"] for p in fresh.getpeerinfo()]
                    == ["addr-fetch"]
                )
            )
        assert_equal(fresh.getnodeaddresses(0), [])

        self.log.info("Another node joins the seed and announces itself to it")
        # C dials the seed. (Had the seed dialled C, C's announcement would
        # arrive while the seed's getaddr to C is outstanding, and a node does
        # not relay what may be a getaddr answer.)
        self.connect_nodes(OTHER, SEED)
        self.sync_blocks([seed, other])
        self.fast_since = time.time()

        def announced():
            self.run_clocks_fast([seed, other])
            return self.knows_other(seed)

        self.wait_until(announced, timeout=120)

        self.log.info("The seed relays the address to the fresh node")

        def relayed():
            self.run_clocks_fast([seed, other])
            if self.knows_other(fresh):
                return True
            # Once the fetch has ended the address cannot arrive: fail now
            # rather than at the timeout.
            assert fresh.getpeerinfo(), (
                "the address fetch ended before the seed relayed the address"
            )
            return False

        self.wait_until(relayed, timeout=300)
        other.setmocktime(0)

        self.log.info("...which connects to the other node on its own")
        self.wait_until(lambda: len(self.other_peers(fresh)) == 1, timeout=120)
        peer = self.other_peers(fresh)[0]
        assert peer["connection_type"] in (
            "outbound-full-relay",
            "block-relay-only",
        ), peer["connection_type"]
        assert_equal(peer["network"], "wss")
        self.wait_until(
            lambda: fresh.getbestblockhash() == seed.getbestblockhash(), timeout=120
        )

        self.log.info(
            "Restarted with the seed stopped and no seed set, it reaches the node again"
        )
        self.stop_node(SEED)
        self.restart_node(FRESH, extra_args=["-dnsseed=0"])
        self.wait_until(lambda: len(self.other_peers(fresh)) == 1, timeout=120)
        assert all(
            not p["addr"].endswith(f":{p2p_port(SEED)}") for p in fresh.getpeerinfo()
        )


if __name__ == "__main__":
    P2PSeedFirstPeerTest().main()
