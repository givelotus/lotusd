#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Chronik's fee quote names the block it prices.

GET /status carries fee_rate: the rate for a transaction entering the next
block, the height of the tip it was computed on and that tip's block id
(raw digest bytes in protobuf, reversed in JSON text), all read from one tip.
One thread mines blocks while the test quotes in a loop; every quote must
name a block of the active chain at its height, and its rate must be the
rate the node gives for that block. The fields keep their numbers: the
block id is field 4, after the three that were there.
"""

import base64
import http.client
import json
import threading

from test_framework.authproxy import AuthServiceProxy
from test_framework.messages import lotus_v2_branch_leaf
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.v7tx import regtest_native_address

BLOCKS = 40


class ChronikFeeQuoteBlockTest(BitcoinTestFramework):
    requires = {"chronik"}

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7", "-chronik"]]

    def status(self, connection):
        connection.request("GET", "/status", headers={"Accept": "application/json"})
        response = connection.getresponse()
        body = response.read()
        return response.status, body

    def run_test(self):
        node = self.nodes[0]
        address = regtest_native_address(lotus_v2_branch_leaf(b"\x4e"))
        self.generatetoaddress(node, 10, address)
        node.syncwithvalidationinterfacequeue()

        chronik = node.get_chronik_client()
        connection = http.client.HTTPConnection(chronik.host, chronik.port, timeout=30)

        self.log.info("The quote's fields, in field order")
        status, body = self.status(connection)
        assert_equal(status, 200)
        fee_rate = json.loads(body)["fee_rate"]
        assert_equal(
            list(fee_rate), ["atoms_per_kcu", "height", "floor_atoms_per_kcu", "block_id"]
        )
        assert_equal(base64.b64decode(fee_rate["block_id"]).hex(), node.getbestblockhash())
        assert_equal(int(fee_rate["height"]), node.getblockcount())

        # What the node gives for each block while it is the tip. Only the
        # miner below adds blocks, so the tip right after each of its blocks
        # is that block.
        rates = {}

        def record():
            info = node.getfeerateinfo()
            tip = node.getbestblockhash()
            assert_equal(info["indexed_feerate_height"], node.getblockcount())
            rates[tip] = (info["indexed_feerate_height"], info["indexed_feerate_per_kcu"])

        record()
        miner_error = []
        done = threading.Event()

        def mine():
            # A connection of its own: the test's is used by this thread's
            # caller for the records.
            rpc = AuthServiceProxy(node.url, timeout=60)
            try:
                for _ in range(BLOCKS):
                    [block] = rpc.generatetoaddress(1, address)
                    info = rpc.getfeerateinfo()
                    assert_equal(rpc.getbestblockhash(), block)
                    rates[block] = (
                        info["indexed_feerate_height"],
                        info["indexed_feerate_per_kcu"],
                    )
            except Exception as e:  # noqa: BLE001
                miner_error.append(e)
            finally:
                done.set()

        self.log.info(f"Quote while {BLOCKS} blocks are mined")
        quotes = []
        busy = 0
        miner = threading.Thread(target=mine)
        miner.start()
        while not done.is_set() or len(quotes) < 2 * BLOCKS:
            status, body = self.status(connection)
            if status == 503:
                busy += 1
                continue
            assert_equal(status, 200)
            quotes.append(json.loads(body)["fee_rate"])
        miner.join()
        assert not miner_error, miner_error
        self.log.info(f"{len(quotes)} quotes, {busy} answered 503 while the index was busy")

        heights = set()
        for quote in quotes:
            block_id = base64.b64decode(quote["block_id"]).hex()
            height = int(quote["height"])
            # A block of the active chain, at the height the quote gives.
            assert_equal(node.getblockhash(height), block_id)
            assert block_id in rates, block_id
            assert_equal(rates[block_id], (height, int(quote["atoms_per_kcu"])))
            heights.add(height)
        assert len(heights) > 1, heights


if __name__ == "__main__":
    ChronikFeeQuoteBlockTest().main()
