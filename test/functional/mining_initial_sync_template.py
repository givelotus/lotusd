#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A test chain hands out block templates during initial sync.

A fresh node whose only block is a genesis block older than -maxtipage is in
initial sync, and stays so until a block is mined: on a new testnet with one
miner nobody else can end it. One rule decides whether a template may be
handed out then, and every way of asking for one follows it: on a test chain
(testnet, regtest) yes, elsewhere not until initial sync is over. The test
asks getblocktemplate, getrawunsolvedblock, the pool's getminingjob and the
pool's GET /pool/jobs on a regtest node in initial sync, and mines block 1
from the template.
"""

import base64
import http.client
import json
import urllib.parse

from mining_pool_native_payouts import native_identity
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MiningInitialSyncTemplateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
                f"-pooladdress={native_identity(1)[0]}",
            ]
        ]

    def pool_job_over_http(self):
        url = urllib.parse.urlparse(self.nodes[0].url)
        auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
        connection.request(
            "GET", "/pool/jobs?worker=http", None, {"Authorization": f"Basic {auth}"}
        )
        reply = connection.getresponse()
        answer = reply.status, reply.read()
        connection.close()
        return answer

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getblockchaininfo()["initialblockdownload"], True)

        self.log.info("getblocktemplate hands out block 1 during initial sync")
        template = node.getblocktemplate()
        assert_equal(template["height"], 1)
        assert_equal(template["previousblockhash"], node.getbestblockhash())

        self.log.info("getrawunsolvedblock does too")
        address = native_identity(2)[0]
        unsolved = node.getrawunsolvedblock(address)
        # The block's wire header names the genesis block in digest order; RPC reverses it.
        assert_equal(
            bytes.fromhex(unsolved["blockhex"][:64])[::-1].hex(),
            node.getbestblockhash(),
        )

        self.log.info("The pool gives a job by RPC and over HTTP")
        job = node.getminingjob("rpc")
        assert_equal(job["height"], 1)
        status, body = self.pool_job_over_http()
        assert_equal(status, 200)
        assert_equal(json.loads(body)["height"], 1)

        self.log.info("Block 1 mined from that state ends initial sync")
        self.generatetoaddress(node, 1, address)
        assert_equal(node.getblockchaininfo()["initialblockdownload"], False)


if __name__ == "__main__":
    MiningInitialSyncTemplateTest().main()
