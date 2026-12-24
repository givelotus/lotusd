#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A pool worker's message goes in the coinbase of a block found on its job.

The message travels as the `message` query parameter of /pool/jobs (or the
third argument of getminingjob). It is pushed into the coinbase data after the
job's tag. A message of at most 1,024 bytes always goes in (in a coinbase full
of payouts the job pays a few workers fewer, who are paid by later blocks); a
longer one is left out and the job is handed out anyway.
"""

import base64
import http.client
import json
import threading
import time
import urllib.parse

from test_framework.messages import CBlockHeader, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.xpiaddr import encode

POOL_MAX_MESSAGE_BYTES = 1024


def solve(node, job, worker):
    header = FromHex(CBlockHeader(), job["header_hex"])
    target = int(job["network_target"], 16)
    for local_nonce in range(1, 100_000):
        header.nNonce = (job["nonce_prefix"] << 40) | local_nonce
        if header.hash_int <= target:
            result = node.submitminingshare(job["job_id"], worker, header.nNonce)
            assert result["accepted"] and result["block_found"], result
            return result["block_hash"]
    raise AssertionError("No network solution found")


def pushes(data):
    """The data pushes of a coinbase's data."""
    out, i = [], 0
    while i < len(data):
        op = data[i]
        i += 1
        if op <= 0x4B:
            n = op
        elif op == 0x4C:
            n, i = data[i], i + 1
        elif op == 0x4D:
            n, i = int.from_bytes(data[i:i + 2], "little"), i + 2
        elif 0x51 <= op <= 0x60:
            # A small height is OP_1..OP_16.
            out.append(bytes([op - 0x50]))
            continue
        else:
            raise AssertionError(f"unexpected opcode {op:#x}")
        out.append(data[i:i + n])
        i += n
    return out


class MiningPoolMessageTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.supports_cli = False
        self.worker_a = encode("rxpi", bytes([1]) * 32, 1)
        self.worker_b = encode("rxpi", bytes([2]) * 32, 1)
        self.extra_args = [[f"-pooladdress={self.worker_a}", "-gbtwithoutpeers=1"]]

    def jobs(self, node, query):
        url = urllib.parse.urlparse(node.url)
        auth = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
        conn.request("GET", "/pool/jobs?" + query, None,
                     {"Authorization": f"Basic {auth}", "Connection": "close"})
        reply = conn.getresponse()
        payload = reply.read()
        conn.close()
        assert_equal(reply.status, 200)
        return json.loads(payload)

    def let_time_pass(self):
        """A minute on, so the real time target never holds a found block."""
        self.mocktime += 60
        self.nodes[0].setmocktime(self.mocktime)

    def coinbase_data(self, node, block_hash):
        coinbase = node.getblock(block_hash, 2)["tx"][0]
        return bytes.fromhex(coinbase["vin"][0]["coinbase"])

    def run_test(self):
        node = self.nodes[0]
        self.mocktime = int(time.time())
        node.setmocktime(self.mocktime)
        self.generate(node, 1)

        self.log.info("A job without a message is as before")
        self.let_time_pass()
        plain = node.getminingjob(self.worker_a)
        assert "message_included" not in plain
        assert "message_max_bytes" not in plain
        plain_block = solve(node, plain, self.worker_a)
        plain_pushes = pushes(self.coinbase_data(node, plain_block))

        self.log.info("A message sent to /pool/jobs is in the block found on the job")
        self.let_time_pass()
        text = "Let there be light. café 🌱"
        job = self.jobs(node, urllib.parse.urlencode(
            {"worker": self.worker_a, "message": text}))
        assert job["message_included"]
        assert_equal(job["message_max_bytes"], POOL_MAX_MESSAGE_BYTES)
        block = solve(node, job, self.worker_a)
        data_pushes = pushes(self.coinbase_data(node, block))
        assert_equal(data_pushes[-1], text.encode())
        assert_equal(len(data_pushes), len(plain_pushes) + 1)

        self.log.info("Bytes that are not text are written as they are")
        self.let_time_pass()
        raw = bytes([0, 0xFF, 1, 0xC0, 0x80])
        job = self.jobs(node, "worker=" + self.worker_a + "&message=" +
                        urllib.parse.quote_from_bytes(raw))
        assert job["message_included"]
        assert_equal(pushes(self.coinbase_data(node, solve(node, job, self.worker_a)))[-1], raw)

        self.log.info("Two workers' messages stay with their own jobs")
        self.let_time_pass()
        job_a = node.getminingjob(self.worker_a, False, "from A")
        job_b = node.getminingjob(self.worker_b, False, "from B")
        assert job_a["header_hex"] != job_b["header_hex"]
        block_b = solve(node, job_b, self.worker_b)
        assert_equal(pushes(self.coinbase_data(node, block_b))[-1], b"from B")

        self.log.info("Payouts are the same with or without a message")
        self.let_time_pass()
        without = node.getminingjob(self.worker_a)
        with_message = node.getminingjob(self.worker_a, False, "payouts stay")
        assert_equal(with_message["coinbase_outputs"], without["coinbase_outputs"])
        assert_equal(with_message["worker_reward_sats"], without["worker_reward_sats"])

        self.log.info("A message longer than 1,024 bytes is left out; the job is still handed out")
        too_long = node.getminingjob(self.worker_a, False, "x" * (POOL_MAX_MESSAGE_BYTES + 1))
        assert not too_long["message_included"]
        assert_equal(too_long["message_max_bytes"], POOL_MAX_MESSAGE_BYTES)
        # Its coinbase is the size of one without a message.
        assert_equal(len(too_long["coinbase_tx_hex"]), len(without["coinbase_tx_hex"]))
        longest = node.getminingjob(self.worker_a, False, "y" * POOL_MAX_MESSAGE_BYTES)
        assert longest["message_included"]
        block = solve(node, longest, self.worker_a)
        assert_equal(pushes(self.coinbase_data(node, block))[-1], b"y" * POOL_MAX_MESSAGE_BYTES)

        self.log.info("1,024 bytes, every one percent-encoded, fit in a request to /pool/jobs")
        self.let_time_pass()
        raw = bytes(range(256)) * (POOL_MAX_MESSAGE_BYTES // 256)
        encoded = "".join(f"%{b:02X}" for b in raw)
        assert_equal(len(encoded), 3 * POOL_MAX_MESSAGE_BYTES)
        query = "worker=" + self.worker_a + "." + "r" * 32 + "&longpoll=1&since_tip=" + "0" * 64
        job = self.jobs(node, query + "&message=" + encoded)
        assert job["message_included"]
        block = solve(node, job, self.worker_a + "." + "r" * 32)
        assert_equal(pushes(self.coinbase_data(node, block))[-1], raw)

        self.log.info("A long poll with a message gets a job on the new tip that carries it")
        self.let_time_pass()
        tip = node.getbestblockhash()
        replies = []
        waiter = threading.Thread(target=lambda: replies.append(self.jobs(
            node, urllib.parse.urlencode({
                "worker": self.worker_a, "longpoll": 1, "since_tip": tip,
                "timeout_ms": 15000, "message": "after the wait"}))))
        waiter.start()
        time.sleep(1)
        assert_equal(replies, [])
        new_tip = self.generate(node, 1)[0]
        waiter.join(timeout=30)
        job = replies[0]
        assert_equal(job["prev_block_hash"], new_tip)
        assert job["message_included"]
        self.let_time_pass()
        block = solve(node, job, self.worker_a)
        assert_equal(pushes(self.coinbase_data(node, block))[-1], b"after the wait")


if __name__ == "__main__":
    MiningPoolMessageTest().main()
