#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Every hash is shown and accepted as its bytes in digest order.

The hashes here are derived from raw serialized bytes, not from the test
framework's hash helpers: a block id from the raw header with the BLAKE3
primitive alone, a transaction in the inherited format with hashlib, and a
version 7 transaction's two ids from its raw bytes. Each lookup must take
that hex and answer with it. The byte-reversed form, which the node printed
before, must be refused and never looked up. Chain work and proof-of-work
targets are numbers and stay written as numbers.
"""

import hashlib
import http.client
import json
import urllib.parse

from test_framework.messages import (
    CTransaction,
    FromHex,
    V2_REGTEST_CHAIN_ID,
    blake3_single_chunk,
    lotus_v2_branch_leaf,
    lotus_v2_compute_tx_identities,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address
from test_framework.wallet import MiniWallet


def tagged(tag: str, payload: bytes) -> bytes:
    return blake3_single_chunk(tag.encode("ascii") + b"\x00" + payload)


def block_id(raw_header: bytes) -> bytes:
    """The block id of a serialized header, from its bytes alone."""
    assert_equal(len(raw_header), 134)
    body = tagged("Lotus/header/body", V2_REGTEST_CHAIN_ID + raw_header[50:])
    work = tagged("Lotus/header/work", raw_header[32:50] + body)
    return tagged("Lotus/blockid", raw_header[:32] + work)


def compact_target(raw_header: bytes) -> int:
    bits = int.from_bytes(raw_header[32:36], "little")
    return (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))


def block_work(raw_header: bytes) -> int:
    return (1 << 256) // (compact_target(raw_header) + 1)


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def reverse(digest: bytes) -> str:
    """The form printed before: the same bytes, last first."""
    rev = digest[::-1].hex()
    # A palindrome would prove nothing.
    assert rev != digest.hex()
    return rev


class HashOrderTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-rest", "-txindex", "-gbtwithoutpeers=1"]]

    def rest(self, path: str, status: int = 200):
        url = urllib.parse.urlparse(self.nodes[0].url)
        conn = http.client.HTTPConnection(url.hostname, url.port)
        conn.request("GET", f"/rest{path}")
        resp = conn.getresponse()
        body = resp.read().decode()
        assert_equal(resp.status, status)
        return json.loads(body) if status == 200 else body

    def mine(self):
        """One block with a version 7 coinbase, paid to a native address."""
        address = regtest_native_address(lotus_v2_branch_leaf(b"\x4e"))
        return self.generatetoaddress(self.nodes[0], 1, address)

    def check_blocks(self):
        node = self.nodes[0]
        genesis_raw = bytes.fromhex(node.getblockheader(node.getblockhash(0), False))
        genesis = block_id(genesis_raw)
        assert_equal(node.getblockhash(0), genesis.hex())

        height = node.getblockcount()
        tip_hex = node.getbestblockhash()
        raw = bytes.fromhex(node.getblockheader(tip_hex, False))
        tip = block_id(raw)
        assert_equal(tip_hex, tip.hex())
        assert_equal(node.getblockhash(height), tip.hex())
        assert_equal(node.getblockheader(tip.hex())["height"], height)

        # The chain's work, summed from each header's own bits.
        work = 0
        for h in range(height + 1):
            header = bytes.fromhex(node.getblockheader(node.getblockhash(h), False))
            work += block_work(header)

        header = node.getblockheader(tip.hex())
        block = node.getblock(tip.hex(), 2)
        for result in (header, block):
            assert_equal(result["hash"], tip.hex())
            assert_equal(result["previousblockhash"], raw[:32].hex())
            assert_equal(result["merkleroot"], raw[70:102].hex())
            assert_equal(result["stateroot"], raw[102:134].hex())
            # Numbers, most significant digit first.
            assert_equal(result["chainwork"], f"{work:064x}")
            assert_equal(int(result["bits"], 16), int.from_bytes(raw[32:36], "little"))
        assert_equal(node.getblockchaininfo()["chainwork"], f"{work:064x}")
        assert_equal(node.getblockchaininfo()["bestblockhash"], tip.hex())
        # The raw block starts with the same header bytes.
        assert_equal(bytes.fromhex(node.getblock(tip.hex(), 0))[:134], raw)

        # The next block's target is a number: the template writes it most
        # significant digit first, and its bits decode to the same number.
        template = node.getblocktemplate()
        assert_equal(template["previousblockhash"], tip.hex())
        template_bits = int(template["bits"], 16)
        target = (template_bits & 0xFFFFFF) << (8 * ((template_bits >> 24) - 3))
        assert_equal(template["target"], f"{target:064x}")

        # REST takes and gives the same form.
        assert_equal(self.rest(f"/blockhashbyheight/{height}.json")["blockhash"], tip.hex())
        assert_equal(self.rest(f"/block/{tip.hex()}.json")["hash"], tip.hex())
        assert_equal(self.rest(f"/block/notxdetails/{tip.hex()}.json")["hash"], tip.hex())
        [rest_header] = self.rest(f"/headers/1/{tip.hex()}.json")
        assert_equal(rest_header["hash"], tip.hex())
        assert_equal(rest_header["chainwork"], f"{work:064x}")
        assert_equal(self.rest("/chaininfo.json")["bestblockhash"], tip.hex())

        # The reversed form names no block.
        old = reverse(tip)
        for lookup in (node.getblock, node.getblockheader):
            assert_raises_rpc_error(-5, "Block not found", lookup, old)
        assert_raises_rpc_error(-5, "Block not found", node.getblockstats, old)
        assert "not found" in self.rest(f"/block/{old}.json", status=404)
        # Headers from an unknown block: an empty list.
        assert_equal(self.rest(f"/headers/1/{old}.json"), [])
        return tip

    def check_coinbase(self, tip: bytes):
        """A version 7 transaction: two ids, both in digest order."""
        node = self.nodes[0]
        [coinbase] = [tx for tx in node.getblock(tip.hex(), 2)["tx"]][:1]
        tx = FromHex(CTransaction(), coinbase["hex"])
        assert_equal(tx.nVersion, 7)
        txid, txhash = lotus_v2_compute_tx_identities(tx)
        assert txid != txhash
        decoded = node.decoderawtransaction(coinbase["hex"])
        for result in (coinbase, decoded):
            assert_equal(result["txid"], txid.hex())
            assert_equal(result["hash"], txhash.hex())
        assert_equal(node.getblock(tip.hex())["tx"][0], txid.hex())
        assert_equal(node.getrawtransaction(txid.hex(), False, tip.hex()), coinbase["hex"])
        assert_equal(node.getrawtransaction(txid.hex()), coinbase["hex"])
        assert_raises_rpc_error(
            -5,
            "No such transaction found in the provided block",
            node.getrawtransaction,
            reverse(txid),
            False,
            tip.hex(),
        )

    def check_transaction(self):
        """A transaction in the inherited format, named by SHA256d of its
        bytes."""
        node = self.nodes[0]
        wallet = MiniWallet(node)
        sent = wallet.send_self_transfer(from_node=node)
        raw = bytes.fromhex(sent["hex"])
        txid = sha256d(raw)
        old = reverse(txid)

        # In the mempool.
        assert_equal(node.getrawmempool(), [txid.hex()])
        assert_equal(node.getmempoolentry(txid.hex())["size"], len(raw))
        assert_equal(node.getrawtransaction(txid.hex()), raw.hex())
        assert_equal(node.getrawtransaction(txid.hex(), True)["txid"], txid.hex())
        assert_equal(node.decoderawtransaction(raw.hex())["txid"], txid.hex())
        assert node.gettxout(txid.hex(), 0, True) is not None
        assert_equal(self.rest(f"/tx/{txid.hex()}.json")["txid"], txid.hex())
        assert txid.hex() in self.rest("/mempool/contents.json")
        # The input names the coin it spends by the bytes on the wire.
        spent = raw[5:37]
        assert_equal(node.getrawtransaction(txid.hex(), True)["vin"][0]["txid"], spent.hex())

        assert_raises_rpc_error(
            -5, "Transaction not in mempool", node.getmempoolentry, old
        )
        assert_raises_rpc_error(
            -5,
            "No such mempool or blockchain transaction",
            node.getrawtransaction,
            old,
        )
        assert_equal(node.gettxout(old, 0, True), None)
        assert "not found" in self.rest(f"/tx/{old}.json", status=404)

        # In a block.
        [mined] = self.mine()
        tip = block_id(bytes.fromhex(node.getblockheader(mined, False)))
        assert_equal(mined, tip.hex())
        assert txid.hex() in node.getblock(tip.hex())["tx"]
        assert_equal(node.getrawtransaction(txid.hex(), False, tip.hex()), raw.hex())
        assert_equal(
            node.getrawtransaction(txid.hex(), True)["blockhash"], tip.hex()
        )
        assert_equal(node.gettxout(txid.hex(), 0)["bestblock"], tip.hex())
        assert_equal(node.gettxout(old, 0), None)
        proof = node.gettxoutproof([txid.hex()], tip.hex())
        assert_equal(node.verifytxoutproof(proof), [txid.hex()])
        assert_raises_rpc_error(
            -5, "Block not found", node.gettxoutproof, [txid.hex()], reverse(tip)
        )

        # A hash argument is 32 bytes of hex, nothing shorter or longer.
        assert_raises_rpc_error(
            -8, "must be of length 64", node.getblock, tip.hex()[:-2]
        )
        assert_raises_rpc_error(
            -8, "must be hexadecimal string", node.getblock, "zz" + tip.hex()[2:]
        )

    def run_test(self):
        # The cached chain's coinbases are in the inherited format; blocks
        # mined from here on get a version 7 coinbase.
        self.restart_node(0, extra_args=self.extra_args[0] + ["-coinbaseversion=7"])
        self.mine()
        tip = self.check_blocks()
        self.check_coinbase(tip)
        self.check_transaction()
        self.check_blocks()


if __name__ == "__main__":
    HashOrderTest().main()
