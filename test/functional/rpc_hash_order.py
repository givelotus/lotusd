#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Every standalone hash is shown and accepted in byte-reversed hex in text.

The hashes here are derived from raw serialized bytes, not from the test
framework's hash helpers: a block id from the raw header with the BLAKE3
primitive alone, a transaction in the inherited format with hashlib, and a
version 7 transaction's two ids from its raw bytes. Each text lookup must
take the byte-reversed hex and answer with it, while raw serialized bytes
(raw blocks, raw transactions, script hex) keep digest order. The digest-order
hex form must not match. Chain work and proof-of-work targets stay numbers
written most significant digit first, so a block hash and its target read the
same way.
"""

import hashlib
import http.client
import json
import struct
import urllib.parse

from test_framework.messages import (
    CTransaction,
    FromHex,
    V2_REGTEST_CHAIN_ID,
    blake3_single_chunk,
    lotus_v2_branch_leaf,
    lotus_v2_compute_tx_identities,
    ser_compact_size,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import (
    V2_OP_TRUE,
    regtest_native_address,
)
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


def rev_hex(digest: bytes) -> str:
    """Text form: the digest bytes reversed, then hex-encoded."""
    out = digest[::-1].hex()
    # A palindrome would prove nothing.
    assert out != digest.hex()
    return out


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
        address = regtest_native_address(lotus_v2_branch_leaf(V2_OP_TRUE))
        return self.generatetoaddress(self.nodes[0], 1, address)

    def check_blocks(self):
        node = self.nodes[0]
        genesis_raw = bytes.fromhex(node.getblockheader(node.getblockhash(0), False))
        genesis = block_id(genesis_raw)
        assert_equal(node.getblockhash(0), rev_hex(genesis))

        height = node.getblockcount()
        tip_hex = node.getbestblockhash()
        raw = bytes.fromhex(node.getblockheader(tip_hex, False))
        tip = block_id(raw)
        tip_rev = rev_hex(tip)
        assert_equal(tip_hex, tip_rev)
        assert_equal(node.getblockhash(height), tip_rev)
        assert_equal(node.getblockheader(tip_rev)["height"], height)

        # The chain's work, summed from each header's own bits.
        work = 0
        for h in range(height + 1):
            header = bytes.fromhex(node.getblockheader(node.getblockhash(h), False))
            work += block_work(header)

        header = node.getblockheader(tip_rev)
        block = node.getblock(tip_rev, 2)
        for result in (header, block):
            assert_equal(result["hash"], tip_rev)
            assert_equal(result["previousblockhash"], raw[:32][::-1].hex())
            assert_equal(result["merkleroot"], raw[70:102][::-1].hex())
            assert_equal(result["stateroot"], raw[102:134][::-1].hex())
            # Numbers, most significant digit first.
            assert_equal(result["chainwork"], f"{work:064x}")
            assert_equal(int(result["bits"], 16), int.from_bytes(raw[32:36], "little"))
            # Block hash and target read the same way.
            assert int(result["hash"], 16) <= compact_target(raw)
        assert_equal(node.getblockchaininfo()["chainwork"], f"{work:064x}")
        assert_equal(node.getblockchaininfo()["bestblockhash"], tip_rev)
        # The raw block starts with the same raw header bytes.
        assert_equal(bytes.fromhex(node.getblock(tip_rev, 0))[:134], raw)

        # The next block's target is a number: the template writes it most
        # significant digit first, and its bits decode to the same number.
        template = node.getblocktemplate()
        assert_equal(template["previousblockhash"], tip_rev)
        template_bits = int(template["bits"], 16)
        target = (template_bits & 0xFFFFFF) << (8 * ((template_bits >> 24) - 3))
        assert_equal(template["target"], f"{target:064x}")

        # REST takes and gives the reversed form.
        assert_equal(self.rest(f"/blockhashbyheight/{height}.json")["blockhash"], tip_rev)
        assert_equal(self.rest(f"/block/{tip_rev}.json")["hash"], tip_rev)
        assert_equal(self.rest(f"/block/notxdetails/{tip_rev}.json")["hash"], tip_rev)
        [rest_header] = self.rest(f"/headers/1/{tip_rev}.json")
        assert_equal(rest_header["hash"], tip_rev)
        assert_equal(rest_header["chainwork"], f"{work:064x}")
        assert_equal(self.rest("/chaininfo.json")["bestblockhash"], tip_rev)

        # Digest-order hex names no block.
        raw_tip_hex = tip.hex()
        for lookup in (node.getblock, node.getblockheader):
            assert_raises_rpc_error(-5, "Block not found", lookup, raw_tip_hex)
        assert_raises_rpc_error(-5, "Block not found", node.getblockstats, raw_tip_hex)
        assert "not found" in self.rest(f"/block/{raw_tip_hex}.json", status=404)
        # Headers from an unknown block: an empty list.
        assert_equal(self.rest(f"/headers/1/{raw_tip_hex}.json"), [])
        return tip

    def check_coinbase(self, tip: bytes):
        """A version 7 transaction: ids and output branch roots reversed, script hex raw."""
        node = self.nodes[0]
        tip_rev = rev_hex(tip)
        [coinbase] = [tx for tx in node.getblock(tip_rev, 2)["tx"]][:1]
        tx = FromHex(CTransaction(), coinbase["hex"])
        assert_equal(tx.nVersion, 7)
        txid, txhash = lotus_v2_compute_tx_identities(tx)
        assert txid != txhash
        txid_rev = rev_hex(txid)
        txhash_rev = rev_hex(txhash)
        decoded = node.decoderawtransaction(coinbase["hex"])
        for result in (coinbase, decoded):
            assert_equal(result["txid"], txid_rev)
            assert_equal(result["hash"], txhash_rev)
            out0 = result["vout"][0]
            branch_raw = lotus_v2_branch_leaf(V2_OP_TRUE)
            # Standalone branch root field is reversed; inside scriptPubKey.hex it is raw.
            assert_equal(out0["output"]["branches"], [rev_hex(branch_raw)])
            assert branch_raw.hex() in out0["scriptPubKey"]["hex"]
        assert_equal(node.getblock(tip_rev)["tx"][0], txid_rev)
        assert_equal(node.getrawtransaction(txid_rev, False, tip_rev), coinbase["hex"])
        assert_equal(node.getrawtransaction(txid_rev), coinbase["hex"])
        assert_raises_rpc_error(
            -5,
            "No such transaction found in the provided block",
            node.getrawtransaction,
            txid.hex(),
            False,
            tip_rev,
        )

    def check_stateful_output(self):
        """Standalone state_root/stateRoot is reversed; inside scriptPubKey.hex it is raw."""
        node = self.nodes[0]
        # Build a v7 tx with an asymmetric state_root (decode-only check suffices, no spend needed).
        state_raw = bytes(range(0x10, 0x30))
        branch_raw = lotus_v2_branch_leaf(V2_OP_TRUE)
        prev_txid_raw = bytes(range(0x40, 0x60))
        inp = (
            prev_txid_raw
            + struct.pack("<IIB", 0, 0xFFFFFFFF, 1)
            + ser_compact_size(0)
            + ser_compact_size(1)
            + ser_compact_size(len(V2_OP_TRUE))
            + V2_OP_TRUE
            + ser_compact_size(0)
            + ser_compact_size(0)
        )
        out = (
            struct.pack("<BQ", 4, 1000)
            + state_raw
            + ser_compact_size(1)
            + branch_raw
            + ser_compact_size(1)
            + ser_compact_size(1)
            + ser_compact_size(0)
        )
        raw_hex = (struct.pack("<IQHH", 7, 0, 1, 1) + inp + out).hex()
        decoded = node.decoderawtransaction(raw_hex)
        assert_equal(decoded["vin"][0]["txid"], rev_hex(prev_txid_raw))
        out0 = decoded["vout"][0]
        assert_equal(out0["stateRoot"], rev_hex(state_raw))
        assert_equal(out0["output"]["state_root"], rev_hex(state_raw))
        assert_equal(out0["output"]["branches"], [rev_hex(branch_raw)])
        assert state_raw.hex() in out0["scriptPubKey"]["hex"]
        assert rev_hex(state_raw) not in out0["scriptPubKey"]["hex"]

    def check_transaction(self):
        """A transaction in the inherited format, named by SHA256d of its
        bytes."""
        node = self.nodes[0]
        wallet = MiniWallet(node)
        sent = wallet.send_self_transfer(from_node=node)
        raw = bytes.fromhex(sent["hex"])
        txid = sha256d(raw)
        txid_rev = rev_hex(txid)
        digest_hex = txid.hex()

        # In the mempool.
        assert_equal(node.getrawmempool(), [txid_rev])
        assert_equal(node.getmempoolentry(txid_rev)["size"], len(raw))
        assert_equal(node.getrawtransaction(txid_rev), raw.hex())
        assert_equal(node.getrawtransaction(txid_rev, True)["txid"], txid_rev)
        assert_equal(node.decoderawtransaction(raw.hex())["txid"], txid_rev)
        assert node.gettxout(txid_rev, 0, True) is not None
        assert_equal(self.rest(f"/tx/{txid_rev}.json")["txid"], txid_rev)
        assert txid_rev in self.rest("/mempool/contents.json")
        # The wire input holds raw digest bytes; JSON-RPC prints reversed hex.
        spent = raw[5:37]
        assert_equal(
            node.getrawtransaction(txid_rev, True)["vin"][0]["txid"], rev_hex(spent)
        )

        assert_raises_rpc_error(
            -5, "Transaction not in mempool", node.getmempoolentry, digest_hex
        )
        assert_raises_rpc_error(
            -5,
            "No such mempool or blockchain transaction",
            node.getrawtransaction,
            digest_hex,
        )
        assert_equal(node.gettxout(digest_hex, 0, True), None)
        assert "not found" in self.rest(f"/tx/{digest_hex}.json", status=404)

        # In a block.
        [mined] = self.mine()
        tip = block_id(bytes.fromhex(node.getblockheader(mined, False)))
        tip_rev = rev_hex(tip)
        assert_equal(mined, tip_rev)
        assert txid_rev in node.getblock(tip_rev)["tx"]
        assert_equal(node.getrawtransaction(txid_rev, False, tip_rev), raw.hex())
        assert_equal(
            node.getrawtransaction(txid_rev, True)["blockhash"], tip_rev
        )
        assert_equal(node.gettxout(txid_rev, 0)["bestblock"], tip_rev)
        assert_equal(node.gettxout(digest_hex, 0), None)
        proof = node.gettxoutproof([txid_rev], tip_rev)
        assert_equal(node.verifytxoutproof(proof), [txid_rev])
        assert_raises_rpc_error(
            -5, "Block not found", node.gettxoutproof, [txid_rev], tip.hex()
        )

        # A hash argument is 32 bytes of hex, nothing shorter or longer.
        assert_raises_rpc_error(
            -8, "must be of length 64", node.getblock, tip_rev[:-2]
        )
        assert_raises_rpc_error(
            -8, "must be hexadecimal string", node.getblock, "zz" + tip_rev[2:]
        )

    def run_test(self):
        # The cached chain's coinbases are in the inherited format; blocks
        # mined from here on get a version 7 coinbase.
        self.restart_node(0, extra_args=self.extra_args[0] + ["-coinbaseversion=7"])
        self.mine()
        tip = self.check_blocks()
        self.check_coinbase(tip)
        self.check_stateful_output()
        self.check_transaction()
        self.check_blocks()


if __name__ == "__main__":
    HashOrderTest().main()
