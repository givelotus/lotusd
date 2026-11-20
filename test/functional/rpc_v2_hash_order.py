#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""RPC hash fields are the wire digest bytes in order."""

from test_framework.messages import (
    CTransaction,
    FromHex,
    V2_REGTEST_CHAIN_ID,
    lotus_v2_branch_leaf,
    lotus_v2_compute_tx_identities,
    lotus_v2_tagged_hash,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address


def block_id(raw):
    body = lotus_v2_tagged_hash(
        "Lotus/v2/header/body", V2_REGTEST_CHAIN_ID + raw[50:]
    )
    work = lotus_v2_tagged_hash("Lotus/v2/header/work", raw[32:50] + body)
    return lotus_v2_tagged_hash("Lotus/v2/blockid", raw[:32] + work)


def block_work(raw):
    target = uint256_from_compact(int.from_bytes(raw[32:36], "little"))
    return (1 << 256) // (target + 1)


class V2HashOrderTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-coinbaseversion=7"]]

    def run_test(self):
        node = self.nodes[0]
        genesis_hash = node.getblockhash(0)
        genesis_header = bytes.fromhex(node.getblockheader(genesis_hash, False))
        assert_equal(genesis_hash, block_id(genesis_header).hex())

        address = regtest_native_address(lotus_v2_branch_leaf(b"\x4e"))
        [mined_hash] = self.generatetoaddress(node, 1, address)
        raw = bytes.fromhex(node.getblockheader(mined_hash, False))
        digest = block_id(raw)
        assert_equal(mined_hash, digest.hex())
        assert_equal(node.getbestblockhash(), digest.hex())
        assert_equal(node.getblockhash(1), digest.hex())
        assert_raises_rpc_error(
            -5, "Block not found", node.getblockheader, digest[::-1].hex()
        )

        header = node.getblockheader(digest.hex())
        block = node.getblock(digest.hex(), 2)
        for result in (header, block):
            assert_equal(result["hash"], digest.hex())
            assert_equal(result["previousblockhash"], raw[:32].hex())
            assert_equal(result["merkleroot"], raw[70:102].hex())
            assert_equal(result["stateroot"], raw[102:134].hex())
            work = block_work(genesis_header) + block_work(raw)
            assert_equal(result["chainwork"], f"{work:064x}")

        [coinbase] = block["tx"]
        tx = FromHex(CTransaction(), coinbase["hex"])
        txid, txhash = lotus_v2_compute_tx_identities(tx)
        assert txid != txhash
        decoded = node.decoderawtransaction(coinbase["hex"])
        for result in (coinbase, decoded):
            assert_equal(result["txid"], txid.hex())
            assert_equal(result["hash"], txhash.hex())
        assert_equal(
            node.getrawtransaction(txid.hex(), False, digest.hex()), coinbase["hex"]
        )


if __name__ == "__main__":
    V2HashOrderTest().main()
