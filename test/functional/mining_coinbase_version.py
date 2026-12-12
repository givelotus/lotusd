#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the selection of the coinbase version.

A coinbase is either a V2 coinbase (version 7) or, on regtest only, a legacy
coinbase (version 1 or 2). -coinbaseversion sets the node's default, and the
mining RPCs take a coinbase_version argument that overrides it.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.messages import CBlock, CTransaction, FromHex, lotus_v2_branch_leaf
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import regtest_native_address


class MiningCoinbaseVersionTest(BitcoinTestFramework):
    def set_test_params(self):
        # getblocktemplate needs a peer.
        self.num_nodes = 2
        self.setup_clean_chain = True

    def coinbase_of(self, block_hash):
        node = self.nodes[0]
        block = node.getblock(block_hash, 2)
        coinbase = block["tx"][0]
        # The "coinbase" field shows the coinbase input's data: a version 7
        # input carries it as coinbase data, a legacy input as its scriptSig.
        txin = FromHex(CBlock(), node.getblock(block_hash, 0)).vtx[0].vin[0]
        data = txin.vCoinbaseData if coinbase["version"] == 7 else txin.scriptSig
        assert len(data) > 0
        assert_equal(coinbase["vin"][0]["coinbase"], bytes(data).hex())
        return coinbase

    def run_test(self):
        node = self.nodes[0]
        address = node.get_deterministic_priv_key().address
        descriptor = f"addr({address})"

        self.log.info("The framework default is a legacy version 2 coinbase")
        [h] = self.generatetoaddress(node, 1, address)
        cb = self.coinbase_of(h)
        assert_equal(cb["version"], 2)

        self.log.info("coinbase_version selects the coinbase form")
        native = regtest_native_address(lotus_v2_branch_leaf(b"\x4e"))
        for version in (1, 2, 7):
            # A native coinbase pays a native address, and never a descriptor.
            payout = native if version == 7 else address
            [h] = self.generatetoaddress(node, 1, payout, coinbase_version=version)
            assert_equal(self.coinbase_of(h)["version"], version)
            if version == 7:
                assert_raises_rpc_error(
                    -5,
                    "Legacy descriptors are unsupported for native coinbases",
                    node.generatetodescriptor,
                    1,
                    descriptor,
                    coinbase_version=version,
                    invalid_call=False,
                )
            else:
                [h] = self.generatetodescriptor(
                    node, 1, descriptor, coinbase_version=version
                )
                assert_equal(self.coinbase_of(h)["version"], version)
            h = self.generateblock(node, payout, [], coinbase_version=version)["hash"]
            assert_equal(self.coinbase_of(h)["version"], version)
            tmpl = node.getblocktemplate({"coinbase_version": version})
            decoded = node.decoderawtransaction(tmpl["coinbasetxhex"])
            assert_equal(decoded["version"], version)
            txin = FromHex(CTransaction(), tmpl["coinbasetxhex"]).vin[0]
            data = txin.vCoinbaseData if version == 7 else txin.scriptSig
            assert_equal(decoded["vin"][0]["coinbase"], bytes(data).hex())

        self.log.info("Other versions are refused")
        for version in (0, 3, 6, 8):
            assert_raises_rpc_error(
                -8,
                "coinbase_version must be 1, 2 or 7",
                lambda: node.generatetoaddress(
                    1, address, coinbase_version=version, invalid_call=False
                ),
            )
            assert_raises_rpc_error(
                -8,
                "coinbase_version must be 1, 2 or 7",
                node.getblocktemplate,
                {"coinbase_version": version},
            )

        self.log.info("-coinbaseversion sets the default")
        self.restart_node(0, ["-coinbaseversion=7"])
        self.connect_nodes(0, 1)
        [h] = self.generatetoaddress(node, 1, native)
        assert_equal(self.coinbase_of(h)["version"], 7)
        tmpl = node.getblocktemplate()
        assert_equal(node.decoderawtransaction(tmpl["coinbasetxhex"])["version"], 7)

        self.log.info("-coinbaseversion accepts only 1, 2 or 7")
        self.stop_node(0)
        node.assert_start_raises_init_error(
            ["-coinbaseversion=3"], "Error: -coinbaseversion must be 1, 2 or 7."
        )

        self.log.info("The setting is refused off regtest")
        for version in (2, 7):
            node.assert_start_raises_init_error(
                [
                    "-regtest=0",
                    "-testnet",
                    "-acceptnonstdtxn=0",
                    f"-coinbaseversion={version}",
                ],
                "Error: -coinbaseversion applies to regtest only.",
                match=ErrorMatch.PARTIAL_REGEX,
            )


if __name__ == "__main__":
    MiningCoinbaseVersionTest().main()
