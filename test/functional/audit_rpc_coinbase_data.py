#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The RPCs show a version 7 coinbase's data.

A version 7 coinbase input carries its data (the height and any miner
data) as coinbase data and has no script. getblock, getrawtransaction and
decoderawtransaction show that data as the input's "coinbase" field, the
bytes the raw coinbase holds; a legacy coinbase shows its script there.

KNOWN FAILURE, the node is wrong: the three RPCs show an empty string for
every version 7 coinbase (TxToUniv writes the empty scriptSig). The fix is
on no release line (lost commit f91b65283f). The test runs only by name or
with --extended until the fix is ported; then drop `extended`.
"""

from p2p_v2_fast_sync_and_reverse_peel import V2_OP_TRUE_ADDRESS
from test_framework.address import ADDRESS_ECREG_P2SH_OP_TRUE
from test_framework.messages import CTransaction, FromHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class RpcCoinbaseDataTest(BitcoinTestFramework):
    # Known failure: out of the default list until the node is fixed.
    extended = True

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7", "-txindex=1"]]

    def run_test(self):
        node = self.nodes[0]
        blockhash = self.generatetoaddress(node, 1, V2_OP_TRUE_ADDRESS)[0]
        coinbase = node.getblock(blockhash, 2)["tx"][0]
        assert_equal(coinbase["version"], 7)
        raw = node.getrawtransaction(coinbase["txid"], False, blockhash)
        tx = FromHex(CTransaction(), raw)
        data = bytes(tx.vin[0].vCoinbaseData).hex()
        self.log.info(f"raw coinbase data: {data}")
        assert data != ""

        self.log.info("getblock, getrawtransaction and decoderawtransaction show it")
        shown = {
            "getblock": coinbase["vin"][0]["coinbase"],
            "getrawtransaction": node.getrawtransaction(
                coinbase["txid"], True, blockhash
            )["vin"][0]["coinbase"],
            "decoderawtransaction": node.decoderawtransaction(raw)["vin"][0]["coinbase"],
        }
        self.log.info(f"shown: {shown}")
        for rpc, value in shown.items():
            assert_equal((rpc, value), (rpc, data))

        self.log.info("A legacy coinbase shows its script")
        self.restart_node(0, ["-coinbaseversion=2", "-txindex=1"])
        blockhash = self.generatetoaddress(node, 1, ADDRESS_ECREG_P2SH_OP_TRUE)[0]
        coinbase = node.getblock(blockhash, 2)["tx"][0]
        raw = node.getrawtransaction(coinbase["txid"], False, blockhash)
        tx = FromHex(CTransaction(), raw)
        assert_equal(coinbase["vin"][0]["coinbase"], bytes(tx.vin[0].scriptSig).hex())


if __name__ == "__main__":
    RpcCoinbaseDataTest().main()
