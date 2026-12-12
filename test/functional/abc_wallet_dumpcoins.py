# Copyright (c) 2020 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Test the dumpcoins RPCs call.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, coinbase_value


class DumpCoinsTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    num_nodes = 1
    setup_clean_chain = True

    requires = {"wallet"}

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.dumpcoins(), {})

        address0 = node.getnewaddress()
        address1 = node.getnewaddress()

        coinbases = []
        # What each coinbase pays, as no two blocks pay the same.
        rewards = []

        def generate_and_get_txid(address, expected_coins):
            blockhash = self.generatetoaddress(node, 1, address, sync_fun=self.no_op)[0]

            # Get the coinbase txid and value
            coinbases.append(node.getblock(blockhash)["tx"][0])
            rewards.append(coinbase_value(node, blockhash))

            assert_equal(node.dumpcoins(), expected_coins())

        generate_and_get_txid(address0, lambda: {})

        for _ in range(99):
            generate_and_get_txid(address1, lambda: {})

        # Coinbases reach maturity and start to show up.
        generate_and_get_txid(
            address1,
            lambda: {
                address0: [
                    {
                        "txid": coinbases[0],
                        "vout": 0,
                        "depth": 101,
                        "value": rewards[0],
                    }
                ],
            },
        )

        # And now on address1
        generate_and_get_txid(
            address1,
            lambda: {
                address0: [
                    {
                        "txid": coinbases[0],
                        "vout": 0,
                        "depth": 102,
                        "value": rewards[0],
                    }
                ],
                address1: [
                    {
                        "txid": coinbases[1],
                        "vout": 0,
                        "depth": 101,
                        "value": rewards[1],
                    }
                ],
            },
        )


if __name__ == "__main__":
    DumpCoinsTest().main()
