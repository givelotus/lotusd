# Copyright (c) 2019 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class EstimateFeeTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    setup_clean_chain = True
    num_nodes = 2
    extra_args = [
        [],
        ["-maxtxfee=25"],
    ]

    requires = {"wallet"}

    def run_test(self):
        default_node = self.nodes[0]
        diff_tx_fee_node = self.nodes[1]
        for _ in range(5):
            self.generate(self.nodes[0], 1)

            # estimatefee reports the rate per kilobyte a full mempool asks
            # once it evicted transactions. This mempool evicted nothing, so
            # it is zero regardless of block contents: what a transaction
            # must pay is its cost at the indexed rate, which getfeerateinfo
            # reports, and no setting changes that.
            assert_equal(default_node.estimatefee(), Decimal("0.00"))
            assert default_node.getfeerateinfo()["indexed_feerate_per_kcu"] > 0

            # Check the reasonableness of settxfee
            # A rate below what the network requires is no error to set:
            # the wallet pays the larger of the two for each transaction.
            assert diff_tx_fee_node.settxfee(Decimal("5.00"))
            assert_raises_rpc_error(
                -8,
                "txfee cannot be more than wallet max tx fee",
                diff_tx_fee_node.settxfee,
                Decimal("30.00"),
            )


if __name__ == "__main__":
    EstimateFeeTest().main()
