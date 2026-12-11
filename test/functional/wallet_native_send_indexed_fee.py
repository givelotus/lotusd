#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""The node wallet funds a native payment at exactly the indexed relay fee.

On the launch issuance rules the mempool asks a fee that follows the subsidy
index: the transaction's cost at the rate the node publishes for its tip.
The wallet prices a funded native PSBT by that same rule, so the payment it
prepares is accepted as it stands, pays the cost of the transaction at that
rate and no more, and is not refused by a fixed -maxtxfee that the indexed fee
exceeds.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ATOMS = 10**6  # atoms per XPI


class NativeSendIndexedFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-regtestlaunchissuance",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
                # Far below the indexed fee of a payment.
                "-maxtxfee=0.001",
            ]
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        address = wallet.getnewaddress("fund", "native")
        node.createwallet("recipient")
        recipient = node.get_wallet_rpc("recipient")
        node.rpc.generatetoaddress(110, address)

        info = node.getfeerateinfo()
        rate = info["indexed_feerate_per_kcu"]
        # Each coin a transaction spends takes this much off its fee.
        dust = info["indexed_dust_limit"]
        assert 9_990 <= dust <= 10_000
        assert_equal(info["indexed_feerate_height"], node.getblockcount())
        # At launch the index is one, less the little the bootstrap has decayed.
        assert 14_780 <= rate <= 14_800

        def send(outputs, subtract=None):
            prepared = (
                wallet.walletcreatefundednativepsbt(outputs)
                if subtract is None
                else wallet.walletcreatefundednativepsbt(outputs, subtract)
            )
            fee = int(prepared["fee"] * ATOMS)
            signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
            assert_equal(signed["complete"], True)
            raw = node.finalizepsbt(signed["psbt"])["hex"]
            # The fee is the transaction's cost at the published rate less
            # the dust limit for each coin it spends: some whole cost C with
            # fee = ceil(C * rate / 1000) - dust * inputs.
            inputs = len(node.decodepsbt(prepared["psbt"])["tx"]["vin"])
            cost = (fee + dust * inputs) * 1000 // rate
            assert_equal(fee, -(-cost * rate // 1000) - dust * inputs)
            assert_equal(node.testmempoolaccept([raw])[0]["allowed"], True)
            txid = node.sendrawtransaction(raw)
            assert_equal(node.getrawmempool(), [txid])
            node.rpc.generatetoaddress(1, address)
            assert_equal(-wallet.gettransaction(txid)["fee"], prepared["fee"])
            return prepared, cost

        self.log.info("A payment with change pays exactly the indexed fee")
        dest = recipient.getnewaddress("payment", "native")
        prepared, cost = send([{dest: Decimal("1.000000")}])
        assert_equal(prepared["changepos"], 1)
        assert_equal(recipient.getreceivedbyaddress(dest), Decimal("1"))
        # The fee is far above the wallet's fixed maximum, and is exactly
        # what the node asks: the cost of a standard payment, 830, at the
        # rate, rounded up once.
        assert prepared["fee"] > Decimal("0.001")
        assert_equal(cost, 830)
        assert_equal(int(prepared["fee"] * ATOMS), -(-830 * rate // 1000) - dust)

        self.log.info("The fee can be taken from the recipient's amount")
        dest2 = recipient.getnewaddress("subtract", "native")
        prepared2, _ = send([{dest2: 2}], [0])
        assert_equal(prepared2["recipient_amounts"], [Decimal("2") - prepared2["fee"]])
        assert_equal(
            recipient.getreceivedbyaddress(dest2), Decimal("2") - prepared2["fee"]
        )

        self.log.info("Several inputs and recipients are priced by their cost")
        dest3 = recipient.getnewaddress("multi a", "native")
        dest4 = recipient.getnewaddress("multi b", "native")
        subsidy = wallet.listunspent(1, 9999999, [address])[0]["amount"]
        multi, multi_cost = send([{dest3: subsidy}, {dest4: 1000}])
        assert len(node.decodepsbt(multi["psbt"])["inputs"]) >= 2
        assert multi_cost > cost
        assert_equal(recipient.getreceivedbyaddress(dest3), subsidy)


if __name__ == "__main__":
    NativeSendIndexedFeeTest().main()
