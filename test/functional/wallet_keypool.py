# Copyright (c) 2014-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet keypool and interaction with wallet encryption/locking."""

import time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class KeyPoolTest(BitcoinTestFramework):
    # FIXME: a "descriptors" variant (--descriptors) fails.

    num_nodes = 1

    requires = {"wallet"}

    def run_test(self):
        nodes = self.nodes
        addr_before_encrypting = nodes[0].getnewaddress()
        addr_before_encrypting_data = nodes[0].getaddressinfo(addr_before_encrypting)
        wallet_info_old = nodes[0].getwalletinfo()
        assert addr_before_encrypting_data["hdseedid"] == wallet_info_old["hdseedid"]

        # Encrypt wallet and wait to terminate
        nodes[0].encryptwallet("test")
        # Keep creating keys
        addr = nodes[0].getnewaddress()
        addr_data = nodes[0].getaddressinfo(addr)
        wallet_info = nodes[0].getwalletinfo()
        assert addr_before_encrypting_data["hdseedid"] != wallet_info["hdseedid"]
        assert addr_data["hdseedid"] == wallet_info["hdseedid"]
        assert_raises_rpc_error(
            -12,
            "Error: Keypool ran out, please call keypoolrefill first",
            nodes[0].getnewaddress,
        )

        # put six (plus 2) new keys in the keypool (100% external-, +100%
        # internal-keys, 1 in min)
        nodes[0].walletpassphrase("test", 12000)
        nodes[0].keypoolrefill(6)
        nodes[0].walletlock()
        wi = nodes[0].getwalletinfo()
        assert_equal(wi["keypoolsize_hd_internal"], 6)
        assert_equal(wi["keypoolsize"], 6)

        # drain the internal keys
        nodes[0].getrawchangeaddress()
        nodes[0].getrawchangeaddress()
        nodes[0].getrawchangeaddress()
        nodes[0].getrawchangeaddress()
        nodes[0].getrawchangeaddress()
        nodes[0].getrawchangeaddress()
        addr = set()
        # the next one should fail
        assert_raises_rpc_error(-12, "Keypool ran out", nodes[0].getrawchangeaddress)

        # drain the external keys
        addr.add(nodes[0].getnewaddress())
        addr.add(nodes[0].getnewaddress())
        addr.add(nodes[0].getnewaddress())
        addr.add(nodes[0].getnewaddress())
        addr.add(nodes[0].getnewaddress())
        addr.add(nodes[0].getnewaddress())
        assert len(addr) == 6
        # the next one should fail
        assert_raises_rpc_error(
            -12,
            "Error: Keypool ran out, please call keypoolrefill first",
            nodes[0].getnewaddress,
        )

        # refill keypool with three new addresses
        nodes[0].walletpassphrase("test", 1)
        nodes[0].keypoolrefill(3)

        # test walletpassphrase timeout
        time.sleep(1.1)
        assert_equal(nodes[0].getwalletinfo()["unlocked_until"], 0)

        # drain the keypool
        for _ in range(3):
            nodes[0].getnewaddress()
        assert_raises_rpc_error(-12, "Keypool ran out", nodes[0].getnewaddress)

        nodes[0].walletpassphrase("test", 100)
        nodes[0].keypoolrefill(100)
        wi = nodes[0].getwalletinfo()
        assert_equal(wi["keypoolsize_hd_internal"], 100)
        assert_equal(wi["keypoolsize"], 100)

        # create a blank wallet
        nodes[0].createwallet(wallet_name="w2", blank=True)
        w2 = nodes[0].get_wallet_rpc("w2")

        # refer to initial wallet as w1
        w1 = nodes[0].get_wallet_rpc(self.default_wallet_name)

        # import private key and fund it
        address = addr.pop()
        privkey = w1.dumpprivkey(address)
        # importmulti imports legacy scripts; importprivkey also makes the
        # wallet recognise the key's native address.
        w2.importprivkey(privkey, "", False)
        w1.walletpassphrase("test", 100)

        res = w1.sendtoaddress(address=address, amount=0.01)
        self.generate(nodes[0], 1)
        destination = addr.pop()

        # Using a fee rate (10 sat / byte) well above the minimum relay rate
        # creating a 5,000 sat transaction with change should not be possible
        assert_raises_rpc_error(
            -4,
            "Transaction needs a change address, but we can't generate it. Please"
            " call keypoolrefill first.",
            w2.walletcreatefundedpsbt,
            inputs=[],
            outputs=[{addr.pop(): 0.005}],
            subtractFeeFromOutputs=[0],
            feeRate=Decimal("0.01"),
        )

        # creating a 10,000 sat transaction without change, with a manual
        # input, should still be possible
        res = w2.walletcreatefundedpsbt(
            inputs=w2.listunspent(),
            outputs=[{destination: 0.01}],
            subtractFeeFromOutputs=[0],
            feeRate=Decimal("0.01"),
        )
        assert_equal("psbt" in res, True)
        # The fee of this one-input, one-output spend at 0.01 XPI/kB.
        fee = res["fee"]

        # creating a 10,000 sat transaction without change should still be
        # possible
        res = w2.walletcreatefundedpsbt(
            inputs=[],
            outputs=[{destination: 0.01}],
            subtractFeeFromOutputs=[0],
            feeRate=Decimal("0.01"),
        )
        assert_equal("psbt" in res, True)
        # should work without subtractFeeFromOutputs if the exact fee is
        # subtracted from the amount
        res = w2.walletcreatefundedpsbt(
            inputs=[], outputs=[{destination: Decimal("0.01") - fee}], feeRate=Decimal("0.01")
        )
        assert_equal("psbt" in res, True)

        # dust change should be removed
        res = w2.walletcreatefundedpsbt(
            inputs=[],
            outputs=[{destination: Decimal("0.01") - fee - Decimal("0.0001")}],
            feeRate=Decimal("0.01"),
        )
        assert_equal("psbt" in res, True)

        # create a transaction without change at the maximum fee rate, such
        # that the output is still spendable:
        # A fee rate that leaves the 0.01 XPI coin just more than the
        # 546-atom dust limit.
        high_rate = (Decimal("0.01") - Decimal("0.000547")) * Decimal("0.01") / fee
        high_rate = high_rate.quantize(Decimal("0.00001"), rounding="ROUND_DOWN")
        res = w2.walletcreatefundedpsbt(
            inputs=[],
            outputs=[{destination: 0.01}],
            subtractFeeFromOutputs=[0],
            feeRate=high_rate,
        )
        assert_equal("psbt" in res, True)
        assert Decimal("0.01") - res["fee"] >= Decimal("0.000546")

        # creating a 10,000 sat transaction with a manual change address should
        # be possible
        res = w2.walletcreatefundedpsbt(
            inputs=[],
            outputs=[{destination: 0.01}],
            subtractFeeFromOutputs=[0],
            feeRate=Decimal("0.01"),
            changeAddress=addr.pop(),
        )
        assert_equal("psbt" in res, True)


if __name__ == "__main__":
    KeyPoolTest().main()
