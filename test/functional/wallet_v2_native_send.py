#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""Fund, review, sign and send a native XPI payment using only node-wallet RPCs."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class NativeSendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-coinbaseversion=7", "-gbtwithoutpeers=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        assert_equal(
            node.getchainconfig()["wallet"]["native_sending"],
            {"available": True, "method": "walletcreatefundednativepsbt"},
        )
        address = wallet.getnewaddress("fund", "native")
        node.createwallet("recipient")
        recipient = node.get_wallet_rpc("recipient")
        dest = recipient.getnewaddress("payment", "native")
        outputs = [{dest: Decimal("1.000000")}]

        assert_raises_rpc_error(
            -6, "insufficient confirmed native", wallet.walletcreatefundednativepsbt, outputs
        )
        blocks = node.rpc.generatetoaddress(101, address)
        coins = wallet.listunspent(1, 9999999, [address])
        assert coins
        outpoint = {k: coins[0][k] for k in ("txid", "vout")}
        wallet.lockunspent(False, [outpoint])
        assert_raises_rpc_error(
            -6, "insufficient confirmed native", wallet.walletcreatefundednativepsbt, outputs
        )
        wallet.lockunspent(True, [outpoint])
        assert_raises_rpc_error(
            -8, "duplicate native output policy", wallet.walletcreatefundednativepsbt, outputs * 2
        )
        assert_raises_rpc_error(
            -8, "invalid subtractFeeFromOutputs", wallet.walletcreatefundednativepsbt, outputs, [1]
        )
        legacy = wallet.getnewaddress("legacy control", "legacy")
        assert_raises_rpc_error(
            -5, "requires a native address", wallet.walletcreatefundednativepsbt, [{legacy: 1}]
        )
        # An explicit unsigned PSBT is the reviewed artifact; preparing it must
        # not broadcast or sign even with an unlocked wallet.
        prepared = wallet.walletcreatefundednativepsbt(outputs)
        assert prepared["fee"] > 0
        assert_equal(prepared["changepos"], 1)
        decoded = node.decodepsbt(prepared["psbt"])
        assert_equal(decoded["psbt_version"], 0x4C560001)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.finalizepsbt(prepared["psbt"])["complete"], False)
        signed = wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        finalized = node.finalizepsbt(signed["psbt"])
        assert_equal(finalized["complete"], True)
        txid = node.sendrawtransaction(finalized["hex"])
        assert_equal(txid, decoded["tx"]["txid"])
        assert_equal(node.getrawmempool(), [txid])
        # Wallet notification processing must observe the outgoing spend.
        block = node.rpc.generatetoaddress(1, address)[0]
        assert txid in node.getblock(block)["tx"]
        assert_equal(recipient.getreceivedbyaddress(dest), Decimal("1"))
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)
        assert_equal(-wallet.gettransaction(txid)["fee"], prepared["fee"])

        self.log.info("Subtract-fee uses the exact reviewed signed size and native change")
        dest2 = recipient.getnewaddress("subtract", "native")
        prepared2 = wallet.walletcreatefundednativepsbt([{dest2: 2}], [0])
        signed2 = wallet.walletprocesspsbt(prepared2["psbt"], True, "DEFAULT")
        assert_equal(signed2["complete"], True)
        txid2 = node.sendrawtransaction(node.finalizepsbt(signed2["psbt"])["hex"])
        node.rpc.generatetoaddress(1, address)
        assert_equal(recipient.getreceivedbyaddress(dest2), Decimal("2") - prepared2["fee"])
        assert_equal(-wallet.gettransaction(txid2)["fee"], prepared2["fee"])

        self.log.info("Locked wallet can review but cannot sign")
        node.createwallet("locked", passphrase="local test")
        locked = node.get_wallet_rpc("locked")
        locked_addr = locked.getnewaddress("mine", "native")
        node.rpc.generatetoaddress(101, locked_addr)
        reviewed = locked.walletcreatefundednativepsbt(outputs)
        assert_raises_rpc_error(
            -13, "walletpassphrase", locked.walletprocesspsbt, reviewed["psbt"], True, "DEFAULT"
        )
        locked.walletpassphrase("local test", 10)
        assert_equal(locked.walletprocesspsbt(reviewed["psbt"], True, "DEFAULT")["complete"], True)
        locked.walletlock()
        assert_raises_rpc_error(
            -13, "walletpassphrase", locked.walletprocesspsbt, reviewed["psbt"], True, "DEFAULT"
        )


if __name__ == "__main__":
    NativeSendTest().main()
