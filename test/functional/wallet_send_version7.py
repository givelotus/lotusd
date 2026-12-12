#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""sendtoaddress and sendmany on a node configured as on a public network.

No test setting selects a transaction format here: coinbases are version 7,
the wallet's addresses are native, standard transactions are required, and
the send RPCs build version 7 transactions. A payment is funded from the
wallet's confirmed native coins, and from the unconfirmed change of its own
earlier payments when those do not cover it, signed, accepted by the node's own mempool,
mined, pays exactly the fee the node asks, and shows in both wallets'
balances and history.

The RPCs that fund a transaction template in the inherited format have no
version 7 form and say so; an address of the inherited form is refused.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

ATOMS = 10**6  # atoms per XPI
# Cost of the standard payment: one key-hash coin spent, a payment and change.
PAYMENT_COST = 830


class WalletSendVersion7Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [
            [
                # The values a public network has; the framework's regtest
                # config selects the inherited ones.
                "-coinbaseversion=7",
                "-wallettxversion=7",
                "-acceptnonstdtxn=0",
            ]
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("recipient")
        recipient = node.get_wallet_rpc("recipient")

        mining = wallet.getnewaddress("mining", "native")
        node.rpc.generatetoaddress(110, mining)
        coinbase = node.getblock(node.getbestblockhash(), 2)["tx"][0]
        assert_equal(coinbase["version"], 7)
        rate = node.getfeerateinfo()["indexed_feerate_per_kcu"]

        def mined(txid):
            """The transaction is version 7, is in the mempool, and is
            mined. Returns the fee the sending wallet records, in atoms."""
            assert_equal(node.getrawmempool(), [txid])
            assert_equal(node.getrawtransaction(txid, True)["version"], 7)
            node.rpc.generatetoaddress(1, mining)
            sent = wallet.gettransaction(txid)
            assert_equal(sent["confirmations"], 1)
            return int(-sent["fee"] * ATOMS)

        self.log.info("sendtoaddress pays a native address")
        dest = recipient.getnewaddress("payment", "native")
        before = wallet.getbalance()
        txid = wallet.sendtoaddress(dest, 1000, "rent", "landlord")
        fee = mined(txid)
        # One coin spent, payment and change: the standard payment, at the
        # published rate, rounded up once. Nothing else is paid.
        assert_equal(fee, -(-PAYMENT_COST * rate // 1000))
        assert_equal(recipient.getreceivedbyaddress(dest), Decimal("1000"))
        assert_equal(recipient.getbalance(), Decimal("1000"))
        entry = wallet.gettransaction(txid)
        assert_equal(entry["comment"], "rent")
        assert_equal(entry["to"], "landlord")
        assert txid in [t["txid"] for t in wallet.listtransactions("*", 200)]
        assert txid in [t["txid"] for t in recipient.listtransactions("*", 200)]
        # The sender is poorer by the payment and the fee, and richer by the
        # one coinbase that matured in the block that mined the payment.
        matured = node.getblock(node.getblockhash(node.getblockcount() - 100), 2)
        assert_equal(
            wallet.getbalance(),
            before
            - Decimal("1000")
            - Decimal(fee) / ATOMS
            + sum(out["value"] for out in matured["tx"][0]["vout"]),
        )

        self.log.info("The fee can be taken from the amount")
        dest = recipient.getnewaddress("net", "native")
        txid = wallet.sendtoaddress(
            address=dest, amount=500, subtractfeefromamount=True
        )
        fee = mined(txid)
        assert_equal(
            recipient.getreceivedbyaddress(dest), Decimal("500") - Decimal(fee) / ATOMS
        )

        self.log.info("sendmany pays several native addresses")
        a = recipient.getnewaddress("a", "native")
        b = recipient.getnewaddress("b", "native")
        received = recipient.getbalance()
        txid = wallet.sendmany("", {a: 2000, b: 3000}, 1, "two payments")
        fee = mined(txid)
        # One more output than the standard payment.
        assert fee > -(-PAYMENT_COST * rate // 1000)
        assert_equal(recipient.getreceivedbyaddress(a), Decimal("2000"))
        assert_equal(recipient.getreceivedbyaddress(b), Decimal("3000"))
        assert_equal(recipient.getbalance(), received + Decimal("5000"))
        assert_equal(wallet.gettransaction(txid)["comment"], "two payments")

        self.log.info("The recipient can spend what it received")
        back = wallet.getnewaddress("back", "native")
        txid = recipient.sendtoaddress(back, 100)
        assert_equal(node.getrawmempool(), [txid])
        node.rpc.generatetoaddress(1, mining)
        assert_equal(wallet.getreceivedbyaddress(back), Decimal("100"))

        self.log.info("A wallet with one coin sends three times before a block")
        node.createwallet("single")
        single = node.get_wallet_rpc("single")
        txid = wallet.sendtoaddress(single.getnewaddress("coin", "native"), 1000)
        mined(txid)
        assert_equal(len(single.listunspent()), 1)
        chain = [
            single.sendtoaddress(recipient.getnewaddress("", "native"), 100)
            for _ in range(3)
        ]
        # Each payment after the first spends the change of the one before
        # it, which no block holds yet, and the mempool accepts all three.
        assert_equal(sorted(node.getrawmempool()), sorted(chain))
        for parent, child in zip(chain, chain[1:]):
            spent = node.getrawtransaction(child, True)["vin"]
            assert_equal([vin["txid"] for vin in spent], [parent])
        block = node.rpc.generatetoaddress(1, mining)[0]
        assert_equal(node.getrawmempool(), [])
        for txid in chain:
            assert txid in node.getblock(block)["tx"]
            assert_equal(single.gettransaction(txid)["confirmations"], 1)
        # A PSBT handed out for others to sign spends confirmed coins only.
        single.sendtoaddress(recipient.getnewaddress("", "native"), 100)
        assert_raises_rpc_error(
            -6,
            "insufficient confirmed",
            single.walletcreatefundednativepsbt,
            [{recipient.getnewaddress("", "native"): 100}],
        )
        node.rpc.generatetoaddress(1, mining)

        self.log.info("An address of the inherited form is refused")
        inherited = wallet.getnewaddress("old", "legacy")
        assert_raises_rpc_error(
            -5, "inherited form", wallet.sendtoaddress, inherited, 1
        )
        assert_raises_rpc_error(
            -5, "inherited form", wallet.sendmany, "", {a: 1, inherited: 1}
        )

        self.log.info("Calls that fund the inherited format say so")
        raw = node.createrawtransaction([], {inherited: 1})
        for call, args in (
            (wallet.fundrawtransaction, (raw,)),
            (wallet.send, ({inherited: 1},)),
            (wallet.walletcreatefundedpsbt, ([], {inherited: 1})),
        ):
            assert_raises_rpc_error(-1, "inherited format", call, *args)

        self.log.info("More than the wallet holds is refused, and nothing is sent")
        assert_raises_rpc_error(
            -6, "insufficient", wallet.sendtoaddress, dest, wallet.getbalance() + 1
        )
        assert_equal(node.getrawmempool(), [])

        self.log.info("A funded wallet reports when a payment needs too many coins")
        node.createwallet("fragmented")
        fragmented = node.get_wallet_rpc("fragmented")
        coinbase_address = fragmented.getnewaddress("small coins", "native")
        node.rpc.generatetoaddress(360, coinbase_address)
        coins = sorted((coin["amount"] for coin in fragmented.listunspent()), reverse=True)
        assert len(coins) > 256
        gross = sum(coins[:256])
        request = gross + Decimal("1")
        assert request < sum(coins)

        # Price an exact no-change spend independently by taking its fee from
        # the recipient, then verify the net amount also funds without that option.
        funded = fragmented.walletcreatefundednativepsbt([{dest: gross}], [0])
        assert_equal(len(node.decodepsbt(funded["psbt"])["inputs"]), 256)
        maximum = gross - funded["fee"]
        exact = fragmented.walletcreatefundednativepsbt([{dest: maximum}])
        assert_equal(exact["changepos"], -1)
        assert_equal(exact["fee"], funded["fee"])
        whole, fractional = f"{maximum:.6f}".split(".")
        formatted = whole + "." + fractional.rstrip("0").ljust(2, "0")
        message = (
            "This payment needs more than 256 coins. "
            f"The most you can send in one payment now is {formatted} XPI. "
            "Send less or combine coins first."
        )
        for call, args in (
            (fragmented.walletcreatefundednativepsbt, ([{dest: request}],)),
            (fragmented.sendtoaddress, (dest, request)),
            (fragmented.sendmany, ("", {dest: request - 1, a: 1})),
        ):
            assert_raises_rpc_error(-6, message, call, *args)
        assert_raises_rpc_error(
            -6, "insufficient confirmed native spendable funds",
            fragmented.walletcreatefundednativepsbt, [{dest: sum(coins) + 1}],
        )
        assert_equal(node.getrawmempool(), [])

        self.log.info("The setting is refused outside regtest")
        self.stop_node(0)
        for version in (2, 7):
            node.assert_start_raises_init_error(
                [
                    "-regtest=0",
                    "-testnet",
                    "-acceptnonstdtxn=0",
                    f"-wallettxversion={version}",
                ],
                "Error: -wallettxversion applies to regtest only.",
                match=ErrorMatch.PARTIAL_REGEX,
            )


if __name__ == "__main__":
    WalletSendVersion7Test().main()
