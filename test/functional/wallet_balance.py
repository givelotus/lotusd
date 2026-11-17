# Copyright (c) 2018-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet balance RPC methods."""

from decimal import Decimal

from test_framework.blocktools import (
    COINBASE_MATURITY,
    coinbase_reward,
    coinbase_rewards,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.key import ECKey
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.v7tx import native_keyhash_address
from test_framework.wallet_util import bytes_to_wif

# A key that no wallet holds. Node 0 watches its native address.
WATCHONLY_SECRET = bytes(range(1, 33))
WATCHONLY_KEY = ECKey()
WATCHONLY_KEY.set(WATCHONLY_SECRET, True)
ADDRESS_WATCHONLY = native_keyhash_address(bytes_to_wif(WATCHONLY_SECRET))


def create_transactions(node, address, amt, fees):
    # Create and sign raw transactions from node to address for amt.
    # Creates a transaction for each fee and returns an array
    # of the raw transactions.
    utxos = [u for u in node.listunspent(0) if u["spendable"]]

    # Create transactions
    inputs = []
    ins_total = 0
    for utxo in utxos:
        inputs.append({"txid": utxo["txid"], "vout": utxo["vout"]})
        ins_total += utxo["amount"]
        if ins_total >= amt + max(fees):
            break
    # make sure there was enough utxos
    assert ins_total >= amt + max(fees)

    txs = []
    for fee in fees:
        outputs = {address: amt}
        # prevent 0 change output
        if ins_total > amt + fee:
            outputs[node.getrawchangeaddress()] = ins_total - amt - fee
        raw_tx = node.createrawtransaction(inputs, outputs, 0)
        raw_tx = node.signrawtransactionwithwallet(raw_tx)
        assert_equal(raw_tx["complete"], True)
        txs.append(raw_tx)

    return txs


class WalletTest(BitcoinTestFramework):
    variants = {"default": {}, "descriptors": {"descriptors": True}}

    num_nodes = 2
    generate_pays_wallet = True
    setup_clean_chain = True
    noban_tx_relay = True

    requires = {"wallet"}

    def run_test(self):
        if not self.options.descriptors:
            # Tests legacy watchonly behavior which is not present (and does
            # not need to be tested) in descriptor wallets
            self.nodes[0].importpubkey(WATCHONLY_KEY.get_pubkey().get_bytes().hex())
            # Check that nodes don't own any UTXOs
            assert_equal(len(self.nodes[0].listunspent()), 0)
            assert_equal(len(self.nodes[1].listunspent()), 0)

            self.log.info("Check that only node 0 is watching an address")
            assert "watchonly" in self.nodes[0].getbalances()
            assert "watchonly" not in self.nodes[1].getbalances()

        self.log.info("Mining blocks ...")
        self.generate(self.nodes[0], 1)
        self.generate(self.nodes[1], 1)
        self.generatetoaddress(self.nodes[1], COINBASE_MATURITY + 1, ADDRESS_WATCHONLY)
        # Each coinbase claims the subsidy less its block's required underclaim:
        # d0 and d1 are what nodes 0 and 1 are short of 5,000 XPI.
        r0 = coinbase_reward(self.nodes[0], 1)
        r1 = coinbase_reward(self.nodes[1], 2)
        d0, d1 = 5000 - r0, 5000 - r1
        watch_trusted = coinbase_reward(self.nodes[0], 3)
        watch_immature = coinbase_rewards(
            self.nodes[0], 4, 3 + COINBASE_MATURITY
        )

        if not self.options.descriptors:
            # Tests legacy watchonly behavior which is not present (and does not
            # need to be tested) in descriptor wallets
            assert_equal(self.nodes[0].getbalances()["mine"]["trusted"], r0)
            assert_equal(self.nodes[0].getwalletinfo()["balance"], r0)
            assert_equal(self.nodes[1].getbalances()["mine"]["trusted"], r1)

            assert_equal(
                self.nodes[0].getbalances()["watchonly"]["immature"], watch_immature
            )
            assert "watchonly" not in self.nodes[1].getbalances()

            assert_equal(self.nodes[0].getbalance(), r0)
            assert_equal(self.nodes[1].getbalance(), r1)

        self.log.info("Test getbalance with different arguments")
        assert_equal(self.nodes[0].getbalance("*"), r0)
        assert_equal(self.nodes[0].getbalance("*", 1), r0)
        assert_equal(self.nodes[0].getbalance(minconf=1), r0)

        if not self.options.descriptors:
            assert_equal(
                self.nodes[0].getbalance(minconf=0, include_watchonly=True),
                r0 + watch_trusted,
            )
            assert_equal(self.nodes[0].getbalance("*", 1, True), r0 + watch_trusted)
        else:
            assert_equal(
                self.nodes[0].getbalance(minconf=0, include_watchonly=True), r0
            )
            assert_equal(self.nodes[0].getbalance("*", 1, True), r0)

        assert_equal(
            self.nodes[1].getbalance(minconf=0, include_watchonly=True), r1
        )

        # Send 40 BTC from 0 to 1 and 60 BTC from 1 to 0.
        txs = create_transactions(
            self.nodes[0], self.nodes[1].getnewaddress(), 4000, [Decimal("1")]
        )
        self.nodes[0].sendrawtransaction(txs[0]["hex"])
        # sending on both nodes is faster than waiting for propagation
        self.nodes[1].sendrawtransaction(txs[0]["hex"])

        self.sync_all()
        txs = create_transactions(
            self.nodes[1],
            self.nodes[0].getnewaddress(),
            6000,
            [Decimal("1"), Decimal("2")],
        )
        self.nodes[1].sendrawtransaction(txs[0]["hex"])
        # sending on both nodes is faster than waiting for propagation
        self.nodes[0].sendrawtransaction(txs[0]["hex"])
        self.sync_all()

        # First argument of getbalance must be set to "*"
        assert_raises_rpc_error(
            -32,
            'dummy first argument must be excluded or set to "*"',
            self.nodes[1].getbalance,
            "",
        )

        self.log.info("Test balances with unconfirmed inputs")

        # Before `test_balance()`, we have had two nodes with a balance of 50
        # each and then we:
        #
        # 1) Sent 40 from node A to node B with fee 0.01
        # 2) Sent 60 from node B to node A with fee 0.01
        #
        # Then we check the balances:
        #
        # 1) As is
        # 2) With transaction 2 from above with 2x the fee
        #
        # Prior to #16766, in this situation, the node would immediately report
        # a balance of 30 on node B as unconfirmed and trusted.
        #
        # After #16766, we show that balance as unconfirmed.
        #
        # The balance is indeed "trusted" and "confirmed" insofar as removing
        # the mempool transactions would return at least that much money. But
        # the algorithm after #16766 marks it as unconfirmed because the 'taint'
        # tracking of transaction trust for summing balances doesn't consider
        # which inputs belong to a user. In this case, the change output in
        # question could be "destroyed" by replace the 1st transaction above.
        #
        # The post #16766 behavior is correct; we shouldn't be treating those
        # funds as confirmed. If you want to rely on that specific UTXO existing
        # which has given you that balance, you cannot, as a third party
        # spending the other input would destroy that unconfirmed.
        #
        # For example, if the test transactions were:
        #
        # 1) Sent 40 from node A to node B with fee 0.01
        # 2) Sent 10 from node B to node A with fee 0.01
        #
        # Then our node would report a confirmed balance of 40 + 50 - 10 = 80
        # BTC, which is more than would be available if transaction 1 were
        # replaced.

        def test_balances(*, fee_node_1=0):
            # getbalances
            expected_balances_0 = {
                "mine": {
                    "immature": Decimal("0E-2"),
                    # change from node 0's send
                    "trusted": Decimal("999") - d0,
                    "untrusted_pending": Decimal("6000"),
                },
                "watchonly": {
                    "immature": watch_immature,
                    "trusted": watch_trusted,
                    "untrusted_pending": Decimal("0E-2"),
                },
            }
            expected_balances_1 = {
                "mine": {
                    "immature": Decimal("0E-2"),
                    # node 1's send had an unsafe input
                    "trusted": Decimal("0E-2"),
                    # Doesn't include output of node
                    # 0's send since it was spent
                    "untrusted_pending": Decimal("3000") - d1 - fee_node_1,
                }
            }
            if self.options.descriptors:
                del expected_balances_0["watchonly"]
            assert_equal(self.nodes[0].getbalances(), expected_balances_0)
            assert_equal(self.nodes[1].getbalances(), expected_balances_1)
            # getbalance without any arguments includes unconfirmed transactions, but not untrusted transactions
            # change from node 0's send
            assert_equal(self.nodes[0].getbalance(), Decimal("999") - d0)
            # node 1's send had an unsafe input
            assert_equal(self.nodes[1].getbalance(), Decimal("0"))
            # Same with minconf=0
            assert_equal(self.nodes[0].getbalance(minconf=0), Decimal("999") - d0)
            assert_equal(self.nodes[1].getbalance(minconf=0), Decimal("0"))
            # getbalance with a minconf incorrectly excludes coins that have been spent more recently than the minconf blocks ago
            # TODO: fix getbalance tracking of coin spentness depth
            assert_equal(self.nodes[0].getbalance(minconf=1), Decimal("0"))
            assert_equal(self.nodes[1].getbalance(minconf=1), Decimal("0"))
            # getunconfirmedbalance
            # output of node 1's spend
            assert_equal(self.nodes[0].getunconfirmedbalance(), Decimal("6000"))

            # Doesn't include output of node 0's send since it was spent
            assert_equal(
                self.nodes[1].getunconfirmedbalance(), Decimal("3000") - d1 - fee_node_1
            )
            # getwalletinfo.unconfirmed_balance
            assert_equal(
                self.nodes[0].getwalletinfo()["unconfirmed_balance"],
                Decimal("6000"),
            )
            assert_equal(
                self.nodes[1].getwalletinfo()["unconfirmed_balance"],
                Decimal("3000") - d1 - fee_node_1,
            )

        test_balances(fee_node_1=Decimal("1"))

        # In the original Core version of this test, Node 1 would've bumped
        # the fee by 0.01 here to resend, but this is XPI, so it has 1 XPI
        # left to spend on goods and services
        self.sync_all()

        self.log.info(
            "Test getbalance and getbalances.mine.untrusted_pending with conflicted"
            " unconfirmed inputs"
        )
        test_balances(fee_node_1=Decimal("1"))

        self.generatetoaddress(self.nodes[1], 1, ADDRESS_WATCHONLY)

        # balances are correct after the transactions are confirmed
        # node 1's send plus change from node 0's send
        balance_node0 = Decimal("6999") - d0
        # change from node 0's send
        balance_node1 = Decimal("2999") - d1
        assert_equal(self.nodes[0].getbalances()["mine"]["trusted"], balance_node0)
        assert_equal(self.nodes[1].getbalances()["mine"]["trusted"], balance_node1)
        assert_equal(self.nodes[0].getbalance(), balance_node0)
        assert_equal(self.nodes[1].getbalance(), balance_node1)

        # Send total balance away from node 1
        txs = create_transactions(
            self.nodes[1],
            self.nodes[0].getnewaddress(),
            Decimal("2997"),
            [Decimal("1")],
        )
        self.nodes[1].sendrawtransaction(txs[0]["hex"])
        self.generatetoaddress(self.nodes[1], 2, ADDRESS_WATCHONLY)

        # getbalance with a minconf incorrectly excludes coins that have been spent more recently than the minconf blocks ago
        # TODO: fix getbalance tracking of coin spentness depth
        # getbalance with minconf=3 should still show the old balance
        assert_equal(self.nodes[1].getbalance(minconf=3), Decimal("0"))

        # getbalance with minconf=2 will show the new balance.
        assert_equal(self.nodes[1].getbalance(minconf=2), Decimal("1") - d1)

        # check mempool transactions count for wallet unconfirmed balance after
        # dynamically loading the wallet.
        before = self.nodes[1].getbalances()["mine"]["untrusted_pending"]
        dst = self.nodes[1].getnewaddress()
        self.nodes[1].unloadwallet(self.default_wallet_name)
        self.nodes[0].sendtoaddress(dst, 10)
        self.sync_all()
        self.nodes[1].loadwallet(self.default_wallet_name)
        after = self.nodes[1].getbalances()["mine"]["untrusted_pending"]
        assert_equal(before + Decimal("10"), after)

        # Create a wallet txs which is not added to the mempool
        txid = self.nodes[0].createwallettransaction(
            self.nodes[0].getnewaddress(), 9900
        )

        self.log.info("Check that wallet txs not in the mempool are untrusted")
        assert txid not in self.nodes[0].getrawmempool()
        assert_equal(self.nodes[0].gettransaction(txid)["trusted"], False)
        assert_equal(self.nodes[0].getbalance(minconf=0), 0)

        self.log.info("Test replacement and reorg of non-mempool tx")
        tx_orig = self.nodes[0].gettransaction(txid)["hex"]
        # Increase fee by 1 coin
        tx_replace = tx_orig.replace(
            (99 * 10**8).to_bytes(8, "little", signed=True).hex(),
            (98 * 10**8).to_bytes(8, "little", signed=True).hex(),
        )
        tx_replace = self.nodes[0].signrawtransactionwithwallet(tx_replace)["hex"]
        # Total balance is given by the sum of outputs of the tx
        total_amount = sum(
            [o["value"] for o in self.nodes[0].decoderawtransaction(tx_replace)["vout"]]
        )
        self.sync_all()
        self.nodes[1].sendrawtransaction(hexstring=tx_replace, maxfeerate=0)

        # Now confirm tx_replace
        block_reorg = self.generatetoaddress(self.nodes[1], 1, ADDRESS_WATCHONLY)[0]
        assert_equal(self.nodes[0].getbalance(minconf=0), total_amount)

        self.log.info("Put txs back into the mempool of nodes")
        self.nodes[0].invalidateblock(block_reorg)
        self.nodes[1].invalidateblock(block_reorg)

        # Now confirm tx_orig
        self.restart_node(1, ["-persistmempool=0"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.nodes[1].sendrawtransaction(tx_orig)
        self.generatetoaddress(self.nodes[1], 1, ADDRESS_WATCHONLY)
        # The reorg recovered our fee of 1 coin
        assert_equal(self.nodes[0].getbalance(minconf=0), total_amount + 100)


if __name__ == "__main__":
    WalletTest().main()
