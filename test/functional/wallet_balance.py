# Copyright (c) 2018-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet balance RPC methods."""

from decimal import Decimal

from test_framework.address import ADDRESS_ECREG_UNSPENDABLE as ADDRESS_WATCHONLY
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    coinbase_value,
)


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
    legacy_xec_amounts = True
    variants = {"default": {}, "descriptors": {"descriptors": True}}

    num_nodes = 2
    setup_clean_chain = True
    noban_tx_relay = True

    requires = {"wallet"}

    def run_test(self):
        if not self.options.descriptors:
            # Tests legacy watchonly behavior which is not present (and does
            # not need to be tested) in descriptor wallets
            self.nodes[0].importaddress(ADDRESS_WATCHONLY)
            # Check that nodes don't own any UTXOs
            assert_equal(len(self.nodes[0].listunspent()), 0)
            assert_equal(len(self.nodes[1].listunspent()), 0)

            self.log.info("Check that only node 0 is watching an address")
            assert "watchonly" in self.nodes[0].getbalances()
            assert "watchonly" not in self.nodes[1].getbalances()

        self.log.info("Mining blocks ...")
        [block_0] = self.generate(self.nodes[0], 1)
        [block_1] = self.generate(self.nodes[1], 1)
        watchonly_blocks = self.generatetoaddress(
            self.nodes[1], COINBASE_MATURITY + 1, ADDRESS_WATCHONLY
        )
        # What each block paid to its miner. The first watch-only coinbase has
        # matured; the rest are immature.
        reward_0 = coinbase_value(self.nodes[0], block_0)
        reward_1 = coinbase_value(self.nodes[0], block_1)
        watchonly_trusted = coinbase_value(self.nodes[0], watchonly_blocks[0])
        watchonly_immature = sum(
            coinbase_value(self.nodes[0], block) for block in watchonly_blocks[1:]
        )
        # Fees of the transactions below, in the display unit.
        fee_0 = Decimal("1000")
        fee_1 = Decimal("1000")
        # Node 1 sends more than its own coinbase holds, so its send has to
        # spend the unconfirmed coin it received from node 0.
        send_0 = Decimal("40000000")
        send_1 = reward_1 + Decimal("10000000")
        # Change of node 0's send, and of node 1's send (unconfirmed input).
        change_0 = reward_0 - send_0 - fee_0
        change_1 = send_0 + reward_1 - send_1 - fee_1

        if not self.options.descriptors:
            # Tests legacy watchonly behavior which is not present (and does not
            # need to be tested) in descriptor wallets
            assert_equal(self.nodes[0].getbalances()["mine"]["trusted"], reward_0)
            assert_equal(self.nodes[0].getwalletinfo()["balance"], reward_0)
            assert_equal(self.nodes[1].getbalances()["mine"]["trusted"], reward_1)

            assert_equal(
                self.nodes[0].getbalances()["watchonly"]["immature"],
                watchonly_immature,
            )
            assert "watchonly" not in self.nodes[1].getbalances()

            assert_equal(self.nodes[0].getbalance(), reward_0)
            assert_equal(self.nodes[1].getbalance(), reward_1)

        self.log.info("Test getbalance with different arguments")
        assert_equal(self.nodes[0].getbalance("*"), reward_0)
        assert_equal(self.nodes[0].getbalance("*", 1), reward_0)
        assert_equal(self.nodes[0].getbalance(minconf=1), reward_0)

        if not self.options.descriptors:
            assert_equal(
                self.nodes[0].getbalance(minconf=0, include_watchonly=True),
                reward_0 + watchonly_trusted,
            )
            assert_equal(
                self.nodes[0].getbalance("*", 1, True), reward_0 + watchonly_trusted
            )
        else:
            assert_equal(
                self.nodes[0].getbalance(minconf=0, include_watchonly=True), reward_0
            )
            assert_equal(self.nodes[0].getbalance("*", 1, True), reward_0)

        assert_equal(
            self.nodes[1].getbalance(minconf=0, include_watchonly=True), reward_1
        )

        # Send 40 BTC from 0 to 1 and 60 BTC from 1 to 0.
        txs = create_transactions(
            self.nodes[0], self.nodes[1].getnewaddress(), send_0, [fee_0]
        )
        self.nodes[0].sendrawtransaction(txs[0]["hex"])
        # sending on both nodes is faster than waiting for propagation
        self.nodes[1].sendrawtransaction(txs[0]["hex"])

        self.sync_all()
        txs = create_transactions(
            self.nodes[1],
            self.nodes[0].getnewaddress(),
            send_1,
            [fee_1, 2 * fee_1],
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

        def test_balances():
            # getbalances
            expected_balances_0 = {
                "mine": {
                    "immature": Decimal("0E-2"),
                    # change from node 0's send
                    "trusted": change_0,
                    "untrusted_pending": send_1,
                },
                "watchonly": {
                    "immature": watchonly_immature,
                    "trusted": watchonly_trusted,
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
                    "untrusted_pending": change_1,
                }
            }
            if self.options.descriptors:
                del expected_balances_0["watchonly"]
            assert_equal(self.nodes[0].getbalances(), expected_balances_0)
            assert_equal(self.nodes[1].getbalances(), expected_balances_1)
            # getbalance without any arguments includes unconfirmed transactions, but not untrusted transactions
            # change from node 0's send
            assert_equal(self.nodes[0].getbalance(), change_0)
            # node 1's send had an unsafe input
            assert_equal(self.nodes[1].getbalance(), Decimal("0"))
            # Same with minconf=0
            assert_equal(self.nodes[0].getbalance(minconf=0), change_0)
            assert_equal(self.nodes[1].getbalance(minconf=0), Decimal("0"))
            # getbalance with a minconf incorrectly excludes coins that have been spent more recently than the minconf blocks ago
            # TODO: fix getbalance tracking of coin spentness depth
            assert_equal(self.nodes[0].getbalance(minconf=1), Decimal("0"))
            assert_equal(self.nodes[1].getbalance(minconf=1), Decimal("0"))
            # getunconfirmedbalance
            # output of node 1's spend
            assert_equal(self.nodes[0].getunconfirmedbalance(), send_1)

            # Doesn't include output of node 0's send since it was spent
            assert_equal(self.nodes[1].getunconfirmedbalance(), change_1)
            # getwalletinfo.unconfirmed_balance
            assert_equal(
                self.nodes[0].getwalletinfo()["unconfirmed_balance"],
                send_1,
            )
            assert_equal(
                self.nodes[1].getwalletinfo()["unconfirmed_balance"],
                change_1,
            )

        test_balances()

        # In the original Core version of this test, Node 1 would've bumped
        # the fee by 0.01 here to resend, but this is XEC, so it has 10000 XEC
        # left to spend on goods and services
        self.sync_all()

        self.log.info(
            "Test getbalance and getbalances.mine.untrusted_pending with conflicted"
            " unconfirmed inputs"
        )
        test_balances()

        self.generatetoaddress(self.nodes[1], 1, ADDRESS_WATCHONLY)

        # balances are correct after the transactions are confirmed
        # node 1's send plus change from node 0's send
        balance_node0 = change_0 + send_1
        # change from node 1's send
        balance_node1 = change_1
        assert_equal(self.nodes[0].getbalances()["mine"]["trusted"], balance_node0)
        assert_equal(self.nodes[1].getbalances()["mine"]["trusted"], balance_node1)
        assert_equal(self.nodes[0].getbalance(), balance_node0)
        assert_equal(self.nodes[1].getbalance(), balance_node1)

        # Send total balance away from node 1, but 10,000
        remainder = Decimal("10000")
        txs = create_transactions(
            self.nodes[1],
            self.nodes[0].getnewaddress(),
            balance_node1 - fee_1 - remainder,
            [fee_1],
        )
        self.nodes[1].sendrawtransaction(txs[0]["hex"])
        self.generatetoaddress(self.nodes[1], 2, ADDRESS_WATCHONLY)

        # getbalance with a minconf incorrectly excludes coins that have been spent more recently than the minconf blocks ago
        # TODO: fix getbalance tracking of coin spentness depth
        # getbalance with minconf=3 should still show the old balance
        assert_equal(self.nodes[1].getbalance(minconf=3), Decimal("0"))

        # getbalance with minconf=2 will show the new balance.
        assert_equal(self.nodes[1].getbalance(minconf=2), remainder)

        # check mempool transactions count for wallet unconfirmed balance after
        # dynamically loading the wallet.
        before = self.nodes[1].getbalances()["mine"]["untrusted_pending"]
        dst = self.nodes[1].getnewaddress()
        self.nodes[1].unloadwallet(self.default_wallet_name)
        self.nodes[0].sendtoaddress(dst, 100000)
        self.sync_all()
        self.nodes[1].loadwallet(self.default_wallet_name)
        after = self.nodes[1].getbalances()["mine"]["untrusted_pending"]
        assert_equal(before + Decimal("100000"), after)

        # Create a wallet txs which is not added to the mempool. It spends
        # all that node 0 has, bar 1,000,000.
        wallet_tx_amount = self.nodes[0].getbalance(minconf=0) - Decimal("1000000")
        txid = self.nodes[0].createwallettransaction(
            self.nodes[0].getnewaddress(), wallet_tx_amount
        )

        self.log.info("Check that wallet txs not in the mempool are untrusted")
        assert txid not in self.nodes[0].getrawmempool()
        assert_equal(self.nodes[0].gettransaction(txid)["trusted"], False)
        assert_equal(self.nodes[0].getbalance(minconf=0), 0)

        self.log.info("Test replacement and reorg of non-mempool tx")
        tx_orig = self.nodes[0].gettransaction(txid)["hex"]
        # Increase fee by 1 coin
        tx_replace = tx_orig.replace(
            int(wallet_tx_amount * 100).to_bytes(8, "little", signed=True).hex(),
            int((wallet_tx_amount - 1000000) * 100)
            .to_bytes(8, "little", signed=True)
            .hex(),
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
        assert_equal(self.nodes[0].getbalance(minconf=0), total_amount + 1000000)


if __name__ == "__main__":
    WalletTest().main()
