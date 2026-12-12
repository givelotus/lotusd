# Copyright (c) 2014-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the wallet accounts properly when there is a double-spend conflict."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, coinbase_value, find_output


class TxnMallTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    variants = {"default": {}, "mineblock": {"mine_block": True}}

    num_nodes = 3
    extra_args = [["-noparkdeepreorg"], ["-noparkdeepreorg"], []]
    supports_cli = False

    requires = {"wallet"}

    def add_options(self, parser):
        parser.add_argument(
            "--mineblock",
            dest="mine_block",
            default=False,
            action="store_true",
            help="Test double-spend of 1-confirmed transaction",
        )

    def setup_network(self):
        # Start with split network:
        super().setup_network()
        self.disconnect_nodes(1, 2)

    def run_test(self):
        # Every node starts with the matured coinbases it mined.
        starting_balance = self.nodes[0].getbalance()
        node1_starting_balance = self.nodes[1].getbalance()
        assert starting_balance > 0
        assert node1_starting_balance > 0

        # The coinbases that two more blocks mature, and what they pay.
        start_height = self.nodes[0].getblockcount()
        matured_reward_1 = coinbase_value(
            self.nodes[0], self.nodes[0].getblockhash(start_height - 99)
        )
        matured_reward_2 = coinbase_value(
            self.nodes[0], self.nodes[0].getblockhash(start_height - 98)
        )

        # All nodes should be out of IBD.
        # If the nodes are not all out of IBD, that can interfere with
        # blockchain sync later in the test when nodes are connected, due to
        # timing issues.
        for n in self.nodes:
            assert n.getblockchaininfo()["initialblockdownload"] is False

        assert self.nodes[2].getbalance() > 0

        # Assign coins to foo and bar addresses:
        node0_address_foo = self.nodes[0].getnewaddress()
        foo_amount = starting_balance - 31000000
        fund_foo_txid = self.nodes[0].sendtoaddress(node0_address_foo, foo_amount)
        fund_foo_tx = self.nodes[0].gettransaction(fund_foo_txid)

        node0_address_bar = self.nodes[0].getnewaddress()
        fund_bar_txid = self.nodes[0].sendtoaddress(node0_address_bar, 29000000)
        fund_bar_tx = self.nodes[0].gettransaction(fund_bar_txid)

        assert_equal(
            self.nodes[0].getbalance(),
            starting_balance + fund_foo_tx["fee"] + fund_bar_tx["fee"],
        )

        # Coins are sent to node1_address
        node1_address = self.nodes[1].getnewaddress()

        # First: use raw transaction API to send all of both coins but
        # 8,000,000 XEC to node1_address, but don't broadcast:
        doublespend_fee = Decimal("-2000")
        doublespend_amount = foo_amount + 29000000 - 8000000
        rawtx_input_0 = {}
        rawtx_input_0["txid"] = fund_foo_txid
        rawtx_input_0["vout"] = find_output(self.nodes[0], fund_foo_txid, foo_amount)
        rawtx_input_1 = {}
        rawtx_input_1["txid"] = fund_bar_txid
        rawtx_input_1["vout"] = find_output(self.nodes[0], fund_bar_txid, 29000000)
        inputs = [rawtx_input_0, rawtx_input_1]
        change_address = self.nodes[0].getnewaddress()
        outputs = {}
        outputs[node1_address] = doublespend_amount
        outputs[change_address] = (
            foo_amount + 29000000 - doublespend_amount + doublespend_fee
        )
        rawtx = self.nodes[0].createrawtransaction(inputs, outputs)
        doublespend = self.nodes[0].signrawtransactionwithwallet(rawtx)
        assert_equal(doublespend["complete"], True)

        # Create two spends using one coin each
        txid1 = self.nodes[0].sendtoaddress(node1_address, 40000000)
        txid2 = self.nodes[0].sendtoaddress(node1_address, 20000000)

        # Have node0 mine a block:
        if self.options.mine_block:
            self.generate(
                self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.nodes[0:2])
            )

        tx1 = self.nodes[0].gettransaction(txid1)
        tx2 = self.nodes[0].gettransaction(txid2)

        # Node0's balance should be starting balance, plus the reward of
        # another matured block, minus 40,000,000, minus 20,000,000, and minus
        # transaction fees:
        expected = starting_balance + fund_foo_tx["fee"] + fund_bar_tx["fee"]
        if self.options.mine_block:
            expected += matured_reward_1
        expected += tx1["amount"] + tx1["fee"]
        expected += tx2["amount"] + tx2["fee"]
        assert_equal(self.nodes[0].getbalance(), expected)

        if self.options.mine_block:
            assert_equal(tx1["confirmations"], 1)
            assert_equal(tx2["confirmations"], 1)
            # Node1's balance should be both transaction amounts:
            assert_equal(
                self.nodes[1].getbalance(),
                node1_starting_balance - tx1["amount"] - tx2["amount"],
            )
        else:
            assert_equal(tx1["confirmations"], 0)
            assert_equal(tx2["confirmations"], 0)

        # Now give doublespend and its parents to miner:
        self.nodes[2].sendrawtransaction(fund_foo_tx["hex"])
        self.nodes[2].sendrawtransaction(fund_bar_tx["hex"])
        doublespend_txid = self.nodes[2].sendrawtransaction(doublespend["hex"])
        # ... mine a block...
        block_hash = self.generate(self.nodes[2], 1, sync_fun=self.no_op)[0]

        expected_logs = [
            f"Transaction {doublespend_txid} (in block {block_hash}) conflicts with wallet transaction {txid1}",
            f"Transaction {doublespend_txid} (in block {block_hash}) conflicts with wallet transaction {txid2}",
        ]
        if not self.options.mine_block:
            # Additional logs for mempool removal
            expected_logs += [
                f"TransactionRemovedFromMempool: txid={txid1} reason=conflict",
                f"TransactionRemovedFromMempool: txid={txid2} reason=conflict",
            ]

        with self.nodes[0].assert_debug_log(expected_msgs=expected_logs):
            # Reconnect the split network, and sync chain:
            self.connect_nodes(1, 2)
            # Mine another block to make sure we sync
            self.generate(self.nodes[2], 1)
        assert_equal(self.nodes[0].gettransaction(doublespend_txid)["confirmations"], 2)

        # Re-fetch transaction info:
        tx1 = self.nodes[0].gettransaction(txid1)
        tx2 = self.nodes[0].gettransaction(txid2)

        # Both transactions should be conflicted
        assert_equal(tx1["confirmations"], -2)
        assert_equal(tx2["confirmations"], -2)

        # Node0's total balance should be starting balance, plus the rewards of
        # two more matured blocks, minus the double-spend, plus fees (which are
        # negative):
        expected = (
            starting_balance
            + matured_reward_1
            + matured_reward_2
            - doublespend_amount
            + fund_foo_tx["fee"]
            + fund_bar_tx["fee"]
            + doublespend_fee
        )
        assert_equal(self.nodes[0].getbalance(), expected)

        # Node1's balance should be its initial balance (25 block rewards)
        # plus the doublespend:
        assert_equal(
            self.nodes[1].getbalance(), node1_starting_balance + doublespend_amount
        )


if __name__ == "__main__":
    TxnMallTest().main()
