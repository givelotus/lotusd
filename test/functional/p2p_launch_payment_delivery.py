#!/usr/bin/env python3
# Copyright (c) 2026 The Lotus developers
# Distributed under the MIT software license, see COPYING.
"""A payment reaches the miner whatever tips the two nodes are on.

Transactions are announced by short ids keyed on the announcer's tip. Two
default nodes on the launch rules, a wallet node and a miner:

- the nodes hold competing blocks at one height: a payment submitted on the
  wallet node reaches the miner during the tie and the miner mines it;
- the wallet node is one block ahead of the miner;
- the wallet node is two blocks behind the miner;
- a payment accepted while the wallet node has no peers is announced as soon
  as the miner connects, also after the wallet node restarted.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class LaunchPaymentDeliveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [
                "-testdisablehighbandwidthshorttx=0",
                "-coinbaseversion=7",
                "-gbtwithoutpeers=1",
            ]
        ] * 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def pay(self):
        sender = self.nodes[0]
        dest = self.wallet.getnewaddress("payment", "native")
        prepared = self.wallet.walletcreatefundednativepsbt([{dest: Decimal("1")}])
        signed = self.wallet.walletprocesspsbt(prepared["psbt"], True, "DEFAULT")
        assert_equal(signed["complete"], True)
        return sender.sendrawtransaction(sender.finalizepsbt(signed["psbt"])["hex"])

    def wait_for_payment(self, txid):
        miner = self.nodes[1]
        # Well inside the 10 to 15 minutes of the rebroadcast timer.
        self.wait_until(lambda: txid in miner.getrawmempool(), timeout=30)

    def pay_across_tips(self, sender_tip):
        """Pay while the sender's tip is not one the miner indexes."""
        miner = self.nodes[1]
        with miner.assert_debug_log(
            [f"relay epoch {sender_tip} "], unexpected_msgs=["unknown epoch"]
        ):
            txid = self.pay()
            self.wait_for_payment(txid)
        assert_equal(self.nodes[0].getbestblockhash(), sender_tip)
        block = self.generatetoaddress(
            miner, 1, self.miner_address, sync_fun=self.no_op
        )[0]
        assert txid in miner.getblock(block)["tx"]

    def mine_payment(self, txid):
        miner = self.nodes[1]
        block = self.generatetoaddress(miner, 1, self.miner_address)[0]
        assert txid in miner.getblock(block)["tx"]
        assert_equal(self.nodes[0].getrawmempool(), [])

    def run_test(self):
        sender, miner = self.nodes
        self.wallet = sender.get_wallet_rpc(self.default_wallet_name)
        address = self.wallet.getnewaddress("fund", "native")
        self.miner_address = miner.get_wallet_rpc(
            self.default_wallet_name
        ).getnewaddress("mine", "native")
        self.generatetoaddress(sender, 120, address)

        self.log.info("Competing blocks at one height")
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(sender, 1, address, sync_fun=self.no_op)
        self.generatetoaddress(miner, 1, self.miner_address, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: len(miner.getchaintips()) == 2)
        self.wait_until(lambda: len(sender.getchaintips()) == 2)
        assert sender.getbestblockhash() != miner.getbestblockhash()
        assert_equal(sender.getblockcount(), miner.getblockcount())
        self.pay_across_tips(sender.getbestblockhash())
        self.sync_blocks()

        self.log.info("The sender is one block ahead of the miner")
        ahead = self.generatetoaddress(sender, 1, address)[0]
        miner.invalidateblock(ahead)
        assert_equal(miner.getblockcount() + 1, sender.getblockcount())
        txid = self.pay()
        self.wait_for_payment(txid)
        assert_equal(sender.getbestblockhash(), ahead)
        miner.reconsiderblock(ahead)
        self.sync_blocks()
        self.mine_payment(txid)

        self.log.info("The sender is two blocks behind the miner")
        blocks = self.generatetoaddress(miner, 2, self.miner_address)
        sender.invalidateblock(blocks[0])
        assert_equal(sender.getblockcount() + 2, miner.getblockcount())
        txid = self.pay()
        self.wait_for_payment(txid)
        sender.reconsiderblock(blocks[0])
        self.sync_blocks()
        self.mine_payment(txid)

        self.log.info("A payment accepted with no peers leaves on connection")
        self.disconnect_nodes(0, 1)
        txid = self.pay()
        assert_equal(sender.getmempoolentry(txid)["unbroadcast"], True)
        self.connect_nodes(0, 1)
        self.wait_for_payment(txid)
        self.wait_until(lambda: not sender.getmempoolentry(txid)["unbroadcast"])
        self.mine_payment(txid)

        self.log.info("And after a restart of the node that holds it")
        self.disconnect_nodes(0, 1)
        txid = self.pay()
        self.restart_node(0)
        self.wallet = sender.get_wallet_rpc(self.default_wallet_name)
        assert_equal(sender.getmempoolentry(txid)["unbroadcast"], True)
        self.connect_nodes(0, 1)
        self.wait_for_payment(txid)
        self.mine_payment(txid)


if __name__ == "__main__":
    LaunchPaymentDeliveryTest().main()
