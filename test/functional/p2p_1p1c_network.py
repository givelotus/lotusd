# Copyright (c) 2024-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Test that 1p1c package submission allows a 1p1c package to propagate in a "network" of nodes. Send
various packages from different nodes on a network in which some nodes have already received some of
the transactions (and submitted them to mempool, kept them as orphans or rejected them as
too-low-feerate transactions). The packages should be received and accepted by all nodes.
"""

from decimal import Decimal
from math import ceil

from test_framework.fees import legacy_cost, relay_fee, tx_cost
from test_framework.messages import XEC, msg_tx
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, fill_mempool
from test_framework.wallet import MiniWallet, MiniWalletMode

# A node asks every transaction, in a package or not, for its cost at the
# indexed rate (getfeerateinfo). A full mempool asks more: once it evicted
# transactions it wants a rate per kilobyte above what the evicted ones paid
# (mempoolminfee), and that is what a child can pay for its parent. A "low
# fee" parent here pays exactly the indexed fee, which is less than the
# mempool's rate.


class PackageRelayTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    setup_clean_chain = True
    num_nodes = 4
    noban_tx_relay = True
    # Ordinary transaction relay: with Snowstorm on, a node relays through
    # its own exchange instead, which this test does not cover.
    extra_args = [["-acceptnonstdtxn=1", "-maxmempool=5", "-snowstorm=0"]] * num_nodes
    supports_cli = False

    def raise_network_minfee(self):
        filler_wallet = MiniWallet(self.nodes[0])
        fill_mempool(self, self.nodes[0], filler_wallet)

        self.log.debug("Wait for the network to sync mempools")
        self.sync_mempools()

        # Coalesced relay can announce only the surviving filler transactions.
        # Matching mempools then does not prove receivers have experienced an
        # eviction. Add bounded high-fee filler until that prerequisite holds.
        # The rate per kilobyte at which a 100-byte transaction spending one
        # coin pays exactly the indexed fee: the most, per byte, that any low
        # fee parent of this test pays.
        self.low_rate = 10 * self.indexed_fee(legacy_cost(100))
        for _ in range(self.num_nodes):
            infos = [node.getmempoolinfo() for node in self.nodes]
            if all(info["mempoolminfee"] > self.low_rate for info in infos):
                break
            filler_wallet.send_self_transfer(
                from_node=self.nodes[0],
                target_size=100_000,
                fee_rate=2 * max(info["mempoolminfee"] for info in infos),
            )
            self.sync_mempools()

        self.log.debug(
            "Check that all nodes' mempool minimum feerates are above what a low"
            " fee parent pays"
        )
        for node in self.nodes:
            assert_greater_than(node.getmempoolinfo()["mempoolminfee"], self.low_rate)

    def indexed_fee(self, cost):
        """What the nodes ask to relay a transaction of `cost`, in XEC."""
        return Decimal(relay_fee(self.nodes[0], cost, margin=1)) / XEC

    def create_basic_1p1c(self, wallet):
        # Measure the wallet's transaction, then pay exactly the indexed fee.
        coin = wallet.get_utxo(confirmed_only=True)
        tester = wallet.create_self_transfer(utxo_to_spend=coin)
        low_fee_parent = wallet.create_self_transfer(
            utxo_to_spend=coin, fee=self.indexed_fee(tx_cost(tester["tx"]))
        )
        minfees = [node.getmempoolinfo()["mempoolminfee"] for node in self.nodes]
        assert_greater_than(
            min(minfees),
            low_fee_parent["fee"] * 1000 / low_fee_parent["tx"].billable_size(),
        )
        # The child is as large as the parent and pays six times the highest
        # mempool rate, which makes the two together pay about three times it.
        high_fee_child = wallet.create_self_transfer(
            utxo_to_spend=low_fee_parent["new_utxo"], fee_rate=6 * max(minfees)
        )
        package_hex_basic = [low_fee_parent["hex"], high_fee_child["hex"]]
        return package_hex_basic, low_fee_parent["tx"], high_fee_child["tx"]

    def create_package_2outs(self, wallet):
        # First create a tester tx to see the vsize, and then adjust the fees
        utxo_for_2outs = wallet.get_utxo(confirmed_only=True)

        low_fee_parent_2outs_tester = wallet.create_self_transfer_multi(
            utxos_to_spend=[utxo_for_2outs],
            num_outputs=2,
        )

        # Pay exactly the indexed fee, half on each output, rounded up. The
        # goal is to be relayable alone and below the mempool min feerate.
        fee_2outs = ceil(
            relay_fee(
                self.nodes[0], tx_cost(low_fee_parent_2outs_tester["tx"]), margin=1
            )
            / 2
        )

        low_fee_parent_2outs = wallet.create_self_transfer_multi(
            utxos_to_spend=[utxo_for_2outs],
            num_outputs=2,
            fee_per_output=fee_2outs,
        )

        # Now create the child
        high_fee_child_2outs = wallet.create_self_transfer_multi(
            utxos_to_spend=low_fee_parent_2outs["new_utxos"][::-1],
            fee_per_output=fee_2outs * 999,
        )
        package_vsize = (
            low_fee_parent_2outs["tx"].billable_size()
            + high_fee_child_2outs["tx"].billable_size()
        )
        minfees = [node.getmempoolinfo()["mempoolminfee"] for node in self.nodes]
        # Retained allocator chunks change the eviction threshold. Size CPFP
        # against the measured minimum instead of assuming a fixed fee clears it.
        child_fee = max(
            fee_2outs * 100,
            ceil(2 * max(minfees) * package_vsize * XEC / 1000),
        )
        high_fee_child_2outs = wallet.create_self_transfer_multi(
            utxos_to_spend=low_fee_parent_2outs["new_utxos"][::-1],
            fee_per_output=child_fee,
        )
        assert_greater_than(
            min(minfees),
            low_fee_parent_2outs["fee"]
            * 1000
            / low_fee_parent_2outs["tx"].billable_size(),
        )
        assert_greater_than(
            (low_fee_parent_2outs["fee"] + high_fee_child_2outs["fee"])
            * 1000
            / package_vsize,
            max(minfees),
        )
        return (
            [low_fee_parent_2outs["hex"], high_fee_child_2outs["hex"]],
            low_fee_parent_2outs["tx"],
            high_fee_child_2outs["tx"],
        )

    def create_package_2p1c(self, wallet):
        mempool_min_fee = self.nodes[0].getmempoolinfo()["mempoolminfee"]
        parent1 = wallet.create_self_transfer(
            fee_rate=mempool_min_fee * 2, confirmed_only=True
        )
        parent2 = wallet.create_self_transfer(
            fee_rate=mempool_min_fee * 3, confirmed_only=True
        )
        # The child pays ten times the mempool's rate for its own size.
        child_utxos = [parent1["new_utxo"], parent2["new_utxo"]]
        child_size = wallet.create_self_transfer_multi(utxos_to_spend=child_utxos)[
            "tx"
        ].billable_size()
        child = wallet.create_self_transfer_multi(
            utxos_to_spend=child_utxos,
            fee_per_output=ceil(10 * mempool_min_fee * XEC * child_size / 1000),
        )
        return (
            [parent1["hex"], parent2["hex"], child["hex"]],
            parent1["tx"],
            parent2["tx"],
            child["tx"],
        )

    def create_packages(self):
        # 1: Basic 1-parent-1-child package, parent 1sat/vB, child 999sat/vB
        package_hex_1, parent_1, child_1 = self.create_basic_1p1c(self.wallet)

        # 2: same as 1, parent's txid is the same as its wtxid.
        package_hex_2, parent_2, child_2 = self.create_basic_1p1c(self.wallet_p2pk)

        # 3: 2-parent-1-child package. Both parents are above mempool min feerate. No package submission happens.
        # We require packages to be child-with-unconfirmed-parents and only allow 1-parent-1-child packages.
        package_hex_3, parent_31, _parent_32, child_3 = self.create_package_2p1c(
            self.wallet
        )

        # 4: parent + child package where the child spends 2 different outputs from the parent.
        package_hex_4, parent_4, child_4 = self.create_package_2outs(self.wallet)

        # Assemble return results
        packages_to_submit = [
            package_hex_1,
            package_hex_2,
            package_hex_3,
            package_hex_4,
        ]
        # node0: sender
        # node1: pre-received the children (orphan)
        # node3: pre-received the parents (too low fee)
        # All nodes receive parent_31 ahead of time.
        txns_to_send = [
            [],
            [child_1, child_2, parent_31, child_3, child_4],
            [parent_31],
            [parent_1, parent_2, parent_31, parent_4],
        ]

        return packages_to_submit, txns_to_send

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[1])
        self.wallet_p2pk = MiniWallet(self.nodes[2], mode=MiniWalletMode.RAW_P2PK)
        self.generate(self.wallet_p2pk, 10)
        self.generate(self.wallet, 120)

        self.log.info(
            "Fill mempools with large transactions to raise mempool minimum feerates"
        )
        self.raise_network_minfee()

        # Create the transactions.
        self.wallet.rescan_utxos(include_mempool=True)
        packages_to_submit, transactions_to_presend = self.create_packages()

        self.peers = [
            self.nodes[i].add_p2p_connection(P2PInterface())
            for i in range(self.num_nodes)
        ]

        self.log.info("Pre-send some transactions to nodes")
        for i, peer in enumerate(self.peers):
            for tx in transactions_to_presend[i]:
                peer.send_and_ping(msg_tx(tx))

        # Disconnect python peers to clear outstanding orphan requests with
        # them, avoiding timeouts. We are only interested in the syncing
        # behavior between real nodes.
        for i in range(self.num_nodes):
            self.nodes[i].disconnect_p2ps()

        self.log.info("Submit full packages to node0")
        for package_hex in packages_to_submit:
            submitpackage_result = self.nodes[0].submitpackage(package_hex)
            self.log.debug(f"submitpackage: {submitpackage_result}")
            assert_equal(submitpackage_result["package_msg"], "success")

        self.log.info("Wait for mempools to sync")
        self.sync_mempools()


if __name__ == "__main__":
    PackageRelayTest().main()
