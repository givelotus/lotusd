# Copyright (c) 2014-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mempool limiting together/eviction with the wallet."""

from decimal import Decimal
from math import ceil

from test_framework.fees import legacy_cost, relay_fee
from test_framework.messages import XEC
from test_framework.p2p import P2PTxInvStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_fee_amount,
    assert_greater_than,
    assert_raises_rpc_error,
    fill_mempool,
)
from test_framework.wallet import DEFAULT_FEE_ATOMS, MiniWallet


class MempoolLimitTest(BitcoinTestFramework):
    legacy_xec_amounts = True
    setup_clean_chain = True
    num_nodes = 1
    noban_tx_relay = True
    extra_args = [
        [
            "-acceptnonstdtxn=1",
            "-maxmempool=5",
            "-spendzeroconfchange=0",
        ]
    ]
    supports_cli = False

    def test_mid_package_eviction(self):
        node = self.nodes[0]
        self.log.info(
            "Check a package where each parent passes the current mempoolminfee but would cause eviction before package submission terminates"
        )

        if self.is_chronik_compiled():
            # Turn ON chronik if it's been built. This allow to test tx handling
            # under various conditions without duplicating the complicated test.
            self.extra_args[0] = self.extra_args[0] + ["-chronik=1"]
            self.log.info("Running the tests with Chronik enabled")

        self.restart_node(0, extra_args=self.extra_args[0])

        # Restarting the node resets mempool minimum feerate
        assert_equal(node.getmempoolinfo()["mempoolminfee"], 0)

        fill_mempool(self, node, self.wallet)
        current_info = node.getmempoolinfo()
        mempoolmin_feerate = current_info["mempoolminfee"]

        package_hex = []
        # UTXOs to be spent by the ultimate child transaction
        parent_utxos = []

        evicted_size = 8000
        # Mempool transaction which is evicted due to being at the "bottom" of the mempool when the
        # mempool overflows and evicts by descendant score. It's important that the eviction doesn't
        # happen in the middle of package evaluation, as it can invalidate the coins cache.
        mempool_evicted_tx = self.wallet.send_self_transfer(
            from_node=node,
            fee=(mempoolmin_feerate / 1000) * evicted_size + Decimal("10"),
            target_size=evicted_size,
            confirmed_only=True,
        )
        # Already in mempool when package is submitted.
        assert mempool_evicted_tx["txid"] in node.getrawmempool()
        # The limit is on memory: measure what a transaction of a given size
        # takes on this node.
        usage_after = node.getmempoolinfo()["usage"]
        usage_per_byte = (usage_after - current_info["usage"]) / evicted_size
        remaining_usage = current_info["maxmempool"] - usage_after

        # This parent spends the above mempool transaction that exists when its inputs are first
        # looked up, but disappears later. It is rejected for being too low fee (but eligible for
        # reconsideration), and its inputs are cached. When the mempool transaction is evicted, its
        # coin is no longer available, but the cache could still contains the tx.
        cpfp_parent = self.wallet.create_self_transfer(
            utxo_to_spend=mempool_evicted_tx["new_utxo"],
            fee_rate=mempoolmin_feerate - Decimal("10"),
            confirmed_only=True,
        )
        package_hex.append(cpfp_parent["hex"])
        parent_utxos.append(cpfp_parent["new_utxo"])
        assert_equal(
            node.testmempoolaccept([cpfp_parent["hex"]])[0]["reject-reason"],
            "mempool min fee not met",
        )

        self.wallet.rescan_utxos()

        # Series of parents that don't need CPFP and are submitted individually. Each one is large and
        # high feerate, which means they should trigger eviction but not be evicted.
        # One fits in what is left of the memory limit, three do not.
        parent_size = int(remaining_usage / usage_per_byte / 2)
        num_big_parents = 3
        assert_greater_than(
            parent_size * usage_per_byte * num_big_parents,
            remaining_usage,
        )
        parent_fee = (100 * mempoolmin_feerate / 1000) * parent_size

        big_parent_txids = []
        for _ in range(num_big_parents):
            parent = self.wallet.create_self_transfer(
                fee=parent_fee, target_size=parent_size, confirmed_only=True
            )
            parent_utxos.append(parent["new_utxo"])
            package_hex.append(parent["hex"])
            big_parent_txids.append(parent["txid"])
            # There is room for each of these transactions independently
            # (the fee rate is far above the RPC's default safety cap)
            assert node.testmempoolaccept([parent["hex"]], 0)[0]["allowed"]

        # Create a child spending everything, bumping cpfp_parent just above mempool minimum
        # feerate. It's important not to bump too much as otherwise mempool_evicted_tx would not be
        # evicted, making this test much less meaningful.
        approx_child_vsize = self.wallet.create_self_transfer_multi(
            utxos_to_spend=parent_utxos
        )["tx"].billable_size()
        cpfp_fee = (mempoolmin_feerate / 1000) * (
            cpfp_parent["tx"].billable_size() + approx_child_vsize
        ) - cpfp_parent["fee"]
        # Specific number of satoshis to fit within a small window. The parent_cpfp + child package needs to be
        # - When there is mid-package eviction, high enough feerate to meet the new mempoolminfee
        # - When there is no mid-package eviction, low enough feerate to be evicted immediately after submission.
        magic_satoshis = 1200
        cpfp_satoshis = int(cpfp_fee * XEC) + magic_satoshis

        child = self.wallet.create_self_transfer_multi(
            utxos_to_spend=parent_utxos, fee_per_output=cpfp_satoshis
        )
        package_hex.append(child["hex"])

        # Package should be submitted, temporarily exceeding maxmempool, and then evicted.
        with node.assert_debug_log(expected_msgs=["rolling minimum fee bumped"]):
            assert_equal(
                node.submitpackage(package_hex)["package_msg"], "transaction failed"
            )

        # Maximum size must never be exceeded.
        assert_greater_than(
            node.getmempoolinfo()["maxmempool"], node.getmempoolinfo()["bytes"]
        )

        # Evicted transaction and its descendants must not be in mempool.
        resulting_mempool_txids = node.getrawmempool()
        assert mempool_evicted_tx["txid"] not in resulting_mempool_txids
        assert cpfp_parent["txid"] not in resulting_mempool_txids
        assert child["txid"] not in resulting_mempool_txids
        for txid in big_parent_txids:
            assert txid in resulting_mempool_txids

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        miniwallet = self.wallet

        # Generate coins needed to create transactions in the subtests (excluding coins used in fill_mempool).
        self.generate(miniwallet, 20)

        # A node asks every transaction for its cost at the indexed rate
        # (getfeerateinfo); nothing waives that, neither a package nor a
        # priority. A full mempool asks more: after it evicted transactions
        # it wants a rate per kilobyte above what the evicted ones paid, and
        # that is what a package can pay for a parent. `low_fee` is what the
        # node asks of one of the wallet's 100-byte transactions, the least
        # this test can pay, and `low_rate` the rate per kilobyte it makes.
        low_fee = Decimal(relay_fee(node, legacy_cost(100), margin=1)) / XEC
        low_rate = low_fee * 10
        self.log.info("Check that a mempool that evicted nothing asks no rate")
        assert_equal(node.getmempoolinfo()["mempoolminfee"], 0)

        fill_mempool(self, node, self.wallet)
        assert_greater_than(node.getmempoolinfo()["mempoolminfee"], low_rate)

        # Deliberately try to create a tx with a fee less than the minimum
        # mempool fee to assert that it does not get added to the mempool.
        # It pays what the indexed rate asks, so that is not what refuses it.
        self.log.info("Create a mempool tx that will not pass mempoolminfee")
        assert_raises_rpc_error(
            -26,
            "mempool min fee not met",
            miniwallet.send_self_transfer,
            from_node=node,
            fee=low_fee,
            confirmed_only=True,
        )

        self.log.info(
            "Check that submitpackage allows cpfp of a parent below mempool min feerate"
        )
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PTxInvStore())

        # Package with 2 parents and 1 child. One parent has a high feerate due
        # to modified fees, another is below the mempool minimum feerate but
        # bumped by the child. Both pay the indexed fee themselves.
        tx_poor = miniwallet.create_self_transfer(fee=low_fee, confirmed_only=True)
        tx_rich = miniwallet.create_self_transfer(fee=low_fee, confirmed_only=True)
        # The rolling minimum after eviction depends on how many flooding
        # transactions fit in the memory limit, so the delta that makes this
        # parent pay for itself is derived from it as well.
        rich_delta_sats = max(
            DEFAULT_FEE_ATOMS,
            ceil(
                2
                * node.getmempoolinfo()["mempoolminfee"]
                * tx_rich["tx"].billable_size()
                * XEC
                / 1000
            ),
        )
        node.prioritisetransaction(tx_rich["txid"], 0, rich_delta_sats)
        package_txns = [tx_rich, tx_poor]
        coins = [tx["new_utxo"] for tx in package_txns]
        # A first version of the child, to measure it.
        tx_child = miniwallet.create_self_transfer_multi(utxos_to_spend=coins)
        # Slab allocation changes how many flooding transactions fit in the
        # memory limit, and therefore the rolling minimum fee after eviction.
        # Keep this a real CPFP package at the observed minimum, rather than
        # relying on the fixed child fee to exceed that minimum by accident.
        package_vsize = tx_poor["tx"].billable_size() + tx_child["tx"].billable_size()
        mempoolmin_feerate = node.getmempoolinfo()["mempoolminfee"]
        child_fee_sats = max(
            int(tx_child["fee"] * XEC),
            ceil(2 * mempoolmin_feerate * package_vsize * XEC / 1000),
        )
        tx_child = miniwallet.create_self_transfer_multi(
            utxos_to_spend=coins, fee_per_output=child_fee_sats
        )
        assert_greater_than(mempoolmin_feerate, low_rate)
        assert_greater_than(
            (tx_poor["fee"] + tx_child["fee"]) * 1000 / package_vsize,
            mempoolmin_feerate,
        )
        package_txns.append(tx_child)

        submitpackage_result = node.submitpackage([tx["hex"] for tx in package_txns])
        assert_equal(submitpackage_result["package_msg"], "success")

        rich_parent_result = submitpackage_result["tx-results"][tx_rich["txid"]]
        poor_parent_result = submitpackage_result["tx-results"][tx_poor["txid"]]
        child_result = submitpackage_result["tx-results"][tx_child["txid"]]
        assert_equal(poor_parent_result["fees"]["base"], low_fee)
        assert_equal(rich_parent_result["fees"]["base"], low_fee)
        assert_equal(child_result["fees"]["base"], Decimal(child_fee_sats) / XEC)
        # The "rich" parent does not require CPFP so its effective feerate is
        # just its individual feerate.
        assert_fee_amount(
            low_fee + Decimal(rich_delta_sats) / XEC,
            tx_rich["tx"].billable_size(),
            rich_parent_result["fees"]["effective-feerate"],
        )
        assert_equal(
            rich_parent_result["fees"]["effective-includes"], [tx_rich["txid"]]
        )
        # The "poor" parent and child's effective feerates are the same,
        # composed of their total fees divided by their combined vsize.
        # Note that vsize == size in this test
        package_fees = poor_parent_result["fees"]["base"] + child_result["fees"]["base"]
        package_vsize = tx_poor["tx"].billable_size() + tx_child["tx"].billable_size()
        assert_fee_amount(
            package_fees, package_vsize, poor_parent_result["fees"]["effective-feerate"]
        )
        assert_fee_amount(
            package_fees, package_vsize, child_result["fees"]["effective-feerate"]
        )
        assert_equal(
            [tx_poor["txid"], tx_child["txid"]],
            poor_parent_result["fees"]["effective-includes"],
        )
        assert_equal(
            [tx_poor["txid"], tx_child["txid"]],
            child_result["fees"]["effective-includes"],
        )

        # The node will broadcast each transaction, still abiding by its peer's
        # fee filter
        peer.wait_for_broadcast([tx["txid"] for tx in package_txns])

        self.log.info(
            "Check a package that passes mempoolminfee but is evicted immediately after submission"
        )

        # Fill up the mempool until one of the package's transactions fits
        # in what remains and two do not. The limit is on memory, and how
        # much memory a transaction of a given size takes depends on the
        # node, so measure it on the first one.
        target_size_each = 50000
        max_mempool = node.getmempoolinfo()["maxmempool"]
        num_txs_to_almost_fill = (max_mempool - 90000) // 30000 + 1
        self.generate(miniwallet, num_txs_to_almost_fill)
        self.generate(node, 1)
        tx_size = 30000
        fee = node.getmempoolinfo()["mempoolminfee"] / 1000 * tx_size
        usage_before = node.getmempoolinfo()["usage"]
        miniwallet.send_self_transfer(from_node=node, target_size=tx_size, fee=fee)
        usage_per_byte = (node.getmempoolinfo()["usage"] - usage_before) / tx_size
        target_usage_each = int(target_size_each * usage_per_byte)
        while (
            remaining_mempool_bytes := max_mempool - node.getmempoolinfo()["usage"]
        ) > 1.9 * target_usage_each:
            miniwallet.send_self_transfer(from_node=node, target_size=tx_size, fee=fee)

        mempoolmin_feerate = node.getmempoolinfo()["mempoolminfee"]
        current_mempool = node.getrawmempool(verbose=False)
        worst_feerate_xecvb = Decimal("21000000000000")
        for txid in current_mempool:
            entry = node.getmempoolentry(txid)
            worst_feerate_xecvb = min(worst_feerate_xecvb, entry["fees"]["modified"])

        # Needs to be large enough to trigger eviction
        assert_greater_than(remaining_mempool_bytes, target_usage_each)
        assert_greater_than(target_usage_each * 2, remaining_mempool_bytes)

        # Should be a true CPFP: parent's feerate is just below mempool min feerate
        parent_fee = mempoolmin_feerate / 1000 * target_size_each - Decimal("10")
        # Parent + child is above mempool minimum feerate
        child_fee = worst_feerate_xecvb / 1000 * target_size_each - Decimal("10")
        # However, when eviction is triggered, these transactions should be at the bottom.
        # This assertion assumes parent and child are the same size.
        tx_parent_just_below = miniwallet.create_self_transfer(
            fee=parent_fee, target_size=target_size_each
        )
        tx_child_just_above = miniwallet.create_self_transfer(
            utxo_to_spend=tx_parent_just_below["new_utxo"],
            fee=child_fee,
            target_size=target_size_each,
        )
        assert tx_parent_just_below["txid"] not in node.getrawmempool()
        assert tx_child_just_above["txid"] not in node.getrawmempool()
        # This package ranks below the lowest tx in the mempool
        assert_greater_than(
            worst_feerate_xecvb,
            (parent_fee + child_fee)
            / (
                tx_parent_just_below["tx"].billable_size()
                + tx_child_just_above["tx"].billable_size()
            ),
        )
        assert_greater_than(
            mempoolmin_feerate,
            (parent_fee) / (tx_parent_just_below["tx"].billable_size()),
        )
        assert_greater_than(
            (parent_fee + child_fee)
            / (
                tx_parent_just_below["tx"].billable_size()
                + tx_child_just_above["tx"].billable_size()
            ),
            mempoolmin_feerate / 1000,
        )
        res = node.submitpackage(
            [tx_parent_just_below["hex"], tx_child_just_above["hex"]]
        )
        for txid in [tx_parent_just_below["txid"], tx_child_just_above["txid"]]:
            assert_equal(res["tx-results"][txid]["error"], "mempool full")

        self.test_mid_package_eviction()


if __name__ == "__main__":
    MempoolLimitTest().main()
