// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/merkle.h>
#include <lotus_v2/commitment.h>
#include <stdexcept>
#include <lotus_v2/mempool_overlay.h>
#include <node/miner.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/mining.h>
#include <test/util/parallel_range.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstring>
#include <future>
#include <random>
#include <thread>
#include <vector>

namespace {

CTransactionRef MakeTestCoinbaseTx(int height, Amount value) {
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint();
    mtx.vin[0].scriptSig =
        CScript() << height << OP_0 << std::vector<uint8_t>(64, 0x42);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = value;
    mtx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return MakeTransactionRef(std::move(mtx));
}

CTransactionRef MakeTestSpendTx(const COutPoint &prevout, uint32_t locktime,
                                Amount value_out, size_t num_outputs = 1) {
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.nLockTime = locktime;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = prevout;
    mtx.vin[0].scriptSig =
        CScript() << std::vector<uint8_t>(64, uint8_t(locktime & 0xff));
    mtx.vout.resize(num_outputs);
    for (size_t i = 0; i < num_outputs; ++i) {
        mtx.vout[i].nValue = value_out / int64_t(num_outputs);
        mtx.vout[i].scriptPubKey =
            CScript() << OP_DUP << OP_HASH160
                      << std::vector<uint8_t>(20, uint8_t((locktime + i) & 0xff))
                      << OP_EQUALVERIFY << OP_CHECKSIG;
    }
    return MakeTransactionRef(std::move(mtx));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mempool_overlay_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(replacing_a_coin_replaces_only_its_leaf) {
    // An interior node's key is the key of its first leaf. Replacing the coin
    // with that key must replace the leaf, not the node above it, both in the
    // shared tree and in an overlay arena over it.
    using namespace lotus::v2;
    Hash32 branch{};
    branch.fill(0x11);
    std::vector<lotus::v2::Coin> coins(16);
    std::shared_ptr<const SmtNode> tree;
    for (size_t i = 0; i < coins.size(); ++i) {
        coins[i].outpoint.tx_id[0] = static_cast<uint8_t>(i);
        coins[i].output.value = 100 + i;
        coins[i].output.branches = {branch};
        coins[i].output.paths = {{0}};
        SmtInsert(tree, coins[i]);
    }
    for (const auto &coin : coins) {
        auto changed = coin;
        changed.output.value += 1000;
        std::shared_ptr<const SmtNode> fresh;
        for (const auto &other : coins) {
            SmtInsert(fresh, other.outpoint == coin.outpoint ? changed : other);
        }
        auto updated = tree;
        SmtInsert(updated, changed);
        BOOST_CHECK(SmtRoot(updated) == SmtRoot(fresh));
        BOOST_CHECK_EQUAL(updated->count, coins.size());
        UtxoOverlayArena arena(tree);
        arena.InsertCoin(changed);
        BOOST_CHECK(SmtRoot(arena.GetSmtRoot()) == SmtRoot(fresh));
        BOOST_CHECK_EQUAL(arena.GetSmtRoot()->count, coins.size());
    }
}

namespace {
// A native coin whose outpoint is (`tx_id`, `index`).
lotus::v2::Coin OneBranchCoin(const lotus::v2::Hash &tx_id, uint32_t index,
                              uint64_t value) {
    lotus::v2::Coin coin;
    coin.outpoint.tx_id = tx_id;
    coin.outpoint.index = index;
    coin.output.value = value;
    lotus::v2::Hash32 branch{};
    branch.fill(0x11);
    coin.output.branches = {branch};
    coin.output.paths = {{0}};
    return coin;
}

// The root of `coins` from the scalar reference model, which rebuilds the
// tree from the complete set.
lotus::v2::Hash ModelRoot(const std::vector<lotus::v2::Coin> &coins) {
    lotus::v2::UtxoSet model;
    for (const auto &coin : coins) BOOST_REQUIRE(model.Insert(coin));
    return model.Root();
}
} // namespace

BOOST_AUTO_TEST_CASE(replacing_a_coin_through_every_update_path) {
    // Replacing one coin through each update path gives the model's root.
    // Where the keys share their low four bits the root splits at depth 4 or
    // below, so a parallel shard worker imports the replaced leaf beneath a
    // node of the shared tree.
    using namespace lotus::v2;
    using lotus::v2::Coin;
    using lotus::v2::Hash;
    for (const unsigned shift : {0u, 4u}) {
        std::vector<Coin> coins;
        std::shared_ptr<const SmtNode> tree;
        for (unsigned i = 0; i < 16; ++i) {
            Hash tx_id{};
            tx_id[0] = static_cast<uint8_t>(i << shift);
            coins.push_back(OneBranchCoin(tx_id, 0, 100 + i));
            SmtInsert(tree, coins.back());
        }
        BOOST_REQUIRE(SmtRoot(tree) == ModelRoot(coins));
        for (size_t i = 0; i < coins.size(); ++i) {
            auto expected_coins = coins;
            expected_coins[i].output.value += 1000;
            const Coin changed = expected_coins[i];
            const Hash expected = ModelRoot(expected_coins);
            const std::vector<Coin> one{changed};

            auto serial = tree;
            SmtInsert(serial, changed);
            BOOST_CHECK(SmtRoot(serial) == expected);
            auto batched = tree;
            BOOST_CHECK_EQUAL(SmtBatchUpdateParallel(batched, {}, one), 0U);
            BOOST_CHECK(SmtRoot(batched) == expected);
            BOOST_CHECK_EQUAL(batched->count, coins.size());

            UtxoOverlayArena arena(tree);
            arena.InsertCoin(changed);
            BOOST_CHECK(arena.RootDigest() == expected);
            BOOST_CHECK(SmtRoot(arena.GetSmtRoot()) == expected);
            UtxoOverlayArena parallel(tree);
            BOOST_CHECK_EQUAL(parallel.BatchUpdateParallel({}, one), 0U);
            BOOST_CHECK(parallel.RootDigest() == expected);
            BOOST_CHECK(SmtRoot(parallel.GetSmtRoot()) == expected);
            BOOST_CHECK_EQUAL(parallel.GetSmtRoot()->count, coins.size());
        }
    }
}

BOOST_AUTO_TEST_CASE(parallel_updates_match_the_model_with_replacements) {
    // Random batches of erasures, insertions and replacements of existing
    // coins, applied serially, through both parallel paths, and as extra
    // coins, all give the model's root.
    using namespace lotus::v2;
    using lotus::v2::Coin;
    using lotus::v2::Hash;
    FastRandomContext rng(/*fDeterministic=*/true);
    for (int round = 0; round < 40; ++round) {
        std::vector<Coin> coins;
        std::shared_ptr<const SmtNode> tree;
        const size_t n = 1 + rng.randrange(48);
        for (size_t i = 0; i < n; ++i) {
            Hash tx_id{};
            const uint256 r = rng.rand256();
            std::copy(r.begin(), r.end(), tx_id.begin());
            // Few distinct low nibbles, so most shards hold several coins.
            tx_id[0] = static_cast<uint8_t>((tx_id[0] & 0xF0) | rng.randrange(3));
            coins.push_back(OneBranchCoin(tx_id, 0, 100 + i));
            SmtInsert(tree, coins.back());
        }
        std::vector<Outpoint> erased;
        std::vector<Coin> inserted;
        std::vector<Coin> after;
        for (const auto &coin : coins) {
            switch (rng.randrange(4)) {
            case 0:
                erased.push_back(coin.outpoint);
                break;
            case 1: {
                Coin changed = coin;
                changed.output.value += 1 + rng.randrange(1000);
                inserted.push_back(changed);
                after.push_back(changed);
                break;
            }
            default:
                after.push_back(coin);
            }
        }
        for (size_t i = rng.randrange(8); i > 0; --i) {
            Hash tx_id{};
            const uint256 r = rng.rand256();
            std::copy(r.begin(), r.end(), tx_id.begin());
            tx_id[0] = static_cast<uint8_t>((tx_id[0] & 0xF0) | rng.randrange(3));
            inserted.push_back(OneBranchCoin(tx_id, 1, 7));
            after.push_back(inserted.back());
        }
        const Hash expected = ModelRoot(after);

        auto serial = tree;
        for (const auto &op : erased) SmtErase(serial, op);
        for (const auto &coin : inserted) SmtInsert(serial, coin);
        BOOST_CHECK(SmtRoot(serial) == expected);
        auto batched = tree;
        BOOST_CHECK_EQUAL(SmtBatchUpdateParallel(batched, erased, inserted), 0U);
        BOOST_CHECK(SmtRoot(batched) == expected);
        UtxoOverlayArena arena(tree);
        for (const auto &op : erased) arena.EraseOutpoint(op);
        for (const auto &coin : inserted) arena.InsertCoin(coin);
        BOOST_CHECK(arena.RootDigest() == expected);
        UtxoOverlayArena parallel(tree);
        BOOST_CHECK_EQUAL(parallel.BatchUpdateParallel(erased, inserted), 0U);
        BOOST_CHECK(parallel.RootDigest() == expected);
        BOOST_CHECK(SmtRoot(parallel.GetSmtRoot()) == expected);
    }
}

BOOST_AUTO_TEST_CASE(a_different_outpoint_at_an_occupied_key_is_rejected) {
    // Outpoint (T, 0) and (T', 1), where T' differs from T by 1 in byte 28,
    // share one key. Inserting the second over the first changes nothing.
    using namespace lotus::v2;
    using lotus::v2::Coin;
    using lotus::v2::Hash;
    Hash tx_id{};
    tx_id[0] = 0x10;
    Hash other_id = tx_id;
    other_id[28] ^= 1;
    const Coin present = OneBranchCoin(tx_id, 0, 100);
    const Coin colliding = OneBranchCoin(other_id, 1, 200);
    BOOST_REQUIRE(OutpointKey(present.outpoint) == OutpointKey(colliding.outpoint));
    std::vector<Coin> coins{present};
    for (unsigned i = 2; i < 5; ++i) {
        Hash id{};
        id[0] = static_cast<uint8_t>(i << 4);
        coins.push_back(OneBranchCoin(id, 0, 100 + i));
    }
    std::shared_ptr<const SmtNode> tree;
    for (const auto &coin : coins) BOOST_REQUIRE(SmtInsert(tree, coin));
    const Hash root = SmtRoot(tree);
    BOOST_CHECK(root == ModelRoot(coins));
    UtxoSet model;
    for (const auto &coin : coins) BOOST_REQUIRE(model.Insert(coin));
    BOOST_CHECK(!model.Insert(colliding));

    const std::vector<Coin> one{colliding};
    auto serial = tree;
    BOOST_CHECK(!SmtInsert(serial, colliding));
    BOOST_CHECK(SmtRoot(serial) == root);
    BOOST_REQUIRE(SmtFind(serial, present.outpoint));
    BOOST_CHECK(!SmtFind(serial, colliding.outpoint));
    auto batched = tree;
    BOOST_CHECK_EQUAL(SmtBatchUpdateParallel(batched, {}, one), 1U);
    BOOST_CHECK(SmtRoot(batched) == root);
    UtxoOverlayArena arena(tree);
    BOOST_CHECK(!arena.InsertCoin(colliding));
    BOOST_CHECK(arena.RootDigest() == root);
    UtxoOverlayArena parallel(tree);
    BOOST_CHECK_EQUAL(parallel.BatchUpdateParallel({}, one), 1U);
    BOOST_CHECK(parallel.RootDigest() == root);
}

BOOST_AUTO_TEST_CASE(transaction_subtree_rejects_duplicate_ids) {
    lotus::v2::TxIdentityPair a{}, b{};
    a.tx_id.fill(0x42);
    a.tx_hash.fill(0x17);
    b = a;
    b.tx_hash.fill(0x18);
    BOOST_CHECK_THROW(lotus::v2::BuildTxSubtreeA(std::vector{a, a}),
                      std::invalid_argument);
    BOOST_CHECK_THROW(lotus::v2::BuildTxSubtreeA(std::vector{a, b}),
                      std::invalid_argument);
    // The final key bit is legal: depth 255 may split two distinct keys.
    b.tx_id[31] ^= 0x80;
    const auto expected = lotus::v2::BuildTxSubtreeA(std::vector{a, b});
    BOOST_CHECK(expected == lotus::v2::BuildTxSubtreeA(std::vector{b, a}));
    BOOST_CHECK(expected != lotus::v2::BuildTxSubtreeA(std::vector{a}));
}

BOOST_AUTO_TEST_CASE(utxo_arena_reuses_imported_subtrees_and_invalidates_mutations) {
    using namespace lotus::v2;
    std::vector<lotus::v2::Coin> coins(64);
    std::shared_ptr<const SmtNode> base;
    for (size_t i = 0; i < coins.size(); ++i) {
        coins[i].outpoint.tx_id[0] = static_cast<uint8_t>(i);
        coins[i].output.value = 100 + i;
        coins[i].output.legacy_script = std::vector<uint8_t>{OP_TRUE};
        SmtInsert(base, coins[i]);
    }
    const auto original_root = SmtRoot(base);
    UtxoOverlayArena arena(base);
    // Loading the path for an idempotent insertion must preserve the imported
    // immutable node rather than allocate an equivalent exported tree.
    arena.InsertCoin(coins[0]);
    BOOST_CHECK(arena.GetSmtRoot() == base);
    auto absent = coins[0].outpoint;
    absent.index = 1;
    arena.EraseOutpoint(absent);
    BOOST_CHECK(arena.GetSmtRoot() == base);

    auto changed = coins[0];
    changed.output.value += 1;
    auto reference = base;
    SmtInsert(reference, changed);
    arena.InsertCoin(changed);
    BOOST_CHECK(arena.GetSmtRoot() != base);
    BOOST_CHECK(SmtRoot(arena.GetSmtRoot()) == SmtRoot(reference));
    BOOST_REQUIRE(SmtFind(arena.GetSmtRoot(), changed.outpoint));
    BOOST_CHECK_EQUAL(SmtFind(arena.GetSmtRoot(), changed.outpoint)->output.value,
                      changed.output.value);
    BOOST_CHECK(SmtRoot(base) == original_root);

    arena.Reset(base);
    std::vector<Outpoint> erased;
    std::vector<lotus::v2::Coin> inserted;
    reference = base;
    for (size_t i = 0; i < 32; ++i) {
        erased.push_back(coins[i].outpoint);
        SmtErase(reference, coins[i].outpoint);
        auto replacement = coins[i];
        replacement.outpoint.index = 2;
        inserted.push_back(replacement);
        SmtInsert(reference, replacement);
    }
    arena.BatchUpdateParallel(erased, inserted);
    BOOST_CHECK(SmtRoot(arena.GetSmtRoot()) == SmtRoot(reference));
    for (const auto &coin : inserted) {
        BOOST_REQUIRE(SmtFind(arena.GetSmtRoot(), coin.outpoint));
        BOOST_CHECK_EQUAL(SmtFind(arena.GetSmtRoot(), coin.outpoint)->output.value,
                          coin.output.value);
    }
    BOOST_CHECK(SmtRoot(base) == original_root);
}

BOOST_AUTO_TEST_CASE(smt_lookup_preserves_pinned_snapshot_and_returned_coin) {
    using namespace lotus::v2;
    std::vector<lotus::v2::Coin> coins(128);
    std::shared_ptr<const SmtNode> live;
    BOOST_CHECK(!SmtFind(live, Outpoint{}));
    for (size_t i = 0; i < coins.size(); ++i) {
        auto &coin = coins[i];
        coin.outpoint.tx_id[0] = static_cast<uint8_t>(i);
        coin.outpoint.tx_id[31] = static_cast<uint8_t>(255 - i);
        coin.output.value = 1000 + i;
        coin.output.legacy_script = std::vector<uint8_t>{OP_TRUE};
        coin.creation_height = 10;
    }
    SmtBatchUpdateParallel(live, {}, coins);
    auto pinned = live;
    const auto original_digest = SmtRoot(pinned);
    const auto retained = SmtFind(pinned, coins[0].outpoint);
    BOOST_REQUIRE(retained);
    for (const auto &coin : coins) {
        const auto found = SmtFind(pinned, coin.outpoint);
        BOOST_REQUIRE(found);
        BOOST_CHECK(found->outpoint == coin.outpoint);
        BOOST_CHECK_EQUAL(found->output.value, coin.output.value);
        auto missing = coin.outpoint;
        missing.index = 1;
        BOOST_CHECK(!SmtFind(pinned, missing));
    }
    auto replacement = coins[0];
    replacement.output.value += 500;
    SmtInsert(live, replacement);
    SmtErase(live, coins[1].outpoint);
    auto added = coins[1];
    added.outpoint.index = 1;
    SmtBatchUpdateParallel(live, {}, std::span(&added, 1));
    const auto replaced = SmtFind(live, replacement.outpoint);
    BOOST_REQUIRE(replaced);
    BOOST_CHECK_EQUAL(replaced->output.value, replacement.output.value);
    BOOST_CHECK(!SmtFind(live, coins[1].outpoint));
    BOOST_CHECK(SmtFind(live, added.outpoint));
    BOOST_CHECK(!SmtFind(pinned, added.outpoint));
    const auto original = SmtFind(pinned, coins[0].outpoint);
    BOOST_REQUIRE(original);
    BOOST_CHECK_EQUAL(original->output.value, coins[0].output.value);
    BOOST_REQUIRE(SmtFind(pinned, coins[1].outpoint));
    BOOST_CHECK(SmtRoot(pinned) == original_digest);
    std::weak_ptr<const SmtNode> old_root = pinned;
    pinned.reset();
    live.reset();
    BOOST_CHECK(old_root.expired());
    // The result retains the Coin, not the traversed nodes: no root or node
    // ownership remains, but its complete immutable value is still valid.
    BOOST_CHECK(retained->outpoint == coins[0].outpoint);
    BOOST_CHECK_EQUAL(retained->output.value, coins[0].output.value);
}

BOOST_AUTO_TEST_CASE(smt_lookup_parallel_owned_snapshots_during_updates) {
    using namespace lotus::v2;
    std::vector<lotus::v2::Coin> coins(128);
    for (size_t i = 0; i < coins.size(); ++i) {
        coins[i].outpoint.tx_id[0] = static_cast<uint8_t>(i);
        coins[i].output.value = 1000 + i;
        coins[i].output.legacy_script = std::vector<uint8_t>{OP_TRUE};
    }
    std::shared_ptr<const SmtNode> live;
    SmtBatchUpdateParallel(live, {}, coins);
    const auto snapshot = live;
    const auto digest = SmtRoot(snapshot);
    std::atomic<size_t> errors{0};
    std::barrier rounds(5);
    std::array<std::jthread, 4> readers;
    for (auto &reader : readers) {
        reader = std::jthread([owned = snapshot, &coins, &errors, &rounds] {
            for (size_t round = 0; round < 8; ++round) {
                rounds.arrive_and_wait();
                for (const auto &coin : coins) {
                    const auto found = SmtFind(owned, coin.outpoint);
                    auto missing = coin.outpoint;
                    missing.index = 99;
                    if (!found || found->outpoint != coin.outpoint ||
                        found->output.value != coin.output.value ||
                        SmtFind(owned, missing)) {
                        errors.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                rounds.arrive_and_wait();
            }
        });
    }
    for (size_t round = 0; round < 8; ++round) {
        rounds.arrive_and_wait();
        auto replacement = coins;
        for (auto &coin : replacement) coin.output.value += 100 + round;
        SmtBatchUpdateParallel(live, {}, replacement);
        rounds.arrive_and_wait();
    }
    for (auto &reader : readers) reader.join();
    BOOST_CHECK_EQUAL(errors.load(std::memory_order_relaxed), 0U);
    BOOST_CHECK(SmtRoot(snapshot) == digest);
    BOOST_CHECK(SmtRoot(live) != digest);
}

BOOST_AUTO_TEST_CASE(stacked_cow_overlays_and_chained_lookup) {
    lotus::v2::MerklixOverlayManager mgr;
    lotus::v2::Hash parent_id{};
    parent_id.fill(0x11);
    mgr.ResetToTip(parent_id, nullptr, lotus::v2::GetInitialV2MonetaryState(),
                   100, 1700000000);

    // Layer 1 (Epoch 1): tx1 spends external UTXO, creates 2 outputs
    COutPoint ext1(TxId(uint256S("0101010101010101010101010101010101010101010101010101010101010101")), 0);
    const CTransactionRef tx1 = MakeTestSpendTx(ext1, 1, 10000 * SATOSHI, 2);
    BOOST_CHECK(AddTransactionToOverlay(mgr, tx1, 500, 1));
    const auto &l1 = mgr.FreezeEpochBatch();
    BOOST_CHECK_EQUAL(l1.GetTxCount(), 1U);
    BOOST_CHECK_EQUAL(l1.GetTotalFeesSats(), 500);
    BOOST_CHECK_EQUAL(l1.GetTotalSigChecks(), 1);
    BOOST_CHECK(!l1.HasDoubleSpends());

    // Layer 2 (Epoch 2): tx2 spends tx1:0 (intra-overlay spend)
    const CTransactionRef tx2 =
        MakeTestSpendTx(COutPoint(tx1->GetId(), 0), 2, 9000 * SATOSHI, 1);
    BOOST_CHECK(AddTransactionToOverlay(mgr, tx2, 600, 2));
    const auto &l2 = mgr.FreezeEpochBatch();
    BOOST_CHECK_EQUAL(l2.GetTxCount(), 2U);
    BOOST_CHECK_EQUAL(l2.GetTotalFeesSats(), 1100);
    BOOST_CHECK_EQUAL(l2.GetTotalSigChecks(), 3);

    // Layer 3 (Speculative): tx3 spends tx2:0
    const CTransactionRef tx3 =
        MakeTestSpendTx(COutPoint(tx2->GetId(), 0), 3, 8000 * SATOSHI, 1);
    BOOST_CHECK(AddTransactionToOverlay(mgr, tx3, 700, 1));
    const auto &l3 = mgr.GetSpeculativeOverlay();
    BOOST_CHECK_EQUAL(l3.GetTxCount(), 3U);
    BOOST_CHECK_EQUAL(l3.GetTotalFeesSats(), 1800);
    BOOST_CHECK_EQUAL(l3.GetTotalSigChecks(), 4);
    BOOST_CHECK_EQUAL(mgr.GetFrozenEpochs().size(), 2U);

    // Verify O(1) chained LookupCoinInStack (L3 -> L2 -> L1):
    // - tx1:0 is spent by tx2 in L2/L3
    // - tx1:1 is unspent across the stack
    // - tx2:0 is spent by tx3 in L3
    // - tx3:0 is unspent in L3
    lotus::v2::Outpoint op_tx1_0{}, op_tx1_1{}, op_tx2_0{}, op_tx3_0{};
    std::memcpy(op_tx1_0.tx_id.data(), tx1->GetId().begin(), 32);
    op_tx1_0.index = 0;
    op_tx1_1 = op_tx1_0;
    op_tx1_1.index = 1;
    std::memcpy(op_tx2_0.tx_id.data(), tx2->GetId().begin(), 32);
    op_tx2_0.index = 0;
    std::memcpy(op_tx3_0.tx_id.data(), tx3->GetId().begin(), 32);
    op_tx3_0.index = 0;

    bool spent = false;
    lotus::v2::Coin coin_out{};
    BOOST_CHECK(!mgr.LookupCoinInStack(op_tx1_0, &coin_out, spent));
    BOOST_CHECK(spent);

    BOOST_CHECK(mgr.LookupCoinInStack(op_tx1_1, &coin_out, spent));
    BOOST_CHECK(!spent);
    BOOST_CHECK_EQUAL(coin_out.output.value, 5000U);

    BOOST_CHECK(!mgr.LookupCoinInStack(op_tx2_0, &coin_out, spent));
    BOOST_CHECK(spent);

    BOOST_CHECK(mgr.LookupCoinInStack(op_tx3_0, &coin_out, spent));
    BOOST_CHECK(!spent);
    BOOST_CHECK_EQUAL(coin_out.output.value, 8000U);

    // Net erased outpoints should elide ephemeral intra-overlay coins (tx1:0, tx2:0)
    // and only report the base-chain outpoint ext1
    const auto net_erased = l3.GetNetErasedOutpoints();
    BOOST_CHECK_EQUAL(net_erased.size(), 1U);
    const auto net_inserted = l3.GetNetInsertedCoins();
    BOOST_CHECK_EQUAL(net_inserted.size(), 2U); // tx1:1 and tx3:0
}

BOOST_AUTO_TEST_CASE(positional_merkle_root_and_syndromes) {
    lotus::v2::MerklixOverlayManager mgr_a;
    lotus::v2::MerklixOverlayManager mgr_b;
    lotus::v2::Hash parent_id{};
    parent_id.fill(0x22);
    mgr_a.ResetToTip(parent_id, nullptr, lotus::v2::GetInitialV2MonetaryState(),
                     200, 1700000100);
    mgr_b.ResetToTip(parent_id, nullptr, lotus::v2::GetInitialV2MonetaryState(),
                     200, 1700000100);

    constexpr size_t kNumTxs = 64;
    std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> batch_a;
    std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> batch_b;
    for (size_t i = 0; i < kNumTxs; ++i) {
        COutPoint prev(TxId(m_rng.rand256()), uint32_t(i));
        auto ptx = MakeTestSpendTx(prev, uint32_t(10 + i),
                                   int64_t(2000 + i) * SATOSHI);
        batch_a.emplace_back(ptx, 100 + int64_t(i), 1);
        if (i < kNumTxs - 2) {
            batch_b.emplace_back(ptx, 100 + int64_t(i), 1);
        }
    }

    BOOST_CHECK_EQUAL(AddTransactionsToOverlayBatch(mgr_a, batch_a), kNumTxs);
    BOOST_CHECK_EQUAL(AddTransactionsToOverlayBatch(mgr_b, batch_b),
                      kNumTxs - 2);

    const auto &spec_a = mgr_a.GetSpeculativeOverlay();
    const auto &spec_b = mgr_b.GetSpeculativeOverlay();

    // 1. Verify GF(2^64) algebraic syndrome (s1, s3, s5) recovers the exact 2 missing txs
    const auto delta_syn =
        spec_a.GetSyndrome().SymmetricDifference(spec_b.GetSyndrome());
    const auto decoded = lotus::v2::DecodeBucketSyndrome(delta_syn);
    BOOST_CHECK(decoded.status == lotus::v2::ReconcileStatus::Decoded);
    BOOST_REQUIRE_EQUAL(decoded.roots.size(), 2U);

    const auto [k0, k1] = spec_a.GetSipHashKey();
    lotus::v2::Hash id_missing_1{}, id_missing_2{};
    std::memcpy(id_missing_1.data(),
                std::get<0>(batch_a[kNumTxs - 2])->GetId().begin(), 32);
    std::memcpy(id_missing_2.data(),
                std::get<0>(batch_a[kNumTxs - 1])->GetId().begin(), 32);
    uint64_t s_missing_1 = lotus::v2::ComputeShortTxId(k0, k1, id_missing_1);
    uint64_t s_missing_2 = lotus::v2::ComputeShortTxId(k0, k1, id_missing_2);
    if (s_missing_1 > s_missing_2) {
        std::swap(s_missing_1, s_missing_2);
    }
    BOOST_CHECK_EQUAL(decoded.roots[0], s_missing_1);
    BOOST_CHECK_EQUAL(decoded.roots[1], s_missing_2);

    // 2. Verify O(log N) positional Merkle root matches standard BlockMerkleRoot
    const CTransactionRef cb = MakeTestCoinbaseTx(200, 50 * COIN);
    CBlock block;
    block.vtx.push_back(cb);
    for (const auto &[_, oentry] : spec_a.GetOrderedTxs()) {
        block.vtx.push_back(
            std::static_pointer_cast<const CTransaction>(oentry.tx_ref));
    }
    const uint256 expected_merkle = BlockMerkleRoot(block);

    lotus::v2::Hash cb_txid{};
    std::memcpy(cb_txid.data(), cb->GetId().begin(), 32);
    const lotus::v2::Hash fast_merkle =
        spec_a.ComputePositionalMerkleRoot(cb_txid);
    uint256 fast_merkle_u256;
    std::memcpy(fast_merkle_u256.begin(), fast_merkle.data(), 32);
    BOOST_CHECK_EQUAL(fast_merkle_u256, expected_merkle);

    // Verify left-spine branch authenticates both null_merkle_root and hashMerkleRoot
    const auto &branch = spec_a.GetCoinbaseMerkleBranch();
    BOOST_CHECK_LE(branch.size(), 16U);
    BOOST_CHECK(lotus::v2::ComputeMerkleRootFromLeftSpine(lotus::v2::Hash{},
                                                          branch) ==
                spec_a.GetNullMerkleRoot());
    BOOST_CHECK(lotus::v2::ComputeMerkleRootFromLeftSpine(cb_txid, branch) ==
                fast_merkle);

    // 3. Verify lazy UtxoRoot digest matches eager CommitStateRootInHeader mode
    lotus::v2::MempoolOverlayLayer eager_layer(
        parent_id, nullptr, lotus::v2::GetInitialV2MonetaryState(), 200,
        1700000100);
    eager_layer.SetCommitStateRootInHeader(true);
    for (const auto &[ptx, fee, sigops] : batch_a) {
        BOOST_CHECK(AddTransactionToOverlay(eager_layer, ptx, fee, sigops));
    }
    BOOST_CHECK(spec_a.GetSubtreeARoot() == eager_layer.GetSubtreeARoot());
    BOOST_CHECK(spec_a.GetUtxoRootDigest() == eager_layer.GetUtxoRootDigest());
}

BOOST_AUTO_TEST_CASE(mempool_overlay_tracks_admission_removal_and_tip) {
    auto &pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    const BlockHash tip(uint256S("11"));
    pool.ConnectBlockReset(tip, 100, 1000);
    auto &manager = pool.GetMerklixOverlay();
    lotus::v2::Hash tip_id{};
    std::copy(tip.begin(), tip.end(), tip_id.begin());
    BOOST_CHECK(manager.IsAnchoredAt(tip_id, 100, 1000));
    const auto parent_tx = MakeTestSpendTx(COutPoint(TxId(uint256S("22")), 0),
                                          1, 10000 * SATOSHI);
    const auto child_tx = MakeTestSpendTx(COutPoint(parent_tx->GetId(), 0),
                                         2, 9000 * SATOSHI);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(500 * SATOSHI).FromTx(parent_tx));
    pool.addUnchecked(entry.Fee(600 * SATOSHI).FromTx(child_tx));
    // Refresh through the public read API; the retained manager reference
    // does not materialize writes deferred by the mempool.
    pool.GetMerklixOverlay();
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetTxCount(), 2U);
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetTotalFeesSats(), 1100);
    const auto frozen_root = pool.FreezeEpochBatch().GetSubtreeARoot();
    pool.removeRecursive(*child_tx, MemPoolRemovalReason::CONFLICT);
    pool.GetMerklixOverlay();
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetTxCount(), 1U);
    BOOST_REQUIRE_EQUAL(manager.GetFrozenEpochs().size(), 1U);
    BOOST_CHECK(manager.GetFrozenEpochs().back().GetSubtreeARoot() == frozen_root);
    const BlockHash next_tip(uint256S("33"));
    pool.ConnectBlockReset(next_tip, 101, 1010);
    BOOST_CHECK(manager.GetFrozenEpochs().empty());
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetTxCount(), 1U);
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetHeight(), 101U);
    pool.clear();
    BOOST_CHECK_EQUAL(manager.GetSpeculativeOverlay().GetTxCount(), 0U);
}

BOOST_AUTO_TEST_CASE(batched_inserts_match_serial_inserts_while_growing) {
    // Many small batches into a growing overlay must give exactly the state
    // of inserting the same transactions one at a time, in both UTXO-root
    // modes. This covers the arena and map growth between batches.
    for (const bool commit_state_root : {false, true}) {
        FastRandomContext rng(/*fDeterministic=*/true);
        auto random_hash = [&] {
            lotus::v2::Hash h;
            const uint256 r = rng.rand256();
            std::copy(r.begin(), r.end(), h.begin());
            return h;
        };
        std::vector<lotus::v2::OverlayTxEntry> all;
        std::vector<lotus::v2::Outpoint> unspent_created;
        for (size_t i = 0; i < 3000; ++i) {
            lotus::v2::OverlayTxEntry e;
            e.tx_id = random_hash();
            e.tx_hash = random_hash();
            e.linear_cost = 200 + i % 50;
            e.fee_sats = 300 + int64_t(i % 7);
            e.sigchecks = 1 + int64_t(i % 3);
            if (!unspent_created.empty() && i % 2 == 0) {
                // Spend an output created by an earlier transaction, which
                // may sit in the same batch or in an earlier one.
                const size_t pick = rng.randrange(unspent_created.size());
                e.spent_outpoints.push_back(unspent_created[pick]);
                unspent_created.erase(unspent_created.begin() + pick);
            } else {
                e.spent_outpoints.push_back({random_hash(), 0});
            }
            for (uint32_t n = 0; n < 2; ++n) {
                lotus::v2::Coin coin;
                coin.outpoint = {e.tx_id, n};
                coin.output.value = 1000 + n;
                coin.creation_height = 200;
                e.created_coins.push_back(coin);
                unspent_created.push_back(coin.outpoint);
            }
            all.push_back(std::move(e));
        }

        const lotus::v2::Hash parent{};
        lotus::v2::MempoolOverlayLayer serial(
            parent, nullptr, lotus::v2::GetInitialV2MonetaryState(), 200,
            1700000100);
        lotus::v2::MempoolOverlayLayer batched(
            parent, nullptr, lotus::v2::GetInitialV2MonetaryState(), 200,
            1700000100);
        serial.SetCommitStateRootInHeader(commit_state_root);
        batched.SetCommitStateRootInHeader(commit_state_root);
        for (const auto &e : all) {
            BOOST_CHECK(serial.AddTransaction(
                e.tx_id, e.tx_hash, e.linear_cost, e.spent_outpoints,
                e.created_coins, e.fee_sats, e.sigchecks));
        }
        size_t pos = 0;
        while (pos < all.size()) {
            const size_t n = std::min<size_t>(all.size() - pos,
                                              17 + rng.randrange(64));
            std::vector<lotus::v2::OverlayTxEntry> batch(
                all.begin() + pos, all.begin() + pos + n);
            BOOST_CHECK_EQUAL(batched.AddTransactionBatch(batch), n);
            pos += n;
        }
        BOOST_CHECK_EQUAL(serial.GetTxCount(), batched.GetTxCount());
        BOOST_CHECK(serial.GetSubtreeARoot() == batched.GetSubtreeARoot());
        BOOST_CHECK(serial.GetUtxoRootDigest() ==
                    batched.GetUtxoRootDigest());
        BOOST_CHECK_EQUAL(serial.GetTotalFeesSats(),
                          batched.GetTotalFeesSats());
        BOOST_CHECK_EQUAL(serial.GetTotalSigChecks(),
                          batched.GetTotalSigChecks());
        BOOST_CHECK_EQUAL(serial.GetSumNonCbEffectiveCost(),
                          batched.GetSumNonCbEffectiveCost());
        BOOST_CHECK(serial.GetNetErasedOutpoints() ==
                    batched.GetNetErasedOutpoints());
        BOOST_CHECK_EQUAL(serial.GetNetInsertedCoins().size(),
                          batched.GetNetInsertedCoins().size());
    }
}


BOOST_AUTO_TEST_CASE(
    overlay_roots_survive_common_executor_contention_and_recursion) {
    using namespace lotus::v2;
    FastRandomContext rng(/*fDeterministic=*/true);
    const auto random_hash = [&] {
        lotus::v2::Hash h;
        const uint256 r = rng.rand256();
        std::copy(r.begin(), r.end(), h.begin());
        return h;
    };
    std::vector<OverlayTxEntry> entries(257);
    std::shared_ptr<const SmtNode> base;
    for (auto &entry : entries) {
        entry.tx_id = random_hash();
        entry.tx_hash = random_hash();
        entry.linear_cost = 200;
        entry.fee_sats = 300;
        entry.sigchecks = 1;
        entry.spent_outpoints.push_back({random_hash(), 0});
        lotus::v2::Coin coin;
        coin.outpoint = {entry.tx_id, 0};
        coin.output.value = 1000;
        coin.output.legacy_script = {OP_TRUE};
        coin.creation_height = 200;
        entry.created_coins.push_back(coin);
        SmtInsert(base, coin);
    }
    const lotus::v2::Hash parent{};
    MempoolOverlayLayer reference(parent, nullptr, GetInitialV2MonetaryState(),
                                  200, 1700000100);
    for (const auto &entry : entries) {
        BOOST_REQUIRE(reference.AddTransaction(
            entry.tx_id, entry.tx_hash, entry.linear_cost,
            entry.spent_outpoints, entry.created_coins, entry.fee_sats,
            entry.sigchecks));
    }
    std::vector<Outpoint> erased;
    std::vector<lotus::v2::Coin> inserted;
    auto expected_smt = base;
    for (size_t i = 0; i < entries.size(); i += 2) {
        const auto &coin = entries[i].created_coins.front();
        erased.push_back(coin.outpoint);
        auto replacement = coin;
        replacement.outpoint.index = 1;
        inserted.push_back(replacement);
        SmtErase(expected_smt, coin.outpoint);
        SmtInsert(expected_smt, replacement);
    }
    const auto expected_smt_digest = SmtRoot(expected_smt);
    const auto expected_tx_digest = reference.GetSubtreeARoot();
    const auto expected_utxo_digest = reference.GetUtxoRootDigest();
    const auto expected_cost = reference.GetSumNonCbEffectiveCost();
    const auto check_roots = [&] {
        auto updated = base;
        SmtBatchUpdateParallel(updated, erased, inserted);
        if (SmtRoot(updated) != expected_smt_digest) return false;
        for (const auto &outpoint : erased) {
            if (SmtFind(updated, outpoint)) return false;
        }
        for (const auto &coin : inserted) {
            const auto found = SmtFind(updated, coin.outpoint);
            if (!found || found->output.value != coin.output.value)
                return false;
        }
        MempoolOverlayLayer batched(
            parent, nullptr, GetInitialV2MonetaryState(), 200, 1700000100);
        auto batch_entries = entries;
        if (batched.AddTransactionBatch(batch_entries) != entries.size())
            return false;
        for (size_t i : {size_t(0), size_t(128), size_t(256)}) {
            if (!batched.RemoveTransaction(entries[i].tx_id)) return false;
        }
        std::vector<OverlayTxEntry> restored{entries[0], entries[128],
                                             entries[256]};
        if (batched.AddTransactionBatch(restored) != restored.size())
            return false;
        return batched.GetTxCount() == entries.size() &&
               batched.GetSubtreeARoot() == expected_tx_digest &&
               batched.GetUtxoRootDigest() == expected_utxo_digest &&
               batched.GetSumNonCbEffectiveCost() == expected_cost;
    };
    BOOST_CHECK(check_roots());
    ScopedParallelRangeBlocker blocker;
    auto contended = std::async(std::launch::async, check_roots);
    const bool completed = contended.wait_for(std::chrono::seconds(30)) ==
                           std::future_status::ready;
    blocker.Release();
    BOOST_CHECK(completed);
    BOOST_CHECK(contended.get());
    std::atomic<unsigned> failures{0};
    util::GetParallelRangeExecutor().Run(2, 1, [&](size_t, size_t) {
        if (!check_roots()) ++failures;
    });
    BOOST_CHECK_EQUAL(failures.load(), 0U);
}

BOOST_AUTO_TEST_CASE(transaction_subtree_a_prefix_boundaries) {
    using namespace lotus::v2;
    for (size_t count : {0U, 1U, 2U, 63U, 64U, 65U, 128U}) {
        // All prefixes, one occupied prefix, singleton at depth 1, and keys
        // sharing 248 bits (including a split at the final key bit).
        for (unsigned shape = 0; shape < 4; ++shape) {
            BOOST_TEST_CONTEXT("count=" << count << " shape=" << shape) {
                std::vector<TxIdentityPair> entries(count);
                TxOverlayArena arena;
                uint32_t root = TxOverlayArena::kNullIdx;
                for (size_t i = 0; i < count; ++i) {
                    auto &entry = entries[i];
                    entry.tx_hash[0] = static_cast<uint8_t>(i + 17);
                    if (shape == 0) {
                        entry.tx_id[0] = static_cast<uint8_t>(i);
                    } else if (shape == 1) {
                        entry.tx_id[1] = static_cast<uint8_t>(i);
                    } else if (shape == 2) {
                        entry.tx_id[0] = i == 0 ? 1 : 0;
                        entry.tx_id[1] = static_cast<uint8_t>(i);
                    } else {
                        // Bit reversal includes both 0 and 128 even at count 2.
                        uint8_t reversed = 0;
                        for (unsigned bit = 0; bit < 8; ++bit) {
                            reversed |= ((i >> bit) & 1) << (7 - bit);
                        }
                        entry.tx_id[31] = reversed;
                    }
                    root = arena.InsertTxLeaf(root, entry.tx_id, entry.tx_hash);
                }
                const lotus::v2::Hash expected = arena.SubtreeARoot(root);
                BOOST_CHECK(TransactionSubtreeARoot(entries) == expected);
                std::reverse(entries.begin(), entries.end());
                BOOST_CHECK(BuildTxSubtreeA(entries) == expected);
                TxIdentityPair coinbase{};
                coinbase.tx_id.fill(0xff);
                const lotus::v2::Hash full_expected =
                    TransactionRootFromSubtreeA(coinbase, expected);
                entries.insert(entries.begin(), coinbase);
                lotus::v2::Hash actual{};
                BOOST_REQUIRE(TransactionRoot(entries, actual));
                BOOST_CHECK(actual == full_expected);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(transaction_subtree_a_duplicate_keys) {
    using namespace lotus::v2;
    for (size_t count : {2U, 63U, 64U, 65U}) {
        std::vector<TxIdentityPair> entries(count);
        for (size_t i = 0; i < count; ++i) {
            entries[i].tx_id[0] = static_cast<uint8_t>(i);
            entries[i].tx_hash[0] = static_cast<uint8_t>(i);
        }
        entries.back().tx_id = entries.front().tx_id;
        BOOST_CHECK_THROW(TransactionSubtreeARoot(entries), std::invalid_argument);
        BOOST_CHECK_THROW(BuildTxSubtreeA(entries), std::invalid_argument);
        lotus::v2::Hash out{};
        BOOST_CHECK(!TransactionRoot(entries, out));
    }
    // Rejecting a duplicate must leave subsequent executor use healthy.
    std::vector<TxIdentityPair> valid(65);
    for (size_t i = 0; i < valid.size(); ++i) {
        valid[i].tx_id[0] = static_cast<uint8_t>(i);
    }
    const lotus::v2::Hash expected = TransactionSubtreeARoot(valid);
    auto concurrent = std::async(std::launch::async, [&] {
        return TransactionSubtreeARoot(valid);
    });
    BOOST_CHECK(TransactionSubtreeARoot(valid) == expected);
    BOOST_CHECK(concurrent.get() == expected);
}

BOOST_AUTO_TEST_CASE(transaction_subtree_span_partition_matches_arena) {
    using namespace lotus::v2;
    std::mt19937 random(0x718391);
    for (const size_t count : {size_t{0}, size_t{1}, size_t{2}, size_t{63},
                              size_t{64}, size_t{65}, size_t{255}, size_t{256},
                              size_t{1000}}) {
        for (const bool common_prefix : {false, true}) {
            std::vector<TxIdentityPair> identities(count);
            TxOverlayArena arena;
            auto root = TxOverlayArena::kNullIdx;
            for (size_t i = 0; i < count; ++i) {
                auto &identity = identities[i];
                for (auto &byte : identity.tx_id) byte = uint8_t(random());
                for (auto &byte : identity.tx_hash) byte = uint8_t(random());
                // Cover long unary chains, including byte/bit ordering, without
                // relying on finding particular hashed transaction fixtures.
                if (common_prefix) {
                    std::fill_n(identity.tx_id.begin(), 20, uint8_t{0x96});
                    for (unsigned byte = 0; byte < 8; ++byte) {
                        identity.tx_id[24 + byte] = uint8_t(uint64_t(i) >> (8 * byte));
                    }
                }
                root = arena.InsertTxLeaf(root, identity.tx_id, identity.tx_hash);
            }
            const auto saved = identities;
            const auto expected = arena.SubtreeARoot(root);
            BOOST_CHECK(BuildTxSubtreeA(identities) == expected);
            TxIdentityPair coinbase{};
            coinbase.tx_id.fill(0xff);
            coinbase.tx_hash.fill(0x73);
            std::vector<TxIdentityPair> block{coinbase};
            block.insert(block.end(), identities.begin(), identities.end());
            lotus::v2::Hash block_root{};
            BOOST_CHECK(TransactionRoot(block, block_root));
            BOOST_CHECK(block_root == CombineCoinbaseAndSubtreeA(coinbase, expected));
            BOOST_CHECK(std::equal(identities.begin(), identities.end(), saved.begin(),
                [](const auto &a, const auto &b) {
                    return a.tx_id == b.tx_id && a.tx_hash == b.tx_hash;
                }));
            // Multiple calls borrow the same const identities while each owns
            // a different pointer array. Their internal partitions must never
            // race with one another or change the caller's order/data.
            if (count == 65 || count == 1000) {
                std::vector<std::future<lotus::v2::Hash>> readers;
                for (unsigned i = 0; i < 4; ++i) {
                    readers.push_back(std::async(std::launch::async, [&identities] {
                        return BuildTxSubtreeA(identities);
                    }));
                }
                for (auto &reader : readers) BOOST_CHECK(reader.get() == expected);
                BOOST_CHECK(std::equal(identities.begin(), identities.end(), saved.begin(),
                    [](const auto &a, const auto &b) {
                        return a.tx_id == b.tx_id && a.tx_hash == b.tx_hash;
                    }));
            }
            std::reverse(identities.begin(), identities.end());
            BOOST_CHECK(BuildTxSubtreeA(identities) == expected);
            if (!identities.empty()) {
                auto duplicate = identities;
                duplicate.push_back(identities.front());
                duplicate.back().tx_hash[0] ^= 1;
                BOOST_CHECK_THROW(BuildTxSubtreeA(duplicate), std::invalid_argument);
                lotus::v2::Hash unchanged{};
                unchanged.fill(0xa5);
                block.push_back(identities.front());
                BOOST_CHECK(!TransactionRoot(block, unchanged));
                BOOST_CHECK(unchanged[0] == 0xa5);
                // Duplicate rejection does not corrupt a later valid call.
                BOOST_CHECK(BuildTxSubtreeA(identities) == expected);
            }
        }
    }
    TxIdentityPair left{}, right{};
    right.tx_id[31] = 0x80; // Two keys split at the last canonical bit.
    right.tx_hash[0] = 1;
    TxOverlayArena arena;
    auto root = arena.InsertTxLeaf(TxOverlayArena::kNullIdx, left.tx_id, left.tx_hash);
    root = arena.InsertTxLeaf(root, right.tx_id, right.tx_hash);
    BOOST_CHECK(BuildTxSubtreeA(std::vector{left, right}) == arena.SubtreeARoot(root));
}

BOOST_AUTO_TEST_SUITE_END()
