// Copyright (c) 2026 The Lotus developers
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <lotus_v2/candidate_state_key.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>
#include <stdexcept>
#include <type_traits>
#include <future>
#include <thread>
#include <fstream>
#include <filesystem>
#include <chrono>
#ifndef WIN32
#include <sys/stat.h>
#endif

BOOST_FIXTURE_TEST_SUITE(v2_candidate_state_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(key_binds_bytes_ignored_by_old_fingerprint) {
    std::array<uint8_t, 32> parent{}, id{}, hash{};
    auto key = [&](const auto &p, const auto &i, const auto &h) {
        lotus::v2::CandidateStateHasher hasher(p);
        hasher.Add(i, h);
        return hasher.Finalize();
    };
    const auto original = key(parent, id, hash);
    // Each old fingerprint read only bytes0..7. These pairs collide exactly
    // under that mixer while differing in an authenticated identity byte.
    id[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
    id[31] = 0;
    hash[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
    hash[31] = 0;
    parent[31] = 1;
    BOOST_CHECK(original != key(parent, id, hash));
}
BOOST_AUTO_TEST_CASE(reject_mismatched_header_before_recording_candidate) {
    CBlock block;
    block.nBits = 0x207fffff;
    const auto correct = ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false);
    block.hashStateRoot = correct;
    BOOST_CHECK_NO_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0));
    block.hashStateRoot.begin()[0] ^= 1;
    // Warm candidate cache is hit in both calls. A hit still cannot authenticate
    // a header whose declared state root disagrees with the computed state.
    BOOST_CHECK_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0),
                      std::invalid_argument);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, true) == correct);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(!GetV2BlockStateSnapshot(block.GetHash(), root, monetary));
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false) == correct);
}
BOOST_AUTO_TEST_CASE(accepted_zero_root_state_uses_actual_header_hash) {
    CBlock block;
    block.nBits = 0x207fffff;
    block.nNonce = 0x1003;
    const auto expected = ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0, false);
    const auto actual_hash = block.GetHash();
    CBlock synthetic = block;
    synthetic.hashStateRoot = expected;
    BOOST_REQUIRE(actual_hash != synthetic.GetHash());
    BOOST_CHECK_THROW(RecordV2BlockState(block, actual_hash, BlockHash{}, 1, 0), std::invalid_argument);
    BOOST_CHECK_NO_THROW(RecordV2BlockState(block, actual_hash, BlockHash{}, 1, 0, true));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(GetV2BlockStateSnapshot(actual_hash, root, monetary));
    BOOST_CHECK(!GetV2BlockStateSnapshot(synthetic.GetHash(), root, monetary));
    block.hashStateRoot = expected;
    block.hashStateRoot.begin()[0] ^= 1;
    BOOST_CHECK_THROW(RecordV2BlockState(block, block.GetHash(), BlockHash{}, 1, 0, true), std::invalid_argument);
}
BOOST_AUTO_TEST_CASE(overlay_mismatch_does_not_publish_state_or_supply) {
    SetV2StatePersistDir("");
    CMutableTransaction cb;
    cb.nVersion = 7;
    cb.vin.resize(1);
    cb.vin[0].prevout = COutPoint();
    cb.vin[0].nFlags = 2;
    cb.vout.push_back(OpTrueOutput(100 * SATOSHI));
    const CTransaction coinbase{std::move(cb)};
    lotus::v2::MempoolOverlayLayer overlay;
    const auto expected = ComputeV2StateRootFromOverlay(coinbase, overlay, 0x207fffff, 1, 0);
    uint256 wrong = expected;
    wrong.begin()[0] ^= 1;
    const BlockHash hash{uint256::ONE};
    SetV2BlockCirculatingSupplyForTest(BlockHash{}, 777);
    BOOST_CHECK(ComputeV2StateRootFromOverlay(coinbase, overlay, 0x207fffff, 1, 0,
                                             true, &hash, &wrong) == expected);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, monetary));
    BOOST_CHECK(GetV2BlockCirculatingSupply(BlockHash{}) == 777);
    BOOST_CHECK(ComputeV2StateRootFromOverlay(coinbase, overlay, 0x207fffff, 1, 0,
                                             true, &hash, &expected) == expected);
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
}
BOOST_AUTO_TEST_CASE(child_of_reloaded_parent_is_stored) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-reloaded-parent-child-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    SetV2StatePersistDir(dir.string());
    CBlock parent;
    parent.nBits = 0x207fffff;
    parent.nHeight = 1;
    parent.nNonce = 0x5501;
    // A child's history root commits its parent's, so the parent needs a real
    // place in a chain: here, directly on an unrecorded genesis.
    const BlockHash genesis_hash{uint256::ONE};
    parent.hashPrevBlock = genesis_hash;
    parent.hashStateRoot = ComputeV2BlockStateRoot(parent, genesis_hash, 1, 0, false);
    const auto parent_hash = parent.GetHash();
    RecordV2BlockState(parent, parent_hash, genesis_hash, 1, 0);
    SyncBlockStatesToDisk();
    // Closing the store drops every state held in memory, so deriving the
    // child has to read the parent from the store.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    CBlock child;
    child.nBits = 0x207fffff;
    child.nHeight = 2;
    child.nNonce = 0x5502;
    child.hashPrevBlock = parent_hash;
    child.hashStateRoot = ComputeV2BlockStateRoot(child, parent_hash, 2, 0, false);
    const auto child_hash = child.GetHash();
    RecordV2BlockState(child, child_hash, parent_hash, 2, 0);
    // Push the child out of the in-memory states without revisiting it.
    for (uint64_t i = 0; i < 65; ++i) {
        CBlock other;
        other.nBits = 0x207fffff;
        other.nHeight = 1;
        other.nNonce = 0x5600 + i;
        other.hashStateRoot = ComputeV2BlockStateRoot(other, BlockHash{}, 1, 0, false);
        RecordV2BlockState(other, other.GetHash(), BlockHash{}, 1, 0);
    }
    BOOST_CHECK_EQUAL(GetBlockStateStoreInfo().states, 67U);
    for (int reopened = 0; reopened < 2; ++reopened) {
        std::shared_ptr<const lotus::v2::SmtNode> loaded;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(child_hash, loaded, monetary));
        const auto digest = lotus::v2::StateRoot(GetActiveV2ChainId(), 2,
                                                lotus::v2::SmtRoot(loaded), monetary);
        uint256 restored;
        std::copy_n(digest.begin(), 32, restored.begin());
        BOOST_CHECK(restored == child.hashStateRoot);
        SetV2StatePersistDir("");
        SetV2StatePersistDir(dir.string());
    }
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
BOOST_AUTO_TEST_CASE(unusable_store_is_an_error_and_nothing_is_published) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-import-failure-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    { std::ofstream obstruction(dir); obstruction << "not a directory"; }
    // A store that cannot be opened is reported; the node does not carry on
    // without one.
    BOOST_CHECK_THROW(SetV2StatePersistDir(dir.string()), V2StateCacheError);
    BOOST_CHECK(!GetBlockStateStoreInfo().open);
    std::filesystem::remove(dir);
    SetV2StatePersistDir(dir.string());
    BOOST_CHECK(GetBlockStateStoreInfo().open);
    const BlockHash hash{uint256::ONE};
    lotus::v2::MonetaryState monetary;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(BlockHash{}, root, monetary));
    BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, monetary));
    ImportV2BlockStateCoinsAndMonetary(hash, {}, monetary, lotus::v2::HeaderHistoryFrontier{}, true);
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
// States below the pruning height go, with the tree nodes only they used;
// the states above it stay readable and still give their blocks' roots.
BOOST_AUTO_TEST_CASE(pruning_drops_old_states_and_keeps_recent_ones) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-state-prune-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    SetV2StatePersistDir(dir.string());
    const auto coinbase = [](uint64_t height) {
        CMutableTransaction cb;
        cb.nVersion = 7;
        cb.vin.resize(1);
        cb.vin[0].prevout = COutPoint();
        cb.vin[0].nFlags = 2;
        // The amount makes each block's coin a different one.
        cb.vout.push_back(OpTrueOutput(int64_t(100 + height) * SATOSHI));
        return MakeTransactionRef(std::move(cb));
    };
    std::vector<CBlock> chain;
    BlockHash previous{uint256::ONE};
    for (uint64_t height = 1; height <= 30; ++height) {
        CBlock block;
        block.nBits = 0x207fffff;
        block.nHeight = height;
        block.hashPrevBlock = previous;
        block.vtx.push_back(coinbase(height));
        block.hashStateRoot =
            ComputeV2BlockStateRoot(block, previous, height, 0, false);
        BOOST_REQUIRE(!block.hashStateRoot.IsNull());
        RecordV2BlockState(block, block.GetHash(), previous, height, 0);
        previous = block.GetHash();
        chain.push_back(block);
    }
    const BlockStateStoreInfo before = GetBlockStateStoreInfo();
    BOOST_CHECK_EQUAL(before.states, 30U);
    PruneBlockStates(21);
    const BlockStateStoreInfo after = GetBlockStateStoreInfo();
    BOOST_CHECK_EQUAL(after.states, 10U);
    BOOST_CHECK_LT(after.nodes, before.nodes);
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    for (const CBlock &block : chain) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        const bool found = GetV2BlockStateSnapshot(block.GetHash(), root, monetary);
        BOOST_CHECK_EQUAL(found, block.nHeight >= 21);
        if (!found) continue;
        // Every node of the kept tree is still there.
        uint64_t coins = 0;
        lotus::v2::SmtForEachNode(root, [&](const lotus::v2::SmtNodePtr &node) {
            coins += node->IsLeaf();
        });
        BOOST_CHECK_EQUAL(coins, root ? root->count : 0);
        const auto digest = lotus::v2::StateRoot(
            GetActiveV2ChainId(), block.nHeight, lotus::v2::SmtRoot(root), monetary);
        BOOST_CHECK(std::equal(digest.begin(), digest.end(),
                               block.hashStateRoot.begin()));
    }
    // A block can still be built on the tip after pruning.
    CBlock next;
    next.nBits = 0x207fffff;
    next.nHeight = 31;
    next.hashPrevBlock = previous;
    next.vtx.push_back(coinbase(31));
    BOOST_CHECK(!ComputeV2BlockStateRoot(next, previous, 31, 0, false).IsNull());
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
// The value total of the UTXO tree counts native atoms only and does not wrap
// at 2^64: five coins of 2^62 atoms sum to 5 * 2^62, a token coin of 2^63
// units adds nothing, and erasing coins subtracts exactly.
BOOST_AUTO_TEST_CASE(utxo_tree_value_total_is_wide_and_native_only) {
    const uint64_t big = uint64_t{1} << 62;
    auto coin_at = [](uint8_t n, uint64_t value, bool token) {
        lotus::v2::Coin coin;
        coin.outpoint.tx_id.fill(n);
        coin.outpoint.index = n;
        const uint8_t script[1] = {V2_OP_TRUE};
        coin.output = V0LeafV2Output(1 * SATOSHI, script);
        coin.output.value = value;
        if (token) {
            coin.output.flags |= 1;
            coin.output.token_id.fill(0x77);
        }
        coin.creation_height = 1;
        return coin;
    };
    std::shared_ptr<const lotus::v2::SmtNode> root;
    for (uint8_t n = 1; n <= 5; ++n) {
        lotus::v2::SmtInsert(root, coin_at(n, big, false));
    }
    BOOST_REQUIRE(root != nullptr);
    BOOST_CHECK_EQUAL(root->count, 5U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{5} * big);
    BOOST_CHECK(lotus::v2::SmtTotal(root) > lotus::v2::SmtValue{UINT64_MAX});

    lotus::v2::SmtInsert(root, coin_at(9, uint64_t{1} << 63, true));
    BOOST_CHECK_EQUAL(root->count, 6U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{5} * big);

    lotus::v2::SmtErase(root, coin_at(2, big, false).outpoint);
    lotus::v2::SmtErase(root, coin_at(9, 0, true).outpoint);
    BOOST_CHECK_EQUAL(root->count, 4U);
    BOOST_CHECK(lotus::v2::SmtTotal(root) == lotus::v2::SmtValue{4} * big);

    // The batch path builds the same totals.
    std::shared_ptr<const lotus::v2::SmtNode> batched;
    std::vector<lotus::v2::Coin> coins;
    for (uint8_t n = 1; n <= 40; ++n) {
        coins.push_back(coin_at(n, big, n % 8 == 0));
    }
    lotus::v2::SmtBatchUpdateParallel(batched, {}, coins);
    BOOST_REQUIRE(batched != nullptr);
    BOOST_CHECK_EQUAL(batched->count, 40U);
    BOOST_CHECK(lotus::v2::SmtTotal(batched) == lotus::v2::SmtValue{35} * big);

    // And the supply a block state reports is that total.
    const BlockHash hash{uint256::ONE};
    SetV2BlockCirculatingSupplyForTest(hash, lotus::v2::SmtTotal(batched));
    BOOST_CHECK(GetV2BlockCirculatingSupply(hash) == lotus::v2::SmtValue{35} * big);
    SetV2BlockCirculatingSupplyForTest(hash, 0);
}

BOOST_AUTO_TEST_SUITE_END()
