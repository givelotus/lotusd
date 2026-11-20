// Copyright (c) 2026 The Lotus developers
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <lotus_v2/candidate_state_key.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/network_profile.h>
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

template <typename Import> bool AttemptStateImport(Import &&import) {
    if constexpr (std::is_void_v<decltype(import())>) {
        import();
        return true;
    } else {
        return import();
    }
}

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
BOOST_AUTO_TEST_CASE(candidate_cache_respects_scoped_monetary_profile) {
    CBlock block;
    block.nBits = 0x207fffff;
    block.nHeight = 1;
    CMutableTransaction coinbase;
    coinbase.nVersion = 7;
    coinbase.vin.resize(1);
    coinbase.vin[0].nFlags = 2;
    coinbase.vout.push_back(OpTrueOutput(1000 * SATOSHI));
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));

    lotus::v2::MonetaryState parent;
    uint256 warmed;
    {
        const lotus::v2::ScopedV2MonetaryNetwork network(
            lotus::v2::RegtestMonetaryConstants);
        parent = lotus::v2::GetInitialV2MonetaryState();
        warmed = ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0);
    }

    auto other = lotus::v2::RegtestMonetaryConstants;
    other.ema_shift = 1;
    const lotus::v2::ScopedV2MonetaryNetwork network(other);
    BOOST_REQUIRE(parent == lotus::v2::GetInitialV2MonetaryState());
    const auto next = V2BlockMonetaryTransition(block, parent, {}).state;
    const auto root = lotus::v2::StateRoot(
        GetActiveV2ChainId(), 1, lotus::v2::EmptyUtxoRoot(), next);
    const uint256 expected(Span<const uint8_t>(root.data(), root.size()));
    BOOST_REQUIRE(warmed != expected);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{}, 1, 0) == expected);
}
BOOST_AUTO_TEST_CASE(checked_monetary_state_is_separate_from_candidate_preview) {
    CBlock genesis;
    genesis.nBits = 0x207fffff;
    genesis.nNonce = 0x1004;
    genesis.hashStateRoot = ComputeV2BlockStateRoot(genesis, BlockHash{}, 0, 0);
    const BlockHash parent = genesis.GetHash();
    RecordV2BlockState(genesis, parent, BlockHash{}, 0, 0);

    CBlock block;
    block.hashPrevBlock = parent;
    block.nHeight = 1;
    block.nBits = genesis.nBits;
    CMutableTransaction coinbase;
    coinbase.nVersion = 7;
    coinbase.vin.resize(1);
    coinbase.vin[0].nFlags = 2;
    coinbase.vout.push_back(OpTrueOutput(1000 * SATOSHI));
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));

    V2BlockMonetaryCarryForward checked;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(parent, root, checked.parent_state));
    checked.next_state = V2BlockMonetaryTransition(
        block, checked.parent_state, {}).state;
    const auto preview = ComputeV2BlockStateRoot(block, parent, 1, 0);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, parent, 1, 0, checked) == preview);

    // Model an accounting schedule that produced a different EMA. The
    // commitment must use that record and derive its history from the parent.
    ++checked.next_state.ema_block_cost;
    checked.next_state.history_root.fill(0x5a);
    auto expected_monetary = checked.next_state;
    const auto frontier = GetV2NextBlockHistoryFrontier(parent, 1);
    BOOST_REQUIRE(frontier.has_value());
    expected_monetary.history_root =
        lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(), *frontier);
    const auto root_bytes = lotus::v2::StateRoot(
        GetActiveV2ChainId(), 1, lotus::v2::EmptyUtxoRoot(), expected_monetary);
    const uint256 expected(Span<const uint8_t>(root_bytes.data(), root_bytes.size()));
    BOOST_REQUIRE(expected != preview);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, parent, 1, 0, checked) == expected);
    BOOST_CHECK(ComputeV2BlockStateRoot(block, parent, 1, 0) == preview);

    block.hashStateRoot = preview;
    BOOST_CHECK_THROW(
        RecordV2BlockState(block, block.GetHash(), parent, 1, 0, false, checked),
        std::invalid_argument);
    lotus::v2::MonetaryState stored;
    BOOST_CHECK(!GetV2BlockStateSnapshot(block.GetHash(), root, stored));

    block.hashStateRoot = expected;
    auto wrong_parent = checked;
    ++wrong_parent.parent_state.ema_block_cost;
    BOOST_CHECK_THROW(
        RecordV2BlockState(block, block.GetHash(), parent, 1, 0, false, wrong_parent),
        V2StateCacheError);
    BOOST_CHECK(!GetV2BlockStateSnapshot(block.GetHash(), root, stored));
    BOOST_CHECK_NO_THROW(
        RecordV2BlockState(block, block.GetHash(), parent, 1, 0, false, checked));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(block.GetHash(), root, stored));
    BOOST_CHECK(stored == expected_monetary);

    CMutableTransaction ordinary;
    ordinary.nVersion = 7;
    auto &input = ordinary.vin.emplace_back();
    input.nFlags = 1;
    input.prevout = COutPoint(TxId(uint256(1)), 0);
    input.vWitnesses.emplace_back().script = {V2_OP_TRUE};
    ordinary.vout.push_back(OpTrueOutput(1000 * SATOSHI));
    block.vtx.push_back(MakeTransactionRef(std::move(ordinary)));
    const auto guessed = ComputeV2BlockStateRoot(block, parent, 1, 0, checked);
    checked.ordinary_fees = std::span<const Amount>{};
    BOOST_CHECK_THROW(ComputeV2BlockStateRoot(block, parent, 1, 0, checked),
                      V2StateCacheError);
    const std::array<Amount, 1> fees{263 * SATOSHI};
    checked.ordinary_fees = std::span<const Amount>(fees);
    block.hashStateRoot = ComputeV2BlockStateRoot(block, parent, 1, 0, checked);
    BOOST_CHECK(block.hashStateRoot != guessed);
    BOOST_CHECK_NO_THROW(
        RecordV2BlockState(block, block.GetHash(), parent, 1, 0, false, checked));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(block.GetHash(), root, stored));
    lotus::v2::Outpoint created{};
    const TxId id = block.vtx.back()->GetId();
    std::copy(id.begin(), id.end(), created.tx_id.begin());
    const auto *coin = lotus::v2::SmtFindBorrowed(root.get(), created);
    BOOST_REQUIRE(coin);
    BOOST_CHECK_EQUAL(coin->fee_per_output, 263U);
    BOOST_CHECK_EQUAL(coin->expiration_height,
                      lotus::v2::ComputeUtxoExpirationHeight(1, false, 263));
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
    BOOST_CHECK_EQUAL(GetV2BlockCirculatingSupply(BlockHash{}), 777);
    BOOST_CHECK(ComputeV2StateRootFromOverlay(coinbase, overlay, 0x207fffff, 1, 0,
                                             true, &hash, &expected) == expected);
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
}
BOOST_AUTO_TEST_CASE(child_of_reloaded_parent_is_persisted_on_eviction) {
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
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    std::shared_ptr<const lotus::v2::SmtNode> loaded;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(parent_hash, loaded, monetary));
    // Drop this read-back cache entry without deleting its complete file, so
    // deriving the new child has to load the already-persisted parent itself.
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
    // Exceed the existing64-entry disk-backed cache without revisiting child.
    for (uint64_t i = 0; i < 65; ++i) {
        CBlock other;
        other.nBits = 0x207fffff;
        other.nHeight = 1;
        other.nNonce = 0x5600 + i;
        other.hashStateRoot = ComputeV2BlockStateRoot(other, BlockHash{}, 1, 0, false);
        RecordV2BlockState(other, other.GetHash(), BlockHash{}, 1, 0);
    }
    const auto child_file = dir / (child_hash.GetHex() + ".bin");
    const bool persisted = std::filesystem::is_regular_file(child_file);
    BOOST_CHECK_MESSAGE(persisted, "Missing newly derived child file: " << child_file.string());
    BOOST_CHECK(GetV2BlockStateSnapshot(child_hash, loaded, monetary));
    if (persisted) {
        const auto digest = lotus::v2::StateRoot(GetActiveV2ChainId(), 2,
                                                lotus::v2::SmtRoot(loaded), monetary);
        uint256 restored;
        std::copy_n(digest.begin(), 32, restored.begin());
        BOOST_CHECK(restored == child.hashStateRoot);
    }
    SetV2StatePersistDir("");
    if (persisted) std::filesystem::remove_all(dir);
}
BOOST_AUTO_TEST_CASE(failed_import_is_not_published_and_can_retry) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-import-failure-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    { std::ofstream obstruction(dir); obstruction << "not a directory"; }
    SetV2StatePersistDir(dir.string());
    const BlockHash hash{uint256::ONE};
    SetV2BlockCirculatingSupplyForTest(BlockHash{}, 777);
    lotus::v2::MonetaryState monetary;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(BlockHash{}, root, monetary));
    BOOST_CHECK(!AttemptStateImport([&] { return ImportV2BlockStateCoinsAndMonetary(hash, {}, monetary, lotus::v2::HeaderHistoryFrontier{}, {}, true); }));
    BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, monetary));
    BOOST_CHECK_EQUAL(GetV2BlockCirculatingSupply(BlockHash{}), 777);
    std::filesystem::remove(dir);
    std::filesystem::create_directory(dir);
    BOOST_REQUIRE(AttemptStateImport([&] { return ImportV2BlockStateCoinsAndMonetary(hash, {}, monetary, lotus::v2::HeaderHistoryFrontier{}, {}, true); }));
    BOOST_CHECK(std::filesystem::exists(dir / (hash.GetHex() + ".bin")));
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
BOOST_AUTO_TEST_CASE(state_flush_reports_write_failure_and_retries) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-flush-failure-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    { std::ofstream obstruction(dir); obstruction << "not a directory"; }
    SetV2StatePersistDir(dir.string());
    const BlockHash hash{uint256::ONE};
    SetV2BlockCirculatingSupplyForTest(hash, 42);
    BOOST_CHECK(!AttemptStateImport([] { return FlushV2BlockStatesToDisk(); }));
    BOOST_CHECK_EQUAL(GetV2BlockCirculatingSupply(hash), 42);
    std::filesystem::remove(dir);
    std::filesystem::create_directory(dir);
    BOOST_REQUIRE(AttemptStateImport([] { return FlushV2BlockStatesToDisk(); }));
    BOOST_CHECK(std::filesystem::exists(dir / (hash.GetHex() + ".bin")));
    SetV2StatePersistDir("");
    SetV2StatePersistDir(dir.string());
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, monetary));
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
BOOST_AUTO_TEST_CASE(repeated_failed_eviction_keeps_cache_bounded_and_supply_atomic) {
    const auto path = std::filesystem::temp_directory_path() /
        ("lotus-eviction-failure-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    { std::ofstream obstruction(path); obstruction << "not a directory"; }
    SetV2StatePersistDir(path.string());
    auto hash = [](unsigned n) { uint256 value; value.begin()[0] = n; value.begin()[1] = n >> 8; return BlockHash{value}; };
    for (unsigned n = 1; n <= 64; ++n) SetV2BlockCirculatingSupplyForTest(hash(n), n);
    for (unsigned n = 65; n <= 164; ++n) {
        BOOST_CHECK_THROW(SetV2BlockCirculatingSupplyForTest(hash(n), n), std::runtime_error);
        BOOST_CHECK_EQUAL(GetV2BlockCirculatingSupply(BlockHash{}), 64);
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_CHECK(!GetV2BlockStateSnapshot(hash(n), root, monetary));
    }
    for (unsigned n = 1; n <= 64; ++n)
        BOOST_CHECK_EQUAL(GetV2BlockCirculatingSupply(hash(n)), n);
    // Retrying after restoring writable storage can evict/persist the old entry.
    std::filesystem::remove(path);
    std::filesystem::create_directory(path);
    BOOST_CHECK_NO_THROW(SetV2BlockCirculatingSupplyForTest(hash(65), 65));
    BOOST_CHECK(std::filesystem::exists(path / (hash(1).GetHex() + ".bin")));
    SetV2StatePersistDir("");
    std::filesystem::remove_all(path);
}
#ifndef WIN32
BOOST_AUTO_TEST_CASE(snapshot_disk_read_does_not_hold_cache_mutex) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-candidate-io-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directory(dir);
    const BlockHash hash{uint256::ONE};
    const auto path = dir / (hash.GetHex() + ".bin");
    BOOST_REQUIRE_EQUAL(mkfifo(path.c_str(), 0600), 0);
    SetV2StatePersistDir(dir.string());
    auto disk_read = std::async(std::launch::async, [&] {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        return GetV2BlockStateSnapshot(hash, root, monetary);
    });
    // FIFO open handshakes with the reader, which then blocks for bytes.
    std::ofstream release(path, std::ios::binary);
    auto cache_read = std::async(std::launch::async, [] {
        return GetV2BlockCirculatingSupply(BlockHash{});
    });
    const bool cache_available = cache_read.wait_for(std::chrono::milliseconds(100)) ==
        std::future_status::ready;
    // Release the blocked reader in both versions, so a failed assertion does
    // not leave a thread/fifo behind or turn a causal failure into a timeout.
    release.close();
    BOOST_CHECK(!disk_read.get());
    cache_read.get();
    BOOST_CHECK(cache_available);
    SetV2StatePersistDir("");
    std::filesystem::remove_all(dir);
}
#endif
BOOST_AUTO_TEST_SUITE_END()
