// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Durability of the node's per-block V2 state files: a state is either
// reconstructed exactly from its files, or not at all.

#include <lotus_v2/mempool_overlay.h>
#include <arith_uint256.h>
#include <chain.h>
#include <common/args.h>
#include <lotus_v2/commitment.h>
#include <node/v2_state_checkpoint.h>
#include <node/v2_state_prune.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <primitives/v2_state_retention.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <thread>
#include <filesystem>
#include <future>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

// Records a block at `height` on `parent` and returns its hash.
BlockHash RecordChild(const BlockHash &parent, uint64_t height, uint32_t nonce) {
    CBlock block;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce = nonce;
    block.hashPrevBlock = parent;
    block.hashStateRoot = ComputeV2BlockStateRoot(block, parent, height, 0, false);
    const auto hash = block.GetHash();
    RecordV2BlockState(block, hash, parent, height, 0);
    return hash;
}

std::vector<lotus::v2::Coin> MakeCoins(uint32_t count, uint8_t tag) {
    std::vector<lotus::v2::Coin> coins(count);
    for (uint32_t i = 0; i < count; ++i) {
        auto &coin = coins[i];
        coin.outpoint.tx_id[0] = tag;
        std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
        coin.output.value = 1000 + i;
        coin.output.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e})};
        coin.output.paths = {{0}};
        coin.creation_height = 1;
    }
    return coins;
}

// Block states with a block index above them, as the node keeps them.
// Height 1 is an imported state of `coins` coins (one complete file);
// later heights are recorded blocks (one change file each).
struct IndexedChain {
    std::deque<BlockHash> hashes;
    std::deque<CBlockIndex> index;

    explicit IndexedChain(uint32_t coins, uint32_t nonce_base) : m_nonce{nonce_base} {
        hashes.push_back(BlockHash{uint256::ONE});
        index.emplace_back();
        index.back().phashBlock = &hashes.back();
        index.back().nHeight = 0;
        const BlockHash first = RecordChild(hashes.back(), 1, m_nonce++);
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(first, root, monetary));
        const auto frontier = GetV2NextBlockHistoryFrontier(hashes.back(), 1);
        BOOST_REQUIRE(frontier);
        uint256 raw = first;
        raw.begin()[31] ^= 0x80; // A different hash for the imported state.
        const BlockHash imported{raw};
        BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(imported, MakeCoins(coins, 0xcc),
                                                         monetary, *frontier, {}));
        Append(imported);
    }

    const CBlockIndex &Tip() const { return index.back(); }

    void Extend(int blocks) {
        for (int i = 0; i < blocks; ++i) {
            Append(RecordChild(hashes.back(), uint64_t(Tip().nHeight + 1), m_nonce++));
        }
    }

private:
    void Append(const BlockHash &hash) {
        const CBlockIndex *prev = &index.back();
        hashes.push_back(hash);
        index.emplace_back();
        index.back().phashBlock = &hashes.back();
        index.back().pprev = const_cast<CBlockIndex *>(prev);
        index.back().nHeight = prev->nHeight + 1;
    }
    uint32_t m_nonce;
};

// The coin root and the monetary record, whose history root is rebuilt from
// the stored header-history frontier on load.
std::pair<lotus::v2::Hash, lotus::v2::MonetaryState> RootOf(const BlockHash &hash) {
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
    return {lotus::v2::SmtRoot(root), monetary};
}

void Restart(const fs::path &dir) {
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_state_checkpoint_tests, BasicTestingSetup)

// A state whose ancestor file is gone cannot be rebuilt. Loading it must fail
// rather than replay the remaining deltas over an empty tree, which would
// publish a state that matches no block.
BOOST_AUTO_TEST_CASE(missing_ancestor_file_fails_the_load) {
    const auto dir = m_path_root / "missing-ancestor";
    SetV2StatePersistDir(fs::PathToString(dir));
    // Height 1 sits on a genesis that has no state of its own.
    const BlockHash genesis{uint256::ONE};
    const auto one = RecordChild(genesis, 1, 0x7101);
    const auto two = RecordChild(one, 2, 0x7102);
    const auto three = RecordChild(two, 3, 0x7103);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());

    // Every file present: the chain down to height 1 loads.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(GetV2BlockStateSnapshot(three, root, monetary));

    // Height 2's file removed: height 3 has no way back to a known state.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(fs::remove(dir / fs::u8path(two.GetHex() + ".bin")));
    BOOST_CHECK(!GetV2BlockStateSnapshot(three, root, monetary));
    // Height 1's own parent is genesis, which may legitimately have no file.
    BOOST_CHECK(GetV2BlockStateSnapshot(one, root, monetary));

    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A fast-sync pivot holds the whole coin set, which passes a million coins
// long before the chain is old. Its state file must load again after a
// restart; the reader may only refuse counts the file is too short to hold.
BOOST_AUTO_TEST_CASE(state_above_a_million_coins_reloads) {
    const auto dir = m_path_root / "large-state";
    SetV2StatePersistDir(fs::PathToString(dir));
    const BlockHash genesis{uint256::ONE};
    const auto one = RecordChild(genesis, 1, 0x7201);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(one, root, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(one, 2);
    BOOST_REQUIRE(frontier);
    std::vector<lotus::v2::Coin> coins(1'000'500);
    for (uint32_t i = 0; i < coins.size(); ++i) {
        auto &coin = coins[i];
        coin.outpoint.tx_id[0] = 0xcc;
        std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
        coin.output.value = 1000;
        coin.output.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e})};
        coin.output.paths = {{0}};
        coin.creation_height = 1;
    }
    const BlockHash pivot{uint256S("aa00000000000000000000000000000000000000000000000000000000000002")};
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(pivot, coins, monetary, *frontier, {}));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot, root, monetary));
    const auto expected = lotus::v2::SmtRoot(root);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());

    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot, root, monetary));
    BOOST_CHECK_EQUAL(root->count, coins.size());
    BOOST_CHECK(lotus::v2::SmtRoot(root) == expected);

    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// Without checkpoints, loading a state replays every change file back to
// the last complete one, however many blocks that is. With them, a load
// reads at most max_blocks change files and one complete file.
BOOST_AUTO_TEST_CASE(restart_reads_a_bounded_number_of_files) {
    const auto dir = m_path_root / "checkpoints";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 8, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    IndexedChain chain{500, 0x7300};
    IndexedChain control{500, 0x7400};
    std::map<int, std::pair<BlockHash, std::pair<lotus::v2::Hash, lotus::v2::MonetaryState>>> roots;
    for (int height = 2; height <= 41; ++height) {
        chain.Extend(1);
        control.Extend(1);
        BOOST_REQUIRE(FlushV2BlockStatesToDisk());
        const uint64_t inspected = checkpoints.FilesInspected();
        BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
        checkpoints.WaitForIdle();
        // Only the first call after Open reads state files.
        if (height > 2) BOOST_CHECK_EQUAL(checkpoints.FilesInspected(), inspected);
        if (height == 21 || height == 41) {
            const auto walk = checkpoints.WalkToCheckpoint(chain.Tip());
            BOOST_CHECK(walk.reached_complete);
            BOOST_CHECK_LT(walk.blocks, 8U);
            roots[height] = {chain.Tip().GetBlockHash(), RootOf(chain.Tip().GetBlockHash())};
        }
    }
    const auto unbounded = checkpoints.WalkToCheckpoint(control.Tip());
    BOOST_CHECK(unbounded.reached_complete);
    BOOST_CHECK_EQUAL(unbounded.blocks, 40U);

    Restart(dir);
    for (const auto &[height, entry] : roots) {
        BOOST_CHECK_MESSAGE(RootOf(entry.first) == entry.second, "root at height " << height);
    }
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A checkpoint is written beside the block's file and renamed over it. A
// crash before the rename leaves the old file, which still loads, and the
// half-written file is removed when the directory is opened again.
BOOST_AUTO_TEST_CASE(crash_before_rename_keeps_the_old_file) {
    const auto dir = m_path_root / "checkpoint-crash";
    SetV2StatePersistDir(fs::PathToString(dir));
    IndexedChain chain{300, 0x7500};
    chain.Extend(6);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const BlockHash tip = chain.Tip().GetBlockHash();
    const auto expected = RootOf(tip);
    const auto tmp = dir / fs::u8path(tip.GetHex() + ".bin.checkpoint.tmp");

    // The tip (height 7) is a checkpoint height.
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 7, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    checkpoints.m_before_rename = [] { return false; };
    BOOST_CHECK(checkpoints.AfterFlush(chain.Tip()));
    checkpoints.WaitForIdle();
    BOOST_CHECK_EQUAL(checkpoints.Written(), 0U);
    BOOST_CHECK(fs::exists(tmp));
    BOOST_CHECK(!InspectV2StateFile(dir, tip).complete);

    Restart(dir);
    checkpoints.Open(dir);
    BOOST_CHECK(!fs::exists(tmp));
    BOOST_CHECK(RootOf(tip) == expected);

    checkpoints.m_before_rename = nullptr;
    BOOST_REQUIRE(RootOf(tip) == expected); // Cached again for the checkpoint.
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
    checkpoints.WaitForIdle();
    BOOST_CHECK(InspectV2StateFile(dir, tip).complete);
    BOOST_CHECK_EQUAL(checkpoints.WalkToCheckpoint(chain.Tip()).blocks, 0U);
    Restart(dir);
    BOOST_CHECK(RootOf(tip) == expected);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A block's coinbase coins enter the tree with the next block, so its state
// holds them apart, as its pending coinbase. A checkpoint keeps them.
BOOST_AUTO_TEST_CASE(checkpoint_keeps_the_pending_coinbase) {
    const auto dir = m_path_root / "checkpoint-pending";
    SetV2StatePersistDir(fs::PathToString(dir));
    const BlockHash genesis{uint256::ONE};
    const auto one = RecordChild(genesis, 1, 0x7701);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(one, root, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(one, 2);
    BOOST_REQUIRE(frontier);
    auto pending = MakeCoins(2, 0xcb);
    for (auto &coin : pending) coin.coinbase = true;
    const BlockHash hash{uint256S("aa00000000000000000000000000000000000000000000000000000000000003")};
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(hash, MakeCoins(5, 0xca), monetary, *frontier,
                                                     pending));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, monetary));
    uint64_t bytes = 0;
    BOOST_REQUIRE(WriteV2StateCheckpoint(dir, hash, root, monetary, *frontier, pending, bytes));

    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    std::vector<lotus::v2::Coin> loaded;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(hash, loaded));
    BOOST_REQUIRE_EQUAL(loaded.size(), pending.size());
    for (size_t i = 0; i < pending.size(); ++i) {
        BOOST_CHECK(loaded[i].outpoint == pending[i].outpoint);
        BOOST_CHECK(loaded[i].coinbase);
    }
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A checkpoint of a state above a million coins loads again.
BOOST_AUTO_TEST_CASE(large_checkpoint_reloads) {
    const auto dir = m_path_root / "checkpoint-large";
    SetV2StatePersistDir(fs::PathToString(dir));
    IndexedChain chain{1'000'500, 0x7600};
    chain.Extend(1);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const BlockHash tip = chain.Tip().GetBlockHash();
    const auto expected = RootOf(tip);
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 1, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
    checkpoints.WaitForIdle();
    BOOST_REQUIRE(InspectV2StateFile(dir, tip).complete);
    Restart(dir);
    // The parent's file is not needed any more.
    BOOST_REQUIRE(fs::remove(dir / fs::u8path(chain.Tip().pprev->GetBlockHash().GetHex() + ".bin")));
    BOOST_CHECK(RootOf(tip) == expected);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A damaged count in a large state file must not make the reader reserve
// memory far beyond the file's size, and a failed allocation is a local
// storage error, not an exception out of the loader.
BOOST_AUTO_TEST_CASE(corrupt_count_in_a_large_file_fails_cleanly) {
    const auto dir = m_path_root / "corrupt-count";
    fs::create_directories(dir);
    SetV2StatePersistDir(fs::PathToString(dir));
    const uint64_t file_bytes = 4ull << 30; // Sparse: only the header is written.
    auto write = [&](const BlockHash &hash, bool delta) {
        std::vector<uint8_t> head(56, 0);
        head[16] = 1; // Nonzero previous work.
        auto put = [&head](uint64_t v, unsigned bytes) {
            for (unsigned i = 0; i < bytes; ++i) head.push_back(uint8_t(v >> (8 * i)));
        };
        const uint64_t count = file_bytes / 5; // Within the file-size bound.
        if (delta) {
            put(0xFFFFFFFFFFFFFFFEULL, 8);
            head.insert(head.end(), 32, 0);
            put(0, 4);
            put(count, 4);
        } else {
            put(count, 8);
        }
        const auto path = dir / fs::u8path(hash.GetHex() + ".bin");
        FILE *file = fsbridge::fopen(path, "wb");
        BOOST_REQUIRE(file);
        BOOST_REQUIRE_EQUAL(std::fwrite(head.data(), 1, head.size(), file), head.size());
        std::fclose(file);
        fs::resize_file(path, file_bytes);
    };
    const BlockHash full{uint256S("cc00000000000000000000000000000000000000000000000000000000000001")};
    const BlockHash delta{uint256S("cc00000000000000000000000000000000000000000000000000000000000002")};
    write(full, false);
    write(delta, true);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!GetV2BlockStateSnapshot(full, root, monetary)));
    BOOST_CHECK_NO_THROW(BOOST_CHECK(!GetV2BlockStateSnapshot(delta, root, monetary)));
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// The coins database records a new best block right after the V2 states
// are flushed, so every state file written since the previous flush must be
// on disk by then. A power loss drops whatever was not synced; the flushed
// states must still load.
BOOST_AUTO_TEST_CASE(flush_syncs_every_state_file_it_relies_on) {
    const auto dir = m_path_root / "durable";
    SetV2StatePersistDir(fs::PathToString(dir));
    std::set<fs::path> synced;
    // A file is synced under its temporary name, then renamed: a crash can
    // then leave the old file or the whole new one, never a renamed file
    // whose contents had not reached the disk.
    size_t renamed_before_sync = 0;
    SetV2StateSyncObserverForTest([&](const std::filesystem::path &path) {
        const auto synced_path = fs::PathFromString(path.string());
        if (synced_path.extension() == ".bin" && fs::exists(synced_path)) ++renamed_before_sync;
        synced.insert(synced_path);
    });
    // Each file is handed to the drive by the writer, before its rename.
    size_t committed = 0;
    size_t renamed_before_commit = 0;
    SetV2StateFileCommitForTest([&](FILE *file, const std::filesystem::path &final_path) {
        ++committed;
        if (std::filesystem::exists(final_path)) ++renamed_before_commit;
        return FileCommitToDevice(file);
    });
    IndexedChain chain{200, 0x7700};
    chain.Extend(5);
    const uint64_t full_flushes = GetV2StateFullFlushesForTest();
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    chain.Extend(5);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    SetV2StateFileCommitForTest(nullptr);
    SetV2StateSyncObserverForTest(nullptr);
    BOOST_CHECK_EQUAL(renamed_before_sync, 0U);
    size_t files = 0;
    for (const auto &entry : fs::directory_iterator(dir)) files += entry.path().extension() == ".bin";
    BOOST_CHECK_EQUAL(committed, files);
    BOOST_CHECK_EQUAL(renamed_before_commit, 0U);
    // Syncing a file hands it to the drive; one full flush of the drive's
    // cache per flush makes them durable (F_FULLFSYNC on macOS).
    BOOST_CHECK_EQUAL(GetV2StateFullFlushesForTest() - full_flushes, 2U);
    const BlockHash tip = chain.Tip().GetBlockHash();
    const auto expected = RootOf(tip);

    // Simulate the loss: every state file that was never synced is gone.
    SetV2StatePersistDir("");
    BOOST_CHECK(synced.count(dir));
    size_t lost = 0;
    for (const auto &entry : fs::directory_iterator(dir)) {
        if (!synced.count(entry.path())) {
            fs::remove(entry.path());
            ++lost;
        }
    }
    BOOST_TEST_MESSAGE(lost << " unsynced files dropped, " << synced.size() << " synced");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_CHECK(RootOf(tip) == expected);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A state file can be removed while a flush is syncing the batch that
// wrote it. The flush still succeeds: its full flush of the drive's
// cache is issued on the directory, not on a file that may be gone.
BOOST_AUTO_TEST_CASE(flush_survives_a_file_removed_meanwhile) {
    const auto dir = m_path_root / "removed-meanwhile";
    SetV2StatePersistDir(fs::PathToString(dir));
    IndexedChain chain{200, 0x7d40};
    chain.Extend(3);
    SetV2StateSyncObserverForTest([&](const std::filesystem::path &path) {
        if (fs::PathFromString(path.string()) != dir) return;
        // Removed meanwhile, once the directory is synced.
        for (const auto &entry : fs::directory_iterator(dir)) fs::remove(entry.path());
    });
    const bool flushed = FlushV2BlockStatesToDisk();
    SetV2StateSyncObserverForTest(nullptr);
    BOOST_CHECK(flushed);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// The fast-sync peel has a complete state file written at each checkpoint
// height while it holds cs_main. A checkpoint being written then (about
// 1.4 s at 3 million coins) must not make it wait: its write is queued
// behind that one.
BOOST_AUTO_TEST_CASE(background_write_is_queued_behind_one_under_way) {
    const auto dir = m_path_root / "queued-write";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 1000, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    IndexedChain chain{200, 0x7d80};
    chain.Extend(2);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const CBlockIndex &second = chain.Tip();
    const CBlockIndex &first = *second.pprev;
    struct State {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        lotus::v2::HeaderHistoryFrontier frontier;
    } a, b;
    BOOST_REQUIRE(GetCachedV2BlockStateSnapshot(first.GetBlockHash(), a.root, a.monetary, &a.frontier));
    BOOST_REQUIRE(GetCachedV2BlockStateSnapshot(second.GetBlockHash(), b.root, b.monetary, &b.frontier));
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    std::atomic<int> started{0};
    checkpoints.m_before_write = [&] {
        if (started++ == 0) released.wait();
    };
    BOOST_REQUIRE(checkpoints.WriteInBackground(dir, first.GetBlockHash(), first.nHeight, a.root,
                                                a.monetary, a.frontier, {}));
    auto queued = std::async(std::launch::async, [&] {
        return checkpoints.WriteInBackground(dir, second.GetBlockHash(), second.nHeight, b.root,
                                             b.monetary, b.frontier, {});
    });
    const bool returned = queued.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
    release.set_value();
    BOOST_CHECK_MESSAGE(returned, "a background write waited for the one under way");
    BOOST_CHECK(queued.get());
    checkpoints.WaitForIdle();
    checkpoints.m_before_write = nullptr;
    BOOST_CHECK(InspectV2StateFile(dir, first.GetBlockHash()).complete);
    BOOST_CHECK(InspectV2StateFile(dir, second.GetBlockHash()).complete);
    BOOST_CHECK_EQUAL(checkpoints.Written(), 2U);
    checkpoints.Open({});
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// FlushStateToDisk calls AfterFlush under cs_main. Writing a checkpoint
// encodes every coin of the state, so it must happen on another thread:
// AfterFlush returns while the write is held back, having read no file.
BOOST_AUTO_TEST_CASE(checkpoint_is_written_off_the_calling_thread) {
    const auto dir = m_path_root / "checkpoint-thread";
    SetV2StatePersistDir(fs::PathToString(dir));
    // The tip (height 6) is a checkpoint height.
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 6, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    IndexedChain chain{200'000, 0x7800};
    chain.Extend(1);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip())); // Counts the files on disk once.
    chain.Extend(4);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const BlockHash tip = chain.Tip().GetBlockHash();

    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    std::atomic<bool> started{false};
    checkpoints.m_before_write = [&] {
        started = true;
        released.wait();
    };
    const uint64_t inspected = checkpoints.FilesInspected();
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
    // Returned with the write not done (it cannot be: it is held back).
    BOOST_CHECK(!InspectV2StateFile(dir, tip).complete);
    BOOST_CHECK_EQUAL(checkpoints.FilesInspected(), inspected);
    release.set_value();
    checkpoints.WaitForIdle();
    BOOST_CHECK(started);
    BOOST_CHECK(InspectV2StateFile(dir, tip).complete);
    BOOST_CHECK_EQUAL(checkpoints.Written(), 1U);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// Fast-sync servers answer for an old state only with their newest
// checkpoint, so every node must take checkpoints at the same heights,
// whenever it happens to flush: one at each multiple of the interval.
BOOST_AUTO_TEST_CASE(checkpoints_are_taken_at_interval_heights) {
    const auto dir = m_path_root / "interval-heights";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 8, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    IndexedChain chain{300, 0x7900};
    // Flushes every 5 blocks: none of them at a multiple of 8 but 16.
    for (int flush = 0; flush < 8; ++flush) {
        chain.Extend(5);
        BOOST_REQUIRE(FlushV2BlockStatesToDisk());
        BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
        checkpoints.WaitForIdle();
    }
    BOOST_REQUIRE_EQUAL(chain.Tip().nHeight, 41);
    std::vector<int> complete;
    for (const auto &index : chain.index) {
        if (index.nHeight > 1 && InspectV2StateFile(dir, index.GetBlockHash()).complete) {
            complete.push_back(index.nHeight);
        }
    }
    const std::vector<int> expected{8, 16, 24, 32, 40};
    BOOST_CHECK_EQUAL_COLLECTIONS(complete.begin(), complete.end(), expected.begin(),
                                  expected.end());
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A node that flushes rarely (as in initial sync) may have evicted the
// interval block's state from its cache by the time it flushes. The
// checkpoint is then rebuilt from the files on the writing thread, and a
// load of it afterwards reads one file.
BOOST_AUTO_TEST_CASE(interval_checkpoint_of_an_evicted_state) {
    const auto dir = m_path_root / "interval-evicted";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 100, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    IndexedChain chain{300, 0x7a00};
    chain.Extend(198);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    const CBlockIndex *at = chain.Tip().GetAncestor(100);
    BOOST_REQUIRE(at);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(!GetCachedV2BlockStateSnapshot(at->GetBlockHash(), root, monetary));
    // Open runs under cs_main and waits for the writing thread, so that
    // thread must never wait for cs_main: an evicted state is loaded there
    // and checked against header fields taken by AfterFlush, never through
    // the block index.
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    checkpoints.m_before_write = [released] { released.wait(); };
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
    bool written_under_cs_main = false;
    {
        LOCK(cs_main);
        release.set_value();
        // The write finishes while cs_main is held. Bounded, so that a write
        // that waited for cs_main fails the test (once cs_main is released
        // below) instead of deadlocking it in Open.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        while (!(written_under_cs_main = InspectV2StateFile(dir, at->GetBlockHash()).complete) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
        if (written_under_cs_main) checkpoints.Open(dir); // As InitCoinsDB does.
    }
    BOOST_CHECK_MESSAGE(written_under_cs_main, "the checkpoint write waited for cs_main");
    checkpoints.Open(dir);
    checkpoints.m_before_write = nullptr;
    BOOST_CHECK(InspectV2StateFile(dir, at->GetBlockHash()).complete);
    // Taken once per interval height: after the reopen, it is found on disk.
    BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
    checkpoints.WaitForIdle();
    BOOST_CHECK_EQUAL(checkpoints.Written(), 0U);
    Restart(dir);
    const uint64_t files = GetV2StateFilesRead();
    BOOST_CHECK(GetV2BlockStateSnapshot(at->GetBlockHash(), root, monetary));
    BOOST_CHECK_EQUAL(GetV2StateFilesRead(), files + 1);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// Rebuilding a large state from its files takes seconds. It must not hold
// the state lock meanwhile: block connection, the mempool and the fast-sync
// server all need that lock.
BOOST_AUTO_TEST_CASE(rebuilding_a_state_does_not_hold_the_state_lock) {
    const auto dir = m_path_root / "rebuild-unlocked";
    SetV2StatePersistDir(fs::PathToString(dir));
    IndexedChain chain{1000, 0x7e00};
    chain.Extend(3);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    Restart(dir);
    std::promise<void> rebuilding;
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    bool signalled = false;
    SetV2StateRebuildHookForTest([&] {
        if (signalled) return;
        signalled = true;
        rebuilding.set_value();
        released.wait();
    });
    auto load = std::async(std::launch::async, [&] {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        return GetV2BlockStateSnapshot(chain.Tip().GetBlockHash(), root, monetary);
    });
    rebuilding.get_future().wait();
    auto other = std::async(std::launch::async, [] { return GetV2StateCacheEntries(); });
    const bool free = other.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
    release.set_value();
    BOOST_CHECK_MESSAGE(free, "the state lock was held while rebuilding");
    BOOST_CHECK(load.get());
    other.get();
    SetV2StateRebuildHookForTest(nullptr);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A fast-sync client asks for the newest checkpoint at or below its best
// header, which honest servers at that tip hold whatever their caches keep,
// rather than a state no server keeps.
BOOST_AUTO_TEST_CASE(fast_sync_client_asks_for_a_checkpoint) {
    std::deque<BlockHash> hashes;
    std::deque<CBlockIndex> index;
    for (int height = 0; height <= 5000; ++height) {
        hashes.push_back(BlockHash{ArithToUint256(arith_uint256(uint64_t(height) + 1))});
        index.emplace_back();
        index.back().phashBlock = &hashes.back();
        index.back().nHeight = height;
        if (height) index.back().pprev = &index[height - 1];
        index.back().BuildSkip();
    }
    const CBlockIndex &best = index.back();
    BOOST_REQUIRE_EQUAL(V2StateCheckpointInterval(), DEFAULT_V2_STATE_CHECKPOINT_BLOCKS);
    // Any block of the best header's chain: the newest checkpoint at or
    // below the best header, the one honest servers at that tip serve. The
    // peel then goes back from there.
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[4990], &best), &index[4032]);
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(best, &best), &index[4032]);
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[4031], &best), &index[4032]);
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[100], &best), &index[4032]);
    // Without a best header, the block's own chain.
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[4031], nullptr), &index[2016]);
    // No checkpoint below the first interval.
    BOOST_CHECK(V2FastSyncPivotFor(index[2015], &index[2015]) == nullptr);
    // The interval set for testing applies.
    gArgs.ForceSetArg("-v2statecheckpointblocks", "10");
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[4900], &best), &index[5000]);
    BOOST_CHECK_EQUAL(V2FastSyncPivotFor(index[4899], &index[4999]), &index[4990]);
    gArgs.ClearForcedArg("-v2statecheckpointblocks");
}

// The state store calls the written-file observer with its lock released,
// so a call can be under way when the observer is cleared. Clearing must
// wait for it: the checkpointer clears its observer in its destructor, and
// a call still running would use the destroyed checkpointer.
BOOST_AUTO_TEST_CASE(clearing_the_observer_waits_for_a_call_in_flight) {
    const auto dir = m_path_root / "observer-in-flight";
    SetV2StatePersistDir(fs::PathToString(dir));
    IndexedChain chain{50, 0x7b00};
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());
    chain.Extend(1);
    std::promise<void> entered;
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    std::atomic<bool> once{false};
    const int owner = 0;
    SetV2StateFileWrittenObserver(&owner, [&](const BlockHash &, uint64_t, bool) {
        if (once.exchange(true)) return;
        entered.set_value();
        released.wait();
    });
    std::thread flusher([] { FlushV2BlockStatesToDisk(); });
    entered.get_future().wait();
    std::atomic<bool> cleared{false};
    std::thread clearer([&] {
        ClearV2StateFileWrittenObserver(&owner);
        cleared = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    BOOST_CHECK(!cleared); // Still waiting for the call in flight.
    release.set_value();
    clearer.join();
    flusher.join();
    BOOST_CHECK(cleared);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

namespace {
// The block index the pruner walks: every block of `chain`, plus `extra`.
node::BlockMap IndexOf(const IndexedChain &chain,
                       const std::vector<std::pair<BlockHash, int>> &extra = {}) {
    node::BlockMap map;
    for (const auto &block : chain.index) {
        map[block.GetBlockHash()].nHeight = block.nHeight;
    }
    for (const auto &[hash, height] : extra) map[hash].nHeight = height;
    return map;
}

bool HasFile(const fs::path &dir, const BlockHash &hash) {
    return fs::exists(dir / fs::u8path(hash.GetHex() + ".bin"));
}
} // namespace

// The files below the base go, on the active chain and on stale branches;
// the base's complete file and everything above it stay, and the tip still
// loads after a restart. Without a finalized block the base is the newest
// checkpoint at least unfinalized_depth below the tip; with one, at or
// below the finalized height and finalized_margin below the tip.
BOOST_AUTO_TEST_CASE(pruning_removes_files_below_the_base) {
    const auto dir = m_path_root / "prune";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 10, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    V2StatePruner pruner{V2PrunePolicy{.finalized_margin = 5, .unfinalized_depth = 20,
                                       .interval = 10}};
    pruner.Open(dir);
    IndexedChain chain{100, 0x7c00};
    // A stale branch off height 1.
    const BlockHash stale = RecordChild(chain.hashes.back(), 2, 0x7cff);
    auto step = [&](const CBlockIndex *finalized) {
        chain.Extend(1);
        BOOST_REQUIRE(FlushV2BlockStatesToDisk());
        BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
        checkpoints.WaitForIdle();
        pruner.AfterFlush(chain.Tip(), finalized, -1, IndexOf(chain, {{stale, 2}}));
        pruner.WaitForIdle();
    };
    while (chain.Tip().nHeight < 45) step(nullptr);
    // 45 - 20 = 25: the checkpoint at 20.
    BOOST_CHECK_EQUAL(pruner.PrunedHeight(), 20);
    for (const auto &block : chain.index) {
        if (block.nHeight == 0) continue;
        BOOST_CHECK_MESSAGE(HasFile(dir, block.GetBlockHash()) == (block.nHeight >= 20),
                            "height " << block.nHeight);
    }
    BOOST_CHECK(!HasFile(dir, stale));
    BOOST_CHECK(InspectV2StateFile(dir, chain.Tip().GetAncestor(20)->GetBlockHash()).complete);

    // A finalized block at 38: min(38, 46 - 5) = 38, the checkpoint at 30.
    const CBlockIndex *finalized = chain.Tip().GetAncestor(38);
    step(finalized);
    BOOST_CHECK_EQUAL(pruner.PrunedHeight(), 30);
    BOOST_CHECK(!HasFile(dir, chain.Tip().GetAncestor(29)->GetBlockHash()));
    BOOST_CHECK(HasFile(dir, chain.Tip().GetAncestor(30)->GetBlockHash()));
    // A finalized block off the active chain does not count.
    const auto expected = RootOf(chain.Tip().GetBlockHash());
    CBlockIndex elsewhere;
    elsewhere.nHeight = 44;
    step(&elsewhere);
    BOOST_CHECK_EQUAL(pruner.PrunedHeight(), 30);

    // The height is kept on disk, and the tip still loads.
    V2StatePruner reopened{V2PrunePolicy{.finalized_margin = 5, .unfinalized_depth = 20,
                                         .interval = 10}};
    reopened.Open(dir);
    BOOST_CHECK_EQUAL(reopened.PrunedHeight(), 30);
    // A crash part way through a removal leaves files below the height.
    // After a restart they are removed, though the base has not risen.
    const BlockHash stray_a = chain.Tip().GetAncestor(3)->GetBlockHash();
    const BlockHash stray_b = chain.Tip().GetAncestor(25)->GetBlockHash();
    for (const auto &hash : {stray_a, stray_b}) {
        std::filesystem::copy_file(dir / fs::u8path(chain.Tip().GetBlockHash().GetHex() + ".bin"),
                                   dir / fs::u8path(hash.GetHex() + ".bin"));
    }
    reopened.AfterFlush(chain.Tip(), nullptr, -1, IndexOf(chain));
    reopened.WaitForIdle();
    BOOST_CHECK_EQUAL(reopened.PrunedHeight(), 30);
    BOOST_CHECK(!HasFile(dir, stray_a));
    BOOST_CHECK(!HasFile(dir, stray_b));
    BOOST_CHECK(HasFile(dir, chain.Tip().GetAncestor(30)->GetBlockHash()));
    Restart(dir);
    BOOST_CHECK(RootOf(chain.Tip().pprev->GetBlockHash()) == expected);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// While a fast-sync pivot is installed its reverse peel still loads the
// states at and below it (the pivot, the peeled states and the one the peel
// resumes from), so those files are kept; the states above the pivot are
// pruned as usual, so a node that fast-synced does not keep every state
// until its peel reaches genesis. Once the pivot is gone, the next prune
// removes the kept files below the base too.
BOOST_AUTO_TEST_CASE(fast_sync_pivot_and_the_states_below_it_are_kept) {
    const auto dir = m_path_root / "prune-pivot";
    SetV2StatePersistDir(fs::PathToString(dir));
    V2StateCheckpointer checkpoints{V2CheckpointPolicy{.max_blocks = 10, .min_bytes = 1ull << 40}};
    checkpoints.Open(dir);
    V2StatePruner pruner{V2PrunePolicy{.finalized_margin = 5, .unfinalized_depth = 20,
                                       .interval = 10}};
    pruner.Open(dir);
    IndexedChain chain{100, 0x7d00};
    const int pivot = 12;
    while (chain.Tip().nHeight < 45) {
        chain.Extend(1);
        BOOST_REQUIRE(FlushV2BlockStatesToDisk());
        BOOST_REQUIRE(checkpoints.AfterFlush(chain.Tip()));
        checkpoints.WaitForIdle();
        if (chain.Tip().nHeight >= pivot) {
            pruner.AfterFlush(chain.Tip(), nullptr, pivot, IndexOf(chain));
            pruner.WaitForIdle();
        }
    }
    BOOST_CHECK_EQUAL(pruner.PrunedHeight(), 20);
    for (int height = 1; height <= 45; ++height) {
        const bool kept = height <= pivot || height >= 20;
        BOOST_CHECK_MESSAGE(HasFile(dir, chain.Tip().GetAncestor(height)->GetBlockHash()) == kept,
                            "height " << height << (kept ? " removed" : " kept"));
    }
    // Fast sync done: no pivot.
    pruner.AfterFlush(chain.Tip(), nullptr, -1, IndexOf(chain));
    pruner.WaitForIdle();
    for (int height = 1; height <= 45; ++height) {
        BOOST_CHECK_MESSAGE(HasFile(dir, chain.Tip().GetAncestor(height)->GetBlockHash()) ==
                                (height >= 20),
                            "height " << height << " after fast sync");
    }
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(reorganizing_below_the_base_is_refused) {
    const auto dir = m_path_root / "prune-refuse";
    fs::create_directories(dir);
    {
        FILE *file = fsbridge::fopen(dir / "pruned_height", "wb");
        BOOST_REQUIRE(file);
        std::fputs("2016", file);
        std::fclose(file);
    }
    V2StatePruner pruner;
    pruner.Open(dir);
    BOOST_CHECK(!pruner.RefuseReorg(2016));
    BOOST_CHECK(!pruner.RefuseReorg(3000));
    const auto refusal = pruner.RefuseReorg(2015);
    BOOST_REQUIRE(refusal);
    BOOST_CHECK(refusal->find("-reindex") != std::string::npos);
    fs::remove_all(dir);
}

namespace {
// A block of `txs` transactions, each spending output 0 of the
// transaction at the same position in `spends` (if any) and creating one
// output; returns its hash and sets `ids` to its transactions' ids.
BlockHash RecordWide(const BlockHash &parent, uint64_t height, uint32_t nonce, size_t txs,
                     const std::vector<TxId> &spends, std::vector<TxId> &ids) {
    lotus::v2::Output out;
    out.value = 1000;
    out.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e})};
    out.paths = {{0}};
    CBlock block;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce = nonce;
    block.hashPrevBlock = parent;
    block.vtx.reserve(txs);
    ids.clear();
    for (size_t i = 0; i < txs; ++i) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        CTxIn in(COutPoint(i < spends.size() ? spends[i] : TxId{}, 0), CScript(),
                 CTxIn::SEQUENCE_FINAL);
        in.nFlags = 1;
        in.nPathIndex = 0;
        lotus::v2::BranchWitness witness;
        witness.script = {0x4e};
        in.vWitnesses = {witness};
        if (i >= spends.size()) {
            // Nothing to spend: a distinct missing outpoint per transaction.
            in.prevout = COutPoint(TxId{ArithToUint256(arith_uint256(nonce) << 32 | i)}, 0);
        }
        tx.vin = {in};
        out.value = 1000 + i;
        tx.vout = {CTxOut::FromV2Output(out)};
        block.vtx.push_back(MakeTransactionRef(std::move(tx)));
        ids.push_back(block.vtx.back()->GetId());
    }
    block.hashStateRoot = ComputeV2BlockStateRoot(block, parent, height, 0, false);
    const auto hash = block.GetHash();
    RecordV2BlockState(block, hash, parent, height, 0);
    return hash;
}

// Tree nodes of `tree` not shared with `base` at the same position.
uint64_t NodesNotIn(const lotus::v2::SmtNode *tree, const lotus::v2::SmtNode *base) {
    if (!tree || tree == base) return 0;
    uint64_t nodes = 1;
    for (unsigned bit = 0; bit < 2; ++bit) {
        const auto *other = base && !base->IsLeaf() ? base->child[bit].get() : nullptr;
        nodes += NodesNotIn(tree->child[bit].get(), other);
    }
    return nodes;
}
} // namespace

// Counting cached states bounds nothing when blocks are large: each state
// of a 100,000-transaction block holds about a hundred megabytes beyond its
// parent. The cache keeps what its states hold under a byte budget,
// evicting the oldest (written to disk first) but never below two states,
// and an evicted state still loads.
BOOST_AUTO_TEST_CASE(cached_states_stay_under_the_byte_budget) {
    const auto dir = m_path_root / "budget";
    SetV2StatePersistDir(fs::PathToString(dir));
    const uint64_t budget = 256ull << 20;
    SetV2StateCacheBudget(budget);
    IndexedChain chain{1000, 0x7e00};
    BlockHash parent = chain.Tip().GetBlockHash();
    std::vector<BlockHash> hashes;
    std::vector<TxId> spends, ids;
    for (uint32_t height = 2; height <= 7; ++height) {
        parent = RecordWide(parent, height, 0x7e00 + height, 100'000, spends, ids);
        hashes.push_back(parent);
        spends = ids;
        const uint64_t bytes = GetV2StateCacheBytes();
        BOOST_TEST_MESSAGE("height " << height << ": " << GetV2StateCacheEntries()
                                     << " states cached, " << (bytes >> 20) << " MiB charged");
        BOOST_CHECK_MESSAGE(bytes <= budget || GetV2StateCacheEntries() <= MIN_CACHED_V2_STATES,
                            "height " << height << ": " << bytes << " bytes");
        // Candidates: a quarter of the budget, or the newest alone.
        const uint64_t candidates = GetV2CandidateCacheBytes();
        BOOST_CHECK_MESSAGE(candidates <= budget / 4 || candidates <= (160ull << 20),
                            "height " << height << ": candidates " << candidates << " bytes");
    }
    // The estimate against the nodes the last block's tree really added.
    std::shared_ptr<const lotus::v2::SmtNode> tip, before;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(hashes[hashes.size() - 1], tip, monetary));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(hashes[hashes.size() - 2], before, monetary));
    const uint64_t added = NodesNotIn(tip.get(), before.get());
    const uint64_t estimate = EstimateV2StateRetainedBytes(100'000, 100'000, tip->count);
    BOOST_TEST_MESSAGE("last block added " << added << " tree nodes; estimate "
                                           << (estimate >> 20) << " MiB");
    BOOST_CHECK_GE(estimate, added * sizeof(lotus::v2::SmtNode));
    // The first block's state was evicted, and still loads from its file.
    BOOST_CHECK(!GetCachedV2BlockStateSnapshot(hashes.front(), tip, monetary));
    BOOST_CHECK(GetV2BlockStateSnapshot(hashes.front(), tip, monetary));
    SetV2StateCacheBudget(DEFAULT_V2_STATE_CACHE_BYTES);
    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()
