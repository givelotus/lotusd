// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/node_profile.h>
#include <primitives/block.h>
#include <primitives/v2_header_roots.h>
#include <primitives/v2_state_retention.h>

#include <algorithm>
#include <cassert>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <core_memusage.h>
#include <hash.h>
#include <functional>
#include <util/fs.h>
#include <util/parallel_range.h>
#include <util/fs_helpers.h>
#include <logging.h>
#include <lotus_v2/candidate_state_key.h>
#include <stdexcept>
#include <lotus_v2/commitment.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/tagged_hash.h>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <set>
#include <thread>
#include <tinyformat.h>
#include <unordered_map>
#include <unordered_set>

namespace {
// Startup-selected process domain, immutable while node worker threads run.
lotus::v2::ChainId g_active_v2_chain_id{};
// Explicit temporary construction scopes affect only their calling thread.
thread_local const lotus::v2::ChainId *g_scoped_v2_chain_id{nullptr};
std::mutex g_v2_utxo_mutex;
std::mutex g_v2_state_io_mutex;
std::string g_v2_state_persist_dir;
uint64_t g_v2_state_directory_generation = 0;

using lotus::v2::SmtErase;
using lotus::v2::SmtInsert;
using lotus::v2::SmtKeyBit;
using lotus::v2::SmtNode;
using lotus::v2::SmtRoot;

// The coins a block inserted, in the block's order. Each is the coin held
// by a leaf of the block's own tree, shared rather than copied: a copy per
// cached state doubled the memory of every coin a recent block created.
using V2InsertedCoins = std::vector<std::shared_ptr<const lotus::v2::Coin>>;

// The coin `root`'s leaf holds for `outpoint`, or none. `root` stays owned
// by the caller, so the walk takes no reference until the leaf.
std::shared_ptr<const lotus::v2::Coin> HeldCoin(const SmtNode *node,
                                                const lotus::v2::Outpoint &outpoint) {
    const lotus::v2::Hash key = lotus::v2::OutpointKey(outpoint);
    for (unsigned depth = 0; node && depth < 256; ++depth) {
        if (node->IsLeaf()) {
            return node->key == key && node->coin && node->coin->outpoint == outpoint
                       ? node->coin
                       : nullptr;
        }
        node = node->child[SmtKeyBit(key, depth)].get();
    }
    return nullptr;
}

// `inserted` as `root`'s leaves hold them, in the same order. A coin `root`
// does not hold, as when the block's expiry sweep has already removed it, is
// copied, so a change file written from the result is the same either way.
// Large lists (a fan-out block inserts hundreds of thousands of coins) are
// looked up on the shared worker pool.
V2InsertedCoins ShareInsertedCoins(const std::shared_ptr<const SmtNode> &root,
                                   std::span<const lotus::v2::Coin> inserted) {
    V2InsertedCoins out(inserted.size());
    util::GetParallelRangeExecutor().Run(inserted.size(), 4096, [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            out[i] = HeldCoin(root.get(), inserted[i].outpoint);
            if (!out[i]) out[i] = std::make_shared<const lotus::v2::Coin>(inserted[i]);
        }
    });
    return out;
}

struct V2BlockStateSnapshot {
    std::shared_ptr<const SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    BlockHash parent_hash{};
    std::vector<lotus::v2::Outpoint> erased_outpoints;
    V2InsertedCoins inserted_coins;
    uint64_t circulating_supply{0};
    bool persisted_to_disk{false};
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    // This block's coinbase coins, which its child inserts. The state root
    // doesn't commit them; the block's TxRoot does.
    std::vector<lotus::v2::Coin> pending_coinbase;
    // Set when the parent's frontier could not be found, so no state root can
    // be computed for this block. The other fields are then meaningless.
    bool parent_history_frontier_missing{false};
    // Charged against the cache budget while cached (set on caching).
    uint64_t retained_bytes{0};
};

uint64_t PendingValue(const std::vector<lotus::v2::Coin> &coins) {
    uint64_t total = 0;
    for (const auto &coin : coins) {
        total += coin.output.value;
    }
    return total;
}

// Circulating supply counts the coins in the tree and the pending coinbase.
uint64_t SnapshotSupply(const std::shared_ptr<const lotus::v2::SmtNode> &root,
                        const std::vector<lotus::v2::Coin> &pending) {
    return (root ? root->total_value : 0) + PendingValue(pending);
}

struct CandidateV2StateCacheEntry {
    bool valid{false};
    BlockHash hashPrevBlock{};
    lotus::v2::Hash parent_utxo_digest{};
    lotus::v2::MonetaryState parent_mon_state{};
    lotus::v2::HeaderHistoryFrontier next_history_frontier{};
    uint64_t nHeight{0};
    uint64_t nParentMtp{0};
    uint32_t nBits{0};
    size_t tx_count{0};
    lotus::v2::Hash transaction_commitment{};
    V2BlockStateSnapshot snapshot{};
};

constexpr size_t kMaxCachedV2StateSnapshots = 64;
std::map<BlockHash, V2BlockStateSnapshot> g_v2_state_snapshots;
std::list<BlockHash> g_v2_state_lru;
std::map<BlockHash, std::list<BlockHash>::iterator> g_v2_state_lru_pos;
std::array<CandidateV2StateCacheEntry, 8> g_v2_candidate_cache{};
// The state the fast-sync server keeps for peers (see HoldV2ServedState).
BlockHash g_v2_served_hash{};
std::shared_ptr<const SmtNode> g_v2_served_root;
lotus::v2::MonetaryState g_v2_served_monetary{};
size_t g_v2_candidate_cache_pos = 0;
uint64_t g_latest_v2_circulating_supply = 0;

bool SaveV2BlockStateToDiskLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                                  const V2BlockStateSnapshot &snap);

// Told of each state file written (guarded by g_v2_utxo_mutex; called without it).
const void *g_v2_state_written_owner{nullptr};
V2StateFileWrittenObserver g_v2_state_written_observer;
// Observer calls under way (guarded by g_v2_utxo_mutex). Replacing or
// clearing the observer waits for them, so its owner may then be destroyed.
size_t g_v2_state_written_calls{0};
std::condition_variable g_v2_state_written_idle;

// State files written but not yet synced to disk (guarded by g_v2_utxo_mutex).
std::set<std::filesystem::path> g_v2_state_unsynced;
// Full flushes of the drive's cache made by flushes (guarded by g_v2_utxo_mutex).
uint64_t g_v2_state_full_flushes{0};
std::function<void(const std::filesystem::path &)> g_v2_state_sync_observer;
// Replaces the writer's FileCommitToDevice for tests (guarded by g_v2_utxo_mutex).
V2StateFileCommit g_v2_state_file_commit;

// Make the written state files durable. Each file was handed to the drive
// (fsync) by its writer before it was renamed into place. On macOS that
// fsync does not flush the drive's own cache, so until this batch's full
// flush a crash can still leave a renamed file torn. That is safe: the
// coins database records no block whose state needs the file until this
// flush has succeeded, and a loaded state is checked against its block's
// header, which rejects a torn file. Here the directories are synced, so
// the renames last, and one full flush of the drive's cache (F_FULLFSYNC on
// macOS, where a full flush per file made 2,000 files take seconds) makes
// the whole batch durable at once. It is issued on a directory, since a
// file may have been removed meanwhile, and the flush covers the whole
// drive whatever descriptor it is issued on.
bool SyncV2StateFilesLocked(std::unique_lock<std::mutex> &lock) {
    if (g_v2_state_unsynced.empty()) return true;
    std::set<std::filesystem::path> files;
    files.swap(g_v2_state_unsynced);
    const auto observer = g_v2_state_sync_observer;
    std::set<std::filesystem::path> dirs;
    lock.unlock();
    for (const auto &path : files) {
        std::error_code ec;
        // Replaced or removed since: a later write is in the set itself.
        if (!std::filesystem::exists(path, ec)) continue;
        dirs.insert(path.parent_path());
    }
    for (const auto &dir : dirs) {
        DirectoryCommit(fs::PathFromString(dir.string()));
        if (observer) observer(dir);
    }
    bool full_flush = dirs.empty();
    // Where a directory cannot be opened as a file (Windows), any of the
    // files still there will do.
    std::vector<std::filesystem::path> targets(dirs.begin(), dirs.end());
    targets.insert(targets.end(), files.rbegin(), files.rend());
    for (const auto &target : targets) {
        if (full_flush) break;
        const bool is_dir = dirs.count(target) != 0;
        FILE *file = fsbridge::fopen(fs::PathFromString(target.string()), is_dir ? "r" : "r+b");
        if (!file) continue;
        full_flush = FileCommit(file);
        std::fclose(file);
    }
    lock.lock();
    if (full_flush && !dirs.empty()) ++g_v2_state_full_flushes;
    if (!full_flush) g_v2_state_unsynced.insert(files.begin(), files.end());
    return full_flush;
}

bool FlushV2BlockStatesToDiskLocked(std::unique_lock<std::mutex> &lock) {
    if (g_v2_state_persist_dir.empty()) return true;
    const std::string directory = g_v2_state_persist_dir;
    const auto generation = g_v2_state_directory_generation;
    std::vector<std::pair<BlockHash, V2BlockStateSnapshot>> pending;
    for (const auto &bh : g_v2_state_lru) {
        auto it = g_v2_state_snapshots.find(bh);
        if (it != g_v2_state_snapshots.end() && !it->second.persisted_to_disk)
            pending.emplace_back(bh, it->second);
    }
    bool all_written = true;
    for (const auto &[bh, snapshot] : pending) {
        if (generation != g_v2_state_directory_generation) return false;
        const bool written = SaveV2BlockStateToDiskLocked(lock, bh, snapshot);
        auto it = g_v2_state_snapshots.find(bh);
        if (written && generation == g_v2_state_directory_generation &&
            it != g_v2_state_snapshots.end() &&
            it->second.utxo_root == snapshot.utxo_root &&
            it->second.circulating_supply == snapshot.circulating_supply &&
            it->second.mon_state == snapshot.mon_state &&
            it->second.history_frontier == snapshot.history_frontier) {
            it->second.persisted_to_disk = true;
        } else {
            all_written = false;
        }
    }
    // Every state file written since the last flush, including those written
    // when the cache evicted a state, must be on disk before the caller
    // records a best block that needs them.
    return SyncV2StateFilesLocked(lock) && all_written;
}


void TouchV2StateLruLocked(std::unique_lock<std::mutex> &, const BlockHash &blockHash) {
    auto it = g_v2_state_lru_pos.find(blockHash);
    if (it != g_v2_state_lru_pos.end()) g_v2_state_lru.erase(it->second);
    g_v2_state_lru.push_back(blockHash);
    g_v2_state_lru_pos[blockHash] = std::prev(g_v2_state_lru.end());
}

bool CacheV2BlockStateLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                             V2BlockStateSnapshot &&snap) {
    // Make room before publication. Failed persistence must neither lose the
    // oldest state nor permit an unbounded stream of new cached hashes.
    const auto generation = g_v2_state_directory_generation;
    const size_t max_entries = g_v2_state_persist_dir.empty() ? 256 : kMaxCachedV2StateSnapshots;
    // Also keep the bytes the cached states hold under the budget
    // (primitives/v2_state_retention.h), evicting the oldest first.
    // Its pending coinbase coins are copies too, charged as inserted coins.
    snap.retained_bytes = EstimateV2StateRetainedBytes(
        snap.erased_outpoints.size(),
        snap.inserted_coins.size() + snap.pending_coinbase.size(),
        snap.utxo_root ? snap.utxo_root->count : 0);
    // Only with a state directory: without one an evicted state is lost.
    const auto over_budget = [&] {
        if (g_v2_state_persist_dir.empty() ||
            g_v2_state_snapshots.size() < MIN_CACHED_V2_STATES) return false;
        uint64_t bytes = snap.retained_bytes;
        for (const auto &[hash, cached] : g_v2_state_snapshots) bytes += cached.retained_bytes;
        return bytes > GetV2StateCacheBudget();
    };
    while (!g_v2_state_snapshots.count(blockHash) &&
           (g_v2_state_snapshots.size() >= max_entries || over_budget())) {
        if (g_v2_state_lru.empty()) return false;
        const BlockHash oldest = g_v2_state_lru.front();
        const auto found = g_v2_state_snapshots.find(oldest);
        if (found == g_v2_state_snapshots.end()) return false;
        const V2BlockStateSnapshot snapshot = found->second;
        const bool written = g_v2_state_persist_dir.empty() || snapshot.persisted_to_disk ||
            SaveV2BlockStateToDiskLocked(lock, oldest, snapshot);
        // An old eviction pass cannot walk a replacement directory/cache.
        if (!written || generation != g_v2_state_directory_generation) return false;
        const auto current = g_v2_state_snapshots.find(oldest);
        if (current == g_v2_state_snapshots.end() ||
            current->second.utxo_root != snapshot.utxo_root ||
            current->second.circulating_supply != snapshot.circulating_supply ||
            current->second.mon_state != snapshot.mon_state ||
            current->second.history_frontier != snapshot.history_frontier) return false;
        g_v2_state_snapshots.erase(current);
        auto position = g_v2_state_lru_pos.find(oldest);
        if (position != g_v2_state_lru_pos.end()) {
            g_v2_state_lru.erase(position->second);
            g_v2_state_lru_pos.erase(position);
        }
    }
    g_v2_state_snapshots[blockHash] = std::move(snap);
    TouchV2StateLruLocked(lock, blockHash);
    return true;
}

constexpr uint64_t kDeltaSnapshotMagic = 0xFFFFFFFFFFFFFFFEULL;

lotus::v2::MonetaryState InitialV2MonetaryState() {
    return lotus::v2::GetInitialV2MonetaryState();
}

/**
 * Development cost stand-ins (network_profile.h): no launch network has
 * resource cu weights or C_envelope yet, and only a network that allows the stand-ins
 * can run at all.
 */
uint64_t StandInLinearCost(const CTransaction &tx) {
    return ::GetSerializeSize(tx) +
           uint64_t(tx.vin.size() * 64 + tx.vout.size() * 64);
}

lotus::v2::MonetaryInteger StandInEnvelopeCost(uint64_t tx_count) {
    return 138 + tx_count * 64;
}

// The block cost the monetary EMA accounts, from the block's transactions,
// coinbase first. Every path that advances the monetary state over a whole
// block takes its cost from here.
lotus::v2::MonetaryInteger
V2BlockCost(const std::vector<uint64_t> &tx_linear_costs) {
    return lotus::v2::BlockEffectiveCost(
        StandInEnvelopeCost(tx_linear_costs.size()), tx_linear_costs,
        NodeV2MonetaryProfile());
}



// Write the state file under a temporary name, hand it to the drive, then
// rename it into place. `synced` is told the final name before the rename.
bool WriteV2BlockStateFile(const std::string &directory, const BlockHash &blockHash,
                           const V2BlockStateSnapshot &snap,
                           const std::function<void(const std::filesystem::path &)> &synced,
                           const V2StateFileCommit &commit) {
    if (directory.empty()) {
        return false;
    }
    std::error_code ec;
    const std::filesystem::path dir(directory);
    std::filesystem::create_directories(dir, ec);
    if (ec) return false;
    const std::string hex_hash = blockHash.GetHex();
    const std::filesystem::path final_path = dir / (hex_hash + ".bin");
    const std::filesystem::path tmp_path = dir / (hex_hash + ".bin.tmp");

    FILE *out = fsbridge::fopen(fs::PathFromString(tmp_path.string()), "wb");
    if (!out) {
        std::filesystem::create_directories(dir, ec);
        out = fsbridge::fopen(fs::PathFromString(tmp_path.string()), "wb");
        if (!out) {
            return false;
        }
    }
    // Close the temporary file and remove it.
    const auto abandon = [&] {
        std::fclose(out);
        std::filesystem::remove(tmp_path, ec);
        return false;
    };

    // Stream block state deltas in bounded 64 KiB chunks so large blocks never
    // allocate a massive contiguous buffer while avoiding per-field write calls.
    constexpr size_t kStreamChunkBytes = 64 * 1024;
    std::vector<uint8_t> buf;
    buf.reserve(kStreamChunkBytes + 1024);

    auto flush_chunk = [&]() -> bool {
        if (buf.empty()) {
            return true;
        }
        const bool ok = std::fwrite(buf.data(), 1, buf.size(), out) == buf.size();
        buf.clear();
        return ok;
    };
    auto append_u32_le = [&buf](uint32_t v) {
        buf.push_back(static_cast<uint8_t>(v));
        buf.push_back(static_cast<uint8_t>(v >> 8));
        buf.push_back(static_cast<uint8_t>(v >> 16));
        buf.push_back(static_cast<uint8_t>(v >> 24));
    };
    auto append_u64_le = [&buf](uint64_t v) {
        for (unsigned i = 0; i < 8; ++i) {
            buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }
    };

    const auto mon_bytes = lotus::v2::EncodeMonetaryState(snap.mon_state);
    buf.insert(buf.end(), mon_bytes.begin(), mon_bytes.end());
    append_u64_le(kDeltaSnapshotMagic);
    buf.insert(buf.end(), snap.parent_hash.begin(),
               snap.parent_hash.begin() + 32);
    append_u32_le(static_cast<uint32_t>(snap.erased_outpoints.size()));
    for (const auto &op : snap.erased_outpoints) {
        buf.insert(buf.end(), op.tx_id.begin(), op.tx_id.end());
        append_u32_le(op.index);
        if (buf.size() >= kStreamChunkBytes && !flush_chunk()) return abandon();
    }
    append_u32_le(static_cast<uint32_t>(snap.inserted_coins.size()));
    std::vector<uint8_t> encoded;
    encoded.reserve(128);
    for (const auto &coin : snap.inserted_coins) {
        encoded.clear();
        if (!lotus::v2::EncodeCoin(*coin, encoded)) return abandon();
        append_u32_le(static_cast<uint32_t>(encoded.size()));
        buf.insert(buf.end(), encoded.begin(), encoded.end());
        if (buf.size() >= kStreamChunkBytes && !flush_chunk()) return abandon();
    }
    const std::vector<uint8_t> frontier_bytes =
        lotus::v2::EncodeHeaderHistoryFrontier(snap.history_frontier);
    append_u32_le(static_cast<uint32_t>(frontier_bytes.size()));
    buf.insert(buf.end(), frontier_bytes.begin(), frontier_bytes.end());
    append_u32_le(static_cast<uint32_t>(snap.pending_coinbase.size()));
    for (const auto &coin : snap.pending_coinbase) {
        encoded.clear();
        if (!lotus::v2::EncodeCoin(coin, encoded)) return abandon();
        append_u32_le(static_cast<uint32_t>(encoded.size()));
        buf.insert(buf.end(), encoded.begin(), encoded.end());
    }
    if (!flush_chunk() || std::fflush(out) != 0) return abandon();
    // Hand the file to the drive before the rename (a test may watch).
    if (!(commit ? commit(out, final_path) : FileCommitToDevice(out))) return abandon();
    if (std::fclose(out) != 0) {
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
    if (synced) synced(final_path);
    std::filesystem::rename(tmp_path, final_path, ec);
    return !ec;
}

bool SaveV2BlockStateToDiskLocked(std::unique_lock<std::mutex> &lock,
                                  const BlockHash &blockHash,
                                  const V2BlockStateSnapshot &snap) {
    // Copy immutable tree ownership and the delta before releasing the cache
    // lock: callers may evict or replace the map entry during file I/O.
    const V2BlockStateSnapshot snapshot = snap;
    const std::string directory = g_v2_state_persist_dir;
    const auto observer = g_v2_state_written_observer;
    const auto sync_observer = g_v2_state_sync_observer;
    const auto file_commit = g_v2_state_file_commit;
    if (observer) ++g_v2_state_written_calls;
    const auto observer_done = [&] {
        if (observer && --g_v2_state_written_calls == 0) g_v2_state_written_idle.notify_all();
    };
    bool written = false;
    lock.unlock();
    try {
        {
            std::lock_guard<std::mutex> io_lock(g_v2_state_io_mutex);
            written = WriteV2BlockStateFile(directory, blockHash, snapshot, sync_observer, file_commit);
        }
        if (written && observer) {
            std::error_code ec;
            const auto bytes = std::filesystem::file_size(
                std::filesystem::path(directory) / (blockHash.GetHex() + ".bin"), ec);
            if (!ec) observer(blockHash, bytes, snapshot.parent_hash.IsNull());
        }
    } catch (...) {
        lock.lock();
        observer_done();
        throw;
    }
    lock.lock();
    observer_done();
    if (written) {
        g_v2_state_unsynced.insert(std::filesystem::path(directory) /
                                   (blockHash.GetHex() + ".bin"));
    }
    return written;
}

struct RawDiskDeltaSnapshot {
    BlockHash block_hash{};
    lotus::v2::MonetaryState mon_state{};
    bool is_delta{false};
    BlockHash parent_hash{};
    std::vector<lotus::v2::Outpoint> erased_outpoints;
    std::vector<lotus::v2::Coin> inserted_coins;
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    std::vector<lotus::v2::Coin> pending_coinbase;
};

bool ReadU32(std::ifstream &in, uint32_t &value) {
    uint8_t buf[4]{};
    if (!in.read(reinterpret_cast<char *>(buf), 4)) return false;
    value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= uint32_t(buf[i]) << (8 * i);
    return true;
}

bool ReadHistoryFrontierTrailer(std::ifstream &in, RawDiskDeltaSnapshot &out) {
    // Every state file ends with exactly one frontier and the block's pending
    // coinbase coins. A file without them is damaged, and treating it as "no
    // history" would commit a wrong root.
    out.history_frontier = lotus::v2::HeaderHistoryFrontier{};
    uint8_t frontier_len_buf[4]{};
    if (!in.read(reinterpret_cast<char *>(frontier_len_buf), 4)) {
        return false;
    }
    uint32_t frontier_len = 0;
    for (unsigned i = 0; i < 4; ++i) {
        frontier_len |= uint32_t(frontier_len_buf[i]) << (8 * i);
    }
    if (frontier_len < 8 || frontier_len > 4096) {
        return false;
    }
    std::vector<uint8_t> frontier_bytes(frontier_len);
    if (!in.read(reinterpret_cast<char *>(frontier_bytes.data()), frontier_len)) {
        return false;
    }
    if (!lotus::v2::DecodeHeaderHistoryFrontier(frontier_bytes,
                                                out.history_frontier)) {
        return false;
    }
    uint32_t pending_count = 0;
    if (!ReadU32(in, pending_count) || pending_count > 1000000) {
        return false;
    }
    out.pending_coinbase.clear();
    for (uint32_t c = 0; c < pending_count; ++c) {
        uint32_t len = 0;
        if (!ReadU32(in, len) || len == 0 || len > lotus::v2::MAX_COIN_BYTES) {
            return false;
        }
        std::vector<uint8_t> encoded(len);
        lotus::v2::Coin coin;
        if (!in.read(reinterpret_cast<char *>(encoded.data()), len) ||
            !lotus::v2::DecodeCoinBytes(encoded, coin)) {
            return false;
        }
        out.pending_coinbase.push_back(std::move(coin));
    }
    if (in.peek() != std::ifstream::traits_type::eof()) {
        return false;
    }
    out.mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), out.history_frontier);
    return true;
}

bool ReadRawDiskSnapshotFileUnchecked(const std::string &directory, const BlockHash &blockHash,
                                      RawDiskDeltaSnapshot &out);

// A state file that cannot be read, including one whose counts would need
// more memory than the node has, is a local storage error.
bool ReadRawDiskSnapshotFile(const std::string &directory, const BlockHash &blockHash,
                             RawDiskDeltaSnapshot &out) {
    try {
        return ReadRawDiskSnapshotFileUnchecked(directory, blockHash, out);
    } catch (const std::bad_alloc &) {
        out = RawDiskDeltaSnapshot{};
        return false;
    }
}

bool ReadRawDiskSnapshotFileUnchecked(const std::string &directory, const BlockHash &blockHash,
                                      RawDiskDeltaSnapshot &out) {
    if (directory.empty()) {
        return false;
    }
    const std::filesystem::path path =
        std::filesystem::path(directory) /
        (blockHash.GetHex() + ".bin");
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    // A count is refused only when the file is too short to hold that many
    // records (an outpoint is 36 bytes, a coin record at least 5), so a
    // damaged count cannot make the reader reserve memory the file does not
    // back, and a state of any real size still loads.
    std::error_code size_error;
    const uint64_t file_bytes = std::filesystem::file_size(path, size_error);
    if (size_error) {
        return false;
    }
    const auto fits = [file_bytes](uint64_t records, uint64_t min_bytes) {
        return records <= file_bytes / min_bytes;
    };
    // Reserve no more than a typical record size would need; a damaged count
    // in a large file then cannot reserve far more than the file holds.
    const auto reserve = [file_bytes](uint64_t records) {
        return size_t(std::min<uint64_t>(records, file_bytes / 100));
    };
    out.block_hash = blockHash;
    std::vector<uint8_t> mon_bytes(56);
    if (!in.read(reinterpret_cast<char *>(mon_bytes.data()), 56)) {
        return false;
    }
    try {
        out.mon_state = lotus::v2::DecodeMonetaryState(mon_bytes);
    } catch (...) {
        return false;
    }
    uint8_t count_buf[8]{};
    if (!in.read(reinterpret_cast<char *>(count_buf), 8)) {
        return false;
    }
    uint64_t count = 0;
    for (unsigned i = 0; i < 8; ++i) {
        count |= uint64_t(count_buf[i]) << (8 * i);
    }
    if (count == kDeltaSnapshotMagic) {
        out.is_delta = true;
        uint256 parent_raw;
        if (!in.read(reinterpret_cast<char *>(parent_raw.begin()), 32)) {
            return false;
        }
        out.parent_hash = BlockHash{parent_raw};
        uint8_t erased_buf[4]{};
        if (!in.read(reinterpret_cast<char *>(erased_buf), 4)) {
            return false;
        }
        uint32_t erased_count = 0;
        for (unsigned i = 0; i < 4; ++i) {
            erased_count |= uint32_t(erased_buf[i]) << (8 * i);
        }
        if (!fits(erased_count, 36)) {
            return false;
        }
        out.erased_outpoints.clear();
        out.erased_outpoints.reserve(reserve(erased_count));
        for (uint32_t c = 0; c < erased_count; ++c) {
            lotus::v2::Outpoint op{};
            if (!in.read(reinterpret_cast<char *>(op.tx_id.data()), 32)) {
                return false;
            }
            uint8_t idx_buf[4]{};
            if (!in.read(reinterpret_cast<char *>(idx_buf), 4)) {
                return false;
            }
            op.index = 0;
            for (unsigned i = 0; i < 4; ++i) {
                op.index |= uint32_t(idx_buf[i]) << (8 * i);
            }
            out.erased_outpoints.push_back(op);
        }
        uint8_t inserted_buf[4]{};
        if (!in.read(reinterpret_cast<char *>(inserted_buf), 4)) {
            return false;
        }
        uint32_t inserted_count = 0;
        for (unsigned i = 0; i < 4; ++i) {
            inserted_count |= uint32_t(inserted_buf[i]) << (8 * i);
        }
        if (!fits(inserted_count, 5)) {
            return false;
        }
        out.inserted_coins.clear();
        out.inserted_coins.reserve(reserve(inserted_count));
        for (uint32_t c = 0; c < inserted_count; ++c) {
            uint8_t len_buf[4]{};
            if (!in.read(reinterpret_cast<char *>(len_buf), 4)) {
                return false;
            }
            uint32_t len = 0;
            for (unsigned i = 0; i < 4; ++i) {
                len |= uint32_t(len_buf[i]) << (8 * i);
            }
            if (len == 0 || len > lotus::v2::MAX_COIN_BYTES) {
                return false;
            }
            std::vector<uint8_t> encoded(len);
            if (!in.read(reinterpret_cast<char *>(encoded.data()), len)) {
                return false;
            }
            lotus::v2::Coin coin;
            if (!lotus::v2::DecodeCoinBytes(encoded, coin)) {
                return false;
            }
            out.inserted_coins.push_back(std::move(coin));
        }
        return ReadHistoryFrontierTrailer(in, out);
    }
    if (!fits(count, 5)) {
        return false;
    }
    out.is_delta = false;
    out.parent_hash = BlockHash{};
    out.erased_outpoints.clear();
    out.inserted_coins.clear();
    out.inserted_coins.reserve(reserve(count));
    for (uint64_t c = 0; c < count; ++c) {
        uint8_t len_buf[4]{};
        if (!in.read(reinterpret_cast<char *>(len_buf), 4)) {
            return false;
        }
        uint32_t len = 0;
        for (unsigned i = 0; i < 4; ++i) {
            len |= uint32_t(len_buf[i]) << (8 * i);
        }
        if (len == 0 || len > lotus::v2::MAX_COIN_BYTES) {
            return false;
        }
        std::vector<uint8_t> encoded(len);
        if (!in.read(reinterpret_cast<char *>(encoded.data()), len)) {
            return false;
        }
        lotus::v2::Coin coin;
        if (!lotus::v2::DecodeCoinBytes(encoded, coin)) {
            return false;
        }
        out.inserted_coins.push_back(std::move(coin));
    }
    return ReadHistoryFrontierTrailer(in, out);
}

// State files read by LoadV2BlockStateFromDiskLocked (guarded by g_v2_utxo_mutex).
uint64_t g_v2_state_files_read{0};
// Tests only (guarded by g_v2_utxo_mutex): see SetV2StateRebuildHookForTest.
std::function<void()> g_v2_state_rebuild_hook;
// Coins copied out by GetV2BlockStateCoinsAndMonetary (guarded by g_v2_utxo_mutex).
uint64_t g_v2_state_coins_collected{0};

/**
 * Rebuild `blockHash`'s state from its state files. At most `max_files`
 * files are read, and at most `max_cached` of the rebuilt states (the
 * nearest to `blockHash`) enter the cache. When the block's header is known,
 * the rebuilt state must match its state root; a mismatch means the files are
 * damaged, a local storage error, and nothing is cached. `known_header`, when
 * given, replaces the lookup (its value may be empty: no check). A cached
 * state is returned as it is, with nothing read. `damaged_out`, when given,
 * is set only when the rebuilt state failed that check: any other failure
 * (a missing or unreadable file, a directory replaced meanwhile) is not
 * damage.
 *
 * Locks around the state store (g_v2_utxo_mutex, "the state lock"):
 * - cs_main is never acquired while the state lock is held, and this
 *   loader never waits for cs_main at all: the header it checks a state
 *   against comes from the header map (primitives/v2_header_roots.h),
 *   whose mutex is a leaf lock, so a state can be loaded under mempool.cs
 *   or any other lock. It reads files with the state lock released (under
 *   the I/O mutex only), and rebuilds the trees with it released too,
 *   abandoning the load if the state directory changed meanwhile.
 * - The written-file observer (the checkpointer's count of change files)
 *   is called with the state lock released.
 * - The checkpointer never holds its own mutex while calling into the
 *   state store, and its writing thread never takes cs_main: Open waits
 *   for that thread and runs under cs_main.
 */
bool LoadV2BlockStateFromDiskLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                                    V2BlockStateSnapshot &snap,
                                    size_t max_cached = kMaxCachedV2StateSnapshots,
                                    size_t max_files = std::numeric_limits<size_t>::max(),
                                    const std::optional<std::pair<uint64_t, uint256>> *known_header = nullptr,
                                    bool *damaged_out = nullptr) {
    if (damaged_out) *damaged_out = false;
    // A caller that does not look in the cache first, or that raced another
    // thread caching the state, gets the cached state: rebuilding it from
    // no files would hand back an empty tree.
    if (const auto cached = g_v2_state_snapshots.find(blockHash);
        cached != g_v2_state_snapshots.end()) {
        snap = cached->second;
        return true;
    }
    const auto generation = g_v2_state_directory_generation;
    std::vector<RawDiskDeltaSnapshot> chain;
    BlockHash cur = blockHash;
    std::shared_ptr<const lotus::v2::SmtNode> base_root{};
    // The header map's mutex is a leaf lock: this never waits for cs_main,
    // whatever locks the caller holds.
    const std::optional<std::pair<uint64_t, uint256>> header =
        known_header ? *known_header : LookupV2HeaderRoot(blockHash);

    while (!cur.IsNull()) {
        if (chain.size() >= max_files) return false;
        auto it = g_v2_state_snapshots.find(cur);
        if (it != g_v2_state_snapshots.end()) {
            base_root = it->second.utxo_root;
            break;
        }
        RawDiskDeltaSnapshot raw;
        const std::string directory = g_v2_state_persist_dir;
        bool read = false;
        lock.unlock();
        try {
            {
                std::lock_guard<std::mutex> io_lock(g_v2_state_io_mutex);
                read = ReadRawDiskSnapshotFile(directory, cur, raw);
            }
        } catch (...) {
            lock.lock();
            throw;
        }
        lock.lock();
        if (read) ++g_v2_state_files_read;
        // A concurrent network/datadir reset invalidates this load, rather than
        // publishing an old directory's tree into the new cache generation.
        if (generation != g_v2_state_directory_generation) return false;
        if (!read) {
            // Only genesis may be missing: it is never connected, so a
            // height-1 state (frontier count 1) starts from the empty tree.
            // Any other missing ancestor (damaged or pruned files) makes the
            // state unrecoverable here; replaying over an empty tree would
            // publish a state that matches no block.
            if (chain.empty() || chain.back().history_frontier.count != 1) {
                return false;
            }
            base_root.reset();
            break;
        }
        const bool is_delta = raw.is_delta;
        const BlockHash next_parent = raw.parent_hash;
        chain.push_back(std::move(raw));
        if (!is_delta) {
            base_root.reset();
            break;
        }
        cur = next_parent;
    }

    // Rebuild without the state lock: a large state takes seconds, and the
    // trees are immutable and shared. The result is installed under the
    // lock unless the state directory changed meanwhile.
    const auto hook = g_v2_state_rebuild_hook;
    lock.unlock();
    std::shared_ptr<const lotus::v2::SmtNode> running_root = base_root;
    std::vector<std::pair<BlockHash, V2BlockStateSnapshot>> rebuilt;
    V2BlockStateSnapshot result;
    const auto matches = [](const V2BlockStateSnapshot &state,
                            const std::pair<uint64_t, uint256> &committed) {
        const lotus::v2::Hash root = lotus::v2::StateRoot(
            GetActiveV2ChainId(), committed.first, lotus::v2::SmtRoot(state.utxo_root),
            state.mon_state);
        return std::equal(root.begin(), root.end(), committed.second.begin());
    };
    bool damaged = false;
    try {
        if (hook) hook();
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            if (!it->is_delta) {
                running_root.reset();
            }
            if (it->erased_outpoints.size() + it->inserted_coins.size() >= 32) {
                lotus::v2::SmtBatchUpdateParallel(
                    running_root, it->erased_outpoints, it->inserted_coins);
            } else {
                for (const auto &op : it->erased_outpoints) {
                    SmtErase(running_root, op);
                }
                for (const auto &coin : it->inserted_coins) {
                    SmtInsert(running_root, coin);
                }
            }
            V2BlockStateSnapshot built;
            built.utxo_root = running_root;
            built.mon_state = it->mon_state;
            built.history_frontier = it->history_frontier;
            built.parent_hash = it->parent_hash;
            built.erased_outpoints = std::move(it->erased_outpoints);
            built.pending_coinbase = std::move(it->pending_coinbase);
            built.circulating_supply =
                SnapshotSupply(running_root, built.pending_coinbase);
            // These states came from complete files, so their cache eviction does
            // not need to rewrite them. Keep only the nearest bounded window: a
            // deep rewind can then reuse its reconstructed parents instead of
            // replaying the whole delta history again for every disconnected tip.
            built.persisted_to_disk = true;
            const bool kept = static_cast<size_t>(chain.rend() - it) <= max_cached;
            if (it + 1 == chain.rend() || kept) {
                built.inserted_coins = ShareInsertedCoins(running_root, it->inserted_coins);
            }
            it->inserted_coins = {};
            if (it + 1 == chain.rend()) {
                result = built;
            }
            if (kept) {
                rebuilt.emplace_back(it->block_hash, std::move(built));
            }
        }
        damaged = header && !matches(result, *header);
        // Each rebuilt state kept in the cache is checked against its own
        // header too (one hash each): a damaged earlier file can leave the
        // requested state right and an intermediate one wrong.
        for (auto it = rebuilt.begin(); !damaged && it != rebuilt.end();) {
            const auto committed =
                it->first == blockHash ? std::nullopt : LookupV2HeaderRoot(it->first);
            if (committed && !matches(it->second, *committed)) {
                LogError("V2 state files for block %s do not match its header: the "
                         "state directory is damaged\n",
                         it->first.ToString());
                it = rebuilt.erase(it);
            } else {
                ++it;
            }
        }
    } catch (...) {
        lock.lock();
        throw;
    }
    lock.lock();
    if (generation != g_v2_state_directory_generation) return false;
    if (damaged) {
        // The caller gets nothing of a state that failed its check.
        if (damaged_out) *damaged_out = true;
        LogError("V2 state files for block %s do not match its header: the "
                 "state directory is damaged\n",
                 blockHash.ToString());
        return false;
    }
    for (auto &[hash, state] : rebuilt) {
        if (!CacheV2BlockStateLocked(lock, hash, std::move(state))) {
            throw V2StateCacheError("Unable to cache reconstructed V2 state");
        }
    }
    snap = std::move(result);
    LogInfo("Loaded V2 state %s from %u state files\n", blockHash.ToString(), chain.size());
    return true;
}

namespace {
lotus::v2::MonetaryInteger V2WorkFromBits(uint32_t nBits) {
    lotus::v2::Hash pow_limit{};
    pow_limit.fill(0xff);
    lotus::v2::Hash target_hash{};
    lotus::v2::MonetaryInteger work = 2;
    if (lotus::v2::DecodeTarget(nBits, pow_limit, target_hash)) {
        lotus::v2::MonetaryInteger target_int = 0;
        for (size_t i = target_hash.size(); i > 0; --i) {
            target_int <<= 8;
            target_int += target_hash[i - 1];
        }
        work = (lotus::v2::MonetaryInteger(1) << 256) / (target_int + 1);
        if (work == 0) {
            work = 1;
        }
    }
    return work;
}
} // namespace

lotus::v2::MonetaryState
AdvanceV2MonetaryStateForBlock(const lotus::v2::MonetaryState &parent_mon_state,
                               uint32_t nBits,
                               const lotus::v2::MonetaryInteger &block_cost) {
    // The next state depends only on the parent, the work and the block cost.
    const lotus::v2::MonetaryTransition transition = lotus::v2::AdvanceMonetary(
        NodeV2MonetaryProfile(), parent_mon_state, V2WorkFromBits(nBits), {},
        /*coinbase_native_outputs=*/0, /*coinbase_native_burn=*/0,
        /*coinbase_bytes=*/0, /*tx_frame_prefix_bytes=*/0, block_cost,
        block_cost);
    return transition.state;
}

bool MonetaryStatesEqual(const lotus::v2::MonetaryState &a,
                         const lotus::v2::MonetaryState &b) noexcept {
    return a.bootstrap_reserve == b.bootstrap_reserve &&
           a.tail_subsidy == b.tail_subsidy && a.prev_work == b.prev_work &&
           a.ema_block_cost == b.ema_block_cost &&
           a.history_root == b.history_root;
}

/**
 * The frontier a block at nHeight commits to: its parent's frontier extended by
 * the parent's hash. A block's history root covers all of its ancestors, so
 * there is no other way to derive it. Returns nothing when the parent's frontier
 * is unavailable or doesn't cover exactly nHeight - 1 blocks, because any root
 * computed then would be wrong. A null parent hash has no ancestors to commit.
 */
std::optional<lotus::v2::HeaderHistoryFrontier> NextHistoryFrontierFromParent(
    const BlockHash &hashPrevBlock, uint64_t nHeight,
    const std::optional<lotus::v2::HeaderHistoryFrontier> &parent_frontier) {
    if (nHeight == 0 || hashPrevBlock.IsNull()) {
        return lotus::v2::HeaderHistoryFrontier{};
    }
    // Genesis is never connected, so it has no recorded state. Its frontier is
    // empty by definition.
    if (!parent_frontier && nHeight != 1) {
        return std::nullopt;
    }
    const lotus::v2::HeaderHistoryFrontier parent =
        parent_frontier.value_or(lotus::v2::HeaderHistoryFrontier{});
    if (parent.count != nHeight - 1) {
        return std::nullopt;
    }
    lotus::v2::Hash256 parent_hash_v2{};
    std::memcpy(parent_hash_v2.data(), hashPrevBlock.begin(), 32);
    return lotus::v2::AppendHeaderToFrontier(GetActiveV2ChainId(), parent,
                                             parent_hash_v2);
}

V2BlockStateSnapshot BuildNextV2BlockState(const CBlock &block,
                                           const BlockHash &hashPrevBlock,
                                           uint64_t nHeight,
                                           uint64_t nParentMtp) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), hashPrevBlock, {}, {}, 0};
    if (nHeight == 0) {
        // The genesis coinbase's spendable outputs are in the height 0 tree,
        // and genesis has no parent to pass them through. (The genesis blocks
        // pay only a burn output, so this tree is empty.)
        if (!block.vtx.empty()) {
            const auto coins = V2CoinbasePendingCoins(*block.vtx[0], 0, nParentMtp);
            for (const auto &coin : coins) SmtInsert(state.utxo_root, coin);
            state.inserted_coins = ShareInsertedCoins(state.utxo_root, coins);
        }
        state.circulating_supply = SnapshotSupply(state.utxo_root, {});
        return state;
    }

    // Commit every byte of both identities, in block order. The previous
    // two-word mixer ignored 24 bytes of each identity and was not binding.
    lotus::v2::CandidateStateHasher candidate_hasher(std::span<const uint8_t, 32>(hashPrevBlock.begin(), 32));
    for (const auto &ptx : block.vtx) {
        candidate_hasher.Add(std::span<const uint8_t, 32>(ptx->GetId().begin(), 32),
                             std::span<const uint8_t, 32>(ptx->GetHash().begin(), 32));
    }
    const auto transaction_commitment = candidate_hasher.Finalize();

    lotus::v2::Hash parent_utxo_digest{};
    lotus::v2::MonetaryState parent_mon_state{};
    lotus::v2::HeaderHistoryFrontier next_history_frontier{};
    std::vector<lotus::v2::Coin> parent_pending;
    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        std::optional<lotus::v2::HeaderHistoryFrontier> parent_history_frontier;
        if (!hashPrevBlock.IsNull()) {
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                state.utxo_root = it->second.utxo_root;
                state.mon_state = it->second.mon_state;
                state.circulating_supply = it->second.circulating_supply;
                parent_history_frontier = it->second.history_frontier;
                parent_pending = it->second.pending_coinbase;
            } else if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, state)) {
                parent_history_frontier = state.history_frontier;
                parent_pending = state.pending_coinbase;
                V2BlockStateSnapshot cached = state;
                CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(cached));
                state.parent_hash = hashPrevBlock;
                state.erased_outpoints.clear();
                state.inserted_coins.clear();
                state.pending_coinbase.clear();
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, parent_history_frontier);
        if (!next_frontier) {
            state.parent_history_frontier_missing = true;
            return state;
        }
        next_history_frontier = *next_frontier;
        // Loading the parent may mark its snapshot persisted. This derived
        // child has not been written and must still be persisted on eviction.
        state.persisted_to_disk = false;
        state.history_frontier = next_history_frontier;
        parent_utxo_digest = SmtRoot(state.utxo_root);
        parent_mon_state = state.mon_state;

        for (const auto &entry : g_v2_candidate_cache) {
            if (entry.valid && entry.hashPrevBlock == hashPrevBlock &&
                entry.nHeight == nHeight && entry.nParentMtp == nParentMtp &&
                entry.nBits == block.nBits &&
                entry.tx_count == block.vtx.size() &&
                entry.transaction_commitment == transaction_commitment &&
                entry.parent_utxo_digest == parent_utxo_digest &&
                MonetaryStatesEqual(entry.parent_mon_state, parent_mon_state) &&
                entry.next_history_frontier == next_history_frontier) {
                return entry.snapshot;
            }
        }
    }

    std::vector<uint64_t> tx_linear_costs;
    tx_linear_costs.reserve(block.vtx.size());
    std::unordered_set<lotus::v2::Outpoint, lotus::v2::OutpointHasher>
        block_spent;
    block_spent.reserve(block.vtx.size() * 2);
    std::vector<lotus::v2::Outpoint> ordered_spent;
    ordered_spent.reserve(block.vtx.size() * 2);
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Coin,
                       lotus::v2::OutpointHasher>
        block_created;
    block_created.reserve(block.vtx.size() * 2);
    std::vector<lotus::v2::Coin> ordered_created;
    ordered_created.reserve(block.vtx.size() * 2);

    // CTOR may place a child before its parent. Fee lookup must include all
    // block-created values, while the coalesced state update stays unchanged.
    for (const auto &transaction : block.vtx) {
        lotus::v2::Hash id{};
        std::copy_n(transaction->GetId().begin(), 32, id.begin());
        for (size_t index = 0; index < transaction->vout.size(); ++index) {
            if (transaction->vout[index].scriptPubKey.IsUnspendable()) continue;
            const auto output = transaction->vout[index].ToV2Output();
            if (!output.IsBurn()) {
                const lotus::v2::Outpoint outpoint{id, uint32_t(index)};
                block_created.emplace(outpoint, lotus::v2::Coin{outpoint, output});
            }
        }
    }
    for (const auto &ptx : block.vtx) {
        const CTransaction &tx = *ptx;
        tx_linear_costs.push_back(StandInLinearCost(tx));
        uint64_t resolved_in_value = 0;
        bool all_inputs_resolved = !tx.IsCoinBase();
        if (!tx.IsCoinBase()) {
            for (const auto &txin : tx.vin) {
                if (txin.nFlags != 3) {
                    lotus::v2::Outpoint op{};
                    std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                                32);
                    op.index = txin.prevout.GetN();
                    if (all_inputs_resolved) {
                        auto it_bc = block_created.find(op);
                        if (it_bc != block_created.end()) {
                            if (!it_bc->second.output.HasToken()) {
                                resolved_in_value += it_bc->second.output.value;
                            }
                        } else if (auto found =
                                       lotus::v2::SmtFind(state.utxo_root, op)) {
                            if (!found->output.HasToken()) {
                                resolved_in_value += found->output.value;
                            }
                        } else {
                            all_inputs_resolved = false;
                        }
                    }
                    block_spent.insert(op);
                    ordered_spent.push_back(op);
                }
            }
        }
        size_t spendable_outputs = 0;
        uint64_t native_out_value = 0;
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.HasToken()) {
                native_out_value += v2out.value;
            }
            if (!v2out.IsBurn()) {
                ++spendable_outputs;
            }
        }
        const uint64_t tx_fee_atoms =
            (all_inputs_resolved && resolved_in_value >= native_out_value)
                ? (resolved_in_value - native_out_value)
                : 0;
        const uint64_t fee_per_output =
            tx.IsCoinBase() ? 0
                            : lotus::v2::ComputeTxFeePerSpendableOutput(
                                  tx_fee_atoms, spendable_outputs);
        const uint64_t exp_height = lotus::v2::ComputeUtxoExpirationHeight(
            nHeight, tx.IsCoinBase(), fee_per_output);

        // The coinbase's coins wait for the next block.
        if (tx.IsCoinBase()) {
            state.pending_coinbase =
                V2CoinbasePendingCoins(tx, nHeight, nParentMtp);
            continue;
        }
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                lotus::v2::Coin coin{
                    {txid, static_cast<uint32_t>(j)},
                    v2out,
                    nHeight,
                    nParentMtp,
                    tx.IsCoinBase(),
                    fee_per_output,
                    exp_height};
                block_created[coin.outpoint] = coin;
                ordered_created.push_back(std::move(coin));
            }
        }
    }

    // Apply base-chain erasures first, then the parent's coinbase coins and
    // the surviving block creations, so that intra-block CTOR parent-child
    // spends (even when child TxId < parent TxId) elide cleanly and produce
    // identical UTXO roots to topological execution.
    for (const auto &op : ordered_spent) {
        if (block_created.find(op) == block_created.end()) {
            state.erased_outpoints.push_back(op);
        }
    }
    std::vector<lotus::v2::Coin> inserted;
    for (auto &coin : parent_pending) {
        inserted.push_back(std::move(coin));
    }
    for (auto &coin : ordered_created) {
        if (block_spent.find(coin.outpoint) == block_spent.end()) {
            inserted.push_back(std::move(coin));
        }
    }
    if (state.erased_outpoints.size() + inserted.size() >= 32) {
        lotus::v2::SmtBatchUpdateParallel(state.utxo_root,
                                          state.erased_outpoints,
                                          inserted);
    } else {
        for (const auto &op : state.erased_outpoints) {
            SmtErase(state.utxo_root, op);
        }
        for (const auto &coin : inserted) {
            SmtInsert(state.utxo_root, coin);
        }
    }
    // Before the expiry sweep, which may remove some of them again.
    state.inserted_coins = ShareInsertedCoins(state.utxo_root, inserted);

    // The block's expiry sweep, after its own spends.
    for (const auto &exp_coin :
         V2BlockExpiredSweep(state.utxo_root, block.vtx, nHeight)) {
        SmtErase(state.utxo_root, exp_coin.outpoint);
        state.erased_outpoints.push_back(exp_coin.outpoint);
    }

    state.mon_state = AdvanceV2MonetaryStateForBlock(
        state.mon_state, block.nBits, V2BlockCost(tx_linear_costs));
    state.history_frontier = next_history_frontier;
    state.mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), state.history_frontier);
    state.circulating_supply =
        SnapshotSupply(state.utxo_root, state.pending_coinbase);

    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto &slot =
            g_v2_candidate_cache[g_v2_candidate_cache_pos++ %
                                 g_v2_candidate_cache.size()];
        slot.valid = true;
        slot.hashPrevBlock = hashPrevBlock;
        slot.parent_utxo_digest = parent_utxo_digest;
        slot.parent_mon_state = parent_mon_state;
        slot.next_history_frontier = next_history_frontier;
        slot.nHeight = nHeight;
        slot.nParentMtp = nParentMtp;
        slot.nBits = block.nBits;
        slot.tx_count = block.vtx.size();
        slot.transaction_commitment = transaction_commitment;
        slot.snapshot = state;
        // The candidates (block templates, blocks being checked) are held
        // beside the cached states: keep them to a quarter of the budget,
        // dropping the oldest first but never the newest.
        slot.snapshot.retained_bytes = EstimateV2StateRetainedBytes(
            state.erased_outpoints.size(), state.inserted_coins.size(),
            state.utxo_root ? state.utxo_root->count : 0);
        const size_t slots = g_v2_candidate_cache.size();
        for (size_t age = slots - 1; age > 0; --age) {
            uint64_t bytes = 0;
            for (const auto &entry : g_v2_candidate_cache) {
                if (entry.valid) bytes += entry.snapshot.retained_bytes;
            }
            if (bytes <= GetV2StateCacheBudget() / 4) break;
            // The slot written `age` writes before this one.
            auto &old = g_v2_candidate_cache[(g_v2_candidate_cache_pos - 1 + slots - age) % slots];
            old.valid = false;
            old.snapshot = {};
        }
    }

    return state;
}

void ExtractOverlayTxData(
    const CTransaction &tx,
    uint64_t nHeight,
    uint64_t nParentMtp,
    int64_t fee_sats,
    lotus::v2::Hash &tx_id,
    lotus::v2::Hash &tx_hash,
    uint64_t &linear_cost,
    std::vector<lotus::v2::Outpoint> &spent_outpoints,
    std::vector<lotus::v2::Coin> &created_coins) {
    std::memcpy(tx_id.data(), tx.GetId().begin(), 32);
    std::memcpy(tx_hash.data(), tx.GetHash().begin(), 32);
    linear_cost = StandInLinearCost(tx);

    spent_outpoints.clear();
    if (!tx.IsCoinBase()) {
        spent_outpoints.reserve(tx.vin.size());
        for (const auto &txin : tx.vin) {
            if (txin.nFlags != 3) {
                lotus::v2::Outpoint op{};
                std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                            32);
                op.index = txin.prevout.GetN();
                spent_outpoints.push_back(op);
            }
        }
    }

    created_coins.clear();
    created_coins.reserve(tx.vout.size());
    size_t spendable_outputs = 0;
    for (const auto &output : tx.vout) {
        if (!output.scriptPubKey.IsUnspendable() &&
            !output.ToV2Output().IsBurn()) ++spendable_outputs;
    }
    const uint64_t fee_share = tx.IsCoinBase() ? 0 :
        lotus::v2::ComputeTxFeePerSpendableOutput(
            fee_sats > 0 ? static_cast<uint64_t>(fee_sats) : 0,
            spendable_outputs);
    const uint64_t exp_height = lotus::v2::ComputeUtxoExpirationHeight(
        nHeight, tx.IsCoinBase(), fee_share);
    for (size_t j = 0; j < tx.vout.size(); ++j) {
        if (tx.vout[j].scriptPubKey.IsUnspendable()) {
            continue;
        }
        const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
        if (!v2out.IsBurn()) {
            lotus::v2::Coin coin{
                {tx_id, static_cast<uint32_t>(j)},
                v2out,
                nHeight,
                nParentMtp,
                tx.IsCoinBase(),
                fee_share,
                exp_height};
            created_coins.push_back(std::move(coin));
        }
    }
}

void CollectSmtCoins(const std::shared_ptr<const SmtNode> &node,
                     std::vector<lotus::v2::Coin> &out) {
    if (!node) {
        return;
    }
    if (node->IsLeaf()) {
        out.push_back(*node->coin);
        return;
    }
    CollectSmtCoins(node->child[0], out);
    CollectSmtCoins(node->child[1], out);
}
} // namespace

CTransactionRef UnserializeFramedTransaction(Span<const uint8_t> frame) {
    SpanReader reader{frame};
    CTransactionRef tx = SharedPtrDeserializer<CTransaction>::Make(reader);
    if (!reader.empty()) {
        throw std::ios_base::failure("block transaction frame not consumed");
    }
    return tx;
}

const lotus::v2::MonetaryProfile &NodeV2MonetaryProfile() {
    return lotus::v2::GetDefaultV2MonetaryProfile();
}

ScopedV2ChainId::ScopedV2ChainId(const lotus::v2::ChainId &chain_id) noexcept
    : m_chain_id(chain_id), m_previous(g_scoped_v2_chain_id) {
    g_scoped_v2_chain_id = &m_chain_id;
}

ScopedV2ChainId::~ScopedV2ChainId() noexcept {
    assert(g_scoped_v2_chain_id == &m_chain_id);
    g_scoped_v2_chain_id = m_previous;
}

const lotus::v2::ChainId &GetActiveV2ChainId() {
    return g_scoped_v2_chain_id ? *g_scoped_v2_chain_id : g_active_v2_chain_id;
}

void SetActiveV2ChainId(const lotus::v2::ChainId &chain_id) {
    g_active_v2_chain_id = chain_id;
}

std::string GetV2StatePersistDir() {
    std::lock_guard<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_persist_dir;
}

void SetV2StatePersistDir(const std::string &dir_path) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (g_v2_state_persist_dir != dir_path) {
        FlushV2BlockStatesToDiskLocked(lock);
        g_v2_state_persist_dir = dir_path;
        ++g_v2_state_directory_generation;
        g_v2_state_snapshots.clear();
        g_v2_state_lru.clear();
        g_v2_state_lru_pos.clear();
        for (auto &slot : g_v2_candidate_cache) {
            slot.valid = false;
            slot.snapshot = {};
        }
        g_v2_served_hash = BlockHash();
        g_v2_served_root.reset();
    }
}

void HoldV2ServedState(const BlockHash &blockHash, uint64_t generation,
                       std::shared_ptr<const lotus::v2::SmtNode> utxo_root,
                       const lotus::v2::MonetaryState &mon_state) {
    std::shared_ptr<const lotus::v2::SmtNode> replaced;
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (generation != g_v2_state_directory_generation) return;
    g_v2_served_hash = blockHash;
    replaced = std::exchange(g_v2_served_root, std::move(utxo_root));
    g_v2_served_monetary = mon_state;
    // The replaced tree is freed after the lock is released.
    lock.unlock();
}

bool GetV2ServedState(const BlockHash &blockHash,
                      std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
                      lotus::v2::MonetaryState &mon_state_out) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (g_v2_served_hash.IsNull() || g_v2_served_hash != blockHash) return false;
    utxo_root_out = g_v2_served_root;
    mon_state_out = g_v2_served_monetary;
    return true;
}

bool FlushV2BlockStatesToDisk() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return FlushV2BlockStatesToDiskLocked(lock);
}

uint64_t GetV2StateFullFlushesForTest() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_full_flushes;
}

uint64_t GetV2StateDirectoryGeneration() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_directory_generation;
}

void SetV2StateFileCommitForTest(V2StateFileCommit commit) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    g_v2_state_file_commit = std::move(commit);
}

void SetV2StateSyncObserverForTest(std::function<void(const std::filesystem::path &)> observer) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    g_v2_state_sync_observer = std::move(observer);
}

void SetV2StateRebuildHookForTest(std::function<void()> hook) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    g_v2_state_rebuild_hook = std::move(hook);
}

bool GetCachedV2BlockStateSnapshot(
    const BlockHash &blockHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out,
    lotus::v2::HeaderHistoryFrontier *frontier_out,
    std::vector<lotus::v2::Coin> *pending_out) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it == g_v2_state_snapshots.end()) return false;
    utxo_root_out = it->second.utxo_root;
    mon_state_out = it->second.mon_state;
    if (frontier_out) *frontier_out = it->second.history_frontier;
    if (pending_out) *pending_out = it->second.pending_coinbase;
    TouchV2StateLruLocked(lock, blockHash);
    return true;
}

bool LoadV2StateCheckpointUncached(const BlockHash &blockHash,
                                   std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
                                   lotus::v2::MonetaryState &mon_state_out, bool *damaged) {
    if (damaged) *damaged = false;
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (const auto cached = g_v2_state_snapshots.find(blockHash);
        cached != g_v2_state_snapshots.end()) {
        utxo_root_out = cached->second.utxo_root;
        mon_state_out = cached->second.mon_state;
        return true;
    }
    // Refuse a change file before reading it: only its header is looked at.
    if (g_v2_state_persist_dir.empty()) return false;
    {
        std::ifstream in(std::filesystem::path(g_v2_state_persist_dir) / (blockHash.GetHex() + ".bin"),
                         std::ios::binary);
        uint8_t head[56 + 8 + 32]{};
        if (!in.read(reinterpret_cast<char *>(head), sizeof(head))) return false;
        uint64_t marker = 0;
        for (unsigned i = 0; i < 8; ++i) marker |= uint64_t(head[56 + i]) << (8 * i);
        const bool has_parent =
            std::any_of(head + 64, head + 96, [](uint8_t b) { return b != 0; });
        if (marker == kDeltaSnapshotMagic && has_parent) return false;
    }
    V2BlockStateSnapshot loaded{{}, InitialV2MonetaryState(), BlockHash(), {}, {}};
    if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded, /*max_cached=*/0,
                                        /*max_files=*/1, /*known_header=*/nullptr, damaged)) {
        return false;
    }
    utxo_root_out = loaded.utxo_root;
    mon_state_out = loaded.mon_state;
    return true;
}

bool LoadV2BlockStateUncached(const BlockHash &blockHash,
                              const std::optional<std::pair<uint64_t, uint256>> &header,
                              std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
                              lotus::v2::MonetaryState &mon_state_out,
                              lotus::v2::HeaderHistoryFrontier &frontier_out,
                              std::vector<lotus::v2::Coin> *pending_out) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (g_v2_state_persist_dir.empty()) return false;
    V2BlockStateSnapshot loaded{{}, InitialV2MonetaryState(), BlockHash(), {}, {}};
    if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded, /*max_cached=*/0,
                                        std::numeric_limits<size_t>::max(), &header)) {
        return false;
    }
    utxo_root_out = loaded.utxo_root;
    mon_state_out = loaded.mon_state;
    frontier_out = loaded.history_frontier;
    if (pending_out) *pending_out = std::move(loaded.pending_coinbase);
    return true;
}

void SetV2StateFileWrittenObserver(const void *owner, V2StateFileWrittenObserver observer) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    g_v2_state_written_owner = owner;
    g_v2_state_written_observer = std::move(observer);
    // A call to the observer replaced may still be under way.
    g_v2_state_written_idle.wait(lock, [] { return g_v2_state_written_calls == 0; });
}

void ClearV2StateFileWrittenObserver(const void *owner) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (g_v2_state_written_owner != owner) return;
    g_v2_state_written_owner = nullptr;
    g_v2_state_written_observer = nullptr;
    g_v2_state_written_idle.wait(lock, [] { return g_v2_state_written_calls == 0; });
}

uint64_t GetV2StateCacheBytes() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    uint64_t bytes = 0;
    for (const auto &[hash, cached] : g_v2_state_snapshots) bytes += cached.retained_bytes;
    return bytes;
}

uint64_t GetV2CandidateCacheBytes() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    uint64_t bytes = 0;
    for (const auto &entry : g_v2_candidate_cache) {
        if (entry.valid) bytes += entry.snapshot.retained_bytes;
    }
    return bytes;
}

size_t GetV2StateCacheEntries() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_snapshots.size();
}

uint64_t GetV2StateCoinsCollected() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_coins_collected;
}

uint64_t GetV2StateFilesRead() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_files_read;
}

size_t GetV2StateFilesUnsynced() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return g_v2_state_unsynced.size();
}

bool GetV2BlockStateSnapshot(
    const BlockHash &blockHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out) {
    if (blockHash.IsNull()) {
        utxo_root_out.reset();
        mon_state_out = InitialV2MonetaryState();
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        utxo_root_out = it->second.utxo_root;
        mon_state_out = it->second.mon_state;
        TouchV2StateLruLocked(lock, blockHash);
        return true;
    }
    V2BlockStateSnapshot loaded{{}, InitialV2MonetaryState(), BlockHash(), {}, {}};
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
        loaded.persisted_to_disk = true;
        utxo_root_out = loaded.utxo_root;
        mon_state_out = loaded.mon_state;
        CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
        return true;
    }
    utxo_root_out.reset();
    mon_state_out = InitialV2MonetaryState();
    return false;
}

uint256 ComputeV2BlockStateRoot(const CBlock &block,
                                const BlockHash &hashPrevBlock,
                                uint64_t nHeight,
                                uint64_t nParentMtp,
                                bool record) {
    V2BlockStateSnapshot next_state =
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp);
    if (next_state.parent_history_frontier_missing) {
        return uint256{};
    }
    const lotus::v2::Hash utxo_root = SmtRoot(next_state.utxo_root);
    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, utxo_root, next_state.mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    // Return the computed root to the validation caller even on mismatch: peer
    // input must be rejected through BlockValidationState, not an exception.
    // Only a header that actually commits this state may publish a snapshot.
    if (record && block.hashStateRoot == out) {
        CBlockHeader hdr = block.GetBlockHeader();
        const BlockHash blockHash = hdr.GetHash();
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        const auto supply = next_state.circulating_supply;
        if (!CacheV2BlockStateLocked(lock, blockHash, std::move(next_state)))
            throw V2StateCacheError("Unable to persist evicted V2 state");
        g_latest_v2_circulating_supply = supply;
    }
    return out;
}

void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp) {
    RecordV2BlockState(block, blockHash, hashPrevBlock, nHeight, nParentMtp, false);
}

void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp,
                        bool allow_uncommitted_state_root) {
    V2BlockStateSnapshot next_state =
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp);
    if (next_state.parent_history_frontier_missing) {
        throw V2StateCacheError("Parent header history frontier is unavailable");
    }
    const auto state_root = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, SmtRoot(next_state.utxo_root), next_state.mon_state);
    if (std::memcmp(state_root.data(), block.hashStateRoot.begin(), 32) != 0 &&
        !(allow_uncommitted_state_root && block.hashStateRoot.IsNull())) {
        throw std::invalid_argument("V2 block header state root mismatch");
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = next_state.circulating_supply;
    if (!CacheV2BlockStateLocked(lock, blockHash, std::move(next_state)))
        throw V2StateCacheError("Unable to persist evicted V2 state");
    g_latest_v2_circulating_supply = supply;
}

uint64_t GetV2BlockCirculatingSupply(const BlockHash &blockHash) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (blockHash.IsNull()) {
        return g_latest_v2_circulating_supply;
    }
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        return it->second.circulating_supply;
    }
    V2BlockStateSnapshot snap;
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, snap)) {
        snap.persisted_to_disk = true;
        const uint64_t supply = snap.circulating_supply;
        if (CacheV2BlockStateLocked(lock, blockHash, std::move(snap)))
            g_latest_v2_circulating_supply = supply;
        return supply;
    }
    return g_latest_v2_circulating_supply;
}

void SetV2BlockCirculatingSupplyForTest(const BlockHash &blockHash,
                                        uint64_t circulating_supply) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (!blockHash.IsNull()) {
        V2BlockStateSnapshot snap;
        const auto it = g_v2_state_snapshots.find(blockHash);
        if (it != g_v2_state_snapshots.end()) snap = it->second;
        if (snap.mon_state.tail_subsidy == 0) snap.mon_state = InitialV2MonetaryState();
        snap.circulating_supply = circulating_supply;
        if (!CacheV2BlockStateLocked(lock, blockHash, std::move(snap)))
            throw V2StateCacheError("Unable to persist evicted V2 state");
    }
    g_latest_v2_circulating_supply = circulating_supply;
}

uint256 ComputeV2TxRootFromSubtreeA(const CTransaction &coinbase_tx,
                                    const lotus::v2::Hash &subtree_a_root) {
    std::array<uint8_t, 65> cb_buf{};
    cb_buf[0] = 0x00;
    std::memcpy(cb_buf.data() + 1, coinbase_tx.GetId().begin(), 32);
    std::memcpy(cb_buf.data() + 33, coinbase_tx.GetHash().begin(), 32);
    const lotus::v2::Hash cb_leaf =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::TxRoot, cb_buf);

    std::array<uint8_t, 65> top{};
    top[0] = 0x03;
    std::memcpy(top.data() + 1, cb_leaf.data(), 32);
    std::memcpy(top.data() + 33, subtree_a_root.data(), 32);
    const lotus::v2::Hash tx_root =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::TxRoot, top);

    uint256 out;
    std::memcpy(out.begin(), tx_root.data(), 32);
    return out;
}

uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits, uint64_t nHeight, uint64_t nParentMtp,
    bool record, const BlockHash *pBlockHash) {
    return ComputeV2StateRootFromOverlay(coinbase_tx, overlay, nBits, nHeight,
                                       nParentMtp, record, pBlockHash, nullptr);
}

uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits,
    uint64_t nHeight,
    uint64_t nParentMtp,
    bool record,
    const BlockHash *pBlockHash,
    const uint256 *declared_state_root) {
    if (nHeight == 0) {
        const lotus::v2::Hash utxo_root = lotus::v2::EmptyUtxoRoot();
        const lotus::v2::MonetaryState mon_state = InitialV2MonetaryState();
        const lotus::v2::Hash sroot = lotus::v2::StateRoot(
            GetActiveV2ChainId(), 0, utxo_root, mon_state);
        uint256 out;
        std::memcpy(out.begin(), sroot.data(), 32);
        return out;
    }

    uint256 parent_raw;
    std::memcpy(parent_raw.begin(), overlay.GetParentBlockId().data(), 32);
    const BlockHash parent_block_hash{parent_raw};
    // The parent's coinbase coins enter with this block; this template's own
    // coinbase doesn't touch the tree.
    std::vector<lotus::v2::Coin> parent_pending;
    if (!GetV2BlockPendingCoinbase(parent_block_hash, parent_pending)) {
        return uint256{};
    }
    std::shared_ptr<const SmtNode> final_utxo_root = overlay.GetUtxoRoot();
    for (const auto &coin : parent_pending) {
        SmtInsert(final_utxo_root, coin);
    }
    // The overlay's tree is after the block's spends.
    const std::vector<lotus::v2::Coin> swept =
        V2BlockExpiredSweep(overlay.GetUtxoRoot(), {}, nHeight);
    for (const auto &coin : swept) {
        SmtErase(final_utxo_root, coin.outpoint);
    }
    const lotus::v2::Hash utxo_digest = SmtRoot(final_utxo_root);

    const uint64_t cb_eff_cost = lotus::v2::TransactionEffectiveCost(
        StandInLinearCost(coinbase_tx), NodeV2MonetaryProfile());
    const lotus::v2::MonetaryInteger envelope_cost =
        StandInEnvelopeCost(1 + overlay.GetTxCount());
    const lotus::v2::MonetaryInteger block_cost =
        envelope_cost + lotus::v2::MonetaryInteger(cb_eff_cost) +
        lotus::v2::MonetaryInteger(overlay.GetSumNonCbEffectiveCost());

    const auto next_history_frontier =
        GetV2NextBlockHistoryFrontier(parent_block_hash, nHeight);
    if (!next_history_frontier) {
        return uint256{};
    }

    lotus::v2::MonetaryState next_mon_state =
        AdvanceV2MonetaryStateForBlock(overlay.GetBaseMonetaryState(), nBits,
                                       block_cost);
    next_mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), *next_history_frontier);

    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, utxo_digest, next_mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);

    if (record && pBlockHash != nullptr && declared_state_root != nullptr &&
        *declared_state_root == out) {
        V2BlockStateSnapshot next_state;
        next_state.utxo_root = std::move(final_utxo_root);
        next_state.mon_state = next_mon_state;
        next_state.history_frontier = *next_history_frontier;
        next_state.parent_hash = parent_block_hash;
        next_state.erased_outpoints = overlay.GetNetErasedOutpoints();
        for (const auto &coin : swept) {
            next_state.erased_outpoints.push_back(coin.outpoint);
        }
        std::vector<lotus::v2::Coin> inserted = overlay.GetNetInsertedCoins();
        for (auto &c : parent_pending) {
            inserted.push_back(std::move(c));
        }
        next_state.inserted_coins = ShareInsertedCoins(next_state.utxo_root, inserted);
        next_state.pending_coinbase =
            V2CoinbasePendingCoins(coinbase_tx, nHeight, nParentMtp);
        next_state.circulating_supply = SnapshotSupply(
            next_state.utxo_root, next_state.pending_coinbase);
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        const auto supply = next_state.circulating_supply;
        if (!CacheV2BlockStateLocked(lock, *pBlockHash, std::move(next_state)))
            throw V2StateCacheError("Unable to persist evicted V2 state");
        g_latest_v2_circulating_supply = supply;
    }

    return out;
}

namespace {
//! Retained-body charge for pinned reconciliation views; matches the former
//! full-mempool snapshot capture charge max(serialized, recursive usage).
uint32_t OverlayPayloadBytes(const CTransactionRef &ptx) {
    const size_t bytes = std::max<size_t>(GetSerializeSize(*ptx),
                                          RecursiveDynamicUsage(ptx));
    return static_cast<uint32_t>(
        std::min<size_t>(bytes, std::numeric_limits<uint32_t>::max()));
}
} // namespace

bool AddTransactionToOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                             const CTransactionRef &ptx,
                             int64_t fee_sats,
                             int64_t sigchecks) {
    if (!ptx || ptx->IsCoinBase()) {
        return false;
    }
    lotus::v2::Hash tx_id{};
    lotus::v2::Hash tx_hash{};
    uint64_t linear_cost = 0;
    std::vector<lotus::v2::Outpoint> spent;
    std::vector<lotus::v2::Coin> created;
    ExtractOverlayTxData(*ptx, overlay.GetHeight(), overlay.GetParentMtp(),
                         fee_sats, tx_id, tx_hash, linear_cost, spent, created);
    return overlay.AddTransaction(tx_id, tx_hash, linear_cost, spent, created,
                                  fee_sats, sigchecks, ptx,
                                  OverlayPayloadBytes(ptx));
}

bool AddTransactionToOverlay(lotus::v2::MerklixOverlayManager &manager,
                             const CTransactionRef &ptx,
                             int64_t fee_sats,
                             int64_t sigchecks) {
    return AddTransactionToOverlay(manager.GetSpeculativeOverlay(), ptx,
                                   fee_sats, sigchecks);
}

size_t AddTransactionsToOverlayBatch(
    lotus::v2::MempoolOverlayLayer &overlay,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs) {
    if (txs.empty()) {
        return 0;
    }
    if (txs.size() == 1) {
        const auto &[ptx, fee_sats, sigchecks] = txs[0];
        return AddTransactionToOverlay(overlay, ptx, fee_sats, sigchecks) ? 1 : 0;
    }

    const uint64_t nHeight = overlay.GetHeight();
    const uint64_t nParentMtp = overlay.GetParentMtp();
    std::vector<lotus::v2::OverlayTxEntry> entries(txs.size());

    auto extract_range = [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            const auto &[ptx, fee_sats, sigchecks] = txs[i];
            if (!ptx || ptx->IsCoinBase()) {
                continue;
            }
            auto &e = entries[i];
            ExtractOverlayTxData(*ptx, nHeight, nParentMtp, fee_sats, e.tx_id, e.tx_hash,
                                 e.linear_cost, e.spent_outpoints,
                                 e.created_coins);
            e.fee_sats = fee_sats;
            e.sigchecks = sigchecks;
            e.payload_bytes = OverlayPayloadBytes(ptx);
            e.tx_ref = ptx;
        }
    };

    if (txs.size() >= 64) {
        const unsigned hw = std::thread::hardware_concurrency();
        const size_t num_workers = std::min<size_t>(
            std::max<unsigned>(1, hw == 0 ? 4 : hw),
            (txs.size() + 31) / 32);
        if (num_workers <= 1) {
            extract_range(0, txs.size());
        } else {
            const size_t chunk = (txs.size() + num_workers - 1) / num_workers;
            std::vector<std::thread> workers;
            workers.reserve(num_workers - 1);
            for (size_t w = 1; w < num_workers; ++w) {
                const size_t begin = w * chunk;
                if (begin >= txs.size()) {
                    break;
                }
                const size_t end = std::min(txs.size(), begin + chunk);
                workers.emplace_back(extract_range, begin, end);
            }
            extract_range(0, std::min(txs.size(), chunk));
            for (auto &t : workers) {
                t.join();
            }
        }
    } else {
        extract_range(0, txs.size());
    }

    size_t write_idx = 0;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].tx_ref) {
            if (write_idx != i) {
                entries[write_idx] = std::move(entries[i]);
            }
            ++write_idx;
        }
    }
    entries.resize(write_idx);

    return overlay.AddTransactionBatch(entries);
}

size_t AddTransactionsToOverlayBatch(
    lotus::v2::MerklixOverlayManager &manager,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs) {
    return AddTransactionsToOverlayBatch(manager.GetSpeculativeOverlay(), txs);
}

bool RemoveTransactionFromOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                                  const CTransaction &tx) {
    lotus::v2::Hash tx_id{};
    std::memcpy(tx_id.data(), tx.GetId().begin(), 32);
    return overlay.RemoveTransaction(tx_id);
}

bool RemoveTransactionFromOverlay(lotus::v2::MerklixOverlayManager &manager,
                                  const CTransaction &tx) {
    return RemoveTransactionFromOverlay(manager.GetSpeculativeOverlay(), tx);
}

std::optional<lotus::v2::HeaderHistoryFrontier> GetV2NextBlockHistoryFrontier(
    const BlockHash &hashPrevBlock,
    uint64_t nHeight) {
    std::optional<lotus::v2::HeaderHistoryFrontier> parent_frontier;
    if (nHeight != 0 && !hashPrevBlock.IsNull()) {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto it = g_v2_state_snapshots.find(hashPrevBlock);
        if (it != g_v2_state_snapshots.end()) {
            parent_frontier = it->second.history_frontier;
        } else {
            V2BlockStateSnapshot disk_state{};
            if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                parent_frontier = disk_state.history_frontier;
                CacheV2BlockStateLocked(lock, hashPrevBlock,
                                        std::move(disk_state));
            }
        }
    }
    return NextHistoryFrontierFromParent(hashPrevBlock, nHeight, parent_frontier);
}

V2TemplateBaseState BuildV2TemplateBaseState(
    std::span<const CTransactionRef> non_coinbase_txs,
    const BlockHash &hashPrevBlock,
    uint64_t nHeight,
    uint64_t nParentMtp) {
    V2TemplateBaseState base{};
    base.mon_state = InitialV2MonetaryState();
    base.height = nHeight;
    base.parent_mtp = nParentMtp;
    base.non_cb_tx_count = non_coinbase_txs.size();
    if (nHeight == 0) {
        return base;
    }
    if (!hashPrevBlock.IsNull()) {
        std::optional<lotus::v2::HeaderHistoryFrontier> parent_frontier;
        {
            std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                base.utxo_root = it->second.utxo_root;
                base.mon_state = it->second.mon_state;
                parent_frontier = it->second.history_frontier;
                base.parent_pending_coinbase = it->second.pending_coinbase;
            } else {
                V2BlockStateSnapshot disk_state{};
                if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                    base.utxo_root = disk_state.utxo_root;
                    base.mon_state = disk_state.mon_state;
                    parent_frontier = disk_state.history_frontier;
                    base.parent_pending_coinbase = disk_state.pending_coinbase;
                    CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(disk_state));
                }
            }
        }
        // A missing frontier stays empty here, and the count check in
        // ComputeV2StateRootFromTemplate refuses to produce a root from it.
        base.history_frontier =
            NextHistoryFrontierFromParent(hashPrevBlock, nHeight, parent_frontier)
                .value_or(lotus::v2::HeaderHistoryFrontier{});
    }
    const std::shared_ptr<const SmtNode> parent_root = base.utxo_root;
    for (const auto &ptx : non_coinbase_txs) {
        const CTransaction &tx = *ptx;
        base.sum_non_cb_effective_cost += lotus::v2::TransactionEffectiveCost(
            StandInLinearCost(tx), NodeV2MonetaryProfile());
        if (!tx.IsCoinBase()) {
            for (const auto &txin : tx.vin) {
                if (txin.nFlags != 3) {
                    lotus::v2::Outpoint op{};
                    std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                                32);
                    op.index = txin.prevout.GetN();
                    SmtErase(base.utxo_root, op);
                }
            }
        }
        if (tx.IsCoinBase()) {
            continue;
        }
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                lotus::v2::Coin coin{
                    {txid, static_cast<uint32_t>(j)},
                    v2out,
                    nHeight,
                    nParentMtp,
                    false};
                SmtInsert(base.utxo_root, coin);
            }
        }
    }
    ApplyV2TemplateExpirySweep(base, parent_root, non_coinbase_txs);
    return base;
}

void ApplyV2TemplateExpirySweep(
    V2TemplateBaseState &base, const std::shared_ptr<const SmtNode> &parent_root,
    std::span<const CTransactionRef> non_coinbase_txs) {
    base.expired_sweep =
        V2BlockExpiredSweep(parent_root, non_coinbase_txs, base.height);
    if (base.expired_sweep.empty()) {
        return;
    }
    if (base.utxo_arena) {
        auto arena =
            std::make_shared<lotus::v2::UtxoOverlayArena>(*base.utxo_arena);
        for (const auto &coin : base.expired_sweep) {
            arena->EraseOutpoint(coin.outpoint);
        }
        base.utxo_arena = std::move(arena);
    } else {
        for (const auto &coin : base.expired_sweep) {
            SmtErase(base.utxo_root, coin.outpoint);
        }
    }
}

uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state,
    const CTransaction &coinbase_tx,
    uint32_t nBits) {
    lotus::v2::MonetaryState mon_state = base_state.mon_state;
    lotus::v2::Hash utxo_root_hash{};
    if (base_state.height > 0) {
        // Block H commits exactly H ancestors.
        if (base_state.history_frontier.count != base_state.height) {
            return uint256{};
        }
        // The parent's coinbase coins enter with this block; the template's
        // own coinbase doesn't touch the tree.
        if (base_state.utxo_arena) {
            utxo_root_hash = base_state.utxo_arena->RootDigestWithExtraCoins(
                base_state.parent_pending_coinbase);
        } else {
            std::shared_ptr<const SmtNode> utxo_root = base_state.utxo_root;
            for (const auto &coin : base_state.parent_pending_coinbase) {
                SmtInsert(utxo_root, coin);
            }
            utxo_root_hash = SmtRoot(utxo_root);
        }
        const lotus::v2::MonetaryInteger cb_effective_cost =
            lotus::v2::TransactionEffectiveCost(StandInLinearCost(coinbase_tx),
                                                NodeV2MonetaryProfile());
        const lotus::v2::MonetaryInteger envelope_cost =
            StandInEnvelopeCost(1 + base_state.non_cb_tx_count);
        const lotus::v2::MonetaryInteger block_cost =
            envelope_cost + cb_effective_cost +
            base_state.sum_non_cb_effective_cost;

        mon_state = AdvanceV2MonetaryStateForBlock(mon_state, nBits, block_cost);
        mon_state.history_root = lotus::v2::HeaderHistoryRoot(
            GetActiveV2ChainId(), base_state.history_frontier);
    } else {
        utxo_root_hash = base_state.utxo_arena
                             ? base_state.utxo_arena->RootDigest()
                             : SmtRoot(base_state.utxo_root);
    }
    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), base_state.height, utxo_root_hash, mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    return out;
}

bool GetV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    uint64_t nHeight,
    std::vector<lotus::v2::Coin> &coins_out,
    lotus::v2::MonetaryState &monetary_out) {
    coins_out.clear();
    if (nHeight == 0) {
        monetary_out = InitialV2MonetaryState();
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    V2BlockStateSnapshot snapshot;
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it == g_v2_state_snapshots.end()) {
        V2BlockStateSnapshot loaded;
        if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
            return false;
        }
        loaded.persisted_to_disk = true;
        snapshot = loaded;
        CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
    } else {
        snapshot = it->second;
        TouchV2StateLruLocked(lock, blockHash);
    }
    monetary_out = snapshot.mon_state;
    CollectSmtCoins(snapshot.utxo_root, coins_out);
    g_v2_state_coins_collected += coins_out.size();
    std::sort(coins_out.begin(), coins_out.end(),
              [](const lotus::v2::Coin &a, const lotus::v2::Coin &b) {
                  if (a.outpoint.tx_id != b.outpoint.tx_id) {
                      return a.outpoint.tx_id < b.outpoint.tx_id;
                  }
                  return a.outpoint.index < b.outpoint.index;
              });
    return true;
}

bool ImportV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    const lotus::v2::HeaderHistoryFrontier &history_frontier,
    const std::vector<lotus::v2::Coin> &pending_coinbase,
    bool is_tip) {
    V2BlockStateSnapshot snap{{}, monetary_state, BlockHash{}, {}, {}};
    snap.history_frontier = history_frontier;
    snap.pending_coinbase = pending_coinbase;
    snap.mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), snap.history_frontier);
    if (coins.size() >= 32) {
        std::vector<lotus::v2::Outpoint> empty_erased;
        SmtBatchUpdateParallel(snap.utxo_root, empty_erased, coins);
    } else {
        for (const auto &coin : coins) {
            SmtInsert(snap.utxo_root, coin);
        }
    }
    snap.inserted_coins = ShareInsertedCoins(snap.utxo_root, coins);
    snap.circulating_supply =
        SnapshotSupply(snap.utxo_root, snap.pending_coinbase);
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto generation = g_v2_state_directory_generation;
    const bool persist = !g_v2_state_persist_dir.empty();
    const bool written = !persist || SaveV2BlockStateToDiskLocked(lock, blockHash, snap);
    if (!written || generation != g_v2_state_directory_generation)
        return false;
    snap.persisted_to_disk = persist;
    const auto supply = snap.circulating_supply;
    if (!CacheV2BlockStateLocked(lock, blockHash, std::move(snap))) return false;
    if (is_tip || g_latest_v2_circulating_supply == 0)
        g_latest_v2_circulating_supply = supply;
    return true;
}

bool ImportV2BlockStateTree(const BlockHash &blockHash, const BlockHash &base,
                            std::shared_ptr<const lotus::v2::SmtNode> root,
                            std::vector<lotus::v2::Outpoint> erased,
                            std::vector<lotus::v2::Coin> inserted,
                            const lotus::v2::MonetaryState &monetary_state,
                            const lotus::v2::HeaderHistoryFrontier &history_frontier,
                            std::vector<lotus::v2::Coin> pending_coinbase) {
    if (base.IsNull()) return false;
    V2BlockStateSnapshot snap{std::move(root), monetary_state, base, std::move(erased), {}};
    snap.inserted_coins = ShareInsertedCoins(snap.utxo_root, inserted);
    snap.history_frontier = history_frontier;
    snap.pending_coinbase = std::move(pending_coinbase);
    snap.mon_state.history_root =
        lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(), snap.history_frontier);
    snap.circulating_supply = SnapshotSupply(snap.utxo_root, snap.pending_coinbase);
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto generation = g_v2_state_directory_generation;
    const bool persist = !g_v2_state_persist_dir.empty();
    const bool written = !persist || SaveV2BlockStateToDiskLocked(lock, blockHash, snap);
    if (!written || generation != g_v2_state_directory_generation) return false;
    snap.persisted_to_disk = persist;
    const auto supply = snap.circulating_supply;
    if (!CacheV2BlockStateLocked(lock, blockHash, std::move(snap))) return false;
    if (g_latest_v2_circulating_supply == 0) g_latest_v2_circulating_supply = supply;
    return true;
}

namespace {
struct V2BlockMonetaryInputs {
    std::vector<lotus::v2::MonetaryOrdinaryTx> transactions;
    lotus::v2::MonetaryInteger coinbase_outputs{0};
    lotus::v2::MonetaryInteger coinbase_burn{0};
    uint64_t coinbase_bytes{0};
    uint64_t frame_prefix_bytes{0};
    lotus::v2::MonetaryInteger block_cost{0};
};

// Native output value and explicit burn of a transaction. Token outputs carry
// token amounts, not native value, and are counted instead.
void NativeOutputs(const CTransaction &tx,
                   lotus::v2::MonetaryInteger &outputs,
                   lotus::v2::MonetaryInteger &burn, uint32_t &tokens) {
    outputs = 0;
    burn = 0;
    tokens = 0;
    for (const CTxOut &out : tx.vout) {
        if ((out.nFlags & 0x01) != 0) {
            ++tokens;
            continue;
        }
        outputs += out.nValue / SATOSHI;
        if ((out.nFlags & 0x02) != 0) {
            burn += out.nValue / SATOSHI;
        }
    }
}

V2BlockMonetaryInputs
CollectV2BlockMonetaryInputs(const CTransaction &coinbase,
                             std::span<const CTransactionRef> transactions,
                             std::span<const Amount> tx_fees) {
    if (tx_fees.size() != transactions.size()) {
        throw std::invalid_argument("block fee records");
    }
    V2BlockMonetaryInputs inputs;
    inputs.transactions.reserve(transactions.size());
    std::vector<uint64_t> linear_costs;
    linear_costs.reserve(transactions.size() + 1);
    for (size_t i = 0; i <= transactions.size(); ++i) {
        const CTransaction &tx = i == 0 ? coinbase : *transactions[i - 1];
        const uint64_t size = ::GetSerializeSize(tx);
        inputs.frame_prefix_bytes += GetSizeOfCompactSize(size);
        linear_costs.push_back(StandInLinearCost(tx));
        lotus::v2::MonetaryInteger outputs, burn;
        uint32_t tokens;
        NativeOutputs(tx, outputs, burn, tokens);
        if (i == 0) {
            inputs.coinbase_outputs = outputs;
            inputs.coinbase_burn = burn;
            inputs.coinbase_bytes = size;
            continue;
        }
        const Amount fee = tx_fees[i - 1];
        if (fee < Amount::zero() || tokens > 65535) {
            throw std::invalid_argument("ordinary fee record");
        }
        lotus::v2::MonetaryOrdinaryTx record;
        record.native_outputs = outputs;
        record.native_inputs = outputs + fee / SATOSHI;
        record.serialized_bytes = size;
        record.token_outputs = static_cast<uint16_t>(tokens);
        record.explicit_native_burn = burn;
        inputs.transactions.push_back(std::move(record));
    }
    inputs.block_cost = V2BlockCost(linear_costs);
    return inputs;
}
} // namespace

lotus::v2::MonetaryTransition V2BlockMonetaryTransition(
    const CBlock &block, const lotus::v2::MonetaryState &parent_mon_state,
    std::span<const Amount> tx_fees, size_t expired_swept_count,
    Amount expired_burned) {
    if (block.vtx.empty()) {
        throw std::invalid_argument("block without coinbase");
    }
    const V2BlockMonetaryInputs inputs = CollectV2BlockMonetaryInputs(
        *block.vtx[0], std::span(block.vtx).subspan(1), tx_fees);
    if (expired_burned < Amount::zero()) {
        throw std::invalid_argument("expired burned atoms width");
    }
    return lotus::v2::AdvanceMonetary(
        NodeV2MonetaryProfile(), parent_mon_state, V2WorkFromBits(block.nBits),
        inputs.transactions, inputs.coinbase_outputs, inputs.coinbase_burn,
        inputs.coinbase_bytes, inputs.frame_prefix_bytes, inputs.block_cost,
        inputs.block_cost, expired_swept_count,
        lotus::v2::MonetaryInteger(expired_burned / SATOSHI));
}

Amount V2OrdinaryFeeFloor(const CTransaction &tx) {
    lotus::v2::MonetaryInteger outputs, burn;
    uint32_t tokens;
    NativeOutputs(tx, outputs, burn, tokens);
    const lotus::v2::MonetaryInteger floor = lotus::v2::OrdinaryFeeFloor(
        ::GetSerializeSize(tx), tokens, NodeV2MonetaryProfile());
    if (floor > lotus::v2::MonetaryInteger(MAX_MONEY / SATOSHI)) {
        return MAX_MONEY;
    }
    return floor.convert_to<int64_t>() * SATOSHI;
}

std::vector<lotus::v2::Coin>
V2BlockExpiredSweep(const std::shared_ptr<const SmtNode> &utxo_root,
                    std::span<const CTransactionRef> transactions,
                    uint64_t nHeight) {
    if (!utxo_root || utxo_root->min_expiration_height > nHeight) {
        return {};
    }
    std::unordered_set<lotus::v2::Outpoint, lotus::v2::OutpointHasher> spent;
    for (const CTransactionRef &tx : transactions) {
        if (tx->IsCoinBase()) {
            continue;
        }
        for (const CTxIn &txin : tx->vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            lotus::v2::Outpoint op{};
            std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
            op.index = txin.prevout.GetN();
            spent.insert(op);
        }
    }
    return lotus::v2::SmtCollectExpired(
        utxo_root, nHeight, lotus::v2::MAX_EXPIRY_SWEEPS_PER_BLOCK,
        /*leaf_visits=*/nullptr,
        [&](const lotus::v2::Outpoint &op) { return spent.count(op) > 0; });
}

static Amount ClaimAmount(const lotus::v2::MonetaryInteger &atoms,
                          const char *what) {
    if (atoms < 0 || atoms > lotus::v2::MonetaryInteger(MAX_MONEY / SATOSHI)) {
        throw std::invalid_argument(what);
    }
    return atoms.convert_to<int64_t>() * SATOSHI;
}

V2CoinbaseClaim V2CoinbaseClaimOf(const CTransaction &coinbase,
                                  std::span<const CTransactionRef> transactions,
                                  std::span<const Amount> tx_fees,
                                  uint32_t nBits,
                                  const lotus::v2::MonetaryState &parent_mon_state,
                                  size_t expired_swept_count) {
    const V2BlockMonetaryInputs inputs =
        CollectV2BlockMonetaryInputs(coinbase, transactions, tx_fees);
    // With nothing claimed the whole entitlement is underclaimed, which every
    // rule but the claim itself allows.
    const lotus::v2::MonetaryTransition transition = lotus::v2::AdvanceMonetary(
        NodeV2MonetaryProfile(), parent_mon_state, V2WorkFromBits(nBits),
        inputs.transactions, /*coinbase_native_outputs=*/0,
        /*coinbase_native_burn=*/0, inputs.coinbase_bytes,
        inputs.frame_prefix_bytes, inputs.block_cost, inputs.block_cost,
        expired_swept_count);
    return {ClaimAmount(lotus::v2::CoinbaseClaimLimit(transition),
                        "coinbase entitlement width"),
            V2CoinbaseShareBasis(transition)};
}

Amount V2CoinbaseClaimLimit(const CTransaction &coinbase,
                            std::span<const CTransactionRef> transactions,
                            std::span<const Amount> tx_fees, uint32_t nBits,
                            const lotus::v2::MonetaryState &parent_mon_state) {
    return V2CoinbaseClaimOf(coinbase, transactions, tx_fees, nBits,
                             parent_mon_state)
        .limit;
}

Amount V2CoinbaseShareBasis(const lotus::v2::MonetaryTransition &transition) {
    return ClaimAmount(lotus::v2::CoinbaseShareBasis(transition),
                       "coinbase share basis width");
}

std::vector<lotus::v2::Coin> V2CoinbasePendingCoins(const CTransaction &coinbase,
                                                    uint64_t nHeight,
                                                    uint64_t nParentMtp) {
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::Hash txid{};
    std::memcpy(txid.data(), coinbase.GetId().begin(), 32);
    for (size_t j = 0; j < coinbase.vout.size(); ++j) {
        if (coinbase.vout[j].scriptPubKey.IsUnspendable()) {
            continue;
        }
        const lotus::v2::Output v2out = coinbase.vout[j].ToV2Output();
        if (v2out.IsBurn()) {
            continue;
        }
        coins.push_back(lotus::v2::Coin{
            {txid, static_cast<uint32_t>(j)},
            v2out,
            nHeight,
            nParentMtp,
            true,
            0,
            lotus::v2::ComputeUtxoExpirationHeight(nHeight, true, 0)});
    }
    return coins;
}

bool GetV2BlockPendingCoinbase(const BlockHash &blockHash,
                               std::vector<lotus::v2::Coin> &pending_out) {
    pending_out.clear();
    if (blockHash.IsNull()) {
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        pending_out = it->second.pending_coinbase;
        return true;
    }
    V2BlockStateSnapshot disk_state{};
    if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, disk_state)) {
        return false;
    }
    pending_out = disk_state.pending_coinbase;
    CacheV2BlockStateLocked(lock, blockHash, std::move(disk_state));
    return true;
}

std::shared_ptr<const SmtNode> GetV2BlockUtxoRoot(const BlockHash &blockHash,
                                                  bool *found_out) {
    if (blockHash.IsNull()) {
        if (found_out) {
            *found_out = false;
        }
        return nullptr;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        if (found_out) {
            *found_out = true;
        }
        return it->second.utxo_root;
    }
    V2BlockStateSnapshot disk_state{};
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, disk_state)) {
        auto root = disk_state.utxo_root;
        CacheV2BlockStateLocked(lock, blockHash, std::move(disk_state));
        if (found_out) {
            *found_out = true;
        }
        return root;
    }
    if (found_out) {
        *found_out = false;
    }
    return nullptr;
}

std::optional<CTxOut> LookupV2SmtCoin(const std::shared_ptr<const SmtNode> &root,
                                      const COutPoint &outpoint,
                                      uint32_t *height_out,
                                      bool *coinbase_out) {
    if (!root) {
        return std::nullopt;
    }
    lotus::v2::Outpoint op{};
    std::memcpy(op.tx_id.data(), outpoint.GetTxId().begin(), 32);
    op.index = outpoint.GetN();
    const lotus::v2::Hash key = lotus::v2::OutpointKey(op);
    std::shared_ptr<const SmtNode> node = root;
    unsigned depth = 0;
    while (node && !node->IsLeaf() && depth < 256) {
        node = node->child[SmtKeyBit(key, depth++)];
    }
    if (!node || !node->IsLeaf() || node->key != key || !node->coin ||
        node->coin->outpoint != op) {
        return std::nullopt;
    }
    if (height_out) {
        *height_out = static_cast<uint32_t>(node->coin->creation_height);
    }
    if (coinbase_out) {
        *coinbase_out = node->coin->coinbase;
    }
    return CTxOut::FromV2Output(node->coin->output);
}

lotus::v2::Header CBlockHeader::ToV2Header() const {
    lotus::v2::Header h;
    std::memcpy(h.prev_id.data(), hashPrevBlock.begin(), 32);
    h.bits = nBits;
    h.time = static_cast<uint64_t>(GetBlockTime());
    h.nonce = nNonce;
    h.version = nHeaderVersion;
    h.size = nSize;
    h.height = nHeight;
    std::memcpy(h.tx_root.data(), hashMerkleRoot.begin(), 32);
    std::memcpy(h.state_root.data(), hashStateRoot.begin(), 32);
    return h;
}

CBlockHeader CBlockHeader::FromV2Header(const lotus::v2::Header &h) {
    CBlockHeader hdr;
    std::memcpy(hdr.hashPrevBlock.begin(), h.prev_id.data(), 32);
    hdr.nBits = h.bits;
    hdr.SetBlockTime(h.time);
    hdr.nNonce = h.nonce;
    hdr.nHeaderVersion = h.version;
    hdr.nSize = h.size;
    hdr.nHeight = h.height;
    std::memcpy(hdr.hashMerkleRoot.begin(), h.tx_root.data(), 32);
    std::memcpy(hdr.hashStateRoot.begin(), h.state_root.data(), 32);
    return hdr;
}

BlockHash CBlockHeader::GetHash() const {
    const lotus::v2::Header h = ToV2Header();
    lotus::v2::Hash id{};
    lotus::v2::BlockId(GetActiveV2ChainId(), h, id);
    uint256 out;
    std::memcpy(out.begin(), id.data(), 32);
    return BlockHash{out};
}

std::string CBlock::ToString() const {
    std::stringstream s;
    s << strprintf(
        "CBlock(hash=%s, hashPrevBlock=%s, bits=0x%08x, time=%u, "
        "nonce=%u, headerversion=%u, size=%u, height=%u, "
        "hashMerkleRoot=%s, hashStateRoot=%s, vtx=%u)\n",
        GetHash().ToString(), hashPrevBlock.ToString(), nBits, GetBlockTime(),
        nNonce, nHeaderVersion, GetSize(), nHeight, hashMerkleRoot.ToString(),
        hashStateRoot.ToString(), vtx.size());
    for (const auto &tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}
