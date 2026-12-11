// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <lotus_v2/node_profile.h>
#include <primitives/block.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <core_memusage.h>
#include <hash.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/candidate_state_key.h>
#include <stdexcept>
#include <lotus_v2/commitment.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/tagged_hash.h>
#include <limits>
#include <list>
#include <atomic>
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
uint64_t LinearCostOrStandIn(const CTransaction &tx);
lotus::v2::MonetaryInteger EnvelopeCost(uint64_t count);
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

struct V2BlockStateSnapshot {
    std::shared_ptr<const SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    BlockHash parent_hash{};
    std::vector<lotus::v2::Outpoint> erased_outpoints;
    std::vector<lotus::v2::Coin> inserted_coins;
    V2Supply circulating_supply{0};
    bool persisted_to_disk{false};
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    // Set when the parent's frontier could not be found, so no state root can
    // be computed for this block. The other fields are then meaningless.
    bool parent_history_frontier_missing{false};
    // The block's own difficulty bits. Its child appends this block to the
    // history tree, and the leaf carries the work of these bits.
    uint32_t bits{0};
};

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
size_t g_v2_candidate_cache_pos = 0;
V2Supply g_latest_v2_circulating_supply = 0;

bool SaveV2BlockStateToDiskLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                                  const V2BlockStateSnapshot &snap);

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
    return all_written;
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
    while (!g_v2_state_snapshots.count(blockHash) &&
           g_v2_state_snapshots.size() >= max_entries) {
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



bool WriteV2BlockStateFile(const std::string &directory, const BlockHash &blockHash,
                                  const V2BlockStateSnapshot &snap) {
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

    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::filesystem::create_directories(dir, ec);
        out.open(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
    }

    // Stream block state deltas in bounded 64 KiB chunks so large blocks never
    // allocate a massive contiguous buffer while avoiding per-field write calls.
    constexpr size_t kStreamChunkBytes = 64 * 1024;
    std::vector<uint8_t> buf;
    buf.reserve(kStreamChunkBytes + 1024);

    auto flush_chunk = [&]() -> bool {
        if (buf.empty()) {
            return true;
        }
        out.write(reinterpret_cast<const char *>(buf.data()),
                  static_cast<std::streamsize>(buf.size()));
        buf.clear();
        return static_cast<bool>(out);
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
        if (buf.size() >= kStreamChunkBytes && !flush_chunk()) {
            out.close();
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
    }
    append_u32_le(static_cast<uint32_t>(snap.inserted_coins.size()));
    std::vector<uint8_t> encoded;
    encoded.reserve(128);
    for (const auto &coin : snap.inserted_coins) {
        encoded.clear();
        if (!lotus::v2::EncodeCoin(coin, encoded)) {
            out.close();
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
        append_u32_le(static_cast<uint32_t>(encoded.size()));
        buf.insert(buf.end(), encoded.begin(), encoded.end());
        if (buf.size() >= kStreamChunkBytes && !flush_chunk()) {
            out.close();
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
    }
    const std::vector<uint8_t> frontier_bytes =
        lotus::v2::EncodeHeaderHistoryFrontier(snap.history_frontier);
    append_u32_le(static_cast<uint32_t>(frontier_bytes.size()));
    buf.insert(buf.end(), frontier_bytes.begin(), frontier_bytes.end());
    append_u32_le(snap.bits);
    if (!flush_chunk()) {
        out.close();
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
    out.close();
    if (!out) {
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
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
    bool written = false;
    lock.unlock();
    try {
        {
            std::lock_guard<std::mutex> io_lock(g_v2_state_io_mutex);
            written = WriteV2BlockStateFile(directory, blockHash, snapshot);
        }
    } catch (...) {
        lock.lock();
        throw;
    }
    lock.lock();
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
    uint32_t bits{0};
};

bool ReadHistoryFrontierTrailer(std::ifstream &in, RawDiskDeltaSnapshot &out) {
    // Every state file ends with exactly one frontier and the block's bits.
    // A file without them is damaged, and treating it as "no history" would
    // commit a wrong root.
    out.history_frontier = lotus::v2::HeaderHistoryFrontier{};
    uint8_t frontier_len_buf[4]{};
    if (!in.read(reinterpret_cast<char *>(frontier_len_buf), 4)) {
        return false;
    }
    uint32_t frontier_len = 0;
    for (unsigned i = 0; i < 4; ++i) {
        frontier_len |= uint32_t(frontier_len_buf[i]) << (8 * i);
    }
    if (frontier_len < 8 ||
        frontier_len > 8 + 64 * lotus::v2::HISTORY_NODE_BYTES) {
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
    uint8_t bits_buf[4]{};
    if (!in.read(reinterpret_cast<char *>(bits_buf), 4)) {
        return false;
    }
    out.bits = 0;
    for (unsigned i = 0; i < 4; ++i) {
        out.bits |= uint32_t(bits_buf[i]) << (8 * i);
    }
    if (in.peek() != std::ifstream::traits_type::eof()) {
        return false;
    }
    const auto history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), out.history_frontier);
    if (!history_root) {
        return false;
    }
    out.mon_state.history_root = *history_root;
    return true;
}

bool ReadRawDiskSnapshotFile(const std::string &directory, const BlockHash &blockHash,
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
    out.block_hash = blockHash;
    std::vector<uint8_t> mon_bytes(
        lotus::v2::MonetaryRecordBytes(lotus::v2::GetDefaultV2MonetaryProfile()));
    if (!in.read(reinterpret_cast<char *>(mon_bytes.data()),
                 mon_bytes.size())) {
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
        if (erased_count > 1000000) {
            return false;
        }
        out.erased_outpoints.clear();
        out.erased_outpoints.reserve(erased_count);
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
        if (inserted_count > 1000000) {
            return false;
        }
        out.inserted_coins.clear();
        out.inserted_coins.reserve(inserted_count);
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
    if (count > 1000000) {
        return false;
    }
    out.is_delta = false;
    out.parent_hash = BlockHash{};
    out.erased_outpoints.clear();
    out.inserted_coins.clear();
    out.inserted_coins.reserve(count);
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

bool LoadV2BlockStateFromDiskLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                                    V2BlockStateSnapshot &snap) {
    const auto generation = g_v2_state_directory_generation;
    std::vector<RawDiskDeltaSnapshot> chain;
    BlockHash cur = blockHash;
    std::shared_ptr<const lotus::v2::SmtNode> base_root{};

    while (!cur.IsNull()) {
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
        // A concurrent network/datadir reset invalidates this load, rather than
        // publishing an old directory's tree into the new cache generation.
        if (generation != g_v2_state_directory_generation) return false;
        if (!read) {
            if (chain.empty()) {
                return false;
            }
            // Reached unpersisted genesis ancestor; base UTXO tree is empty.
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

    std::shared_ptr<const lotus::v2::SmtNode> running_root = base_root;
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
        built.bits = it->bits;
        built.parent_hash = it->parent_hash;
        built.erased_outpoints = std::move(it->erased_outpoints);
        built.inserted_coins = std::move(it->inserted_coins);
        built.circulating_supply =
            lotus::v2::SmtTotal(running_root);
        // These states came from complete files, so their cache eviction does
        // not need to rewrite them. Keep only the nearest bounded window: a
        // deep rewind can then reuse its reconstructed parents instead of
        // replaying the whole delta history again for every disconnected tip.
        built.persisted_to_disk = true;
        if (it + 1 == chain.rend()) {
            snap = built;
        }
        if (static_cast<size_t>(chain.rend() - it) <= kMaxCachedV2StateSnapshots &&
            !CacheV2BlockStateLocked(lock, it->block_hash, std::move(built))) {
            throw V2StateCacheError("Unable to cache reconstructed V2 state");
        }
    }
    return true;
}

// The issuance step this node commits in a block's state root: the parent's
// reserve, tail, work average and cost average carried one block forward.
// Fees and the coinbase claim do not enter the state; block connection checks
// them against it (CheckV2BlockIssuance in validation.cpp).
static lotus::v2::MonetaryState AdvanceCommittedMonetaryState(
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::MonetaryInteger &work,
    const lotus::v2::MonetaryInteger &block_cost) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    if (profile.ref_shift != 0) {
        return lotus::v2::NextMonetaryState(profile, parent_mon_state, work,
                                            block_cost);
    }
    // The development profile's coinbase is still paid by the inherited
    // schedule, so this step is entered with no transactions and no claim. A
    // cost whose burn floor would exceed the tail is replaced by the minimum
    // average, as before.
    const lotus::v2::MonetaryInteger capped_cost =
        lotus::v2::RequiredBlockBurn(block_cost,
                                     parent_mon_state.ema_block_cost, profile) >
                parent_mon_state.tail_subsidy
            ? lotus::v2::MonetaryInteger(profile.ema_min)
            : block_cost;
    const lotus::v2::MonetaryTransition transition = lotus::v2::AdvanceMonetary(
        profile, parent_mon_state, work, {}, /*coinbase_native_outputs=*/0,
        /*coinbase_native_burn=*/0, /*coinbase_bytes=*/0,
        /*tx_frame_prefix_bytes=*/0, capped_cost, capped_cost);
    return transition.state;
}

lotus::v2::MonetaryState
AdvanceV2MonetaryStateForBlock(const lotus::v2::MonetaryState &parent_mon_state,
                               uint32_t nBits,
                               const lotus::v2::MonetaryInteger &block_cost) {
    // The block's work, from the one function chain selection uses, so that
    // the chain work the state commits is the chain work blocks are chosen
    // by. A target no header may carry has no work; the monetary rules need
    // some, and such a block is never connected.
    lotus::v2::MonetaryInteger work("0x" + GetBlockProof(nBits).GetHex());
    if (work == 0) {
        work = 2;
    }
    return AdvanceCommittedMonetaryState(parent_mon_state, work, block_cost);
}

bool MonetaryStatesEqual(const lotus::v2::MonetaryState &a,
                         const lotus::v2::MonetaryState &b) noexcept {
    return a.bootstrap_reserve == b.bootstrap_reserve &&
           a.tail_subsidy == b.tail_subsidy && a.prev_work == b.prev_work &&
           a.ema_block_cost == b.ema_block_cost &&
           a.ref_work_acc == b.ref_work_acc &&
           a.history_root == b.history_root;
}

/** What a block's child needs of it to extend the history tree. */
struct ParentHistory {
    lotus::v2::HeaderHistoryFrontier frontier{};
    uint32_t bits{0};
};

ParentHistory ParentHistoryOf(const V2BlockStateSnapshot &parent) {
    return {parent.history_frontier, parent.bits};
}

/**
 * The frontier a block at nHeight commits to: its parent's frontier extended
 * by the parent's leaf, which is the parent's hash, the work of the parent's
 * bits and the parent's median-time-past. A block's history root covers all
 * of its ancestors, so there is no other way to derive it. Returns nothing
 * when the parent's state is unavailable or doesn't cover exactly nHeight - 1
 * blocks, because any root computed then would be wrong, and when the tree's
 * rules forbid the append (times out of order or work past 2^256), which no
 * chain of valid headers reaches. A null parent hash has no ancestors to
 * commit.
 */
std::optional<lotus::v2::HeaderHistoryFrontier> NextHistoryFrontierFromParent(
    const BlockHash &hashPrevBlock, uint64_t nHeight, uint64_t nParentMtp,
    const std::optional<ParentHistory> &parent) {
    if (nHeight == 0 || hashPrevBlock.IsNull()) {
        return lotus::v2::HeaderHistoryFrontier{};
    }
    if (!parent || parent->frontier.count != nHeight - 1) {
        return std::nullopt;
    }
    lotus::v2::Hash256 parent_hash_v2{};
    std::memcpy(parent_hash_v2.data(), hashPrevBlock.begin(), 32);
    return lotus::v2::AppendHeaderToFrontier(
        GetActiveV2ChainId(), parent->frontier, parent_hash_v2,
        V2HistoryWorkOfBits(parent->bits), nParentMtp);
}

} // namespace

Amount V2TransactionFee(const CTransaction &tx,
                        const V2OutputFinder &find_spent) {
    if (tx.IsCoinBase()) {
        return Amount::zero();
    }
    Amount native_in = Amount::zero();
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        lotus::v2::Outpoint op{};
        std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
        op.index = txin.prevout.GetN();
        const std::optional<lotus::v2::Output> spent = find_spent(op);
        if (!spent) {
            return Amount::zero();
        }
        if (!spent->HasToken()) {
            native_in += int64_t(spent->value) * SATOSHI;
        }
    }
    return std::max(Amount::zero(), TransactionFee(tx, native_in));
}

std::vector<lotus::v2::Coin> V2CreatedCoins(const CTransaction &tx,
                                            uint64_t nHeight,
                                            uint64_t nParentMtp,
                                            const Amount fee,
                                            const lotus::v2::RentRate &rent) {
    const lotus::v2::CoinTerms terms = CoinTermsOf(tx, nHeight, fee, rent);
    lotus::v2::Hash txid{};
    std::memcpy(txid.data(), tx.GetId().begin(), 32);
    std::vector<lotus::v2::Coin> coins;
    coins.reserve(tx.vout.size());
    for (size_t j = 0; j < tx.vout.size(); ++j) {
        if (!tx.vout[j].CreatesCoin()) {
            continue;
        }
        coins.push_back(lotus::v2::Coin{{txid, static_cast<uint32_t>(j)},
                                        tx.vout[j].ToV2Output(),
                                        nHeight,
                                        nParentMtp,
                                        tx.IsCoinBase(),
                                        terms.fee_per_output,
                                        terms.expiration_height});
    }
    return coins;
}

namespace {
V2BlockStateSnapshot FinishV2BlockState(V2TemplateBaseState base,
                                        const CTransaction *coinbase_tx,
                                        uint32_t nBits);

V2BlockStateSnapshot BuildNextV2BlockState(const CBlock &block,
                                           const BlockHash &hashPrevBlock,
                                           uint64_t nHeight,
                                           uint64_t nParentMtp) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), hashPrevBlock, {}, {}, 0};
    state.bits = block.nBits;
    if (nHeight == 0) {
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
    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        std::optional<ParentHistory> parent_history_frontier;
        if (!hashPrevBlock.IsNull()) {
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                state.utxo_root = it->second.utxo_root;
                state.mon_state = it->second.mon_state;
                state.circulating_supply = it->second.circulating_supply;
                parent_history_frontier = ParentHistoryOf(it->second);
            } else if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, state)) {
                parent_history_frontier = ParentHistoryOf(state);
                V2BlockStateSnapshot cached = state;
                CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(cached));
                state.parent_hash = hashPrevBlock;
                state.erased_outpoints.clear();
                state.inserted_coins.clear();
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, nParentMtp, parent_history_frontier);
        state.bits = block.nBits;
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

    // One construction for every caller: the non-coinbase transactions
    // applied to the parent's tree, then the coinbase and the rest of the
    // block's transition. A template takes the same two steps apart.
    const std::span<const CTransactionRef> non_coinbase =
        block.vtx.empty() ? std::span<const CTransactionRef>{}
                          : std::span<const CTransactionRef>{block.vtx}.subspan(1);
    V2TemplateBaseState base = BuildV2TemplateBaseState(
        non_coinbase, hashPrevBlock, nHeight, nParentMtp);
    state = FinishV2BlockState(
        std::move(base), block.vtx.empty() ? nullptr : block.vtx[0].get(),
        block.nBits);
    if (state.parent_history_frontier_missing) {
        return state;
    }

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
    }

    return state;
}

// What one transaction does to the state a block commits: the coins it
// spends, the coins it creates (with the fee share and expiry its fee buys)
// and what it adds to the block's cost. A block's state is these effects for
// each of its transactions, applied to the parent's state; the mempool's
// overlay applies the same effects as each transaction arrives. The result
// does not depend on the order the transactions are applied in: the tree is
// the parent's coins less every coin spent plus every coin created and not
// spent, and the cost is a sum.
struct V2TransactionEffects {
    uint64_t linear_cost{0};
    std::vector<lotus::v2::Outpoint> spent;
    std::vector<lotus::v2::Coin> created;
};

V2TransactionEffects V2EffectsOf(const CTransaction &tx, uint64_t nHeight,
                                 uint64_t nParentMtp,
                                 const lotus::v2::RentRate &rent,
                                 const V2OutputFinder &find_spent) {
    V2TransactionEffects effects;
    effects.linear_cost = LinearCostOrStandIn(tx);
    if (!tx.IsCoinBase()) {
        effects.spent.reserve(tx.vin.size());
        for (const auto &txin : tx.vin) {
            if (txin.nFlags != 3) {
                lotus::v2::Outpoint op{};
                std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                            32);
                op.index = txin.prevout.GetN();
                effects.spent.push_back(op);
            }
        }
    }
    effects.created = V2CreatedCoins(tx, nHeight, nParentMtp,
                                     V2TransactionFee(tx, find_spent), rent);
    return effects;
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

// Declared in chain.h. It is defined here because the state a block commits
// needs it, and this file is part of the consensus library.
arith_uint256 GetBlockProof(uint32_t nBits) {
    arith_uint256 bnTarget;
    bool fNegative;
    bool fOverflow;
    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);
    if (fNegative || fOverflow || bnTarget == 0) {
        return 0;
    }
    // We need to compute 2**256 / (bnTarget+1), but we can't represent 2**256
    // as it's too large for an arith_uint256. However, as 2**256 is at least as
    // large as bnTarget+1, it is equal to ((2**256 - bnTarget - 1) /
    // (bnTarget+1)) + 1, or ~bnTarget / (bnTarget+1) + 1.
    return (~bnTarget / (bnTarget + 1)) + 1;
}

lotus::v2::HistoryWork V2HistoryWorkOfBits(uint32_t nBits) {
    const uint256 work = ArithToUint256(GetBlockProof(nBits));
    lotus::v2::HistoryWork out{};
    std::memcpy(out.data(), work.begin(), 32);
    return out;
}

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

bool V2IssuanceGovernsCoinbase() {
    return lotus::v2::GetDefaultV2MonetaryProfile().ref_shift != 0;
}

uint64_t V2StandInLinearCost(const CTransaction &tx) {
    return ::GetSerializeSize(tx) +
           uint64_t(tx.vin.size() * 64 + tx.vout.size() * 64);
}

namespace {
std::atomic<V2TransactionCostFn> g_v2_tx_cost_fn{nullptr};
// Prices by transaction hash. The hash fixes the transaction and its
// witnesses, which are all a price is read from, so a price never changes. Bounded: dropped whole when full, then refilled on demand.
std::mutex g_v2_tx_cost_cache_mutex;
std::map<uint256, uint64_t> g_v2_tx_cost_cache;
constexpr size_t V2_TX_COST_CACHE_ENTRIES = size_t{1} << 19;
} // namespace

void SetV2TransactionCostFunction(V2TransactionCostFn fn) {
    g_v2_tx_cost_fn.store(fn);
}

std::optional<uint64_t> V2TransactionLinearCost(const CTransaction &tx) {
    if (!V2IssuanceGovernsCoinbase()) {
        return V2StandInLinearCost(tx);
    }
    const uint256 key = tx.GetHash();
    {
        std::lock_guard<std::mutex> lock(g_v2_tx_cost_cache_mutex);
        const auto it = g_v2_tx_cost_cache.find(key);
        if (it != g_v2_tx_cost_cache.end()) {
            return it->second;
        }
    }
    const V2TransactionCostFn fn = g_v2_tx_cost_fn.load();
    if (fn == nullptr) {
        throw std::logic_error(
            "the launch cost schedule is not linked into this program");
    }
    const std::optional<uint64_t> cost = fn(tx);
    if (cost) {
        std::lock_guard<std::mutex> lock(g_v2_tx_cost_cache_mutex);
        if (g_v2_tx_cost_cache.size() >= V2_TX_COST_CACHE_ENTRIES) {
            g_v2_tx_cost_cache.clear();
        }
        g_v2_tx_cost_cache.emplace(key, *cost);
    }
    return cost;
}

std::optional<uint64_t> V2TransactionScriptCost(const CTransaction &tx) {
    if (!V2IssuanceGovernsCoinbase()) {
        return 0;
    }
    const std::optional<uint64_t> linear = V2TransactionLinearCost(tx);
    if (!linear) {
        return std::nullopt;
    }
    // L(tx) is the byte charge plus the script charge, so it is never less
    // than the byte charge.
    return *linear -
           lotus::v2::WIRE_BYTE_COST * uint64_t(::GetSerializeSize(tx));
}

namespace {
// A transaction's cost where the caller builds state from a block or a
// template. One with no price (it is outside the VM's width limits) is
// invalid and is rejected where the block or the transaction is validated;
// the stand-in only keeps the arithmetic here defined for it.
uint64_t LinearCostOrStandIn(const CTransaction &tx) {
    if (!V2IssuanceGovernsCoinbase()) {
        return V2StandInLinearCost(tx);
    }
    return V2TransactionLinearCost(tx).value_or(V2StandInLinearCost(tx));
}
// Header and framing cost of a block of `count` transactions: nothing on a
// launch profile, the stand-in on the development profile.
lotus::v2::MonetaryInteger EnvelopeCost(uint64_t count) {
    return V2IssuanceGovernsCoinbase()
               ? lotus::v2::MonetaryInteger(0)
               : lotus::v2::MonetaryInteger(138 + count * 64);
}
} // namespace

V2BlockCost ComputeV2BlockCost(const CBlock &block,
                               const std::vector<uint64_t> &linear) {
    if (linear.size() != block.vtx.size()) {
        throw std::invalid_argument("one linear cost per transaction");
    }
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    V2BlockCost cost;
    // `own` is the coinbase's cost, which counts in the block's cost but is
    // not billed linearly.
    cost.block = lotus::v2::BlockEffectiveCost(EnvelopeCost(block.vtx.size()),
                                               linear, profile);
    if (!block.vtx.empty()) {
        cost.own = lotus::v2::BlockEffectiveCost(EnvelopeCost(1), {linear[0]},
                                                 profile);
        cost.coinbase_bytes = ::GetSerializeSize(*block.vtx[0]);
    }
    return cost;
}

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
        }
    }
}

bool FlushV2BlockStatesToDisk() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    return FlushV2BlockStatesToDiskLocked(lock);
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

V2Supply GetV2BlockCirculatingSupply(const BlockHash &blockHash) {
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
        const V2Supply supply = snap.circulating_supply;
        if (CacheV2BlockStateLocked(lock, blockHash, std::move(snap)))
            g_latest_v2_circulating_supply = supply;
        return supply;
    }
    return g_latest_v2_circulating_supply;
}

void SetV2BlockCirculatingSupplyForTest(const BlockHash &blockHash,
                                        V2Supply circulating_supply) {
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
    std::memcpy(tx_id.data(), ptx->GetId().begin(), 32);
    std::memcpy(tx_hash.data(), ptx->GetHash().begin(), 32);
    // The coins this transaction spends are in the overlay it joins.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        if (auto found = lotus::v2::SmtFind(overlay.GetUtxoRoot(), op)) {
            return found->output;
        }
        return std::nullopt;
    };
    const V2TransactionEffects effects = V2EffectsOf(
        *ptx, overlay.GetHeight(), overlay.GetParentMtp(),
        lotus::v2::IndexedRentPerBlock(overlay.GetBaseMonetaryState()), find_spent);
    return overlay.AddTransaction(tx_id, tx_hash, effects.linear_cost,
                                  effects.spent, effects.created, fee_sats,
                                  sigchecks, ptx, OverlayPayloadBytes(ptx));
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

    // A transaction's fee and cost come from the coins it spends, which are
    // in the overlay or are outputs of another transaction of this batch.
    // Both lookups only read, so the workers below share them.
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        batch_created;
    const std::shared_ptr<const SmtNode> overlay_root = overlay.GetUtxoRoot();
    for (const auto &[ptx, fee_sats, sigchecks] : txs) {
        if (!ptx || ptx->IsCoinBase()) {
            continue;
        }
        lotus::v2::Hash id{};
        std::memcpy(id.data(), ptx->GetId().begin(), 32);
        for (size_t j = 0; j < ptx->vout.size(); ++j) {
            if (ptx->vout[j].CreatesCoin()) {
                batch_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
                                      ptx->vout[j].ToV2Output());
            }
        }
    }
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = batch_created.find(op);
        if (created != batch_created.end()) {
            return created->second;
        }
        if (auto found = lotus::v2::SmtFind(overlay_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };

    const lotus::v2::RentRate rent =
        lotus::v2::IndexedRentPerBlock(overlay.GetBaseMonetaryState());
    auto extract_range = [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            const auto &[ptx, fee_sats, sigchecks] = txs[i];
            if (!ptx || ptx->IsCoinBase()) {
                continue;
            }
            auto &e = entries[i];
            std::memcpy(e.tx_id.data(), ptx->GetId().begin(), 32);
            std::memcpy(e.tx_hash.data(), ptx->GetHash().begin(), 32);
            V2TransactionEffects effects =
                V2EffectsOf(*ptx, nHeight, nParentMtp, rent, find_spent);
            e.linear_cost = effects.linear_cost;
            e.spent_outpoints = std::move(effects.spent);
            e.created_coins = std::move(effects.created);
            e.fee_sats = fee_sats;
            e.sigchecks = sigchecks;
            e.tx_ref = ptx;
            e.payload_bytes = OverlayPayloadBytes(ptx);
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
    uint64_t nHeight,
    uint64_t nParentMtp) {
    std::optional<ParentHistory> parent_frontier;
    if (nHeight != 0 && !hashPrevBlock.IsNull()) {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto it = g_v2_state_snapshots.find(hashPrevBlock);
        if (it != g_v2_state_snapshots.end()) {
            parent_frontier = ParentHistoryOf(it->second);
        } else {
            V2BlockStateSnapshot disk_state{};
            if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                parent_frontier = ParentHistoryOf(disk_state);
                CacheV2BlockStateLocked(lock, hashPrevBlock,
                                        std::move(disk_state));
            }
        }
    }
    return NextHistoryFrontierFromParent(hashPrevBlock, nHeight, nParentMtp,
                                         parent_frontier);
}

V2TemplateBaseState BuildV2TemplateBaseState(
    std::span<const CTransactionRef> non_coinbase_txs,
    const BlockHash &hashPrevBlock,
    uint64_t nHeight,
    uint64_t nParentMtp) {
    V2TemplateBaseState base{};
    base.mon_state = InitialV2MonetaryState();
    base.parent_hash = hashPrevBlock;
    base.height = nHeight;
    base.parent_mtp = nParentMtp;
    base.non_cb_tx_count = non_coinbase_txs.size();
    if (nHeight == 0) {
        return base;
    }
    {
        std::optional<ParentHistory> parent_frontier;
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        if (!hashPrevBlock.IsNull()) {
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                base.utxo_root = it->second.utxo_root;
                base.mon_state = it->second.mon_state;
                parent_frontier = ParentHistoryOf(it->second);
            } else {
                V2BlockStateSnapshot disk_state{};
                if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock,
                                                   disk_state)) {
                    base.utxo_root = disk_state.utxo_root;
                    base.mon_state = disk_state.mon_state;
                    parent_frontier = ParentHistoryOf(disk_state);
                    CacheV2BlockStateLocked(lock, hashPrevBlock,
                                            std::move(disk_state));
                }
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, nParentMtp, parent_frontier);
        if (!next_frontier) {
            base.parent_history_frontier_missing = true;
            return base;
        }
        base.history_frontier = *next_frontier;
    }

    std::unordered_set<lotus::v2::Outpoint, lotus::v2::OutpointHasher>
        block_spent;
    block_spent.reserve(non_coinbase_txs.size() * 2);
    std::vector<lotus::v2::Outpoint> ordered_spent;
    ordered_spent.reserve(non_coinbase_txs.size() * 2);
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        block_created;
    block_created.reserve(non_coinbase_txs.size() * 2);
    std::vector<lotus::v2::Coin> ordered_created;
    ordered_created.reserve(non_coinbase_txs.size() * 2);

    // CTOR may place a child before its parent, so the fee and cost lookups
    // see every output of the block from the start.
    for (const auto &ptx : non_coinbase_txs) {
        lotus::v2::Hash id{};
        std::memcpy(id.data(), ptx->GetId().begin(), 32);
        for (size_t j = 0; j < ptx->vout.size(); ++j) {
            if (ptx->vout[j].CreatesCoin()) {
                block_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
                                      ptx->vout[j].ToV2Output());
            }
        }
    }
    // A transaction's fee and cost come from the coins it spends: outputs of
    // this block, in any order, or coins of the parent's tree.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = block_created.find(op);
        if (created != block_created.end()) {
            return created->second;
        }
        if (auto found = lotus::v2::SmtFind(base.utxo_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };
    std::vector<uint64_t> linear_costs;
    linear_costs.reserve(non_coinbase_txs.size());
    // No rate is derived for a block with no transaction to price.
    const lotus::v2::RentRate rent =
        non_coinbase_txs.empty()
            ? lotus::v2::RentRate{}
            : lotus::v2::IndexedRentPerBlock(base.mon_state);
    for (const auto &ptx : non_coinbase_txs) {
        V2TransactionEffects effects =
            V2EffectsOf(*ptx, nHeight, nParentMtp, rent, find_spent);
        linear_costs.push_back(effects.linear_cost);
        for (const lotus::v2::Outpoint &op : effects.spent) {
            block_spent.insert(op);
            ordered_spent.push_back(op);
        }
        for (lotus::v2::Coin &coin : effects.created) {
            ordered_created.push_back(std::move(coin));
        }
    }
    base.non_cb_cost = lotus::v2::BlockEffectiveCost(
        0, linear_costs, lotus::v2::GetDefaultV2MonetaryProfile());

    // Erase the parent's coins the block spends, then insert the coins it
    // creates and does not itself spend. A coin created and spent inside the
    // block never enters the tree, whichever of the two comes first in CTOR.
    for (const auto &op : ordered_spent) {
        if (block_created.find(op) == block_created.end()) {
            base.erased_outpoints.push_back(op);
        }
    }
    for (auto &coin : ordered_created) {
        if (block_spent.find(coin.outpoint) == block_spent.end()) {
            base.inserted_coins.push_back(std::move(coin));
        }
    }
    if (base.erased_outpoints.size() + base.inserted_coins.size() >= 32) {
        lotus::v2::SmtBatchUpdateParallel(base.utxo_root, base.erased_outpoints,
                                          base.inserted_coins);
    } else {
        for (const auto &op : base.erased_outpoints) {
            SmtErase(base.utxo_root, op);
        }
        for (const auto &coin : base.inserted_coins) {
            SmtInsert(base.utxo_root, coin);
        }
    }
    return base;
}

namespace {
V2BlockStateSnapshot FinishV2BlockState(V2TemplateBaseState base,
                                        const CTransaction *coinbase_tx,
                                        uint32_t nBits) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), base.parent_hash,
                               {}, {}, 0};
    state.bits = nBits;
    if (base.height == 0) {
        return state;
    }
    if (base.parent_history_frontier_missing) {
        state.parent_history_frontier_missing = true;
        return state;
    }
    state.utxo_root = std::move(base.utxo_root);
    state.erased_outpoints = std::move(base.erased_outpoints);
    state.inserted_coins = std::move(base.inserted_coins);
    state.history_frontier = base.history_frontier;

    // The coinbase's coins. They are immature, so no transaction of the
    // block spends one.
    std::vector<uint64_t> coinbase_cost;
    if (coinbase_tx != nullptr) {
        for (lotus::v2::Coin &coin :
             V2CreatedCoins(*coinbase_tx, base.height, base.parent_mtp,
                            Amount::zero(),
                            lotus::v2::IndexedRentPerBlock(base.mon_state))) {
            SmtInsert(state.utxo_root, coin);
            state.inserted_coins.push_back(std::move(coin));
        }
        coinbase_cost.push_back(LinearCostOrStandIn(*coinbase_tx));
    }

    // A launch profile charges nothing for the header or block framing: the
    // block's cost is the sum of its transactions' costs. The development
    // profile keeps its stand-in envelope. The cost is a sum, so adding the
    // coinbase's to the others' is the cost of the whole block.
    const lotus::v2::MonetaryInteger block_cost = lotus::v2::BlockEffectiveCost(
        EnvelopeCost(base.non_cb_tx_count + coinbase_cost.size()) +
            base.non_cb_cost,
        coinbase_cost, lotus::v2::GetDefaultV2MonetaryProfile());
    state.mon_state =
        AdvanceV2MonetaryStateForBlock(base.mon_state, nBits, block_cost);
    // The frontier came from AppendHeaderToFrontier, which returns none
    // that has no root.
    state.mon_state.history_root =
        lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(),
                                     state.history_frontier)
            .value();
    state.circulating_supply = lotus::v2::SmtTotal(state.utxo_root);
    return state;
}
} // namespace

uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state,
    const CTransaction &coinbase_tx,
    uint32_t nBits) {
    // A template's frontier covers exactly the ancestors of its height.
    if (base_state.height != 0 &&
        base_state.history_frontier.count != base_state.height) {
        return uint256{};
    }
    const V2BlockStateSnapshot state =
        FinishV2BlockState(base_state, &coinbase_tx, nBits);
    if (state.parent_history_frontier_missing) {
        return uint256{};
    }
    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), base_state.height, SmtRoot(state.utxo_root),
        state.mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    return out;
}

V2TemplateBaseState
V2TemplateBaseStateOfOverlay(const lotus::v2::MempoolOverlayLayer &overlay) {
    V2TemplateBaseState base{};
    uint256 parent_raw;
    std::memcpy(parent_raw.begin(), overlay.GetParentBlockId().data(), 32);
    base.parent_hash = BlockHash{parent_raw};
    base.height = overlay.GetHeight();
    base.parent_mtp = overlay.GetParentMtp();
    base.mon_state = overlay.GetBaseMonetaryState();
    base.non_cb_tx_count = overlay.GetTxCount();
    if (base.height == 0) {
        return base;
    }
    const auto frontier =
        GetV2NextBlockHistoryFrontier(base.parent_hash, base.height,
                                      base.parent_mtp);
    if (!frontier) {
        base.parent_history_frontier_missing = true;
        return base;
    }
    base.history_frontier = *frontier;
    base.utxo_root = overlay.GetUtxoRoot();
    base.non_cb_cost =
        lotus::v2::MonetaryInteger(overlay.GetSumNonCbEffectiveCost());
    base.erased_outpoints = overlay.GetNetErasedOutpoints();
    base.inserted_coins = overlay.GetNetInsertedCoins();
    return base;
}

uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay, uint32_t nBits) {
    return ComputeV2StateRootFromTemplate(V2TemplateBaseStateOfOverlay(overlay),
                                          coinbase_tx, nBits);
}

namespace {
V2PreparedBlockState MakePrepared(V2BlockStateSnapshot state,
                                  uint64_t nHeight) {
    uint256 root;
    if (!state.parent_history_frontier_missing) {
        const lotus::v2::Hash sroot = lotus::v2::StateRoot(
            GetActiveV2ChainId(), nHeight, SmtRoot(state.utxo_root),
            state.mon_state);
        std::memcpy(root.begin(), sroot.data(), 32);
    }
    return V2PreparedBlockState(
        std::make_shared<V2BlockStateSnapshot>(std::move(state)), root);
}
} // namespace

V2PreparedBlockState PrepareV2BlockState(const CBlock &block,
                                         const BlockHash &hashPrevBlock,
                                         uint64_t nHeight,
                                         uint64_t nParentMtp) {
    return MakePrepared(
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp),
        nHeight);
}

V2PreparedBlockState PrepareV2BlockState(V2TemplateBaseState base,
                                         const CTransaction &coinbase_tx,
                                         uint32_t nBits) {
    const uint64_t height = base.height;
    return MakePrepared(FinishV2BlockState(std::move(base), &coinbase_tx, nBits),
                        height);
}

void V2PreparedBlockState::Commit(const BlockHash &blockHash) {
    auto state = std::static_pointer_cast<V2BlockStateSnapshot>(m_state);
    if (!state || state->parent_history_frontier_missing) {
        throw V2StateCacheError("Parent header history frontier is unavailable");
    }
    m_state.reset();
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = state->circulating_supply;
    if (!CacheV2BlockStateLocked(lock, blockHash, std::move(*state)))
        throw V2StateCacheError("Unable to persist evicted V2 state");
    g_latest_v2_circulating_supply = supply;
}

lotus::v2::RentRate V2RentRateAfter(const BlockHash &parentHash,
                                    uint64_t nParentHeight) {
    lotus::v2::MonetaryState parent{};
    if (!GetV2CommittedMonetaryState(parentHash, nParentHeight, parent)) {
        throw std::runtime_error(
            "monetary state to price coin lifespan is unavailable");
    }
    try {
        return lotus::v2::IndexedRentPerBlock(parent);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
}

uint64_t V2DustLimitAfter(const BlockHash &parentHash,
                          uint64_t nParentHeight) {
    const lotus::v2::MonetaryProfile &profile = NodeV2MonetaryProfile();
    if (!lotus::v2::UsesSubsidyIndex(profile)) {
        return profile.dust_limit;
    }
    // Asked for every transaction that enters the mempool: remember the
    // last few parents.
    static std::mutex cache_mutex;
    static std::map<BlockHash, uint64_t> cache;
    static const lotus::v2::MonetaryProfile *cache_profile = nullptr;
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        if (cache_profile != &profile) {
            cache.clear();
            cache_profile = &profile;
        }
        if (const auto found = cache.find(parentHash); found != cache.end()) {
            return found->second;
        }
    }
    lotus::v2::MonetaryState parent{};
    if (!GetV2CommittedMonetaryState(parentHash, nParentHeight, parent)) {
        throw std::runtime_error(
            "monetary state to derive the dust limit is unavailable");
    }
    uint64_t limit;
    try {
        limit = lotus::v2::IndexedDustLimit(profile, parent);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
    std::lock_guard<std::mutex> lock(cache_mutex);
    if (cache.size() >= 64) {
        cache.clear();
    }
    cache.emplace(parentHash, limit);
    return limit;
}

bool GetV2CommittedMonetaryState(const BlockHash &blockHash, uint64_t nHeight,
                                 lotus::v2::MonetaryState &monetary_out) {
    if (nHeight == 0) {
        monetary_out = InitialV2MonetaryState();
        return true;
    }
    std::shared_ptr<const lotus::v2::SmtNode> unused_root;
    return GetV2BlockStateSnapshot(blockHash, unused_root, monetary_out);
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
    uint32_t nBits,
    bool is_tip) {
    V2BlockStateSnapshot snap{{}, monetary_state, BlockHash{}, {}, {}};
    snap.history_frontier = history_frontier;
    snap.bits = nBits;
    const auto history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), snap.history_frontier);
    if (!history_root) {
        return false;
    }
    snap.mon_state.history_root = *history_root;
    snap.inserted_coins.reserve(coins.size());
    if (coins.size() >= 32) {
        std::vector<lotus::v2::Outpoint> empty_erased;
        SmtBatchUpdateParallel(snap.utxo_root, empty_erased, coins);
        snap.inserted_coins = coins;
    } else {
        for (const auto &coin : coins) {
            SmtInsert(snap.utxo_root, coin);
            snap.inserted_coins.push_back(coin);
        }
    }
    snap.circulating_supply =
        lotus::v2::SmtTotal(snap.utxo_root);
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

lotus::v2::MonetaryState AdvanceV2BlockMonetaryState(
    const CBlock &block,
    const lotus::v2::MonetaryState &parent_mon_state,
    const std::vector<uint64_t> &tx_linear_costs) {
    if (tx_linear_costs.size() != block.vtx.size()) {
        throw std::invalid_argument("one linear cost per transaction");
    }
    // A launch profile charges nothing for the header or block framing: the
    // block's cost is the sum of its transactions' costs. The development
    // profile keeps its stand-in envelope.
    const lotus::v2::MonetaryInteger block_cost = lotus::v2::BlockEffectiveCost(
        EnvelopeCost(block.vtx.size()), tx_linear_costs,
        lotus::v2::GetDefaultV2MonetaryProfile());
    return AdvanceV2MonetaryStateForBlock(parent_mon_state, block.nBits,
                                          block_cost);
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
                                      bool *coinbase_out,
                                      uint64_t *fee_per_output_out,
                                      uint64_t *expiration_height_out) {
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
    if (fee_per_output_out) {
        *fee_per_output_out = node->coin->fee_per_output;
    }
    if (expiration_height_out) {
        *expiration_height_out =
            lotus::v2::ComputeUtxoExpirationHeight(*node->coin);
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
