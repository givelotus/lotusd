// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_state_checkpoint.h>

#include <chain.h>
#include <common/args.h>
#include <logging.h>
#include <lotus_v2/header.h>
#include <validation.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

// The marker that a state file holds one block's changes rather than a
// complete state (primitives/block.cpp writes and reads both forms).
constexpr uint64_t kDeltaMagic = 0xFFFFFFFFFFFFFFFEULL;

fs::path StateFile(const fs::path &dir, const BlockHash &hash) {
    return dir / fs::u8path(hash.GetHex() + ".bin");
}

uint64_t ReadLE(const uint8_t *p, unsigned bytes) {
    uint64_t v = 0;
    for (unsigned i = 0; i < bytes; ++i) v |= uint64_t(p[i]) << (8 * i);
    return v;
}

void PutLE(std::vector<uint8_t> &buf, uint64_t v, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) buf.push_back(uint8_t(v >> (8 * i)));
}

class Writer {
public:
    explicit Writer(FILE *file) : m_file{file} { m_buf.reserve(kChunk + 16 * 1024); }
    std::vector<uint8_t> &Buf() { return m_buf; }
    bool MaybeFlush() { return m_buf.size() < kChunk || Flush(); }
    bool Flush() {
        if (!m_buf.empty() && std::fwrite(m_buf.data(), 1, m_buf.size(), m_file) != m_buf.size())
            return false;
        m_written += m_buf.size();
        m_buf.clear();
        return true;
    }
    uint64_t Written() const { return m_written; }

private:
    static constexpr size_t kChunk = 1 << 20;
    FILE *m_file;
    std::vector<uint8_t> m_buf;
    uint64_t m_written{0};
};

bool WriteCoins(const lotus::v2::SmtNode *node, Writer &out, std::vector<uint8_t> &scratch,
                uint64_t &count) {
    if (!node) return true;
    if (node->IsLeaf()) {
        scratch.clear();
        if (!lotus::v2::EncodeCoin(*node->coin, scratch)) return false;
        PutLE(out.Buf(), scratch.size(), 4);
        out.Buf().insert(out.Buf().end(), scratch.begin(), scratch.end());
        ++count;
        return out.MaybeFlush();
    }
    return WriteCoins(node->child[0].get(), out, scratch, count) &&
           WriteCoins(node->child[1].get(), out, scratch, count);
}

} // namespace

V2StateFileInfo InspectV2StateFile(const fs::path &dir, const BlockHash &hash) {
    V2StateFileInfo info;
    const auto path = StateFile(dir, hash);
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec) return info;
    FILE *file = fsbridge::fopen(path, "rb");
    if (!file) return info;
    uint8_t head[56 + 8 + 32];
    const size_t got = std::fread(head, 1, sizeof(head), file);
    std::fclose(file);
    if (got < 64) return info;
    info.exists = true;
    info.bytes = size;
    if (ReadLE(head + 56, 8) != kDeltaMagic) {
        info.complete = true;
        return info;
    }
    if (got < sizeof(head)) return info;
    std::memcpy(info.parent.begin(), head + 64, 32);
    // A change file with no parent (an imported state) is complete too.
    info.complete = info.parent.IsNull();
    return info;
}

bool WriteV2StateCheckpoint(const fs::path &dir, const BlockHash &hash,
                            const std::shared_ptr<const lotus::v2::SmtNode> &root,
                            const lotus::v2::MonetaryState &monetary,
                            const lotus::v2::HeaderHistoryFrontier &frontier,
                            uint64_t &bytes_out, bool (*before_rename)()) {
    const auto final_path = StateFile(dir, hash);
    const auto tmp_path = dir / fs::u8path(hash.GetHex() + ".bin.checkpoint.tmp");
    FILE *file = fsbridge::fopen(tmp_path, "wb");
    if (!file) return false;
    Writer out{file};
    const auto mon = lotus::v2::EncodeMonetaryState(monetary);
    out.Buf().insert(out.Buf().end(), mon.begin(), mon.end());
    const uint64_t expected = root ? root->count : 0;
    PutLE(out.Buf(), expected, 8);
    std::vector<uint8_t> scratch;
    uint64_t count = 0;
    bool ok = WriteCoins(root.get(), out, scratch, count) && count == expected;
    if (ok) {
        const auto frontier_bytes = lotus::v2::EncodeHeaderHistoryFrontier(frontier);
        PutLE(out.Buf(), frontier_bytes.size(), 4);
        out.Buf().insert(out.Buf().end(), frontier_bytes.begin(), frontier_bytes.end());
        ok = out.Flush() && std::fflush(file) == 0 && FileCommit(file);
    }
    ok = (std::fclose(file) == 0) && ok;
    if (ok && before_rename && !before_rename()) return false;
    if (!ok || !RenameOver(tmp_path, final_path)) {
        std::error_code ec;
        fs::remove(tmp_path, ec);
        return false;
    }
    DirectoryCommit(dir);
    bytes_out = out.Written();
    return true;
}

V2StateCheckpointer::~V2StateCheckpointer() {
    ClearV2StateFileWrittenObserver(this);
    std::unique_lock<std::mutex> lock(m_mutex);
    JoinLocked(lock);
}

void V2StateCheckpointer::JoinLocked(std::unique_lock<std::mutex> &lock) {
    m_idle.wait(lock, [this] { return !m_writing; });
    if (m_worker.joinable()) {
        std::thread worker = std::move(m_worker);
        lock.unlock();
        worker.join();
        lock.lock();
    }
}

void V2StateCheckpointer::Open(const fs::path &dir) {
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        JoinLocked(lock);
        m_dir = dir;
        m_counted = false;
        m_since = {};
        m_written = 0;
        m_inspected = 0;
        m_interval_height = 0;
        if (this == &GetV2StateCheckpointer()) m_policy.max_blocks = V2StateCheckpointInterval();
        std::error_code ec;
        for (fs::directory_iterator it(m_dir, ec), end; !m_dir.empty() && !ec && it != end;
             it.increment(ec)) {
            const auto name = fs::PathToString(it->path().filename());
            if (name.size() > 4 && name.compare(name.size() - 4, 4, ".tmp") == 0) {
                std::error_code remove_ec;
                fs::remove(it->path(), remove_ec);
            }
        }
    }
    if (dir.empty()) {
        ClearV2StateFileWrittenObserver(this);
    } else {
        SetV2StateFileWrittenObserver(this, [this](const BlockHash &hash, uint64_t bytes,
                                                   bool complete) {
            Written(hash, bytes, complete);
        });
    }
}

void V2StateCheckpointer::Written(const BlockHash &, uint64_t bytes, bool complete) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_counted) return;
    if (complete) {
        m_since = {};
        m_since.reached_complete = true;
        m_since.complete_bytes = bytes;
        return;
    }
    ++m_since.blocks;
    m_since.delta_bytes += bytes;
}

fs::path V2StateCheckpointer::Dir() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_dir;
}

uint64_t V2StateCheckpointer::Written() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_written;
}

uint64_t V2StateCheckpointer::FilesInspected() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_inspected;
}

void V2StateCheckpointer::WaitForIdle() {
    std::unique_lock<std::mutex> lock(m_mutex);
    m_idle.wait(lock, [this] { return !m_writing; });
}

V2StateCheckpointer::Walk V2StateCheckpointer::WalkLocked(const fs::path &dir,
                                                          const CBlockIndex &tip) const {
    Walk walk;
    // A chain written by this code has a complete file within max_blocks;
    // stop well past that on older or damaged directories.
    const uint64_t limit = std::max<uint64_t>(4 * m_policy.max_blocks, 64);
    for (const CBlockIndex *index = &tip; index && walk.blocks <= limit; index = index->pprev) {
        const auto info = InspectV2StateFile(dir, index->GetBlockHash());
        ++m_inspected;
        if (!info.exists) break;
        if (info.complete) {
            walk.reached_complete = true;
            walk.complete_bytes = info.bytes;
            break;
        }
        ++walk.blocks;
        walk.delta_bytes += info.bytes;
    }
    return walk;
}

V2StateCheckpointer::Walk V2StateCheckpointer::WalkToCheckpoint(const CBlockIndex &tip) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_dir.empty()) return {};
    return WalkLocked(m_dir, tip);
}

namespace {
/** What a loaded state is checked against: none for a non-V2 header. */
std::optional<std::pair<uint64_t, uint256>> HeaderOf(const CBlockIndex &index) {
    if (index.hashStateRoot.IsNull() || index.nHeaderVersion != lotus::v2::kHeaderVersion) {
        return std::nullopt;
    }
    return std::make_pair(uint64_t(index.nHeight), index.hashStateRoot);
}
} // namespace

bool V2StateCheckpointer::AfterFlush(const CBlockIndex &tip) {
    fs::path dir;
    const CBlockIndex *target = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_dir.empty() || !tip.pprev) return true;
        const uint64_t interval = std::max<uint64_t>(1, m_policy.max_blocks);
        const int interval_height = int((uint64_t(tip.nHeight) / interval) * interval);
        if (!m_counted) {
            // Once after Open: count the change files already on disk.
            m_since = WalkLocked(m_dir, tip);
            m_counted = true;
        }
        if (m_writing) return true;
        if (interval_height > m_interval_height && interval_height > 0) {
            const CBlockIndex *at = tip.GetAncestor(interval_height);
            // The tip's own file was just written as a change file.
            if (at != &tip) ++m_inspected;
            if (at && at != &tip && InspectV2StateFile(m_dir, at->GetBlockHash()).complete) {
                m_interval_height = interval_height;
            } else {
                target = at;
            }
        }
        if (!target && m_since.blocks > 0 &&
            m_since.delta_bytes >= std::max(m_policy.min_bytes, m_since.complete_bytes)) {
            target = &tip;
        }
        if (!target) return true;
        dir = m_dir;
    }
    // The tree is immutable and shared, so the write can read it while the
    // node goes on connecting blocks. The state lock is taken without ours.
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    lotus::v2::HeaderHistoryFrontier frontier;
    const bool cached =
        GetCachedV2BlockStateSnapshot(target->GetBlockHash(), root, monetary, &frontier);
    if (!cached && target == &tip) return false;
    std::unique_lock<std::mutex> lock(m_mutex);
    if (m_writing || m_dir != dir) return true;
    StartLocked(lock, dir, target->GetBlockHash(), target->nHeight, HeaderOf(*target),
                target == &tip, cached, std::move(root), monetary, std::move(frontier));
    return true;
}

bool V2StateCheckpointer::WriteInBackground(const fs::path &dir, const BlockHash &hash,
                                            int height,
                                            std::shared_ptr<const lotus::v2::SmtNode> root,
                                            const lotus::v2::MonetaryState &monetary,
                                            const lotus::v2::HeaderHistoryFrontier &frontier) {
    if (dir.empty()) return false;
    std::unique_lock<std::mutex> lock(m_mutex);
    StartLocked(lock, dir, hash, height, std::nullopt, /*at_tip=*/false, /*cached=*/true,
                std::move(root), monetary, frontier);
    return true;
}

void V2StateCheckpointer::StartLocked(std::unique_lock<std::mutex> &lock, const fs::path &dir,
                                      const BlockHash &target_hash, int target_height,
                                      std::optional<std::pair<uint64_t, uint256>> target_header,
                                      bool at_tip, bool cached,
                                      std::shared_ptr<const lotus::v2::SmtNode> root,
                                      lotus::v2::MonetaryState monetary,
                                      lotus::v2::HeaderHistoryFrontier frontier) {
    JoinLocked(lock);
    m_writing = true;
    m_writing_covers = m_since;
    m_worker = std::thread([this, dir, hash = target_hash, height = target_height,
                            header = std::move(target_header), at_tip, cached,
                            root = std::move(root), monetary, frontier = std::move(frontier),
                            before_write = m_before_write,
                            before_rename = m_before_rename]() mutable {
        if (before_write) before_write();
        uint64_t bytes = 0;
        // An evicted interval state is rebuilt here, off the caller's
        // thread, with no lock of ours held. It is checked against the
        // header fields taken under cs_main by AfterFlush, so this thread
        // never waits for cs_main: Open and the destructor wait for it, and
        // Open runs under cs_main.
        const bool ok =
            (cached || LoadV2BlockStateUncached(hash, header, root, monetary, frontier)) &&
            WriteV2StateCheckpoint(dir, hash, root, monetary, frontier, bytes, before_rename);
        if (ok) {
            LogInfo("Wrote V2 state checkpoint at height %d (%u coins, %u bytes)\n", height,
                    root ? root->count : 0, bytes);
        } else {
            LogWarning("Could not write V2 state checkpoint at height %d\n", height);
        }
        std::lock_guard<std::mutex> guard(m_mutex);
        if (ok && m_dir == dir) {
            ++m_written;
            if (height % int(std::max<uint64_t>(1, m_policy.max_blocks)) == 0) {
                m_interval_height = std::max(m_interval_height, height);
            }
            if (at_tip) {
                // Change files written meanwhile stay counted.
                m_since.blocks -= std::min(m_since.blocks, m_writing_covers.blocks);
                m_since.delta_bytes -=
                    std::min(m_since.delta_bytes, m_writing_covers.delta_bytes);
                m_since.reached_complete = true;
                m_since.complete_bytes = bytes;
            } else {
                // The files above the checkpoint are counted again next time.
                m_counted = false;
            }
        }
        m_writing = false;
        m_idle.notify_all();
    });
}

uint64_t V2StateCheckpointInterval() {
    if (!gArgs.IsArgSet("-v2statecheckpointblocks")) return DEFAULT_V2_STATE_CHECKPOINT_BLOCKS;
    return uint64_t(std::max<int64_t>(1, gArgs.GetIntArg("-v2statecheckpointblocks", 1)));
}

int V2CheckpointHeightAtOrBelow(int height) {
    if (height <= 0) return 0;
    const uint64_t interval = V2StateCheckpointInterval();
    return int((uint64_t(height) / interval) * interval);
}

const CBlockIndex *V2FastSyncPivotFor(const CBlockIndex &target,
                                      const CBlockIndex *best_header) {
    if (best_header && best_header->nHeight >= target.nHeight &&
        best_header->nHeight - target.nHeight < V2_FAST_SYNC_RECENT_PIVOT_DEPTH &&
        best_header->GetAncestor(target.nHeight) == &target) {
        return &target;
    }
    const int height = V2CheckpointHeightAtOrBelow(target.nHeight);
    if (height <= 0) return nullptr;
    return target.GetAncestor(height);
}

V2StateCheckpointer &GetV2StateCheckpointer() {
    static V2StateCheckpointer checkpointer;
    return checkpointer;
}

void RegisterV2StateRootLookup(ChainstateManager &chainman) {
    SetV2StateRootLookup(
        &chainman,
        [&chainman](const BlockHash &hash) -> std::optional<std::pair<uint64_t, uint256>> {
            LOCK(cs_main);
            const CBlockIndex *index = chainman.m_blockman.LookupBlockIndex(hash);
            if (!index) return std::nullopt;
            return HeaderOf(*index);
        });
}

void UnregisterV2StateRootLookup(const ChainstateManager &chainman) {
    ClearV2StateRootLookup(&chainman);
}
