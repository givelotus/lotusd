// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_state_prune.h>

#include <chain.h>
#include <common/args.h>
#include <logging.h>
#include <node/v2_state_checkpoint.h>
#include <tinyformat.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <cstdio>
#include <string>

namespace {

fs::path HeightFile(const fs::path &dir) { return dir / "pruned_height"; }

int ReadPrunedHeight(const fs::path &dir) {
    FILE *file = fsbridge::fopen(HeightFile(dir), "rb");
    if (!file) return 0;
    char buf[32]{};
    const size_t got = std::fread(buf, 1, sizeof(buf) - 1, file);
    std::fclose(file);
    try {
        return std::max(0, std::stoi(std::string(buf, got)));
    } catch (...) {
        return 0;
    }
}

/** Written beside the old file, synced and renamed over it. */
bool WritePrunedHeight(const fs::path &dir, int height) {
    const auto tmp = dir / "pruned_height.tmp";
    FILE *file = fsbridge::fopen(tmp, "wb");
    if (!file) return false;
    const std::string text = std::to_string(height);
    bool ok = std::fwrite(text.data(), 1, text.size(), file) == text.size() && FileCommit(file);
    ok = (std::fclose(file) == 0) && ok;
    if (!ok || !RenameOver(tmp, HeightFile(dir))) {
        std::error_code ec;
        fs::remove(tmp, ec);
        return false;
    }
    DirectoryCommit(dir);
    return true;
}

} // namespace

V2StatePruner::~V2StatePruner() {
    std::unique_lock<std::mutex> lock(m_mutex);
    JoinLocked(lock);
}

void V2StatePruner::JoinLocked(std::unique_lock<std::mutex> &lock) {
    m_idle.wait(lock, [this] { return !m_removing; });
    if (m_worker.joinable()) {
        std::thread worker = std::move(m_worker);
        lock.unlock();
        worker.join();
        lock.lock();
    }
}

void V2StatePruner::Open(const fs::path &dir, bool reindex) {
    std::unique_lock<std::mutex> lock(m_mutex);
    JoinLocked(lock);
    m_dir = dir;
    m_removed = 0;
    if (!dir.empty() && reindex) {
        std::error_code ec;
        fs::remove(HeightFile(dir), ec);
    }
    m_pruned_height = dir.empty() ? 0 : ReadPrunedHeight(dir);
    m_sweep = m_pruned_height > 0;
    m_kept_through = -1;
    if (this == &GetV2StatePruner() && gArgs.IsArgSet("-v2statepruneblocks")) {
        m_policy.unfinalized_depth = std::max<int>(1, gArgs.GetIntArg("-v2statepruneblocks", 1));
        m_policy.finalized_margin = std::min(m_policy.finalized_margin, m_policy.unfinalized_depth);
    }
}

int V2StatePruner::PrunedHeight() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pruned_height;
}

std::optional<std::string> V2StatePruner::RefuseReorg(int fork_height) const {
    const int pruned = PrunedHeight();
    if (fork_height >= pruned) return std::nullopt;
    return strprintf("The V2 state below height %d was pruned, so the node cannot "
                     "reorganize to a chain that forks at height %d. Restart with "
                     "-reindex to follow that chain.",
                     pruned, fork_height);
}

std::optional<std::string> V2StatePruner::RefuseUnwind(const CBlockIndex &block,
                                                      const node::BlockMap &index) const {
    if (auto refusal = RefuseReorg(block.nHeight - 1)) return refusal;
    const int pruned = PrunedHeight();
    const CBlockIndex *remaining = block.pprev;
    if (!remaining || pruned <= 0) return std::nullopt;
    for (const auto &[hash, other] : index) {
        // The blocks best-chain selection could pick once `block` is gone.
        if (!other.IsValid(BlockValidity::TRANSACTIONS) || !other.HaveNumChainTxs() ||
            other.nStatus.isInvalid() || other.nStatus.isOnParkedChain() ||
            other.nChainWork < remaining->nChainWork) {
            continue;
        }
        if (other.GetAncestor(block.nHeight) == &block) continue;
        const CBlockIndex *fork = LastCommonAncestor(&other, remaining);
        if (!fork) continue;
        if (auto refusal = RefuseReorg(fork->nHeight)) return refusal;
    }
    return std::nullopt;
}

void V2StatePruner::WaitForIdle() {
    std::unique_lock<std::mutex> lock(m_mutex);
    m_idle.wait(lock, [this] { return !m_removing; });
}

uint64_t V2StatePruner::FilesRemoved() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_removed;
}

int V2StatePruner::BaseCandidate(const CBlockIndex &tip, const CBlockIndex *finalized) const {
    int limit = tip.nHeight - m_policy.unfinalized_depth;
    if (finalized && finalized->nHeight <= tip.nHeight &&
        tip.GetAncestor(finalized->nHeight) == finalized) {
        limit = std::min(finalized->nHeight, tip.nHeight - m_policy.finalized_margin);
    }
    if (limit <= 0) return 0;
    const uint64_t interval =
        std::max<uint64_t>(1, m_policy.interval ? m_policy.interval : V2StateCheckpointInterval());
    return int((uint64_t(limit) / interval) * interval);
}

void V2StatePruner::AfterFlush(const CBlockIndex &tip, const CBlockIndex *finalized,
                               int keep_through, const node::BlockMap &index) {
    std::unique_lock<std::mutex> lock(m_mutex);
    if (m_dir.empty() || m_removing) return;
    // The files a fast-sync pivot kept below the base go once it is gone.
    if (keep_through < m_kept_through) m_sweep = true;
    m_kept_through = keep_through;
    // The newest checkpoint at or below the candidate height: a node that
    // flushes rarely may have skipped some interval heights, and the newest
    // may still be being written. Only a complete file can stand alone.
    const uint64_t interval =
        std::max<uint64_t>(1, m_policy.interval ? m_policy.interval : V2StateCheckpointInterval());
    int base = BaseCandidate(tip, finalized);
    while (base > m_pruned_height) {
        const CBlockIndex *at = tip.GetAncestor(base);
        if (at && InspectV2StateFile(m_dir, at->GetBlockHash()).complete) break;
        base -= int(interval);
    }
    const bool rising = base > m_pruned_height;
    if (!rising && !m_sweep) return;
    // After a restart, start from 0: a crash part way through a removal may
    // have left files below the recorded height.
    const int from = std::max(m_sweep ? 0 : m_pruned_height, keep_through + 1);
    const int below = rising ? base : m_pruned_height;

    std::vector<BlockHash> doomed;
    for (const auto &[hash, block] : index) {
        if (block.nHeight >= from && block.nHeight < below) doomed.push_back(hash);
    }
    // Record the height first: a crash part way leaves files below it,
    // which the first prune after a restart removes, but never a missing
    // file above it.
    if (rising) {
        if (m_before_record) m_before_record(base);
        if (!WritePrunedHeight(m_dir, base)) {
            LogWarning("Could not record the pruned V2 state height %d\n", base);
            return;
        }
        LogInfo("Pruning V2 state files below height %d (%u blocks)\n", base, doomed.size());
        m_pruned_height = base;
    }
    m_sweep = false;
    JoinLocked(lock);
    m_removing = true;
    m_worker = std::thread([this, dir = m_dir, doomed = std::move(doomed)] {
        uint64_t removed = 0;
        for (const auto &hash : doomed) {
            std::error_code ec;
            if (fs::remove(dir / fs::u8path(hash.GetHex() + ".bin"), ec)) ++removed;
        }
        std::lock_guard<std::mutex> guard(m_mutex);
        m_removed += removed;
        m_removing = false;
        m_idle.notify_all();
    });
}

V2StatePruner &GetV2StatePruner() {
    static V2StatePruner pruner;
    return pruner;
}
