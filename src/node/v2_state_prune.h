// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_STATE_PRUNE_H
#define BITCOIN_NODE_V2_STATE_PRUNE_H

#include <node/blockstorage.h>
#include <primitives/blockhash.h>
#include <util/fs.h>

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

class CBlockIndex;

/**
 * Removal of V2 state files no reorganization can need.
 *
 * Each block's state file holds that block's changes on top of its parent,
 * back to the nearest complete file (a checkpoint), so files below a
 * checkpoint on the active chain are needed only to load a state below it.
 * Once a checkpoint is deep enough that the node will not reorganize below
 * it, it becomes the base: the files of every block below its height, on
 * the active chain or a stale branch, are removed.
 *
 * The base is the newest checkpoint height (a multiple of the checkpoint
 * interval) at or below min(finalized height, tip - finalized_margin), or
 * at or below tip - unfinalized_depth when no block on the active chain is
 * finalized, and its file must be complete. While a fast-sync pivot is
 * installed, the files at and below its height are kept: its reverse peel
 * still loads those states. A reorganization to a fork below the base is
 * refused: it needs -reindex.
 */
struct V2PrunePolicy {
    /** Blocks the base stays below the tip when a block is finalized. */
    int finalized_margin{288};
    /** Blocks the base stays below the tip when none is. */
    int unfinalized_depth{2016};
    /** Checkpoint interval; 0: the node's (V2StateCheckpointInterval). */
    uint64_t interval{0};
};

class V2StatePruner {
public:
    explicit V2StatePruner(V2PrunePolicy policy = {}) : m_policy{policy} {}
    /** Waits for files being removed. */
    ~V2StatePruner();

    /**
     * Use `dir` (empty: no persistence). Waits for files being removed,
     * then reads the height below which `dir`'s files were pruned, or with
     * `reindex` forgets it: a reindex connects every block again and so
     * writes their state files again. The node's pruner also takes its
     * depth from -v2statepruneblocks (testing only) here.
     */
    void Open(const fs::path &dir, bool reindex = false);

    /**
     * Called under cs_main after the V2 states and then the coins were
     * flushed, with the coins database's best block as `tip`: the block a
     * restart resumes from, so no file its state needs is removed. When
     * the base has risen, records the new height on disk and removes the
     * files of the blocks below it on a background thread. The
     * first call after Open also removes, in the same way, any files left
     * below the recorded height by a crash part way through a removal.
     * `finalized` is the finalized block (or null). `keep_through` is the
     * height of an installed fast-sync pivot, whose files at and below it
     * are kept, or -1; the first call after the pivot is gone removes the
     * files it kept below the base.
     */
    void AfterFlush(const CBlockIndex &tip, const CBlockIndex *finalized, int keep_through,
                    const node::BlockMap &index);

    /** The files of blocks below this height may be gone (0: none). */
    int PrunedHeight() const;

    /**
     * Why a reorganization to a chain forking at `fork_height` cannot be
     * made, or nothing if it can.
     */
    std::optional<std::string> RefuseReorg(int fork_height) const;

    /**
     * Why `block`, on the active chain, cannot be invalidated or parked, or
     * nothing if it can: its parent's state was pruned, or a stored chain
     * the node would then switch to (more work than the parent, not built
     * on `block`) forks below the pruned height. Refusing up front keeps
     * the RPC from leaving the node to stop with a fatal error.
     */
    std::optional<std::string> RefuseUnwind(const CBlockIndex &block,
                                            const node::BlockMap &index) const;

    /** Wait until no files are being removed. */
    void WaitForIdle();
    /** State files removed since Open. */
    uint64_t FilesRemoved() const;

    /** Tests only: called before a new pruned height is recorded. */
    std::function<void(int base)> m_before_record;

private:
    int BaseCandidate(const CBlockIndex &tip, const CBlockIndex *finalized) const;
    void JoinLocked(std::unique_lock<std::mutex> &lock);

    mutable std::mutex m_mutex;
    std::condition_variable m_idle;
    V2PrunePolicy m_policy;
    fs::path m_dir;
    int m_pruned_height{0};
    /** Files below m_pruned_height may remain from a crash (set by Open). */
    bool m_sweep{false};
    /** The last call's keep_through. */
    int m_kept_through{-1};
    bool m_removing{false};
    uint64_t m_removed{0};
    std::thread m_worker;
};

/** The node's pruner. */
V2StatePruner &GetV2StatePruner();

#endif // BITCOIN_NODE_V2_STATE_PRUNE_H
