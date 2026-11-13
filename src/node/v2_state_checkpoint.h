// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_STATE_CHECKPOINT_H
#define BITCOIN_NODE_V2_STATE_CHECKPOINT_H

#include <lotus_v2/header_history.h>
#include <lotus_v2/mempool_overlay.h>
#include <primitives/blockhash.h>
#include <util/fs.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

class CBlockIndex;

/**
 * Checkpoints of the node's V2 state files.
 *
 * Each block's state file <hash>.bin normally holds only that block's
 * changes and names its parent, so loading a state replays every change
 * back to a complete file. A checkpoint rewrites one block's file as a
 * complete state (all coins, the monetary record and the header-history
 * frontier), which the loader already stops at. Taking one whenever the
 * changes written since the last checkpoint reach the size of a complete
 * state bounds a restart at roughly two complete loads, however long the
 * chain.
 */

/** What a state file's header says. */
struct V2StateFileInfo {
    bool exists{false};
    /** A complete state: no earlier file is needed to load it. */
    bool complete{false};
    /** The parent's state file, for a file holding one block's changes. */
    BlockHash parent{};
    uint64_t bytes{0};
};

V2StateFileInfo InspectV2StateFile(const fs::path &dir, const BlockHash &hash);

/**
 * Write the complete state as `hash`'s state file, with the block's
 * `pending` coinbase coins, which its tree doesn't hold. The file is written
 * beside the old one, flushed to disk, then renamed over it, and the
 * directory is synced, so a crash leaves either the old file or the new
 * one. `before_rename` (tests only) is called after the flush; returning
 * false abandons the write there, as a crash would.
 */
bool WriteV2StateCheckpoint(const fs::path &dir, const BlockHash &hash,
                            const std::shared_ptr<const lotus::v2::SmtNode> &root,
                            const lotus::v2::MonetaryState &monetary,
                            const lotus::v2::HeaderHistoryFrontier &frontier,
                            const std::vector<lotus::v2::Coin> &pending,
                            uint64_t &bytes_out,
                            bool (*before_rename)() = nullptr);

struct V2CheckpointPolicy {
    /** Take a checkpoint at least this often, in blocks. */
    uint64_t max_blocks{2016};
    /**
     * Otherwise, once the changes written since the last checkpoint reach
     * the larger of this and the last checkpoint's size.
     */
    uint64_t min_bytes{64ull << 20};
};

class V2StateCheckpointer {
public:
    explicit V2StateCheckpointer(V2CheckpointPolicy policy = {}) : m_policy{policy} {}

    /**
     * Use `dir` (empty: no persistence). Removes files a crash left half
     * written, and forgets what it knew about another directory.
     */
    void Open(const fs::path &dir);

    /**
     * Called after the V2 state cache was flushed, with the active tip.
     * Takes a checkpoint of the tip when the policy says so. Returns false
     * only when a checkpoint was due and could not be written; the state
     * files are then unchanged.
     */
    bool AfterFlush(const CBlockIndex &tip);

    /**
     * The block files a load of `tip` would read: the number of change
     * files before the nearest complete file, and whether one was found.
     */
    struct Walk {
        uint64_t blocks{0};
        uint64_t delta_bytes{0};
        bool reached_complete{false};
        uint64_t complete_bytes{0};
    };
    Walk WalkToCheckpoint(const CBlockIndex &tip) const;

    /** Tests only: called before a checkpoint's rename (see above). */
    bool (*m_before_rename)(){nullptr};

private:
    mutable std::mutex m_mutex;
    V2CheckpointPolicy m_policy;
    fs::path m_dir;
};

/** The node's checkpointer. */
V2StateCheckpointer &GetV2StateCheckpointer();

/**
 * Record `index`'s header, so that a state loaded from files for its block
 * is checked against the state root it commits to
 * (primitives/v2_header_roots.h). Headers with a null state root (allowed
 * on regtest) or of an earlier version are not recorded, and their states
 * are not checked. Called by the block index for each header it accepts or
 * loads.
 */
void RecordV2HeaderRootOf(const CBlockIndex &index);

#endif // BITCOIN_NODE_V2_STATE_CHECKPOINT_H
