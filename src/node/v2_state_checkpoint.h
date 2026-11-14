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
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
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

/** Blocks between checkpoint heights on the network. */
static constexpr uint64_t DEFAULT_V2_STATE_CHECKPOINT_BLOCKS{2016};

/**
 * The checkpoint interval in use: the network default, or
 * -v2statecheckpointblocks (testing only). Every node takes a checkpoint at
 * each multiple of it, so peers know which states others keep.
 */
uint64_t V2StateCheckpointInterval();

/** The newest checkpoint height at or below `height` (0: none). */
int V2CheckpointHeightAtOrBelow(int height);

/**
 * The pivot a fast-sync client asks for to follow `target`'s chain: the
 * block at the newest checkpoint height at or below `best_header`, when
 * `target` is on its chain (otherwise at or below `target`). That is the
 * state honest servers at that tip serve whatever their cache holds (they
 * serve the newest checkpoint at or below their tip); the client peels back
 * from it. Null when no checkpoint height is at or below that block.
 */
const CBlockIndex *V2FastSyncPivotFor(const CBlockIndex &target, const CBlockIndex *best_header);

struct V2CheckpointPolicy {
    /**
     * Take a checkpoint of the block at each multiple of this height, so
     * that every node holds the same checkpoints and can serve them.
     */
    uint64_t max_blocks{DEFAULT_V2_STATE_CHECKPOINT_BLOCKS};
    /**
     * Also checkpoint the tip, for this node's own restarts only, once the
     * changes written since the last checkpoint reach the larger of this and
     * the last checkpoint's size.
     */
    uint64_t min_bytes{64ull << 20};
};

class V2StateCheckpointer {
public:
    explicit V2StateCheckpointer(V2CheckpointPolicy policy = {}) : m_policy{policy} {}
    /** Waits for a checkpoint being written. */
    ~V2StateCheckpointer();

    /**
     * Use `dir` (empty: no persistence). Waits for a checkpoint being
     * written, removes files a crash left half written, forgets what it
     * knew about another directory, and from then on counts the state files
     * the node writes. The node's checkpointer also takes its block interval
     * from -v2statecheckpointblocks (testing only) here.
     */
    void Open(const fs::path &dir);
    fs::path Dir() const;

    /**
     * Called with the active tip after the V2 state cache was flushed, under
     * cs_main. The change files written since the last checkpoint are
     * counted as they are written, so this reads no file, except once after
     * Open (and after a checkpoint below the tip) to count those on disk.
     * A checkpoint is due for the block at the newest multiple of the
     * interval at or below the tip, once per multiple, or for the tip when
     * the changes grow large. It takes a reference to the block's cached
     * state (an immutable tree, the monetary record and the header-history
     * frontier) and writes it on a background thread, so its cost does not
     * depend on the size of the state. An interval block whose state was
     * evicted from the cache is loaded from its files on that thread. At
     * most one checkpoint is written at a time. Returns false only when the
     * tip was due and its state was not cached.
     */
    bool AfterFlush(const CBlockIndex &tip);

    /**
     * Write `root` as `hash`'s complete state file in `dir` on the
     * background thread, after any checkpoint being written: queued behind
     * it, never waited for (the peel calls this under cs_main), with the
     * block's `pending` coinbase coins. For a state that is not on the
     * active chain's change-file path, such as a fast-sync peel's parent
     * at a checkpoint height: its change file must
     * already be on disk, as the checkpoint only replaces it (atomically).
     * False without a directory.
     */
    bool WriteInBackground(const fs::path &dir, const BlockHash &hash, int height,
                           std::shared_ptr<const lotus::v2::SmtNode> root,
                           const lotus::v2::MonetaryState &monetary,
                           const lotus::v2::HeaderHistoryFrontier &frontier,
                           std::vector<lotus::v2::Coin> pending);

    /** Wait until no checkpoint is being written. */
    void WaitForIdle();

    /**
     * The block files a load of `tip` would read: the number of change
     * files before the nearest complete file, and whether one was found.
     * Reads the files' headers.
     */
    struct Walk {
        uint64_t blocks{0};
        uint64_t delta_bytes{0};
        bool reached_complete{false};
        uint64_t complete_bytes{0};
    };
    Walk WalkToCheckpoint(const CBlockIndex &tip) const;

    /** Checkpoints written since Open. */
    uint64_t Written() const;
    /** State-file headers read since Open. */
    uint64_t FilesInspected() const;

    /** Tests only: called before a checkpoint's rename (see above). */
    bool (*m_before_rename)(){nullptr};
    /** Tests only: called on the writing thread before it writes. */
    std::function<void()> m_before_write;

private:
    Walk WalkLocked(const fs::path &dir, const CBlockIndex &tip) const;
    void JoinLocked(std::unique_lock<std::mutex> &lock);
    struct Job {
        fs::path dir;
        BlockHash hash;
        int height{0};
        std::optional<std::pair<uint64_t, uint256>> header;
        bool at_tip{false};
        bool cached{false};
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary{};
        lotus::v2::HeaderHistoryFrontier frontier{};
        std::vector<lotus::v2::Coin> pending;
        // The test hooks as they were when the job was started or queued.
        std::function<void()> before_write;
        bool (*before_rename)(){nullptr};
    };
    /**
     * Start writing a checkpoint, or queue it behind the one being written:
     * callers may hold cs_main, and a write at 3 million coins takes about
     * 1.4 s, so they never wait for one.
     */
    void StartLocked(std::unique_lock<std::mutex> &lock, Job job);
    /** Write one checkpoint (on the writing thread, no lock held). */
    static bool WriteJob(Job &job, uint64_t &bytes);
    void Written(const BlockHash &hash, uint64_t bytes, bool complete);

    mutable std::mutex m_mutex;
    std::condition_variable m_idle;
    V2CheckpointPolicy m_policy;
    fs::path m_dir;
    /** Whether m_since holds the files on disk (counted after Open). */
    bool m_counted{false};
    /** Change files written since the newest complete file. */
    Walk m_since;
    /** The newest interval height known to have its checkpoint on disk. */
    int m_interval_height{0};
    /** A write is under way or queued. */
    bool m_writing{false};
    /** Queued behind the write under way (WriteInBackground). */
    std::deque<Job> m_queue;
    /** What the checkpoint being written replaces. */
    Walk m_writing_covers;
    uint64_t m_written{0};
    mutable uint64_t m_inspected{0};
    std::thread m_worker;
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
