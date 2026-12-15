// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_UTXO_TREE_STORE_H
#define LOTUS_V2_UTXO_TREE_STORE_H

#include "tagged_hash.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

struct MDBX_env;
struct MDBX_txn;
struct MDBX_cursor;

namespace lotus::v2 {

// Persistent, content-addressed store for the nodes of ONE UTXO commitment
// tree, one MDBX environment in its own directory.
//
// The store knows nothing about the tree. A node is an opaque record keyed by
// its 32-byte hash; checking that a record hashes to its key is the caller's
// job. The store checks that every value it reads is the one it wrote (a
// check it keeps with each value) before handing any of it out; a value that
// is not is a UtxoTreeStoreError. The store holds exactly the nodes of the tree as of the last flush,
// and the hash of the block that tree belongs to. It also holds a small
// opaque state record for recent blocks, keyed by block hash.
//
// Flush. Everything changes in a flush, and only there: one MDBX write
// transaction that puts the nodes that entered the tree since the last flush,
// deletes the nodes that left it, writes block state records and names the
// block the tree now belongs to. The transaction is durable when Commit
// returns; when the process dies before that, the store is exactly as the
// previous flush left it. Node keys must be given in ascending order, so the
// B-tree is walked once from left to right.
//
// Readers of an older tree. A flush deletes nodes that trees handed out
// before it may still name. The store therefore keeps the view of the nodes
// as they were before the last flush that deleted any: ReadNode looks there
// when the current tree has no such node. A tree therefore stays readable
// for one more flush after the flush that replaced it; after the second, a
// node only it named is gone and ReadNode returns nothing.
//
// A reader that may keep a tree longer (an RPC answering from a published
// snapshot of the tip) takes a Hold. While the hold lives, the store also
// keeps the view of the nodes as they were when the hold was taken, and the
// one before it, through later flushes, but not for ever: once
// MAX_HELD_VIEWS more flushes that delete nodes have followed, it lets go of
// the view, and a reader still holding it finds its nodes gone
// (UtxoTreeStaleReadError at the tree cache), which fails that reader and
// nothing else. A slow reader cannot keep old pages from reuse for longer.
//
// Threading: any number of threads may read concurrently, also during a
// flush. One flush at a time.

// Any storage failure: an MDBX error, or a store whose contents break the
// layout above. "Not found" is never an exception; it is an empty optional.
//
// Deliberately not a std::runtime_error: code that answers a runtime_error as
// an ordinary failure (a state that is not held, a request that cannot be
// answered) and runs on must not catch this one. After it the node cannot
// trust its tree; whoever catches it stops the node (StopOnTreeStoreFailure
// in validation.h).
class UtxoTreeStoreError : public std::exception {
public:
    explicit UtxoTreeStoreError(std::string what) : m_what(std::move(what)) {}
    const char *what() const noexcept override { return m_what.c_str(); }

private:
    std::string m_what;
};

// A node is gone while a store has let go of a view that a reader still
// holds (UtxoTreeStore::Hold): most likely that reader's tree is older than
// the store keeps for it. Whoever answers a request from a held tree fails
// that request and runs on; for anyone else it is a store failure as any
// other, which this still is.
class UtxoTreeStaleReadError : public UtxoTreeStoreError {
public:
    using UtxoTreeStoreError::UtxoTreeStoreError;
};

struct UtxoTreeBlockState {
    uint64_t height{0};
    // Opaque to the store.
    std::vector<uint8_t> state;
};

class UtxoTreeStore {
public:
    // Opens the store in `dir`, creating the directory and an empty store
    // when there is none. The directory is the store's own. An existing store
    // must carry this chain id and this schema, with one exception: a store
    // of this chain with an OLDER schema is removed, with everything in the
    // directory, and an empty store takes its place (ReplacedSchema says
    // so); the caller derives its contents again. Anything else (another
    // chain, a newer schema, a record this version cannot read, damage)
    // throws an error naming the directory and leaves the store as it is.
    UtxoTreeStore(const std::filesystem::path &dir, const Hash &chain_id);
    ~UtxoTreeStore();

    UtxoTreeStore(const UtxoTreeStore &) = delete;
    UtxoTreeStore &operator=(const UtxoTreeStore &) = delete;

    // The record stored for `hash`: from the tree as of the last flush, else
    // from the tree as it was before the last flush that deleted nodes, else
    // from a view a hold keeps. Empty when none holds the node.
    std::optional<std::vector<uint8_t>> ReadNode(const Hash &hash) const;

    // Flushes that delete nodes after which a hold no longer keeps a view.
    static constexpr uint64_t MAX_HELD_VIEWS = 8;

    // Keeps readable, while the returned value or a copy of it lives, every
    // node of the trees the store holds now and held before its last flush
    // that deleted nodes, for up to MAX_HELD_VIEWS later flushes that
    // delete nodes. Any thread; the value may be released on any thread, also
    // after the store is closed.
    std::shared_ptr<const void> Hold() const;

    // True if the view kept by a value returned from Hold() has been let go of
    // by a later flush.
    static bool IsHoldDropped(const std::shared_ptr<const void> &hold) noexcept;

    // True while any value of Hold() names a view the store has let go of.
    bool DroppedHeldView() const;

    // The block whose tree the store holds; empty for a new store.
    std::optional<Hash> FlushedBlock() const;

    std::optional<UtxoTreeBlockState> ReadBlockState(const Hash &block) const;

    // One flush. Nothing is stored unless Commit returns.
    class Flush {
    public:
        explicit Flush(UtxoTreeStore &store);
        ~Flush();
        Flush(const Flush &) = delete;
        Flush &operator=(const Flush &) = delete;

        // A node that entered the tree, or one that left it. Across both
        // calls the hashes must be strictly ascending; anything else throws.
        // Deleting a node that is not stored throws: the caller's idea of
        // the stored tree and the store disagree.
        void PutNode(const Hash &hash, std::span<const uint8_t> record);
        void DeleteNode(const Hash &hash);

        void PutBlockState(const Hash &block, uint64_t height,
                           std::span<const uint8_t> state);
        // Deletes the state records of blocks below `below_height`.
        void PruneBlockStates(uint64_t below_height);

        // Names `block` as the block the stored tree belongs to and makes
        // the whole flush durable. `block` must have a state record.
        void Commit(const Hash &block);

        uint64_t NodesPut() const { return m_puts; }
        uint64_t NodesDeleted() const { return m_deletes; }
        // Key and record bytes handed to PutNode.
        uint64_t BytesPut() const { return m_bytes; }

    private:
        void NextNodeKey(const Hash &hash);

        UtxoTreeStore &m_store;
        std::unique_lock<std::mutex> m_lock;
        MDBX_txn *m_txn{nullptr};
        MDBX_cursor *m_nodes{nullptr};
        std::optional<Hash> m_last_key;
        uint64_t m_puts{0};
        uint64_t m_deletes{0};
        uint64_t m_bytes{0};
    };

    uint64_t NodeCount() const;
    uint64_t BlockStateCount() const;

    // The schema of the older store this one replaced when it was opened;
    // empty when it opened the store it found, or found none.
    std::optional<uint32_t> ReplacedSchema() const { return m_replaced_schema; }

    // True when Open() ran the structural check because the previous session
    // did not close cleanly (non-empty mdbx.lck). Clean opens skip the check.
    bool CheckedOnOpen() const { return m_checked_on_open; }

    // Calls `fn` for every stored node in hash order. The record is only
    // valid during the call. For tests and consistency checks: it reads the
    // whole store.
    void ForEachNode(const std::function<void(const Hash &hash,
                                              std::span<const uint8_t> record)>
                         &fn) const;

private:
    class ReadTxn;

    void Open(const std::filesystem::path &dir, const Hash &chain_id);
    void Close() noexcept;
    MDBX_txn *AcquireReadTxn() const;
    void ReleaseReadTxn(MDBX_txn *txn) const noexcept;

    MDBX_env *m_env{nullptr};
    // Table handles, fixed after Open.
    uint32_t m_nodes{0};
    uint32_t m_block_states{0};
    uint32_t m_meta{0};
    std::optional<uint32_t> m_replaced_schema;
    bool m_checked_on_open{false};

    // One flush at a time.
    std::mutex m_flush_mutex;

    // Idle read transactions: reset when released, renewed when reused.
    mutable std::mutex m_read_txn_mutex;
    mutable std::vector<MDBX_txn *> m_read_txn_pool;

    // The nodes as they were at the end of each generation, the time
    // between two flushes that delete nodes, for as long as anyone keeps
    // them. The store keeps the generation now and the one before it, whose
    // view is the one ReadNode always has; holds keep others.
    struct Views;
    struct Generation;
    struct HeldView;
    const std::shared_ptr<Views> m_views;
    // Guarded by m_views->mutex.
    std::shared_ptr<Generation> m_generation;
    std::shared_ptr<Generation> m_previous;
};

} // namespace lotus::v2

#endif // LOTUS_V2_UTXO_TREE_STORE_H
