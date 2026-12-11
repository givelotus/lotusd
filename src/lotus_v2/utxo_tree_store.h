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
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

struct MDBX_env;
struct MDBX_txn;

namespace lotus::v2 {

// Persistent, content-addressed, reference-counted store for the nodes of the
// UTXO commitment tree, one MDBX environment in its own directory.
//
// The store knows nothing about the tree. A node is an opaque record keyed by
// its 32-byte hash; checking that a record hashes to its key is the caller's
// job. What the store does own is which nodes are still needed.
//
// Versions. A version is the tree of one block, keyed by block hash. A
// version is committed either unlinked or attached to one retained version
// (its link), as a diff against it:
//   v_only    = nodes in the new version's tree and not in the link's,
//   link_only = nodes in the link's tree and not in the new version's.
// The link is usually the parent block's version; a reverse "peel" import
// attaches a block to its child instead. The store does not care which.
// Retained versions therefore form a forest whose edges are these diffs.
// degree(V) = number of edges at V = (1 if V has a link) + (number of
// versions whose link is V).
//
// Reference counts. For a node N, look at the retained versions whose tree
// contains N. refs(N) is the number of connected groups they form in the
// forest. Every operation keeps that true:
//   - Commit V attached to U: a node in v_only is in V and not in its only
//     neighbour, so V starts a new group for it: refs += 1 (the record is
//     inserted when the node is not stored yet). A node in both trees joins
//     U's group: nothing changes. An unlinked V starts a group for every one
//     of its nodes.
//   - Drop V with exactly one edge, to neighbour X: the nodes in V and not in
//     X lose a group (refs -= 1, node deleted at zero); nodes in both keep
//     their group through X. The diff recorded on the edge names exactly
//     those nodes: v_only when the edge is V's own link, link_only when the
//     edge is X's link to V.
// A node is stored exactly when some retained version contains it.
//
// A version with two or more edges cannot be dropped (removing it would split
// groups without the store knowing which nodes are on which side). A version
// with no edge is a group of its own for every node of its tree, but no diff
// names those nodes and the store cannot walk an opaque tree: it is dropped
// with DropUnlinkedVersion, where the caller names them. A version only ends
// up with no edge when it was committed unlinked or when all its neighbours
// were dropped. The last remaining version is never dropped.
//
// Threading: any number of threads may read concurrently, also during a
// write. Writers are serialised by an internal mutex. Each commit, drop or
// prune is one MDBX write transaction: it happens entirely or not at all.
// Commits are not durable until Sync() (or MDBX's own sync thresholds).

// Any storage failure: an MDBX error, or a store whose contents break the
// layout or the invariants above. Also thrown for a commit the store cannot
// honour (link not retained, zero block hash). "Not found" is never an
// exception; it is an empty optional or a false return.
class UtxoTreeStoreError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct UtxoTreeVersion {
    uint64_t height{0};
    // Empty when the version was committed unlinked, or when the version it
    // was attached to has since been dropped.
    std::optional<Hash> link;
    uint32_t degree{0};
    // Opaque to the store. The caller keeps the root summary and the rest of
    // the block state here.
    std::vector<uint8_t> state;
};

struct UtxoTreeVersionInfo {
    Hash block{};
    uint64_t height{0};
    std::optional<Hash> link;
    uint32_t degree{0};
};

struct UtxoTreeNodeRecord {
    Hash hash{};
    std::span<const uint8_t> record;
};

class UtxoTreeStore {
public:
    // Opens the store in `dir`, creating the directory and an empty store
    // when there is none. An existing store must carry this schema and this
    // chain id; anything else throws an error naming the directory.
    UtxoTreeStore(const std::filesystem::path &dir, const Hash &chain_id);
    ~UtxoTreeStore();

    UtxoTreeStore(const UtxoTreeStore &) = delete;
    UtxoTreeStore &operator=(const UtxoTreeStore &) = delete;

    // The record stored for `hash`, or empty when the node is not stored.
    std::optional<std::vector<uint8_t>> ReadNode(const Hash &hash) const;

    std::optional<UtxoTreeVersion> ReadVersion(const Hash &block) const;
    bool HasVersion(const Hash &block) const;

    // Records the version of `block`. Returns false and changes nothing when
    // the block already has a version (whatever the other arguments are), so
    // replaying a commit is harmless.
    //
    // With a link: the link must be a retained version, `v_only` and
    // `link_only` must be the exact diff described above, and `v_only` must
    // carry the record of each of its nodes. Without a link: `v_only` must be
    // every node of the tree and `link_only` must be empty.
    //
    // When a node of `v_only` is already stored, the stored record is kept
    // and only its reference count changes.
    bool CommitVersion(const Hash &block, uint64_t height,
                       const std::optional<Hash> &link,
                       std::span<const uint8_t> state,
                       std::span<const UtxoTreeNodeRecord> v_only,
                       std::span<const Hash> link_only);

    // Drops the version of `block` and releases the nodes only it kept.
    // Returns false and changes nothing unless the version exists and has
    // exactly one edge (see above).
    bool DropVersion(const Hash &block);

    // Drops a version that has no edge, releasing every node of its tree.
    // `walk` is called once, inside the write transaction, with a function
    // it must call exactly once for each node of the version's tree. It may
    // read from the store meanwhile. Returns false and changes nothing
    // unless the version exists, has no edge and is not the only version.
    using ReleaseNode = std::function<void(const Hash &hash)>;
    bool DropUnlinkedVersion(
        const Hash &block,
        const std::function<void(const ReleaseNode &release)> &walk);

    // Drops every version below `below_height` that can be dropped, in one
    // transaction. Versions are visited in ascending (height, block hash)
    // order and dropped when they have exactly one edge at that moment; the
    // pass is repeated until one drops nothing. Returns the number dropped.
    size_t Prune(uint64_t below_height);

    // Forces everything committed so far to disk. Throws when the sync fails.
    void Sync();

    // All retained versions in ascending (height, block hash) order.
    std::vector<UtxoTreeVersionInfo> ListVersions() const;

    uint64_t NodeCount() const;
    uint64_t VersionCount() const;

    // Calls `fn` for every stored node in hash order. The record is only
    // valid during the call. For tests and consistency checks: it reads the
    // whole store.
    void ForEachNode(
        const std::function<void(const Hash &hash, uint32_t refs,
                                 std::span<const uint8_t> record)> &fn) const;

private:
    class ReadTxn;

    void Open(const std::filesystem::path &dir, const Hash &chain_id);
    void Close() noexcept;
    MDBX_txn *AcquireReadTxn() const;
    void ReleaseReadTxn(MDBX_txn *txn) const noexcept;
    bool DropInTxn(MDBX_txn *txn, const Hash &block);

    MDBX_env *m_env{nullptr};
    // Table handles, fixed after Open.
    uint32_t m_nodes{0};
    uint32_t m_versions{0};
    uint32_t m_heights{0};
    uint32_t m_edges{0};
    uint32_t m_links{0};
    uint32_t m_meta{0};

    // One write transaction at a time.
    std::mutex m_write_mutex;

    // Idle read transactions: reset when released, renewed when reused.
    mutable std::mutex m_read_txn_mutex;
    mutable std::vector<MDBX_txn *> m_read_txn_pool;
};

} // namespace lotus::v2

#endif // LOTUS_V2_UTXO_TREE_STORE_H
