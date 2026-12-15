// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_UTXO_TREE_CACHE_H
#define LOTUS_V2_UTXO_TREE_CACHE_H

#include "mempool_overlay.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <vector>

// Loading the nodes of the UTXO tree from a UtxoTreeStore on demand.
//
// A tree whose nodes are in a store is held in memory as an unloaded root:
// its digest and sums, nothing below. Reading below a node loads it: the
// loaded node comes from a process-wide cache keyed by node digest, which
// reads the attached stores on a miss. A loaded node's children are again
// unloaded, so the memory a stored tree takes is what its readers hold on
// their stacks plus the cache, whose size is bounded in bytes whatever the
// number of coins.
//
// A tree that was updated since it was stored is a mix: the nodes the
// updates created are ordinary nodes held in memory, and below them hang the
// unloaded nodes of the stored tree that the updates did not touch.
//
// Nodes stay immutable: loading never changes a node, it returns another.
//
// A node that cannot be loaded (no record in any attached store, a record
// that does not hash to its digest, sums that disagree with what the parent
// recorded) throws UtxoTreeStoreError. That is a failure of this node's
// storage, never a property of a block or a peer's data, and never an empty
// tree.
// While a store has let go of a view a reader holds (SmtHeld), a missing
// node is UtxoTreeStaleReadError instead, a kind of UtxoTreeStoreError.

namespace lotus::v2 {

class UtxoTreeStore;

using SmtNodePtr = std::shared_ptr<const SmtNode>;

// Memory the cache may hold, in bytes of loaded nodes and their coins.
constexpr size_t SMT_NODE_CACHE_BYTES = size_t{256} << 20;

// Adds or removes a store that unloaded nodes are read from. A node is
// looked up by its digest, so it does not matter which attached store holds
// it. Both empty the cache. A store must stay attached while any tree holds
// unloaded nodes of it.
void SmtAttachStore(const UtxoTreeStore *store);
void SmtDetachStore(const UtxoTreeStore *store);

// The loaded form of an unloaded node. Throws UtxoTreeStoreError.
SmtNodePtr SmtLoadUnloaded(const SmtNode &node);
SmtNodePtr SmtLoadUnloaded(const SmtNodePtr &node);

// `node` loaded; nullptr for nullptr. A node loaded here is owned by `hold`
// and lives until `hold` is assigned again or destroyed.
inline const SmtNode *SmtLoad(const SmtNodePtr &node, SmtNodePtr &hold) {
    if (!node || node->IsLoaded()) {
        return node.get();
    }
    hold = SmtLoadUnloaded(node);
    return hold.get();
}

// Binds the current thread's tree-read staleness check to `root` (when `root`
// came from SmtHeld) for the lifetime of this scope. A missing node on a
// reader whose own held view was dropped throws UtxoTreeStaleReadError; a
// missing node on an unheld or non-stale reader throws UtxoTreeStoreError.
class SmtReadScope {
public:
    explicit SmtReadScope(const SmtNodePtr &root) noexcept;
    ~SmtReadScope() noexcept;
    SmtReadScope(const SmtReadScope &) = delete;
    SmtReadScope &operator=(const SmtReadScope &) = delete;

private:
    const void *m_prev{nullptr};
};

// `root` for a reader that may keep it across flushes: the same tree, and a
// pointer to the same node, that also holds (UtxoTreeStore::Hold) every
// attached store while it or a copy of it lives. Its nodes stay readable for
// up to UtxoTreeStore::MAX_HELD_VIEWS flushes that delete nodes; after those,
// loading one of its nodes that is gone throws UtxoTreeStaleReadError.
SmtNodePtr SmtHeld(const SmtNodePtr &root);

// A node with the digest, key, depth and sums of `node` and nothing below.
SmtNodePtr SmtUnloaded(const SmtNode &node);

// The record the store keeps for a loaded node. A leaf's is its coin; an
// interior node's names both children with their sums, enough to build them
// unloaded.
std::vector<uint8_t> SmtEncodeNode(const SmtNode &node);
// The loaded node of a record, its children unloaded. Throws
// UtxoTreeStoreError unless the record is well formed and hashes to `digest`.
SmtNodePtr SmtDecodeNode(const Hash &digest, std::span<const uint8_t> record);

// What a parent records about a child, and a block state about its root.
constexpr size_t SMT_NODE_SUMMARY_BYTES = 32 + 32 + 2 + 8 + 16 + 4;
void SmtEncodeSummary(const SmtNode &node, std::vector<uint8_t> &out);
// Throws UtxoTreeStoreError when `in` is not a summary.
SmtNodePtr SmtDecodeSummary(std::span<const uint8_t> in);

// Puts a loaded node in the cache, so that the next reader does not go to
// the store for it.
void SmtCacheNode(const SmtNodePtr &node);

// What a loaded node takes in memory, with its coin when it is a leaf.
size_t SmtNodeMemory(const SmtNode &node);

// The difference between two trees as sets of nodes. `only_a` gets the
// digest of every node of `a`'s tree that `b`'s tree does not contain,
// `only_b` every node, loaded, of `b`'s tree that `a`'s does not contain.
// The work is proportional to the difference: equal subtrees are not
// entered. Either tree may be empty (nullptr).
void SmtDiff(const SmtNodePtr &a, const SmtNodePtr &b,
             const std::function<void(const Hash &digest)> &only_a,
             const std::function<void(const SmtNodePtr &node)> &only_b);

// The tree of `b`, rebuilt so that every subtree it has in common with the
// tree of `a` is `a`'s own node, and not another copy of it that `b` kept
// in memory. `only_b` gets every node, loaded, of `b`'s tree that `a`'s
// does not contain, as in SmtDiff, and the work is the same.
SmtNodePtr SmtGraft(const SmtNodePtr &a, const SmtNodePtr &b,
                    const std::function<void(const SmtNodePtr &node)> &only_b);

// The digest of every node of a tree, parents before children. Leaves are
// not loaded.
void SmtForEachDigest(const SmtNodePtr &root,
                      const std::function<void(const Hash &digest)> &fn);

// Every node of a tree, loaded, parents before children.
void SmtForEachNode(const SmtNodePtr &root,
                    const std::function<void(const SmtNodePtr &node)> &fn);

// The same tree with every node in memory and none left to load, so that it
// no longer depends on any store. Reads the whole tree.
SmtNodePtr SmtResident(const SmtNodePtr &root);

struct SmtNodeCacheStats {
    uint64_t bytes{0};
    uint64_t nodes{0};
    uint64_t hits{0};
    uint64_t misses{0};
};
SmtNodeCacheStats GetSmtNodeCacheStats();
// Tests only: the cache is otherwise SMT_NODE_CACHE_BYTES. Empties the cache.
void SetSmtNodeCacheBytesForTest(size_t bytes);

// Parts of the tree code (mempool_overlay.cpp) that building a node from a
// record shares with building it from a coin.
std::shared_ptr<const SmtNode> MakeSmtLeaf(const Coin &coin, const Hash &key,
                                           const Hash &leaf_hash);
// Recompute an interior node's count, sums and key from its two children.
void SmtSumChildren(SmtNode &node) noexcept;

} // namespace lotus::v2

#endif // LOTUS_V2_UTXO_TREE_CACHE_H
