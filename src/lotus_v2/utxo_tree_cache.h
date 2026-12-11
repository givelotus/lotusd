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
// A tree whose nodes are in the store is held in memory as an unloaded root:
// its digest and sums, nothing below. Reading below a node loads it: the
// loaded node comes from a process-wide cache keyed by node digest, which
// reads the store on a miss. A loaded node's children are again unloaded, so
// the memory a tree takes is what its readers hold on their stacks plus the
// cache, whose size is bounded in bytes whatever the number of coins.
//
// Nodes stay immutable: loading never changes a node, it returns another.
//
// A node that cannot be loaded (no record in the store, a record that does
// not hash to its digest, sums that disagree with what the parent recorded)
// throws UtxoTreeStoreError. That is a failure of this node's storage, never
// a property of a block or a peer's data, and never an empty tree.

namespace lotus::v2 {

class UtxoTreeStore;

using SmtNodePtr = std::shared_ptr<const SmtNode>;

// Memory the cache may hold, in bytes of loaded nodes and their coins.
constexpr size_t SMT_NODE_CACHE_BYTES = size_t{256} << 20;

// The store unloaded nodes are read from; nullptr detaches. Empties the
// cache. The store must outlive every tree that holds unloaded nodes.
void SmtAttachStore(const UtxoTreeStore *store);

// The loaded form of an unloaded node. Throws UtxoTreeStoreError.
SmtNodePtr SmtLoadUnloaded(const SmtNode &node);

// `node` loaded; nullptr for nullptr. A node loaded here is owned by `hold`
// and lives until `hold` is assigned again or destroyed.
inline const SmtNode *SmtLoad(const SmtNodePtr &node, SmtNodePtr &hold) {
    if (!node || node->IsLoaded()) {
        return node.get();
    }
    hold = SmtLoadUnloaded(*node);
    return hold.get();
}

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
// the store for it. `record_bytes` is the size of its record.
void SmtCacheNode(const SmtNodePtr &node, size_t record_bytes);

// The difference between two trees as sets of nodes. `only_a` gets the
// digest of every node of `a`'s tree that `b`'s tree does not contain,
// `only_b` every node, loaded, of `b`'s tree that `a`'s does not contain.
// The work is proportional to the difference: equal subtrees are not
// entered. Either tree may be empty (nullptr).
void SmtDiff(const SmtNodePtr &a, const SmtNodePtr &b,
             const std::function<void(const Hash &digest)> &only_a,
             const std::function<void(const SmtNodePtr &node)> &only_b);

// The digest of every node of a tree, parents before children. Leaves are
// not loaded.
void SmtForEachDigest(const SmtNodePtr &root,
                      const std::function<void(const Hash &digest)> &fn);

// Every node of a tree, loaded, parents before children.
void SmtForEachNode(const SmtNodePtr &root,
                    const std::function<void(const SmtNodePtr &node)> &fn);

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
