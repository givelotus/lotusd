// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "fast_sync_tree.h"

#include <algorithm>
#include <vector>

namespace lotus::v2 {
namespace {

bool PrefixBit(uint16_t prefix_bits, unsigned depth) {
    return ((prefix_bits >> depth) & 1u) != 0;
}

/**
 * The subtree holding every key whose first `depth` bits are `prefix_bits`,
 * as a shard root entry, and its node (null when empty). A node's keys share
 * their bits below its split depth (all bits for a leaf); the walk stops at
 * the first node splitting at or below `depth`, or when those shared bits
 * leave the prefix.
 */
ShardRootEntry Subtree(const SmtNode *node, uint16_t prefix_bits,
                       unsigned depth, size_t &visited,
                       const SmtNode **found = nullptr) {
    while (node) {
        ++visited;
        const unsigned shared = std::min<unsigned>(node->depth, depth);
        for (unsigned e = 0; e < shared; ++e) {
            if (SmtKeyBit(node->key, e) != PrefixBit(prefix_bits, e)) {
                node = nullptr;
                break;
            }
        }
        if (!node || node->depth >= depth) break;
        node = node->child[PrefixBit(prefix_bits, node->depth)].get();
    }
    if (found) *found = node;
    if (!node) return {0, EmptyUtxoRoot()};
    return {static_cast<uint8_t>(node->IsLeaf() ? 1 : 2),
            UtxoSubtreeRoot(depth, node->Subtree())};
}

void CollectLeaves(const SmtNode *node, std::vector<const SmtNode *> &out,
                   size_t &visited) {
    if (!node) return;
    ++visited;
    if (node->IsLeaf()) {
        out.push_back(node);
        return;
    }
    CollectLeaves(node->child[0].get(), out, visited);
    CollectLeaves(node->child[1].get(), out, visited);
}

} // namespace

bool ExportUtxoRootsFromTree(const std::shared_ptr<const SmtNode> &root,
                             const ChainId &chain_id,
                             const Header &pivot_header,
                             const MonetaryState &monetary,
                             UtxoRootsMessage &out, std::string &error,
                             size_t *visited) {
    size_t count = 0;
    Hash pivot_id{};
    if (!BlockId(chain_id, pivot_header, pivot_id)) {
        error = "invalid pivot header for ExportUtxoRoots";
        return false;
    }
    if (StateRoot(chain_id, pivot_header.height, SmtRoot(root), monetary) !=
        pivot_header.state_root) {
        error = "utxo and monetary state do not match pivot_header.state_root";
        return false;
    }
    UtxoRootsMessage msg;
    msg.pivot_block_id = pivot_id;
    msg.height = pivot_header.height;
    msg.monetary_state = EncodeMonetaryState(monetary);
    msg.history_root = monetary.history_root;
    for (size_t s = 0; s < kFastSyncShardCount; ++s) {
        msg.shards[s] = Subtree(root.get(), static_cast<uint16_t>(s),
                                kMinUtxoShardPrefixDepth, count);
    }
    if (visited) *visited += count;
    out = msg;
    error.clear();
    return true;
}

bool ExportUtxoShardFromTree(const std::shared_ptr<const SmtNode> &root,
                             const Hash &pivot_block_id, uint8_t prefix_depth,
                             uint16_t prefix_bits, UtxoShardMessage &out,
                             std::string &error, size_t max_shard_leaves,
                             size_t *visited) {
    size_t count = 0;
    if (prefix_depth < kMinUtxoShardPrefixDepth ||
        prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "prefix_depth out of range [8..16]";
        return false;
    }
    if (prefix_depth < 16 && (prefix_bits >> prefix_depth) != 0) {
        error = "prefix_bits has bits set above prefix_depth";
        return false;
    }
    const SmtNode *shard = nullptr;
    Subtree(root.get(), prefix_bits, prefix_depth, count, &shard);
    const size_t leaves = shard ? shard->count : 0;
    if (leaves > max_shard_leaves || leaves > kMaxUtxoShardLeaves) {
        error = "requested shard exceeds maximum leaf count; split to deeper prefix_depth";
        return false;
    }

    UtxoShardMessage msg;
    msg.pivot_block_id = pivot_block_id;
    msg.prefix_depth = prefix_depth;
    msg.prefix_bits = prefix_bits;
    // From depth (prefix_depth - 1) down to depth 8: the subtree beside the
    // shard's path at each depth.
    for (unsigned d = prefix_depth; d-- > kMinUtxoShardPrefixDepth;) {
        const uint16_t mask = static_cast<uint16_t>((1u << d) - 1u);
        const uint16_t sibling =
            static_cast<uint16_t>((prefix_bits & mask) |
                                  (~prefix_bits & (1u << d)));
        msg.boundary_siblings.push_back(
            Subtree(root.get(), sibling, d + 1, count).subtree_root);
    }
    std::vector<const SmtNode *> nodes;
    nodes.reserve(leaves);
    CollectLeaves(shard, nodes, count);
    std::sort(nodes.begin(), nodes.end(),
              [](const SmtNode *a, const SmtNode *b) { return a->key < b->key; });
    msg.coins.reserve(nodes.size());
    for (const SmtNode *node : nodes) msg.coins.push_back(*node->coin);
    if (visited) *visited += count;
    out = std::move(msg);
    error.clear();
    return true;
}

} // namespace lotus::v2
