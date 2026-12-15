// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "fast_sync_serve.h"

#include <algorithm>
#include <utility>
#include <vector>

namespace lotus::v2 {
namespace {

// Whether the bits of `key` below `bits` (at most 16) are those of `prefix`.
// Bit d of a key is bit d % 8 of byte d / 8, as the tree routes on it.
bool HasPrefix(const Hash &key, unsigned bits, uint16_t prefix) {
    const uint32_t low = uint32_t{key[0]} | (uint32_t{key[1]} << 8);
    const uint32_t mask = (uint32_t{1} << bits) - 1;
    return ((low ^ prefix) & mask) == 0;
}

// The subtree of the keys whose bits below `depth` (at most 16) are
// `prefix`: the node of the tree holding exactly those keys, or nullptr when
// there are none. Below a node that splits at depth d < `depth` the keys
// whose bit d is that of `prefix` are its child on that side; a node that
// splits at `depth` or deeper (a leaf among them) holds only keys that agree
// on every bit above its split, so it holds all of them or none.
SmtNodePtr SubtreeAt(SmtNodePtr node, unsigned depth, uint16_t prefix) {
    while (node) {
        if (!HasPrefix(node->key, std::min<unsigned>(node->depth, depth),
                       prefix)) {
            return nullptr;
        }
        if (node->depth >= depth) {
            return node;
        }
        SmtNodePtr hold;
        const SmtNode *loaded = SmtLoad(node, hold);
        SmtNodePtr next = loaded->child[(prefix >> node->depth) & 1u];
        node = std::move(next);
    }
    return nullptr;
}

// What ComputeSubtreeEntry (fast_sync.cpp) gives for the coins of `node`:
// the empty root for none, the leaf for one, the node they split at for
// more.
ShardRootEntry EntryOf(const SmtNodePtr &node) {
    if (!node) {
        return {0, EmptyUtxoRoot()};
    }
    return {static_cast<uint8_t>(node->IsLeaf() ? 1 : 2), node->digest};
}

void CollectCoins(const SmtNodePtr &node,
                  std::vector<std::pair<Hash, std::shared_ptr<const Coin>>>
                      &out) {
    if (!node) {
        return;
    }
    SmtNodePtr hold;
    const SmtNode *loaded = SmtLoad(node, hold);
    if (loaded->IsLeaf()) {
        out.emplace_back(loaded->key, loaded->coin);
        return;
    }
    CollectCoins(loaded->child[0], out);
    CollectCoins(loaded->child[1], out);
}

} // namespace

bool ExportUtxoRootsFromTree(const SmtNodePtr &root, const ChainId &chain_id,
                             const Header &pivot_header,
                             const MonetaryState &monetary,
                             UtxoRootsMessage &out, std::string &error) {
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
    SmtReadScope scope(root);
    UtxoRootsMessage msg;
    msg.pivot_block_id = pivot_id;
    msg.height = pivot_header.height;
    msg.monetary_state = EncodeMonetaryState(monetary);
    msg.history_root = monetary.history_root;
    for (size_t s = 0; s < kFastSyncShardCount; ++s) {
        msg.shards[s] = EntryOf(SubtreeAt(root, kMinUtxoShardPrefixDepth,
                                          static_cast<uint16_t>(s)));
    }
    out = msg;
    error.clear();
    return true;
}

bool ExportUtxoShardFromTree(const SmtNodePtr &root,
                             const Hash &pivot_block_id, uint8_t prefix_depth,
                             uint16_t prefix_bits, UtxoShardMessage &out,
                             std::string &error, size_t max_shard_leaves) {
    if (prefix_depth < kMinUtxoShardPrefixDepth ||
        prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "prefix_depth out of range [8..16]";
        return false;
    }
    if (prefix_depth < 16 && (prefix_bits >> prefix_depth) != 0) {
        error = "prefix_bits has bits set above prefix_depth";
        return false;
    }

    SmtReadScope scope(root);
    const SmtNodePtr shard = SubtreeAt(root, prefix_depth, prefix_bits);
    const uint64_t count = shard ? shard->count : 0;
    if (count > max_shard_leaves || count > kMaxUtxoShardLeaves) {
        error = "requested shard exceeds maximum leaf count; split to deeper prefix_depth";
        return false;
    }

    // The sibling at depth d: the keys that agree with the shard below d
    // and differ from it at d.
    std::vector<Hash> siblings_top_down;
    siblings_top_down.reserve(prefix_depth - kMinUtxoShardPrefixDepth);
    for (unsigned d = kMinUtxoShardPrefixDepth; d < prefix_depth; ++d) {
        const uint16_t below = static_cast<uint16_t>(
            prefix_bits & ((uint32_t{1} << d) - 1));
        const uint16_t sibling =
            static_cast<uint16_t>(below | (~prefix_bits & (uint32_t{1} << d)));
        siblings_top_down.push_back(
            EntryOf(SubtreeAt(root, d + 1, sibling)).subtree_root);
    }
    std::vector<std::pair<Hash, std::shared_ptr<const Coin>>> coins;
    coins.reserve(count);
    CollectCoins(shard, coins);
    std::sort(coins.begin(), coins.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });

    UtxoShardMessage msg;
    msg.pivot_block_id = pivot_block_id;
    msg.prefix_depth = prefix_depth;
    msg.prefix_bits = prefix_bits;
    // Order boundary_siblings from depth (prefix_depth - 1) down to depth 8.
    msg.boundary_siblings.assign(siblings_top_down.rbegin(),
                                 siblings_top_down.rend());
    msg.coins.reserve(coins.size());
    for (const auto &[key, coin] : coins) {
        msg.coins.push_back(*coin);
    }
    out = std::move(msg);
    error.clear();
    return true;
}

} // namespace lotus::v2
