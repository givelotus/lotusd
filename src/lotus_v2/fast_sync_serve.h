// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_FAST_SYNC_SERVE_H
#define LOTUS_V2_FAST_SYNC_SERVE_H

#include "fast_sync.h"
#include "utxo_tree_cache.h"

#include <cstddef>
#include <cstdint>
#include <string>

// Fast-sync replies read from a block's UTXO tree.
//
// ExportUtxoRoots and ExportUtxoShard (fast_sync.h) take a UtxoSet: every
// coin of the state, copied and re-hashed for each reply. These read the
// tree instead. A node's digest is its own hash, whatever sits above it, so
// the subtree of the keys sharing a prefix is a node of the tree (or none),
// found by walking down to it, and its digest is what the UtxoSet exports
// recompute from the coins. The replies are the same messages, byte for
// byte; what one costs follows what it carries:
// - roots: 256 walks of at most 8 nodes each;
// - a shard: one walk to the shard and one per boundary sibling, then the
//   shard's own coins, at most kMaxUtxoShardLeaves (the node counts its
//   coins, so a larger shard is refused before any is read).
//
// Nodes are loaded from the store as they are read (SmtLoad), and loading
// throws UtxoTreeStoreError, as any reader of the tree does.

namespace lotus::v2 {

// As ExportUtxoRoots, for the tree `root` of the pivot's state.
bool ExportUtxoRootsFromTree(const SmtNodePtr &root, const ChainId &chain_id,
                             const Header &pivot_header,
                             const MonetaryState &monetary,
                             UtxoRootsMessage &out, std::string &error);

// As ExportUtxoShard, for the tree `root` of the pivot's state.
bool ExportUtxoShardFromTree(const SmtNodePtr &root,
                             const Hash &pivot_block_id, uint8_t prefix_depth,
                             uint16_t prefix_bits, UtxoShardMessage &out,
                             std::string &error,
                             size_t max_shard_leaves = kMaxUtxoShardLeaves);

} // namespace lotus::v2

#endif // LOTUS_V2_FAST_SYNC_SERVE_H
