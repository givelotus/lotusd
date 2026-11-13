// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_FAST_SYNC_TREE_H
#define LOTUS_V2_FAST_SYNC_TREE_H

#include "fast_sync.h"
#include "mempool_overlay.h"

#include <memory>
#include <string>

namespace lotus::v2 {

/**
 * Fast-sync answers read from a persistent state tree (SmtNode) instead of a
 * UtxoSet. They produce the same messages as ExportUtxoRoots and
 * ExportUtxoShard over a UtxoSet holding the same coins, but use the hashes
 * the tree already stores: the roots message reads 256 subtree hashes, and a
 * shard visits only the coins it returns plus at most eight boundary
 * subtrees. Neither cost depends on the size of the rest of the set.
 * `visited`, if given, is increased by the number of tree nodes read.
 */
bool ExportUtxoRootsFromTree(const std::shared_ptr<const SmtNode> &root,
                             const ChainId &chain_id,
                             const Header &pivot_header,
                             const MonetaryState &monetary,
                             UtxoRootsMessage &out, std::string &error,
                             size_t *visited = nullptr);

bool ExportUtxoShardFromTree(const std::shared_ptr<const SmtNode> &root,
                             const Hash &pivot_block_id, uint8_t prefix_depth,
                             uint16_t prefix_bits, UtxoShardMessage &out,
                             std::string &error,
                             size_t max_shard_leaves = kMaxUtxoShardLeaves,
                             size_t *visited = nullptr);

} // namespace lotus::v2

#endif // LOTUS_V2_FAST_SYNC_TREE_H
