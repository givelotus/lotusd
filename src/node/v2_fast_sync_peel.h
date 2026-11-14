// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_FAST_SYNC_PEEL_H
#define BITCOIN_NODE_V2_FAST_SYNC_PEEL_H

#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

/**
 * Undo one block on its state tree, for a fast-sync peel: the parent's tree
 * is the child's with the block's surviving new coins removed and the coins
 * it spent put back. Only the paths to those coins are copied; the rest of
 * the tree is shared with the child, so the cost depends on the block, not
 * on the number of coins.
 *
 * Checks, against the child's tree: each of `created` (the block's new
 * coins that survived it) is there exactly; no coin of `intra_spent`
 * (created and spent within the block) is; no coin of `prior_spent` (the
 * coins the block spent, from BLOCKUNDO) or `expired_swept` (the coins its
 * sweep removed) is, each is restored once, and each swept coin is
 * restorable and expired at `height`. Each of `parent_pending` (the parent
 * block's coinbase coins, which entered the tree with this block) is there
 * exactly and is removed too. On success sets `parent` and the changes from
 * the child's state to it (`erased`, `inserted`).
 */
bool UndoV2BlockOnTree(const std::shared_ptr<const lotus::v2::SmtNode> &child,
                       const std::vector<lotus::v2::Coin> &created,
                       const std::vector<lotus::v2::Outpoint> &intra_spent,
                       const std::vector<lotus::v2::Coin> &prior_spent,
                       const std::vector<lotus::v2::Coin> &expired_swept,
                       const std::vector<lotus::v2::Coin> &parent_pending, uint64_t height,
                       std::shared_ptr<const lotus::v2::SmtNode> &parent,
                       std::vector<lotus::v2::Outpoint> &erased,
                       std::vector<lotus::v2::Coin> &inserted, std::string &error);

/**
 * The coinbase coins `root` holds that were created at `height`, in output
 * order. It visits every coin: for a peel whose parent block isn't stored.
 */
std::vector<lotus::v2::Coin>
V2CoinbaseCoinsCreatedAt(const std::shared_ptr<const lotus::v2::SmtNode> &root,
                         uint64_t height);

#endif // BITCOIN_NODE_V2_FAST_SYNC_PEEL_H
