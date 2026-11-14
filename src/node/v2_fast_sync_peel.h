// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_FAST_SYNC_PEEL_H
#define BITCOIN_NODE_V2_FAST_SYNC_PEEL_H

#include <lotus_v2/header_history.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/blockhash.h>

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
 * restorable and expired at `height`. On success sets `parent` and the
 * changes from the child's state to it (`erased`, `inserted`).
 */
bool UndoV2BlockOnTree(const std::shared_ptr<const lotus::v2::SmtNode> &child,
                       const std::vector<lotus::v2::Coin> &created,
                       const std::vector<lotus::v2::Outpoint> &intra_spent,
                       const std::vector<lotus::v2::Coin> &prior_spent,
                       const std::vector<lotus::v2::Coin> &expired_swept, uint64_t height,
                       std::shared_ptr<const lotus::v2::SmtNode> &parent,
                       std::vector<lotus::v2::Outpoint> &erased,
                       std::vector<lotus::v2::Coin> &inserted, std::string &error);

/**
 * Store a peeled parent's state: as the changes from its child's state
 * (ImportV2BlockStateTree), and at each checkpoint height
 * (V2StateCheckpointInterval) also as a complete file, written on the
 * checkpointer's background thread, as forward sync does. Peeled states then form chains of change files at most one
 * interval long, so loading one after a restart part way through a long
 * peel does not replay every block back to the pivot.
 */
bool StoreV2PeeledState(const BlockHash &parent, int parent_height, const BlockHash &child,
                        std::shared_ptr<const lotus::v2::SmtNode> root,
                        std::vector<lotus::v2::Outpoint> erased,
                        std::vector<lotus::v2::Coin> inserted,
                        const lotus::v2::MonetaryState &monetary,
                        const lotus::v2::HeaderHistoryFrontier &frontier);

#endif // BITCOIN_NODE_V2_FAST_SYNC_PEEL_H
