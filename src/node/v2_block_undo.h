// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_BLOCK_UNDO_H
#define BITCOIN_NODE_V2_BLOCK_UNDO_H

#include <lotus_v2/fast_sync.h>
#include <primitives/blockhash.h>

#include <array>
#include <cstdint>
#include <string>

class CBlock;
class CBlockIndex;
class CBlockUndo;
class ChainstateManager;

/**
 * The BLOCKUNDO message for an active-chain block, built from the block and
 * its own undo record (rev*.dat) alone. No V2 state snapshot is read, so the
 * cost depends only on the block, never on the size of the coin set, and the
 * block can be served after its state files are pruned.
 *
 * Each prior-block spend comes from the undo record in block input order;
 * spends of coins created in the same block are left out, as the peer
 * rebuilds them from the block. A coin's creation parent MTP is the median
 * time past of the parent of its creation block, an ancestor of `index`.
 * Swept coins come from the undo record in sweep order.
 */
bool BuildV2BlockUndoMessage(const CBlock &block, const CBlockUndo &undo,
                             const CBlockIndex &index,
                             lotus::v2::BlockUndoMessage &out,
                             std::string &error);

/**
 * The 56-byte monetary record of `index`'s parent, for its undo record.
 * False when the parent's state is unavailable (genesis has the initial
 * record).
 */
bool V2UndoParentMonetary(const CBlockIndex &index, std::array<uint8_t, 56> &out);

/**
 * Answer a GETBLOCKUNDO: the block must be on the active chain above genesis
 * and have its block and undo data on disk. Reads the block and its undo
 * record and nothing else.
 */
bool ServeV2BlockUndo(ChainstateManager &chainman, const BlockHash &block_hash,
                      lotus::v2::BlockUndoMessage &out, std::string &error);

#endif // BITCOIN_NODE_V2_BLOCK_UNDO_H
