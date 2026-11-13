// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_BLOCK_UNDO_H
#define BITCOIN_NODE_V2_BLOCK_UNDO_H

#include <array>
#include <cstdint>

class CBlockIndex;

/**
 * The 56-byte monetary record of `index`'s parent, for its undo record.
 * False when the parent's state is unavailable (genesis has the initial
 * record).
 */
bool V2UndoParentMonetary(const CBlockIndex &index, std::array<uint8_t, 56> &out);

#endif // BITCOIN_NODE_V2_BLOCK_UNDO_H
