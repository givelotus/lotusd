// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#ifndef LOTUS_V2_NODE_PROFILE_H
#define LOTUS_V2_NODE_PROFILE_H

#include "monetary.h"

// Read the same monetary parameters used by native block validation/building.
const lotus::v2::MonetaryProfile &NodeV2MonetaryProfile();

struct BlockHash;
// Consensus. The dust limit of the block built on the named parent, in
// atoms: the least a spendable native output of that block may hold, and the
// least share a coinbase output carries. It is
// lotus::v2::IndexedDustLimit of the node's profile and the state the parent
// committed, so every use of the dust limit for one block reads one number.
// Throws std::runtime_error when the node does not hold the parent's state.
uint64_t V2DustLimitAfter(const BlockHash &parentHash, uint64_t nParentHeight);
// The same number from the parent's monetary state itself, for a caller that
// holds that state and not the parent's recorded one (the reverse peel).
// Throws std::runtime_error when the state gives no limit.
uint64_t V2DustLimitOf(const lotus::v2::MonetaryState &parent);

#endif
