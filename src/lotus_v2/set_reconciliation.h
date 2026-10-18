// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_SET_RECONCILIATION_H
#define LOTUS_V2_SET_RECONCILIATION_H

#include "tagged_hash.h"

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace lotus::v2 {

/**
 * Derive per-epoch 128-bit SipHash-2-4 key (k0, k1) from prev_block_id,
 * epoch_number, and parent_overlay_id so peers cannot pre-mine short_id
 * collisions across epochs (Hole 1).
 */
std::pair<uint64_t, uint64_t>
DeriveEpochSipHashKey(const Hash &prev_block_id, uint64_t epoch_number,
                      const Hash &parent_overlay_id = Hash{}) noexcept;

} // namespace lotus::v2

#endif // LOTUS_V2_SET_RECONCILIATION_H
