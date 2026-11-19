// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "set_reconciliation.h"

#include "tagged_hash.h"

#include <array>
#include <cassert>
#include <cstring>

namespace lotus::v2 {

namespace {

constexpr uint64_t ReadLE64(const uint8_t *p) noexcept {
    return uint64_t(p[0]) | (uint64_t(p[1]) << 8) | (uint64_t(p[2]) << 16) |
           (uint64_t(p[3]) << 24) | (uint64_t(p[4]) << 32) |
           (uint64_t(p[5]) << 40) | (uint64_t(p[6]) << 48) |
           (uint64_t(p[7]) << 56);
}

} // namespace

std::pair<uint64_t, uint64_t>
DeriveEpochSipHashKey(const Hash &prev_block_id, uint64_t epoch_number,
                      const Hash &parent_overlay_id) noexcept {
    std::array<uint8_t, 72> payload{};
    std::memcpy(payload.data(), prev_block_id.data(), 32);
    for (unsigned i = 0; i < 8; ++i) {
        payload[32 + i] = static_cast<uint8_t>((epoch_number >> (8 * i)) & 0xff);
    }
    std::memcpy(payload.data() + 40, parent_overlay_id.data(), 32);
    const Hash digest = TaggedHash(HashDomain::ReconSipKey, payload);
    const uint64_t k0 = ReadLE64(digest.data());
    const uint64_t k1 = ReadLE64(digest.data() + 8);
    return {k0, k1};
}

} // namespace lotus::v2
