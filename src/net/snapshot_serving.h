// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_SNAPSHOT_SERVING_H
#define BITCOIN_NET_SNAPSHOT_SERVING_H

#include <cstddef>
#include <optional>

namespace lotus::v2::net {

// Admission already counted the first 16 KiB. Larger replies consume
// the rest of the peer's window before it may ask for more work.
constexpr size_t AdditionalReplyUnits(size_t bytes) {
    return bytes ? (bytes - 1) / 16384 : 0;
}

// Limit a synchronous reply to one ordinary reverse-sync horizon.
constexpr int MAX_SERVING_REWIND = 50;

template <typename Available>
std::optional<int> ServingSource(int target, int tip, Available available) {
    if (target < 0 || target > tip) return std::nullopt;
    for (int height = target; ; ++height) {
        if (available(height)) return height;
        if (height == tip || height - target == MAX_SERVING_REWIND) break;
    }
    return std::nullopt;
}

} // namespace lotus::v2::net
#endif // BITCOIN_NET_SNAPSHOT_SERVING_H
