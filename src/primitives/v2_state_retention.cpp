// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_state_retention.h>

#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>

#include <algorithm>
#include <atomic>
#include <bit>
#include <memory>

namespace {
std::atomic<uint64_t> g_budget{DEFAULT_V2_STATE_CACHE_BYTES};

// A tree node or coin as allocated by make_shared: the object, the
// control block and allocator rounding.
constexpr uint64_t kNodeBytes = sizeof(lotus::v2::SmtNode) + 32;
// A coin's output owns small heap buffers (scripts, branch paths).
constexpr uint64_t kCoinBytes = sizeof(lotus::v2::Coin) + 32 + 96;
constexpr uint64_t kOutpointBytes = sizeof(lotus::v2::Outpoint);
// A change list's reference to a coin its tree holds.
constexpr uint64_t kCoinRefBytes = sizeof(std::shared_ptr<const lotus::v2::Coin>);

unsigned Log2Ceil(uint64_t n) { return n <= 1 ? 0 : unsigned(std::bit_width(n - 1)); }
} // namespace

uint64_t EstimateV2StateRetainedBytes(uint64_t erased, uint64_t inserted, uint64_t coins) {
    const uint64_t changes = erased + inserted;
    if (changes == 0) return 0;
    // Each change copies the nodes on its path below the depth where the
    // changes have spread over separate subtrees (log2 changes); above it
    // the copies are shared. A leaf and its coin are new for each insert.
    const unsigned depth = std::max(Log2Ceil(coins + inserted), 1u);
    const unsigned shared = std::min(Log2Ceil(changes), depth);
    const uint64_t path_nodes = changes * (depth - shared + 1) + (uint64_t(1) << shared);
    // Each inserted coin is held once, by its leaf; the change list refers
    // to it.
    return path_nodes * kNodeBytes + inserted * (kCoinBytes + kCoinRefBytes) +
           erased * kOutpointBytes;
}

void SetV2StateCacheBudget(uint64_t bytes) { g_budget.store(bytes, std::memory_order_relaxed); }

uint64_t GetV2StateCacheBudget() { return g_budget.load(std::memory_order_relaxed); }
