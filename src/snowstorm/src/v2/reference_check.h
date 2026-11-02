// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Test switches for the poller's cached Encode(Ref). They change nothing a node decides: disabling
// the cache encodes from nothing at every use, and checking compares the cache with that encoding.
#ifndef SNOWSTORM_V2_REFERENCE_CHECK_H
#define SNOWSTORM_V2_REFERENCE_CHECK_H

#include <atomic>
#include <cstdint>
#include <cstdlib>

#ifndef SNOWSTORM_REFERENCE_CHECK_ABORT
#define SNOWSTORM_REFERENCE_CHECK_ABORT 0
#endif

namespace snowstorm::v2::detail {
inline std::atomic<bool> reference_cache_disabled{false};
inline std::atomic<bool> reference_cache_check{SNOWSTORM_REFERENCE_CHECK_ABORT != 0};
inline std::atomic<std::uint64_t> reference_checks{0};
inline std::atomic<std::uint64_t> reference_cell_checks{0};
inline std::atomic<std::uint64_t> reference_mismatches{0};
inline void note_reference_check(bool equal) noexcept {
    reference_checks.fetch_add(1, std::memory_order_relaxed);
    if (equal) return;
    reference_mismatches.fetch_add(1, std::memory_order_relaxed);
    if (SNOWSTORM_REFERENCE_CHECK_ABORT != 0) std::abort();
}
} // namespace snowstorm::v2::detail
#endif
