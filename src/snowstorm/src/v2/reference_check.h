// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Test switches for the poller's cached Encode(Ref) and for batched discovery. They change nothing a node
// decides: disabling the cache encodes from nothing at every use, and checking compares the cache with that.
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
/** Disabling makes each disclosed ID refresh and recompute by itself, as a frame once did. */
inline std::atomic<bool> discover_batch_disabled{false};
/** Disabling makes an activated child with no rival recompute W, as it once did. */
inline std::atomic<bool> alone_update_disabled{false};
/** Activations that skipped the walk. */
inline std::atomic<std::uint64_t> alone_updates{0};
/** §12 (v5.28, Q40): how a peel reserves claims. 0 starts at 2 per cell plus 16 and grows on demand;
 * 1 reserves the whole claim limit up front; 2 starts at one claim, so honest peels grow too. All
 * three must give the same result, the same committed claims and the same order. */
inline std::atomic<int> claim_reservation_mode{0};
/** testing::set_batch_adoption. */
inline std::atomic<bool> batch_adoption_disabled{false};
/** Peels rerun after a reservation grew. */
inline std::atomic<std::uint64_t> claim_reservation_regrowths{0};
/** Full walks of the conflict sets, which is what a frame's cost has to bound. */
inline std::atomic<std::uint64_t> conflict_refreshes{0};
/** Full walks of W, walks limited to an event's region, and the bodies either kind visited. */
inline std::atomic<std::uint64_t> candidate_walks{0};
inline std::atomic<std::uint64_t> region_walks{0};
inline std::atomic<std::uint64_t> candidate_walked_bodies{0};
/** Disabling makes every event walk all of W, as it once did. */
inline std::atomic<bool> region_walk_disabled{false};
/** Set, the next region walk throws std::bad_alloc once it has taken the pending regions. */
inline std::atomic<bool> throw_in_region_walk{false};
/** Entries a round end's contested step visits: marks, clocks and the bodies it reads for them. */
inline std::atomic<std::uint64_t> round_end_scans{0};
inline void note_reference_check(bool equal) noexcept {
    reference_checks.fetch_add(1, std::memory_order_relaxed);
    if (equal) return;
    reference_mismatches.fetch_add(1, std::memory_order_relaxed);
    if (SNOWSTORM_REFERENCE_CHECK_ABORT != 0) std::abort();
}
} // namespace snowstorm::v2::detail
#endif
