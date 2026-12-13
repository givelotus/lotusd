// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <snowstorm/v2/testing.h>
#include "reference_check.h"
namespace snowstorm::v2::testing {
void set_initial_claims(InitialClaims capacity) noexcept {
    detail::claim_reservation_mode.store(static_cast<int>(capacity), std::memory_order_relaxed);
}
InitialClaims initial_claims() noexcept {
    return static_cast<InitialClaims>(detail::claim_reservation_mode.load(std::memory_order_relaxed));
}
void set_final_in_yield(FinalInYield mode) noexcept { detail::final_in_yield_mode.store(static_cast<int>(mode), std::memory_order_relaxed); }
FinalInYield final_in_yield() noexcept { return static_cast<FinalInYield>(detail::final_in_yield_mode.load(std::memory_order_relaxed)); }
std::uint64_t claim_regrowths() noexcept { return detail::claim_reservation_regrowths.load(std::memory_order_relaxed); }
} // namespace snowstorm::v2::testing
