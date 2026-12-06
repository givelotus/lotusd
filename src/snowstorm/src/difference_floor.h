// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/types.h>
#include <limits>
#include <optional>
namespace snowstorm::detail {
/** What a failed peel says about the difference, if the cells were honest.
 *
 * A correct peeler decodes every cell of one or two remaining items, so a stuck
 * nonzero cell holds at least three, none of them peeled: d >= peeled + 3.
 *
 * This is a lower bound on d under honest input and nothing more. It is never an exact
 * difference, and no bound on cells needed follows from it. Cells are peer assertions:
 * a forged cell produces this same value with no difference at all, so it may size a
 * local request and must not be relied on against a peer. The tests show that case.
 */
struct HonestDifferenceFloor {
    std::uint64_t at_least{};
};
/** Nothing when the peel finished (peel result `done`, or no stuck cell), or stopped on
 * any error. An error does not imply dishonest input: an honest peel that reaches
 * `max_claims` reports capacity. It says nothing here because a stuck count from a stopped
 * peel can include cells it never tried, which may hold one or two items.
 */
inline std::optional<HonestDifferenceFloor> honest_difference_floor(std::uint64_t peeled, std::uint64_t stuck,
                                                                    Error error) noexcept {
    constexpr std::uint64_t ITEMS_IN_STUCK_CELL = 3;
    constexpr auto MAXIMUM = std::numeric_limits<std::uint64_t>::max();
    if (error != Error::ok || stuck == 0) return std::nullopt;
    return HonestDifferenceFloor{peeled > MAXIMUM - ITEMS_IN_STUCK_CELL ? MAXIMUM : peeled + ITEMS_IN_STUCK_CELL};
}
} // namespace snowstorm::detail
