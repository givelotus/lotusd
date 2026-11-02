// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/voting.h>
namespace snowstorm::detail {
/** Directed bounds around the hypergeometric log ratio of <snowstorm/voting.h>.
 *
 * hypergeometric_llr rounds to nearest, so a sum near a threshold can land on either
 * side of the true value, and true values do reach a threshold exactly: population 25
 * with M0=15, M1=16 and all 8 of 8 matches gives a ratio of exactly 1, 35 times over.
 * These helpers return an interval that holds the exact value and classify a threshold
 * as reached, below or uncertain. A caller that must not overclaim treats uncertain as
 * not reached, or resolves it exactly.
 *
 * The margin covers the 12 table entries of one ratio, with their accumulated rounding,
 * plus rounding while combining them. A test derives that bound from an exact table
 * evaluation and checks the margin exceeds it on both 53-bit and 64-bit long double.
 * This is numerical care about one test statistic. It is no agreement or security claim.
 */
inline constexpr double LLR_MARGIN = 0x1p-30;
/** Largest population with a log factorial table entry; the proof above covers no more. */
inline constexpr std::uint64_t LLR_MAX_POPULATION = 1024;
/** error != ok means no interval. Infinite values are exact, so lower == upper. */
struct DirectedLlr {
    Error error{Error::ok};
    double lower{};
    double upper{};
};
/** The same domain as hypergeometric_llr, with population at most LLR_MAX_POPULATION;
 * a larger one is invalid_range. */
DirectedLlr directed_llr(std::uint64_t y, std::uint64_t population, std::uint64_t m0,
                         std::uint64_t m1, std::uint64_t draws) noexcept;
/** Interval on a running confidence. Holds the exact saturated value when each step
 * applies to the same saturation bounds. */
struct DirectedConfidence {
    double lower{};
    double upper{};
};
/** Add one increment, rounding outward, then saturate to [floor, ceiling]. A non-finite
 * current value or bound, or an inverted one, is invalid_argument with no change. */
Error directed_update(DirectedConfidence &confidence, const DirectedLlr &increment,
                      double floor, double ceiling) noexcept;
enum class ThresholdSide : std::uint8_t { below, uncertain, reached };
ThresholdSide threshold_side(const DirectedConfidence &confidence, double threshold) noexcept;
} // namespace snowstorm::detail
