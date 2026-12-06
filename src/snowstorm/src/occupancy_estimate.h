// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/types.h>
namespace snowstorm::detail {
/** Maximum-likelihood estimate of a set difference from which residual cells are empty.
 *
 * Local sizing input only. It may decide how many cells to send, and nothing else: it
 * must never drive a wire format, a vote or a membership decision. The counts and sums in
 * the cells also carry information, and none of it is used here.
 *
 * Status `estimate` is not validated against hostile cells. A peer chooses which cells
 * come out empty, so it can aim this at any value it likes, and a pattern drawn from the
 * model for its target is indistinguishable from an honest one: no goodness-of-fit check
 * could change that, so none is attempted. The only bound on a forged result is
 * `upper_bound`. The caller must therefore set it to what it could afford to act on, and
 * cap whatever it does with the result by its own limit, such as the reply room.
 *
 * Model. An item's schedule includes index i>=1 with probability p_i=2/(i+2), and these
 * inclusions are independent across indices (the tests verify this exactly). So a
 * difference of d items leaves cell i empty with probability q_i^d for q_i=i/(i+2),
 * independently, and this likelihood is exact, not an approximation:
 *   L(d) = prod_empty q_i^d * prod_nonempty (1-q_i^d)
 * Index 0 holds every item, so it carries no information about d>=1 and is used only to
 * recognize an empty difference.
 *
 * log L is concave in d, so the estimate comes from bisection on the sign of
 * L(d+1)/L(d), a sum of well-conditioned terms. Up to `cells` terms are summed per step,
 * and there are at most bit_width(upper_bound-lower_bound)+1 steps.
 *
 * Tie rule. The lower of two equal maxima is returned, because exact ties do occur
 * (indices 1..8 with {2,3,4,8} nonempty has L(1)=L(2)). Floating point decides this
 * within a stated tolerance: L(d+1) counts as no better than L(d) unless
 * log(L(d+1)/L(d)) exceeds (cells+8)*2^-52 times the magnitude of its terms. The result
 * therefore may differ across platforms within that tolerance. Tests compare it with
 * exact integer evaluation over small domains.
 */
struct OccupancyCell {
    SymbolIndex index{};
    bool empty{};
};
/** Precomputed per-cell logarithms, in caller-owned storage kept for one call. */
struct OccupancyTerm {
    double log_q{};
    double p{};
};
enum class OccupancyStatus : std::uint8_t {
    /** Refused; see `error`. */
    invalid,
    /** Index 0 is empty, so no item differs, but another cell is not. Honest cells
     * cannot do this: some cell was forged or belongs to a different difference. */
    inconsistent,
    /** Index 0 and every other cell supplied are empty: the lent prefix showed no difference.
     * This is not d=0 and not an upper bound on d (§6.8). A caller never sizes below its lower
     * bounds or its floor because of it. */
    empty,
    /** No estimate from this sketch; see `reason`. `value` is the lower bound passed in. */
    censored,
    /** `value` maximizes the likelihood within [lower_bound, upper_bound]. */
    estimate,
};
enum class OccupancyCensor : std::uint8_t {
    none,
    /** Fewer cells at nonzero indices than min_cells. */
    too_few_cells,
    /** Fewer empty cells than min_empty. A saturated sketch says only that d is large. */
    too_few_empty,
    /** The likelihood is still rising at upper_bound. */
    above_upper_bound,
};
struct OccupancyEstimate {
    Error error{Error::ok};
    OccupancyStatus status{OccupancyStatus::invalid};
    OccupancyCensor reason{OccupancyCensor::none};
    std::uint64_t value{};
    /** `value` is lower_bound because the maximum was at or below it. */
    bool clipped_to_lower{};
};
struct OccupancyConfig {
    /** Items the caller already knows differ; at least 1. Never an unverified count. */
    std::uint64_t lower_bound{1};
    /** Largest difference worth reporting, at most MAX_OCCUPANCY_DIFFERENCE. */
    std::uint64_t upper_bound{};
    /** Gates against false precision. A sketch with few empty cells has little to say,
     * and estimates near saturation are biased low. Defaults are measured by
     * `snowstorm-math-bench occupancy` and are local policy, not protocol. */
    std::uint64_t min_cells{16};
    std::uint64_t min_empty{8};
};
inline constexpr std::uint64_t MAX_OCCUPANCY_DIFFERENCE = std::uint64_t{1} << 40;
inline constexpr std::size_t MAX_OCCUPANCY_CELLS = std::size_t{1} << 20;
/** Bounded, allocation-free and assertion-free on any input. `cells` must be strictly
 * ascending by index, below 2^40, and `workspace` at least as long as `cells`.
 */
OccupancyEstimate estimate_occupancy(std::span<const OccupancyCell> cells, std::span<OccupancyTerm> workspace,
                                     const OccupancyConfig &config) noexcept;
} // namespace snowstorm::detail
