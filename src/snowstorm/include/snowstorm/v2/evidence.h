// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/types.h>
/** @defgroup snowstorm_v2_evidence Snowstorm majority and run evidence
 * CONTRACT ONLY. §8. There is exactly one derived success threshold: the same value
 * gates item confidence, root success, the deadline order statistic and the doubling
 * predicate. No fixed count or percentage appears as a protocol rule. These functions
 * use exact rational decisions. They replace the hypergeometric functions of
 * <snowstorm/voting.h>, which belong to contract v1. Qualifying a run is a local
 * statistical event; it does not establish finality for any other node.
 * @{
 */
namespace snowstorm::v2 {
/** §8.3: min{y : Pr[Binomial(K,(1+beta)/2) >= y] < 1/2}. Requires 3<=K<=1024 and
 * 0<=beta<1/3. Returns invalid_argument otherwise, with `threshold` unchanged. */
ApiError success_threshold(std::uint32_t k, Rational beta, std::uint32_t &threshold) noexcept;
/** §8.3: which budget a run spends. */
enum class RunScope : std::uint8_t { item_side, root };
/** §8.3: exact decision of the run rule for one complete run of per-round support
 * counts, oldest first. Every count must reach success_threshold. `qualifies` is true
 * exactly when this run reaches its length-specific threshold at this length. */
ApiError run_qualifies(std::uint32_t k, Rational beta, Rational epsilon, RunScope scope,
                       std::span<const std::uint32_t> supports, bool &qualifies) noexcept;
/** §6.9: normal round duration: deadline_factor times the threshold-th smallest of
 * `estimates`, at least one microsecond, with checked saturating arithmetic. */
ApiError normal_round_duration(std::span<const Time> estimates, std::uint32_t threshold,
                               std::uint32_t deadline_factor, Time &duration) noexcept;
/** §6.9: true exactly when the next duration doubles. `unanswered` excludes terminal
 * slots, and K is not reduced by them. */
bool doubles_next_duration(bool root_success, std::uint32_t current_root_matches,
                           std::uint32_t unanswered, std::uint32_t threshold) noexcept;
/** §6.3: portable draw of `k` distinct indices from [0,population) with the seeded
 * SplitMix64 stream of §1.4, advancing `state`. Output is in selection order. */
ApiError draw_sample(std::uint64_t &state, std::uint32_t population, std::uint32_t k,
                     std::vector<std::uint32_t> &out);
} // namespace snowstorm::v2
/** @} */
