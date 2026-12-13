// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/types.h>
#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>
/** @defgroup snowstorm_v2_evidence Snowstorm majority and run evidence
 * CONTRACT ONLY. §8. There is exactly one derived success threshold: the same value
 * gates item confidence, root success, the deadline order statistic and the doubling
 * predicate. No fixed count or percentage appears as a protocol rule. Decisions use
 * exact rational comparison at table generation and integer lookup in operation. They
 * replace the hypergeometric functions of <snowstorm/voting.h>, which belong to contract
 * v1. Qualifying a run is a local
 * statistical event; it does not establish finality for any other node.
 * @{
 */
namespace snowstorm::v2 {
/** §8.3: fractional bits of a run score, s. Fixed by the contract. */
inline constexpr std::uint32_t SCORE_FRACTION_BITS{4};
/** §8.3: fractional bits of the integer mass recursion, so Q=2^120. */
inline constexpr std::uint32_t MASS_FRACTION_BITS{120};
/** §8.3: the largest K the run table generator supports. The core samples Config::sample_size. */
inline constexpr std::uint32_t MAX_SAMPLE_SIZE{128};
/** §8.3: a table with any longer required run is infeasible. */
inline constexpr std::uint32_t MAX_RUN_LENGTH{4096};
/** §8.3: a table costing more DP transitions than this is infeasible. */
inline constexpr std::uint64_t MAX_RUN_TABLE_WORK{std::uint64_t{1} << 42};
/** §8.3: the T_r entry meaning that no score qualifies at this length. */
inline constexpr std::uint64_t NO_RUN_THRESHOLD{UINT64_MAX};
/** §8.3: min{y : Pr[Binomial(K,(1+beta)/2) >= y] < 1/2}. Requires 3<=K<=MAX_SAMPLE_SIZE and
 * 0<=beta<1/3. Returns invalid_argument otherwise, with `threshold` unchanged. */
ApiError success_threshold(std::uint32_t k, Rational beta, std::uint32_t &threshold) noexcept;
/** §8.1: the default K. K is the node's own `Config::sample_size`: no message carries it, so
 * nodes with different K poll each other. */
inline constexpr std::uint32_t SAMPLE_SIZE{37};
/** §8.1: the smallest K. Below it t_in=a+1 exceeds K-1, so one silent peer moves an item out. */
inline constexpr std::uint32_t MIN_SAMPLE_SIZE{7};
/** §8.1 [v5.44, the owner's decision of 2026-12-13]: the peers one round polls, from the D
 * pollable peers present at its start and the node's K. With D at or above K a round samples K of
 * them; with fewer it polls every one, when `may_freeze` lets the round open. */
constexpr std::uint32_t polled_peers(std::uint32_t d, std::uint32_t k) noexcept { return d < k ? d : k; }
/** §8.1 [v5.44]: F as a fraction, 3/2. Below K a round's peers and the node must number at least
 * the network-size estimate divided by F. Chosen from an exact simulation of the estimator
 * (`netsize::EstimateFromMinima`; lane notes NOTES-snowstorm-small-networks.md, "Estimate gate"):
 * a whole small network is gated on about 2% of tips with a full 61-block window and 13% with
 * the 16-block minimum, and an exact half of a network split within a tip passes on about 5%. */
inline constexpr std::uint32_t ESTIMATE_COVER_NUM{3}, ESTIMATE_COVER_DEN{2};
/** §8.1 [v5.44, the owner's decision of 2026-12-13]: whether a round that polls `n` peers
 * (`polled_peers(D, K)`) may open, given the tip's network-size estimate `estimate` (0: none).
 * At K, yes: the estimate isn't consulted. Below K, only when the n peers and the node cover the
 * estimate, `(n + 1) * F >= estimate`: a node below its sample size polls every peer only when its
 * peers are about the whole network, and with no estimate it opens no round. A round that may not
 * open polls nothing, moves no preference and freezes nothing. At a tip's arrival this is the
 * on or off decision; within a tip it pauses rounds. This is the one rule for "enough peers":
 * the core and the host both read it. */
constexpr bool may_freeze(std::uint32_t n, std::uint32_t k, std::uint32_t estimate) noexcept {
    if (n == 0) return false;
    if (n >= k) return true;
    if (estimate == 0) return false;
    return (std::uint64_t{n} + 1) * ESTIMATE_COVER_NUM >= std::uint64_t{estimate} * ESTIMATE_COVER_DEN;
}
/** §8.1 [v5.44]: a round that polls fewer peers than this needs every one of them: the root
 * succeeds and an item side wins only when all of them answer and agree, and a run qualifies
 * after `UNANIMOUS_RUN_LENGTH` such rounds in a row. From this many up, the table's row for the
 * number polled decides, as it does for K. */
inline constexpr std::uint32_t UNANIMOUS_BELOW{MIN_SAMPLE_SIZE};
/** §8.3 [v5.44, the owner's decision of 2026-12-13, superseding a length formula]: below
 * UNANIMOUS_BELOW polled, the root run and an item run alike qualify after this many unanimous
 * rounds in a row. The table's lengths are for fresh random samples; polling the same fixed
 * peers again adds no new evidence, and safety there rests on unanimity. */
inline constexpr std::uint32_t UNANIMOUS_RUN_LENGTH{3};
/** §8.1: whether a node may sample K peers. K is odd, so that no round can be a tie. A node also
 * needs its run table to cover K. */
constexpr bool valid_sample_size(std::uint32_t k) noexcept {
    return k >= MIN_SAMPLE_SIZE && k <= MAX_SAMPLE_SIZE && k % 2 == 1;
}
/** §§8.2,8.3: provisional v5.40 vote thresholds, derived from K and a. The default K of 37 (§8.1)
 * gives t_in=a+1=24, t_out=19 and a FINAL-in gate of 31. `k` is the number a round polled, and
 * t_in is at most k: below UNANIMOUS_BELOW, where a=k, staying IN takes every peer. */
struct VoteThresholds {
    std::uint32_t t_in{};
    std::uint32_t t_out{};
    std::uint32_t final_in_gate{};
};
constexpr VoteThresholds vote_thresholds(std::uint32_t k, std::uint32_t a) noexcept {
    const std::uint32_t five_sixths = (5 * k + 5) / 6;
    return {a + 1 < k ? a + 1 : k, k / 2 + 1, a > five_sixths ? a : five_sixths};
}
/** §8.2: the plurality floor when `conflict_plurality_floor` is zero. */
constexpr std::uint32_t default_plurality_floor(std::uint32_t k) noexcept { return k - k / 5; }
/** §8.2: largest counter difference outside and inside a conflict set. */
inline constexpr std::uint32_t VOTE_COUNTER_CAP{2};
inline constexpr std::uint32_t CONFLICT_COUNTER_CAP{8};
/** §8.3: which budget a run spends. */
enum class RunScope : std::uint8_t { item_side, root };
/** §8.3: immutable run table for one beta and epsilon, covering K in 3..max_k. Copies share
 * storage, and a table is safe to read from any thread. A default-constructed table is
 * empty and covers no K. */
class RunTable {
public:
    RunTable() noexcept;
    Rational beta() const noexcept;
    Rational epsilon() const noexcept;
    /** §8.3: largest covered K; 0 when empty. */
    std::uint32_t max_k() const noexcept;
    /** §8.3: 0 outside 3..max_k. */
    std::uint32_t threshold(std::uint32_t k) const noexcept;
    /** §8.3: e'_K(y); 0 outside the table or below threshold(k). */
    std::uint64_t score(std::uint32_t k, std::uint32_t y) const noexcept;
    /** §8.3: length at which every all-success path qualifies; lengths clamp here. 0 outside. */
    std::uint32_t max_run_length(std::uint32_t k, RunScope scope) const noexcept;
    /** §8.3: SHA-256 of the table's canonical bytes. */
    std::array<Byte, 32> digest() const noexcept;
private:
    friend ApiError build_run_table(Rational beta, Rational epsilon, std::uint32_t max_k, RunTable &out);
    struct Impl;
    std::shared_ptr<const Impl> impl_;
};
/** §8.3: the built-in table, for K in 3..64 at beta=1/5 and epsilon=10^-9. Its digest is
 * recorded only when two independently written generators agree (Stage B). */
const RunTable &default_run_table() noexcept;
/** §§8.3, 8.6 [v5.44]: the evidence of a round that polled n peers. From UNANIMOUS_BELOW up, the
 * table's row for n (`threshold`, `score`, `max_run_length`, `run_qualifies`). Below it, the
 * success threshold is n, a success scores 1, and a run qualifies at UNANIMOUS_RUN_LENGTH, for
 * the root and an item side alike; zero polled scores nothing and never qualifies. */
std::uint32_t round_threshold(const RunTable &table, std::uint32_t n) noexcept;
std::uint64_t round_score(const RunTable &table, std::uint32_t n, std::uint32_t y) noexcept;
std::uint32_t round_max_run_length(const RunTable &table, std::uint32_t n, RunScope scope) noexcept;
bool round_run_qualifies(const RunTable &table, std::uint32_t n, RunScope scope, std::uint64_t run_length,
                         std::uint64_t run_score) noexcept;
/** §8.3: run the integer procedure. Offline or at startup only; it may allocate and take
 * minutes. Returns invalid_argument, or infeasible beyond MAX_RUN_LENGTH or
 * MAX_RUN_TABLE_WORK, with `out` unchanged. Never called by the core. */
ApiError build_run_table(Rational beta, Rational epsilon, std::uint32_t max_k, RunTable &out);
/** §8.3: whether a run of this clamped length and integer score qualifies. A table lookup:
 * it cannot allocate or fail, and is false for any K or length outside the table. */
bool run_qualifies(const RunTable &table, std::uint32_t k, RunScope scope,
                   std::uint64_t run_length, std::uint64_t run_score) noexcept;
/** §8.5: the bound when `contested_bound` is zero. Provisional. */
inline constexpr std::uint32_t DEFAULT_CONTESTED_BOUND{30};
/** §6.9: normal round duration: min(max_duration, max(1, deadline_factor times the
 * threshold-th smallest of `estimates`)), with checked saturating arithmetic. */
ApiError normal_round_duration(std::span<const Time> estimates, std::uint32_t threshold,
                               std::uint32_t deadline_factor, Time max_duration,
                               Time &duration) noexcept;
/** §6.9: the next duration, computed at the next round start after its sample is drawn, so
 * `normal` is that sample's. `root_success`, the matches and `unanswered` are the ended
 * round's, with terminal slots excluded. Doubles up to max_duration exactly when there was no
 * root success and matches+unanswered reaches the threshold. Otherwise the larger of `normal`
 * and half of `current`. */
Time next_round_duration(Time current, Time normal, bool root_success,
                         std::uint32_t current_root_matches, std::uint32_t unanswered,
                         std::uint32_t threshold, Time max_duration) noexcept;
/** §8.1: portable draw of `k` distinct indices from [0,population) with the seeded
 * SplitMix64 stream of §1.4, advancing `state`. Output is in selection order. */
ApiError draw_sample(std::uint64_t &state, std::uint32_t population, std::uint32_t k,
                     std::vector<std::uint32_t> &out);
} // namespace snowstorm::v2
/** @} */
