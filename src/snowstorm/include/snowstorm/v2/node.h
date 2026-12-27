// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/evidence.h>
#include <snowstorm/v2/events.h>
#include <snowstorm/v2/limits.h>
#include <snowstorm/v2/sizing.h>
#include <snowstorm/v2/stats.h>
#include <snowstorm/v2/types.h>
#include <snowstorm/v2/wire.h>
/** @defgroup snowstorm_v2_node Snowstorm contract v4 node
 * CONTRACT ONLY: nothing in this header has a definition yet. It declares the v3 core:
 * a deterministic, single-owner, sans-IO state machine with bounded state. Nothing here
 * adds a block-validity rule, and no local result establishes finality.
 * @{
 */
namespace snowstorm::v2 {
/** §12: responder work allowance: one bucket per peer and one for the node. A poll is
 * charged its upper-bound cost in both before any work, and draws
 * REPLY_ABSTAIN(resource_limited) unless both can pay. Zero selects the derived default. */
struct ResponderBudget {
    std::uint64_t peer_units_per_second{};
    std::uint64_t peer_burst_units{};
    std::uint64_t poll_base_units{};
    std::uint64_t node_units_per_second{};
    std::uint64_t node_burst_units{};
};
/** §1.4: the complete configuration. Every field is validated at construction. */
struct Config {
    /** §8.3: adversary fraction used for the null; exact rational in [0,1/3). */
    Rational beta_max{1, 5};
    /** §8.3: error budget; exact rational in (0,1). */
    Rational epsilon{1, 1000000000};
    /** §12: M, in [1, MAX_SET_SIZE]. Storage follows what is tracked, never M. */
    std::uint64_t max_set_size{MAX_SET_SIZE};
    /** §6.9: multiplier on the threshold order statistic. */
    std::uint32_t deadline_factor{4};
    /** §6.9: cap on any round duration. A configurable starting value, not a measurement. */
    Time max_round_duration{16000000};
    /** §8.1: K, the pollable peers a round samples once there are that many; with fewer, a round
     * polls every one (`polled_peers`) when there are at least `min_polled` (`rounds_may_open`), and
     * none opens otherwise. Local to this node. Odd, from MIN_SAMPLE_SIZE to the largest K
     * `run_table` covers. */
    std::uint32_t sample_size{SAMPLE_SIZE};
    /** §8.1 [v5.44, the owner's second decision of 2026-12-13]: the fewest peers a round may poll; 0 means
     * `sample_size`, the value on every real network, where no round polls fewer than K. A test
     * lowers it, to at least 1, to exercise rounds below K. */
    std::uint32_t min_polled{};
    /** §8.3: covers `sample_size` for this beta_max and epsilon. Null selects
     * default_run_table(). The constructor never runs the generator. */
    std::shared_ptr<const RunTable> run_table;
    /** §1.6: the host's commitment. Required. */
    std::shared_ptr<const CommitmentFunction> commitment;
    /** §1.4: seed of the only randomness source. */
    std::uint64_t rng_seed{};
    /** §5.4: cut at freeze, at tip and when an idle cut is due. When false, only
     * EpochCutRequest cuts. */
    bool auto_cut{true};
    /** §5.4: smallest spacing of an automatic idle cut that returns no body. A cut whose
     * return step would return an active or retired body ignores it, so it never delays a
     * re-vote. No nonzero value is known safe: it delays a first selection by up to itself. */
    Time min_cut_interval{};
    /** §6.9: smallest spacing of round starts while the epoch is idle. */
    Time idle_poll_interval{1000000};
    /** §5.4: how long a run of repeated automatic idle cuts lasts before the next round is paced.
     * Zero paces from the first repeat. Provisional, and not run on the simulator. */
    Time repeat_cut_hold{4000000};
    /** §7.5: retries before a FINAL-in wait is abandoned. */
    std::uint32_t max_final_in_retries{3};
    /** §7.5: longest FINAL-in Pending veto before it is abandoned. */
    Time final_in_wait_limit{30000000};
    /** §7.5: longest wait for the TxAdmitted owed after an admitted outcome. */
    Time awaiting_admission_limit{30000000};
    /** §7.7: optional evidence gate. An owner decision, off by default: not shown safe. */
    bool evidence_gate{false};
    /** §8.5: rounds before an unresolved conflict set's outpoints are marked until the tip. Zero
     * selects DEFAULT_CONTESTED_BOUND, 30. A provisional default, for the owner to review. A longer bound makes §8.2's
     * sequential attack cheaper, so don't raise it casually. */
    std::uint32_t contested_bound{};
    /** §8.5: smallest time from a set's clock starting to its bound firing, a floor under the
     * bound's rounds. Zero turns it off. Provisional: on a fast network it gives an attacker more
     * rounds, untested, so don't raise it to cure a slow fetch. */
    Time contested_min_time{2000000};
    /** §8.2: smallest y+n at which the plurality moves a conflict member. Zero selects
     * `default_plurality_floor` for the K of each round end, 30 at K=37. A lower value is raised to
     * a, and a value above K turns the fallback off. Provisional, pending the owner's decision on
     * whether selective reply delay is in scope. It doesn't resist a fully omniscient delay
     * attacker. */
    std::uint32_t conflict_plurality_floor{};
    /** §6.12: the shortest gap between two repair requests served on one connection. Not measured. */
    Time repair_serve_interval{500000};
    /** §6.7: node-wide spacing of retained-reply retries. A placeholder, not measured. */
    Time rescue_interval{125000};
    /** §6.12: placeholder values, none measured. */
    std::uint32_t repair_concurrency{4};
    std::uint32_t repair_bucket_max{4};
    Time repair_peer_interval{10000000};
    /** §12: indexed spent-input limits. Zero selects the derived default. */
    std::uint64_t max_indexed_inputs{};
    std::uint64_t max_inputs_per_body{};
    /** §12: per-peer responder work allowance. */
    ResponderBudget responder_budget;
    /** §6.8: sizing defaults, the coding model and the policy. The policy is open: null
     * selects the built-in for either. */
    SizingConfig sizing;
    std::shared_ptr<const SizingModel> sizing_model;
    /** §6.8: the sizing state, which null gives to the built-in policy. */
    std::shared_ptr<SizingPolicy> sizing_policy;
};
/** §§1.1,1.2: one owner serializes every call. The core performs no IO, reads no clock,
 * keeps no outbound queue and calls no host service except the pure commitment. */
class SnowstormNode {
public:
    /** §1.4: an invalid or infeasible Config throws std::invalid_argument before protocol
     * allocation. */
    explicit SnowstormNode(Config config);
    ~SnowstormNode();
    SnowstormNode(SnowstormNode &&) noexcept;
    SnowstormNode &operator=(SnowstormNode &&) noexcept;
    SnowstormNode(const SnowstormNode &) = delete;
    SnowstormNode &operator=(const SnowstormNode &) = delete;
    /** §1.2: the only mutating entry point. Remote bytes never throw or assert. Backward
     * time returns no actions, sets last_error() and changes nothing. */
    Actions apply(const Event &event, Time now);
    /** §1.4: constant time. The result of the most recent apply: ok, or its failure. */
    ApiError last_error() const noexcept;
    /** §10: read-only value copy; may allocate; never part of a hot path. */
    Stats stats() const;
    /** §10: constant time. The monotone counters alone, for a host reading them often. */
    const Counters &counters() const noexcept;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace snowstorm::v2
/** @} */
