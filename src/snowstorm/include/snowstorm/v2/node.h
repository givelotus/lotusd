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
/** @defgroup snowstorm_v2_node Snowstorm contract v2 node
 * CONTRACT ONLY: nothing in this header has a definition yet. It declares the v2 core:
 * a deterministic, single-owner, sans-IO state machine with bounded state. Nothing here
 * adds a block-validity rule, and no local result establishes finality.
 * @{
 */
namespace snowstorm::v2 {
/** §12: per-peer responder work allowance. A poll whose cost exceeds the balance draws
 * REPLY_ABSTAIN(resource_limited). Zero selects the derived default of §12. */
struct ResponderBudget {
    std::uint64_t units_per_second{};
    std::uint64_t burst_units{};
};
/** §1.4: the complete configuration. Every field is validated at construction. */
struct Config {
    /** §8.3: adversary fraction used for the null; exact rational in [0,1/3). */
    Rational beta_max{1, 5};
    /** §8.3: error budget; exact rational in (0,1). */
    Rational epsilon{1, 1000000000};
    /** §12: M, in [1, floor((2^21-256)/8)]. */
    std::uint64_t max_set_size{};
    /** §8.1: upper limit on K, in [3,1024]. K=min(D,sample_size); D<3 opens no round. */
    std::uint32_t sample_size{32};
    /** §6.9: multiplier on the threshold order statistic. */
    std::uint32_t deadline_factor{4};
    /** §1.6: the host's commitment. Required. */
    std::shared_ptr<const CommitmentFunction> commitment;
    /** §1.4: seed of the only randomness source. */
    std::uint64_t rng_seed{};
    /** §5.4: cut at freeze and when idle. When false, only EpochCutRequest cuts. */
    bool auto_cut{true};
    /** §5.4: smallest spacing of automatic idle cuts. */
    Time min_cut_interval{};
    /** §6.9: smallest spacing of round starts while the epoch is idle. */
    Time idle_poll_interval{1000000};
    /** §7.5: enable the voting override of host policy refusal. */
    bool policy_override{};
    /** §7.5: resource or context retries before a FINAL-in wait is abandoned. */
    std::uint32_t max_override_retries{3};
    /** §7.5: longest FINAL-in Pending veto before it is abandoned. */
    Time final_in_wait_limit{30000000};
    /** §12: indexed spent-input limits. Zero selects the derived default. */
    std::uint64_t max_indexed_inputs{};
    std::uint64_t max_inputs_per_body{};
    /** §12: per-peer responder work allowance. */
    ResponderBudget responder_budget;
    /** §6.8: sizing defaults and the coding model. A null model selects the built-in. */
    SizingConfig sizing;
    std::shared_ptr<const SizingModel> sizing_model;
};
/** §§1.1,1.2: one owner serializes every call. The core performs no IO, reads no clock,
 * keeps no outbound queue and calls no host service except the pure commitment. */
class SnowstormNode {
public:
    /** §1.4: invalid Config throws std::invalid_argument before protocol allocation. */
    explicit SnowstormNode(Config config);
    ~SnowstormNode();
    SnowstormNode(SnowstormNode &&) noexcept;
    SnowstormNode &operator=(SnowstormNode &&) noexcept;
    SnowstormNode(const SnowstormNode &) = delete;
    SnowstormNode &operator=(const SnowstormNode &) = delete;
    /** §1.2: the only mutating entry point. Remote bytes never throw or assert. Backward
     * time returns no actions, sets last_api_error and changes nothing. */
    Actions apply(const Event &event, Time now);
    /** §7.5: pure query, on the owner's thread, immediately before a consensus-only
     * commit. Allow requires a live token, this exact hash and a current trigger. */
    AdmissionAuthorization admission_authorization(FetchId fetch_id, const TxHash &hash) const noexcept;
    /** §10: read-only value copy; may allocate; never part of a hot path. */
    Stats stats() const;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace snowstorm::v2
/** @} */
