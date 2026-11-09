// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§6.6,6.9,8.1-8.4,8.6: observations, majority counters, runs and durations, derived from
// what crossed the wire in one round rather than from anything a node reports.
#pragma once
#include <map>
#include <set>
#include "capture_model.h"
#include <functional>
#include <optional>

namespace snowstorm_v2_oracle::vote {
using capture::IdSet;
enum class Vote : u8 { abstain, yes, no };
/** §6.5: one captured record: A_cap member or Pending, with its candidate bit. */
struct Captured {
    IdSet a_cap;
    IdSet candidates;   ///< IDs(W) at capture.
    IdSet pending;      ///< Pending IDs at capture.
    IdSet all() const;
};
using Votes = std::map<u64, Vote>;
/** §6.6: a verified MATCH: YES on captured candidates, NO on all other captured items. */
Votes votes_for_match(const Captured &capture);
/** §6.6: `asserted` is the peer's Ŵ_j. A captured item votes YES exactly when it is in it. */
Votes votes_for_asserted(const Captured &capture, const IdSet &asserted);
/** §6.6: DIFF: Ŵ_j=B_j\X_j. Assumes lists, set size and basis_check have been validated. */
Votes votes_for_diff(const Captured &capture, std::span<const u64> wanted, std::span<const u64> missing,
                     std::span<const u64> exclusions);
/** §6.6: fully decoded REPLY: Ŝ_j=(Ref∪D⁺)\D⁻. nullopt: terminal (|Ŝ_j|!=set_size or X⊄Ŝ_j). */
std::optional<Votes> votes_for_full_reply(const Captured &capture, const IdSet &ref, const IdSet &positives,
                                          const IdSet &negatives, std::span<const u64> exclusions, u64 set_size);
/** §6.6: partially decoded REPLY. */
Votes votes_for_partial_reply(const Captured &capture, const IdSet &positives, const IdSet &negatives,
                              std::span<const u64> exclusions);

/** §8.3 callbacks, so this model takes its thresholds from whichever table a test supplies. */
struct RunLaw {
    u32 a{};                                       ///< success_threshold(K).
    std::function<u64(u32 y)> score;               ///< e'_K(y).
    std::function<bool(u64 r, u64 sum)> qualifies; ///< With r, sum already clamped.
    u64 run_max{};                                 ///< R of this scope.
};
enum class Side : u8 { none, in, out };
/** §§8.2,8.3: the derived thresholds, with `a` from whichever table the caller holds. */
struct Thresholds {
    u32 t_in{};  ///< a at K of 8 or less, a+1 from K=9.
    u32 t_out{}; ///< floor(K/2)+1.
    u32 gate{};  ///< max(a, ceil(5K/6)): FINAL-in's gate.
};
Thresholds thresholds(u32 k, u32 a);
/** §8.5: the bound `contested_bound` zero selects: max(30, L+18), where L is the smallest root run
 * length that qualifies with every round at y=K-floor(K/5), or at y=K if that never does. 0 if
 * neither does. */
u32 default_contested_bound(u32 k, const RunLaw &root);
inline constexpr u64 COUNTER_CAP = 2;          ///< §8.2: outside a conflict set.
inline constexpr u64 CONFLICT_COUNTER_CAP = 8; ///< §8.2: in a conflict set.
/** What §8.2's update reads beyond the votes. Both default to the plain case. */
struct RoundContext {
    bool in_conflict_set{};
    /** §8.2 D19: the round sampled every pollable peer and its one bounded(2) drew 0. The caller
     * draws, since it holds the node's stream; a round with n<D draws nothing. */
    bool coin_skips{};
    /** §8.2: `conflict_plurality_floor`. Zero selects K-floor(K/5), a lower value is raised to a,
     * and a value above K turns the third branch off. Provisional. */
    u32 plurality_floor{};
};
/** §§8.2-8.4: one item lifetime. */
struct ItemState {
    bool stored_in{};
    u64 count_in{}, count_out{};
    Side run_side{Side::none};
    u64 run_length{}, run_score{};
    Side final_side{Side::none};
    /** §§8.2-8.4: one round with `yes` and `no` votes, against latched K. */
    void round(u32 k, u32 yes, u32 no, const RunLaw &item_law, RoundContext context = {});
    /** §8.2 alone, with no effect on runs or FINAL. */
    void update_counters(u32 k, u32 yes, u32 no, u32 a, RoundContext context = {});
    /** §8.3: a change of K clears a nonterminal run and never the counters. */
    void clear_run();
};
/** §8.6: one root run. A round with `matches` on an unchanged root. */
struct RootRun {
    u64 length{}, score{};
    void round(u32 matches, const RunLaw &root_law);
    bool qualifies(const RunLaw &root_law) const;
    void clear();
};
/** §8.1: K latch. */
struct Latch {
    u32 sample_size{};
    u32 k{};               ///< 0 until latched.
    bool relatch{};        ///< A performed idle cut is waiting for the next round's start.
    /** Tip, rollover: K is unset and set at the next round's start. No run exists, so setting
     * it there clears nothing. */
    void reset();
    /** §8.1 from v5.28 (the owner's decision on Q1): a performed idle cut keeps item runs, and K
     * is set again, to min(D,sample_size), at the next round's start. */
    void idle_cut();
    /** §8.1: at a round start, set K if unset or after an idle cut, else K=min(K,D). True if that
     * changed a latched K: a lowering anywhere, or a change at the first round after an idle cut
     * (§5.4 Return step), which clears nonterminal runs and keeps the counters. */
    bool at_round_start(u32 d);
    /** §8.1: peers to sample: always K, with no unsampled places. */
    u32 sampled() const { return k; }
};
/** §6.9: the threshold-th smallest of `estimates`, times factor, within [1,cap]. */
std::int64_t normal_duration(std::vector<std::int64_t> estimates, u32 threshold, u32 factor, std::int64_t cap);
/** §6.9: next duration, computed from the ended round and the next sample's normal. */
std::int64_t next_duration(std::int64_t previous, std::int64_t normal, bool root_success, u32 matches, u32 unanswered,
                           u32 threshold, std::int64_t cap);
/** §6.9: impute unmeasured sampled peers: the upper median of measured ones, else its rtt. */
std::vector<std::int64_t> impute(const std::vector<std::optional<std::int64_t>> &measured, const std::vector<std::int64_t> &rtt);
/** §6.9: earliest start of the next round after one ended at `ended`. `catchup_interval` is
 * catchup_poll_interval or catchup_standing_interval in catch-up (§6.11), and 0 otherwise. */
std::int64_t next_round_start(std::int64_t round_start, std::int64_t duration, std::int64_t ended, bool any_observation,
                              bool idle, std::int64_t idle_poll_interval, std::int64_t catchup_interval = 0);
/** §6.11: a count of slots that fires the catch-up trigger: more than K-a. The same count makes a
 * round one of `prefix_isolated_rounds` (§10). */
inline bool past_catchup_trigger(u32 slots, u32 k, u32 a) { return slots > k - a; }
/** §6.11 "Yielding to the network", from the v5.29 and v5.30 text. These change because the owner
 * changed the rule (H1, and v5.30's symmetric yield), not to match an implementation. */
namespace yield {
enum class Direction : u8 { in, out };
/** Candidates: the IDs of `eligible` (FINAL-out here this epoch, retired or a marker, or an in-rival)
 * that at least `a` of the latest ordinary catch-up round's decoded mode=2 replies list as a
 * committed positive. One entry of `decoded_listings` per decoded reply, without the IDs its exclusion
 * list names (v5.31, B5); nothing accumulates. */
std::set<u64> candidates(const std::vector<std::set<u64>> &decoded_listings, u32 a, const std::set<u64> &eligible);
/** A trial round: in catch-up, no live root run, at least one ready candidate (v5.31, C1), the yield
 * root differs from the working root, and the previous round wasn't a trial without success (which
 * makes the next round capture the working root, so trials are at most every other round while the
 * working root draws none). */
bool trial_round(bool in_catchup, bool live_root_run, bool any_ready, bool yield_root_differs, bool previous_was_failed_trial);
/** The counter rule for a ready candidate or a follower: stored IN, count_out kept, count_in =
 * count_out + cap, run cleared, nonfinal. A candidate already FINAL-in keeps its state (S2):
 * `keep_final_in`. */
void take_in(ItemState &item, u64 cap, bool keep_final_in = false);
/** The mirror rule for a direct rival taken OUT, FINAL-in or not: stored OUT, count_in kept,
 * count_out = count_in + cap, run cleared, nonfinal. */
void take_out(ItemState &item, u64 cap);
/** S1: within a tip no yield moves an ID against the direction an earlier yield moved it. */
struct Directions {
    std::map<u64, Direction> moved;
    bool allows(u64 id, Direction direction) const;
    void record(u64 id, Direction direction) { moved[id] = direction; }
    void tip() { moved.clear(); }
};
} // namespace yield
} // namespace snowstorm_v2_oracle::vote
