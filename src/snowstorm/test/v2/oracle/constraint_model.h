// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §8.5 by brute force: W from stored preferences and the derived constraints.
#pragma once
#include "body_model.h"
#include <map>

namespace snowstorm_v2_oracle::constraint {
enum class Final : u8 { none, in, out };
struct Active {
    Body body;
    bool stored_in{};
    Final finality{Final::none};
    u64 count_in{}, count_out{};
    bool contested{};  ///< §8.5: this body's conflict set is contested at this node.
};
struct Result {
    std::set<Key> working;                  ///< W.
    std::set<Key> blocked_by_conflict;      ///< Stored IN or FINAL-in, removed by the conflict step.
    std::set<Key> blocked_by_dependency;    ///< Kept, then removed by closure.
    std::set<Key> preferred_stored_out;     ///< Kept while stored OUT: §8.5's preferred member.
    std::set<Key> not_contributing;         ///< Active, but its bucket contributes another body.
    std::vector<std::pair<Key, Key>> double_final_in;  ///< Unordered, lower key first; once each.
};
/** What §8.5 reads besides the active bodies. */
struct Context {
    /** Those of `tracked_outside` that are retired. A retired member removes the stored-OUT
     * candidates of its set. */
    std::set<Key> retired;
    /** §8.5: a bucket's adopted body, by ID. */
    std::map<u64, Key> adopted;
};
/** §5.1: conflict sets: connected components, with at least two members, of direct conflict
 * among tracked bodies that aren't frozen. */
std::vector<std::set<Key>> conflict_sets(std::span<const Body> tracked);
/** `prefix` is O_{k-1}. `tracked_outside` holds open or retired bodies: they are tracked, and so
 * are in-tip parents, but cannot be in O_{k-1} ∪ W. Dependency closure is found by enumerating
 * every subset of the conflict survivors when `brute_subset_limit` allows, and taking the unique
 * largest closed one. Beyond the limit, the iterative removal of the text is used instead. */
Result evaluate(std::span<const Active> active, std::span<const Body> prefix,
                std::span<const Body> tracked_outside = {}, std::size_t brute_subset_limit = 16,
                const Context &context = {});
/** §8.5's clock for one epoch, from what the node tracks at each round end. Set identity follows
 * members, and merged sets take the earlier clock. Immunity from a FINAL-in member is read at
 * the moment the bound is reached. */
class ContestClock {
public:
    explicit ContestClock(u32 bound = 30) : bound_(bound) {}
    /** Starts clocks for sets newly tracked, then counts one ended round. Returns the keys of
     * every contested body. `final_in` holds the FINAL-in bodies. */
    std::set<Key> round_end(std::span<const Body> tracked, const std::set<Key> &final_in);
    /** Starts clocks with no round ended, as when two members become tracked mid-round. */
    void observe(std::span<const Body> tracked);
    /** An idle cut keeps marks and clocks. Rollover and tip reset release them (§§5.5,11.3). */
    void reset();
    const std::set<Key> &contested() const { return contested_; }
private:
    u32 bound_;
    std::map<Key, u64> started_; ///< Rounds ended before this body's clock began.
    u64 ended_{};
    std::set<Key> contested_;
};
} // namespace snowstorm_v2_oracle::constraint
