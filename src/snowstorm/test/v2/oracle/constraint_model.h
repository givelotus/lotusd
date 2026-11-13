// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §8.5 by brute force: W from stored preferences and the derived constraints.
#pragma once
#include "body_model.h"
#include <map>
#include <optional>

namespace snowstorm_v2_oracle::constraint {
enum class Final : u8 { none, in, out };
struct Active {
    Body body;
    bool stored_in{};
    Final finality{Final::none};
    u64 count_in{}, count_out{};
    bool contested{};  ///< §8.5: this body spends an outpoint marked at this node.
};
struct Result {
    std::set<Key> working;                  ///< W.
    std::set<Key> blocked_by_conflict;      ///< Any member the conflict step didn't keep, stored IN or OUT.
    std::set<Key> blocked_by_dependency;    ///< Has a parent's TxId with no body in O ∪ W, kept or not.
    std::set<Key> preferred_stored_out;     ///< Kept while stored OUT: none from v5.41, which keeps no stored-OUT member.
    std::vector<Key> kept;                  ///< v5.41 §8.5: what the conflict step kept, in candidate order.
    std::set<Key> not_contributing;         ///< Active, but its bucket contributes another body.
    std::set<Key> contested;                ///< Effectively OUT by a mark, which isn't blocked (§8.5).
    std::vector<std::pair<Key, Key>> double_final_in;  ///< Unordered, lower key first; once each.
};
/** What §8.5 reads besides the active bodies. */
struct Context {
    /** Those of `tracked_outside` that are retired. Unused from v5.41, where no stored-OUT member
     * is a candidate, so a retired member changes no candidate. */
    std::set<Key> retired;
    /** §8.5: a bucket's adopted body, by ID. */
    std::map<u64, Key> adopted;
    /** v5.41 §8.5: each conflict set's incumbent, as Incumbents keeps it. It comes after FINAL-in and
     * margin, and before the lower incarnation. */
    std::set<Key> incumbents;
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
/** v5.41 §8.5, "The incumbent": "When the conflict step keeps a member of a set that has no incumbent,
 * that member becomes the incumbent. Afterwards the incumbent changes only when the step keeps another
 * member and either that member strictly outranks it, FINAL-in where it isn't or, at the same FINAL-in
 * status, a larger count_in - count_out, or the incumbent is stored OUT." A member with no item counts as
 * stored OUT at margin 0. It survives closure, marks, the set leaving W and a freeze, and "ends only with
 * its body or its refused ID, or at tip reset". Merged sets keep their highest-ranked incumbent. A
 * caller forgets the incumbents a cut's return step returns (§5.4) and clears them at a tip. */
class Incumbents {
public:
    /** After an evaluation of `active` with `outside`, which got `result`. */
    void update(std::span<const Active> active, std::span<const Body> outside, const Result &result);
    void forget(const std::set<Key> &keys) {
        for (const auto &key : keys) keys_.erase(key);
    }
    void clear() { keys_.clear(); }
    const std::set<Key> &keys() const { return keys_; }
private:
    std::set<Key> keys_;
};
/** §8.5's marks and clocks, per spent outpoint, from tip reset to tip reset. Tracked bodies here
 * are those that aren't frozen, which is how §5.1 builds conflict sets. A record holds an
 * outpoint's clock and two bits. Marks and clocks don't move at rollover, an idle cut or the
 * return step, and a body that leaves doesn't release them. */
class MarkStore {
public:
    /** `min_time` is §8.5's contested_min_time. Zero, off, is the default here so a caller with no
     * clock has none. A node's default is 2 s, which set_class::Model takes. */
    explicit MarkStore(u32 bound = 30, u64 record_limit = UINT64_MAX, u64 min_time = 0) : bound_(bound), record_limit_(record_limit), min_time_(min_time) {}
    /** Time for what follows. A clock's first start reads it, and the bound tests it at round end. */
    void advance_time(u64 now) { now_ = now; }
    /** Starts a clock on each outpoint two of `tracked` spend, unless one is already running. */
    void observe(std::span<const Body> tracked);
    /** §8.7 step 3 for one ended round: `newly_final_in` lift their marks (exit 1), then every set
     * with no FINAL-in member at the bound marks all its shared outpoints. `final_in` holds every
     * FINAL-in body, including the new ones, and any frozen body in `tracked`. An outpoint with a
     * clock and one tracked spender is that body's set of one, and the bound still fires. */
    void round_end(std::span<const Body> tracked, std::span<const Body> newly_final_in, const std::set<Key> &final_in);
    /** §7.3: a hold_limit outcome's list, except an outpoint a live FINAL-in body spends and one
     * with two or more of `tracked` spending it. */
    void deny(std::span<const Outpoint> outpoints, std::span<const Body> tracked, std::span<const Body> live_final_in);
    /** §8.5 exit 1 alone: every mark on the outpoints `body` spends. */
    void lift(const Body &body);
    /** §8.5 exit 2: `admitted` has joined `tracked`. A denial bit on an outpoint this gives two
     * tracked spenders lifts, and a bound bit doesn't. The first such lift with a running clock
     * restarts it, once per outpoint per tip. With no running clock, one starts as in observe(),
     * and the restart stays unused. */
    void admitted(const Body &admitted, std::span<const Body> tracked);
    bool marked(const Outpoint &outpoint) const;
    bool bound_bit(const Outpoint &outpoint) const;
    bool denial_bit(const Outpoint &outpoint) const;
    /** §8.5: `body` spends a marked outpoint. A caller asks only for a body that isn't frozen. */
    bool contested(const Body &body) const;
    std::set<Key> contested_among(std::span<const Body> tracked) const;
    /** §8.5 at the limit: the members of each set with a shared outpoint that has no record, because
     * the table is full, while no member is in `final_or_frozen`. */
    std::set<Key> contested_with_no_record(std::span<const Body> tracked, const std::set<Key> &final_or_frozen) const;
    bool restart_bit(const Outpoint &outpoint) const;
    /** §12: marks refused at the record limit. */
    u64 dropped() const { return dropped_; }
    /** Tip reset, the only thing that clears everything. */
    void reset();
private:
    struct Record {
        std::optional<u64> clock; ///< Rounds ended before it started.
        std::optional<u64> first_started; ///< §8.5: set once, so a lift's restart doesn't move it.
        bool bound{}, denial{}, restarted{};
    };
    Record *record_for_mark(const Outpoint &outpoint);
    u32 bound_;
    u64 record_limit_;
    u64 min_time_;
    u64 now_{};
    std::map<Outpoint, Record> records_;
    u64 ended_{};
    u64 dropped_{};
};
} // namespace snowstorm_v2_oracle::constraint
