// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§5.4,7.1,8.2-8.5 for one epoch, by the votes alone: which bodies are selected, what the node's
// items and W must be after each round. Graphs and vote scripts are data, so the same scenario
// runs here with no node (the self-tests) and against a node (T27). It never reads a node.
//
// A scenario stops when it reaches behaviour this reading does not pin (CONTRACT-QUESTIONS), so a
// comparison never demands more than the contract states. `stop_reason` says which.
#pragma once
#include "constraint_model.h"
#include "cut_model.h"
#include "vote_model.h"
#include <algorithm>
#include <array>
#include <map>
#include <string>

namespace snowstorm_v2_oracle::scenario {
/** One body: which earlier bodies it spends, and which shared outputs it also spends. */
struct BodySpec {
    std::vector<u32> parents;
    std::vector<u32> shared;
};
using Graph = std::vector<BodySpec>;
inline Hash32 tagged(u64 seed, u32 tag, u32 index) {
    Bytes bytes;
    for (unsigned i = 0; i < 8; ++i) bytes.push_back(static_cast<u8>(seed >> (8 * i)));
    for (unsigned i = 0; i < 4; ++i) bytes.push_back(static_cast<u8>(tag >> (8 * i)));
    for (unsigned i = 0; i < 4; ++i) bytes.push_back(static_cast<u8>(index >> (8 * i)));
    return sha256(bytes);
}
/** Bodies in graph order, incarnations 1.. in that order. Each has a unique confirmed input, so
 * a body conflicts only through `shared`, and a child's own output index avoids sibling conflicts. */
inline std::vector<Body> materialize(const Graph &graph, u64 seed, u64 k0, u64 k1) {
    std::vector<Body> bodies;
    for (u32 i = 0; i < graph.size(); ++i) {
        Body body;
        body.key = {tagged(seed, 1, i), tagged(seed, 2, i)};
        body.incarnation = i + 1;
        body.id = short_id(k0, k1, body.key.hash);
        body.inputs.push_back({tagged(seed, 3, i), 0});
        for (const auto pool : graph[i].shared) body.inputs.push_back({tagged(seed, 4, pool), 0});
        for (const auto parent : graph[i].parents) body.inputs.push_back({bodies[parent].key.txid, i + 1});
        std::sort(body.inputs.begin(), body.inputs.end());
        body.inputs.erase(std::unique(body.inputs.begin(), body.inputs.end()), body.inputs.end());
        bodies.push_back(std::move(body));
    }
    return bodies;
}
enum class Class : u8 { open, active, retired };
struct Entry {
    Body body;
    Class cls{Class::open};
    vote::ItemState item;
};
/** How often each rule decided something, so a suite can show what it reached. */
struct Coverage {
    u64 rounds{}, conflict_blocked{}, dependency_blocked{}, won_by_final{}, won_by_margin{}, won_by_order{};
    u64 double_final{}, final_in{}, final_out{}, unblocked{}, in_run_cleared{}, row_two{}, deferred_at_cut{}, stopped{};
    u64 active_out_at_cut{}, preferred_stored_out{}, contested{};
    void add(const Coverage &o) {
        rounds += o.rounds; conflict_blocked += o.conflict_blocked; dependency_blocked += o.dependency_blocked;
        won_by_final += o.won_by_final; won_by_margin += o.won_by_margin; won_by_order += o.won_by_order;
        double_final += o.double_final; final_in += o.final_in; final_out += o.final_out; unblocked += o.unblocked;
        in_run_cleared += o.in_run_cleared; row_two += o.row_two; deferred_at_cut += o.deferred_at_cut; stopped += o.stopped;
        active_out_at_cut += o.active_out_at_cut; preferred_stored_out += o.preferred_stored_out; contested += o.contested;
    }
};
class Scenario {
public:
    /** Bodies are all live at the epoch's first cut, with empty prefix. `contested_bound` is §8.5's default,
     * flat 30 from v5.37. These scenarios run at K=37, the only K (§8.1). */
    Scenario(u32 k, vote::RunLaw law, std::vector<Body> bodies, u32 contested_bound = 30)
        : k_(k), law_(std::move(law)), marks_(contested_bound) {
        // v5.41 §8.5: the bodies are tracked first, lower incarnation then lower TxKey (event 1), so the cut
        // visits each incumbent ahead of its rivals (§5.4), and the bodies it makes active arrive (events 1, 2).
        std::vector<Key> all;
        for (const auto &body : bodies) all.push_back(body.key);
        {
            constraint::Standing tracked;
            tracked.outside = bodies;
            incumbents_.arrive(tracked, all, {}, std::set<Key>(all.begin(), all.end()));
        }
        const auto cut = cut::select(bodies, {}, {}, {}, incumbents_.keys());
        const std::set<Key> selected(cut.selected.begin(), cut.selected.end());
        const std::set<Key> active_out(cut.active_out.begin(), cut.active_out.end());
        std::vector<Key> made_active;
        for (auto &body : bodies) {
            Entry entry;
            const bool out = active_out.contains(body.key);
            entry.cls = selected.contains(body.key) || out ? Class::active : Class::open;
            // §5.4: a selected body starts IN, and a body failing only rule 1 starts OUT.
            entry.item.stored_in = !out;
            coverage_.active_out_at_cut += out ? 1 : 0;
            coverage_.deferred_at_cut += entry.cls == Class::open ? 1 : 0;
            if (entry.cls == Class::active) made_active.push_back(body.key);
            entry.body = std::move(body);
            entries_.push_back(std::move(entry));
        }
        store_out(incumbents_.arrive(standing(), made_active, std::set<Key>(made_active.begin(), made_active.end())));
        evaluate();
    }
    /** §7.1 row 2 at reply time: an open body with support becomes active stored OUT, before step 2 reads
     * blocking (§8.5). It gets no vote this round. Returns those it activated. */
    std::set<Key> disclose(const std::map<u64, u32> &support) {
        std::set<Key> activated;
        for (auto &entry : entries_) {
            const auto it = support.find(entry.body.id);
            if (entry.cls != Class::open || it == support.end() || it->second == 0) continue;
            entry.cls = Class::active;
            entry.item = {};
            entry.item.stored_in = false;
            ++coverage_.row_two;
            activated.insert(entry.body.key);
        }
        if (!activated.empty()) {
            // v5.41 §8.5: a body a disclosure makes active arrives.
            store_out(incumbents_.arrive(standing(), std::vector<Key>(activated.begin(), activated.end()), activated));
            evaluate();
        }
        return activated;
    }
    /** One round where all K peers reply: `support[id]` of them assert the ID. Returns false if stopped. */
    bool round(const std::map<u64, u32> &support) {
        if (!stop_reason_.empty()) return false;
        ++coverage_.rounds;
        // §8.5: step 2 reads the state after every membership event, and doesn't see its own counter updates.
        const auto activated = disclose(support);
        const auto yes_of = [&](u64 id) {
            const auto it = support.find(id);
            return it == support.end() ? u32{0} : it->second;
        };
        const auto before = result_;
        // Stop rather than pin what the text leaves open (see the file comment).
        for (const auto &entry : entries_) {
            if (entry.cls != Class::active || entry.item.final_side != vote::Side::none || activated.contains(entry.body.key)) continue;
            const auto yes = yes_of(entry.body.id);
            if (yes < law_.a) continue;
            if (unpinned_in_success(entry)) return stop("an IN success whose effect the text does not pin");
        }
        const auto sets_before = tracked_sets();
        std::set<Key> final_before;
        for (const auto &entry : entries_) {
            if (entry.item.final_side == vote::Side::in) final_before.insert(entry.body.key);
        }
        for (auto &entry : entries_) {
            if (entry.cls != Class::active || entry.item.final_side != vote::Side::none || activated.contains(entry.body.key)) continue;
            const auto yes = yes_of(entry.body.id);
            const bool blocked = is_blocked(before, entry.body.key);
            const vote::RoundContext context{in_a_set(sets_before, entry.body.key)};
            auto counters_only = entry.item;
            counters_only.update_counters(k_, yes, k_ - yes, law_.a, context);
            entry.item.round(k_, yes, k_ - yes, law_, context);
            if (blocked) {
                // §8.5: a blocked item cannot gain IN confidence. Its counters are §8.2's.
                if (entry.item.final_side == vote::Side::in) {
                    entry.item.final_side = vote::Side::none;
                    entry.item.stored_in = counters_only.stored_in;
                }
                if (entry.item.run_side == vote::Side::in) entry.item.clear_run();
            }
            coverage_.final_in += entry.item.final_side == vote::Side::in ? 1 : 0;
            if (entry.item.final_side == vote::Side::out) {
                ++coverage_.final_out;
                entry.cls = Class::retired;
            }
        }
        // §8.7 step 3: marks lift for this round's FINAL-in, clocks at the bound mark, then §8.5 gives W.
        std::vector<Body> tracked, newly_final_in;
        std::set<Key> final_in;
        for (const auto &entry : entries_) {
            tracked.push_back(entry.body);
            if (entry.item.final_side != vote::Side::in) continue;
            final_in.insert(entry.body.key);
            if (!final_before.contains(entry.body.key)) newly_final_in.push_back(entry.body);
        }
        // v5.41 §8.5 event 3: after the round's tally and before W is computed.
        store_out(incumbents_.round_end(standing()));
        const auto contested_before = marks_.contested_among(tracked).size();
        marks_.round_end(tracked, newly_final_in, final_in);
        const auto contested_after = marks_.contested_among(tracked).size();
        coverage_.contested += contested_after > contested_before ? contested_after - contested_before : 0;
        evaluate();
        for (auto &entry : entries_) {
            const auto &key = entry.body.key;
            const bool blocked = is_blocked(result_, key);
            coverage_.unblocked += is_blocked(before, key) && !blocked ? 1 : 0;
            if (blocked && entry.item.final_side == vote::Side::none && entry.item.run_side == vote::Side::in) {
                entry.item.clear_run();
                ++coverage_.in_run_cleared;
            }
        }
        return stop_reason_.empty();
    }
    /** The same support with each unpinned IN success (see round()) lowered to a-1: a majority
     * with no run. A script using this reaches only behaviour the text states. */
    std::map<u64, u32> settled(std::map<u64, u32> support) const {
        // Judged as round() will judge it, after this round's disclosures.
        Scenario after_disclosure = *this;
        const auto activated = after_disclosure.disclose(support);
        for (const auto &entry : after_disclosure.entries_) {
            if (entry.cls != Class::active || entry.item.final_side != vote::Side::none || activated.contains(entry.body.key)) continue;
            const auto it = support.find(entry.body.id);
            if (it == support.end() || it->second < law_.a) continue;
            if (after_disclosure.unpinned_in_success(entry)) it->second = law_.a - 1;
        }
        return support;
    }
    const std::vector<Entry> &entries() const { return entries_; }
    const constraint::Result &result() const { return result_; }
    /** v5.41 §8.5: the incumbents the last evaluation read. */
    const std::set<Key> &evaluated_with() const { return evaluated_with_; }
    const Coverage &coverage() const { return coverage_; }
    const std::string &stop_reason() const { return stop_reason_; }
    u64 double_final_pairs() const { return result_.double_final_in.size(); }
private:
    std::vector<std::set<Key>> tracked_sets() const {
        std::vector<Body> tracked;
        for (const auto &entry : entries_) tracked.push_back(entry.body);
        return constraint::conflict_sets(tracked);
    }
    static bool in_a_set(const std::vector<std::set<Key>> &sets, const Key &key) {
        return std::any_of(sets.begin(), sets.end(), [&](const std::set<Key> &set) { return set.contains(key); });
    }
    /** §8.5: every member a conflict step didn't keep is blocked, and closure blocks the rest. */
    bool is_blocked(const constraint::Result &result, const Key &key) const {
        if (result.blocked_by_conflict.contains(key) || result.blocked_by_dependency.contains(key)) return true;
        // §8.5: a contested body isn't blocked by the conflict step, and its IN run goes on.
        if (result.contested.contains(key)) return false;
        return in_a_set(tracked_sets(), key) && !result.working.contains(key);
    }
    bool unpinned_in_success(const Entry &entry) const {
        return is_blocked(result_, entry.body.key) && entry.item.run_side == vote::Side::out; // Does it end the OUT run?
    }
    bool stop(std::string why) {
        stop_reason_ = std::move(why);
        ++coverage_.stopped;
        return false;
    }
    constraint::Standing standing() const {
        constraint::Standing s;
        for (const auto &entry : entries_) {
            if (entry.cls != Class::active) {
                s.outside.push_back(entry.body);
                continue;
            }
            constraint::Active value;
            value.body = entry.body;
            value.stored_in = entry.item.stored_in;
            value.finality = entry.item.final_side == vote::Side::in ? constraint::Final::in : constraint::Final::none;
            value.count_in = entry.item.count_in;
            value.count_out = entry.item.count_out;
            value.contested = marks_.contested(entry.body);
            s.active.push_back(std::move(value));
        }
        return s;
    }
    /** v5.41 §8.5: "A displaced body is stored OUT". */
    void store_out(const std::vector<Key> &displaced) {
        for (auto &entry : entries_) {
            if (std::find(displaced.begin(), displaced.end(), entry.body.key) != displaced.end()) entry.item.stored_in = false;
        }
    }
    void evaluate() {
        const auto s = standing();
        const auto &active = s.active;
        // v5.41 §8.5: the incumbent orders a tie, ahead of the lower incarnation. A computation of W reads
        // incumbency and changes none of it.
        constraint::Context context;
        context.incumbents = incumbents_.keys();
        evaluated_with_ = context.incumbents;
        result_ = constraint::evaluate(active, {}, s.outside, 16, context);
        coverage_.preferred_stored_out += result_.preferred_stored_out.size();
        coverage_.conflict_blocked += result_.blocked_by_conflict.size();
        coverage_.dependency_blocked += result_.blocked_by_dependency.size();
        classify(active);
        // More than one pair, or a third stored-IN body in conflict with a pair, is not pinned.
        if (result_.double_final_in.size() > 1) stop("more than one FINAL-in conflict pair");
        for (const auto &[left, right] : result_.double_final_in) {
            ++coverage_.double_final;
            for (const auto &value : active) {
                if (value.body.key == left || value.body.key == right || !value.stored_in) continue;
                const auto &l = entry_of(left).body;
                const auto &r = entry_of(right).body;
                if (directly_conflict(value.body, l) || directly_conflict(value.body, r)) stop("a third body conflicting with a FINAL-in pair");
            }
        }
    }
    const Entry &entry_of(const Key &key) const {
        return *std::find_if(entries_.begin(), entries_.end(), [&](const Entry &e) { return e.body.key == key; });
    }
    /** Which tiebreak kept each conflict's winner. */
    void classify(const std::vector<constraint::Active> &active) {
        for (const auto &loser : active) {
            if (!result_.blocked_by_conflict.contains(loser.body.key)) continue;
            for (const auto &winner : active) {
                if (&winner == &loser || !winner.stored_in || result_.blocked_by_conflict.contains(winner.body.key) || !directly_conflict(winner.body, loser.body)) continue;
                const auto margin = [](const constraint::Active &a) { return static_cast<__int128>(a.count_in) - a.count_out; };
                if ((winner.finality == constraint::Final::in) != (loser.finality == constraint::Final::in)) ++coverage_.won_by_final;
                else if (margin(winner) != margin(loser)) ++coverage_.won_by_margin;
                else ++coverage_.won_by_order; // v5.41 §8.5: the incumbent, then the lower incarnation.
            }
        }
    }
    u32 k_;
    vote::RunLaw law_;
    std::vector<Entry> entries_;
    constraint::Result result_;
    constraint::Incumbents incumbents_;
    std::set<Key> evaluated_with_;
    Coverage coverage_;
    std::string stop_reason_;
    constraint::MarkStore marks_;
};
/** Vote targets: each round's support for an item at K=37 (a=23, t_in=24, t_out=19, gate 31; §§8.2, 8.3), with every
 * other voter NO. K is odd, so a full sample always has a majority. Only y=37 reaches FINAL in three rounds. */
enum class Target : u8 { in_strong, in_weak, out, final_in, final_out, late_in, late_from_out };
inline constexpr std::array<Target, 5> ALL_TARGETS{Target::in_strong, Target::in_weak, Target::out, Target::final_in, Target::final_out};
/** Adds the pair of scripts that reach FINAL-in in one round, for §8.5's double FINAL-in: five
 * rounds with a NO majority and no run (n of 19 and 22, below a), then six unanimous. */
inline constexpr std::array<Target, 7> ALL_TARGETS_WITH_LATE{Target::in_strong, Target::in_weak, Target::out, Target::final_in, Target::final_out, Target::late_in, Target::late_from_out};
inline u32 support_for(Target target, u32 round) {
    switch (target) {
    case Target::in_strong: return 31; // The gate: an IN run, FINAL-in at the fifth round (5*146>=721).
    case Target::in_weak: return round % 2 == 0 ? 31 : 18; // 18 of 37: a NO majority, and OUT if stored IN.
    case Target::out: return 9;
    case Target::final_in: return 37;
    case Target::final_out: return 0;
    case Target::late_in: return round < 5 ? 18 : 37;
    case Target::late_from_out: return round < 5 ? 15 : 37;
    }
    return 0;
}
inline constexpr u32 TARGET_ROUNDS = 12;
/** All 2^(n choose 2) conflict patterns and, when `dependencies`, all parent patterns over `n`
 * bodies; `anchor` is added first, with no relation, so that W stays nonempty. */
inline std::vector<Graph> small_graphs(u32 n, bool dependencies) {
    std::vector<std::pair<u32, u32>> pairs;
    for (u32 a = 1; a <= n; ++a) {
        for (u32 b = a + 1; b <= n; ++b) pairs.emplace_back(a, b);
    }
    std::vector<Graph> graphs;
    const u32 limit = 1u << pairs.size();
    for (u32 conflicts = 0; conflicts < limit; ++conflicts) {
        for (u32 deps = 0; deps < (dependencies ? limit : 1u); ++deps) {
            Graph graph(n + 1);
            for (u32 p = 0; p < pairs.size(); ++p) {
                if (conflicts >> p & 1) {
                    graph[pairs[p].first].shared.push_back(p);
                    graph[pairs[p].second].shared.push_back(p);
                }
                if (deps >> p & 1) graph[pairs[p].second].parents.push_back(pairs[p].first);
            }
            graphs.push_back(std::move(graph));
        }
    }
    return graphs;
}
/** A random graph: body 0 is the unrelated anchor. Probabilities are per million. */
inline Graph random_graph(SplitMix64 &rng, u32 n, u32 parent_ppm, u32 conflict_ppm) {
    Graph graph(n + 1);
    u32 pool = 0;
    for (u32 b = 1; b <= n; ++b) {
        for (u32 a = 1; a < b; ++a) {
            if (rng.bounded(1000000) < parent_ppm) graph[b].parents.push_back(a);
            if (rng.bounded(1000000) < conflict_ppm) {
                graph[a].shared.push_back(pool);
                graph[b].shared.push_back(pool);
                ++pool;
            }
        }
    }
    return graph;
}
/** A round of random support: mostly sticky per item, with some of it near each threshold. */
inline std::map<u64, u32> random_support(SplitMix64 &rng, const std::vector<Body> &bodies, std::vector<Target> &mode, u32 k) {
    std::map<u64, u32> support;
    support[bodies[0].id] = k;
    for (std::size_t i = 1; i < bodies.size(); ++i) {
        if (rng.bounded(4) == 0) mode[i] = ALL_TARGETS[rng.bounded(ALL_TARGETS.size())];
        support[bodies[i].id] = rng.bounded(8) == 0 ? static_cast<u32>(rng.bounded(k + 1)) : support_for(mode[i], static_cast<u32>(rng.bounded(2)));
    }
    return support;
}
} // namespace snowstorm_v2_oracle::scenario
