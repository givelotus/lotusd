// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "constraint_model.h"
#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace snowstorm_v2_oracle::constraint {
namespace {
/** §§3.1,8.5: the TxIds of the child's in-tip parents. A variant of a parent has the same TxId. */
std::set<Hash32> parent_txids(const Body &child, std::span<const Active> active, std::span<const Body> prefix,
                              std::span<const Body> outside) {
    std::set<Hash32> parents;
    const auto consider = [&](const Body &candidate) {
        if (candidate.key != child.key && spends(child, candidate)) parents.insert(candidate.key.txid);
    };
    for (const auto &a : active) consider(a.body);
    for (const auto &b : prefix) consider(b);
    for (const auto &b : outside) consider(b);
    return parents;
}
__int128 margin(const Active &a) { return static_cast<__int128>(a.count_in) - a.count_out; }
} // namespace

std::vector<std::set<Key>> conflict_sets(std::span<const Body> tracked) {
    std::vector<std::size_t> parent(tracked.size());
    for (std::size_t i = 0; i < parent.size(); ++i) parent[i] = i;
    const auto find = [&](std::size_t i) {
        while (parent[i] != i) i = parent[i] = parent[parent[i]];
        return i;
    };
    // Two bodies conflict when they share an input, so one union per spender of each outpoint.
    std::map<Outpoint, std::size_t> first_spender;
    for (std::size_t i = 0; i < tracked.size(); ++i) {
        for (const auto &input : tracked[i].inputs) {
            const auto [found, inserted] = first_spender.try_emplace(input, i);
            if (!inserted) parent[find(i)] = find(found->second);
        }
    }
    std::map<std::size_t, std::set<Key>> groups;
    for (std::size_t i = 0; i < tracked.size(); ++i) groups[find(i)].insert(tracked[i].key);
    std::vector<std::set<Key>> out;
    for (auto &[root, group] : groups) {
        if (group.size() >= 2) out.push_back(std::move(group));
    }
    return out;
}
void MarkStore::observe(std::span<const Body> tracked) {
    std::map<Outpoint, u32> spenders;
    for (const auto &body : tracked) {
        for (const auto &input : body.inputs) ++spenders[input];
    }
    for (const auto &[outpoint, count] : spenders) {
        if (count < 2) continue;
        const auto found = records_.find(outpoint);
        if (found != records_.end()) {
            if (!found->second.clock) found->second.clock = ended_;
            if (!found->second.first_started) found->second.first_started = now_;
        } else if (records_.size() < record_limit_) {
            // §12's limit on a clock is unspecified beyond "refused": no count is kept for it here.
            records_[outpoint].clock = ended_;
            records_[outpoint].first_started = now_;
        }
    }
}
void MarkStore::round_end(std::span<const Body> tracked, std::span<const Body> newly_final_in, const std::set<Key> &final_in) {
    observe(tracked);
    ++ended_;
    for (const auto &body : newly_final_in) lift(body);
    for (const auto &set : conflict_sets(tracked)) {
        if (std::any_of(set.begin(), set.end(), [&](const Key &key) { return final_in.contains(key); })) continue;
        // The set's shared outpoints: those two of its members spend.
        std::map<Outpoint, u32> spenders;
        for (const auto &body : tracked) {
            if (!set.contains(body.key)) continue;
            for (const auto &input : body.inputs) ++spenders[input];
        }
        std::optional<u64> earliest, first_started;
        for (const auto &[outpoint, count] : spenders) {
            if (count < 2) continue;
            const auto found = records_.find(outpoint);
            if (found == records_.end() || !found->second.clock) continue;
            earliest = earliest ? std::min(*earliest, *found->second.clock) : *found->second.clock;
            // §8.5: "A set's time is that of its earliest clock, as for its rounds", and a restart doesn't move it.
            first_started = first_started ? std::min(*first_started, *found->second.first_started) : *found->second.first_started;
        }
        if (!earliest || ended_ - *earliest < bound_ || now_ - *first_started < min_time_) continue;
        for (const auto &[outpoint, count] : spenders) {
            if (count < 2) continue;
            // An outpoint carrying a denial bit takes no bound bit, since its body is already out.
            if (denial_bit(outpoint)) continue;
            if (auto *record = record_for_mark(outpoint)) record->bound = true;
        }
    }
    // A clock runs on with one spender left: that body is a set of one for the bound's conditions.
    std::map<Outpoint, std::vector<const Body *>> spenders;
    for (const auto &body : tracked) {
        for (const auto &input : body.inputs) spenders[input].push_back(&body);
    }
    for (auto &[outpoint, record] : records_) {
        if (!record.clock || record.denial || ended_ - *record.clock < bound_ || now_ - *record.first_started < min_time_) continue;
        const auto found = spenders.find(outpoint);
        if (found == spenders.end() || found->second.size() != 1) continue;
        if (!final_in.contains(found->second.front()->key)) record.bound = true;
    }
}
MarkStore::Record *MarkStore::record_for_mark(const Outpoint &outpoint) {
    const auto found = records_.find(outpoint);
    if (found != records_.end()) return &found->second;
    if (records_.size() >= record_limit_) {
        ++dropped_;
        return nullptr;
    }
    return &records_[outpoint];
}
void MarkStore::deny(std::span<const Outpoint> outpoints, std::span<const Body> tracked, std::span<const Body> live_final_in) {
    for (const auto &outpoint : outpoints) {
        const auto spenders = std::count_if(tracked.begin(), tracked.end(), [&](const Body &body) {
            return std::find(body.inputs.begin(), body.inputs.end(), outpoint) != body.inputs.end();
        });
        if (spenders >= 2) continue;
        const bool spent_by_final_in = std::any_of(live_final_in.begin(), live_final_in.end(), [&](const Body &body) {
            return std::find(body.inputs.begin(), body.inputs.end(), outpoint) != body.inputs.end();
        });
        if (spent_by_final_in) continue;
        if (auto *record = record_for_mark(outpoint)) record->denial = true;
    }
}
void MarkStore::lift(const Body &body) {
    for (const auto &input : body.inputs) {
        const auto found = records_.find(input);
        if (found != records_.end()) found->second.bound = found->second.denial = false;
    }
}
void MarkStore::admitted(const Body &admitted, std::span<const Body> tracked) {
    for (const auto &input : admitted.inputs) {
        const auto found = records_.find(input);
        if (found == records_.end() || !found->second.denial) continue;
        const auto spenders = std::count_if(tracked.begin(), tracked.end(), [&](const Body &body) {
            return std::find(body.inputs.begin(), body.inputs.end(), input) != body.inputs.end();
        });
        if (spenders < 2) continue;
        found->second.denial = false;
        if (found->second.clock && !found->second.restarted) {
            found->second.clock = ended_;
            found->second.restarted = true;
        }
    }
    observe(tracked);
}
bool MarkStore::bound_bit(const Outpoint &outpoint) const {
    const auto found = records_.find(outpoint);
    return found != records_.end() && found->second.bound;
}
bool MarkStore::denial_bit(const Outpoint &outpoint) const {
    const auto found = records_.find(outpoint);
    return found != records_.end() && found->second.denial;
}
bool MarkStore::marked(const Outpoint &outpoint) const { return bound_bit(outpoint) || denial_bit(outpoint); }
bool MarkStore::contested(const Body &body) const {
    return std::any_of(body.inputs.begin(), body.inputs.end(), [&](const Outpoint &input) { return marked(input); });
}
std::set<Key> MarkStore::contested_among(std::span<const Body> tracked) const {
    std::set<Key> out;
    for (const auto &body : tracked) {
        if (contested(body)) out.insert(body.key);
    }
    return out;
}
std::set<Key> MarkStore::contested_with_no_record(std::span<const Body> tracked, const std::set<Key> &final_or_frozen) const {
    std::set<Key> out;
    if (records_.size() < record_limit_) return out;
    for (const auto &set : conflict_sets(tracked)) {
        if (std::any_of(set.begin(), set.end(), [&](const Key &key) { return final_or_frozen.contains(key); })) continue;
        std::map<Outpoint, u32> spenders;
        for (const auto &body : tracked) {
            if (!set.contains(body.key)) continue;
            for (const auto &input : body.inputs) ++spenders[input];
        }
        const bool unrecorded = std::any_of(spenders.begin(), spenders.end(), [&](const auto &entry) {
            return entry.second >= 2 && !records_.contains(entry.first);
        });
        if (unrecorded) out.insert(set.begin(), set.end());
    }
    return out;
}
bool MarkStore::restart_bit(const Outpoint &outpoint) const {
    const auto found = records_.find(outpoint);
    return found != records_.end() && found->second.restarted;
}
void Incumbents::update(std::span<const Active> active, std::span<const Body> outside, const Result &result) {
    std::vector<Body> tracked;
    std::map<Key, const Active *> by_key;
    for (const auto &a : active) {
        tracked.push_back(a.body);
        by_key[a.body.key] = &a;
    }
    for (const auto &b : outside) tracked.push_back(b);
    std::map<Key, u64> incarnation;
    for (const auto &b : tracked) incarnation[b.key] = b.incarnation;
    // "ends only with its body": an incumbent no longer tracked ends.
    for (auto it = keys_.begin(); it != keys_.end();) it = incarnation.contains(*it) ? std::next(it) : keys_.erase(it);
    // The rank: FINAL-in, then margin. A body that isn't active has no item, so it ranks as an item with none.
    const auto rank = [&](const Key &key) {
        const auto found = by_key.find(key);
        if (found == by_key.end()) return std::pair<bool, __int128>{false, 0};
        return std::pair<bool, __int128>{found->second->finality == Final::in, margin(*found->second)};
    };
    // "or the incumbent is stored OUT ... A member with no item, an open body or one a freeze or cut has
    // just returned, counts as stored OUT and ranks at margin 0." FINAL-in sets stored IN (§8.3).
    const auto stored_out = [&](const Key &key) {
        const auto found = by_key.find(key);
        return found == by_key.end() || !(found->second->stored_in || found->second->finality == Final::in);
    };
    const auto sets = conflict_sets(tracked);
    for (const auto &set : sets) {
        // "When sets merge, the highest-ranked of their incumbents stays, by the order above".
        std::vector<Key> held;
        for (const auto &key : set) {
            if (keys_.contains(key)) held.push_back(key);
        }
        if (held.size() < 2) continue;
        std::sort(held.begin(), held.end(), [&](const Key &a, const Key &b) {
            if (rank(a) != rank(b)) return rank(a) > rank(b);
            return incarnation.at(a) < incarnation.at(b);
        });
        for (std::size_t i = 1; i < held.size(); ++i) keys_.erase(held[i]);
    }
    for (const auto &key : result.kept) {
        const auto set = std::find_if(sets.begin(), sets.end(), [&](const std::set<Key> &s) { return s.contains(key); });
        if (set == sets.end()) continue;
        const auto held = std::find_if(set->begin(), set->end(), [&](const Key &k) { return keys_.contains(k); });
        if (held == set->end()) {
            keys_.insert(key);
        } else if (*held != key && (rank(key) > rank(*held) || stored_out(*held))) {
            keys_.erase(*held);
            keys_.insert(key);
        }
    }
}

void MarkStore::reset() {
    records_.clear();
    ended_ = 0;
}

Result evaluate(std::span<const Active> active, std::span<const Body> prefix, std::span<const Body> outside,
                std::size_t limit, const Context &context) {
    Result result;
    for (const auto &a : active) {
        if (a.finality == Final::out) throw std::invalid_argument("a FINAL-out body is retired, not active");
    }
    std::set<Key> frozen;
    std::set<Hash32> frozen_txids;
    for (const auto &b : prefix) {
        frozen.insert(b.key);
        frozen_txids.insert(b.key.txid);
    }
    // §5.1: the sets are over tracked bodies that aren't frozen, including open and retired ones.
    std::vector<Body> tracked;
    for (const auto &a : active) tracked.push_back(a.body);
    for (const auto &b : outside) tracked.push_back(b);
    const auto sets = conflict_sets(tracked);
    const auto set_of = [&](const Key &key) -> const std::set<Key> * {
        for (const auto &set : sets) {
            if (set.contains(key)) return &set;
        }
        return nullptr;
    };
    const auto final_in = [](const Active &a) { return a.finality == Final::in; };
    // Both FINAL-in and directly conflicting: emit once, keep neither.
    std::set<Key> dropped;
    for (std::size_t i = 0; i < active.size(); ++i) {
        for (std::size_t j = i + 1; j < active.size(); ++j) {
            if (final_in(active[i]) && final_in(active[j]) && directly_conflict(active[i].body, active[j].body)) {
                auto pair = std::minmax(active[i].body.key, active[j].body.key);
                result.double_final_in.emplace_back(pair.first, pair.second);
                dropped.insert(active[i].body.key);
                dropped.insert(active[j].body.key);
            }
        }
    }
    const auto conflicts_with_prefix = [&](const Body &body) {
        return std::any_of(prefix.begin(), prefix.end(), [&](const Body &f) { return directly_conflict(body, f); });
    };
    // §8.5 one body per bucket. A bucket's eligible bodies are read as those not contested and not
    // directly conflicting with O_{k-1}; see CONTRACT-QUESTIONS.
    std::map<u64, const Active *> contributing;
    for (const auto &a : active) {
        const auto adopted = context.adopted.find(a.body.id);
        if (adopted != context.adopted.end()) {
            if (adopted->second == a.body.key) contributing[a.body.id] = &a;
            continue;
        }
        if (a.contested || conflicts_with_prefix(a.body)) continue;
        const auto current = contributing.find(a.body.id);
        if (current == contributing.end() || a.body.key < current->second->body.key) contributing[a.body.id] = &a;
    }
    const auto contributes = [&](const Active &a) {
        const auto found = contributing.find(a.body.id);
        return found != contributing.end() && found->second == &a;
    };
    // Bodies under an ID with no contributor stay blocked below, by what made them ineligible.
    const auto bucket_has_contributor = [&](const Active &a) { return contributing.contains(a.body.id); };
    std::vector<const Active *> candidates;
    for (const auto &a : active) {
        if (bucket_has_contributor(a) && !contributes(a)) {
            result.not_contributing.insert(a.body.key);
            continue;
        }
        const auto *set = set_of(a.body.key);
        // v5.41 §8.5: "A stored-OUT member is never a candidate, whatever its votes".
        const bool candidate = a.stored_in || final_in(a);
        // §8.5: not a candidate, and not blocked by the conflict step either, so its run goes on.
        if (a.contested) {
            result.contested.insert(a.body.key);
            continue;
        }
        if (candidate) candidates.push_back(&a);
        // §8.5: "every other member" of a set is blocked, so that includes one that can't be a candidate.
        else if (set != nullptr) result.blocked_by_conflict.insert(a.body.key);
    }
    std::sort(candidates.begin(), candidates.end(), [&](const Active *a, const Active *b) {
        if (final_in(*a) != final_in(*b)) return final_in(*a);
        if (margin(*a) != margin(*b)) return margin(*a) > margin(*b);
        // v5.41 §8.5: "then the set's incumbent, then the body this node admitted first, by lower
        // incarnation". TxKey orders only two refused IDs, which this model doesn't see.
        const bool ia = context.incumbents.contains(a->body.key), ib = context.incumbents.contains(b->body.key);
        if (ia != ib) return ia;
        if (a->body.incarnation != b->body.incarnation) return a->body.incarnation < b->body.incarnation;
        return a->body.key < b->body.key;
    });
    std::vector<const Active *> kept;
    for (const auto *candidate : candidates) {
        const auto &body = candidate->body;
        bool ok = !dropped.contains(body.key) && !conflicts_with_prefix(body);
        for (const auto *k : kept) ok = ok && !directly_conflict(body, k->body);
        // §8.5: and no other live FINAL-in body, kept or not. `dropped` holds only the pairs themselves.
        for (const auto &a : active) ok = ok && (&a == candidate || !final_in(a) || !directly_conflict(body, a.body));
        if (ok) {
            kept.push_back(candidate);
            result.kept.push_back(body.key);
            if (!candidate->stored_in) result.preferred_stored_out.insert(body.key);
        } else {
            result.blocked_by_conflict.insert(body.key);
        }
    }
    // Dependency closure, by TxId (§3.1): any body with a parent's TxId in O_{k-1} ∪ W meets it.
    std::map<Key, std::set<Hash32>> parents;
    std::map<Key, Hash32> txid_of;
    for (const auto *k : kept) {
        parents[k->body.key] = parent_txids(k->body, active, prefix, outside);
        txid_of[k->body.key] = k->body.key.txid;
    }
    const auto met = [&](const std::set<Key> &set, const Hash32 &txid) {
        if (frozen_txids.contains(txid)) return true;
        return std::any_of(set.begin(), set.end(), [&](const Key &key) { return txid_of.at(key) == txid; });
    };
    const auto closed = [&](const std::set<Key> &set) {
        for (const auto &member : set) {
            for (const auto &parent : parents.at(member)) {
                if (!met(set, parent)) return false;
            }
        }
        return true;
    };
    std::set<Key> best;
    if (kept.size() <= limit) {
        // Enumerate every subset. A union of closed sets is closed, so the largest is unique,
        // and it contains every other closed subset.
        const u64 total = u64{1} << kept.size();
        for (u64 mask = 0; mask < total; ++mask) {
            std::set<Key> subset;
            for (std::size_t i = 0; i < kept.size(); ++i) {
                if (mask >> i & 1) subset.insert(kept[i]->body.key);
            }
            if (subset.size() > best.size() && closed(subset)) best = std::move(subset);
        }
    } else {
        for (const auto *k : kept) best.insert(k->body.key);
        for (bool changed = true; changed;) {
            changed = false;
            for (auto it = best.begin(); it != best.end();) {
                const auto &ps = parents.at(*it);
                const bool violates = std::any_of(ps.begin(), ps.end(), [&](const Hash32 &p) { return !met(best, p); });
                if (violates) {
                    it = best.erase(it);
                    changed = true;
                } else {
                    ++it;
                }
            }
        }
    }
    result.working = best;
    // §8.5: closure blocks every child it names, kept or not, stored IN or OUT, contested or not.
    for (const auto &a : active) {
        if (best.contains(a.body.key) || (bucket_has_contributor(a) && !contributes(a))) continue;
        const auto missing = parent_txids(a.body, active, prefix, outside);
        if (std::any_of(missing.begin(), missing.end(), [&](const Hash32 &parent) { return !met(best, parent); })) {
            result.blocked_by_dependency.insert(a.body.key);
        }
    }
    return result;
}
} // namespace snowstorm_v2_oracle::constraint
