// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "constraint_model.h"
#include <algorithm>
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
        while (parent[i] != i) i = parent[i];
        return i;
    };
    for (std::size_t i = 0; i < tracked.size(); ++i) {
        for (std::size_t j = i + 1; j < tracked.size(); ++j) {
            if (directly_conflict(tracked[i], tracked[j])) parent[find(i)] = find(j);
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
void ContestClock::observe(std::span<const Body> tracked) {
    const auto sets = conflict_sets(tracked);
    for (const auto &set : sets) {
        // A set's clock is its earliest member's, so a merged set takes the earlier clock.
        u64 earliest = ended_;
        for (const auto &key : set) {
            const auto found = started_.find(key);
            if (found != started_.end()) earliest = std::min(earliest, found->second);
        }
        for (const auto &key : set) started_[key] = earliest;
        // §8.5: a later body joining the set takes the mark.
        const bool marked = std::any_of(set.begin(), set.end(), [&](const Key &key) { return contested_.contains(key); });
        if (marked) contested_.insert(set.begin(), set.end());
    }
}
std::set<Key> ContestClock::round_end(std::span<const Body> tracked, const std::set<Key> &final_in) {
    observe(tracked);
    ++ended_;
    for (const auto &set : conflict_sets(tracked)) {
        if (std::any_of(set.begin(), set.end(), [&](const Key &key) { return final_in.contains(key); })) continue;
        if (ended_ - started_.at(*set.begin()) >= bound_) contested_.insert(set.begin(), set.end());
    }
    return contested_;
}
void ContestClock::reset() {
    started_.clear();
    contested_.clear();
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
    const auto set_has_retired = [&](const std::set<Key> &set) {
        return std::any_of(set.begin(), set.end(), [&](const Key &key) { return context.retired.contains(key); });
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
        // §8.5: stored-OUT members are candidates only in a set with no retired member.
        const bool candidate = a.stored_in || final_in(a) || (set != nullptr && !set_has_retired(*set));
        if (a.contested) {
            if (a.stored_in || final_in(a)) result.blocked_by_conflict.insert(a.body.key);
            continue;
        }
        if (candidate) candidates.push_back(&a);
    }
    std::sort(candidates.begin(), candidates.end(), [&](const Active *a, const Active *b) {
        if (final_in(*a) != final_in(*b)) return final_in(*a);
        if (margin(*a) != margin(*b)) return margin(*a) > margin(*b);
        return a->body.key < b->body.key;
    });
    std::vector<const Active *> kept;
    for (const auto *candidate : candidates) {
        const auto &body = candidate->body;
        bool ok = !dropped.contains(body.key) && !conflicts_with_prefix(body);
        for (const auto *k : kept) ok = ok && !directly_conflict(body, k->body);
        if (ok) {
            kept.push_back(candidate);
            if (!candidate->stored_in) result.preferred_stored_out.insert(body.key);
        } else if (candidate->stored_in || final_in(*candidate)) {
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
    for (const auto *k : kept) {
        if (!best.contains(k->body.key)) result.blocked_by_dependency.insert(k->body.key);
    }
    return result;
}
} // namespace snowstorm_v2_oracle::constraint
