// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "constraint_model.h"
#include <algorithm>
#include <stdexcept>

namespace snowstorm_v2_oracle::constraint {
namespace {
std::vector<Key> keys_spent_parents(const Body &child, std::span<const Active> active, std::span<const Body> prefix,
                                    std::span<const Body> outside) {
    std::vector<Key> parents;
    const auto consider = [&](const Body &candidate) {
        if (candidate.key != child.key && spends(child, candidate)) parents.push_back(candidate.key);
    };
    for (const auto &a : active) consider(a.body);
    for (const auto &b : prefix) consider(b);
    for (const auto &b : outside) consider(b);
    return parents;
}
} // namespace

Result evaluate(std::span<const Active> active, std::span<const Body> prefix, std::span<const Body> outside,
                std::size_t limit) {
    Result result;
    std::vector<const Active *> stored;
    for (const auto &a : active) {
        if (a.finality == Final::out) throw std::invalid_argument("a FINAL-out body is retired, not active");
        if (a.stored_in) stored.push_back(&a);
    }
    std::set<Key> frozen;
    for (const auto &b : prefix) frozen.insert(b.key);
    // Both FINAL-in and directly conflicting: emit once, keep neither.
    std::set<Key> dropped;
    for (std::size_t i = 0; i < stored.size(); ++i) {
        for (std::size_t j = i + 1; j < stored.size(); ++j) {
            if (stored[i]->finality == Final::in && stored[j]->finality == Final::in &&
                directly_conflict(stored[i]->body, stored[j]->body)) {
                auto pair = std::minmax(stored[i]->body.key, stored[j]->body.key);
                result.double_final_in.emplace_back(pair.first, pair.second);
                dropped.insert(stored[i]->body.key);
                dropped.insert(stored[j]->body.key);
            }
        }
    }
    std::sort(stored.begin(), stored.end(), [](const Active *a, const Active *b) {
        const bool fa = a->finality == Final::in, fb = b->finality == Final::in;
        if (fa != fb) return fa;
        const __int128 da = static_cast<__int128>(a->count_in) - a->count_out;
        const __int128 db = static_cast<__int128>(b->count_in) - b->count_out;
        if (da != db) return da > db;
        return a->body.key < b->body.key;
    });
    std::vector<const Active *> kept;
    for (const auto *candidate : stored) {
        const auto &body = candidate->body;
        bool ok = !dropped.contains(body.key);
        for (const auto &f : prefix) ok = ok && !directly_conflict(body, f);
        for (const auto *k : kept) ok = ok && !directly_conflict(body, k->body);
        if (ok) kept.push_back(candidate);
        else result.blocked_by_conflict.insert(body.key);
    }
    // Dependency closure.
    std::map<Key, std::vector<Key>> parents;
    for (const auto *k : kept) parents[k->body.key] = keys_spent_parents(k->body, active, prefix, outside);
    const auto closed = [&](const std::set<Key> &set) {
        for (const auto &member : set) {
            for (const auto &parent : parents.at(member)) {
                if (!set.contains(parent) && !frozen.contains(parent)) return false;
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
                const bool violates = std::any_of(ps.begin(), ps.end(), [&](const Key &p) { return !best.contains(p) && !frozen.contains(p); });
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
