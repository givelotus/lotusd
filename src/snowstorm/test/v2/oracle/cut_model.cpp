// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "cut_model.h"
#include <algorithm>
#include <map>
#include <queue>
#include <tuple>

namespace snowstorm_v2_oracle::cut {
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other,
              const std::set<Key> &contested, const std::set<Key> &incumbents) {
    // Kahn's algorithm over open-to-open spend edges, with a min-heap on (not an incumbent, incarnation).
    const std::size_t n = open.size();
    std::vector<std::vector<std::size_t>> children(n);
    std::vector<std::size_t> indegree(n, 0);
    for (std::size_t c = 0; c < n; ++c) {
        for (std::size_t p = 0; p < n; ++p) {
            if (c != p && spends(open[c], open[p])) {
                children[p].push_back(c);
                ++indegree[c];
            }
        }
    }
    using Ready = std::tuple<bool, u64, std::size_t>;
    const auto ready_of = [&](std::size_t i) { return Ready{!incumbents.contains(open[i].key), open[i].incarnation, i}; };
    std::priority_queue<Ready, std::vector<Ready>, std::greater<>> ready;
    // v5.41 §5.4, "A rival waits for its incumbent: a body whose conflict set has an incumbent not yet
    // visited isn't visited until the incumbent has been, even when the incumbent waits on an open
    // parent. If the incumbent is never released, because a parent of it is never selected, its rivals
    // are visited after every other body." Conflict sets are §5.1's components over tracked bodies that
    // aren't frozen, here the open and the other tracked ones.
    std::vector<const Body *> tracked;
    for (const auto &b : open) tracked.push_back(&b);
    for (const auto &b : other) tracked.push_back(&b);
    std::vector<std::size_t> component(tracked.size());
    for (std::size_t i = 0; i < tracked.size(); ++i) component[i] = i;
    const auto find = [&](std::size_t i) {
        while (component[i] != i) i = component[i] = component[component[i]];
        return i;
    };
    for (std::size_t i = 0; i < tracked.size(); ++i) {
        for (std::size_t j = i + 1; j < tracked.size(); ++j) {
            if (directly_conflict(*tracked[i], *tracked[j])) component[find(i)] = find(j);
        }
    }
    constexpr std::size_t none = SIZE_MAX;
    std::vector<std::size_t> waits_on(n, none);
    for (std::size_t inc = 0; inc < n; ++inc) {
        if (!incumbents.contains(open[inc].key)) continue;
        for (std::size_t i = 0; i < n; ++i) {
            if (i != inc && find(i) == find(inc)) waits_on[i] = inc;
        }
    }
    std::vector<bool> visited(n, false);
    std::map<std::size_t, std::vector<std::size_t>> waiting;  // By incumbent.
    bool released = false;
    const auto offer = [&](std::size_t i) {
        if (!released && waits_on[i] != none && !visited[waits_on[i]]) {
            waiting[waits_on[i]].push_back(i);
        } else {
            ready.push(ready_of(i));
        }
    };
    for (std::size_t i = 0; i < n; ++i) {
        if (indegree[i] == 0) offer(i);
    }
    Result result;
    std::vector<const Body *> chosen;
    // §3.1: a parent requirement is met by TxId, by any body with it in the prefix or selected.
    const auto txid_met = [&](const Hash32 &txid) {
        const auto same = [&](const Body &b) { return b.key.txid == txid; };
        if (std::any_of(prefix.begin(), prefix.end(), same)) return true;
        return std::any_of(chosen.begin(), chosen.end(), [&](const Body *b) { return same(*b); });
    };
    while (true) {
        if (ready.empty()) {
            if (waiting.empty()) break;
            // Only rivals of incumbents never released are left: they go after every other body.
            released = true;
            for (const auto &[inc, rivals] : waiting) {
                for (const auto r : rivals) ready.push(ready_of(r));
            }
            waiting.clear();
        }
        const auto index = std::get<2>(ready.top());
        ready.pop();
        visited[index] = true;
        if (const auto held = waiting.find(index); held != waiting.end()) {
            for (const auto r : held->second) ready.push(ready_of(r));
            waiting.erase(held);
        }
        const Body &body = open[index];
        result.visit.push_back(body.key);
        bool conflicts_prefix = false, conflicts_selected = false, parents_met = true;
        for (const auto &frozen : prefix) conflicts_prefix = conflicts_prefix || directly_conflict(body, frozen);
        for (const auto *picked : chosen) conflicts_selected = conflicts_selected || directly_conflict(body, *picked);
        const auto parent_check = [&](const Body &candidate) {
            if (candidate.key != body.key && spends(body, candidate) && !txid_met(candidate.key.txid)) parents_met = false;
        };
        for (const auto &candidate : open) parent_check(candidate);
        for (const auto &candidate : other) parent_check(candidate);
        const bool clean = parents_met && !contested.contains(body.key);
        if (clean && !conflicts_prefix && !conflicts_selected) {
            result.selected.push_back(body.key);
            chosen.push_back(&body);
        } else if (clean && !conflicts_prefix) {
            result.active_out.push_back(body.key);
        } else {
            result.deferred.push_back(body.key);
        }
        for (const auto child : children[index]) {
            if (--indegree[child] == 0) offer(child);
        }
    }
    return result;
}

bool postconditions_hold(std::span<const Body> open, std::span<const Body> prefix, const Result &result,
                         const std::set<Key> &contested) {
    std::map<Key, const Body *> by_key;
    for (const auto &body : open) by_key[body.key] = &body;
    if (result.selected.size() + result.active_out.size() + result.deferred.size() != open.size()) return false;
    std::vector<const Body *> chosen;
    for (const auto &key : result.selected) chosen.push_back(by_key.at(key));
    const auto met = [&](const Body &parent) {
        const auto same = [&](const Body &b) { return b.key.txid == parent.key.txid; };
        if (std::any_of(prefix.begin(), prefix.end(), same)) return true;
        return std::any_of(chosen.begin(), chosen.end(), [&](const Body *b) { return same(*b); });
    };
    const auto conflicts_prefix = [&](const Body &body) {
        return std::any_of(prefix.begin(), prefix.end(), [&](const Body &f) { return directly_conflict(body, f); });
    };
    const auto conflicts_chosen = [&](const Body &body) {
        return std::any_of(chosen.begin(), chosen.end(), [&](const Body *c) { return c->key != body.key && directly_conflict(body, *c); });
    };
    const auto parents_met = [&](const Body &body) {
        return std::all_of(open.begin(), open.end(), [&](const Body &other) { return other.key == body.key || !spends(body, other) || met(other); });
    };
    for (const auto *body : chosen) {
        if (conflicts_prefix(*body) || conflicts_chosen(*body) || !parents_met(*body) || contested.contains(body->key)) return false;
    }
    for (const auto &key : result.active_out) {
        const Body &body = *by_key.at(key);
        if (conflicts_prefix(body) || !conflicts_chosen(body) || !parents_met(body) || contested.contains(key)) return false;
    }
    for (const auto &key : result.deferred) {
        const Body &body = *by_key.at(key);
        if (!conflicts_prefix(body) && parents_met(body) && !contested.contains(key)) return false;
    }
    return true;
}
} // namespace snowstorm_v2_oracle::cut
