// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "cut_model.h"
#include <algorithm>
#include <map>
#include <queue>

namespace snowstorm_v2_oracle::cut {
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other,
              const std::set<Key> &contested) {
    // Kahn's algorithm over open-to-open spend edges, with a min-heap on incarnation.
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
    using Ready = std::pair<u64, std::size_t>;
    std::priority_queue<Ready, std::vector<Ready>, std::greater<>> ready;
    for (std::size_t i = 0; i < n; ++i) {
        if (indegree[i] == 0) ready.push({open[i].incarnation, i});
    }
    Result result;
    std::vector<const Body *> chosen;
    // §3.1: a parent requirement is met by TxId, by any body with it in the prefix or selected.
    const auto txid_met = [&](const Hash32 &txid) {
        const auto same = [&](const Body &b) { return b.key.txid == txid; };
        if (std::any_of(prefix.begin(), prefix.end(), same)) return true;
        return std::any_of(chosen.begin(), chosen.end(), [&](const Body *b) { return same(*b); });
    };
    while (!ready.empty()) {
        const auto index = ready.top().second;
        ready.pop();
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
            if (--indegree[child] == 0) ready.push({open[child].incarnation, child});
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
