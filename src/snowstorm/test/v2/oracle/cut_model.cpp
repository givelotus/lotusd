// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "cut_model.h"
#include <algorithm>
#include <map>
#include <queue>

namespace snowstorm_v2_oracle::cut {
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other) {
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
    const auto in_prefix_or_chosen = [&](const Body &parent) {
        for (const auto &body : prefix) {
            if (body.key == parent.key) return true;
        }
        for (const auto *body : chosen) {
            if (body->key == parent.key) return true;
        }
        return false;
    };
    while (!ready.empty()) {
        const auto index = ready.top().second;
        ready.pop();
        const Body &body = open[index];
        result.visit.push_back(body.key);
        bool select_it = true;
        for (const auto &frozen : prefix) select_it = select_it && !directly_conflict(body, frozen);
        for (const auto *picked : chosen) select_it = select_it && !directly_conflict(body, *picked);
        // Every in-tip parent: any tracked body whose TxId the child spends.
        for (const auto &candidate : open) {
            if (candidate.key != body.key && spends(body, candidate)) select_it = select_it && in_prefix_or_chosen(candidate);
        }
        for (const auto &candidate : other) {
            if (spends(body, candidate)) select_it = false;
        }
        if (select_it) {
            result.selected.push_back(body.key);
            chosen.push_back(&body);
        } else {
            result.deferred.push_back(body.key);
        }
        for (const auto child : children[index]) {
            if (--indegree[child] == 0) ready.push({open[child].incarnation, child});
        }
    }
    return result;
}

bool postconditions_hold(std::span<const Body> open, std::span<const Body> prefix, const Result &result) {
    std::map<Key, const Body *> by_key;
    for (const auto &body : open) by_key[body.key] = &body;
    if (result.selected.size() + result.deferred.size() != open.size()) return false;
    std::vector<const Body *> chosen;
    for (const auto &key : result.selected) chosen.push_back(by_key.at(key));
    const auto in_set = [&](const Body &parent) {
        const auto same = [&](const Body *b) { return b->key == parent.key; };
        if (std::any_of(chosen.begin(), chosen.end(), same)) return true;
        return std::any_of(prefix.begin(), prefix.end(), [&](const Body &b) { return b.key == parent.key; });
    };
    for (std::size_t i = 0; i < chosen.size(); ++i) {
        for (const auto &frozen : prefix) {
            if (directly_conflict(*chosen[i], frozen)) return false;
        }
        for (std::size_t j = i + 1; j < chosen.size(); ++j) {
            if (directly_conflict(*chosen[i], *chosen[j])) return false;
        }
        for (const auto &body : open) {
            if (body.key != chosen[i]->key && spends(*chosen[i], body) && !in_set(body)) return false;
        }
    }
    for (const auto &key : result.deferred) {
        const Body &body = *by_key.at(key);
        bool witness = false;
        for (const auto &frozen : prefix) witness = witness || directly_conflict(body, frozen);
        for (const auto *picked : chosen) witness = witness || directly_conflict(body, *picked);
        for (const auto &other : open) {
            witness = witness || (other.key != body.key && spends(body, other) && !in_set(other));
        }
        if (!witness) return false;
    }
    return true;
}
} // namespace snowstorm_v2_oracle::cut
