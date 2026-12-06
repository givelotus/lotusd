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
    // Kahn's algorithm over open-to-open/other parent TxId edges, with a min-heap on
    // (not an incumbent, incarnation, key). Mirrors select_open_bodies (§5.4 / §3.1 / §8.5.1 I14):
    // each open body waits once per distinct tracked non-prefix parent TxId, only a selected
    // parent releases its children, and any body never released stays deferred.
    const std::size_t n = open.size();
    std::set<Hash32> prefix_txids;
    for (const auto &b : prefix) prefix_txids.insert(b.key.txid);
    std::set<Hash32> tracked_unfrozen_txids;
    for (const auto &b : open) {
        if (!prefix_txids.contains(b.key.txid)) tracked_unfrozen_txids.insert(b.key.txid);
    }
    for (const auto &b : other) {
        if (!prefix_txids.contains(b.key.txid)) tracked_unfrozen_txids.insert(b.key.txid);
    }
    std::map<Hash32, std::vector<std::size_t>> children_by_txid;
    std::vector<std::size_t> indegree(n, 0);
    for (std::size_t c = 0; c < n; ++c) {
        std::set<Hash32> waited_parents;
        for (const auto &in : open[c].inputs) {
            if (in.txid != open[c].key.txid && tracked_unfrozen_txids.contains(in.txid)) {
                if (waited_parents.insert(in.txid).second) {
                    children_by_txid[in.txid].push_back(c);
                    ++indegree[c];
                }
            }
        }
    }
    using Ready = std::tuple<bool, u64, Key, std::size_t>;
    const auto ready_of = [&](std::size_t i) {
        return Ready{!incumbents.contains(open[i].key), open[i].incarnation, open[i].key, i};
    };
    std::priority_queue<Ready, std::vector<Ready>, std::greater<>> ready;
    // v5.41 §5.4, "A rival waits for its incumbent: a body that conflicts directly with an open incumbent not
    // yet visited isn't visited until that incumbent has been, even when the incumbent waits on an open parent.
    // If the incumbent is never released, because a parent of it is never selected, its rivals are visited
    // after every other body." A body can conflict directly with more than one open incumbent, and waits for each.
    std::vector<std::vector<std::size_t>> waits_on(n);
    for (std::size_t inc = 0; inc < n; ++inc) {
        if (!incumbents.contains(open[inc].key)) continue;
        for (std::size_t i = 0; i < n; ++i) {
            if (i != inc && directly_conflict(open[i], open[inc])) waits_on[i].push_back(inc);
        }
    }
    std::vector<bool> visited(n, false);
    std::map<std::size_t, std::vector<std::size_t>> waiting;  // By incumbent.
    bool released = false;
    const auto offer = [&](std::size_t i) {
        if (!released) {
            for (const auto inc : waits_on[i]) {
                if (!visited[inc]) {
                    waiting[inc].push_back(i);
                    return;
                }
            }
        }
        ready.push(ready_of(i));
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
        const auto index = std::get<3>(ready.top());
        ready.pop();
        visited[index] = true;
        if (const auto held = waiting.find(index); held != waiting.end()) {
            const auto rivals = std::move(held->second);
            waiting.erase(held);
            for (const auto r : rivals) offer(r);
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
            if (const auto it = children_by_txid.find(body.key.txid); it != children_by_txid.end()) {
                for (const auto child : it->second) {
                    if (--indegree[child] == 0) offer(child);
                }
            }
        } else if (clean && !conflicts_prefix) {
            result.active_out.push_back(body.key);
        } else {
            result.deferred.push_back(body.key);
        }
    }
    for (std::size_t i = 0; i < n; ++i) {
        if (!visited[i]) result.deferred.push_back(open[i].key);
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
