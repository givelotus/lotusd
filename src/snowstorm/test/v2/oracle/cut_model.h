// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §5.4 selection, from the text: visit open bodies in topological order, "breaking ties by taking a
// conflict set's incumbent (§8.5) first [v5.41], then by ascending incarnation", and select exactly
// when the rules hold.
#pragma once
#include "body_model.h"

namespace snowstorm_v2_oracle::cut {
struct Result {
    std::vector<Key> selected;   ///< In visit order: active, stored IN.
    std::vector<Key> active_out; ///< In visit order: active, stored OUT, failing only rule 1, through a selected body.
    std::vector<Key> deferred;   ///< In visit order: stays in U.
    std::vector<Key> visit;
};
/** `prefix` is O_{k-1}. `other_tracked` holds tracked bodies that are not open and not in the
 * prefix (active or retired at the time of a call): they are in-tip parents, never selectable
 * and never in O, so a child waiting on one is deferred. A return step normally empties it.
 * `contested` holds bodies spending a marked outpoint (rule 3, §8.5). `incumbents` holds §8.5's
 * incumbents (v5.41), which a freeze keeps, so the rollover's cut selects one ahead of its rivals. */
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other_tracked = {},
              const std::set<Key> &contested = {}, const std::set<Key> &incumbents = {});
/** Independent postconditions, with no reference to the visit order: selected is conflict
 * free, disjoint from the prefix's spends, dependency closed by TxId; every active-OUT body
 * conflicts with a selected body and not with the prefix, with its parents and contest clean;
 * every deferred body has a witness that isn't only such a conflict. */
bool postconditions_hold(std::span<const Body> open, std::span<const Body> prefix, const Result &result,
                         const std::set<Key> &contested = {});
} // namespace snowstorm_v2_oracle::cut
