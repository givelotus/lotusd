// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §5.4 selection, from the text: visit open bodies in topological order with ties by
// ascending incarnation, and select exactly when the two rules hold.
#pragma once
#include "body_model.h"

namespace snowstorm_v2_oracle::cut {
struct Result {
    std::vector<Key> selected;  ///< In visit order.
    std::vector<Key> deferred;  ///< In visit order.
    std::vector<Key> visit;
};
/** `prefix` is O_{k-1}. `other_tracked` holds tracked bodies that are not open and not in the
 * prefix (active or retired at the time of a call): they are in-tip parents, never selectable
 * and never in O, so a child waiting on one is deferred. A return step normally empties it. */
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other_tracked = {});
/** Independent postconditions, with no reference to the visit order: selected is conflict
 * free, disjoint from the prefix's spends, dependency closed; every deferred body has a
 * witness (a conflict with prefix or selected, or an in-tip parent not in prefix or selected). */
bool postconditions_hold(std::span<const Body> open, std::span<const Body> prefix, const Result &result);
} // namespace snowstorm_v2_oracle::cut
