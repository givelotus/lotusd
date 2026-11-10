// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §5.4 selection, from the text: visit open bodies in topological order with ties by
// ascending incarnation, and select exactly when the four conditions hold. From v5.28 (the
// owner's decision on Q1) an idle cut keeps active and retired bodies, so condition 1 also
// counts a kept active body and condition 4 skips an ID with a FINAL-out item this epoch.
#pragma once
#include "body_model.h"

namespace snowstorm_v2_oracle::cut {
struct Result {
    std::vector<Key> selected;   ///< In visit order: active, stored IN.
    std::vector<Key> active_out; ///< In visit order: active, stored OUT, failing only condition 1, through a selected or kept active body.
    std::vector<Key> deferred;   ///< In visit order: stays in U.
    std::vector<Key> visit;
};
/** `prefix` is O_{k-1}. `other_tracked` holds tracked bodies that are not open, not in the
 * prefix and not kept active (retired, or otherwise outside selection): they are in-tip parents,
 * never selectable and never in O, so a child waiting on one is deferred (condition 2).
 * `contested` holds bodies spending a marked outpoint (condition 3, §8.5).
 * `kept_active` holds active bodies kept from before an idle cut (§5.4 Return step, v5.28): a
 * direct conflict with one fails condition 1, and as a parent one is neither in O_{k-1} nor
 * selected, so its child is deferred. `final_out_ids` holds the IDs with a FINAL-out item this
 * epoch, retired bodies' or markers' (§8.4): an open body with one fails condition 4 and is
 * deferred. */
Result select(std::span<const Body> open, std::span<const Body> prefix, std::span<const Body> other_tracked = {},
              const std::set<Key> &contested = {}, std::span<const Body> kept_active = {},
              const std::set<u64> &final_out_ids = {});
/** Independent postconditions, with no reference to the visit order: selected is conflict
 * free, disjoint from the prefix's and the kept active bodies' spends, dependency closed by
 * TxId, and has no FINAL-out ID; every active-OUT body conflicts with a selected or kept active
 * body and not with the prefix, with its parents, contest and ID clean; every deferred body has
 * a witness that isn't only such a conflict. */
bool postconditions_hold(std::span<const Body> open, std::span<const Body> prefix, const Result &result,
                         const std::set<Key> &contested = {}, std::span<const Body> kept_active = {},
                         const std::set<u64> &final_out_ids = {});
} // namespace snowstorm_v2_oracle::cut
