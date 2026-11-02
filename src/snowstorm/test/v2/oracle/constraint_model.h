// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §8.5 by brute force: W from stored preferences and the derived constraints.
#pragma once
#include "body_model.h"
#include <map>

namespace snowstorm_v2_oracle::constraint {
enum class Final : u8 { none, in, out };
struct Active {
    Body body;
    bool stored_in{};
    Final finality{Final::none};
    u64 count_in{}, count_out{};
};
struct Result {
    std::set<Key> working;                  ///< W.
    std::set<Key> blocked_by_conflict;      ///< Stored IN, removed by the conflict step.
    std::set<Key> blocked_by_dependency;    ///< Stored IN, removed by closure.
    std::vector<std::pair<Key, Key>> double_final_in;  ///< Unordered, lower key first; once each.
};
/** `prefix` is O_{k-1}. `tracked_outside` holds open or retired bodies: they are tracked, and so
 * are in-tip parents, but cannot be in O_{k-1} ∪ W. Dependency closure is found by enumerating
 * every subset of the conflict survivors when `brute_subset_limit` allows, and taking the unique
 * largest closed one. Beyond the limit, the iterative removal of the text is used instead. */
Result evaluate(std::span<const Active> active, std::span<const Body> prefix,
                std::span<const Body> tracked_outside = {}, std::size_t brute_subset_limit = 16);
} // namespace snowstorm_v2_oracle::constraint
