// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §3.1 value types for the set-level oracles, with no production dependency.
#pragma once
#include "common.h"
#include <set>
#include <tuple>

namespace snowstorm_v2_oracle {
struct Outpoint {
    Hash32 txid{};
    u32 index{};
    auto operator<=>(const Outpoint &) const = default;
};
/** §3.1: exact identity, ordered lexicographically by (txid,tx_hash). */
struct Key {
    Hash32 txid{};
    Hash32 hash{};
    auto operator<=>(const Key &) const = default;
};
struct Body {
    Key key;
    u64 incarnation{};
    u64 id{};                       ///< Short ID under the current tip key.
    std::vector<Outpoint> inputs;   ///< Sorted, unique, nonempty.
};
/** §3.1: two bodies directly conflict when their spent inputs intersect. */
inline bool directly_conflict(const Body &a, const Body &b) {
    auto i = a.inputs.begin();
    auto j = b.inputs.begin();
    while (i != a.inputs.end() && j != b.inputs.end()) {
        if (*i < *j) ++i;
        else if (*j < *i) ++j;
        else return true;
    }
    return false;
}
/** §3.1: `child` spends an output of `parent`, by TxId. */
inline bool spends(const Body &child, const Body &parent) {
    for (const auto &input : child.inputs) {
        if (input.txid == parent.key.txid) return true;
    }
    return false;
}
} // namespace snowstorm_v2_oracle
