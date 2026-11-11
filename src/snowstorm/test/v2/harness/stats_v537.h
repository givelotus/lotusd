// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.37 §10's new reports, read through one adapter, as stats_v527.h does for v5.27. The contract names what
// is reported, not the members, and stats.h doesn't have them yet, so each accessor detects a member under the name
// below and returns nullopt while it's missing. A case then fails with "not reported" instead of failing to compile.
// When the node lane adds them under other names, only this file changes.
//
//   RecordState::refused         a `refused` record (§7.3)
//   Stats::snowstorm_on          whether Snowstorm is on for the tip (§8.1)
//   Stats::refused_ids           the refused IDs N (§5.1)
//   Stats::frozen_absent_members keys frozen with no body (§5.5)
#pragma once
#include <snowstorm/v2/stats.h>
#include <optional>
#include <stdexcept>
#include <vector>

namespace snowstorm::v2::test::v537 {
template <class E> constexpr bool has_refused_state = requires { E::refused; };
/** Whether a record is `refused`; nullopt while RecordState has no such state. */
template <class R> std::optional<bool> is_refused(const R &record) {
    using E = decltype(record.state);
    if constexpr (has_refused_state<E>) return record.state == E::refused;
    else return std::nullopt;
}
template <class S> std::optional<bool> snowstorm_on(const S &s) {
    if constexpr (requires { s.snowstorm_on; }) return static_cast<bool>(s.snowstorm_on);
    else return std::nullopt;
}
template <class S> std::optional<std::vector<ShortId>> refused_ids(const S &s) {
    if constexpr (requires { s.refused_ids; }) return std::vector<ShortId>(s.refused_ids.begin(), s.refused_ids.end());
    else return std::nullopt;
}
/** Whether `id` has a `refused` record (§7.3). Throws "not reported" while RecordState has no such state, so a case
 * that needs the state can't pass on a core without it. */
template <class S> bool has_refused_record(const S &s, ShortId id) {
    for (const auto &r : s.records) {
        if (r.item != id) continue;
        const auto refused = is_refused(r);
        if (!refused) throw std::runtime_error("§10: RecordState::refused isn't reported");
        return *refused;
    }
    return false;
}
/** The frozen absent members' count; nullopt while not reported. */
template <class S> std::optional<std::size_t> absent_member_count(const S &s) {
    if constexpr (requires { s.frozen_absent_members; }) return s.frozen_absent_members.size();
    else return std::nullopt;
}
} // namespace snowstorm::v2::test::v537
