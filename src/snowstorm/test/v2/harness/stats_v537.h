// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.37 §10's new reports, read through one adapter, as stats_v527.h does for v5.27. v5.38 fixes the names
// below. stats.h doesn't have them yet, so each accessor detects a member under its name and returns nullopt while
// it's missing. A case then fails with "not reported" instead of failing to compile.
//
//   RecordState::refused         a `refused` record (§7.3)
//   Stats::snowstorm_on          whether Snowstorm is on for the tip (§8.1)
//   Stats::refused_ids           the refused IDs N, so its size is |N| (§5.1)
//   Stats::frozen_absent_members the absent members not yet admitted, this tip (§5.5)
//
// §12 (v5.37): K is 37, so derive_limits takes no sample size. limits.h still declares one, so derive_at_k37 calls
// whichever derive_limits is declared, passing 37 where it takes a sample size.
#pragma once
#include <snowstorm/v2/limits.h>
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
/** §12: derive_limits at K=37 under either declaration. */
template <class L>
ApiError derive_at_k37(std::uint64_t max_set_size, std::uint32_t peers, std::uint64_t max_indexed_inputs, std::uint64_t max_inputs_per_body, L &out) {
    if constexpr (requires { derive_limits(max_set_size, std::uint32_t{37}, peers, max_indexed_inputs, max_inputs_per_body, out); }) {
        return derive_limits(max_set_size, std::uint32_t{37}, peers, max_indexed_inputs, max_inputs_per_body, out);
    } else {
        return derive_limits(max_set_size, peers, max_indexed_inputs, max_inputs_per_body, out);
    }
}
} // namespace snowstorm::v2::test::v537
