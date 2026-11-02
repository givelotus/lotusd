// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// The rules that turn replies into item votes, votes into a stored preference, and runs into FINAL.
// They are pure and sit here together because they are the most likely part of the contract to
// change. A new rule should touch only this file.
#ifndef SNOWSTORM_V2_NODE_VOTE_RULES_H
#define SNOWSTORM_V2_NODE_VOTE_RULES_H

#include "node_impl.h"

#include <cstdint>

namespace snowstorm::v2::rules {

enum class ItemVote : std::uint8_t { abstain, yes, no };

/** §6.6: a verified REPLY_MATCH votes YES on captured candidates and NO on other captured items. */
constexpr ItemVote match_vote(bool candidate) noexcept { return candidate ? ItemVote::yes : ItemVote::no; }
/** §6.6: a REPLY_DIFF or fully decoded REPLY votes YES exactly in the asserted candidate set. */
constexpr ItemVote asserted_vote(bool in_asserted_set) noexcept { return in_asserted_set ? ItemVote::yes : ItemVote::no; }
/** §6.6: a partially decoded REPLY. Exclusions and decoded absences are NO, and decoded presence is
 * YES. Everything else abstains. */
constexpr ItemVote partial_vote(bool excluded, bool decoded_absent, bool decoded_present) noexcept {
    if (excluded || decoded_absent) return ItemVote::no;
    return decoded_present ? ItemVote::yes : ItemVote::abstain;
}

struct Majority {
    std::uint64_t count_in{}, count_out{};
    Preference preference{};
};
/** §8.2: more than K/2 votes for a side counts that side once. Preference follows the larger
 * counter and keeps its value on a tie. */
constexpr Majority update_majority(Majority now, std::uint32_t yes, std::uint32_t no, std::uint32_t k) noexcept {
    if (2 * std::uint64_t{yes} > k) ++now.count_in;
    else if (2 * std::uint64_t{no} > k) ++now.count_out;
    if (now.count_in > now.count_out) now.preference = Preference::in;
    else if (now.count_out > now.count_in) now.preference = Preference::out;
    return now;
}

struct RoundSide {
    detail::RunSide side{detail::RunSide::none};
    std::uint32_t support{};
};
/** §§8.3, 8.5: the side this round extends, with `a` votes at least. A blocked item gains no IN run. */
constexpr RoundSide round_side(std::uint32_t yes, std::uint32_t no, std::uint32_t a, bool blocked) noexcept {
    if (yes >= a) return blocked ? RoundSide{} : RoundSide{detail::RunSide::in, yes};
    if (no >= a) return {detail::RunSide::out, no};
    return {};
}
/** §§8.3, 8.4: the item reaches FINAL on this side at its first qualifying length. */
constexpr bool final_gate(bool run_qualifies, detail::RunSide) noexcept { return run_qualifies; }
/** §8.4: FINAL-in sets the stored preference to IN, whatever the counters say. They keep their values. */
constexpr Preference final_in_preference() noexcept { return Preference::in; }

} // namespace snowstorm::v2::rules

#endif
