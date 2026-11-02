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
/** §8.1: K is at least 7, and a node with fewer eligible peers opens no round. */
inline constexpr std::uint32_t MIN_K = 7;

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
/** §8.2: raise the smaller counter so the difference is at most `cap`. A counter can't overflow
 * in practice, since it grows by at most one a round. */
constexpr void cap_counters(Majority &now, std::uint64_t cap) noexcept {
    if (now.count_in > now.count_out + cap) now.count_out = now.count_in - cap;
    else if (now.count_out > now.count_in + cap) now.count_in = now.count_out - cap;
}
/** §8.2: the configured plurality floor for one round end. Zero selects the default for that round's
 * K, a lower value is raised to `a`, and a value above K can't be reached, which turns the fallback off. */
constexpr std::uint32_t plurality_floor(std::uint32_t configured, std::uint32_t k, std::uint32_t a) noexcept {
    return configured == 0 ? default_plurality_floor(k) : (configured < a ? a : configured);
}
/** §8.2 [SIM]: outside a conflict set, reversed hysteresis: the bar to stay IN is above the bar to
 * come in. Inside one, a strict majority of K, then the plurality if `y+n` reaches `floor`, which
 * `plurality_floor` gives. Preference follows the larger counter and keeps value on a tie. */
constexpr Majority update_majority(Majority now, std::uint32_t yes, std::uint32_t no, std::uint32_t k, std::uint32_t a,
                                   VoteThresholds bars, bool in_conflict, std::uint32_t floor) noexcept {
    if (in_conflict) {
        if (2 * std::uint64_t{yes} > k) ++now.count_in;
        else if (2 * std::uint64_t{no} > k) ++now.count_out;
        else if (std::uint64_t{yes} + no >= floor) {
            // §8.2: with no majority of K, enough answers still move on the plurality. A tie moves nothing.
            if (yes > no) ++now.count_in;
            else if (no > yes) ++now.count_out;
        }
        cap_counters(now, CONFLICT_COUNTER_CAP);
    } else {
        if (std::uint64_t{yes} + no < a) return now;
        const auto bar = now.preference == Preference::in ? bars.t_in : bars.t_out;
        if (yes >= bar) ++now.count_in; else ++now.count_out;
        cap_counters(now, VOTE_COUNTER_CAP);
    }
    if (now.count_in > now.count_out) now.preference = Preference::in;
    else if (now.count_out > now.count_in) now.preference = Preference::out;
    return now;
}
/** §8.2 [D19]: at a full sample, a coin of 0 skips the update of an item with neither side at `a`. */
constexpr bool coin_skips_update(bool coin_zero, std::uint32_t yes, std::uint32_t no, std::uint32_t a) noexcept {
    return coin_zero && yes < a && no < a;
}

struct RoundSide {
    detail::RunSide side{detail::RunSide::none};
    std::uint32_t support{};
};
/** §§8.3, 8.5: the side this round extends: IN at the FINAL-in gate, OUT at `a`. A blocked item
 * gains no IN run. A round between `a` and the gate is a round without success. */
constexpr RoundSide round_side(std::uint32_t yes, std::uint32_t no, std::uint32_t a, std::uint32_t final_in_gate, bool blocked) noexcept {
    if (yes >= final_in_gate) return blocked ? RoundSide{} : RoundSide{detail::RunSide::in, yes};
    if (no >= a) return {detail::RunSide::out, no};
    return {};
}
/** §8.1 [D13]: K follows D down at a round start, and nothing else lowers it. */
constexpr bool lowers_k(std::uint32_t d, std::uint32_t k) noexcept { return d < k; }
/** §§8.3, 8.4: the item reaches FINAL on this side at its first qualifying length. */
constexpr bool final_gate(bool run_qualifies, detail::RunSide) noexcept { return run_qualifies; }
/** §8.4: FINAL-in sets the stored preference to IN, whatever the counters say. They keep their values. */
constexpr Preference final_in_preference() noexcept { return Preference::in; }

} // namespace snowstorm::v2::rules

#endif
