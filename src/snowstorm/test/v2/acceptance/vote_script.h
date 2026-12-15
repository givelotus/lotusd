// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Scripted votes for the contract v5 cases: a round's YES count per item, spoken in DIFF replies. A
// DIFF names a different root, so no root run forms unless a case sends MATCH itself.
#pragma once
#include "fixture_v2.h"
#include "round_driver.h"
#include <map>

namespace snowstorm::v2::test::rounds {
inline PeerClaim claimed(IdSet ids) {
    PeerClaim claim;
    claim.raw = ids;
    claim.candidates = std::move(ids);
    return claim;
}
/** The first `voters` slots reply: an ID is YES from the first `yes[id]` of them, and NO from the rest
 * of the voters. The other slots abstain. So each listed item gets y=yes[id] and n=voters-y. */
inline void vote(Driver &d, std::uint32_t voters, const std::map<ShortId, std::uint32_t> &yes) {
    const auto polls = d.polls();
    for (std::uint32_t slot = 0; slot < polls.size(); ++slot) {
        if (slot >= voters) {
            d.send(polls[slot], abstain_reply(polls[slot].poll, oracle_wire::RESOURCE_LIMITED));
            continue;
        }
        IdSet asserted;
        for (const auto &[id, count] : yes) {
            if (slot < count) asserted.insert(id);
        }
        auto claim = claimed(asserted);
        claim.root = other_root(polls[slot].poll.root);
        d.send(polls[slot], diff_reply(polls[slot], claim));
    }
}
inline const BodyObservation &observed(const Stats &stats, const TxHandle &body) {
    const auto *found = find_body(stats, key_of(body));
    if (!found) throw std::runtime_error("body not tracked");
    return *found;
}
/** A seed whose make_body(seed) and its conflict make_conflict(seed+1, ...) have the first as lower TxKey. */
inline std::uint64_t seed_with_lower_first(std::uint64_t seed) {
    while (!(key_of(make_body(seed)) < key_of(make_conflict(seed + 1, make_body(seed))))) seed += 10;
    return seed;
}
inline void k_is(Config &config, std::uint32_t k) { config.sample_size = k; }
} // namespace snowstorm::v2::test::rounds
