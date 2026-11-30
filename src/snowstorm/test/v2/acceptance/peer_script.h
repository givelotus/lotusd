// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Small steps shared by the cases that script a hostile wire peer against one live node.
#pragma once
#include "fixture_v2.h"
#include <algorithm>
#include <stdexcept>

namespace snowstorm::v2::test {
inline HostOptions light() {
    HostOptions options;
    options.retain_observations = false;
    options.retain_transcript = false;
    return options;
}
inline NodeId add_live(Host &host, std::uint64_t m, std::uint64_t seed, std::vector<TxHandle> surviving = {},
                const std::function<void(Config &)> &configure = {}) {
    auto config = default_config(m, seed);
    if (configure) configure(config);
    return host.add_node(std::move(config), tip_with(std::move(surviving)));
}
inline const SlotObservation *slot_of(const Stats &stats, PeerId peer) {
    for (const auto &slot : stats.round.slots) {
        if (slot.peer == peer) return &slot;
    }
    return nullptr;
}
inline const PeerObservation *peer_of(const Stats &stats, PeerId peer) {
    for (const auto &p : stats.peers) {
        if (p.peer == peer) return &p;
    }
    return nullptr;
}
/** Runs until `peer` has an unanswered slot in an open round, and returns its poll. */
inline PollRecord fresh_slot(Host &host, NodeId node, PeerId peer, Time within = 300000000) {
    const auto ready = host.run_until(
        [&](const Host &h) {
            const auto stats = h.stats(node);
            if (!stats.round.open) return false;
            const auto *slot = slot_of(stats, peer);
            return slot != nullptr && slot->state == SlotState::unanswered && h.poll_record(node, peer, slot->poll_id).has_value();
        },
        host.now() + within);
    if (!ready) throw std::runtime_error("no slot opened for the peer");
    const auto stats = host.stats(node);
    return *host.poll_record(node, peer, slot_of(stats, peer)->poll_id);
}
inline std::size_t reports_against(const Host &host, NodeId node, PeerId peer) {
    const auto &reports = host.ledger(node).reports;
    return static_cast<std::size_t>(std::count_if(reports.begin(), reports.end(), [&](const PeerMisbehaved &m) { return m.peer == peer; }));
}
inline IdSet with_set(IdSet base, const IdSet &more) {
    base.insert(more.begin(), more.end());
    return base;
}
/** A peer asserting `a_cap ∪ yes ∪ excluded`, whose candidates are the capture's plus `yes`, under
 * a root that is not the poll's. `yes` entries get votes, `excluded` ones are named only. */
inline PeerClaim claim_on(const PollRecord &poll, const IdSet &yes, const IdSet &excluded, std::uint64_t root_seed = 0xd1ff) {
    PeerClaim claim;
    claim.raw = with_set(with_set(poll.a_cap, yes), excluded);
    claim.candidates = with_set(poll.candidates, yes);
    claim.root = hash_from_seed(root_seed);
    return claim;
}
inline BodyRule held_forever(const TxHandle &body) {
    BodyRule rule;
    rule.body = body;
    rule.result_delay = 1000000000;
    rule.deliver_admission = false;
    return rule;
}
inline BodyRule failing_rule(BodyStatus status, const TxHash &hash) {
    BodyRule rule;
    rule.status = status;
    rule.binding = status == BodyStatus::not_found ? BodyBinding::unbound : BodyBinding::matched;
    if (status != BodyStatus::not_found) rule.body_tx_hash = hash;
    rule.result_delay = 1;
    rule.deliver_admission = false;
    return rule;
}
} // namespace snowstorm::v2::test
