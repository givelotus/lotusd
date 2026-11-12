// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Drives one live node's rounds from a case: wait for a new round, read what was asked, answer.
// Expected thresholds and scores come from the independent run-table generator.
#pragma once
#include "../oracle/run_table_model.h"
#include "../oracle/vote_model.h"
#include "fixture_v2.h"
#include <algorithm>
#include <map>
#include <stdexcept>

namespace snowstorm::v2::test::rounds {
namespace ot = snowstorm_v2_oracle::run_table;
namespace ov = snowstorm_v2_oracle::vote;
inline constexpr ot::Ratio BETA{1, 5};
inline constexpr ot::Ratio EPSILON{1, 1000000000};
/** §8.3: the independent a for K at the default beta. */
inline std::uint32_t threshold(std::uint32_t k) { return ot::success_threshold(k, BETA); }
/** §8.3: the independent e'_K(y). */
inline std::uint64_t score(std::uint32_t k, std::uint32_t y) { return ot::score(k, BETA, y); }
/** One K's independently generated lists. Slow for large K, so cached. K=37 builds in about 0.3 s. */
inline const ot::KEntry &entry(std::uint32_t k) {
    static std::map<std::uint32_t, ot::KEntry> cache;
    const auto found = cache.find(k);
    if (found != cache.end()) return found->second;
    ot::KEntry built;
    if (ot::build_k(k, BETA, EPSILON, built) != ot::Build::ok) throw std::runtime_error("oracle table failed");
    return cache.emplace(k, std::move(built)).first->second;
}
inline ov::RunLaw law_for(std::uint32_t k, const ot::ScopeList &list) {
    ov::RunLaw law;
    law.a = threshold(k);
    law.score = [k](std::uint32_t y) { return score(k, y); };
    law.qualifies = [&list](std::uint64_t r, std::uint64_t sum) { return list.qualifies(r, sum); };
    law.run_max = list.run_max;
    return law;
}
inline ov::RunLaw item_law(std::uint32_t k) { return law_for(k, entry(k).item); }
inline ov::RunLaw root_law(std::uint32_t k) { return law_for(k, entry(k).root); }

inline Root other_root(Root root) {
    root[0] ^= 0x01;
    return root;
}
/** A long first round: the unmeasured PeerCaps.rtt sets t, so 4*rtt reaches the 16 s cap. */
inline LinkOptions long_first_round() {
    LinkOptions link;
    link.initial_rtt = 4000000;
    return link;
}
/** These fixtures count rounds in simulated milliseconds, so §8.5's contested_min_time is off. T38's own cases
 * test it. */
inline void no_min_time(Config &config) {
    config.contested_min_time = 0;
}
/** Pins K=32 for a fixture whose expectations are K=32's, whatever the default sample_size is. These fixtures
 * count rounds in simulated milliseconds, so §8.5's contested_min_time is off. T38's own cases test it. */
inline void sample_32(Config &config) {
    config.sample_size = 32;
    config.contested_min_time = 0;
}
inline std::size_t frozen_count(const Host &host, NodeId node) { return host.ledger(node).frozen.size(); }
inline std::size_t fetches_of(const Host &host, NodeId node, ShortId id) {
    const auto &fetches = host.ledger(node).fetches;
    return static_cast<std::size_t>(std::count_if(fetches.begin(), fetches.end(), [id](const FetchBody &f) { return f.short_id == id; }));
}
inline std::size_t anomalies_of(const Host &host, NodeId node, Anomaly kind) {
    const auto &anomalies = host.ledger(node).anomalies;
    return static_cast<std::size_t>(std::count_if(anomalies.begin(), anomalies.end(), [kind](const ProtocolAnomaly &a) { return a.kind == kind; }));
}
/** Compares a node's item with the independent model of the same votes. */
inline void check_item(const Stats &stats, ShortId id, const ov::ItemState &model) {
    const auto *item = find_item(stats, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, model.count_in);
    BOOST_CHECK_EQUAL(item->count_out, model.count_out);
    BOOST_CHECK_EQUAL(item->run_length, model.run_length);
    BOOST_CHECK_EQUAL(item->run_score, model.run_score);
    BOOST_CHECK(item->preference == (model.stored_in ? Preference::in : Preference::out));
    if (model.run_length != 0) {
        BOOST_REQUIRE(item->run_side.has_value());
        BOOST_CHECK(*item->run_side == (model.run_side == ov::Side::in ? Preference::in : Preference::out));
    }
    const auto finality = model.final_side == ov::Side::in    ? Finality::final_in
                          : model.final_side == ov::Side::out ? Finality::final_out
                                                              : Finality::none;
    BOOST_CHECK(item->finality == finality);
}
/** Waits for each new round of one node. Time moves 1 ms after the round opens, so replies
 * measure a real, nonzero estimate. */
class Driver {
public:
    Driver(Host &host, NodeId node) : host_(host), node_(node) {}
    /** Advances until a round newer than the last one seen is open. Throws otherwise. */
    Stats await(Time budget = 120000000, Time reply_after = 1000) {
        const auto newer = [this](const Host &h) {
            const auto s = h.stats(node_);
            return s.round.open && !s.round.slots.empty() && newest(s) > last_;
        };
        if (!host_.run_until(newer, checked_later(host_.now(), budget))) throw std::runtime_error("no new round opened");
        auto opened = host_.stats(node_);
        last_ = newest(opened);
        if (reply_after != 0) host_.run_for(reply_after);
        return host_.stats(node_);
    }
    /** The polls of the round last awaited, in slot order. */
    std::vector<PollRecord> polls() const {
        std::vector<PollRecord> out;
        const auto s = host_.stats(node_);
        for (const auto &slot : s.round.slots) {
            auto record = host_.poll_record(node_, slot.peer, slot.poll_id);
            if (!record) throw std::runtime_error("a slot has no recorded poll");
            out.push_back(std::move(*record));
        }
        return out;
    }
    void send(const PollRecord &poll, const Bytes &bytes) { host_.inject(node_, poll.peer, bytes); }
    /** Ends a still-open round at its captured deadline. */
    void end_round() {
        const auto s = host_.stats(node_);
        if (s.round.open && newest(s) == last_) host_.advance_to(std::max(s.round.deadline, host_.now()));
    }
    /** The first `count` slots answer REPLY_MATCH with a proof over `candidates`; the rest stay
     * silent unless `abstain_rest`, when they abstain as resource_limited. */
    void answer_match(const IdSet &candidates, std::size_t count = SIZE_MAX, bool abstain_rest = false) {
        const auto all = polls();
        for (std::size_t i = 0; i < all.size(); ++i) {
            if (i < count) send(all[i], match_reply(all[i].poll, candidates));
            else if (abstain_rest) send(all[i], abstain_reply(all[i].poll, oracle_wire::RESOURCE_LIMITED));
        }
    }
    /** The first `count` slots answer REPLY_DIFF for `claim`, with a root other than the captured. */
    void answer_diff(PeerClaim claim, std::size_t count = SIZE_MAX, bool abstain_rest = false) {
        const auto all = polls();
        for (std::size_t i = 0; i < all.size(); ++i) {
            claim.root = other_root(all[i].poll.root);
            if (i < count) send(all[i], diff_reply(all[i], claim));
            else if (abstain_rest) send(all[i], abstain_reply(all[i].poll, oracle_wire::RESOURCE_LIMITED));
        }
    }
    void abstain_all(std::uint8_t reason = oracle_wire::RESOURCE_LIMITED) {
        for (const auto &poll : polls()) send(poll, abstain_reply(poll.poll, reason));
    }
    PollId last() const { return last_; }
private:
    static PollId newest(const Stats &s) {
        PollId id = 0;
        for (const auto &slot : s.round.slots) id = std::max(id, slot.poll_id);
        return id;
    }
    Host &host_;
    NodeId node_;
    PollId last_{};
};
/** Host body rules for one ID at every listed peer. */
inline void rule_all(Host &host, NodeId node, const std::vector<PeerId> &peers, ShortId id, const BodyRule &rule) {
    for (const auto peer : peers) host.body_rule(node, peer, id, rule);
}
} // namespace snowstorm::v2::test::rounds
