// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T16: round timing, §§1.4, 6.5, 6.9, 11.6. The durations here are hand counts: with the default
// deadline_factor of 4 and an unmeasured peer using PeerCaps.rtt=1000, the first duration is 4000.
#include "fixture_v2.h"
#include "../oracle/common.h"
#include <algorithm>

namespace {
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::ShortId;
using snowstorm::Time;
namespace o = snowstorm_v2_oracle;
namespace ow = snowstorm_v2_oracle::wire;

constexpr Time FIRST_DURATION = 4000;

TipChanged first_tip(const std::vector<TxHandle> &bodies) {
    const auto tip = default_tip();
    TipChanged event;
    event.context = tip.context;
    event.key = tip.key;
    event.seq = 1;
    Incarnation incarnation = 1;
    for (const auto &body : bodies) event.surviving.push_back({body, incarnation++});
    return event;
}
std::vector<ow::Poll> polls_in(const Actions &actions) {
    std::vector<ow::Poll> out;
    for (const auto &send : sends_in(actions)) {
        const auto poll = poll_in(send);
        if (poll) out.push_back(*poll);
    }
    return out;
}
void check_round_shape(const Stats &s) {
    BOOST_CHECK_LE(s.round.duration, Config{}.max_round_duration);
    if (s.round.open) BOOST_CHECK_GE(s.round.deadline, s.round.start);
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a responder that answers below D=37, a timer scheduled regardless of D, or rounds that start within a tip
// that's off, fail below §8.1's floor.
BOOST_AUTO_TEST_CASE(T16_no_peers_positive_rtt_and_monotonic_time) {
    const auto c = make_body(716001);
    {
        SnowstormNode n(default_config(128, 0x716));
        n.apply(first_tip({c}), 0);
        for (Time t : {Time{0}, Time{1}, Time{1000000}}) {
            const auto a = n.apply(TimerFired{}, t);
            BOOST_CHECK(a.empty());
            BOOST_CHECK(!n.stats().round.open);
            BOOST_CHECK(n.stats().batches.empty());
        }
        const auto before = n.stats();
        BOOST_CHECK(n.apply(TimerFired{}, 999999).empty());
        BOOST_CHECK(n.last_error() == ApiError::nonmonotonic_time);
        BOOST_CHECK_EQUAL(n.stats().epoch, before.epoch);
        BOOST_CHECK_EQUAL(n.stats().bodies.size(), before.bodies.size());
        // §11.6: an rtt of zero or below connects nothing.
        for (const Time bad : {Time{0}, Time{-1}}) {
            BOOST_CHECK(n.apply(PeerConnected{1, PeerCaps{WIRE_VERSION, bad, true}}, 1000000).empty());
            BOOST_CHECK(n.last_error() == ApiError::invalid_argument);
            BOOST_CHECK(n.stats().peers.empty());
        }
    }
    // §8.1 (v5.37): five peers at the tip leave it off: no round and no round timer, and the responder answers every
    // poll REPLY_ABSTAIN(resource_limited).
    Scripted s(0x7160, 5, 128, {c});
    BOOST_REQUIRE_EQUAL(s.host.stats(s.node).peers.size(), 5U);
    s.host.run_for(1000000);
    const auto idle_view = s.host.stats(s.node);
    BOOST_CHECK(!idle_view.round.open);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).sends, 0U);
    BOOST_CHECK(s.host.ledger(s.node).timers.empty());

    const auto id = s.host.id_of(s.node, c);
    ow::Poll poll;
    poll.header = {idle_view.tip_context, idle_view.epoch, idle_view.prefix_root, 9};
    poll.nonce[3] = 7;
    poll.root = oracle_root({key_of(c)});
    poll.set_size = 1;
    poll.mode = 0;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode({id}, 0, 1);
    s.host.inject(s.node, s.peers[0], ow::encode(poll));
    const auto replies = sends_in(s.host.last_actions(s.node));
    BOOST_REQUIRE_EQUAL(replies.size(), 1U);
    const auto parsed = ow::parse(replies[0].bytes);
    BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
    const auto *abstain = std::get_if<ow::Abstain>(&*parsed.message);
    BOOST_REQUIRE(abstain != nullptr);
    BOOST_CHECK_EQUAL(abstain->reason, ow::RESOURCE_LIMITED);
    BOOST_CHECK(!s.host.stats(s.node).round.open);

    // §8.1: reaching 37 within a tip that's off starts nothing, and the next TipChanged with 37 turns it on.
    top_up(s.host, s.node);
    BOOST_CHECK(std::none_of(s.host.last_actions(s.node).begin(), s.host.last_actions(s.node).end(),
                             [](const Action &a) { return std::holds_alternative<ScheduleTimer>(a); }));
    s.host.run_for(1000000);
    BOOST_CHECK(!s.host.stats(s.node).round.open);
    s.host.change_tip(s.node, tip_with({c}, 1));
    s.open_round(s.host.now() + 1000000);
}
// Mutation: reopening from the message path spins on instant abstentions; treating terminal slots as unanswered grows the duration.
BOOST_AUTO_TEST_CASE(T16_terminal_status_correlation_and_no_immediate_reopen) {
    for (const auto reason : {ow::BEHIND_EPOCH, ow::PREFIX_MISMATCH, ow::RESOURCE_LIMITED, ow::TIP_MISMATCH}) {
        Scripted s(0x7161 + reason, MIN_PEERS, 128, {make_body(716002)});
        const auto opened = s.open_round();
        BOOST_REQUIRE_EQUAL(opened.round.slots.size(), MIN_PEERS);
        BOOST_CHECK_EQUAL(opened.round.duration, FIRST_DURATION);
        std::vector<Bytes> old_replies;
        for (std::size_t i = 0; i < MIN_PEERS; ++i) {
            const auto record = s.last_poll(opened.round.slots[i].peer);
            BOOST_REQUIRE(record.has_value());
            old_replies.push_back(abstain_reply(record->poll, reason));
            s.host.inject(s.node, record->peer, old_replies.back());
            // No reentrant polling, however many slots resolve.
            BOOST_CHECK(sends_in(s.host.last_actions(s.node)).empty());
            const auto after = s.host.stats(s.node);
            BOOST_CHECK(after.last_call.decodes.empty());
            if (i < 2) {
                BOOST_CHECK(after.round.open);
                const auto slot = std::find_if(after.round.slots.begin(), after.round.slots.end(),
                                               [&](const SlotObservation &o_) { return o_.peer == record->peer; });
                BOOST_REQUIRE(slot != after.round.slots.end());
                BOOST_CHECK(slot->state == SlotState::terminal);
            }
        }
        // §8.7: no slot is unanswered, so the round is over at once.
        BOOST_CHECK(!s.host.stats(s.node).round.open);
        const auto polls_before = s.host.ledger(s.node).sends;
        // §6.9: no slot supplied an observation, so nothing opens before start+duration.
        s.host.advance_to(opened.round.start + FIRST_DURATION - 1);
        BOOST_CHECK(!s.host.stats(s.node).round.open);
        BOOST_CHECK_EQUAL(s.host.ledger(s.node).sends, polls_before);
        const auto fresh = s.open_round(s.host.now() + 1000000);
        BOOST_CHECK_GE(fresh.round.start, opened.round.start + FIRST_DURATION);
        // Nothing grew: no root success, Y+U'=0 is below the threshold of 3. An abstention is no
        // measurement, so the normal duration is the first again.
        BOOST_CHECK_EQUAL(fresh.round.duration, FIRST_DURATION);
        for (const auto &slot : fresh.round.slots) {
            for (const auto &old_slot : opened.round.slots) BOOST_CHECK_GT(slot.poll_id, old_slot.poll_id);
        }
        // An obsolete reply never acquires ownership of the next round.
        const auto stale_before = fresh.counters.stale_replies;
        s.host.inject(s.node, opened.round.slots[0].peer, old_replies[0]);
        const auto replayed = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(replayed.counters.stale_replies, stale_before + 1);
        BOOST_CHECK(replayed.round.open);
        for (const auto &slot : replayed.round.slots) BOOST_CHECK(slot.state == SlotState::unanswered);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    }
}
// Mutation: treating a lost message as a retransmit obligation, or letting a late reply vote, breaks the bounded rounds or the audit.
BOOST_AUTO_TEST_CASE(T16_loss_and_rtt_jump_eventual_exact_reconciliation, SNOWSTORM_SIM) {
    // The map's Changed entry: bodies have several holders here, not one. Each body is held by
    // every node but one, and that node recovers it. Convergence on a body held by one node is
    // the single-holder case, which T29 covers under the simulation lane's result.
    // §8.1 (v5.37): K=37, on with D>=37, so meshes of 38 and up. Loss runs at 39 nodes, where 2% each way leaves
    // most rounds above a=23.
    for (std::size_t nodes : {MIN_NODES, MIN_NODES + 2, MIN_NODES + 1}) {
        for (Time rtt : {Time{1000}, Time{3000}}) {
            for (std::uint32_t loss : {0U, 20000U}) {
                if ((loss != 0) != (nodes == MIN_NODES + 1)) continue;
                Host host(0x716000 + nodes * 100 + rtt + loss, HostOptions{false, false});
                std::uint64_t rounds = 0, votes = 0;
                host.observe([&](const Observation &observed) {
                    check_round_shape(observed.after);
                    if (observed.after.round.open && (!observed.before.round.open || observed.before.round.start != observed.after.round.start)) ++rounds;
                    votes += observed.after.last_call.round_votes_applied.size();
                });
                std::vector<std::vector<TxHandle>> own(nodes);
                for (std::size_t i = 0; i < nodes; ++i) {
                    for (unsigned j = 0; j < 4; ++j) own[i].push_back(make_body(1000 * i + j + 1));
                }
                for (std::size_t i = 0; i < nodes; ++i) {
                    std::vector<TxHandle> held;
                    for (std::size_t other = 0; other < nodes; ++other) {
                        if (other != i) held.insert(held.end(), own[other].begin(), own[other].end());
                    }
                    // §11.3: a tip past M tracks none of its survivors, and each node holds 4*(nodes-1)>128 here.
                    host.add_node(default_config(256, 0x716000 + nodes + i), tip_with(held));
                }
                for (std::size_t i = 0; i < nodes; ++i) {
                    for (std::size_t j = i + 1; j < nodes; ++j) host.connect(i, j, LinkOptions{rtt / 2, 0, loss, 1000});
                }
                // The lossy runs assert exact sets only: every node holds every body, and has refused none. A node may have frozen them.
                const bool expect_freeze = loss == 0;
                const std::size_t total = nodes * 4;
                const bool reached = host.run_until(
                    [&](const Host &h) {
                        if (!h.equal_truth() || h.truth(0).size() != total) return false;
                        if (expect_freeze) return converged_frozen(h);
                        for (std::size_t i = 0; i < nodes; ++i) {
                            const auto s = h.stats(i);
                            if (!s.exclusions.empty()) return false;
                        }
                        return true;
                    },
                    120000000, 6000000);
                BOOST_TEST_CONTEXT("nodes " << nodes << " rtt " << rtt << " loss " << loss) { BOOST_REQUIRE(reached); }
                host.audit();
                BOOST_CHECK_GT(rounds, 0U);
                BOOST_CHECK_GT(votes, 0U);
                BOOST_CHECK_GT(host.traffic().decode_checks, 0U);
                if (loss) BOOST_CHECK_GT(host.traffic().dropped, 0U);
                else BOOST_CHECK_EQUAL(host.traffic().dropped, 0U);
            }
        }
    }
}
// Mutation: a catch-up loop opens many rounds for one overdue timer; an end time taken from the wake-up rather than the deadline changes the duration law.
BOOST_AUTO_TEST_CASE(T16_late_timer_uses_captured_deadline_without_catchup) {
    SnowstormNode n(default_config(128, 0x716));
    // §8.1: on for the tip only with D>=37 at its TipChanged, so the peers connect first.
    Time timer = -1;
    const auto note_timer = [&](const Actions &actions) {
        for (const auto &a : actions) {
            if (const auto *t = std::get_if<ScheduleTimer>(&a)) timer = t->at;
        }
    };
    for (PeerId p = 1; p <= MIN_PEERS; ++p) note_timer(n.apply(PeerConnected{p, PeerCaps{WIRE_VERSION, 1000, true}}, 0));
    note_timer(n.apply(first_tip({make_body(716003)}), 0));
    BOOST_REQUIRE_GE(timer, 0);
    const auto first = polls_in(n.apply(TimerFired{}, timer));
    BOOST_REQUIRE_EQUAL(first.size(), MIN_PEERS);
    const auto before = n.stats();
    BOOST_REQUIRE(before.round.open);
    BOOST_CHECK_EQUAL(before.round.duration, FIRST_DURATION);
    BOOST_CHECK_EQUAL(before.round.deadline, before.round.start + FIRST_DURATION);

    const Time late = before.round.deadline + 1000000;
    const auto second = polls_in(n.apply(TimerFired{}, late));
    const auto after = n.stats();
    // One round ended at its logical deadline, and exactly one opened at the current Time.
    BOOST_CHECK_EQUAL(second.size(), MIN_PEERS);
    BOOST_CHECK_EQUAL(after.round.start, late);
    // All three slots were unanswered: Y+U'=3 reaches the threshold of 3, so the duration grows.
    BOOST_CHECK_EQUAL(after.round.duration, 2 * FIRST_DURATION);
    BOOST_CHECK_EQUAL(after.round.deadline, late + 2 * FIRST_DURATION);

    const auto duplicate = n.apply(TimerFired{}, late);
    BOOST_CHECK(sends_in(duplicate).empty());
    BOOST_CHECK_EQUAL(n.stats().round.start, late);
}
BOOST_AUTO_TEST_SUITE_END()
