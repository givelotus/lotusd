// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.37 §8.1: K is 37, Snowstorm is on for a tip exactly when D>=37 at its TipChanged, and D counts only
// compatible peers the host marks pollable (§§1.5 item 16, 11.6). These are the T30 cases, which v5.37 gives the
// sample's population after removing v5.36's latch. Every check is by hand from §§8.1, 6.9 and 11.3. The harness audit
// also holds each call to §8.1: no round, POLL or Frozen on a tip that's off, every reply there REPLY_ABSTAIN
// (resource_limited), and every round at K=37.
#include "../harness/stats_v537.h"
#include "fixture_v2.h"
#include "round_driver.h"
#include <algorithm>
#include <set>

using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
constexpr std::uint32_t K37 = 37;
constexpr Time MINUTE = 60000000;
LinkOptions with_rtt(Time rtt, bool pollable = true) {
    LinkOptions link;
    link.initial_rtt = rtt;
    link.pollable = pollable;
    return link;
}
/** Counts every POLL a node sends, from the moment it's installed. */
struct PollCounter {
    std::map<snowstorm::v2::test::NodeId, std::size_t> polls;
    std::set<PeerId> polled;
    explicit PollCounter(Host &host) {
        host.observe_actions([this](NodeId n, Time, std::string_view, std::span<const Action> actions) {
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (!send) continue;
                const auto parsed = oracle_wire::parse(send->bytes);
                if (parsed.message && std::holds_alternative<oracle_wire::Poll>(*parsed.message)) {
                    ++polls[n];
                    polled.insert(send->peer);
                }
            }
        });
    }
};
/** An inbound POLL from `peer` on the node's current tip, epoch and prefix, disclosing `ids`. */
void poll_from(Host &host, NodeId node, PeerId peer, const std::set<std::uint64_t> &ids, PollId poll_id) {
    host.run_for(300000); // Refills the peer's responder budget (§12).
    const auto st = host.stats(node);
    oracle_wire::Poll poll;
    poll.header = {st.tip_context, st.epoch, st.prefix_root, poll_id};
    poll.nonce.fill(0x30);
    poll.nonce[0] = static_cast<std::uint8_t>(poll_id);
    poll.root = other_root(st.working_root);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = 16;
    poll.cells = snowstorm_oracle::encode(ids, 0, poll.n);
    host.inject(node, peer, oracle_wire::encode(oracle_wire::Message{poll}));
}
/** The one reply the last call sent, parsed. */
oracle_wire::Message reply_of(const Host &host, NodeId node) {
    const auto sends = sends_in(host.last_actions(node));
    BOOST_REQUIRE_EQUAL(sends.size(), 1U);
    const auto parsed = oracle_wire::parse(sends.front().bytes);
    BOOST_REQUIRE(parsed.message.has_value());
    return *parsed.message;
}
bool is_resource_abstain(const oracle_wire::Message &m) {
    const auto *abstain = std::get_if<oracle_wire::Abstain>(&m);
    return abstain && abstain->reason == oracle_wire::RESOURCE_LIMITED;
}
bool any_timer(const Actions &actions) {
    return std::any_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<ScheduleTimer>(a); });
}
void expect_on(const Stats &stats, bool on) {
    const auto reported = v537::snowstorm_on(stats);
    BOOST_CHECK_MESSAGE(reported.has_value(), "§10: whether Snowstorm is on for the tip isn't reported");
    if (reported) BOOST_CHECK_EQUAL(*reported, on);
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §8.1: "Snowstorm is on for a tip exactly when D>=37 at that tip's TipChanged", and off "opens no round of its own and
// freezes nothing", "still tracks admissions into U, performs no cut and relays", and "answers every poll with
// REPLY_ABSTAIN(resource_limited)". "A tip's on or off doesn't change within the tip": a 37th peer within it turns
// nothing on, and the next TipChanged with D=37 does.
// Mutation: v5.36's floor at 7 polls at D=36. Reading D at a round start, not at the TipChanged, polls once the 37th
// peer connects. Answering a poll normally, or performing the tip's first cut, fails the off arm. Staying off past the
// next TipChanged fails the last arm.
BOOST_AUTO_TEST_CASE(T30_a_tip_started_at_36_peers_is_off_until_the_next_tip_with_37) {
    const auto c = make_body(0x30a001), y = make_body(0x30a002);
    Scripted s(0x30a001, K37 - 1, 512, {c}, {}, with_rtt(1000));
    PollCounter counter(s.host);
    s.host.run_for(MINUTE);
    auto st = s.host.stats(s.node);
    BOOST_CHECK(!st.round.open);
    BOOST_CHECK_EQUAL(counter.polls[s.node], 0U);
    BOOST_CHECK_EQUAL(st.counters.cuts_performed, 0U);
    BOOST_CHECK(s.host.ledger(s.node).frozen.empty());
    expect_on(st, false);
    // Admission goes on, into U.
    s.host.admit(s.node, y);
    st = s.host.stats(s.node);
    const auto *tracked = find_body(st, key_of(y));
    BOOST_REQUIRE(tracked != nullptr);
    BOOST_CHECK(tracked->body_class == BodyClass::open);
    // Every poll is answered with REPLY_ABSTAIN(resource_limited), whatever it discloses.
    poll_from(s.host, s.node, s.peers[0], {s.host.id_of(s.node, c)}, 300001);
    BOOST_CHECK(is_resource_abstain(reply_of(s.host, s.node)));
    poll_from(s.host, s.node, s.peers[1], {}, 300002);
    BOOST_CHECK(is_resource_abstain(reply_of(s.host, s.node)));
    // A 37th peer within the tip turns nothing on.
    s.host.connect_wire(s.node, silent_peer(), with_rtt(1000));
    s.host.run_for(MINUTE);
    st = s.host.stats(s.node);
    BOOST_CHECK(!st.round.open);
    BOOST_CHECK_EQUAL(counter.polls[s.node], 0U);
    BOOST_CHECK_EQUAL(st.counters.cuts_performed, 0U);
    expect_on(st, false);
    // The next TipChanged sees D=37: on, the first cut runs at once, and rounds of 37 open.
    s.host.change_tip(s.node, tip_with({c, y}, 1));
    expect_on(s.host.stats(s.node), true);
    BOOST_CHECK_GE(s.host.stats(s.node).counters.cuts_performed, 1U);
    const auto opened = s.open_round(s.host.now() + MINUTE);
    BOOST_CHECK_EQUAL(opened.round.k, K37);
    BOOST_CHECK_EQUAL(opened.round.slots.size(), K37);
    BOOST_CHECK_EQUAL(counter.polls[s.node], K37);
}

// §8.1: "A node starts off, until its first TipChanged with D>=37." Peers connected before any tip open nothing, and a
// first TipChanged at D=36 leaves the node off for that tip.
// Mutation: a node on from construction polls before its tip, and one that reads D only at PeerConnected polls at the
// tip with D=36.
BOOST_AUTO_TEST_CASE(T30_construction_starts_off_and_the_first_tip_decides) {
    for (const std::size_t peers : {std::size_t{K37 - 1}, std::size_t{K37}}) {
        BOOST_TEST_CONTEXT("peers at the first tip " << peers) {
            const auto c = make_body(0x30b001 + peers);
            Host host(0x30b001 + peers);
            PollCounter counter(host);
            const auto node = host.add_node(default_config(512, 0x30b001), std::nullopt);
            for (std::size_t i = 0; i < peers; ++i) host.connect_wire(node, silent_peer(), with_rtt(1000));
            host.run_for(MINUTE);
            BOOST_CHECK(!host.stats(node).round.open);
            BOOST_CHECK_EQUAL(counter.polls[node], 0U);
            expect_on(host.stats(node), false);
            host.change_tip(node, tip_with({c}));
            host.run_for(MINUTE);
            expect_on(host.stats(node), peers >= K37);
            if (peers >= K37) {
                BOOST_CHECK_GT(counter.polls[node], 0U);
            } else {
                BOOST_CHECK_EQUAL(counter.polls[node], 0U);
                BOOST_CHECK(host.ledger(node).frozen.empty());
            }
        }
    }
}

// §8.1, "Dropping below 37 within a tip": "A round already open finishes, with lost slots abstaining, and its round end
// is an ordinary one", "Then no round opens until D is 37 again, and it goes on answering polls from its unchanged
// state", "an idle cut that's due" goes on. §6.9: "On a tip where Snowstorm is on, a PeerConnected that brings D to 37
// returns a ScheduleTimer". "If D is still below 37 at the next TipChanged, the node is off for that tip."
// Mutation: abandoning the open round, polling at D=36, answering REPLY_ABSTAIN while paused, no timer at the 37th
// peer, or staying on at a tip with D=36 each fail a step.
BOOST_AUTO_TEST_CASE(T30_a_drop_to_36_within_a_tip_pauses_rounds_and_37_resumes_them) {
    const auto c = make_body(0x30c001);
    Scripted s(0x30c001, K37, 512, {c}, no_min_time, with_rtt(1000));
    PollCounter counter(s.host);
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    const auto opened = d.await(MINUTE, 0);
    BOOST_REQUIRE_EQUAL(opened.round.k, K37);
    const auto polls = d.polls();
    // One slot answers, then its peer and another drop: the round stays open, and ends as an ordinary round.
    d.send(polls[0], match_reply(polls[0].poll, {id}));
    const auto dropped = polls[1].peer;
    s.host.disconnect_peer(s.node, dropped);
    BOOST_CHECK(s.host.stats(s.node).round.open);
    BOOST_CHECK(s.host.stats(s.node).round.start == opened.round.start);
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return !h.stats(s.node).round.open; }, s.host.now() + MINUTE));
    // Paused: no round opens at D=36, and polls are answered from state, not abstained for being off.
    const auto sent = counter.polls[s.node];
    s.host.run_for(MINUTE);
    BOOST_CHECK(!s.host.stats(s.node).round.open);
    BOOST_CHECK_EQUAL(counter.polls[s.node], sent);
    expect_on(s.host.stats(s.node), true);
    poll_from(s.host, s.node, polls[2].peer, {id}, 300101);
    BOOST_CHECK(!is_resource_abstain(reply_of(s.host, s.node)));
    // An idle cut that's due still runs while paused.
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    s.host.remove(s.node, key_of(c));
    BOOST_CHECK(s.host.stats(s.node).idle);
    s.host.run_for(MINUTE);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.cuts_performed, cuts + 1);
    // Back to 37: the connect returns a timer, and rounds restart with no other event.
    const auto back = s.host.connect_wire(s.node, silent_peer(), with_rtt(1000));
    BOOST_CHECK(any_timer(s.host.last_actions(s.node)));
    s.host.admit(s.node, c);
    const auto again = d.await(MINUTE, 0);
    BOOST_CHECK_EQUAL(again.round.k, K37);
    BOOST_CHECK_GT(counter.polls[s.node], sent);
    d.abstain_all();
    // Down to 36 again, and a TipChanged there: off for the new tip.
    s.host.disconnect_peer(s.node, back);
    s.host.change_tip(s.node, tip_with({c}, 1));
    expect_on(s.host.stats(s.node), false);
    const auto at_tip = counter.polls[s.node];
    s.host.run_for(MINUTE);
    BOOST_CHECK_EQUAL(counter.polls[s.node], at_tip);
    poll_from(s.host, s.node, polls[2].peer, {id}, 300102);
    BOOST_CHECK(is_resource_abstain(reply_of(s.host, s.node)));
}

// §8.1: "D is the number of connected, compatible outbound peers that the host marks pollable", and §11.6: `pollable`
// "keeps a class of connection out of the sample: from v5.37, every connection but outbound Snowstorm peers". Polls from
// them "are still answered" (§1.5 item 16). So 36 pollable peers and 20 that aren't leave a tip off, and with 37 pollable
// every round samples exactly the 37 pollable ones, while an inbound poll from a nonpollable peer gets an ordinary reply.
// An incompatible pollable peer doesn't count either.
// Mutation: counting nonpollable or incompatible peers in D turns the first tip on. Sampling them fails the slot checks.
// Refusing to answer a nonpollable peer fails the reply.
BOOST_AUTO_TEST_CASE(T30_only_compatible_pollable_peers_count_toward_d_and_are_sampled) {
    const auto c = make_body(0x30d001);
    Host host(0x30d001);
    PollCounter counter(host);
    const auto node = host.add_node(default_config(512, 0x30d001), tip_with({c}));
    std::set<PeerId> pollable, other;
    for (std::size_t i = 0; i < K37 - 1; ++i) pollable.insert(host.connect_wire(node, silent_peer(), with_rtt(1000)));
    for (std::size_t i = 0; i < 20; ++i) other.insert(host.connect_wire(node, silent_peer(), with_rtt(1000, false)));
    auto old = with_rtt(1000);
    old.protocol_version = WIRE_VERSION - 1;
    other.insert(host.connect_wire(node, silent_peer(), old));
    host.run_for(MINUTE);
    BOOST_CHECK_EQUAL(counter.polls[node], 0U);
    expect_on(host.stats(node), false);
    // The 37th pollable peer, then a new tip: on, and only pollable peers are sampled.
    pollable.insert(host.connect_wire(node, silent_peer(), with_rtt(1000)));
    host.change_tip(node, tip_with({c}, 1));
    expect_on(host.stats(node), true);
    Driver d(host, node);
    for (unsigned round = 0; round < 6; ++round) {
        const auto opened = d.await(MINUTE, 0);
        BOOST_REQUIRE_EQUAL(opened.round.slots.size(), K37);
        std::set<PeerId> sampled;
        for (const auto &slot : opened.round.slots) sampled.insert(slot.peer);
        BOOST_CHECK(sampled == pollable);
        d.abstain_all();
    }
    for (const auto peer : counter.polled) BOOST_CHECK(pollable.contains(peer));
    // A nonpollable peer's poll is answered as any other: a DIFF or MATCH, not an abstention.
    poll_from(host, node, *other.begin(), {host.id_of(node, c)}, 300201);
    const auto reply = reply_of(host, node);
    BOOST_CHECK(!std::holds_alternative<oracle_wire::Abstain>(reply));
}

// v5.39 §§5.4, 8.1: "A requested cut on a tip that's off returns its `CutReport` with `performed=false`, changes nothing and
// sets no error." So an EpochCutRequest at D=36, with a body open in U, returns one report not performed, sets
// last_error to ok, leaves the epoch, U, W, A and the prefix as they were, and freezes nothing. The epoch is idle with
// no resync pending, so §5.4's other conditions for a cut hold and being off is the only reason not to cut.
// Mutation: performing the cut moves y out of U and the epoch. Answering with host_contract_error or invalid_state fails
// the error, and returning no report fails the report.
BOOST_AUTO_TEST_CASE(T30_a_requested_cut_on_a_tip_thats_off_isnt_performed_and_sets_no_error) {
    const auto c = make_body(0x30e001), y = make_body(0x30e002);
    Scripted s(0x30e001, K37 - 1, 512, {c}, {}, with_rtt(1000));
    s.host.run_for(MINUTE);
    expect_on(s.host.stats(s.node), false);
    s.host.admit(s.node, y);
    const auto before = s.host.stats(s.node);
    // The epoch is idle with no resync pending, so being off is the only reason not to cut (§5.4).
    BOOST_REQUIRE(before.idle);
    BOOST_REQUIRE(!before.resync_pending);
    const auto reports = s.host.ledger(s.node).cuts.size();
    s.host.cut_request(s.node);
    const auto after = s.host.stats(s.node);
    std::vector<CutReport> returned;
    for (const auto &action : s.host.last_actions(s.node)) {
        if (const auto *report = std::get_if<CutReport>(&action)) returned.push_back(*report);
    }
    BOOST_REQUIRE_EQUAL(returned.size(), 1U);
    BOOST_CHECK(!returned.front().performed);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).cuts.size(), reports + 1);
    BOOST_CHECK(s.host.last_error(s.node) == ApiError::ok);
    BOOST_CHECK(after.last_error == ApiError::ok);
    BOOST_CHECK_EQUAL(after.epoch, before.epoch);
    BOOST_CHECK(after.prefix_root == before.prefix_root);
    BOOST_CHECK(after.working_root == before.working_root);
    BOOST_CHECK(after.advertised_ids == before.advertised_ids);
    BOOST_CHECK_EQUAL(after.counters.cuts_performed, before.counters.cuts_performed);
    const auto *open = find_body(after, key_of(y));
    BOOST_REQUIRE(open != nullptr);
    BOOST_CHECK(open->body_class == BodyClass::open);
    BOOST_REQUIRE_EQUAL(after.bodies.size(), before.bodies.size());
    for (std::size_t i = 0; i < after.bodies.size(); ++i) {
        BOOST_CHECK(after.bodies[i].key == before.bodies[i].key);
        BOOST_CHECK(after.bodies[i].body_class == before.bodies[i].body_class);
        BOOST_CHECK_EQUAL(after.bodies[i].effective_in, before.bodies[i].effective_in);
    }
    BOOST_CHECK(s.host.ledger(s.node).frozen.empty());
}

BOOST_AUTO_TEST_SUITE_END()
