// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.1 §6.9's late record (T52, and the new obligations of T16 and T21), and the live scenarios
// that it and the tie coin were written to clear (T7, T52), at zero link jitter. None pins a time: a
// stuck node shows up as the wait running out, against a generous budget.
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <random>

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
using snowstorm::v2::test::recovery::Held;

namespace {
constexpr std::uint32_t K8 = 8;
void k8(Config &config) { config.sample_size = K8; }
LinkOptions with_rtt(Time rtt) {
    LinkOptions link;
    link.initial_rtt = rtt;
    return link;
}
Time estimate_of(const Stats &stats, PeerId peer) {
    const auto *found = peer_of(stats, peer);
    if (!found) throw std::runtime_error("no such peer");
    return found->reply_estimate;
}
/** A round that ends with `peer` unanswered and every other slot abstaining. Returns its poll. */
PollRecord leave_unanswered(Driver &d, PeerId peer) {
    d.await(120000000, 0);
    std::optional<PollRecord> left;
    for (const auto &poll : d.polls()) {
        if (poll.peer == peer) left = poll;
        else d.send(poll, abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED));
    }
    if (!left) throw std::runtime_error("peer not sampled");
    d.end_round();
    return *left;
}
/** Every node froze all `total` bodies, on one prefix, with no record left. */
bool all_frozen(const Host &h, std::size_t nodes, std::size_t total) {
    for (NodeId n = 0; n < nodes; ++n) {
        std::size_t batched = 0;
        for (const auto &batch : h.ledger(n).frozen) batched += batch.batch.size();
        if (batched != total) return false;
    }
    const auto first = h.stats(0).prefix_root;
    for (NodeId n = 0; n < nodes; ++n) {
        if (h.stats(n).prefix_root != first) return false;
    }
    return true;
}
/** Eight commons and `delta` bodies each held by one node, as T7 sets them up. */
std::vector<std::vector<TxHandle>> spread(std::uint64_t seed, std::size_t nodes, std::size_t delta) {
    std::mt19937_64 bodies(seed);
    std::vector<TxHandle> commons;
    for (unsigned i = 0; i < 8; ++i) commons.push_back(make_body(bodies()));
    std::vector<std::vector<TxHandle>> held(nodes, commons);
    for (std::size_t i = 0; i < delta; ++i) held[i % nodes].push_back(make_body(bodies()));
    return held;
}
/** A full mesh whose links, including their caps at connect, come from `link`. */
struct LinkedMesh {
    Host host;
    LinkedMesh(std::uint64_t seed, const std::vector<std::vector<TxHandle>> &held, const std::function<LinkOptions(NodeId, NodeId)> &link, HostOptions options)
        : host(seed, options) {
        for (std::size_t n = 0; n < held.size(); ++n) host.add_node(default_config(2048, seed * 1000003 + n), tip_with(held[n]));
        for (NodeId a = 0; a < held.size(); ++a) {
            for (NodeId b = a + 1; b < held.size(); ++b) links.push_back(host.connect(a, b, link(a, b)));
        }
    }
    std::vector<Connection> links;
};
HostOptions cheap() {
    auto options = light();
    options.observation_mode = ObservationMode::simulation_observation;
    return options;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: discarding a late reply leaves the estimate stale. Letting it vote moves the counters.
// Decoding or fetching from it fails the fetch and decode checks. Parsing it fails on the bare frame.
BOOST_AUTO_TEST_CASE(T52_late_reply_sets_the_estimate_and_does_nothing_else) {
    const auto c = make_body(52000), hidden = make_body(52001);
    Scripted s(52000, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idh = s.host.id_of(s.node, hidden);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    auto first = leave_unanswered(d, peer);
    const auto before = s.host.stats(s.node);
    const auto fetches = s.host.ledger(s.node).fetches.size();
    s.host.run_for(1000);
    // A DIFF naming a hidden body: kind 3 measures, and nothing in it is acted on.
    auto claim = claimed({idc, idh});
    claim.root = other_root(first.poll.root);
    const auto frame = diff_reply(first, claim);
    const auto arrival = s.host.now();
    s.host.inject(s.node, peer, frame);
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies + 1);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), arrival - first.sent);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    BOOST_CHECK(after.last_call.decodes.empty());
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_in, find_item(before, idc)->count_in);
    BOOST_CHECK(after.reference == before.reference);
    // The record is gone: a duplicate is an ordinary stale reply and measures nothing.
    s.host.run_for(1000);
    s.host.inject(s.node, peer, frame);
    const auto again = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(again.counters.late_replies, after.counters.late_replies);
    BOOST_CHECK_EQUAL(estimate_of(again, peer), estimate_of(after, peer));
    BOOST_CHECK_EQUAL(again.counters.stale_replies, after.counters.stale_replies + 1);
    // Only fixed bytes are read: a valid header with a garbage tail measures, unpunished.
    auto second = leave_unanswered(d, peer);
    s.host.run_for(1000);
    auto bare = match_reply(second.poll, {idc});
    bare.resize(oracle_wire::HEADER); // Exactly the 82 fixed bytes: no parser would accept this MATCH.
    s.host.inject(s.node, peer, bare);
    const auto tail = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(tail.counters.late_replies, again.counters.late_replies + 1);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: reading offsets 74-81 out of a shorter frame, as a bounds slip would, measures here. Treating it as
// ignorable loses §6.5's report. Spending the record fails the frame that follows it.
BOOST_AUTO_TEST_CASE(T52_a_frame_under_82_bytes_sets_no_estimate_and_is_malformed) {
    const auto c = make_body(52100);
    Scripted s(52100, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    const auto left = leave_unanswered(d, peer);
    s.host.run_for(1000);
    const auto before = s.host.stats(s.node);
    auto shorter = match_reply(left.poll, {idc});
    shorter.resize(oracle_wire::HEADER - 1);
    s.host.inject(s.node, peer, shorter);
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), estimate_of(before, peer));
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).reports.size(), 1U);
    s.host.run_for(1000);
    s.host.inject(s.node, peer, match_reply(left.poll, {idc}));
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies + 1);
}

// Mutation: letting kind 4 measure moves the estimate, or spends the record, and fails the later reply.
BOOST_AUTO_TEST_CASE(T52_a_late_abstention_does_not_measure) {
    const auto c = make_body(52100);
    Scripted s(52100, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    const auto left = leave_unanswered(d, peer);
    s.host.run_for(1000);
    const auto before = s.host.stats(s.node);
    s.host.inject(s.node, peer, abstain_reply(left.poll, oracle_wire::RESOURCE_LIMITED));
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), estimate_of(before, peer));
    s.host.run_for(1000);
    const auto arrival = s.host.now();
    s.host.inject(s.node, peer, match_reply(left.poll, {idc}));
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies + 1);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), arrival - left.sent);
}

// Mutation: the newest record replacing the oldest means a peer slower than two rounds never matches,
// and fails the first arm. A record that never expires fails the second.
BOOST_AUTO_TEST_CASE(T52_the_oldest_record_stands_until_it_is_older_than_the_longest_round) {
    const auto c = make_body(52200);
    Scripted s(52200, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    const auto first = leave_unanswered(d, peer);
    const auto second = leave_unanswered(d, peer);
    const auto third = leave_unanswered(d, peer);
    auto before = s.host.stats(s.node);
    s.host.inject(s.node, peer, match_reply(second.poll, {idc}));
    s.host.inject(s.node, peer, match_reply(third.poll, {idc}));
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), estimate_of(before, peer));
    const auto arrival = s.host.now();
    s.host.inject(s.node, peer, match_reply(first.poll, {idc})); // Reply time above two rounds.
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies + 1);
    BOOST_CHECK_EQUAL(estimate_of(after, peer), arrival - first.sent);
    BOOST_CHECK_GT(arrival - first.sent, third.sent - first.sent);
    // Occupied again. Once it is older than max_round_duration, a later round's silence replaces it.
    const auto aged = leave_unanswered(d, peer);
    s.host.run_for(3 * Config{}.max_round_duration);
    before = s.host.stats(s.node);
    s.host.inject(s.node, peer, match_reply(aged.poll, {idc}));
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, before.counters.late_replies);
}

// Mutation: a record kept past disconnect would keep a peer's bytes, and fail the zero state check.
BOOST_AUTO_TEST_CASE(T52_a_record_is_released_on_disconnect) {
    const auto c = make_body(52300);
    Scripted s(52300, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    (void)leave_unanswered(d, peer);
    BOOST_CHECK(peer_of(s.host.stats(s.node), peer) != nullptr);
    s.host.disconnect_peer(s.node, peer);
    BOOST_CHECK(peer_of(s.host.stats(s.node), peer) == nullptr);
    s.host.audit();
}

// Mutation: a record that grows with each unanswered round, or a queue of them, moves the peer's bytes.
BOOST_AUTO_TEST_CASE(T12_late_records_stay_in_fixed_peer_bytes) {
    const auto c = make_body(12950);
    Scripted s(12950, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    (void)leave_unanswered(d, peer);
    const auto bytes = peer_of(s.host.stats(s.node), peer)->state_bytes;
    for (unsigned round = 0; round < 20; ++round) {
        (void)leave_unanswered(d, peer);
        BOOST_CHECK_EQUAL(peer_of(s.host.stats(s.node), peer)->state_bytes, bytes);
    }
}

// Mutation: letting a record satisfy a later round's slot fails the open slot and the zero votes.
BOOST_AUTO_TEST_CASE(T21_a_late_reply_never_matches_a_later_round_slot) {
    const auto c = make_body(21600);
    Scripted s(21600, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const PeerId peer = d.await(120000000, 0).round.slots.front().peer;
    d.abstain_all();
    const auto left = leave_unanswered(d, peer);
    // Every peer is sampled at D=K, so the next round has a slot for this peer.
    const auto opened = d.await(120000000, 0);
    const auto counters_before = find_item(opened, idc)->count_in;
    s.host.inject(s.node, peer, match_reply(left.poll, {idc}));
    const auto after = s.host.stats(s.node);
    const auto *slot = slot_of(after, peer);
    BOOST_REQUIRE(slot != nullptr);
    BOOST_CHECK(slot->state == SlotState::unanswered);
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_in, counters_before);
}

// Mutation: an estimate frozen at its connect value keeps the next round at the old normal duration,
// and fails the exact duration after the late replies.
BOOST_AUTO_TEST_CASE(T16_rtt_rise_after_connect_raises_the_estimate_through_late_replies) {
    const auto c = make_body(16700);
    Scripted s(16700, K8, 512, {c}, k8, with_rtt(1000));
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const auto a = threshold(K8);
    // One honest round at the connect estimate.
    d.await(120000000, 1000);
    d.answer_match({idc});
    // Every peer now takes far longer than the round, so the whole round is left unanswered.
    d.await(120000000, 0);
    const auto late = d.polls();
    d.end_round();
    const auto next = d.await(120000000, 0);
    const auto delay = next.round.deadline - s.host.now() - 1 > 0 ? std::min<Time>(next.round.deadline - s.host.now() - 1, 1000) : 0;
    s.host.run_for(delay);
    const auto arrival = s.host.now();
    for (const auto &poll : late) s.host.inject(s.node, poll.peer, match_reply(poll.poll, {idc}));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.late_replies, K8);
    for (const auto &poll : late) BOOST_CHECK_EQUAL(estimate_of(after, poll.peer), arrival - poll.sent);
    // All slots abstain: no growth, so the next duration decays toward the new normal.
    d.abstain_all();
    const auto following = d.await(120000000, 0);
    const auto normal = ov::normal_duration(std::vector<std::int64_t>(K8, arrival - late.front().sent), a, 4, 16000000);
    BOOST_CHECK_EQUAL(following.round.duration, ov::next_duration(next.round.duration, normal, false, 0, 0, a, 16000000));
    BOOST_CHECK_GE(following.round.duration, normal);
}

// Mutation: without the coin, T7 static's seed at delta=1000 trial=12 runs out the wait, on a review's no-coin node with
// T7's own options. The review's old seed and the fresh ones were K=3 cases, and now only pin settling: no-coin passes them.
BOOST_AUTO_TEST_CASE(T7_stuck_seeds_settle_at_zero_jitter) {
    struct Row {
        std::size_t delta;
        std::uint64_t trial, seed;
    };
    // Each is set up as T7's own trial loop does.
    for (const Row row : {Row{100, 8, 16003495287348616245ULL}, Row{1000, 12, 11615174064402436006ULL}}) {
        std::mt19937_64 bodies(row.seed);
        std::vector<TxHandle> commons;
        for (unsigned i = 0; i < 8; ++i) commons.push_back(make_body(bodies()));
        std::vector<std::vector<TxHandle>> held(MIN_NODES, commons);
        for (std::size_t i = 0; i < row.delta; ++i) held[(i + row.trial) % MIN_NODES].push_back(make_body(bodies()));
        Held mesh(row.seed, held, 2048, cheap());
        BOOST_CHECK(mesh.host.run_until([&](const Host &h) { return all_frozen(h, MIN_NODES, 8 + row.delta); }, 60000000, 20000000));
    }
    // Stuck rates were about 8% at delta 100 and 7% at delta 200, so 100 fresh seeds each find many.
    for (const std::size_t delta : {std::size_t{100}, std::size_t{200}}) {
        std::mt19937_64 seeds(0x743773747563ULL + delta);
        for (unsigned trial = 0; trial < 100; ++trial) {
            const auto seed = seeds();
            BOOST_TEST_CONTEXT("delta=" << delta << " seed=" << seed) {
                Held mesh(seed, spread(seed, MIN_NODES, delta), 2048, cheap());
                BOOST_CHECK(mesh.host.run_until([&](const Host &h) { return all_frozen(h, MIN_NODES, 8 + delta); }, 60000000, 20000000));
            }
        }
    }
}

// Mutation: without late replies, the slow group's estimates stay at the 1 ms cap, and the node never
// hears the slow peers: the wait runs out at K=D at each size.
BOOST_AUTO_TEST_CASE(T7_two_latency_groups_settle_with_default_caps) {
    for (const std::size_t nodes : {std::size_t{8}, std::size_t{12}, std::size_t{16}}) {
        for (std::uint64_t trial = 0; trial < 4; ++trial) {
            BOOST_TEST_CONTEXT("nodes=" << nodes << " trial=" << trial) {
                const auto seed = 0x7432677270ULL + nodes * 100 + trial;
                const std::size_t delta = 40;
                // Half the mesh is 0.2 ms apart, and every other link takes 20 ms. All caps stay 1 ms.
                LinkedMesh mesh(seed, spread(seed, nodes, delta), [&](NodeId x, NodeId y) {
                    const bool fast = x < nodes / 2 && y < nodes / 2;
                    return LinkOptions{fast ? Time{100} : Time{10000}, 0, 0, 1000};
                }, cheap());
                BOOST_CHECK(mesh.host.run_until([&](const Host &h) { return all_frozen(h, nodes, 8 + delta); }, 300000000, 100000000));
            }
        }
    }
}

// Mutation: without late replies a x16 RTT jump on one trial in three stays stuck in epoch 1, past
// any wait, at K=D with honest caps.
BOOST_AUTO_TEST_CASE(T52_rtt_jump_of_sixteen_times_settles_at_k_equals_d) {
    for (const std::size_t nodes : {std::size_t{8}, std::size_t{12}, std::size_t{16}}) {
        for (std::uint64_t trial = 0; trial < 6; ++trial) {
            BOOST_TEST_CONTEXT("nodes=" << nodes << " trial=" << trial) {
                const auto seed = 0x74526a756d70ULL + nodes * 100 + trial;
                const std::size_t delta = 100;
                std::mt19937_64 delays(seed);
                std::vector<Time> delay;
                // Delays of up to 1 ms each way. Honest caps: the connect estimate is the true RTT.
                LinkedMesh mesh(seed, spread(seed, nodes, delta), [&](NodeId, NodeId) {
                    delay.push_back(static_cast<Time>(100 + delays() % 900));
                    return LinkOptions{delay.back(), 0, 0, 2 * delay.back()};
                }, cheap());
                mesh.host.run_for(10000);
                for (std::size_t i = 0; i < mesh.links.size(); ++i) {
                    mesh.host.set_link(mesh.links[i], LinkOptions{16 * delay[i], 0, 0, 2 * delay[i]});
                }
                BOOST_CHECK(mesh.host.run_until([&](const Host &h) { return all_frozen(h, nodes, 8 + delta); }, 300000000, 100000000));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
