// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"
#include "vote_script.h"

using snowstorm::ShortId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §8.1: K is set "at the first round after a tip reset, a rollover or a performed idle cut". Mutation: with auto_cut off a
// rollover performs no cut, so a K relatched only at a cut stays at 7.
BOOST_AUTO_TEST_CASE(T18_k_relatches_at_a_rollover_with_auto_cut_off) {
    const auto body = make_body(0x18f301);
    Scripted s(0x18f301, MIN_PEERS, 256, {body}, [](Config &config) {
        config.auto_cut = false;
        config.sample_size = 8;
    });
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, body);
    s.host.cut_request(s.node);
    const auto opened = d.await(120000000, 0);
    BOOST_REQUIRE_EQUAL(opened.round.k, 7U);
    s.host.connect_wire(s.node, silent_peer());
    for (unsigned round = 0; round < 64 && s.host.ledger(s.node).frozen.empty(); ++round) {
        d.answer_match({id});
        if (s.host.ledger(s.node).frozen.empty()) d.await(120000000, 0);
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    const auto next = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(next.round.k, 8U);
    BOOST_CHECK_EQUAL(next.latched_k, 8U);
}

// §6.7: decoding reads the current reference. With auto_cut off a freeze performs no cut, so nothing else drops a cache a
// fallback reply filled. Mutation: no invalidation at the freeze decodes against the frozen bodies, 16 differences more
// than 8 cells carry, and y isn't fetched. The abort build also sees it, on any read.
BOOST_AUTO_TEST_CASE(T18_a_reply_after_a_freeze_with_auto_cut_off_decodes_against_the_new_reference) {
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 16; ++i) bodies.push_back(make_body(0x18f400 + i));
    Scripted s(0x18f400, MIN_PEERS, 256, bodies, [](Config &config) {
        config.auto_cut = false;
        config.sample_size = MIN_PEERS;
    });
    Driver d(s.host, s.node);
    IdSet ids;
    for (const auto &body : bodies) ids.insert(s.host.id_of(s.node, body));
    s.host.cut_request(s.node);
    d.await(120000000, 0);
    auto polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{ids, ids, other_root(polls[0].poll.root)}, 64));
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], match_reply(polls[i].poll, ids));
    for (unsigned round = 0; round < 64 && s.host.ledger(s.node).frozen.empty(); ++round) {
        d.await(120000000, 0);
        d.answer_match(ids);
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    const auto x = make_body(0x18f420), y = make_body(0x18f421);
    s.host.admit(s.node, x);
    d.await(120000000, 0);
    polls = d.polls();
    const auto idy = s.host.id_of(s.node, y);
    const auto advertised = s.host.stats(s.node).advertised_ids;
    IdSet raw(advertised.begin(), advertised.end());
    raw.insert(idy);
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{raw, raw, other_root(polls[0].poll.root)}, 8));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idy), 1U);
}

// §6.7, the same at an idle cut with nothing to select. From v5.28 (§5.4, the owner's decision on Q1) the return step keeps
// the contested pairs active, so the reference after the cut still holds their 16 IDs, and a reply naming them and y decodes
// to y alone in 8 cells. Mutation: a return step that empties the reference decodes 17 items in 8 cells and fetches nothing.
BOOST_AUTO_TEST_CASE(T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_kept_reference) {
    constexpr std::uint32_t k = 8;
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 8; ++i) {
        bodies.push_back(make_body(0x18f500 + 2 * i));
        bodies.push_back(make_conflict(0x18f501 + 2 * i, bodies.back()));
    }
    // One more peer than K, so §8.2's coin isn't drawn and y=n stays still.
    Scripted s(0x18f500, k + 1, 256, bodies, [](Config &config) {
        config.sample_size = k;
        config.contested_min_time = 0;
    });
    Driver d(s.host, s.node);
    IdSet ids;
    std::map<ShortId, std::uint32_t> even;
    for (const auto &body : bodies) {
        ids.insert(s.host.id_of(s.node, body));
        even[s.host.id_of(s.node, body)] = k / 2;
    }
    d.await(120000000, 0);
    auto polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{ids, ids, other_root(polls[0].poll.root)}, 64));
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], abstain_reply(polls[i].poll, oracle_wire::RESOURCE_LIMITED));
    for (unsigned round = 0; round < 80 && s.host.stats(s.node).counters.contested_sets == 0; ++round) {
        d.await(120000000, 0);
        vote(d, k, even);
    }
    BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    // Peers now abstain until the idle cut, which selects nothing and keeps the pairs.
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    for (unsigned round = 0; round < 8 && s.host.stats(s.node).counters.cuts_performed == cuts; ++round) {
        d.await(120000000, 0);
        d.abstain_all();
    }
    BOOST_REQUIRE_GT(s.host.stats(s.node).counters.cuts_performed, cuts);
    const auto after_cut = s.host.stats(s.node);
    BOOST_REQUIRE(after_cut.idle);
    for (const auto id : ids) BOOST_CHECK(holds(after_cut.advertised_ids, id));
    const auto y = make_body(0x18f520);
    const auto idy = s.host.id_of(s.node, y);
    auto named = ids;
    named.insert(idy);
    d.await(120000000, 0);
    polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{named, named, other_root(polls[0].poll.root)}, 8));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idy), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
