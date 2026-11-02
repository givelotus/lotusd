// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5 §8.5's contested state, reached by the 30-round bound (T38), and chains under flips
// (T41's core part). The hold_limit route to the mark and what happens to it at rollover are being
// revised, so these cases don't pin them. A DIFF never matches, so no root run forms before a case asks.
#include "fixture_v2.h"
#include "round_driver.h"
#include "vote_script.h"

using snowstorm::ShortId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
constexpr std::uint32_t K32 = 32, BOUND = 30;
/** W={c} plus a pair split evenly, so neither member's counters move. */
struct EvenPair {
    TxHandle a, b, c;
    Scripted s;
    Driver d;
    ShortId ida{}, idb{}, idc{};
    explicit EvenPair(std::uint64_t seed, bool with_common = true)
        : a(make_body(seed)), b(make_conflict(seed + 1, a)), c(make_body(seed + 2)),
          s(seed, K32 + 1, 512, with_common ? std::vector<TxHandle>{c, a, b} : std::vector<TxHandle>{a, b}, sample_32, long_first_round()), d(s.host, s.node) {
        ida = s.host.id_of(s.node, a);
        idb = s.host.id_of(s.node, b);
        idc = s.host.id_of(s.node, c);
    }
    void even_round() {
        d.await();
        vote(d, K32, {{idc, K32}, {ida, K32 / 2}, {idb, K32 / 2}});
    }
    void run_to_bound() {
        for (std::uint32_t round = 0; round < BOUND; ++round) {
            BOOST_REQUIRE_EQUAL(s.host.stats(s.node).counters.contested_sets, 0U);
            even_round();
        }
        BOOST_REQUIRE_EQUAL(s.host.stats(s.node).counters.contested_sets, 1U);
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a bound other than 30 fails one of the two counts. Keeping a preferred member while
// contested fails the flags and W. Blocking the rest of W, or holding it back, fails the freeze.
BOOST_AUTO_TEST_CASE(T38_thirty_rounds_then_both_out_and_the_rest_of_w_freezes) {
    BOOST_REQUIRE_EQUAL(Config{}.contested_bound, BOUND);
    EvenPair p(38000);
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).effective_in != observed(after, p.b).effective_in);
    p.run_to_bound();
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(!observed(after, p.b).effective_in);
    BOOST_CHECK(observed(after, p.c).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
    BOOST_CHECK(holds(after.exclusions, p.ida));
    BOOST_CHECK(holds(after.exclusions, p.idb));
    for (unsigned round = 0; round < 8 && frozen_count(p.s.host, p.s.node) == 0; ++round) {
        p.d.await();
        p.d.answer_match({p.idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(p.s.host, p.s.node), 1U);
    const auto &batch = p.s.host.ledger(p.s.node).frozen.front().batch;
    BOOST_REQUIRE_EQUAL(batch.size(), 1U);
    BOOST_CHECK(batch.front().key == key_of(p.c));
}

// Mutation: contested state cleared by votes fails W. A contested member gaining a run or FINAL-in
// fails its item. FINAL-out or counters stopped by the mark fail the other member.
BOOST_AUTO_TEST_CASE(T38_sticky_against_votes_while_counters_and_final_out_go_on) {
    EvenPair p(38100);
    p.run_to_bound();
    for (unsigned round = 0; round < 4; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}});
        const auto after = p.s.host.stats(p.s.node);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 1U);
        BOOST_CHECK(!observed(after, p.a).effective_in);
        BOOST_CHECK_EQUAL(find_item(after, p.ida)->run_length, 0U);
        BOOST_CHECK(find_item(after, p.ida)->finality == Finality::none);
        BOOST_CHECK_EQUAL(find_item(after, p.ida)->count_in, round + 1);
    }
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::retired);
    BOOST_CHECK(find_item(after, p.ida)->preference == Preference::in);
    BOOST_CHECK(!observed(after, p.a).effective_in);
}

// Mutation: a contested bound that ignores a FINAL-in member fails the immunity.
BOOST_AUTO_TEST_CASE(T38_final_in_member_is_immune) {
    EvenPair p(seed_with_lower_first(38200));
    for (unsigned round = 0; round < 3; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}, {p.idb, K32 / 2}});
    }
    BOOST_REQUIRE(find_item(p.s.host.stats(p.s.node), p.ida)->finality == Finality::final_in);
    for (std::uint32_t round = 3; round < BOUND + 5; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32 / 2}, {p.idb, K32 / 2}});
    }
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(observed(after, p.a).effective_in);
    BOOST_CHECK(!observed(after, p.b).effective_in);
}

// Mutation: a merged set restarting its clock, or taking the later one, reaches the bound late. A
// later member escaping the mark enters a cut or row 2 while it should stay in U.
BOOST_AUTO_TEST_CASE(T38_merged_sets_take_the_earlier_clock_and_a_later_body_takes_the_mark) {
    EvenPair p(38300);
    const auto d1 = make_body(38310), d2 = make_conflict(38311, d1);
    // The second set arrives at round 10. It has its own clock, and a bridge merges the two at round 20.
    for (std::uint32_t round = 0; round < 10; ++round) p.even_round();
    p.s.host.admit(p.s.node, d1);
    p.s.host.admit(p.s.node, d2);
    for (std::uint32_t round = 10; round < 20; ++round) p.even_round();
    std::vector<OutPointKey> inputs{p.a->spent_inputs()[0], d1->spent_inputs()[0]};
    std::sort(inputs.begin(), inputs.end());
    const auto bridge = make_spender(38312, std::move(inputs));
    p.s.host.admit(p.s.node, bridge);
    for (std::uint32_t round = 20; round < BOUND - 1; ++round) p.even_round();
    BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).counters.contested_sets, 0U);
    p.even_round();
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    // Disclosing a contested open member doesn't activate it (§7.1 row 2), and neither does a later body.
    const auto late = make_conflict(38313, d2);
    p.s.host.admit(p.s.node, late);
    const auto idl = p.s.host.id_of(p.s.node, late), idd = p.s.host.id_of(p.s.node, d1);
    p.d.await();
    vote(p.d, K32, {{p.idc, K32}, {idl, K32}, {idd, K32}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, late).body_class == BodyClass::open);
    BOOST_CHECK(observed(after, d1).body_class == BodyClass::open);
    BOOST_CHECK(observed(after, bridge).body_class == BodyClass::open);
}

// Mutation: losing the mark at an idle cut's return step lets the cut reselect the pair, and W fills.
// A tip that keeps the mark leaves the pair out afterwards.
BOOST_AUTO_TEST_CASE(T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it) {
    EvenPair p(38400, false);
    for (std::uint32_t round = 0; round < BOUND; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.ida, K32 / 2}, {p.idb, K32 / 2}});
    }
    auto after = p.s.host.stats(p.s.node);
    BOOST_REQUIRE_EQUAL(after.counters.contested_sets, 1U);
    BOOST_CHECK(after.working_root == oracle_root({}));
    // An idle cut is due now. The return step moves the pair to U, and rule 3 keeps it there.
    const auto cuts = after.counters.cuts_performed;
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return h.stats(p.s.node).counters.cuts_performed > cuts; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(after.idle);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 1U);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::open);
    // Unrelated traffic is unaffected.
    const auto other = make_body(38410);
    p.s.host.admit(p.s.node, other);
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return observed(h.stats(p.s.node), other).body_class == BodyClass::active; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(after.working_root == oracle_root({key_of(other)}));
    // A tip reset clears it, and the pair is voted on again.
    p.s.host.change_tip(p.s.node, tip_with({p.a, p.b}, 1));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.a).effective_in != observed(after, p.b).effective_in);
}

// Mutation: dependency closure read from stored preference, or a flip that leaves a child in W without
// its parent, fails the flags at one of the three moves.
BOOST_AUTO_TEST_CASE(T41_flip_and_flip_back_with_a_child_on_each_side) {
    const auto seed = seed_with_lower_first(41000);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    const auto child_a = make_child(seed + 3, {a}), grandchild_a = make_child(seed + 4, {child_a}), child_b = make_child(seed + 5, {b});
    Scripted s(seed, K32 + 1, 512, {c, a, b, child_a, grandchild_a}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    const auto ch = s.host.id_of(s.node, child_a), gr = s.host.id_of(s.node, grandchild_a);
    const auto expect = [&](bool a_side) {
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(observed(after, a).effective_in == a_side);
        BOOST_CHECK(observed(after, b).effective_in == !a_side);
        BOOST_CHECK(observed(after, child_a).effective_in == a_side);
        BOOST_CHECK(observed(after, grandchild_a).effective_in == a_side);
        BOOST_CHECK(observed(after, child_a).blocked_by_dependency == !a_side);
        BOOST_CHECK(observed(after, grandchild_a).blocked_by_dependency == !a_side);
    };
    expect(true);
    // Children keep t_in support throughout, so only the parent's flip moves them.
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, K32, {{idc, K32}, {idb, 21}, {ida, 11}, {ch, 21}, {gr, 21}});
    }
    expect(false);
    for (unsigned round = 0; round < 4; ++round) {
        d.await();
        vote(d, K32, {{idc, K32}, {ida, 21}, {idb, 11}, {ch, 21}, {gr, 21}});
    }
    expect(true);
    (void)child_b;
}

BOOST_AUTO_TEST_SUITE_END()
