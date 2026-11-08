// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.3 §8.5's marks by spent outpoint (T38, T45's recovery), §7.1 row 2 for a contested body (T19),
// and chains under flips (T41's core part). A DIFF never matches, so no root run forms before a case asks.
//
// Tagged @design_pending: a lone body denied a slot being marked at refusal, which §13 leaves to the owner.
// The restart cases below assert nothing about a lone body before its lift, so they stand under either choice.
// Case A of the restart, refused with two tracked spenders and past the bound, is evidence only and isn't here.
#include "fixture_v2.h"
#include "round_driver.h"
#include "vote_script.h"

using snowstorm::ShortId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
using snowstorm::Time;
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
        BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    }
    /** Both members out of W. */
    void expect_both_contested() const {
        const auto after = s.host.stats(s.node);
        for (const auto &body : {a, b}) {
            const auto *found = find_body(after, key_of(body));
            BOOST_REQUIRE(found != nullptr);
            BOOST_CHECK(!found->effective_in);
        }
    }
};
LinkOptions with_rtt(Time rtt) {
    LinkOptions link;
    link.initial_rtt = rtt;
    return link;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §8.5's table, from K=7, the owner's floor. Mutation: an item table, or y=K alone, gives other values.
BOOST_AUTO_TEST_CASE(T38_the_default_bound_follows_k_as_the_table_states) {
    struct Row {
        std::uint32_t k, bound;
    };
    for (const auto &row : {Row{7, 69}, Row{8, 43}, Row{9, 38}, Row{10, 73}, Row{11, 47}, Row{12, 47}, Row{13, 37}, Row{14, 34}, Row{15, 50}, Row{16, 39}, Row{26, 30}, Row{32, 30}, Row{37, 30}}) {
        BOOST_TEST_CONTEXT("K=" << row.k) {
            BOOST_CHECK_EQUAL(default_contested_bound(default_run_table(), row.k), row.bound);
            BOOST_CHECK_EQUAL(ov::default_contested_bound(row.k, root_law(row.k)), row.bound);
        }
    }
}

// Mutation: a bound other than 30 fails one of the two counts. Keeping a preferred member while
// contested fails the flags and W. Blocking the rest of W, or holding it back, fails the freeze.
BOOST_AUTO_TEST_CASE(T38_thirty_rounds_then_both_out_and_the_rest_of_w_freezes) {
    // §8.5: zero selects the bound by K, by the node's function and by the independent one.
    BOOST_REQUIRE_EQUAL(Config{}.contested_bound, 0U);
    BOOST_REQUIRE_EQUAL(default_contested_bound(default_run_table(), K32), BOUND);
    BOOST_REQUIRE_EQUAL(ov::default_contested_bound(K32, root_law(K32)), BOUND);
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

// Mutation: counters clearing a mark fail W. Stopping a contested member's counters fails count_in, and
// stopping FINAL-out fails the other member's class. A run below the gate is still a round without success.
BOOST_AUTO_TEST_CASE(T38_a_mark_outlasts_votes_below_the_gate_while_counters_and_final_out_go_on) {
    EvenPair p(38100);
    p.run_to_bound();
    for (unsigned round = 0; round < 4; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, 22}});
        const auto after = p.s.host.stats(p.s.node);
        BOOST_CHECK(!observed(after, p.a).effective_in);
        BOOST_CHECK_EQUAL(find_item(after, p.ida)->run_length, 0U);
        BOOST_CHECK(find_item(after, p.ida)->finality == Finality::none);
        BOOST_CHECK_EQUAL(find_item(after, p.ida)->count_in, round + 1);
    }
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::retired);
    BOOST_CHECK(find_item(after, p.ida)->preference == Preference::in);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
}

// Mutation: the mark or the conflict step stopping a contested member's IN run fails its length. A
// stored preference taking effect fails W before the lift. No lift at FINAL-in fails W after it, and a
// lift a round late, or one that leaves the rival in, fails the same checks.
BOOST_AUTO_TEST_CASE(T38_a_contested_member_keeps_its_run_and_final_in_lifts_the_mark) {
    EvenPair p(38150);
    p.run_to_bound();
    p.expect_both_contested();
    const auto law = item_law(K32);
    ov::ItemState model;
    for (unsigned round = 1; round <= 2; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}, {p.idb, K32 / 2}});
        model.round(K32, K32, 0, law, {true, false});
        const auto after = p.s.host.stats(p.s.node);
        const auto *item = find_item(after, p.ida);
        BOOST_REQUIRE(item != nullptr);
        BOOST_CHECK_EQUAL(item->run_length, model.run_length);
        BOOST_CHECK_EQUAL(item->run_score, model.run_score);
        BOOST_CHECK(item->preference == Preference::in);
        BOOST_CHECK(!observed(after, p.a).effective_in);
        BOOST_CHECK(!observed(after, p.a).blocked_by_conflict);
    }
    p.d.await();
    vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}, {p.idb, K32 / 2}});
    model.round(K32, K32, 0, law, {true, false});
    BOOST_REQUIRE(model.final_side == ov::Side::in);
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(find_item(after, p.ida)->finality == Finality::final_in);
    BOOST_CHECK(observed(after, p.a).effective_in);
    BOOST_CHECK(!observed(after, p.b).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c), key_of(p.a)}));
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

// Mutation: a clock restarted at rollover reaches the bound late, and one released at rollover never
// reaches it in this script. A mark released at rollover puts the pair back in W after the first cut.
BOOST_AUTO_TEST_CASE(T38_clocks_and_marks_run_across_rollover) {
    const auto c = make_body(38500), a = make_body(38501), b = make_conflict(38502, a);
    Scripted s(38500, K32 + 1, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
    s.host.admit(s.node, a);
    s.host.admit(s.node, b);
    std::uint32_t ended = 0;
    for (; ended < 10; ++ended) {
        d.await();
        vote(d, K32, {{idc, K32}});
    }
    // Both wait in U through this epoch. The epoch freezes on c.
    for (unsigned round = 0; round < 8 && frozen_count(s.host, s.node) == 0; ++round, ++ended) {
        d.await();
        d.answer_match({idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    BOOST_REQUIRE_LT(ended, BOUND - 1);
    // The new epoch's cut chose one of the pair, and the other is active OUT.
    auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, a).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, b).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
    for (; ended < BOUND - 1; ++ended) {
        d.await();
        vote(d, K32, {{ida, K32 / 2}, {idb, K32 / 2}});
    }
    BOOST_CHECK(observed(s.host.stats(s.node), a).effective_in != observed(s.host.stats(s.node), b).effective_in);
    d.await();
    vote(d, K32, {{ida, K32 / 2}, {idb, K32 / 2}});
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
}

// Mutation: a mark released at the freeze lets the next cut select the pair, or a bound bit lifted by a
// later body fails the flags. A mark kept per set loses the lone body, and fails its flag once the rival leaves.
BOOST_AUTO_TEST_CASE(T38_a_mark_survives_rollover_a_lone_body_keeps_it_and_a_later_spender_takes_it) {
    EvenPair p(38600);
    p.run_to_bound();
    p.expect_both_contested();
    for (unsigned round = 0; round < 8 && frozen_count(p.s.host, p.s.node) == 0; ++round) {
        p.d.await();
        p.d.answer_match({p.idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(p.s.host, p.s.node), 1U);
    auto after = p.s.host.stats(p.s.node);
    // §5.4 rule 3: neither is selected at the new epoch's cut, and both stay in U.
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::open);
    // A later body spending the marked outpoint is contested on arrival. Tracking it lifts no bound bit.
    const auto late = make_conflict(38610, p.a), fresh = make_body(38611);
    p.s.host.admit(p.s.node, late);
    p.s.host.remove(p.s.node, key_of(p.b));
    p.s.host.remove(p.s.node, key_of(late));
    // The lone body keeps it: no other body spends the outpoint now.
    p.s.host.admit(p.s.node, fresh);
    const auto cuts = p.s.host.stats(p.s.node).counters.cuts_performed;
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return h.stats(p.s.node).counters.cuts_performed > cuts; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, fresh).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    // And a rival that arrives after the rest of the set left takes it too.
    const auto second = make_conflict(38612, p.a);
    p.s.host.admit(p.s.node, second);
    const auto second_id = p.s.host.id_of(p.s.node, second);
    p.d.await();
    vote(p.d, K32, {{second_id, K32}, {p.ida, K32}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, second).body_class == BodyClass::active);
    BOOST_CHECK(!observed(after, second).effective_in);
    BOOST_CHECK(!observed(after, p.a).effective_in);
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
    BOOST_CHECK_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    const auto working = after.working_root;
    // Contested open bodies wait in U, and a disclosure activates them with W unchanged (§7.1 row 2).
    const auto late = make_conflict(38313, d2);
    p.s.host.admit(p.s.node, late);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), late).body_class == BodyClass::open);
    const auto idl = p.s.host.id_of(p.s.node, late), idd = p.s.host.id_of(p.s.node, d1);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), d1).body_class == BodyClass::open);
    p.d.await();
    vote(p.d, K32, {{p.idc, K32}, {idl, K32}, {idd, K32}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, late).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, d1).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, bridge).body_class == BodyClass::open);
    for (const auto &body : {late, d1}) {
        BOOST_CHECK(find_item(after, p.s.host.id_of(p.s.node, body))->preference == Preference::out);
        BOOST_CHECK(!observed(after, body).effective_in);
    }
    BOOST_CHECK(after.working_root == working);
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, idl), 0U);
}

// §5.4 v5.28, the owner's decision on Q1: the idle cut keeps the contested pair active with its
// tallies, and only the tip clears them. §8.5: the mark outlasts the cut, so neither side is IN.
// Mutation: a return step that sends the pair to U fails its class; one that discards item state
// fails the kept counters; losing the mark at the cut lets a side go IN; a tip that keeps the mark,
// or the tallies, fails the last checks.
BOOST_AUTO_TEST_CASE(T38_pair_alone_keeps_its_tallies_through_an_idle_cut_and_a_tip_clears_them) {
    EvenPair p(38400, false);
    // One round with a majority each way first, so both items have counters to keep: an even round moves none.
    p.d.await();
    vote(p.d, K32, {{p.ida, 20}, {p.idb, 12}});
    for (std::uint32_t round = 0; round < 2 * BOUND && p.s.host.stats(p.s.node).counters.contested_sets == 0; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.ida, K32 / 2}, {p.idb, K32 / 2}});
    }
    auto after = p.s.host.stats(p.s.node);
    BOOST_REQUIRE_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(after.working_root == oracle_root({}));
    struct Tally {
        std::uint64_t in, out;
    };
    const auto tally = [&](const Stats &s, ShortId id) {
        const auto *item = find_item(s, id);
        BOOST_REQUIRE(item != nullptr);
        return Tally{item->count_in, item->count_out};
    };
    const auto ta = tally(after, p.ida), tb = tally(after, p.idb);
    BOOST_REQUIRE_GT(ta.in + ta.out + tb.in + tb.out, 0U);
    // An idle cut is due now. The return step keeps the pair active, with its tallies.
    const auto cuts = after.counters.cuts_performed;
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return h.stats(p.s.node).counters.cuts_performed > cuts; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(after.idle);
    for (const auto &[body, id, kept] : {std::tuple{p.a, p.ida, ta}, std::tuple{p.b, p.idb, tb}}) {
        BOOST_CHECK(observed(after, body).body_class == BodyClass::active);
        BOOST_CHECK(!observed(after, body).effective_in);
        const auto now = tally(after, id);
        BOOST_CHECK_EQUAL(now.in, kept.in);
        BOOST_CHECK_EQUAL(now.out, kept.out);
    }
    // Unrelated traffic is unaffected.
    const auto other = make_body(38410);
    p.s.host.admit(p.s.node, other);
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return observed(h.stats(p.s.node), other).body_class == BodyClass::active; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(after.working_root == oracle_root({key_of(other)}));
    // A tip reset clears the mark and the tallies, and the pair is voted on again.
    p.s.host.change_tip(p.s.node, tip_with({p.a, p.b}, 1));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.a).effective_in != observed(after, p.b).effective_in);
    for (const auto id : {p.s.host.id_of(p.s.node, p.a), p.s.host.id_of(p.s.node, p.b)}) {
        const auto fresh = tally(after, id);
        BOOST_CHECK_EQUAL(fresh.in + fresh.out, 0U);
    }
}

namespace {
/** A lone tracked body `a`, with `c` beside it. `x` is refused with hold_limit listing what it shares with `a`. */
struct Denied {
    TxHandle c, a, x;
    Scripted s;
    Driver d;
    ShortId idc{}, ida{}, idx{};
    OutPointKey shared;
    bool a_held;
    explicit Denied(std::uint64_t seed, bool a_tracked = true)
        : c(make_body(seed)), a(make_body(seed + 1)), x(make_conflict(seed + 2, a)),
          s(seed, K32 + 1, 512, a_tracked ? std::vector<TxHandle>{c, a} : std::vector<TxHandle>{c}, sample_32, long_first_round()), d(s.host, s.node),
          shared(a->spent_inputs()[0]), a_held(a_tracked) {
        idc = s.host.id_of(s.node, c);
        ida = s.host.id_of(s.node, a);
        idx = s.host.id_of(s.node, x);
    }
    BodyRule limit_rule() const {
        BodyRule rule;
        rule.status = BodyStatus::refused;
        rule.refusal = RefusalReason::hold_limit;
        rule.body_tx_hash = x->tx_hash();
        rule.deliver_admission = false;
        rule.result_delay = 100;
        rule.conflict_outpoints = {shared};
        return rule;
    }
    /** A disclosure of x, then its outcome. */
    void refuse() {
        rule_all(s.host, s.node, s.peers, idx, limit_rule());
        d.await();
        // A peer naming a would be a discovery of it, so only a tracked a is named here.
        if (a_held) vote(d, K32, {{idc, K32}, {ida, K32}, {idx, 1}});
        else vote(d, K32, {{idc, K32}, {idx, 1}});
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.hold_backoffs >= 1; }, s.host.now() + 30000000));
    }
};
} // namespace

// Mutation: a mark that needs a second tracked spender leaves a in W. Blocking it fails the flag. A mark
// that clears at the round's end, or at a performed cut, fails the later checks.
BOOST_AUTO_TEST_CASE(T38_hold_limit_marks_a_lone_tracked_body_until_the_tip, SNOWSTORM_DESIGN_PENDING) {
    Denied p(38700);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    p.refuse();
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
    BOOST_CHECK(holds(after.exclusions, p.ida));
    BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
    for (unsigned round = 0; round < 2; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, 22}});
        BOOST_CHECK(!observed(p.s.host.stats(p.s.node), p.a).effective_in);
    }
    // A freeze on the rest doesn't clear it, and the next epoch leaves a in U.
    for (unsigned round = 0; round < 8 && frozen_count(p.s.host, p.s.node) == 0; ++round) {
        p.d.await();
        p.d.answer_match({p.idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(p.s.host, p.s.node), 1U);
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    // A tip clears the mark.
    p.s.host.change_tip(p.s.node, tip_with({p.c, p.a}, 1));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.a).effective_in);
}

// Mutation: a mark dropped when no tracked body spends the outpoint leaves the later body free to be
// selected, and to enter W. Both orders of arrival have to reach the same state.
BOOST_AUTO_TEST_CASE(T38_a_mark_on_an_untracked_outpoint_applies_when_the_body_arrives, SNOWSTORM_DESIGN_PENDING) {
    Denied p(38800, false);
    p.refuse();
    BOOST_CHECK(find_body(p.s.host.stats(p.s.node), key_of(p.a)) == nullptr);
    p.s.host.admit(p.s.node, p.a);
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    // A disclosure activates it, and it stays out of W.
    p.d.await();
    vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
}

// Mutation: marking an outpoint a live FINAL-in body spends takes the network's decision out of W.
BOOST_AUTO_TEST_CASE(T38_no_mark_on_an_outpoint_a_final_in_body_spends) {
    Denied p(38900);
    for (unsigned round = 0; round < 3; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32}});
    }
    BOOST_REQUIRE(find_item(p.s.host.stats(p.s.node), p.ida)->finality == Finality::final_in);
    p.refuse();
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).effective_in);
    BOOST_CHECK_EQUAL(after.counters.contested_marks_dropped, 0U);
}

// Mutation: a record over the limit evicting an older mark, or going uncounted, fails the exact count. The
// outcome's other effects standing is checked by the backoff and the ended record.
BOOST_AUTO_TEST_CASE(T38_marks_at_the_limit_are_counted_and_the_outcome_stands) {
    constexpr std::uint64_t limit = 8, per_list = 6;
    const auto c = make_body(39010);
    const std::vector<TxHandle> refused{make_body(39011), make_body(39012)};
    Scripted s(39010, K32 + 1, 512, {c}, [](Config &config) {
        config.sample_size = K32;
        config.contested_min_time = 0;
        config.max_indexed_inputs = limit;
        config.max_inputs_per_body = per_list;
    }, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    std::uint64_t seed = 39100;
    for (const auto &x : refused) {
        const auto idx = s.host.id_of(s.node, x);
        std::vector<OutPointKey> list;
        for (std::uint64_t i = 0; i < per_list; ++i) list.push_back(make_body(++seed)->spent_inputs()[0]);
        std::sort(list.begin(), list.end());
        BodyRule rule;
        rule.status = BodyStatus::refused;
        rule.refusal = RefusalReason::hold_limit;
        rule.body_tx_hash = x->tx_hash();
        rule.deliver_admission = false;
        rule.conflict_outpoints = list;
        rule_all(s.host, s.node, s.peers, idx, rule);
        const auto backoffs = s.host.stats(s.node).counters.hold_backoffs;
        d.await();
        vote(d, K32, {{idc, K32}, {idx, 1}});
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.hold_backoffs > backoffs; }, s.host.now() + 30000000));
        BOOST_CHECK(find_record(s.host.stats(s.node), idx) == nullptr);
    }
    BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.contested_marks_dropped, 2 * per_list - limit);
    BOOST_CHECK(s.host.last_error(s.node) != ApiError::host_contract_error);
}

namespace {
/** y=21 at K=32 keeps a lone body IN and a member's counters up, below the gate, so no item run forms. */
constexpr std::uint32_t KEEP_IN = 21;
struct Refuser {
    Scripted &s;
    Driver &d;
    ShortId idc;
    /** Other bodies the replies keep IN. */
    std::vector<ShortId> others{};
    std::map<ShortId, std::uint32_t> votes(std::map<ShortId, std::uint32_t> named) const {
        named[idc] = K32;
        for (const auto id : others) named[id] = KEEP_IN;
        return named;
    }
    /** A disclosure of `x`, refused with hold_limit and listing `outpoint`. */
    void refuse(const TxHandle &x, const OutPointKey &outpoint, ShortId ida) {
        const auto idx = s.host.id_of(s.node, x);
        BodyRule rule;
        rule.status = BodyStatus::refused;
        rule.refusal = RefusalReason::hold_limit;
        rule.body_tx_hash = x->tx_hash();
        rule.deliver_admission = false;
        rule.result_delay = 100;
        rule.conflict_outpoints = {outpoint};
        rule_all(s.host, s.node, s.peers, idx, rule);
        d.await();
        vote(d, K32, votes({{ida, KEEP_IN}, {idx, 1}}));
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return fetches_of(h, s.node, idx) >= 1 && find_record(h.stats(s.node), idx) == nullptr; }, s.host.now() + 3000000));
    }
    void rounds(std::uint32_t count, ShortId ida) {
        for (std::uint32_t round = 0; round < count; ++round) {
            d.await();
            vote(d, K32, {{idc, K32}, {ida, KEEP_IN}});
        }
    }
};
} // namespace

// Mutation: a bit set with two tracked spenders takes a real conflict set out of voting, and fails the second
// arm. A TxAdmitted that doesn't lift leaves a out in the first. So the two arrival orders end the same.
BOOST_AUTO_TEST_CASE(T38_a_second_spender_lifts_in_one_order_and_prevents_the_bit_in_the_other) {
    { // Refusal first: the bit is set, and the second spender's TxAdmitted lifts it.
        Denied p(39200);
        p.refuse();
        p.s.host.admit(p.s.node, p.x);
        BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    }
    { // Second spender first: nothing to lift, since two tracked spenders set no bit.
        const auto c = make_body(39300), a = make_body(39301), b = make_conflict(39302, a), x = make_conflict(39303, a);
        Scripted s(39300, K32 + 1, 512, {c, a, b}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        Refuser refuser{s, d, s.host.id_of(s.node, c)};
        refuser.refuse(x, a->spent_inputs()[0], s.host.id_of(s.node, a));
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
        BOOST_CHECK(s.host.last_error(s.node) != ApiError::host_contract_error);
    }
}

// Mutation: a clock that stops at one spender leaves a in W past the bound. A bound that needs two spenders
// does the same. Counting from the removal fails the 29th round's check.
BOOST_AUTO_TEST_CASE(T38_the_clock_runs_on_and_the_bound_fires_at_one_spender) {
    EvenPair p(39400);
    for (unsigned round = 0; round < 10; ++round) p.even_round();
    p.s.host.remove(p.s.node, key_of(p.b));
    Refuser refuser{p.s, p.d, p.idc};
    refuser.rounds(BOUND - 10 - 1, p.ida);
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).effective_in);
    refuser.rounds(1, p.ida);
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(observed(after, p.c).effective_in);
}

// §8.5 and T45. Case B: refused alone, so the lift starts a fresh clock and uses no restart. Case C: two tracked,
// one displaced, then denied, so the first lift restarts the running clock. Rounds under the denial bit run past
// the bound in both, and a bound bit set under a denial bit wouldn't lift, so a would stay out. Case A isn't tested.
// Mutation: no restart in case C fails the first check after the lift. A bound bit under a denial bit does too.
// A restart that isn't fresh, or a clock counted from the denial, fails the count.
BOOST_AUTO_TEST_CASE(T45_a_recovered_node_is_not_past_the_bound_on_its_first_lift_in_cases_b_and_c) {
    const auto after_lift = [](Scripted &s, Refuser &refuser, const TxHandle &a, ShortId ida) {
        BOOST_CHECK(observed(s.host.stats(s.node), a).effective_in);
        refuser.rounds(BOUND - 1, ida);
        BOOST_CHECK(observed(s.host.stats(s.node), a).effective_in);
        refuser.rounds(1, ida);
        BOOST_CHECK(!observed(s.host.stats(s.node), a).effective_in);
    };
    BOOST_TEST_CONTEXT("case B") {
        Denied p(39500);
        Refuser refuser{p.s, p.d, p.idc};
        p.refuse();
        refuser.rounds(BOUND + 5, p.ida);
        p.s.host.admit(p.s.node, p.x);
        after_lift(p.s, refuser, p.a, p.ida);
    }
    BOOST_TEST_CONTEXT("case C") {
        EvenPair p(39600);
        const auto x = make_conflict(39650, p.a);
        Refuser refuser{p.s, p.d, p.idc};
        for (unsigned round = 0; round < 10; ++round) p.even_round();
        p.s.host.remove(p.s.node, key_of(p.b));
        refuser.refuse(x, p.a->spent_inputs()[0], p.ida);
        refuser.rounds(BOUND, p.ida);
        p.s.host.admit(p.s.node, x);
        after_lift(p.s, refuser, p.a, p.ida);
    }
}

// Mutation: a restart on every lift holds the pair in W past 60 rounds, and fails the last check. No restart
// takes a out at the second lift. A lift with no clock using the restart takes a out within the second 30 rounds.
BOOST_AUTO_TEST_CASE(T38_one_restart_per_outpoint_so_at_most_sixty_rounds_in_w) {
    Denied p(39700);
    Refuser refuser{p.s, p.d, p.idc};
    const auto &outpoint = p.shared;
    const auto y = make_conflict(39750, p.a), z = make_conflict(39751, p.a);
    // Lift with no clock: the first 30 rounds, of which the next disclosure is the 29th.
    p.refuse();
    p.s.host.admit(p.s.node, p.x);
    refuser.rounds(BOUND - 2, p.ida);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    // Denial, and the lift that uses the restart: 30 more.
    p.s.host.remove(p.s.node, key_of(p.x));
    refuser.refuse(y, outpoint, p.ida);
    p.s.host.admit(p.s.node, y);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    refuser.rounds(BOUND - 2, p.ida);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    // A second denial, past the bound by its end. The lift leaves the clock, and the bound bit follows at the next round end.
    p.s.host.remove(p.s.node, key_of(y));
    refuser.refuse(z, outpoint, p.ida);
    refuser.rounds(2, p.ida);
    p.s.host.admit(p.s.node, z);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.a).effective_in);
    refuser.rounds(1, p.ida);
    BOOST_CHECK(!observed(p.s.host.stats(p.s.node), p.a).effective_in);
}

// Mutation: a pair with an unrecorded outpoint left in W has no bound at all. Keeping it out once a spender leaves,
// or past a member's FINAL-in, fails the later checks.
BOOST_AUTO_TEST_CASE(T38_a_set_with_no_record_is_contested_until_a_member_is_final_in_or_a_spender_leaves) {
    constexpr std::uint64_t limit = 8, per_list = 8;
    const auto make = [&](std::uint64_t seed, TxHandle &c, TxHandle &a, std::unique_ptr<Scripted> &s) {
        c = make_body(seed);
        a = make_body(seed + 1);
        s = std::make_unique<Scripted>(seed, K32 + 1, 512, std::vector<TxHandle>{c, a}, [](Config &config) {
            config.sample_size = K32;
            config.max_indexed_inputs = limit;
            config.max_inputs_per_body = per_list;
        }, long_first_round());
    };
    const auto fill = [&](Scripted &s, Driver &d, const TxHandle &c, const TxHandle &a, std::uint64_t seed) {
        std::vector<OutPointKey> list;
        for (std::uint64_t i = 0; i < per_list; ++i) list.push_back(make_body(seed + i)->spent_inputs()[0]);
        std::sort(list.begin(), list.end());
        const auto filler = make_body(seed + 100);
        const auto id = s.host.id_of(s.node, filler);
        BodyRule rule;
        rule.status = BodyStatus::refused;
        rule.refusal = RefusalReason::hold_limit;
        rule.body_tx_hash = filler->tx_hash();
        rule.deliver_admission = false;
        rule.conflict_outpoints = list;
        rule_all(s.host, s.node, s.peers, id, rule);
        d.await();
        vote(d, K32, {{s.host.id_of(s.node, c), K32}, {s.host.id_of(s.node, a), KEEP_IN}, {id, 1}});
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return fetches_of(h, s.node, id) >= 1 && find_record(h.stats(s.node), id) == nullptr; }, s.host.now() + 3000000));
    };
    { // A spender leaving returns the other to W.
        TxHandle c, a;
        std::unique_ptr<Scripted> s;
        make(39800, c, a, s);
        Driver d(s->host, s->node);
        fill(*s, d, c, a, 39810);
        BOOST_REQUIRE(observed(s->host.stats(s->node), a).effective_in);
        const auto b = make_conflict(39802, a);
        s->host.admit(s->node, b);
        BOOST_CHECK(!observed(s->host.stats(s->node), a).effective_in);
        s->host.remove(s->node, key_of(b));
        BOOST_CHECK(observed(s->host.stats(s->node), a).effective_in);
    }
    { // A member's FINAL-in ends it.
        TxHandle c, a;
        std::unique_ptr<Scripted> s;
        make(39900, c, a, s);
        Driver d(s->host, s->node);
        fill(*s, d, c, a, 39910);
        const auto idc = s->host.id_of(s->node, c), ida = s->host.id_of(s->node, a);
        s->host.admit(s->node, make_conflict(39902, a));
        BOOST_REQUIRE(!observed(s->host.stats(s->node), a).effective_in);
        for (unsigned round = 0; round < 8 && find_item(s->host.stats(s->node), ida)->finality != Finality::final_in; ++round) {
            d.await();
            vote(d, K32, {{idc, K32}, {ida, K32}});
        }
        BOOST_REQUIRE(find_item(s->host.stats(s->node), ida)->finality == Finality::final_in);
        BOOST_CHECK(observed(s->host.stats(s->node), a).effective_in);
    }
}

// T39, the core's half of the count-first order: a list naming only the outpoint at the limit touches nothing
// else. The host's half, choosing that list, is behind the daemon boundary. §1.5 doesn't state the order, and
// the review asks for count first. Mutation: marking every outpoint the refused body spends takes b out.
BOOST_AUTO_TEST_CASE(T39_a_count_refusal_lists_one_outpoint_and_a_lone_spender_of_another_is_unmarked) {
    const auto c = make_body(39950), a1 = make_body(39951), a2 = make_conflict(39952, a1), b = make_body(39953), x = make_conflict(39954, a1);
    Scripted s(39950, K32 + 1, 512, {c, a1, a2, b}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    Refuser refuser{s, d, s.host.id_of(s.node, c), {s.host.id_of(s.node, b)}};
    refuser.refuse(x, a1->spent_inputs()[0], s.host.id_of(s.node, a1));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, b).effective_in);
    BOOST_CHECK(observed(after, a1).effective_in != observed(after, a2).effective_in);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
}

// Q23, §7.3: "a listed outpoint with two or more tracked spenders isn't marked", and the count is of every body
// indexed on the outpoint, so a spender waiting open in U or one retired counts.
// Mutation: counting only active spenders marks the outpoint, and takes a out of W in both arms.
BOOST_AUTO_TEST_CASE(T38_the_two_spender_test_counts_a_body_open_in_u_and_one_retired) {
    { // Open: a2 arrives after the cut and waits in U.
        const auto c = make_body(39960), a1 = make_body(39961), a2 = make_conflict(39962, a1), x = make_conflict(39963, a1);
        Scripted s(39960, K32 + 1, 512, {c, a1}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        s.host.admit(s.node, a2);
        BOOST_REQUIRE(observed(s.host.stats(s.node), a2).body_class == BodyClass::open);
        Refuser refuser{s, d, s.host.id_of(s.node, c)};
        refuser.refuse(x, a1->spent_inputs()[0], s.host.id_of(s.node, a1));
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(observed(after, a2).body_class == BodyClass::open);
        BOOST_CHECK(observed(after, a1).effective_in);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    }
    { // Retired: a2 goes to FINAL-out and stays tracked.
        const auto c = make_body(39970), a1 = make_body(39971), a2 = make_conflict(39972, a1), x = make_conflict(39973, a1);
        Scripted s(39970, K32 + 1, 512, {c, a1, a2}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida1 = s.host.id_of(s.node, a1), ida2 = s.host.id_of(s.node, a2);
        auto after = s.host.stats(s.node);
        for (unsigned i = 0; i < 24 && find_item(after, ida2)->finality != Finality::final_out; ++i) {
            d.await();
            vote(d, K32, {{idc, K32}, {ida1, K32}});
            after = s.host.stats(s.node);
        }
        BOOST_REQUIRE(find_item(after, ida2)->finality == Finality::final_out);
        Refuser refuser{s, d, idc};
        refuser.refuse(x, a1->spent_inputs()[0], ida1);
        after = s.host.stats(s.node);
        BOOST_CHECK(observed(after, a1).effective_in);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    }
}

// Q23, §8.5: the body left on an outpoint "isn't in a conflict set for §8.2 or for a preferred member". So, stored
// OUT and alone, it isn't kept, and y=n counts OUT under reversed hysteresis, where in the set it moved nothing.
// Mutation: keeping a one-member set's body puts it in W. Reading a set from the clock leaves its counters still.
BOOST_AUTO_TEST_CASE(T38_the_body_left_on_an_outpoint_is_in_no_conflict_set) {
    EvenPair p(39500);
    // A wins, and B goes stored OUT with no run.
    auto after = p.s.host.stats(p.s.node);
    for (unsigned i = 0; i < 4; ++i) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, 22}, {p.idb, 15}});
    }
    after = p.s.host.stats(p.s.node);
    BOOST_REQUIRE(find_item(after, p.idb)->preference == Preference::out);
    BOOST_REQUIRE(!observed(after, p.b).effective_in);
    // In the set, y=n moves nothing.
    const auto even_b = [&] {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, K32 / 2}, {p.idb, K32 / 2}});
        return p.s.host.stats(p.s.node);
    };
    const auto in_set = find_item(after, p.idb)->count_out;
    after = even_b();
    BOOST_CHECK_EQUAL(find_item(after, p.idb)->count_out, in_set);
    // Alone, it's stored OUT in no set, so it isn't kept, and §8.2's other rule reads the same votes: 16 is below t_out.
    p.s.host.remove(p.s.node, key_of(p.a));
    after = p.s.host.stats(p.s.node);
    BOOST_REQUIRE(find_item(after, p.idb)->preference == Preference::out);
    BOOST_CHECK(!observed(after, p.b).effective_in);
    BOOST_CHECK(!observed(after, p.b).blocked_by_conflict);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
    const auto alone = find_item(after, p.idb)->count_out;
    p.d.await();
    vote(p.d, K32, {{p.idc, K32}, {p.idb, K32 / 2}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(find_item(after, p.idb)->count_out, alone + 1);
    BOOST_CHECK(!observed(after, p.b).effective_in);
}

// Q23, §8.5: "With no spender left, nothing is marked, and a later body on that outpoint keeps the old clock, so past
// the bound it's marked at the next round end."
// Mutation: a clock dropped with its last spender gives the later body a new one, and the last check fails. A mark
// set at no spender fails the first, or marks the later body before that round end.
BOOST_AUTO_TEST_CASE(T38_with_no_spender_left_nothing_is_marked_and_a_later_body_keeps_the_old_clock) {
    EvenPair p(39510);
    for (unsigned round = 0; round < 10; ++round) p.even_round();
    p.s.host.remove(p.s.node, key_of(p.a));
    p.s.host.remove(p.s.node, key_of(p.b));
    const auto rest = [&] {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}});
    };
    for (std::uint32_t round = 10; round < BOUND + 5; ++round) rest();
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(p.c)}));
    const auto later = make_conflict(39513, p.a);
    p.s.host.admit(p.s.node, later);
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    rest();
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, later).effective_in);
    // The c-only epoch ends, and a contested body isn't selected by the next cut.
    for (unsigned i = 0; i < 32 && frozen_count(p.s.host, p.s.node) == 0; ++i) {
        p.d.await();
        p.d.answer_match({p.idc});
    }
    BOOST_REQUIRE_GE(frozen_count(p.s.host, p.s.node), 1U);
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, later).body_class == BodyClass::open);
}

// §8.1: below D=7, "working epoch, K, runs, counters, marks and clocks are unchanged", and a clock counts
// ended rounds, so time spent off adds nothing. §8.5: a K lowered within an epoch raises the bound and unsets no mark.
// Mutation: a clock reset by the drop, or one counting time or skipped rounds, fires on the wrong round of the
// first arm. Marks cleared when rounds stop, or at the lower K's higher bound, fail the second.
BOOST_AUTO_TEST_CASE(T21_marks_and_clocks_stand_across_a_drop_below_seven) {
    constexpr std::uint32_t k = K32, bound = BOUND;
    const auto drop_to_six = [](Scripted &s) {
        for (std::size_t i = 6; i < s.peers.size(); ++i) s.host.disconnect_peer(s.node, s.peers[i]);
        s.host.run_for(120000000);
        BOOST_CHECK(!s.host.stats(s.node).round.open);
    };
    { // Ten rounds, one that the drop ends, then back to 33 peers and on to the bound.
        const auto c = make_body(21100), a = make_body(21101), b = make_conflict(21102, a);
        Scripted s(21100, k + 1, 512, {c, a, b}, sample_32, with_rtt(1000));
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
        const auto even = [&] {
            d.await();
            vote(d, k, {{idc, k}, {ida, k / 2}, {idb, k / 2}});
        };
        for (unsigned round = 0; round < 10; ++round) even();
        const auto before = s.host.stats(s.node);
        d.await();
        drop_to_six(s);
        auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.latched_k, before.latched_k);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
        BOOST_CHECK(after.working_root == before.working_root);
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, find_item(before, ida)->count_in);
        BOOST_CHECK_EQUAL(find_item(after, idc)->finality == Finality::final_in, find_item(before, idc)->finality == Finality::final_in);
        for (unsigned i = 0; i < k + 1 - 6; ++i) s.host.connect_wire(s.node, silent_peer(), with_rtt(1000));
        // Eleven rounds have ended, so 18 more leave the clock one short and the next fires it.
        for (std::uint32_t round = 11; round < bound - 1; ++round) even();
        after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
        BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
        even();
        after = s.host.stats(s.node);
        BOOST_CHECK_GE(after.counters.contested_sets, 1U);
        BOOST_CHECK(!observed(after, a).effective_in && !observed(after, b).effective_in);
    }
    { // Marked at K=32, then off, then K=7 with its bound of 69: still out.
        const auto c = make_body(21110), a = make_body(21111), b = make_conflict(21112, a);
        Scripted s(21110, k + 1, 512, {c, a, b}, sample_32, with_rtt(1000));
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
        for (std::uint32_t round = 0; round < bound; ++round) {
            d.await();
            vote(d, k, {{idc, k}, {ida, k / 2}, {idb, k / 2}});
        }
        const auto marks = s.host.stats(s.node).counters.contested_sets;
        BOOST_REQUIRE_GE(marks, 1U);
        d.await();
        drop_to_six(s);
        auto after = s.host.stats(s.node);
        BOOST_CHECK(!observed(after, a).effective_in && !observed(after, b).effective_in);
        s.host.connect_wire(s.node, silent_peer(), with_rtt(1000));
        for (unsigned round = 0; round < 3; ++round) {
            const auto opened = d.await();
            BOOST_REQUIRE_EQUAL(opened.round.k, 7U);
            vote(d, 7, {{idc, 7}, {ida, 3}, {idb, 3}});
            after = s.host.stats(s.node);
            BOOST_CHECK(!observed(after, a).effective_in && !observed(after, b).effective_in);
        }
        BOOST_CHECK_EQUAL(after.counters.contested_sets, marks);
    }
}

// §8.5, v5.9: a bound also needs contested_min_time since its set's clock first started, read at round end.
// Mutation: no time test marks at the 30th round, and fails the first check. Time added to the rounds, or a mark that
// needs a second bound, fails the mark's position. A timer that marks with no round end fails the check at T. A
// default other than 2 s fails the first lines, and a zero that's read as a default fails the last arm.
BOOST_AUTO_TEST_CASE(T38_the_bound_waits_for_contested_min_time_and_fires_at_the_first_round_end_after_it) {
    constexpr Time min_time = 2000000;
    BOOST_REQUIRE_EQUAL(Config{}.contested_min_time, min_time);
    const auto c = make_body(39800), a = make_body(39801), b = make_conflict(39802, a);
    Scripted s(39800, K32 + 1, 512, {c, a, b}, [](Config &config) { config.sample_size = K32; }, with_rtt(1000));
    const auto start = s.host.now();
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
    std::set<Time> round_starts;
    s.host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send && poll_in(*send)) round_starts.insert(time);
        }
    });
    // Rounds well past the bound, in far less than the time.
    for (std::uint32_t round = 0; round < BOUND + 10; ++round) {
        d.await();
        vote(d, K32, {{idc, K32}, {ida, K32 / 2}, {idb, K32 / 2}});
    }
    BOOST_REQUIRE_LT(s.host.now(), start + min_time);
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
    // On to the time, with rounds ending on their timers. Nothing fires until a round ends after it.
    s.host.run_for(start + min_time - s.host.now());
    BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.contested_sets, 0U);
    const auto crossed = s.host.now();
    round_starts.clear();
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.contested_sets >= 1; }, crossed + 120000000));
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, a).effective_in && !observed(after, b).effective_in);
    // The first round end: no other round opened between the time and the mark.
    BOOST_CHECK(std::none_of(round_starts.begin(), round_starts.end(), [&](Time t) { return t < s.host.now(); }));

    // Zero turns it off: the 30th round, at once.
    const auto x = make_body(39810), y = make_body(39811), z = make_conflict(39812, y);
    Scripted off(39810, K32 + 1, 512, {x, y, z}, sample_32, with_rtt(1000));
    const auto off_start = off.host.now();
    Driver off_driver(off.host, off.node);
    const auto idx = off.host.id_of(off.node, x), idy = off.host.id_of(off.node, y), idz = off.host.id_of(off.node, z);
    for (std::uint32_t round = 0; round < BOUND; ++round) {
        BOOST_REQUIRE_EQUAL(off.host.stats(off.node).counters.contested_sets, 0U);
        off_driver.await();
        vote(off_driver, K32, {{idx, K32}, {idy, K32 / 2}, {idz, K32 / 2}});
    }
    BOOST_CHECK_GE(off.host.stats(off.node).counters.contested_sets, 1U);
    BOOST_CHECK_LT(off.host.now(), off_start + min_time);
}

// §8.5, v5.9: "a lift's restart gives the rounds back and doesn't move it." The clock first starts at time zero, the
// lift comes after the time, and the rounds it gives back are fast, so the time is no longer what's waited on.
// Mutation: a restart that moves the time holds a past the 30th round. No restart takes a out at once.
BOOST_AUTO_TEST_CASE(T38_a_lifts_restart_gives_the_rounds_back_and_leaves_the_time) {
    constexpr Time min_time = 2000000;
    const auto c = make_body(39820), a = make_body(39821), b = make_conflict(39822, a), x = make_conflict(39823, a);
    Scripted s(39820, K32 + 1, 512, {c, a, b}, [](Config &config) { config.sample_size = K32; }, with_rtt(1000));
    const auto start = s.host.now();
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
    Refuser refuser{s, d, idc};
    for (unsigned round = 0; round < 10; ++round) {
        d.await();
        vote(d, K32, {{idc, K32}, {ida, K32 / 2}, {idb, K32 / 2}});
    }
    s.host.remove(s.node, key_of(b));
    refuser.refuse(x, a->spent_inputs()[0], ida);
    BOOST_REQUIRE(!observed(s.host.stats(s.node), a).effective_in);
    refuser.rounds(BOUND, ida);
    if (s.host.now() < start + min_time) s.host.run_for(start + min_time - s.host.now());
    s.host.admit(s.node, x);
    const auto lift = s.host.now();
    BOOST_CHECK(observed(s.host.stats(s.node), a).effective_in);
    refuser.rounds(BOUND - 1, ida);
    BOOST_CHECK(observed(s.host.stats(s.node), a).effective_in);
    refuser.rounds(1, ida);
    BOOST_CHECK(!observed(s.host.stats(s.node), a).effective_in);
    BOOST_REQUIRE_LT(s.host.now(), lift + min_time);
}

// §7.7 with the flag off, T54's only required part. The core's half of "identical": the record ends as §7.3 says,
// y>=a for 3 rounds fetches nothing, and displace and gate_fetches stay false and 0. The host audit checks
// displace on every FetchBody in every case. Mutation: a gate that runs with the flag off fetches here.
BOOST_AUTO_TEST_CASE(T54_with_the_gate_off_a_refused_record_ends_and_votes_fetch_nothing) {
    BOOST_CHECK(!Config{}.evidence_gate);
    Denied p(39990);
    p.refuse();
    BOOST_REQUIRE(find_record(p.s.host.stats(p.s.node), p.idx) == nullptr);
    const auto fetches = fetches_of(p.s.host, p.s.node, p.idx);
    for (unsigned round = 0; round < 4; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.idc, K32}, {p.ida, KEEP_IN}, {p.idx, threshold(K32)}});
        BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), fetches);
        BOOST_CHECK(find_record(p.s.host.stats(p.s.node), p.idx) == nullptr);
    }
    BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).counters.gate_fetches, 0U);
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
