// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.1 §8.5's marks by spent outpoint (T38), §7.1 row 2 for a contested body (T19), and chains
// under flips (T41's core part). A DIFF never matches, so no root run forms before a case asks.
//
// Tagged @design_pending, by the review's "don't pin" list and named only so they aren't lost: what a
// hold_limit does when two tracked bodies already spend the outpoint, and the denial bit's lift through
// TxAdmitted with what its clock then does.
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

// Mutation: losing the mark at an idle cut's return step lets the cut reselect the pair, and W fills.
// A tip that keeps the mark leaves the pair out afterwards. Row 2's idle column: refusing to activate a
// contested body leaves it in U, and making a cut due performs one that nothing asked for.
BOOST_AUTO_TEST_CASE(T38_pair_alone_waits_in_u_through_an_idle_cut_and_a_tip_clears_it) {
    EvenPair p(38400, false);
    for (std::uint32_t round = 0; round < BOUND; ++round) {
        p.d.await();
        vote(p.d, K32, {{p.ida, K32 / 2}, {p.idb, K32 / 2}});
    }
    auto after = p.s.host.stats(p.s.node);
    BOOST_REQUIRE_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(after.working_root == oracle_root({}));
    // An idle cut is due now. The return step moves the pair to U, and rule 3 keeps it there.
    const auto cuts = after.counters.cuts_performed;
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return h.stats(p.s.node).counters.cuts_performed > cuts; }, p.s.host.now() + 30000000));
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(after.idle);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::open);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::open);
    // A disclosure while idle activates the contested body, W stays empty, and no cut becomes due.
    const auto idle_cuts = after.counters.cuts_performed;
    p.d.await();
    vote(p.d, K32, {{p.ida, K32}});
    after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, p.b).body_class == BodyClass::open);
    BOOST_CHECK(!observed(after, p.a).effective_in);
    BOOST_CHECK(after.idle);
    BOOST_CHECK(find_item(after, p.ida)->preference == Preference::out);
    p.s.host.run_for(10000000);
    BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).counters.cuts_performed, idle_cuts);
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
BOOST_AUTO_TEST_CASE(T38_hold_limit_marks_a_lone_tracked_body_until_the_tip) {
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
BOOST_AUTO_TEST_CASE(T38_a_mark_on_an_untracked_outpoint_applies_when_the_body_arrives) {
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

// Not pinned: the review's N6 leaves this lift's clock and what "rejoins" means open.
BOOST_AUTO_TEST_CASE(T38_pending_denial_bit_lifts_when_the_refused_body_is_tracked, SNOWSTORM_DESIGN_PENDING) {
    Denied p(39200);
    p.refuse();
    BOOST_REQUIRE(!observed(p.s.host.stats(p.s.node), p.a).effective_in);
    p.s.host.admit(p.s.node, p.x);
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.a).effective_in);
}

// Not pinned: the review's N1 leaves a refusal with two tracked spenders open.
BOOST_AUTO_TEST_CASE(T38_pending_every_hold_limit_marks_with_two_tracked_spenders, SNOWSTORM_DESIGN_PENDING) {
    const auto c = make_body(39300), a = make_body(39301), b = make_conflict(39302, a), x = make_conflict(39303, a);
    Scripted s(39300, K32 + 1, 512, {c, a, b}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    BodyRule rule;
    rule.status = BodyStatus::refused;
    rule.refusal = RefusalReason::hold_limit;
    rule.body_tx_hash = x->tx_hash();
    rule.deliver_admission = false;
    rule.conflict_outpoints = {a->spent_inputs()[0]};
    rule_all(s.host, s.node, s.peers, idx, rule);
    d.await();
    vote(d, K32, {{idc, K32}, {idx, 1}});
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.hold_backoffs >= 1; }, s.host.now() + 30000000));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, a).effective_in && !observed(after, b).effective_in);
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
