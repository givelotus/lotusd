// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5 §§8.2, 8.4 and 8.5 at a live node (T37, and T27's new obligations). Expected counters
// are worked by hand from the text and compared with the vote oracle as well. Each case connects K+1 peers, and
// K=37 (§8.1): a=23, t_in=24, t_out=19, gate 31, and a conflict majority is more than 18 (§§8.2, 8.3). K is odd, so
// y=n needs 36 voters, EVEN below, with one slot abstaining.
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <array>
#include <optional>

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
using namespace snowstorm::v2::test::recovery;

namespace {
constexpr std::uint32_t EVEN = 36, HALF = EVEN / 2;
ov::ItemState stored(bool in) {
    ov::ItemState state;
    state.stored_in = in;
    return state;
}
void expect_counts(const Stats &stats, ShortId id, std::uint64_t in, std::uint64_t out, Preference preference) {
    const auto *item = find_item(stats, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, in);
    BOOST_CHECK_EQUAL(item->count_out, out);
    BOOST_CHECK(item->preference == preference);
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: t_in used where t_out belongs, or the reverse, fails a step at each K. Counting below `a`
// fails the ignored rounds. A cap of anything but 2, or one lowering the larger counter, fails the
// raised counters. Moving preference on a tie fails the steps marked as ties.
BOOST_AUTO_TEST_CASE(T37_each_threshold_both_sides_and_the_cap_at_k_37) {
    for (const std::uint32_t k : {37U}) {
        BOOST_TEST_CONTEXT("K=" << k) {
            const auto a = threshold(k);
            const auto t = ov::thresholds(k, a);
            const auto c = make_body(37000 + k), x = make_body(37100 + k);
            Scripted s(37000 + k, k + 1, 512, {c, x}, no_min_time, long_first_round());
            Driver d(s.host, s.node);
            const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
            auto model = stored(true);
            const auto law = item_law(k);
            const auto step = [&](std::uint32_t voters, std::uint32_t y, std::uint64_t in, std::uint64_t out, Preference preference) {
                BOOST_TEST_CONTEXT("voters=" << voters << " y=" << y) {
                    d.await();
                    vote(d, voters, {{idc, voters}, {idx, y}});
                    if (voters < k) d.end_round();
                    model.round(k, y, voters - y, law);
                    const auto after = s.host.stats(s.node);
                    check_item(after, idx, model);
                    expect_counts(after, idx, in, out, preference);
                }
            };
            using enum Preference;
            step(k, t.t_in, 1, 0, in);          // Stored IN: t_in stays IN.
            step(k, t.t_in - 1, 1, 1, in);      // One short counts OUT. A tie keeps IN.
            step(a - 1, a - 1, 1, 1, in);       // Under `a`: ignored, all YES.
            step(a - 1, 0, 1, 1, in);           // Under `a`: ignored, all NO.
            step(k, t.t_in - 1, 1, 2, out);     // The larger counter decides.
            step(k, t.t_out - 1, 1, 3, out);    // Stored OUT: one short of t_out counts OUT.
            step(k, t.t_out - 1, 2, 4, out);    // The third difference raises the smaller counter.
            step(k, t.t_out, 3, 4, out);        // t_out counts IN.
            step(k, t.t_out, 4, 4, out);        // A tie keeps OUT.
            step(k, t.t_out, 5, 4, in);         // In again.
            BOOST_CHECK_EQUAL(find_item(s.host.stats(s.node), idx)->run_length, 0U);
        }
    }
}

// Mutation: a cap above 2 needs a fourth round, and one at 1 needs only two.
BOOST_AUTO_TEST_CASE(T37_full_lead_needs_three_failing_rounds) {
    const std::uint32_t k = 37;
    const auto a = threshold(k);
    const auto t = ov::thresholds(k, a);
    const auto c = make_body(37200), x = make_body(37201);
    Scripted s(37200, k + 1, 512, {c, x}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    // Support above t_in and below the gate leads without building an item run that could qualify.
    for (unsigned round = 0; round < 5; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {idx, t.t_in}});
    }
    expect_counts(s.host.stats(s.node), idx, 5, 3, Preference::in);
    for (const auto expected : {Preference::in, Preference::in, Preference::out}) {
        d.await();
        vote(d, k, {{idc, k}, {idx, t.t_in - 1}});
        BOOST_CHECK(find_item(s.host.stats(s.node), idx)->preference == expected);
    }
    expect_counts(s.host.stats(s.node), idx, 5, 6, Preference::out);
}

// Mutation: a flip that keeps the root run fails the run after each move. W following stored
// preference alone, not the preferred member, fails the effective flags and the polled root.
BOOST_AUTO_TEST_CASE(T37_w_and_root_follow_preference_and_a_flip_clears_the_run) {
    const std::uint32_t k = 37;
    const auto seed = seed_with_lower_first(37500);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    d.await();
    BOOST_CHECK(d.polls()[0].poll.root == oracle_root({key_of(c), key_of(a)}));
    d.answer_match({idc, ida});
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(after.root_run_length, 1U);
    BOOST_CHECK(observed(after, a).effective_in);
    // Margins after the MATCH: a +1, b -1. Two rounds for b only: b reaches +1, a reaches -1.
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {idb, 21}, {ida, 11}});
    }
    after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(b)}));
    d.await();
    BOOST_CHECK(d.polls()[0].poll.root == oracle_root({key_of(c), key_of(b)}));
    d.answer_match({idc, idb});
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 1U);
    // Back again: the run clears on the second flip too.
    for (unsigned round = 0; round < 4; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {ida, 21}, {idb, 11}});
    }
    after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(a)}));
}

// Mutation: the conflict rule's y>K/2 replaced by t_in or t_out fails the 65/35 arms, where only a
// strict majority counts. Keeping a stored-OUT member, as v5.40 did, or ordering by TxKey, keeps the
// wrong member in the arms where the first arrival loses its first round. An exact half has no arm:
// what the conflict rule does there is under review (v5.5 delta, F1).
BOOST_AUTO_TEST_CASE(T37_both_sides_of_a_split_at_ninety_sixty_five_and_even) {
    const std::uint32_t k = 37;
    for (const std::uint32_t first_yes : {29U, 21U, 3U, 11U}) { // 90/10, 65/35, and the reverses.
        for (const bool first_lower : {true, false}) {
            BOOST_TEST_CONTEXT("first arrival YES " << first_yes << " first lower " << first_lower) {
                std::uint64_t seed = 37600 + first_yes * 100;
                while ((key_of(make_body(seed)) < key_of(make_conflict(seed + 1, make_body(seed)))) != first_lower) seed += 10;
                const auto first = make_body(seed), second = make_conflict(seed + 1, first), c = make_body(seed + 2);
                Scripted s(seed, k + 1, 512, {c, first, second}, no_min_time, long_first_round());
                Driver d(s.host, s.node);
                const auto idf = s.host.id_of(s.node, first), ids = s.host.id_of(s.node, second), idc = s.host.id_of(s.node, c);
                ov::ItemState mf = stored(true), ms = stored(false);
                const ov::RoundContext in_set{true};
                const auto law = item_law(k);
                // v5.41 §8.5: the candidates are the members stored IN (none is FINAL here), by larger margin, then
                // the set's incumbent. In a pair, the incumbent is the member last kept, and §5.4 kept the first.
                bool first_incumbent = true;
                const auto margin = [](const ov::ItemState &m) { return static_cast<std::int64_t>(m.count_in) - static_cast<std::int64_t>(m.count_out); };
                const auto kept = [&]() -> std::optional<bool> {
                    if (mf.stored_in && ms.stored_in) return margin(mf) != margin(ms) ? margin(mf) > margin(ms) : first_incumbent;
                    if (mf.stored_in || ms.stored_in) return mf.stored_in;
                    return std::nullopt;
                };
                // Every member not kept is blocked, and a blocked item gains no IN run, both as the round starts
                // and once the counters have moved.
                const auto clear_unkept = [&](std::optional<bool> first_kept) {
                    for (const bool is_first : {true, false}) {
                        auto &m = is_first ? mf : ms;
                        if (first_kept != is_first && m.run_side == ov::Side::in) m.clear_run();
                    }
                };
                // Few rounds, so that neither side reaches FINAL and the contested bound stays far.
                for (unsigned round = 0; round < 2; ++round) {
                    d.await();
                    vote(d, k, {{idc, k}, {idf, first_yes}, {ids, k - first_yes}});
                    const auto at_start = kept();
                    mf.round(k, first_yes, k - first_yes, law, in_set);
                    ms.round(k, k - first_yes, first_yes, law, in_set);
                    clear_unkept(at_start);
                    clear_unkept(kept());
                    if (const auto now = kept()) first_incumbent = *now;
                    const auto after = s.host.stats(s.node);
                    check_item(after, idf, mf);
                    check_item(after, ids, ms);
                }
                const auto after = s.host.stats(s.node);
                const auto first_kept = kept();
                BOOST_REQUIRE(first_kept.has_value());
                BOOST_CHECK(observed(after, first).effective_in == *first_kept);
                BOOST_CHECK(observed(after, second).effective_in == !*first_kept);
                BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(*first_kept ? first : second)}));
                BOOST_CHECK(*first_kept == (first_yes > 18));
            }
        }
    }
}

// Mutation: a cap of 2 in a set gives other counters here. A y+n<a floor inside a set ignores the 19.
// Leaving stored preference OUT at FINAL-in fails Q10's arms and drops the body from W.
BOOST_AUTO_TEST_CASE(T27_counter_cap_of_eight_and_final_in_sets_stored_in) {
    const std::uint32_t k = 37;
    { // Outside a set, the reviewer's input is ignored: 19 NO is under `a`, and the item never leaves.
        const auto c = make_body(27810), x = make_body(27811);
        Scripted s(27810, k + 1, 512, {c, x}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
        for (unsigned round = 0; round < 12; ++round) {
            d.await();
            vote(d, 19, {{idc, 19}, {idx, 0}});
            d.end_round();
        }
        expect_counts(s.host.stats(s.node), idx, 0, 0, Preference::in);
    }
    { // In a conflict set, 19 NO is a majority of K. Twelve rounds reach out=12, in=4 by the cap.
        const auto seed = seed_with_lower_first(27820);
        const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
        Scripted s(seed, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
        for (unsigned round = 0; round < 12; ++round) {
            d.await();
            vote(d, 19, {{idc, 19}, {ida, 0}, {idb, 19}});
            d.end_round();
        }
        auto after = s.host.stats(s.node);
        expect_counts(after, ida, 4, 12, Preference::out);
        expect_counts(after, idb, 12, 4, Preference::in);
        BOOST_CHECK(observed(after, b).effective_in);
        BOOST_CHECK(!observed(after, a).effective_in);
        // §8.5: unanimous votes give the stored-OUT member behind no run. It stays blocked.
        d.await();
        vote(d, k, {{idc, k}, {ida, k}, {idb, 13}});
        after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(find_item(after, ida)->run_length, 0U);
        BOOST_CHECK(observed(after, a).blocked_by_conflict);
        BOOST_CHECK(find_item(after, ida)->finality == Finality::none);
    }
}

// §8.5's stated delay. Mutation: letting step 2 see its own counter updates gives a run in the overtaking round,
// and FINAL-in a round early. A run for a blocked stored-OUT member reaches FINAL-in in round 3.
BOOST_AUTO_TEST_CASE(T27_a_member_at_margin_eight_overtakes_in_nine_and_is_final_in_at_twelve) {
    const std::uint32_t k = 37;
    // v5.41 §8.5: at round 8 the two are level, and the member behind is still stored OUT, so no candidate.
    const auto seed = seed_with_lower_first(27830);
    const auto ahead = make_body(seed), behind = make_conflict(seed + 1, ahead), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, ahead, behind}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, ahead), idb = s.host.id_of(s.node, behind), idc = s.host.id_of(s.node, c);
    for (unsigned round = 0; round < 12; ++round) {
        d.await();
        vote(d, 19, {{idc, 19}, {ida, 19}, {idb, 0}});
        d.end_round();
    }
    auto after = s.host.stats(s.node);
    expect_counts(after, ida, 12, 4, Preference::in);
    expect_counts(after, idb, 4, 12, Preference::out);
    // Unanimous on the one behind, and a NO majority on the other that stays below `a`, so that it can't retire first.
    for (unsigned round = 1; round <= 12; ++round) {
        BOOST_TEST_CONTEXT("round " << round) {
            d.await();
            vote(d, k, {{idc, k}, {idb, k}, {ida, 18}});
            after = s.host.stats(s.node);
            BOOST_CHECK_EQUAL(observed(after, behind).effective_in, round >= 9);
            BOOST_CHECK_EQUAL(find_item(after, idb)->run_length, round <= 9 ? 0U : round - 9);
            BOOST_CHECK_EQUAL(find_item(after, idb)->finality == Finality::final_in, round == 12);
        }
    }
    expect_counts(after, idb, 16, 12, Preference::in);
    BOOST_CHECK(!observed(after, ahead).effective_in);
    BOOST_CHECK(observed(after, ahead).blocked_by_conflict);
    BOOST_CHECK(observed(after, ahead).body_class == BodyClass::active);
    // Immutable from here.
    d.await();
    vote(d, k, {{idc, k}, {idb, 0}, {ida, 18}});
    expect_counts(s.host.stats(s.node), idb, 16, 12, Preference::in);
}

// v5.41 §8.5: "A stored-OUT member is never a candidate, whatever its votes ... So a set whose members are all stored OUT
// has no member in W." Mutation: keeping a stored-OUT member, the incumbent or the lower TxKey, fails the first check.
BOOST_AUTO_TEST_CASE(T27_a_set_stored_out_on_every_member_has_none_in_w_before_and_after_a_member_retires) {
    const std::uint32_t k = 37;
    const auto seed = seed_with_lower_first(27830);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    // n=19 on a (18 YES) is a majority below `a`, so a moves OUT without an OUT run. b's NO is unanimous, so it
    // reaches a real FINAL-out at the third round.
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {ida, 18}, {idb, 0}});
    }
    auto after = s.host.stats(s.node);
    expect_counts(after, ida, 0, 2, Preference::out);
    BOOST_REQUIRE(observed(after, b).body_class == BodyClass::active);
    BOOST_CHECK(!observed(after, a).effective_in); // Both stored OUT at equal margins: no candidate.
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(observed(after, a).blocked_by_conflict);
    BOOST_CHECK(holds(after.exclusions, ida));
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    d.await();
    vote(d, k, {{idc, k}, {ida, 18}, {idb, 0}});
    after = s.host.stats(s.node);
    BOOST_REQUIRE(observed(after, b).body_class == BodyClass::retired);
    BOOST_CHECK(!observed(after, a).effective_in); // A member retired: still stored OUT, still none.
    BOOST_CHECK(holds(after.exclusions, ida));
    // Votes can still bring it back, once its counters put it stored IN. Whether it counts as blocked
    // on the way isn't asked, so only the end state is.
    for (unsigned round = 0; round < 6; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {ida, k}});
    }
    after = s.host.stats(s.node);
    BOOST_CHECK(find_item(after, ida)->preference == Preference::in);
    BOOST_CHECK(observed(after, a).effective_in);
}

// Mutation: requiring the exact parent key, not its TxId, leaves the child deferred at the cut or
// blocks it when the preferred variant flips (Q7).
BOOST_AUTO_TEST_CASE(T27_child_of_two_variants_follows_the_parent_txid) {
    const std::uint32_t k = 37;
    std::uint64_t seed = 27840;
    while (!(key_of(make_body(seed)) < key_of(make_variant(seed + 1, make_body(seed))))) seed += 10;
    const auto v1 = make_body(seed), v2 = make_variant(seed + 1, v1), child = make_child(seed + 2, {v1}), c = make_body(seed + 3);
    BOOST_REQUIRE(v1->txid() == v2->txid());
    Scripted s(seed, k + 1, 512, {c, v1, v2, child}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto id1 = s.host.id_of(s.node, v1), id2 = s.host.id_of(s.node, v2), idh = s.host.id_of(s.node, child), idc = s.host.id_of(s.node, c);
    auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, child).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, v1).effective_in);
    BOOST_CHECK(observed(after, child).effective_in);
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {id2, 24}, {id1, 11}, {idh, 24}});
    }
    after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, v2).effective_in);
    BOOST_CHECK(!observed(after, v1).effective_in);
    BOOST_CHECK(observed(after, child).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
}

// Mutation: a floor other than `a`, or a t_in of `a`, moves the count at one of the two silent counts.
BOOST_AUTO_TEST_CASE(T21_silence_moves_a_preference_only_at_the_narrow_stated_count) {
    const std::uint32_t k = 37;
    const auto a = threshold(k);
    BOOST_REQUIRE_EQUAL(a, 23U);
    // §5.4: W emptying at this TimerFired would cut and discard c's item. A conflict set's rule keeps a
    // member in W on these same replies, since any majority counts there, so W stays nonempty throughout.
    const auto c = make_body(21700), keep = make_body(21701), rival = make_conflict(21702, keep);
    Scripted s(21700, k + 1, 512, {c, keep, rival}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idk = s.host.id_of(s.node, keep);
    // 15 silent, all others YES: below `a`, and ignored.
    d.await();
    vote(d, k - 15, {{idc, k - 15}, {idk, k - 15}});
    d.end_round();
    expect_counts(s.host.stats(s.node), idc, 0, 0, Preference::in);
    // 14 silent: `a` votes, below t_in, so it counts OUT against a stored-IN item.
    d.await();
    vote(d, k - 14, {{idc, k - 14}, {idk, k - 14}});
    d.end_round();
    BOOST_REQUIRE(observed(s.host.stats(s.node), keep).effective_in);
    expect_counts(s.host.stats(s.node), idc, 0, 1, Preference::out);
    // 13 silent: back up to t_in's side, and at stored OUT even t_out is enough.
    d.await();
    vote(d, k - 13, {{idc, k - 13}, {idk, k - 13}});
    d.end_round();
    expect_counts(s.host.stats(s.node), idc, 1, 1, Preference::out);
}

// Mutation: an upstream-style single threshold for FINAL-in lets a run qualify at y=a, and the item
// goes FINAL here. K=37's stated lengths are 5 at y=31, 4 at y=32 and 3 at y>=33.
BOOST_AUTO_TEST_CASE(T37_final_in_lengths_at_k37) {
    const std::uint32_t k = 37;
    struct Row {
        std::uint32_t y;
        unsigned length;
    };
    for (const auto &row : {Row{31, 5}, Row{32, 4}, Row{33, 3}, Row{37, 3}}) {
        BOOST_TEST_CONTEXT("y=" << row.y) {
            const auto c = make_body(37700 + row.y);
            Scripted s(37700 + row.y, k + 1, 512, {c}, {}, long_first_round());
            Driver d(s.host, s.node);
            const auto idc = s.host.id_of(s.node, c);
            for (unsigned round = 1; round <= row.length; ++round) {
                BOOST_CHECK(find_item(s.host.stats(s.node), idc)->finality == Finality::none);
                d.await();
                vote(d, k, {{idc, row.y}});
            }
            BOOST_CHECK(find_item(s.host.stats(s.node), idc)->finality == Finality::final_in);
        }
    }
    // One below the gate: no success, however long, and the counters still follow t_in.
    const auto c = make_body(37790);
    Scripted s(37790, k + 1, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    for (unsigned round = 0; round < 10; ++round) {
        d.await();
        vote(d, k, {{idc, 30}});
    }
    const auto after = s.host.stats(s.node);
    BOOST_CHECK(find_item(after, idc)->finality == Finality::none);
    BOOST_CHECK_EQUAL(find_item(after, idc)->run_length, 0U);
    BOOST_CHECK(find_item(after, idc)->preference == Preference::in);
}

// §8.2's third branch at the default floor. Mutation: no branch fails the plurality's counts, and a move at y=n or
// under the floor fails the rest.
BOOST_AUTO_TEST_CASE(T37_the_fallback_moves_on_a_plurality_above_the_floor_at_k8_and_k37) {
    struct Row {
        std::uint32_t k, voters, larger, even_voters, under_voters, under_yes;
    };
    for (const auto &row : {Row{37, 31, 18, 30, 22, 12}}) {
        BOOST_TEST_CONTEXT("K=" << row.k) {
            const auto seed = seed_with_lower_first(37800 + row.k * 10);
            const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
            Scripted s(seed, row.k + 1, 512, {c, a, b}, no_min_time, long_first_round());
            Driver d(s.host, s.node);
            const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
            const auto smaller = row.voters - row.larger;
            // Neither side is over K/2, and the plurality moves each member its own way.
            BOOST_REQUIRE_LE(row.larger, row.k / 2);
            d.await();
            vote(d, row.voters, {{idc, row.voters}, {ida, row.larger}, {idb, smaller}});
            expect_counts(s.host.stats(s.node), ida, 1, 0, Preference::in);
            expect_counts(s.host.stats(s.node), idb, 0, 1, Preference::out);
            d.await();
            vote(d, row.voters, {{idc, row.voters}, {ida, smaller}, {idb, smaller}});
            expect_counts(s.host.stats(s.node), ida, 1, 1, Preference::in);
            expect_counts(s.host.stats(s.node), idb, 0, 2, Preference::out);
            // y=n moves nothing.
            d.await();
            vote(d, row.even_voters, {{idc, row.even_voters}, {ida, row.even_voters / 2}, {idb, row.even_voters / 2}});
            expect_counts(s.host.stats(s.node), ida, 1, 1, Preference::in);
            expect_counts(s.host.stats(s.node), idb, 0, 2, Preference::out);
            // Under the floor, a plurality moves nothing.
            d.await();
            vote(d, row.under_voters, {{idc, row.under_voters}, {ida, row.under_yes}, {idb, row.under_yes}});
            expect_counts(s.host.stats(s.node), ida, 1, 1, Preference::in);
            expect_counts(s.host.stats(s.node), idb, 0, 2, Preference::out);
        }
    }
}

// §8.2's `conflict_plurality_floor` at K=37, where a=23. Mutation: a floor of `a` by default moves at 29. Not raising a
// low value moves at 22, and treating a value above K as K moves at 35.
BOOST_AUTO_TEST_CASE(T37_the_plurality_floor_at_29_and_30_above_k_and_below_a) {
    const std::uint32_t k = 37;
    struct Row {
        std::uint32_t floor, under_voters, under_yes, voters, yes; // voters 0: the branch never acts.
    };
    for (const auto &row : {Row{0, 29, 15, 30, 16}, Row{38, 35, 18, 0, 0}, Row{10, 22, 12, 23, 12}}) {
        BOOST_TEST_CONTEXT("floor " << row.floor) {
            const auto seed = seed_with_lower_first(37900 + row.floor * 10);
            const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
            Scripted s(seed, k + 1, 512, {c, a, b}, [&](Config &config) {
                config.conflict_plurality_floor = row.floor;
            }, long_first_round());
            Driver d(s.host, s.node);
            const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
            const auto opened = d.await();
            const auto a_stored = find_item(opened, ida)->preference, b_stored = find_item(opened, idb)->preference;
            vote(d, row.under_voters, {{idc, row.under_voters}, {ida, row.under_yes}, {idb, row.under_voters - row.under_yes}});
            expect_counts(s.host.stats(s.node), ida, 0, 0, a_stored);
            expect_counts(s.host.stats(s.node), idb, 0, 0, b_stored);
            if (row.voters == 0) continue;
            d.await();
            vote(d, row.voters, {{idc, row.voters}, {ida, row.yes}, {idb, row.voters - row.yes}});
            expect_counts(s.host.stats(s.node), ida, 1, 0, Preference::in);
            expect_counts(s.host.stats(s.node), idb, 0, 1, Preference::out);
        }
    }
}

// §8.5's closure at K=37: 24 YES is t_in, 15 YES counts OUT with n=22, below a=23, so no OUT run, and 33 YES is above
// the gate of 31, so an IN run.
// Mutation: flagging only a kept body, or skipping the clear at step 3, keeps the run. Reading step 2's blocking
// after step 3 gives no run in the first such round, or one a round early when the parent returns.
BOOST_AUTO_TEST_CASE(T27_a_stored_out_child_in_no_set_loses_its_run_when_its_parent_leaves_and_regains_it_after) {
    const std::uint32_t k = 37;
    const auto c = make_body(27900), p = make_body(27901), child = make_child(27902, {p});
    Scripted s(27900, k + 1, 512, {c, p, child}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
    const auto go = [&](std::uint32_t parent_yes, std::uint32_t child_yes) {
        d.await();
        vote(d, k, {{idc, k}, {idp, parent_yes}, {idh, child_yes}});
        return s.host.stats(s.node);
    };
    go(24, 15);
    auto after = go(15, 15);
    expect_counts(after, idh, 0, 2, Preference::out);
    expect_counts(after, idp, 1, 1, Preference::in);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    // The parent leaves W at step 3 of the round that gave the child a run at step 2, so the run clears there.
    after = go(15, 33);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK(!observed(after, child).blocked_by_conflict);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_score, 0U);
    expect_counts(after, idh, 1, 2, Preference::out);
    // The next step 2 gives none, and the counters go on: 1:3 to 4:3 brings the parent back at the last of these.
    after = go(15, 33);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    for (unsigned round = 0; round < 2; ++round) {
        after = go(24, 33);
        BOOST_CHECK(!observed(after, p).effective_in);
        BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    }
    // The parent enters W at step 3, so this round's step 2 still gave the child no run.
    after = go(24, 33);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    // The next round's votes do.
    after = go(24, 33);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 1U);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_score, score(k, 33));
}

// The owner's ruling on §8.5: closure's removal at step 3 isn't exempt. Mutation: clearing only what step 2 saw blocked
// keeps the run of a member that was kept when the round started.
BOOST_AUTO_TEST_CASE(T27_a_kept_member_closure_removes_at_step_3_loses_its_run_that_round) {
    const std::uint32_t k = 37;
    const auto p = make_body(27910), c = make_body(27911);
    const std::uint64_t seed = 27920;
    const auto child = make_child(seed, {p}), rival = make_conflict(seed + 1, child);
    Scripted s(seed, k + 1, 512, {c, p, child, rival}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child),
               idr = s.host.id_of(s.node, rival);
    // §5.4 selects the child, which stays stored IN at 24 YES (t_in, below the gate of 31, so no run) and is kept, v5.41
    // §8.5, as the only candidate: the rival stays stored OUT. The parent goes 1:0 then 1:1, still stored IN.
    d.await();
    vote(d, k, {{idc, k}, {idp, 24}, {idh, 24}, {idr, 15}});
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, 24}, {idr, 15}});
    auto after = s.host.stats(s.node);
    expect_counts(after, idh, 2, 0, Preference::in);
    expect_counts(after, idr, 0, 2, Preference::out);
    BOOST_CHECK(observed(after, child).effective_in);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    // 33 YES gives the kept child a run at step 2, and the parent leaves W at step 3, which clears it.
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, 33}, {idr, 15}});
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    expect_counts(after, idh, 3, 0, Preference::in);
}

// §8.5: "a child of a parent that is only stored OUT". Mutation: keeping a stored-OUT parent that is its set's
// incumbent, which v5.41 §8.5 forbids, unblocks the child in the second arm. Reading only kept children fails nothing
// here, since this child is stored IN, so the stored-OUT child above covers that. A run past the first round fails the
// run and FINAL checks.
BOOST_AUTO_TEST_CASE(T27_a_child_of_a_stored_out_parent_is_blocked_unless_that_parent_is_kept) {
    const std::uint32_t k = 37;
    { // A plain parent, stored OUT and so outside W. A y that would be FINAL-in in three rounds buys nothing.
        const auto c = make_body(27930), p = make_body(27931), child = make_child(27932, {p});
        Scripted s(27930, k + 1, 512, {c, p, child}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
        for (unsigned round = 0; round < 5; ++round) {
            d.await();
            vote(d, k, {{idc, k}, {idp, 15}, {idh, 33}});
            const auto after = s.host.stats(s.node);
            BOOST_CHECK(!observed(after, p).effective_in);
            BOOST_CHECK(observed(after, child).blocked_by_dependency);
            BOOST_CHECK(!observed(after, child).effective_in);
            BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
            BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
        }
    }
    { // v5.41 §8.5: a parent that is its set's incumbent but stored OUT, with its rival stored OUT too, isn't kept, so
      // its child is blocked.
        const auto seed = seed_with_lower_first(27940);
        const auto p = make_body(seed), rival = make_conflict(seed + 1, p), c = make_body(seed + 2), child = make_child(seed + 3, {p});
        Scripted s(seed, k + 1, 512, {c, p, rival, child}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idr = s.host.id_of(s.node, rival),
                   idh = s.host.id_of(s.node, child);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            vote(d, k, {{idc, k}, {idp, 15}, {idr, 15}, {idh, 33}});
        }
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(find_item(after, idp)->preference == Preference::out);
        BOOST_CHECK(find_item(after, idr)->preference == Preference::out);
        BOOST_CHECK(is_incumbent(observed(after, p)));
        BOOST_CHECK(!observed(after, p).effective_in);
        BOOST_CHECK(!observed(after, rival).effective_in);
        BOOST_CHECK(observed(after, child).blocked_by_dependency);
        BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    }
}

// §8.5: "It also includes a contested child": the exception is for the mark and the conflict step, not closure.
// Mutation: exempting a contested ID from closure keeps its run past the parent's exit, and clearing it for being
// contested fails the run before that.
BOOST_AUTO_TEST_CASE(T27_a_contested_child_keeps_its_run_until_its_parent_leaves_w) {
    const std::uint32_t k = 37, bound = 30;
    const auto c = make_body(27950), p = make_body(27951), child = make_child(27952, {p}), rival = make_conflict(27953, child);
    Scripted s(27950, k + 1, 512, {c, p, child, rival}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child),
               idr = s.host.id_of(s.node, rival);
    // y=n at 36 voters holds the pair still until the bound, and 24 keeps the parent IN with no run.
    for (std::uint32_t round = 0; round < bound; ++round) {
        d.await();
        vote(d, EVEN, {{idc, EVEN}, {idp, 24}, {idh, HALF}, {idr, HALF}});
    }
    BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    // Three rounds at 15 YES, 21 NO take the parent from a lead of two to stored OUT, with no OUT run.
    d.await();
    vote(d, EVEN, {{idc, EVEN}, {idp, 15}, {idh, HALF}, {idr, HALF}});
    d.await();
    vote(d, EVEN, {{idc, EVEN}, {idp, 15}, {idh, EVEN}, {idr, HALF}});
    auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 1U);
    d.await();
    vote(d, EVEN, {{idc, EVEN}, {idp, 15}, {idh, EVEN}, {idr, HALF}});
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    d.await();
    vote(d, EVEN, {{idc, EVEN}, {idp, 15}, {idh, EVEN}, {idr, HALF}});
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
}

// §8.5: "A Pending item isn't blocked": only a body names its parents. "At admission the rule applies." Mutation: applying
// closure before admission gives no run. Keeping the run at admission fails the first arm, and overwriting FINAL-in
// the second, and letting the body into W fails the flags in both.
BOOST_AUTO_TEST_CASE(T27_a_pending_child_runs_until_admission_and_keeps_a_final_in) {
    const std::uint32_t k = 37;
    for (const bool to_final : {false, true}) {
        BOOST_TEST_CONTEXT("to FINAL-in " << to_final) {
            const auto seed = 27970 + (to_final ? 10U : 0U);
            const auto c = make_body(seed), p = make_body(seed + 1), child = make_child(seed + 2, {p});
            Scripted s(seed, k + 1, 512, {c, p}, no_min_time, long_first_round());
            Driver d(s.host, s.node);
            const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
            BodyRule withheld;
            withheld.body = child;
            withheld.result_delay = FAR_AWAY;
            rule_all(s.host, s.node, s.peers, idh, withheld);
            const auto round = [&](std::uint32_t voters, std::uint32_t child_yes) {
                d.await();
                vote(d, voters, {{idc, voters}, {idp, 15}, {idh, child_yes}});
                return s.host.stats(s.node);
            };
            auto after = round(k, 33);
            BOOST_REQUIRE(find_record(after, idh) != nullptr);
            BOOST_CHECK(find_body(after, key_of(child)) == nullptr);
            BOOST_CHECK(!observed(after, p).effective_in);
            after = round(k, 33);
            BOOST_REQUIRE(find_item(after, idh) != nullptr);
            BOOST_CHECK_GE(find_item(after, idh)->run_length, 1U);
            if (to_final) {
                for (unsigned i = 0; i < 16 && find_item(after, idh)->finality != Finality::final_in; ++i) after = round(k, k);
                BOOST_REQUIRE(find_item(after, idh)->finality == Finality::final_in);
            } else {
                BOOST_REQUIRE(find_item(after, idh)->finality == Finality::none);
            }
            s.host.admit(s.node, child);
            after = s.host.stats(s.node);
            BOOST_REQUIRE(find_item(after, idh) != nullptr);
            BOOST_CHECK(!observed(after, child).effective_in);
            BOOST_CHECK(observed(after, child).blocked_by_dependency);
            if (to_final) {
                BOOST_CHECK(find_item(after, idh)->finality == Finality::final_in);
            } else {
                BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
                BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
            }
        }
    }
}

// §8.5: "Contested levels do add up, at L per level": FINAL-in in rounds 3, 6, 9 and 12 at K=37 with y>=33. Mutation:
// exempting a contested child from closure gives all four in round 3, and a level waiting beyond its parent's FINAL-in
// fails the later rounds.
BOOST_AUTO_TEST_CASE(T27_contested_chain_lands_one_level_every_three_rounds_at_k37) {
    const std::uint32_t k = 37, bound = 30;
    const auto c = make_body(27990);
    std::vector<TxHandle> chain{make_body(27991)}, rivals{make_conflict(27992, chain[0])};
    for (std::uint64_t level = 1; level < 4; ++level) {
        chain.push_back(make_child(27991 + 10 * level, {chain.back()}));
        rivals.push_back(make_conflict(27992 + 10 * level, chain.back()));
    }
    std::vector<TxHandle> tracked{c};
    tracked.insert(tracked.end(), chain.begin(), chain.end());
    tracked.insert(tracked.end(), rivals.begin(), rivals.end());
    Scripted s(27990, k + 1, 512, tracked, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto id = [&](const TxHandle &body) { return s.host.id_of(s.node, body); };
    // y=n at 36 voters holds every pair still until the bound. A level's parent isn't blocked yet: the root is unused.
    std::map<ShortId, std::uint32_t> even{{id(c), 36}};
    for (std::size_t level = 0; level < 4; ++level) {
        even[id(chain[level])] = 18;
        even[id(rivals[level])] = 18;
    }
    for (std::uint32_t round = 0; round < bound; ++round) {
        d.await();
        vote(d, 36, even);
    }
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE_GE(after.counters.contested_sets, 4U);
    for (const auto &body : chain) BOOST_CHECK(!observed(after, body).effective_in);
    std::map<ShortId, std::uint32_t> landing{{id(c), k}};
    for (std::size_t level = 0; level < 4; ++level) {
        landing[id(chain[level])] = k;
        landing[id(rivals[level])] = 0;
    }
    for (unsigned round = 1; round <= 12; ++round) {
        d.await();
        vote(d, k, landing);
        after = s.host.stats(s.node);
        for (unsigned level = 0; level < 4; ++level) {
            BOOST_TEST_CONTEXT("round " << round << " level " << level) {
                const bool final_in = round >= 3 * (level + 1);
                BOOST_CHECK(find_item(after, id(chain[level]))->finality == (final_in ? Finality::final_in : Finality::none));
            }
        }
    }
}

// §8.5's three-way exception: A-B on o1, B-C on o2, all marked. Mutation: lifting o2 as well blocks B, and it never
// runs. Blocking B once A is kept does the same. Emitting per round fails the count, and keeping either fails W.
// Testing C only against kept bodies, as v5.7 did, lets C into W, where it could freeze beside a live FINAL-in.
BOOST_AUTO_TEST_CASE(T27_three_way_chain_of_marks_lifts_one_outpoint_and_ends_in_a_double_final_in) {
    const std::uint32_t k = 37, bound = 30;
    const auto a = make_body(27960), other = make_body(27961), c = make_body(27962);
    std::vector<OutPointKey> inputs{a->spent_inputs()[0], other->spent_inputs()[0]};
    std::sort(inputs.begin(), inputs.end());
    const auto b = make_spender(27963, std::move(inputs));
    Scripted s(27960, k + 1, 512, {c, a, b, other}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b),
               ido = s.host.id_of(s.node, other);
    const auto round = [&](std::uint32_t a_yes, std::uint32_t b_yes) {
        d.await();
        vote(d, EVEN, {{idc, EVEN}, {ida, a_yes}, {idb, b_yes}, {ido, HALF}});
        return s.host.stats(s.node);
    };
    for (std::uint32_t i = 0; i < bound; ++i) round(HALF, HALF);
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, other).effective_in);
    unsigned rounds = 0;
    while (find_item(after, ida)->finality != Finality::final_in && rounds++ < 16) after = round(EVEN, HALF);
    BOOST_REQUIRE(find_item(after, ida)->finality == Finality::final_in);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, other).effective_in); // o2's mark stands.
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 0U);
    rounds = 0;
    after = round(EVEN, EVEN);
    BOOST_CHECK_EQUAL(find_item(after, idb)->run_length, 1U); // Contested through o2, so not blocked by A.
    while (find_item(after, idb)->finality != Finality::final_in && rounds++ < 16) after = round(EVEN, EVEN);
    BOOST_REQUIRE(find_item(after, idb)->finality == Finality::final_in);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    // §8.5, v5.8: B's FINAL-in lifted o2, and the third member conflicts a live FINAL-in, though nothing kept. It stays out.
    BOOST_CHECK(!observed(after, other).effective_in);
    BOOST_CHECK(observed(after, other).blocked_by_conflict);
    BOOST_CHECK_EQUAL(find_item(after, ido)->run_length, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    for (unsigned i = 0; i < 12; ++i) {
        after = round(EVEN, EVEN);
        BOOST_CHECK(!observed(after, other).effective_in);
        BOOST_CHECK_EQUAL(find_item(after, ido)->run_length, 0U);
    }
    // Matches can freeze only what's left in W.
    for (unsigned i = 0; i < 32 && frozen_count(s.host, s.node) == 0; ++i) {
        d.await();
        d.answer_match({idc});
    }
    BOOST_REQUIRE_GE(frozen_count(s.host, s.node), 1U);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    const auto &batch = s.host.ledger(s.node).frozen.front().batch;
    BOOST_CHECK(std::none_of(batch.begin(), batch.end(), [&](const FrozenEntry &e) { return e.key == key_of(a) || e.key == key_of(b) || e.key == key_of(other); }));
}

/** §8.5's chains, all marked at K=37: `spends` lists which of `outpoints` each body spends, and `c` stands beside them.
 * Rounds have 36 voters, so y=n moves nothing (§8.2). */
struct MarkedChain {
    static constexpr std::uint32_t k = 37, bound = 30;
    TxHandle c;
    std::vector<TxHandle> members;
    Scripted s;
    Driver d;
    ShortId idc{};
    std::vector<ShortId> ids;
    static std::vector<TxHandle> build(std::uint64_t seed, const std::vector<std::vector<unsigned>> &spends) {
        // Each outpoint comes from a body nobody tracks.
        std::vector<OutPointKey> outpoints;
        for (unsigned i = 0; i < 8; ++i) outpoints.push_back(make_body(seed + 100 + i)->spent_inputs()[0]);
        std::vector<TxHandle> out;
        for (std::size_t m = 0; m < spends.size(); ++m) {
            std::vector<OutPointKey> inputs;
            for (const auto o : spends[m]) inputs.push_back(outpoints[o]);
            std::sort(inputs.begin(), inputs.end());
            out.push_back(make_spender(seed + 1 + m, std::move(inputs)));
        }
        return out;
    }
    static std::vector<TxHandle> with_c(const TxHandle &c, std::vector<TxHandle> members) {
        members.insert(members.begin(), c);
        return members;
    }
    MarkedChain(std::uint64_t seed, const std::vector<std::vector<unsigned>> &spends)
        : c(make_body(seed)), members(build(seed, spends)), s(seed, k + 1, 512, with_c(c, members), no_min_time, long_first_round()), d(s.host, s.node),
          idc(s.host.id_of(s.node, c)) {
        for (const auto &m : members) ids.push_back(s.host.id_of(s.node, m));
        for (std::uint32_t i = 0; i < bound; ++i) round({});
        BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    }
    /** One round: the named members at 36 YES, the others at y=n, which moves nothing. */
    Stats round(const std::set<std::size_t> &yes) {
        std::map<ShortId, std::uint32_t> votes{{idc, EVEN}};
        for (std::size_t m = 0; m < ids.size(); ++m) votes[ids[m]] = yes.contains(m) ? EVEN : HALF;
        d.await();
        vote(d, EVEN, votes);
        return s.host.stats(s.node);
    }
    bool is_final(const Stats &stats, std::size_t m) const { return find_item(stats, ids[m])->finality == Finality::final_in; }
    /** Rounds with `yes` at 36 until `until` is FINAL-in. */
    Stats until_final(const std::set<std::size_t> &yes, std::size_t until) {
        auto after = s.host.stats(s.node);
        for (unsigned i = 0; i < 16 && !is_final(after, until); ++i) after = round(yes);
        BOOST_REQUIRE(is_final(after, until));
        return after;
    }
    std::uint64_t anomalies() const { return anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in); }
    void expect_only_c_in_w(const Stats &after) const {
        for (const auto &m : members) BOOST_CHECK(!observed(after, m).effective_in);
        BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    }
};

// §8.5: C reaching FINAL-in before B. B has to be still running when C lands, since an uncontested B conflicting
// a live FINAL-in is blocked. So B lands in C's round, or B is contested through another outpoint.
// Mutation: a pair reported per item, or one anomaly per round, fails the first arm's 2. Staging that lets
// traversal order pick a winner fails it too. A node that clears a run a mark still protects fails the last arm's 2.
BOOST_AUTO_TEST_CASE(T27_c_final_in_no_later_than_b_gives_two_pairs_and_a_later_b_stays_out) {
    const std::size_t A = 0, B = 1, C = 2;
    { // A, then B and C in one round.
        MarkedChain chain(27970, {{0}, {0, 1}, {1}});
        chain.until_final({A}, A);
        BOOST_CHECK_EQUAL(chain.anomalies(), 0U);
        const auto after = chain.until_final({B, C}, C);
        BOOST_REQUIRE(chain.is_final(after, B));
        BOOST_CHECK_EQUAL(chain.anomalies(), 2U);
        chain.expect_only_c_in_w(after);
    }
    { // A, then C strictly first, with nothing else marking B: C's lift leaves B conflicting two live FINAL-ins.
        MarkedChain chain(27980, {{0}, {0, 1}, {1}});
        chain.until_final({A}, A);
        auto after = chain.until_final({C}, C);
        BOOST_CHECK(observed(after, chain.members[B]).blocked_by_conflict);
        for (unsigned i = 0; i < 12; ++i) {
            after = chain.round({B});
            BOOST_CHECK_EQUAL(find_item(after, chain.ids[B])->run_length, 0U);
        }
        BOOST_CHECK(!chain.is_final(after, B));
        BOOST_CHECK_EQUAL(chain.anomalies(), 0U);
        // A and C don't conflict, so both are kept.
        BOOST_CHECK(observed(after, chain.members[A]).effective_in);
        BOOST_CHECK(observed(after, chain.members[C]).effective_in);
        BOOST_CHECK(!observed(after, chain.members[B]).effective_in);
    }
    { // A, then C strictly first, with B contested through a third outpoint. D, on that outpoint, stays out afterwards.
        const std::size_t D = 3;
        MarkedChain chain(27990, {{0}, {0, 1, 2}, {1}, {2}});
        chain.until_final({A}, A);
        chain.until_final({C}, C);
        const auto running = chain.round({B});
        BOOST_CHECK_EQUAL(find_item(running, chain.ids[B])->run_length, 1U);
        BOOST_CHECK(!observed(running, chain.members[B]).blocked_by_conflict);
        auto after = chain.until_final({B}, B);
        BOOST_CHECK_EQUAL(chain.anomalies(), 2U);
        chain.expect_only_c_in_w(after);
        BOOST_CHECK(observed(after, chain.members[D]).blocked_by_conflict);
    }
}

// §8.5: A-B, C-D and B-C, all FINAL-in, is 3, whatever the order they land in. The middle pair is found
// with both of its members already part of another pair.
// Mutation: a flag per item that skips a pair when both are flagged gives 2. A pair reported at each later
// round end gives more. C uncontested at the last step is blocked, so a node that drops o3's mark fails.
BOOST_AUTO_TEST_CASE(T27_a_longer_chain_ending_a_b_c_d_all_final_in_gives_three_pairs) {
    const std::size_t A = 0, B = 1, C = 2, D = 3;
    const std::vector<std::vector<unsigned>> spends{{0}, {0, 1}, {1, 2}, {2}};
    { // Together.
        MarkedChain chain(28000, spends);
        const auto after = chain.until_final({A, B, C, D}, A);
        for (const auto m : {A, B, C, D}) BOOST_REQUIRE(chain.is_final(after, m));
        BOOST_CHECK_EQUAL(chain.anomalies(), 3U);
        chain.expect_only_c_in_w(after);
    }
    { // The ends, and then the middle in one round: o2 still marks B and C until then.
        MarkedChain chain(28010, spends);
        chain.until_final({A, D}, A);
        BOOST_CHECK_EQUAL(chain.anomalies(), 0U);
        const auto after = chain.until_final({B, C}, B);
        BOOST_REQUIRE(chain.is_final(after, C));
        BOOST_CHECK_EQUAL(chain.anomalies(), 3U);
        chain.expect_only_c_in_w(after);
    }
    { // A and B, then C through o3's mark, and D in C's round.
        MarkedChain chain(28020, spends);
        chain.until_final({A, B}, B);
        BOOST_CHECK_EQUAL(chain.anomalies(), 1U);
        const auto after = chain.until_final({C, D}, C);
        BOOST_REQUIRE(chain.is_final(after, D));
        BOOST_CHECK_EQUAL(chain.anomalies(), 3U);
        chain.expect_only_c_in_w(after);
    }
}

// §8.5: "any live FINAL-in body, kept or not". F is FINAL-in and closure takes it out of W when its parent leaves.
// X, conflicting it, stays out however strong its votes.
// Mutation: testing conflicts against W after closure, in place of every live FINAL-in, lets X in.
BOOST_AUTO_TEST_CASE(T27_a_body_conflicting_a_final_in_member_closure_removed_stays_out) {
    const std::uint32_t k = 37;
    const auto c = make_body(28030), p = make_body(28031), f = make_child(28032, {p}), x = make_conflict(28033, f);
    Scripted s(28030, k + 1, 512, {c, p, f, x}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idf = s.host.id_of(s.node, f), idx = s.host.id_of(s.node, x);
    const auto round = [&](std::uint32_t p_yes, std::uint32_t x_yes) {
        d.await();
        vote(d, k, {{idc, k}, {idp, p_yes}, {idf, k}, {idx, x_yes}});
        return s.host.stats(s.node);
    };
    // 24 keeps the parent IN with no run (t_in, §8.2), and 15 holds X down with no OUT run.
    auto after = s.host.stats(s.node);
    for (unsigned i = 0; i < 20 && find_item(after, idf)->finality != Finality::final_in; ++i) after = round(24, 15);
    BOOST_REQUIRE(find_item(after, idf)->finality == Finality::final_in);
    BOOST_CHECK(observed(after, f).effective_in);
    BOOST_CHECK(!observed(after, x).effective_in);
    // 15 YES, 22 NO takes the parent OUT within three rounds from a lead of two, with no OUT run, as T27's contested child does.
    for (unsigned i = 0; i < 12 && observed(after, p).effective_in; ++i) after = round(15, 15);
    BOOST_REQUIRE(!observed(after, p).effective_in);
    BOOST_CHECK(observed(after, f).blocked_by_dependency);
    BOOST_CHECK(!observed(after, f).effective_in);
    BOOST_CHECK(find_item(after, idf)->finality == Finality::final_in);
    // More rounds at K than any margin needs, past the 16 of §8.5's overtaking.
    for (unsigned i = 0; i < 20; ++i) {
        after = round(15, k);
        BOOST_CHECK(!observed(after, x).effective_in);
        BOOST_CHECK(observed(after, x).blocked_by_conflict);
        BOOST_CHECK_EQUAL(find_item(after, idx)->run_length, 0U);
    }
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 0U);
}

// v5.41 §8.5's draft, by hand from its text. Candidates go "in order of FINAL-in first, then larger count_in - count_out,
// then the set's incumbent, then the body this node admitted first, by lower incarnation". The incumbent "changes only
// when the step keeps another member and either that member strictly outranks it ... or the incumbent is stored OUT",
// and "a tie never moves it". §8.2: "Preference follows the larger counter, and keeps its value on a tie"; in a set,
// y > K/2 counts IN and n > K/2 counts OUT. 21 YES is below the gate of 31, so no round here gains a run.
// Mutation: ordering a tie by incarnation or by lower TxKey keeps a in the third round. Moving the role on a tie fails
// the last round.
BOOST_AUTO_TEST_CASE(T27_the_incumbent_keeps_a_level_tie_against_a_lower_incarnation_and_lower_txkey) {
    const std::uint32_t k = 37;
    // a is admitted first and has the lower TxKey, so both of the orders the draft replaced would keep it at a tie.
    const auto seed = seed_with_lower_first(41100);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    BOOST_REQUIRE_LT(observed(s.host.stats(s.node), a).incarnation, observed(s.host.stats(s.node), b).incarnation);
    const auto round = [&](std::uint32_t a_yes, std::uint32_t b_yes) {
        d.await();
        vote(d, k, {{idc, k}, {ida, a_yes}, {idb, b_yes}});
        return s.host.stats(s.node);
    };
    // a 0:1 stored OUT, b 1:0 stored IN: b is kept, and takes the role from an incumbent stored OUT.
    auto after = round(11, 21);
    BOOST_CHECK(observed(after, b).effective_in);
    BOOST_CHECK(is_incumbent(observed(after, b)));
    BOOST_CHECK(!is_incumbent(observed(after, a)));
    // a 1:1 keeps OUT, b 1:1 keeps IN.
    after = round(21, 11);
    expect_counts(after, ida, 1, 1, Preference::out);
    expect_counts(after, idb, 1, 1, Preference::in);
    BOOST_CHECK(observed(after, b).effective_in);
    // Both 2:1, stored IN and level: the incumbent b, not the lower incarnation or the lower TxKey.
    after = round(21, 21);
    expect_counts(after, ida, 2, 1, Preference::in);
    expect_counts(after, idb, 2, 1, Preference::in);
    BOOST_CHECK(observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(observed(after, a).blocked_by_conflict);
    BOOST_CHECK(is_incumbent(observed(after, b)));
    BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(b)}));
    // a 3:1 strictly outranks b at 2:2, which is still stored IN: a is kept and takes the role.
    after = round(21, 11);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(is_incumbent(observed(after, a)));
    BOOST_CHECK(!is_incumbent(observed(after, b)));
    // Level again at 3:2: the role stays with a.
    after = round(11, 21);
    expect_counts(after, ida, 3, 2, Preference::in);
    expect_counts(after, idb, 3, 2, Preference::in);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(is_incumbent(observed(after, a)));
}

// v5.41 §8.5: "A stored-OUT member is never a candidate, whatever its votes ... So a set whose members are all stored
// OUT has no member in W", and every member is blocked: "Every other member is effectively OUT and blocked", gaining
// "no IN run". The incumbent, kept once, stays one, since no other member is kept. Mutation: keeping the stored-OUT
// member with the larger margin, as v5.40 did, puts a in W and gives it a run in the last round.
BOOST_AUTO_TEST_CASE(T27_a_set_with_every_member_stored_out_has_none_in_w_whatever_the_margins) {
    const std::uint32_t k = 37;
    const auto a = make_body(41200), b = make_conflict(41201, a), c = make_body(41202);
    Scripted s(41200, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    BOOST_CHECK(is_incumbent(observed(s.host.stats(s.node), a)));
    // 15 YES of 37 is n=22 > K/2: both 0:1. Then 36 voters: a's 18:18 moves nothing and b's 15:21 counts OUT.
    d.await();
    vote(d, k, {{idc, k}, {ida, 15}, {idb, 15}});
    d.await();
    vote(d, k - 1, {{idc, k - 1}, {ida, 18}, {idb, 15}});
    auto after = s.host.stats(s.node);
    expect_counts(after, ida, 0, 1, Preference::out);
    expect_counts(after, idb, 0, 2, Preference::out);
    for (const auto &body : {a, b}) {
        BOOST_CHECK(!observed(after, body).effective_in);
        BOOST_CHECK(observed(after, body).blocked_by_conflict);
    }
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    BOOST_CHECK(is_incumbent(observed(after, a)));
    BOOST_CHECK(!is_incumbent(observed(after, b)));
    // 33 YES on a, above the gate: a goes to 1:1 and keeps OUT, and blocked at step 2 it gains no run.
    d.await();
    vote(d, k, {{idc, k}, {ida, 33}, {idb, 15}});
    after = s.host.stats(s.node);
    expect_counts(after, ida, 1, 1, Preference::out);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK_EQUAL(find_item(after, ida)->run_length, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
}

// v5.41 §7.1 row 2: "With a fresh item, W and the root do not change: a body stored OUT is no candidate (§8.5)", and §8.5:
// "A body activated mid-round with a fresh item starts stored OUT, so it is no candidate and blocks no member until votes
// make it stored IN." Once votes make both stored IN at level margins, "a tie keeps the incumbent". The rival has the
// lower TxKey and a at zero counters is level with it. Mutation: a stored-OUT candidate or a TxKey order, as in v5.40,
// lets the disclosure displace a; ordering the tie by TxKey displaces it after the vote.
BOOST_AUTO_TEST_CASE(T27_a_disclosed_rival_at_zero_counters_does_not_displace_the_member_in_w) {
    const std::uint32_t k = 37;
    std::uint64_t seed = 41300;
    while (!(key_of(make_conflict(seed + 1, make_body(seed))) < key_of(make_body(seed)))) seed += 10;
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    // Admitted after the tip's cut, b waits in U until a peer names it (§5.4).
    s.host.admit(s.node, b);
    BOOST_REQUIRE(observed(s.host.stats(s.node), b).body_class == BodyClass::open);
    const auto w_root = oracle_root({key_of(c), key_of(a)});
    d.await();
    d.answer_diff(claimed({idc, ida, idb}), 1);
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE(observed(after, b).body_class == BodyClass::active);
    BOOST_CHECK(find_item(after, idb)->preference == Preference::out);
    BOOST_CHECK_EQUAL(find_item(after, idb)->count_in, 0U);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, a).blocked_by_conflict);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(after.working_root == w_root);
    BOOST_CHECK(is_incumbent(observed(after, a)));
    BOOST_CHECK(!is_incumbent(observed(after, b)));
    // One voter moves nothing. Then a unanimous round: both 1:0, stored IN and level, and the incumbent stays in W.
    d.end_round();
    d.await();
    vote(d, k, {{idc, k}, {ida, k}, {idb, k}});
    after = s.host.stats(s.node);
    expect_counts(after, ida, 1, 0, Preference::in);
    expect_counts(after, idb, 1, 0, Preference::in);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(observed(after, b).blocked_by_conflict);
    BOOST_CHECK_EQUAL(find_item(after, idb)->run_length, 0U);
    BOOST_CHECK(after.working_root == w_root);
}

// v5.41 §5.5 step 2: "All other active bodies and all retired bodies return to U, each conflict set's incumbent keeping
// that role (§8.5)", and §5.4: "A freeze keeps each incumbent that isn't frozen (§5.5), so the rollover's cut selects it
// IN ahead of its rivals, whatever their incarnations ... and they become active stored OUT as below." Here b takes the
// role from a stored-OUT a, both end stored OUT, and the epoch freezes on c alone. 30 MATCH of 37 qualifies the root at
// its seventh round (§8.3), and n=30 is below the gate, so neither member gains an OUT run or retires.
// Mutation: a freeze that drops the incumbent, or a cut by incarnation alone, selects a.
BOOST_AUTO_TEST_CASE(T27_the_incumbent_survives_the_freeze_and_the_rollover_cut_selects_it) {
    const std::uint32_t k = 37, matching = 30;
    const auto a = make_body(41400), b = make_conflict(41401, a), c = make_body(41402);
    Scripted s(41400, k + 1, 512, {c, a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    BOOST_REQUIRE_LT(observed(s.host.stats(s.node), a).incarnation, observed(s.host.stats(s.node), b).incarnation);
    // b 1:0 IN, a 0:1 OUT: b takes the role. Then 15 YES twice: b 1:2 OUT, a 0:3.
    d.await();
    vote(d, k, {{idc, k}, {ida, 11}, {idb, 21}});
    BOOST_CHECK(is_incumbent(observed(s.host.stats(s.node), b)));
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {ida, 15}, {idb, 15}});
    }
    auto after = s.host.stats(s.node);
    expect_counts(after, idb, 1, 2, Preference::out);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    BOOST_CHECK(is_incumbent(observed(after, b)));
    const auto before = frozen_count(s.host, s.node);
    for (unsigned round = 0; round < 12 && frozen_count(s.host, s.node) == before; ++round) {
        d.await();
        const auto polls = d.polls();
        for (std::size_t i = 0; i < polls.size(); ++i) {
            if (i < matching) {
                d.send(polls[i], match_reply(polls[i].poll, {idc}));
            } else {
                auto claim = claimed({idc, ida, idb});
                claim.root = other_root(polls[i].poll.root);
                d.send(polls[i], diff_reply(polls[i], claim));
            }
        }
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), before + 1);
    const auto &batch = s.host.ledger(s.node).frozen.back().batch;
    BOOST_REQUIRE_EQUAL(batch.size(), 1U);
    BOOST_CHECK(batch.front().key == key_of(c));
    after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, b).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, a).body_class == BodyClass::active);
    BOOST_CHECK(find_item(after, idb)->preference == Preference::in);
    BOOST_CHECK(find_item(after, ida)->preference == Preference::out);
    BOOST_CHECK(observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(is_incumbent(observed(after, b)));
    // §5.1: "The working root in epoch k is ρ(O_{k-1} ∪ W)".
    BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(b)}));
}

BOOST_AUTO_TEST_SUITE_END()
