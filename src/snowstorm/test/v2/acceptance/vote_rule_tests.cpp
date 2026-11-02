// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5 §§8.2, 8.4 and 8.5 at a live node (T37, and T27's new obligations). Expected counters
// are worked by hand from the text and compared with the vote oracle as well. Unless a case is about
// the coin, it connects K+1 peers: then n<D, so §8.2 draws no coin and each update is a pure function.
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <array>

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
using namespace snowstorm::v2::test::recovery;

namespace {
std::function<void(Config &)> sample(std::uint32_t k) {
    return [k](Config &config) { config.sample_size = k; };
}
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
BOOST_AUTO_TEST_CASE(T37_each_threshold_both_sides_and_the_cap_at_k_8_16_32) {
    for (const std::uint32_t k : {8U, 16U, 32U}) {
        BOOST_TEST_CONTEXT("K=" << k) {
            const auto a = threshold(k);
            const auto t = ov::thresholds(k, a);
            const auto c = make_body(37000 + k), x = make_body(37100 + k);
            Scripted s(37000 + k, k + 1, 512, {c, x}, sample(k), long_first_round());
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
    const std::uint32_t k = 32;
    const auto a = threshold(k);
    const auto t = ov::thresholds(k, a);
    const auto c = make_body(37200), x = make_body(37201);
    Scripted s(37200, k + 1, 512, {c, x}, sample(k), long_first_round());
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

// Mutation: a coin at n<D makes an update vanish in the first arm. No coin at n=D never skips in the
// second. Skipping an item with y>=a or n>=a fails the third. Drawing only when an item uses the coin
// shifts the stream and fails the fourth. A coin not from the node's seed fails the fifth.
BOOST_AUTO_TEST_CASE(T37_tie_coin_only_at_a_full_sample_with_one_draw_per_round) {
    const std::uint32_t k = 8;
    const auto a = threshold(k);
    /** One entry per tied round: whether its update ran. `lead` rounds first use no coin, or a tie. */
    const auto pattern = [&](std::uint64_t seed, std::size_t peers, unsigned lead, bool lead_uses_coin, unsigned rounds) {
        const auto c = make_body(37300), x = make_body(37301);
        Scripted s(seed, peers, 512, {c, x}, sample(k), long_first_round());
        Driver dr(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
        for (unsigned round = 0; round < lead; ++round) {
            dr.await();
            vote(dr, k, {{idc, k}, {idx, lead_uses_coin ? k / 2 : a}});
        }
        std::vector<bool> ran;
        for (unsigned round = 0; round < rounds; ++round) {
            const auto before = dr.await();
            const auto sum = find_item(before, idx)->count_in + find_item(before, idx)->count_out;
            vote(dr, k, {{idc, k}, {idx, k / 2}});
            const auto after = s.host.stats(s.node);
            ran.push_back(find_item(after, idx)->count_in + find_item(after, idx)->count_out != sum);
        }
        return ran;
    };
    // n<D: y=n=4 below a=6, never skipped.
    for (const bool ran : pattern(37310, k + 1, 0, false, 40)) BOOST_CHECK(ran);
    // n=D: a fair draw, so both outcomes appear. 40 of one kind has probability 2^-39.
    const auto full = pattern(37311, k, 0, false, 40);
    BOOST_CHECK(std::find(full.begin(), full.end(), true) != full.end());
    BOOST_CHECK(std::find(full.begin(), full.end(), false) != full.end());
    // y>=a at n=D: no skip whatever the draw.
    {
        const auto c = make_body(37300), x = make_body(37301);
        Scripted s(37312, k, 512, {c, x}, sample(k), long_first_round());
        Driver dr(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
        for (unsigned round = 0; round < 20; ++round) {
            const auto before = dr.await();
            const auto sum = find_item(before, idx)->count_in + find_item(before, idx)->count_out;
            vote(dr, k, {{idc, k}, {idx, a}}); // y=a=6, n=2.
            const auto after = s.host.stats(s.node);
            BOOST_CHECK_NE(find_item(after, idx)->count_in + find_item(after, idx)->count_out, sum);
        }
    }
    // One draw per full-sample round, whether or not an item uses it: the same stream either way.
    BOOST_CHECK(pattern(37313, k, 5, true, 30) == pattern(37313, k, 5, false, 30));
    // Deterministic by seed, and another seed differs. Eight seeds all agreeing has probability 2^-210.
    BOOST_CHECK(pattern(37314, k, 0, false, 30) == pattern(37314, k, 0, false, 30));
    bool differs = false;
    for (std::uint64_t other = 37315; other < 37323; ++other) differs = differs || pattern(other, k, 0, false, 30) != pattern(37314, k, 0, false, 30);
    BOOST_CHECK(differs);
}

// Mutation: without the coin, this start keeps its labels swapped at K=D with identical delays, and
// the wait for the frozen state runs out.
BOOST_AUTO_TEST_CASE(T37_exact_half_split_at_k_equals_d_leaves_the_lock) {
    for (const std::size_t nodes : {std::size_t{8}, std::size_t{10}, std::size_t{12}}) {
        for (std::uint64_t seed = 0; seed < 8; ++seed) {
            BOOST_TEST_CONTEXT("nodes=" << nodes << " seed=" << seed) {
                const auto base = make_body(37400), split = make_body(37401);
                std::vector<std::vector<TxHandle>> held(nodes, std::vector<TxHandle>{base});
                for (std::size_t n = 0; n < nodes / 2; ++n) held[n].push_back(split);
                Held mesh(37410 + nodes * 100 + seed, held, 256, light());
                const auto done = [&](const Host &h) {
                    if (!h.equal_truth()) return false;
                    return h.stats(0).batches.size() >= 1 && converged_frozen(h);
                };
                BOOST_CHECK(mesh.host.run_until(done, 60000000, 20000000));
            }
        }
    }
}

// Mutation: a flip that keeps the root run fails the run after each move. W following stored
// preference alone, not the preferred member, fails the effective flags and the polled root.
BOOST_AUTO_TEST_CASE(T37_w_and_root_follow_preference_and_a_flip_clears_the_run) {
    const std::uint32_t k = 32;
    const auto seed = seed_with_lower_first(37500);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a, b}, sample(k), long_first_round());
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
// strict majority counts. Dropping stored-OUT candidates strands the arm where the first arrival
// loses. An exact half has no arm: what the conflict rule does there is under review (v5.5 delta, F1).
BOOST_AUTO_TEST_CASE(T37_both_sides_of_a_split_at_ninety_sixty_five_and_even) {
    const std::uint32_t k = 32;
    for (const std::uint32_t first_yes : {29U, 21U, 3U, 11U}) { // 90/10, 65/35, and the reverses.
        for (const bool first_lower : {true, false}) {
            BOOST_TEST_CONTEXT("first arrival YES " << first_yes << " first lower " << first_lower) {
                std::uint64_t seed = 37600 + first_yes * 100;
                while ((key_of(make_body(seed)) < key_of(make_conflict(seed + 1, make_body(seed)))) != first_lower) seed += 10;
                const auto first = make_body(seed), second = make_conflict(seed + 1, first), c = make_body(seed + 2);
                Scripted s(seed, k + 1, 512, {c, first, second}, sample(k), long_first_round());
                Driver d(s.host, s.node);
                const auto idf = s.host.id_of(s.node, first), ids = s.host.id_of(s.node, second), idc = s.host.id_of(s.node, c);
                ov::ItemState mf = stored(true), ms = stored(false);
                const ov::RoundContext in_set{true, false};
                const auto law = item_law(k);
                // §8.5: larger margin, then lower key, keeps a member. The other is blocked, and a blocked item
                // gains no IN run, both as the round starts and once the counters have moved.
                const auto first_is_kept = [&] {
                    const auto margin = [](const ov::ItemState &m) { return static_cast<std::int64_t>(m.count_in) - static_cast<std::int64_t>(m.count_out); };
                    return margin(mf) != margin(ms) ? margin(mf) > margin(ms) : first_lower;
                };
                const auto clear_in_run = [](ov::ItemState &m) {
                    if (m.run_side == ov::Side::in) m.clear_run();
                };
                // Few rounds, so that neither side reaches FINAL and the contested bound stays far.
                for (unsigned round = 0; round < 2; ++round) {
                    d.await();
                    vote(d, k, {{idc, k}, {idf, first_yes}, {ids, k - first_yes}});
                    const bool first_kept_at_start = first_is_kept();
                    mf.round(k, first_yes, k - first_yes, law, in_set);
                    ms.round(k, k - first_yes, first_yes, law, in_set);
                    clear_in_run(first_kept_at_start ? ms : mf);
                    clear_in_run(first_is_kept() ? ms : mf);
                    const auto after = s.host.stats(s.node);
                    check_item(after, idf, mf);
                    check_item(after, ids, ms);
                }
                const auto after = s.host.stats(s.node);
                const auto margin_f = static_cast<std::int64_t>(mf.count_in) - static_cast<std::int64_t>(mf.count_out);
                const auto margin_s = static_cast<std::int64_t>(ms.count_in) - static_cast<std::int64_t>(ms.count_out);
                const bool first_kept = margin_f != margin_s ? margin_f > margin_s : first_lower;
                BOOST_CHECK(observed(after, first).effective_in == first_kept);
                BOOST_CHECK(observed(after, second).effective_in == !first_kept);
                BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(first_kept ? first : second)}));
                BOOST_CHECK(first_kept == (first_yes > 16));
            }
        }
    }
}

// Mutation: a cap of 2 in a set gives other counters here. A y+n<a floor inside a set ignores the 19.
// Leaving stored preference OUT at FINAL-in fails Q10's arms and drops the body from W.
BOOST_AUTO_TEST_CASE(T27_counter_cap_of_eight_and_final_in_sets_stored_in) {
    const std::uint32_t k = 32;
    { // Outside a set, the reviewer's input is ignored: 19 NO is under `a`, and the item never leaves.
        const auto c = make_body(27810), x = make_body(27811);
        Scripted s(27810, k + 1, 512, {c, x}, sample(k), long_first_round());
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
        Scripted s(seed, k + 1, 512, {c, a, b}, sample(k), long_first_round());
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
    // The member behind has the higher key, so a tie at round 8 doesn't keep it.
    const auto seed = seed_with_lower_first(27830);
    const auto ahead = make_body(seed), behind = make_conflict(seed + 1, ahead), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, ahead, behind}, sample(k), long_first_round());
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

// Mutation: keeping a stored-OUT member once another is retired fails the third check. Ignoring
// stored-OUT candidates altogether fails the first.
BOOST_AUTO_TEST_CASE(T27_preferred_member_stored_out_and_none_once_a_member_is_retired) {
    const std::uint32_t k = 32;
    const auto seed = seed_with_lower_first(27830);
    const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
    Scripted s(seed, k + 1, 512, {c, a, b}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idc = s.host.id_of(s.node, c);
    // n=19 on a is a majority below `a`, so a moves OUT without an OUT run. b's NO is unanimous, so it
    // reaches a real FINAL-out at the third round.
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {ida, 13}, {idb, 0}});
    }
    auto after = s.host.stats(s.node);
    expect_counts(after, ida, 0, 2, Preference::out);
    BOOST_REQUIRE(observed(after, b).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, a).effective_in); // The lower key at equal margins, stored OUT.
    d.await();
    vote(d, k, {{idc, k}, {ida, 13}, {idb, 0}});
    after = s.host.stats(s.node);
    BOOST_REQUIRE(observed(after, b).body_class == BodyClass::retired);
    BOOST_CHECK(!observed(after, a).effective_in); // A member retired: stored OUT no longer qualifies.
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
    const std::uint32_t k = 32;
    std::uint64_t seed = 27840;
    while (!(key_of(make_body(seed)) < key_of(make_variant(seed + 1, make_body(seed))))) seed += 10;
    const auto v1 = make_body(seed), v2 = make_variant(seed + 1, v1), child = make_child(seed + 2, {v1}), c = make_body(seed + 3);
    BOOST_REQUIRE(v1->txid() == v2->txid());
    Scripted s(seed, k + 1, 512, {c, v1, v2, child}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto id1 = s.host.id_of(s.node, v1), id2 = s.host.id_of(s.node, v2), idh = s.host.id_of(s.node, child), idc = s.host.id_of(s.node, c);
    auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, child).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, v1).effective_in);
    BOOST_CHECK(observed(after, child).effective_in);
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {id2, 21}, {id1, 11}, {idh, 21}});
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

// §8.2's fallback, away from the floor's value: the replies are above both `a` and K-floor(K/5), or below both.
// Mutation: no fallback fails the plurality's counts, and a move at y=n or under the floor fails the rest.
BOOST_AUTO_TEST_CASE(T37_the_fallback_moves_on_a_plurality_above_the_floor_at_k8_and_k37) {
    struct Row {
        std::uint32_t k, voters, larger, even_voters, under_voters, under_yes;
    };
    for (const auto &row : {Row{8, 7, 4, 6, 5, 3}, Row{37, 31, 18, 30, 22, 12}}) {
        BOOST_TEST_CONTEXT("K=" << row.k) {
            const auto seed = seed_with_lower_first(37800 + row.k * 10);
            const auto a = make_body(seed), b = make_conflict(seed + 1, a), c = make_body(seed + 2);
            Scripted s(seed, row.k + 1, 512, {c, a, b}, sample(row.k), long_first_round());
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

// §8.5's closure, all at K=32: a=21, t_in=22, t_out=17, gate 27. Thirty voters, so 10 YES counts OUT with no OUT run.
// Mutation: flagging only a kept body, or skipping the clear at step 3, keeps the run. Reading step 2's blocking
// after step 3 gives no run in the first such round, or one a round early when the parent returns.
BOOST_AUTO_TEST_CASE(T27_a_stored_out_child_in_no_set_loses_its_run_when_its_parent_leaves_and_regains_it_after) {
    const std::uint32_t k = 32;
    const auto c = make_body(27900), p = make_body(27901), child = make_child(27902, {p});
    Scripted s(27900, k + 1, 512, {c, p, child}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
    const auto go = [&](std::uint32_t parent_yes, std::uint32_t child_yes) {
        d.await();
        vote(d, 30, {{idc, 30}, {idp, parent_yes}, {idh, child_yes}});
        return s.host.stats(s.node);
    };
    go(22, 10);
    auto after = go(10, 10);
    expect_counts(after, idh, 0, 2, Preference::out);
    expect_counts(after, idp, 1, 1, Preference::in);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    // The parent leaves W at step 3 of the round that gave the child a run at step 2, so the run clears there.
    after = go(10, 30);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK(!observed(after, child).blocked_by_conflict);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_score, 0U);
    expect_counts(after, idh, 1, 2, Preference::out);
    // The next step 2 gives none, and the counters go on: 1:3 to 4:3 brings the parent back at the last of these.
    after = go(10, 30);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    for (unsigned round = 0; round < 2; ++round) {
        after = go(22, 30);
        BOOST_CHECK(!observed(after, p).effective_in);
        BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    }
    // The parent enters W at step 3, so this round's step 2 still gave the child no run.
    after = go(22, 30);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    // The next round's votes do.
    after = go(22, 30);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 1U);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_score, score(k, 30));
}

// The owner's ruling on §8.5: closure's removal at step 3 isn't exempt. Mutation: clearing only what step 2 saw blocked
// keeps the run of a member that was kept when the round started.
BOOST_AUTO_TEST_CASE(T27_a_kept_stored_out_member_closure_removes_at_step_3_loses_its_run_that_round) {
    const std::uint32_t k = 32;
    const auto p = make_body(27910), c = make_body(27911);
    std::uint64_t seed = 27920;
    while (!(key_of(make_child(seed, {p})) < key_of(make_conflict(seed + 1, make_child(seed, {p}))))) seed += 10;
    const auto child = make_child(seed, {p}), rival = make_conflict(seed + 1, child);
    Scripted s(seed, k + 1, 512, {c, p, child, rival}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child),
               idr = s.host.id_of(s.node, rival);
    // Both stored OUT at 0:2, and the lower key is kept. 19 NO is a conflict majority under `a`, so no OUT run.
    d.await();
    vote(d, 30, {{idc, 30}, {idp, 22}, {idh, 11}, {idr, 11}});
    d.await();
    vote(d, 30, {{idc, 30}, {idp, 10}, {idh, 11}, {idr, 11}});
    auto after = s.host.stats(s.node);
    expect_counts(after, idh, 0, 2, Preference::out);
    BOOST_CHECK(observed(after, child).effective_in);
    BOOST_CHECK(observed(after, p).effective_in);
    d.await();
    vote(d, 30, {{idc, 30}, {idp, 10}, {idh, 30}, {idr, 11}});
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    expect_counts(after, idh, 1, 2, Preference::out);
}

// §8.5: "a child of a parent that is only stored OUT". Mutation: treating stored OUT as enough to block fails the
// kept parent's arm. Reading only kept children fails nothing here, since this child is stored IN, so the stored-OUT
// child above covers that. A run past the first round fails the run and FINAL checks.
BOOST_AUTO_TEST_CASE(T27_a_child_of_a_stored_out_parent_is_blocked_unless_that_parent_is_kept) {
    const std::uint32_t k = 32;
    { // A plain parent, stored OUT and so outside W. A y that would be FINAL-in in three rounds buys nothing.
        const auto c = make_body(27930), p = make_body(27931), child = make_child(27932, {p});
        Scripted s(27930, k + 1, 512, {c, p, child}, sample(k), long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
        for (unsigned round = 0; round < 5; ++round) {
            d.await();
            vote(d, 30, {{idc, 30}, {idp, 10}, {idh, 30}});
            const auto after = s.host.stats(s.node);
            BOOST_CHECK(!observed(after, p).effective_in);
            BOOST_CHECK(observed(after, child).blocked_by_dependency);
            BOOST_CHECK(!observed(after, child).effective_in);
            BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
            BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
        }
    }
    { // A parent stored OUT and kept as its set's preferred member is in W, so its child isn't blocked.
        const auto seed = seed_with_lower_first(27940);
        const auto p = make_body(seed), rival = make_conflict(seed + 1, p), c = make_body(seed + 2), child = make_child(seed + 3, {p});
        Scripted s(seed, k + 1, 512, {c, p, rival, child}, sample(k), long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idr = s.host.id_of(s.node, rival),
                   idh = s.host.id_of(s.node, child);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            vote(d, 30, {{idc, 30}, {idp, 11}, {idr, 11}, {idh, 30}});
        }
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(find_item(after, idp)->preference == Preference::out);
        BOOST_CHECK(observed(after, p).effective_in);
        BOOST_CHECK(!observed(after, child).blocked_by_dependency);
        BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 2U);
    }
}

// §8.5: "It also includes a contested child": the exception is for the mark and the conflict step, not closure.
// Mutation: exempting a contested ID from closure keeps its run past the parent's exit, and clearing it for being
// contested fails the run before that.
BOOST_AUTO_TEST_CASE(T27_a_contested_child_keeps_its_run_until_its_parent_leaves_w) {
    const std::uint32_t k = 32, bound = 30;
    const auto c = make_body(27950), p = make_body(27951), child = make_child(27952, {p}), rival = make_conflict(27953, child);
    Scripted s(27950, k + 1, 512, {c, p, child, rival}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child),
               idr = s.host.id_of(s.node, rival);
    // y=n holds the pair still until the bound, and 22 keeps the parent IN with no run.
    for (std::uint32_t round = 0; round < bound; ++round) {
        d.await();
        vote(d, k, {{idc, k}, {idp, 22}, {idh, k / 2}, {idr, k / 2}});
    }
    BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    // Three rounds at 15 YES, 17 NO take the parent from a lead of two to stored OUT, with no OUT run.
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, k / 2}, {idr, k / 2}});
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, k}, {idr, k / 2}});
    auto after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, p).effective_in);
    BOOST_CHECK(!observed(after, child).effective_in);
    BOOST_CHECK(!observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 1U);
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, k}, {idr, k / 2}});
    after = s.host.stats(s.node);
    BOOST_CHECK(!observed(after, p).effective_in);
    BOOST_CHECK(observed(after, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    d.await();
    vote(d, k, {{idc, k}, {idp, 15}, {idh, k}, {idr, k / 2}});
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
    BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
}

// §8.5's three-way exception: A-B on o1, B-C on o2, all marked. Mutation: lifting o2 as well blocks B, and it never
// runs. Blocking B once A is kept does the same. Emitting per round fails the count, and keeping either fails W.
BOOST_AUTO_TEST_CASE(T27_three_way_chain_of_marks_lifts_one_outpoint_and_ends_in_a_double_final_in) {
    const std::uint32_t k = 32, bound = 30;
    const auto a = make_body(27960), other = make_body(27961), c = make_body(27962);
    std::vector<OutPointKey> inputs{a->spent_inputs()[0], other->spent_inputs()[0]};
    std::sort(inputs.begin(), inputs.end());
    const auto b = make_spender(27963, std::move(inputs));
    Scripted s(27960, k + 1, 512, {c, a, b, other}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b),
               ido = s.host.id_of(s.node, other);
    const auto round = [&](std::uint32_t a_yes, std::uint32_t b_yes) {
        d.await();
        vote(d, k, {{idc, k}, {ida, a_yes}, {idb, b_yes}, {ido, k / 2}});
        return s.host.stats(s.node);
    };
    for (std::uint32_t i = 0; i < bound; ++i) round(k / 2, k / 2);
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, other).effective_in);
    unsigned rounds = 0;
    while (find_item(after, ida)->finality != Finality::final_in && rounds++ < 16) after = round(k, k / 2);
    BOOST_REQUIRE(find_item(after, ida)->finality == Finality::final_in);
    BOOST_CHECK(observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK(!observed(after, other).effective_in); // o2's mark stands.
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 0U);
    rounds = 0;
    after = round(k, k);
    BOOST_CHECK_EQUAL(find_item(after, idb)->run_length, 1U); // Contested through o2, so not blocked by A.
    while (find_item(after, idb)->finality != Finality::final_in && rounds++ < 16) after = round(k, k);
    BOOST_REQUIRE(find_item(after, idb)->finality == Finality::final_in);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    // B's FINAL-in lifted o2, and neither of the pair is kept, so the third member conflicts with nothing kept and joins W.
    BOOST_CHECK(observed(after, other).effective_in);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(other)}));
    // Matches on that W take it to FINAL-in as well, beside B: a second pair, so a second anomaly, and W is then c alone.
    for (unsigned i = 0; i < 32 && frozen_count(s.host, s.node) == 0; ++i) {
        d.await();
        d.answer_match(observed(s.host.stats(s.node), other).effective_in ? IdSet{idc, ido} : IdSet{idc});
    }
    BOOST_REQUIRE_GE(frozen_count(s.host, s.node), 1U);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 2U);
    const auto &batch = s.host.ledger(s.node).frozen.front().batch;
    BOOST_CHECK(std::none_of(batch.begin(), batch.end(), [&](const FrozenEntry &e) { return e.key == key_of(a) || e.key == key_of(b) || e.key == key_of(other); }));
}

BOOST_AUTO_TEST_SUITE_END()
