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
    // Rounds here take simulated milliseconds, so §8.5's contested_min_time is off. T38's own cases test it.
    return [k](Config &config) {
        config.sample_size = k;
        config.contested_min_time = 0;
    };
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

// Half the nodes fetch from the other half, and fetch timing breaks the lock-step §8.2's lock needs, so this doesn't
// pin the coin: `T37_tie_coin_only_at_a_full_sample_with_one_draw_per_round` and T7's listed seeds do. Mutation: a
// split that doesn't converge, for any reason, runs out the wait for the frozen state.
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

// §8.2's third branch at the default floor. Mutation: no branch fails the plurality's counts, and a move at y=n or
// under the floor fails the rest.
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
                config.sample_size = k;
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

// §8.5: "A Pending item isn't blocked": only a body names its parents. "At admission the rule applies." Mutation: applying
// closure before admission gives no run. Keeping the run at admission fails the first arm, and overwriting FINAL-in
// the second, and letting the body into W fails the flags in both.
BOOST_AUTO_TEST_CASE(T27_a_pending_child_runs_until_admission_and_keeps_a_final_in) {
    const std::uint32_t k = 32;
    for (const bool to_final : {false, true}) {
        BOOST_TEST_CONTEXT("to FINAL-in " << to_final) {
            const auto seed = 27970 + (to_final ? 10U : 0U);
            const auto c = make_body(seed), p = make_body(seed + 1), child = make_child(seed + 2, {p});
            Scripted s(seed, k + 1, 512, {c, p}, sample(k), long_first_round());
            Driver d(s.host, s.node);
            const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
            BodyRule withheld;
            withheld.body = child;
            withheld.result_delay = FAR_AWAY;
            rule_all(s.host, s.node, s.peers, idh, withheld);
            const auto round = [&](std::uint32_t voters, std::uint32_t child_yes) {
                d.await();
                vote(d, voters, {{idc, voters}, {idp, 10}, {idh, child_yes}});
                return s.host.stats(s.node);
            };
            auto after = round(30, 30);
            BOOST_REQUIRE(find_record(after, idh) != nullptr);
            BOOST_CHECK(find_body(after, key_of(child)) == nullptr);
            BOOST_CHECK(!observed(after, p).effective_in);
            after = round(30, 30);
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
    Scripted s(27990, k + 1, 512, tracked, sample(k), long_first_round());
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

// §6.11's row for a retired child, a hand trace in the contract, so this case tests the trace. Mutation: fetching a
// retired ID or cutting with W nonempty fails the first part. Not freezing on `a` matching peers fails the second.
BOOST_AUTO_TEST_CASE(T27_a_node_that_retired_a_child_peers_froze_waits_for_its_own_root, SNOWSTORM_DESIGN_PENDING) {
    const std::uint32_t k = 32;
    const auto parent = make_body(28000), child = make_child(28001, {parent});
    Scripted s(28000, k + 1, 512, {parent, child}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idb = s.host.id_of(s.node, parent), id0 = s.host.id_of(s.node, child);
    // This node alone sees an OUT run on the child.
    auto after = s.host.stats(s.node);
    for (unsigned round = 0; round < 8 && observed(after, child).body_class != BodyClass::retired; ++round) {
        d.await();
        vote(d, k, {{idb, k}, {id0, 0}});
        after = s.host.stats(s.node);
    }
    BOOST_REQUIRE(observed(after, child).body_class == BodyClass::retired);
    BOOST_REQUIRE(after.working_root == oracle_root({key_of(parent)}));
    const auto cuts = after.counters.cuts_performed;
    const auto fetches = s.host.ledger(s.node).fetches.size();
    // Peers froze {B,B0}, so they hold both and don't share this node's root. Nothing moves, and no reply can change that.
    for (unsigned round = 0; round < 12; ++round) {
        d.await();
        vote(d, k, {{idb, k}, {id0, k}});
    }
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
    BOOST_CHECK_EQUAL(after.counters.cuts_performed, cuts);
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches);
    BOOST_CHECK(observed(after, child).body_class == BodyClass::retired);
    BOOST_CHECK(!after.idle);
    // "Unless at least `a` peers share its root." All K do here, since a run at exactly `a` takes far longer.
    for (unsigned round = 0; round < 16 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        d.answer_match({idb});
    }
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
}

// §8.5's three-way exception: A-B on o1, B-C on o2, all marked. Mutation: lifting o2 as well blocks B, and it never
// runs. Blocking B once A is kept does the same. Emitting per round fails the count, and keeping either fails W.
// Testing C only against kept bodies, as v5.7 did, lets C into W, where it could freeze beside a live FINAL-in.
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
    // §8.5, v5.8: B's FINAL-in lifted o2, and the third member conflicts a live FINAL-in, though nothing kept. It stays out.
    BOOST_CHECK(!observed(after, other).effective_in);
    BOOST_CHECK(observed(after, other).blocked_by_conflict);
    BOOST_CHECK_EQUAL(find_item(after, ido)->run_length, 0U);
    BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
    for (unsigned i = 0; i < 12; ++i) {
        after = round(k, k);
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

/** §8.5's chains, all marked at K=32: `spends` lists which of `outpoints` each body spends, and `c` stands beside them. */
struct MarkedChain {
    static constexpr std::uint32_t k = 32, bound = 30;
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
        : c(make_body(seed)), members(build(seed, spends)), s(seed, k + 1, 512, with_c(c, members), sample(k), long_first_round()), d(s.host, s.node),
          idc(s.host.id_of(s.node, c)) {
        for (const auto &m : members) ids.push_back(s.host.id_of(s.node, m));
        for (std::uint32_t i = 0; i < bound; ++i) round({});
        BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    }
    /** One round: the named members at K YES, the others at y=n, which moves nothing. */
    Stats round(const std::set<std::size_t> &yes) {
        std::map<ShortId, std::uint32_t> votes{{idc, k}};
        for (std::size_t m = 0; m < ids.size(); ++m) votes[ids[m]] = yes.contains(m) ? k : k / 2;
        d.await();
        vote(d, k, votes);
        return s.host.stats(s.node);
    }
    bool is_final(const Stats &stats, std::size_t m) const { return find_item(stats, ids[m])->finality == Finality::final_in; }
    /** Rounds with `yes` at K until `until` is FINAL-in. */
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
    const std::uint32_t k = 32;
    const auto c = make_body(28030), p = make_body(28031), f = make_child(28032, {p}), x = make_conflict(28033, f);
    Scripted s(28030, k + 1, 512, {c, p, f, x}, sample(k), long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idf = s.host.id_of(s.node, f), idx = s.host.id_of(s.node, x);
    const auto round = [&](std::uint32_t p_yes, std::uint32_t x_yes) {
        d.await();
        vote(d, k, {{idc, k}, {idp, p_yes}, {idf, k}, {idx, x_yes}});
        return s.host.stats(s.node);
    };
    // 22 keeps the parent IN with no run, and 15 holds X down with no OUT run.
    auto after = s.host.stats(s.node);
    for (unsigned i = 0; i < 20 && find_item(after, idf)->finality != Finality::final_in; ++i) after = round(22, 15);
    BOOST_REQUIRE(find_item(after, idf)->finality == Finality::final_in);
    BOOST_CHECK(observed(after, f).effective_in);
    BOOST_CHECK(!observed(after, x).effective_in);
    // 15 YES, 17 NO takes the parent OUT within three rounds from a lead of two, with no OUT run, as T27's contested child does.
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

// §8.5: "A K raised by relatching lowers it, and a clock past the new bound fires at the next round end."
// A pair waits in U at K=7, where the bound is 69, with its clock at about 45. Peers return, the epoch freezes
// on c, and the next epoch relatches K=37, where the bound is 30.
// Mutation: a bound latched when the clock started, or read once per epoch, leaves the pair in W. A bound
// read before step 3 of the round that relatches, or a mark set at the relatch, fails the check before that round ends.
BOOST_AUTO_TEST_CASE(T27_a_pair_past_the_new_bound_goes_out_at_the_first_round_end_after_a_relatch) {
    const auto c = make_body(28040), a = make_body(28041), b = make_conflict(28042, a);
    Scripted s(28040, 7, 512, {c}, [](Config &config) { config.contested_min_time = 0; }, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
    s.host.admit(s.node, a);
    s.host.admit(s.node, b);
    for (unsigned round = 0; round < 40; ++round) {
        const auto opened = d.await();
        BOOST_REQUIRE_EQUAL(opened.round.k, 7U);
        vote(d, 7, {{idc, 7}});
    }
    for (unsigned i = 0; i < 30; ++i) s.host.connect_wire(s.node, silent_peer(), long_first_round());
    for (unsigned round = 0; round < 20 && frozen_count(s.host, s.node) == 0; ++round) {
        const auto opened = d.await();
        BOOST_REQUIRE_EQUAL(opened.round.k, 7U);
        d.answer_match({idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
    const auto opened = d.await();
    BOOST_REQUIRE_EQUAL(opened.round.k, 37U);
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(observed(after, a).effective_in != observed(after, b).effective_in);
    vote(d, 37, {{ida, 18}, {idb, 18}});
    after = s.host.stats(s.node);
    BOOST_CHECK_GE(after.counters.contested_sets, 1U);
    BOOST_CHECK(!observed(after, a).effective_in);
    BOOST_CHECK(!observed(after, b).effective_in);
}

BOOST_AUTO_TEST_SUITE_END()
