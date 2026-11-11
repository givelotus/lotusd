// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Node-level voting obligations carried over from the v1 suite, in the retirement map's form.
// One live node faces 37 scripted peers, so K=37 and a=23 at the default beta (§8.1, §8.3).
#include "../oracle/common.h"
#include "fixture_v2.h"
#include "round_driver.h"
#include <array>
#include <cmath>

using snowstorm::Byte;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;

namespace {
constexpr std::uint32_t K37 = 37;
ov::ItemState stored(bool in) {
    ov::ItemState state;
    state.stored_in = in;
    return state;
}
PeerClaim claim_of(IdSet raw, IdSet candidates) {
    PeerClaim claim;
    claim.raw = std::move(raw);
    claim.candidates = std::move(candidates);
    return claim;
}
std::array<TxHandle, 2> collision_pair() {
    // Two hashes with one short ID under default_tip(0)'s key: the frozen v1 collision vector.
    TxHash a{}, b{};
    const std::array<Byte, 8> ax{0xa9, 0xd6, 0xe4, 0x25, 0xdf, 0x72, 0xfd, 0xca};
    const std::array<Byte, 8> bx{0x11, 0x57, 0x00, 0xdb, 0xc1, 0xc8, 0x97, 0xc7};
    std::copy(ax.begin(), ax.end(), a.begin());
    std::copy(bx.begin(), bx.end(), b.begin());
    return {std::make_shared<TestBody>(hash_from_seed(1001), a, std::vector<OutPointKey>{{hash_from_seed(2001), 0}}),
            std::make_shared<TestBody>(hash_from_seed(1002), b, std::vector<OutPointKey>{{hash_from_seed(2002), 0}})};
}
constexpr ShortId COLLISION_ID = 0xf59bc9a6ce828e7bULL;
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: shrinking K by terminal slots makes 22-of-22 a success and fails the run assertions.
// Mutation: counting an abstention as NO moves count_out and fails the counter assertions.
BOOST_AUTO_TEST_CASE(T13_rootmatched_candidate_yes_and_abstainers_are_not_no_votes) {
    const auto a = make_body(13001), b = make_body(130013);
    Scripted s(13001, K37, 512, {a, b}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
    const IdSet candidates{ida, idb};
    const auto a37 = threshold(K37);
    BOOST_REQUIRE_EQUAL(a37, 23U); // §8.3: a=23 at K=37; §8.2: t_in=24.
    const auto law = item_law(K37), root = root_law(K37);
    auto model = stored(true);
    ov::RootRun run;

    // A unanimous round first, so that the a-of-K round below ties the counters and leaves W alone.
    auto opened = d.await();
    BOOST_REQUIRE_EQUAL(opened.round.k, K37);
    BOOST_REQUIRE_EQUAL(opened.round.threshold, a37);
    BOOST_REQUIRE_EQUAL(opened.round.slots.size(), K37);
    {
        const auto polls = d.polls();
        s.host.inject(s.node, polls[0].peer, match_reply(polls[0].poll, candidates));
        // A MATCH closes without peeling or a reply.
        BOOST_CHECK(s.host.stats(s.node).last_call.decodes.empty());
        BOOST_CHECK(sends_in(s.host.last_actions(s.node)).empty());
        for (std::size_t i = 1; i < polls.size(); ++i) s.host.inject(s.node, polls[i].peer, match_reply(polls[i].poll, candidates));
    }
    model.round(K37, K37, 0, law);
    run.round(K37, root);
    BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_score, run.score);

    // Exactly a MATCH replies, the rest terminal: a root success against full K. For the item, 23 is
    // below t_in=24 (§8.2), so it counts OUT: a 1-1 tie, which keeps IN and leaves W and the root run alone.
    d.await();
    d.answer_match(candidates, a37, true);
    auto after = s.host.stats(s.node);
    model.round(K37, a37, 0, law);
    run.round(a37, root);
    check_item(after, ida, model);
    check_item(after, idb, model);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, 1U);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_out, 1U);
    BOOST_CHECK_EQUAL(after.root_run_length, run.length);
    BOOST_CHECK_EQUAL(after.root_run_score, run.score);
    BOOST_CHECK_EQUAL(run.score, score(K37, K37) + score(K37, a37));

    // 22 of 37 with 15 terminal: fewer than a votes, so the round is ignored, and no success. If
    // terminal slots lowered K to 22, this would be unanimous.
    d.await();
    d.answer_match(candidates, 22, true);
    after = s.host.stats(s.node);
    model.round(K37, 22, 0, law);
    run.round(22, root);
    check_item(after, ida, model);
    BOOST_CHECK_EQUAL(model.count_in, 1U);
    BOOST_CHECK_EQUAL(model.count_out, 1U);
    BOOST_CHECK_EQUAL(model.run_length, 0U);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);

    // 24 of 37, with 13 terminal: abstentions aren't NO, and t_in=24 counts against full K.
    d.await();
    d.answer_match(candidates, 24, true);
    after = s.host.stats(s.node);
    model.round(K37, 24, 0, law);
    check_item(after, ida, model);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, 2U);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_out, 1U);

    // A wholly silent round votes nothing, and K stands.
    d.await();
    d.end_round();
    after = s.host.stats(s.node);
    model.round(K37, 0, 0, law);
    check_item(after, ida, model);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, 2U);
    BOOST_CHECK_EQUAL(find_item(after, ida)->count_out, 1U);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// Mutation: voting an undecoded reply as the bare set, or letting rescue add an observation,
// moves c's count_in and fails the final counters.
BOOST_AUTO_TEST_CASE(T13_unfinished_mismatch_abstains_until_done) {
    const auto c = make_body(13002);
    Scripted s(13002, K37, 512, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const auto x1 = make_body(130021), x2 = make_body(130022), x3 = make_body(130023);
    const auto id1 = s.host.id_of(s.node, x1), id2 = s.host.id_of(s.node, x2), id3 = s.host.id_of(s.node, x3);
    BodyRule hold;
    hold.status = BodyStatus::not_found;
    hold.binding = BodyBinding::unbound;
    hold.result_delay = 60000000;
    for (const auto id : {id1, id2, id3}) rule_all(s.host, s.node, s.peers, id, hold);
    const auto raw = claim_of({idc, id1, id2, id3}, {idc, id1, id2, id3});

    // All 37 peers send one cell holding three additions, which no peel can decode.
    d.await();
    for (const auto &poll : d.polls()) {
        auto claim = raw;
        claim.root = other_root(poll.poll.root);
        d.send(poll, fallback_reply(poll.poll, claim, 1));
    }
    auto after = s.host.stats(s.node);
    const auto *item = find_item(after, idc);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
    BOOST_CHECK(s.host.ledger(s.node).fetches.empty());
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());

    // A second round: 17 retain an undecoded reply, then one DIFF puts id1 in Ref. Rescue now
    // decodes two items from each retained reply and may fetch. It adds no observation.
    d.await();
    const auto polls = d.polls();
    for (std::size_t i = 0; i < 17; ++i) {
        auto claim = raw;
        claim.root = other_root(polls[i].poll.root);
        d.send(polls[i], fallback_reply(polls[i].poll, claim, 1));
    }
    BOOST_CHECK(s.host.ledger(s.node).fetches.empty());
    auto discloser = claim_of({idc, id1}, {idc, id1});
    discloser.root = other_root(polls[17].poll.root);
    d.send(polls[17], diff_reply(polls[17], discloser));
    // §6.7: a retry waits for the end of an apply at least rescue_interval after the last one.
    s.host.run_for(Config{}.rescue_interval);
    s.host.timer(s.node);
    after = s.host.stats(s.node);
    BOOST_CHECK(holds(after.reference, id1));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id1), 1U);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id2), 1U);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id3), 1U);
    d.end_round();
    after = s.host.stats(s.node);
    item = find_item(after, idc);
    BOOST_REQUIRE(item != nullptr);
    // Only the one DIFF voted, and one vote is no majority of 37.
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
}

// Mutation: MATCH voting YES on all of A_cap gives the excluded item a YES and fails its counters.
BOOST_AUTO_TEST_CASE(T13_rootmatched_excluded_item_is_no_while_candidate_is_yes) {
    const auto x = make_body(13003), y = make_body(13004);
    Scripted s(13003, K37, 512, {x, y}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idx = s.host.id_of(s.node, x), idy = s.host.id_of(s.node, y);
    const auto law = item_law(K37);
    auto mx = stored(true), my = stored(true);
    // All peers assert x excluded, so x's majority moves it OUT, out of W and into X.
    d.await();
    d.answer_diff(claim_of({idx, idy}, {idy}));
    mx.round(K37, 0, K37, law);
    my.round(K37, K37, 0, law);
    auto after = s.host.stats(s.node);
    check_item(after, idx, mx);
    check_item(after, idy, my);
    BOOST_CHECK(holds(after.exclusions, idx));
    BOOST_CHECK(!holds(after.exclusions, idy));
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);

    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_EQUAL(polls.size(), K37);
    BOOST_CHECK_EQUAL(polls[0].poll.set_size, 2U);
    BOOST_CHECK(polls[0].poll.root == oracle_root({key_of(y)}));
    d.send(polls[0], match_reply(polls[0].poll, {idy}));
    BOOST_CHECK(s.host.stats(s.node).last_call.decodes.empty());
    BOOST_CHECK(sends_in(s.host.last_actions(s.node)).empty());
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], match_reply(polls[i].poll, {idy}));
    mx.round(K37, 0, K37, law);
    my.round(K37, K37, 0, law);
    after = s.host.stats(s.node);
    check_item(after, idx, mx);
    check_item(after, idy, my);
    BOOST_CHECK_EQUAL(find_item(after, idx)->count_in, 0U);
    BOOST_CHECK_EQUAL(find_item(after, idx)->count_out, 2U);
    BOOST_CHECK_EQUAL(find_item(after, idy)->count_in, 2U);
    BOOST_CHECK_EQUAL(after.root_run_length, 1U);
}

// Mutation: dropping votes while awaiting admission, resetting the item at admission, or voting
// on x in the round that first disclosed it fails the exact counters.
// Mutation: clearing the root run on an admission that leaves W alone fails arm B.
BOOST_AUTO_TEST_CASE(T13_pending_lambda_survives_result_timer_and_transfers_on_admission) {
    for (const bool stays_out : {false, true}) {
        const auto c = make_body(13005), x = make_body(13006);
        Scripted s(13005 + stays_out, K37, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
        std::size_t associations = 0;
        s.host.observe([&](const Observation &observation) {
            const auto &associated = observation.after.last_call.associated_on_admission;
            associations += static_cast<std::size_t>(std::count(associated.begin(), associated.end(), idx));
        });
        BodyRule rule;
        rule.body = x;
        rule.result_delay = stays_out ? 4500 : 3500;
        rule.admission_delay = 1000;
        rule_all(s.host, s.node, s.peers, idx, rule);
        const auto holder = claim_of({idc, idx}, {idc, idx});
        const auto law = item_law(K37), root = root_law(K37);
        auto mx = stored(false);
        ov::RootRun run;

        // Round 1: x first appears after capture, so it receives no vote.
        d.await();
        d.answer_diff(holder);
        auto after = s.host.stats(s.node);
        const auto *record = find_record(after, idx);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state == RecordState::in_flight);
        BOOST_CHECK(holds(after.reference, idx));
        check_item(after, idx, mx);
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), 1U);

        // Round 2: it is captured Pending and listed in `missing`: present.
        d.await();
        d.answer_diff(holder);
        mx.round(K37, K37, 0, law);
        after = s.host.stats(s.node);
        check_item(after, idx, mx);
        BOOST_CHECK_EQUAL(find_item(after, idx)->count_in, 1U);
        BOOST_CHECK_EQUAL(find_item(after, idx)->count_out, 0U);

        // Round 3: a verified MATCH votes NO on everything but the candidates.
        d.await();
        d.answer_match({idc});
        mx.round(K37, 0, K37, law);
        run.round(K37, root);
        after = s.host.stats(s.node);
        check_item(after, idx, mx);
        BOOST_CHECK_EQUAL(find_item(after, idx)->count_in, 1U);
        BOOST_CHECK_EQUAL(find_item(after, idx)->count_out, 1U);
        BOOST_CHECK(find_item(after, idx)->preference == Preference::in); // A tie keeps its value.
        BOOST_CHECK(find_record(after, idx)->state == RecordState::in_flight);
        BOOST_CHECK_EQUAL(after.root_run_length, run.length);

        if (stays_out) {
            // Round 4 moves x's stored preference OUT, so its admission leaves W alone.
            d.await();
            d.answer_match({idc});
            mx.round(K37, 0, K37, law);
            run.round(K37, root);
            BOOST_CHECK_EQUAL(mx.count_out, 2U);
            BOOST_CHECK(!mx.stored_in);
        }
        // A round is open from here on, and none ends before the admission.
        const auto open_round = d.await();
        BOOST_REQUIRE_GT(open_round.round.deadline - s.host.now(), 4000);

        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(s.node);
                const auto *r = find_record(r_stats, idx);
                return r != nullptr && r->state == RecordState::awaiting_admission;
            },
            s.host.now() + 3000));
        after = s.host.stats(s.node);
        record = find_record(after, idx);
        BOOST_REQUIRE(record->expected_tx_hash.has_value());
        BOOST_CHECK(*record->expected_tx_hash == x->tx_hash());
        BOOST_CHECK(s.host.truth(s.node).contains(idx));
        BOOST_CHECK(find_body(after, key_of(x)) == nullptr);
        check_item(after, idx, mx);

        // TimerFired changes nothing while the round's deadline has not arrived.
        s.host.timer(s.node);
        after = s.host.stats(s.node);
        check_item(after, idx, mx);
        BOOST_CHECK(find_record(after, idx)->state == RecordState::awaiting_admission);

        const auto root_changes_before = after.counters.root_changes;
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return find_record(h.stats(s.node), idx) == nullptr; }, s.host.now() + 3000));
        after = s.host.stats(s.node);
        const auto *body = find_body(after, key_of(x));
        BOOST_REQUIRE(body != nullptr);
        BOOST_CHECK(body->body_class == BodyClass::active);
        check_item(after, idx, mx);
        BOOST_CHECK(holds(after.advertised_ids, idx));
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), 1U);
        BOOST_CHECK_EQUAL(associations, 1U);
        if (stays_out) {
            // Arm B: OUT, so W is unchanged, and x is advertised and excluded.
            BOOST_CHECK(holds(after.exclusions, idx));
            BOOST_CHECK(!body->effective_in);
            BOOST_CHECK_EQUAL(after.root_run_length, run.length);
            BOOST_CHECK_EQUAL(after.root_run_score, run.score);
            BOOST_CHECK_EQUAL(after.counters.root_changes, root_changes_before);
        } else {
            // Arm A: a 1-1 tie keeps IN, so the admission changes W, and that clears the run.
            BOOST_CHECK(body->effective_in);
            BOOST_CHECK_EQUAL(after.root_run_length, 0U);
            BOOST_CHECK_EQUAL(after.root_run_score, 0U);
        }
    }
}

// Mutation: making item FINAL a gate fails arm B. Freezing on a run of length 1 or 2 fails arm A.
// Mutation: an empty W freezing fails arm C. Ignoring resync_pending fails arm D.
// Mutation: letting an admission touch a sealed batch fails the end of arm A.
BOOST_AUTO_TEST_CASE(T13_frozen_requires_both_confidence_barriers_and_emits_once) {
    { // Arm A: the root run qualifies at length 3, the batch emits once, and it stays sealed.
        const auto c = make_body(13007);
        Scripted s(13007, K37, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            d.answer_match({idc});
            BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
        }
        d.await();
        d.answer_match({idc});
        BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
        const auto frozen = s.host.ledger(s.node).frozen.front();
        BOOST_CHECK_EQUAL(frozen.epoch, 1U);
        BOOST_REQUIRE_EQUAL(frozen.batch.size(), 1U);
        BOOST_CHECK(frozen.batch.front().key == key_of(c));
        BOOST_CHECK(frozen.overlay_root == oracle_root({key_of(c)}));
        BOOST_CHECK(frozen.prefix_root == oracle_root({}));
        auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(after.epoch, 2U);
        BOOST_CHECK(after.idle);
        // W is empty now. Polling continues and emits nothing, however unanimous.
        for (unsigned round = 0; round < 5; ++round) {
            d.await();
            d.answer_match({});
            BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
        }
        // Inverted from v1: an admission after a freeze changes nothing frozen.
        const auto z = make_body(13008);
        s.host.admit(s.node, z);
        after = s.host.stats(s.node);
        BOOST_REQUIRE_EQUAL(after.batches.size(), 1U);
        BOOST_CHECK(after.batches[0].overlay_root == frozen.overlay_root);
        BOOST_CHECK(after.batches[0].prefix_root == frozen.prefix_root);
        BOOST_CHECK_EQUAL(after.batches[0].size, 1U);
        BOOST_CHECK(after.prefix_root == frozen.overlay_root);
        BOOST_CHECK(find_body(after, key_of(c))->body_class == BodyClass::frozen);
        BOOST_CHECK(find_body(after, key_of(z))->body_class == BodyClass::open);
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
    }
    { // Arm B: per-item FINAL is no gate. Choose supports whose score sum passes the root's T_3
      // but not the item's, so the batch seals with its item not FINAL (§8.7).
        const auto &table = entry(K37);
        const auto root_t3 = *table.root.threshold(3), item_t3 = *table.item.threshold(3);
        BOOST_REQUIRE_LT(root_t3, item_t3);
        const auto a = threshold(K37);
        std::optional<std::array<std::uint32_t, 3>> chosen;
        // From t_in up, so that the item stays IN and W is unchanged, whatever its item run does.
        const auto lowest = ov::thresholds(K37, a).t_in;
        for (std::uint32_t y1 = lowest; y1 <= K37 && !chosen; ++y1) {
            for (std::uint32_t y2 = lowest; y2 <= K37 && !chosen; ++y2) {
                for (std::uint32_t y3 = lowest; y3 <= K37 && !chosen; ++y3) {
                    const auto sum = score(K37, y1) + score(K37, y2) + score(K37, y3);
                    if (sum >= root_t3 && sum < item_t3) chosen = std::array<std::uint32_t, 3>{y1, y2, y3};
                }
            }
        }
        BOOST_REQUIRE(chosen.has_value());
        const auto c = make_body(130071);
        Scripted s(130071, K37, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c);
        const auto law = item_law(K37);
        auto model = stored(true);
        for (unsigned round = 0; round < 3; ++round) {
            const auto opened = d.await();
            if (round == 2) {
                BOOST_CHECK(find_item(opened, idc)->finality == Finality::none);
                BOOST_CHECK_EQUAL(find_item(opened, idc)->run_length, model.run_length);
            }
            d.answer_match({idc}, (*chosen)[round], true);
            model.round(K37, (*chosen)[round], 0, law);
        }
        BOOST_CHECK(model.final_side == ov::Side::none);
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
    }
    { // Arm C: an empty candidate polls and emits nothing.
        Scripted s(130072, K37, 512, {}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        for (unsigned round = 0; round < 6; ++round) {
            d.await();
            d.answer_match({});
            BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
        }
        BOOST_CHECK(s.host.stats(s.node).idle);
    }
    { // Arm D: a pending resync withholds a freeze the run otherwise earns.
        const auto c = make_body(130073);
        Scripted s(130073, K37, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            d.answer_match({idc});
        }
        s.host.overflow_journal(s.node);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            d.answer_match({idc});
            BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
            BOOST_CHECK(s.host.stats(s.node).resync_pending);
        }
        BOOST_CHECK(s.host.stats(s.node).root_run_length >= 3);
        s.host.resync(s.node);
        BOOST_CHECK(!s.host.stats(s.node).resync_pending);
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U); // There is no early freeze outside round end.
        d.await();
        d.answer_match({idc});
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
    }
}

// Mutation: letting a colliding open body touch the item or the root fails arm 1. Keeping the run
// after an active body under one ID left W fails arm 2. Not comparing roots fails arm 3's count.
BOOST_AUTO_TEST_CASE(T13_colliding_body_changes_reset_root_confidence_without_id_change) {
    const auto [b0, b1] = collision_pair();
    { // Arm 1: an ordinary colliding admission enters U with no effect at all (§5.2).
        Scripted s(13009, K37, 512, {b0}, no_min_time, long_first_round());
        BOOST_REQUIRE_EQUAL(s.host.id_of(s.node, b0), COLLISION_ID);
        BOOST_REQUIRE_EQUAL(s.host.id_of(s.node, b1), COLLISION_ID);
        Driver d(s.host, s.node);
        d.await();
        d.answer_match({COLLISION_ID});
        const auto before = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(before.root_run_length, 1U);
        s.host.admit(s.node, b1);
        auto added = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(added.root_run_length, 1U);
        BOOST_CHECK_EQUAL(added.root_run_score, before.root_run_score);
        BOOST_CHECK(added.working_root == before.working_root);
        BOOST_CHECK_EQUAL(added.advertised_ids.size(), 1U);
        BOOST_CHECK_EQUAL(added.bodies.size(), 2U);
        BOOST_CHECK(find_body(added, key_of(b1))->body_class == BodyClass::open);
        s.host.remove(s.node, key_of(b1));
        const auto removed = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(removed.root_run_length, 1U);
        BOOST_CHECK_EQUAL(removed.bodies.size(), 1U);
        d.await();
        d.answer_match({COLLISION_ID});
        BOOST_CHECK_EQUAL(s.host.stats(s.node).root_run_length, 2U);
    }
    { // Arm 2: both bodies active under one ID. §8.5: one contributes, and only its removal moves W.
        const auto &lower = key_of(b0) < key_of(b1) ? b0 : b1;
        const auto &higher = key_of(b0) < key_of(b1) ? b1 : b0;
        Scripted s(130091, K37, 512, {b0, b1}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        d.await();
        const auto polls = d.polls();
        BOOST_CHECK(polls[0].poll.root == oracle_root({key_of(lower)}));
        BOOST_CHECK_EQUAL(polls[0].poll.set_size, 1U);
        d.answer_match({COLLISION_ID});
        const auto before = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(before.root_run_length, 1U);
        BOOST_CHECK_EQUAL(before.advertised_ids.size(), 1U);
        BOOST_CHECK_EQUAL(before.bodies.size(), 2U);
        s.host.remove(s.node, key_of(lower));
        const auto removed = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(removed.advertised_ids.size(), 1U);
        BOOST_CHECK_EQUAL(removed.bodies.size(), 1U);
        BOOST_CHECK_EQUAL(removed.root_run_length, 0U);
        BOOST_CHECK_EQUAL(removed.root_run_score, 0U);
        BOOST_CHECK_EQUAL(removed.counters.root_changes, before.counters.root_changes + 1);
        // The next round's poll carries the new root, at one set size.
        d.await();
        BOOST_CHECK(d.polls()[0].poll.root == oracle_root({key_of(higher)}));
        BOOST_CHECK_EQUAL(d.polls()[0].poll.set_size, 1U);
    }
    { // Arm 3: a peer with the colliding body: equal IDs, different root.
        Scripted s(130092, K37, 512, {b0}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        auto peer = claim_of({COLLISION_ID}, {COLLISION_ID});
        d.await();
        const auto polls = d.polls();
        peer.root = oracle_root({key_of(b1)});
        BOOST_REQUIRE(peer.root != polls[0].poll.root);
        const auto start = s.host.stats(s.node).counters.same_ids_different_root;
        // Verified DIFF: the counter moves, and the ID votes YES.
        d.send(polls[0], diff_reply(polls[0], peer));
        BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.same_ids_different_root, start + 1);
        // Fully decoded REPLY.
        d.send(polls[1], fallback_reply(polls[1].poll, peer, 1));
        BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.same_ids_different_root, start + 2);
        // A MATCH on the captured root is not this condition.
        d.send(polls[2], match_reply(polls[2].poll, {COLLISION_ID}));
        BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.same_ids_different_root, start + 2);
        // A diagnostic only: no report, and the ID is still in A.
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
        BOOST_CHECK(holds(s.host.stats(s.node).advertised_ids, COLLISION_ID));
    }
}

// Mutation: admitting a past round's reply, or a reply from a peer outside the sample, gives c a
// vote or starts a fetch, and fails the counters and the empty fetch ledger.
BOOST_AUTO_TEST_CASE(T13_unsampled_late_done_is_not_extra_item_evidence) {
    const auto c = make_body(13010), y = make_body(130101);
    // 16 peers past K=37, since every round samples exactly K (§8.1), so 16 are left out.
    Scripted s(13010, K37 + 16, 512, {c}, {}, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idy = s.host.id_of(s.node, y);
    PeerClaim holder = claim_of({idc, idy}, {idc, idy});
    auto opened = d.await();
    BOOST_REQUIRE_EQUAL(opened.round.k, K37);
    BOOST_REQUIRE_EQUAL(opened.round.slots.size(), K37);
    const auto first_polls = d.polls();
    holder.root = other_root(first_polls[0].poll.root);
    std::vector<PeerId> unsampled;
    for (const auto peer : s.peers) {
        if (std::none_of(first_polls.begin(), first_polls.end(), [peer](const PollRecord &p) { return p.peer == peer; })) unsampled.push_back(peer);
    }
    BOOST_REQUIRE_EQUAL(unsampled.size(), 16U);
    // §6.9: one of a peer's old replies may match its late record and count there instead.
    const auto stale_or_late = [](const Stats &stats) { return stats.counters.stale_replies + stats.counters.late_replies; };
    auto stale = stale_or_late(opened);
    // Unsampled peers replay a sampled slot's poll_id: the pair (peer, poll_id) matches no slot.
    for (std::size_t i = 0; i < 8; ++i) {
        s.host.inject(s.node, unsampled[i], match_reply(first_polls[i].poll, {idc}));
        s.host.inject(s.node, unsampled[i + 8], diff_reply(first_polls[i], holder));
        stale += 2;
    }
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(stale_or_late(after), stale);
    BOOST_CHECK(after.round.open);
    for (const auto &slot : after.round.slots) BOOST_CHECK(slot.state == SlotState::unanswered);
    d.end_round();

    // Past rounds: every old slot answers late, for three rounds in a row.
    auto previous = first_polls;
    for (unsigned round = 0; round < 3; ++round) {
        d.await();
        const auto polls = d.polls();
        for (const auto &old : previous) {
            holder.root = other_root(old.poll.root);
            d.send(old, match_reply(old.poll, {idc}));
            d.send(old, diff_reply(old, holder));
            stale += 2;
        }
        after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(stale_or_late(after), stale);
        BOOST_REQUIRE(after.round.open);
        BOOST_CHECK(after.round.slots.front().poll_id == polls.front().poll.header.poll_id);
        for (const auto &slot : after.round.slots) BOOST_CHECK(slot.state == SlotState::unanswered);
        d.end_round();
        previous = polls;
    }
    // After a round has ended with all slots answered, before the next opens.
    d.await();
    const auto polls = d.polls();
    d.abstain_all();
    BOOST_REQUIRE(!s.host.stats(s.node).round.open);
    d.send(polls[0], match_reply(polls[0].poll, {idc}));
    stale += 1;
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(stale_or_late(after), stale);
    const auto *item = find_item(after, idc);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    BOOST_CHECK(s.host.ledger(s.node).fetches.empty());
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    BOOST_CHECK(find_record(after, idy) == nullptr);
}

// Mutation: any other draw order, a nonportable shuffle, or reusing a nonce fails the exact stream.
// Mutation: a biased or repeating sampler fails the marginal and joint counts.
BOOST_AUTO_TEST_CASE(T13_node_fresh_uniform_distinct_samples_seeded_observations) {
    // §8.1: every round samples exactly K=37, so 48 peers leave 11 out of each.
    constexpr std::size_t population = 48;
    constexpr std::size_t draws = 37;
    constexpr std::size_t waves = 4096;
    constexpr std::uint64_t node_seed = 13014;
    HostOptions options;
    options.retain_observations = false;
    options.retain_transcript = false;
    Host host(13014, options);
    auto config = default_config(128, node_seed);
    const auto c = make_body(13014);
    const auto node = host.add_node(std::move(config), tip_with({c}));
    std::vector<PeerId> ids;
    for (std::size_t i = 0; i < population; ++i) ids.push_back(host.connect_wire(node, silent_peer()));
    std::sort(ids.begin(), ids.end());

    struct Sent {
        PeerId peer;
        Nonce nonce;
    };
    std::vector<std::vector<Sent>> rounds;
    host.observe_actions([&](NodeId, Time, std::string_view, std::span<const Action> actions) {
        std::vector<Sent> sent;
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (!send) continue;
            const auto poll = poll_in(*send);
            if (poll) sent.push_back({send->peer, poll->nonce});
        }
        if (!sent.empty()) rounds.push_back(std::move(sent));
    });
    while (rounds.size() < waves) BOOST_REQUIRE(host.step());

    // The exact portable stream: sample, then a nonce per slot in selection order (§§6.3,8.1).
    o::SplitMix64 rng{node_seed};
    std::array<std::uint64_t, population> occurrences{};
    std::array<std::array<std::uint64_t, population>, population> pairs{};
    std::vector<PeerId> previous;
    std::uint64_t overlap_sum = 0;
    for (std::size_t index = 0; index < waves; ++index) {
        const auto &round = rounds[index];
        BOOST_REQUIRE_EQUAL(round.size(), draws);
        const auto expected = o::draw_sample(rng, population, draws);
        for (std::size_t slot = 0; slot < draws; ++slot) {
            BOOST_REQUIRE_EQUAL(round[slot].peer, ids[expected[slot]]);
        }
        for (std::size_t slot = 0; slot < draws; ++slot) {
            const auto nonce = o::draw_nonce(rng);
            BOOST_REQUIRE(std::equal(nonce.begin(), nonce.end(), round[slot].nonce.begin()));
        }
        std::vector<PeerId> sample;
        for (const auto &sent : round) sample.push_back(sent.peer);
        std::sort(sample.begin(), sample.end());
        BOOST_CHECK(std::adjacent_find(sample.begin(), sample.end()) == sample.end());
        for (const auto peer : sample) {
            const auto position = std::lower_bound(ids.begin(), ids.end(), peer);
            BOOST_REQUIRE(position != ids.end() && *position == peer);
            ++occurrences[static_cast<std::size_t>(position - ids.begin())];
            overlap_sum += std::binary_search(previous.begin(), previous.end(), peer) ? 1 : 0;
        }
        for (std::size_t i = 0; i < population; ++i) {
            if (!std::binary_search(sample.begin(), sample.end(), ids[i])) continue;
            for (std::size_t j = i + 1; j < population; ++j) {
                pairs[i][j] += std::binary_search(sample.begin(), sample.end(), ids[j]) ? 1 : 0;
            }
        }
        previous = std::move(sample);
    }
    // Fixed seed, broad >=8-sigma tolerances, as in v1. P(peer)=37/48, sd 27 over the waves;
    // P(pair)=37*36/(48*47), sd 32; E(adjacent overlap)=37*37/48, sd 79 over the sum.
    const double marginal_mean = waves * 37.0 / 48.0;
    const double pair_mean = waves * 1332.0 / 2256.0;
    for (const auto count : occurrences) BOOST_CHECK_LT(std::abs(static_cast<double>(count) - marginal_mean), 224.0);
    for (std::size_t i = 0; i < population; ++i) {
        for (std::size_t j = i + 1; j < population; ++j) {
            BOOST_CHECK_LT(std::abs(static_cast<double>(pairs[i][j]) - pair_mean), 256.0);
        }
    }
    BOOST_CHECK_LT(std::abs(static_cast<double>(overlap_sum) - 37.0 * 37.0 / 48.0 * (waves - 1)), 640.0);

    // A known-seed vector, worked once from §8.1's stream and written down here, so a change to the
    // oracle's generator cannot silently change what this case demands.
    o::SplitMix64 literal{node_seed};
    const auto first = o::draw_sample(literal, population, draws);
    const std::vector<std::uint32_t> known_first{8,  32, 36, 40, 3,  1,  37, 35, 18, 0,  24, 33, 34, 5,  23, 9,  22, 25, 31,
                                                 2,  42, 6,  11, 10, 4,  14, 21, 27, 41, 43, 38, 47, 19, 44, 39, 45, 29};
    BOOST_CHECK(first == known_first);
}

BOOST_AUTO_TEST_SUITE_END()
