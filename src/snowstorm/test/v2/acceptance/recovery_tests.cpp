// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// New groups T19 (recovery rows), T24 (asynchronous validation) and T31 (Pending with no donors).
// The expected row for each case is read from §7.1's table, in its stated order.
#include "fixture_v2.h"
#include "recovery_support.h"
#include "../harness/stats_v537.h"

namespace {
using snowstorm::Bytes;
using snowstorm::FetchId;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::RemovalReason;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Sign;
using snowstorm::Time;
using snowstorm::TxHash;
using snowstorm::TxId;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::recovery;

std::size_t fetches_of(const Host &host, NodeId node, ShortId id) {
    const auto &all = host.ledger(node).fetches;
    return static_cast<std::size_t>(std::count_if(all.begin(), all.end(), [&](const auto &f) { return f.short_id == id; }));
}
std::size_t anomalies_of(const Host &host, NodeId node, Anomaly kind) {
    const auto &all = host.ledger(node).anomalies;
    return static_cast<std::size_t>(std::count_if(all.begin(), all.end(), [&](const auto &a) { return a.kind == kind; }));
}
IdSet with(const Rig &r, std::initializer_list<TxHandle> bodies) {
    IdSet out;
    for (const auto &body : bodies) out.insert(r.id(body));
    return out;
}
/** A FINAL-in Pending x: unanimous rounds, with its first fetch left in flight from peer(0). */
FetchBody final_in_pending(Rig &r, const TxHandle &x) {
    const auto fetch = r.disclose(r.peer(0), x);
    r.drive_final_in(fetch.short_id, with(r, {r.c, x}));
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_REQUIRE(record->state == RecordState::in_flight);
    BOOST_REQUIRE(find_body(stats, key_of(x)) == nullptr);
    return fetch;
}
/** Every donor answers not_found in turn, with a retry each time, until none is usable. */
void exhaust_donors_with_not_found(Rig &r, const FetchBody &first) {
    auto current = first;
    for (unsigned i = 0; i < 16; ++i) {
        const auto retries = actions_of<FetchBody>(r.not_found(current));
        if (retries.empty()) return;
        current = retries.back();
    }
    BOOST_FAIL("donors were not exhausted");
}
/** The state of a body under the node's classes, for a compact assertion. */
std::optional<BodyClass> class_of(const Stats &stats, const TxHandle &body) {
    const auto *found = find_body(stats, key_of(body));
    if (!found) return std::nullopt;
    return found->body_class;
}
bool has_class(const Stats &stats, const TxHandle &body, BodyClass cls) {
    const auto found = class_of(stats, body);
    return found && *found == cls;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// --- §7.1 rows. ----------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T19_row1_nonidle_live_record_registers_an_uncharged_alternate) {
    // Mutation: charging an alternate to its claim limit, or fetching from it, fails here. Without
    // this registration a Pending ID could never have a second donor (§7.1).
    Rig r(0x743139723101ULL);
    const auto x = make_body(0x7801);
    const auto fetch = r.disclose(r.peer(0), x);
    const auto id = fetch.short_id;
    const auto before = r.st();
    const auto *charged_first = peer_of(before, r.peer(0));
    BOOST_REQUIRE(charged_first != nullptr);
    BOOST_CHECK_EQUAL(charged_first->claims_charged, 1U);
    const auto actions = r.say(r.peer(1), with(r, {r.c, x}));
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto after = r.st();
    const auto *record = find_record(after, id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(donor_known(*record, r.peer(0)));
    BOOST_CHECK(donor_known(*record, r.peer(1)));
    BOOST_CHECK(record->fetch_id == std::optional<FetchId>{fetch.fetch_id});
    BOOST_CHECK_EQUAL(peer_of(after, r.peer(1))->claims_charged, 0U);
    BOOST_CHECK_EQUAL(peer_of(after, r.peer(0))->claims_charged, 1U);
}

BOOST_AUTO_TEST_CASE(T19_row1_idle_live_target_registers_an_uncharged_alternate) {
    // Mutation: applying row 8's idle column before row 1 starts a second fetch for x.
    Rig r(0x743139723102ULL);
    const auto x = make_body(0x7802);
    const auto fetch = r.disclose(r.peer(0), x);
    // W becomes empty with x still targeting this epoch.
    r.host.remove(r.node, key_of(r.c));
    BOOST_REQUIRE(r.st().idle);
    const auto actions = r.say(r.peer(1), IdSet{fetch.short_id});
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    // Only TimerFired performs an idle cut, so none has run: row 1, registered and uncharged.
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
    BOOST_CHECK(donor_known(*record, r.peer(1)));
    BOOST_CHECK_EQUAL(peer_of(stats, r.peer(1))->claims_charged, 0U);
    BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), 1U);
}

BOOST_AUTO_TEST_CASE(T19_row1_retired_and_frozen_ids_have_no_effect) {
    // Mutation: recovering a retired or frozen ID opens a fetch for a body already decided.
    {
        Rig r(0x743139723103ULL);
        const auto z = make_body(0x7803);
        r.host.change_tip(r.node, tip_with({r.c, z}, 1));
        const auto zid = r.id(z);
        const IdSet only_c = with(r, {r.c});
        BOOST_REQUIRE(r.rounds_until([&] { return has_class(r.st(), z, BodyClass::retired); }, [&] { r.round_saying(only_c); }));
        BOOST_REQUIRE(!r.st().idle);
        const auto before = r.st();
        const auto actions = r.say(r.peer(0), with(r, {r.c, z}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        const auto after = r.st();
        BOOST_CHECK(has_class(after, z, BodyClass::retired));
        BOOST_CHECK(find_record(after, zid) == nullptr);
        BOOST_CHECK(after.advertised_ids == before.advertised_ids);
    }
    {
        Rig r(0x743139723104ULL);
        r.drive_freeze();
        BOOST_REQUIRE(r.st().idle); // Row 1's idle column: c is in O_{k-1}.
        auto actions = r.say(r.peer(0), with(r, {r.c}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        BOOST_CHECK(find_record(r.st(), r.cid()) == nullptr);
        // And its nonidle column.
        const auto d = make_body(0x7804);
        r.host.admit(r.node, d);
        r.wait_active(d);
        actions = r.say(r.peer(1), with(r, {r.c, d}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        BOOST_CHECK(find_record(r.st(), r.cid()) == nullptr);
    }
}

BOOST_AUTO_TEST_CASE(T19_row2_nonidle_already_admitted_recovery_needs_no_second_admission) {
    // Mutation: starting a recovered open body IN lets one discloser reset the root run; emitting a
    // fetch for it asks the host to fetch what it holds.
    Rig r(0x743139723201ULL);
    const auto y = make_body(0x7901);
    const auto yid = r.id(y);
    r.round_matching(); // A root run to protect.
    const auto incarnation = r.host.admit(r.node, y);
    const auto before = r.st();
    BOOST_CHECK(has_class(before, y, BodyClass::open));
    BOOST_CHECK_GT(before.root_run_length, 0U);
    // The peer's own root is not this node's, so it replies with a DIFF naming y in `missing`.
    r.tick();
    const auto actions = r.say(r.peer(0), with(r, {r.c, y}));
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto after = r.st();
    BOOST_CHECK(has_class(after, y, BodyClass::active));
    const auto *item = find_item(after, yid);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->preference == Preference::out);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK(find_record(after, yid) == nullptr);
    BOOST_CHECK(holds(after.last_call.reclassified_open_to_active, yid));
    BOOST_CHECK(holds(after.advertised_ids, yid));
    BOOST_CHECK(holds(after.exclusions, yid));
    BOOST_CHECK(!find_body(after, key_of(y))->effective_in);
    BOOST_CHECK_EQUAL(after.root_run_length, before.root_run_length);
    BOOST_CHECK_EQUAL(find_body(after, key_of(y))->incarnation, incarnation);
    BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, yid), 0U);
}

BOOST_AUTO_TEST_CASE(T19_row2_idle_bodies_stay_open_until_the_cut_selects_them_in) {
    // Mutation: applying the nonidle column while idle classifies y OUT, which the cut then undoes
    // only by luck; the check below sees it active at disclosure.
    Rig r(0x743139723202ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto y = make_body(0x7902);
    r.ensure_open();
    r.host.admit(r.node, y);
    const auto actions = r.say(r.peer(0), with(r, {y}));
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto after = r.st();
    BOOST_CHECK(has_class(after, y, BodyClass::open));
    BOOST_CHECK(find_record(after, r.id(y)) == nullptr);
    BOOST_CHECK(after.idle);
    r.wait_active(y);
    const auto selected = r.st();
    const auto *body = find_body(selected, key_of(y));
    BOOST_REQUIRE(body != nullptr);
    BOOST_CHECK(body->effective_in);
    BOOST_CHECK(find_item(selected, r.id(y))->preference == Preference::in);
}

BOOST_AUTO_TEST_CASE(T19_row2_takes_precedence_over_rejected_suspended_and_over_quota) {
    // Mutation: testing rows 3, 4 or 6 before row 2 leaves a host-admitted body stranded in U, since
    // none of them creates an unadmitted claim.
    { // Rejected with an open body.
        Rig r(0x743139723203ULL);
        const auto x = make_body(0x7903);
        const auto fetch = r.disclose(r.peer(0), x);
        r.invalid(fetch, x);
        BOOST_REQUIRE(holds(r.st().rejected, fetch.short_id));
        const auto admissions = r.st().counters.rejected_id_admissions;
        r.host.admit(r.node, x);
        BOOST_CHECK(has_class(r.st(), x, BodyClass::open));
        BOOST_CHECK_EQUAL(r.st().counters.rejected_id_admissions, admissions + 1);
        const auto actions = r.say(r.peer(1), with(r, {r.c, x}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        BOOST_CHECK(has_class(r.st(), x, BodyClass::active));
        BOOST_CHECK(holds(r.st().rejected, fetch.short_id));
    }
    { // Over-quota donor with an open body. §7.3 Bounds (v5.38): a refused ID counts toward M, so the quota's refused
      // IDs would fill M=8 and y's admission would be beyond it. M=64 leaves room, with the same Q of 16.
        Rig r(0x743139723204ULL, MIN_PEERS, 64);
        r.fill_quota(r.peer(0));
        BOOST_REQUIRE(peer_of(r.st(), r.peer(0))->over_quota);
        const auto y = make_body(0x7904);
        r.host.admit(r.node, y);
        const auto actions = r.say(r.peer(0), with(r, {r.c, y}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        BOOST_CHECK(has_class(r.st(), y, BodyClass::active));
    }
    { // Suspended with an open body.
        Rig r(0x743139723205ULL, MIN_PEERS, 4);
        r.suspend();
        // §7.3 Bounds (v5.38): the suspension's refused IDs fill M, so y would be beyond it. "FINAL-out ends it and its
        // record" (§7.3 End), and the marks stay to the tip, so every voter NO on them ends them and the node stays
        // suspended.
        for (unsigned round = 0; round < 16; ++round) {
            const auto ids = v537::refused_ids(r.st());
            if (!ids || ids->empty()) break;
            for (const auto p : r.unanswered_slots()) r.host.inject(r.node, p, r.diff_from(p, with(r, {r.c})));
            r.next_round();
        }
        if (const auto ids = v537::refused_ids(r.st())) BOOST_REQUIRE(ids->empty());
        BOOST_REQUIRE(r.st().suspended_unadmitted);
        const auto y = make_body(0x7905);
        r.host.admit(r.node, y);
        const auto actions = r.say(r.peer(11), with(r, {r.c, y}));
        BOOST_CHECK(actions_of<FetchBody>(actions).empty());
        BOOST_CHECK(has_class(r.st(), y, BodyClass::active));
        BOOST_CHECK(r.st().suspended_unadmitted);
    }
}

BOOST_AUTO_TEST_CASE(T19_row3_over_quota_donor_is_refused_and_counted) {
    // Mutation: charging only by live records lets a donor past its quota keep starting fetches.
    for (const bool idle : {false, true}) {
        BOOST_TEST_CONTEXT("idle " << idle) {
            Rig r(0x743139723301ULL + idle, MIN_PEERS, 8, {}, idle);
            r.fill_quota(r.peer(0));
            const auto x = make_body(0x7a01);
            r.stall_everywhere(x);
            const auto before = r.st();
            IdSet raw{r.id(x)};
            if (!idle) raw.insert(r.cid());
            const auto actions = r.say(r.peer(0), raw);
            BOOST_CHECK(actions_of<FetchBody>(actions).empty());
            const auto after = r.st();
            BOOST_CHECK(find_record(after, r.id(x)) == nullptr);
            BOOST_CHECK_EQUAL(after.counters.donor_quota_refusals, before.counters.donor_quota_refusals + 1);
        }
    }
    // Row 1 registers only a discloser under quota.
    Rig r(0x743139723303ULL, MIN_PEERS, 8);
    r.fill_quota(r.peer(0));
    const auto x = make_body(0x7a02);
    const auto fetch = r.disclose(r.peer(1), x);
    r.say(r.peer(0), with(r, {r.c, x}));
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(!donor_known(*record, r.peer(0)));
}

BOOST_AUTO_TEST_CASE(T19_row4_rejected_and_locally_rejected_change_nothing) {
    // Mutation: testing probation (row 7) before rejection fetches an ID already rejected.
    for (const bool idle : {false, true}) {
        const auto raw_of = [&](const Rig &r, const TxHandle &x) {
            IdSet raw{r.id(x)};
            if (!idle) raw.insert(r.cid());
            return raw;
        };
        BOOST_TEST_CONTEXT("rejected, idle " << idle) {
            Rig r(0x743139723401ULL + idle, MIN_PEERS, 64, {}, idle);
            const auto x = make_body(0x7b01);
            const auto fetch = r.disclose(r.peer(0), x);
            r.invalid(fetch, x);
            r.next_round();
            const auto before = r.st();
            const auto actions = r.say(r.peer(1), raw_of(r, x));
            BOOST_CHECK(actions_of<FetchBody>(actions).empty());
            BOOST_CHECK(find_record(r.st(), fetch.short_id) == nullptr);
            BOOST_CHECK(r.st().probation == before.probation);
            BOOST_CHECK(r.st().rejected == before.rejected);
        }
        BOOST_TEST_CONTEXT("locally rejected, idle " << idle) {
            Rig r(0x743139723403ULL + idle, MIN_PEERS, 64, {}, idle);
            const auto x = make_body(0x7b02);
            const auto fetch = r.disclose(r.peer(0), x);
            // §7.3 (v5.37): the other reasons leave a live record `refused`, whose ID is in Ref and takes row 1, so
            // frozen_conflict is the refusal that ends the record and leaves the ID locally rejected in both columns.
            r.refused(fetch, x, RefusalReason::frozen_conflict);
            BOOST_REQUIRE(holds(r.st().local_rejected, fetch.short_id));
            const auto actions = r.say(r.peer(1), raw_of(r, x));
            BOOST_CHECK(actions_of<FetchBody>(actions).empty());
            BOOST_CHECK(find_record(r.st(), fetch.short_id) == nullptr);
        }
        BOOST_TEST_CONTEXT("rejected with probation, idle " << idle) {
            Rig r(0x743139723405ULL + idle, MIN_PEERS, 64, {}, idle);
            const auto x = make_body(0x7b03);
            const auto first = r.disclose(r.peer(0), x);
            r.not_found(first);
            BOOST_REQUIRE(holds(r.st().probation, first.short_id));
            const auto second = actions_of<FetchBody>(r.say(r.peer(1), raw_of(r, x)));
            BOOST_REQUIRE_EQUAL(second.size(), 1U);
            r.invalid(second.front(), x);
            BOOST_REQUIRE(holds(r.st().rejected, first.short_id));
            BOOST_REQUIRE(holds(r.st().probation, first.short_id));
            const auto actions = r.say(r.peer(2), raw_of(r, x));
            BOOST_CHECK(actions_of<FetchBody>(actions).empty());
            BOOST_CHECK(find_record(r.st(), first.short_id) == nullptr);
        }
    }
}

BOOST_AUTO_TEST_CASE(T19_row5_nonidle_retargets_a_dormant_record_with_no_new_fetch) {
    // Mutation: refetching on retarget doubles the operation; leaving the record dormant means no
    // later body can associate with this epoch's item.
    Rig r(0x743139723501ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto x = make_body(0x7c01);
    const auto fetch = r.disclose(r.peer(0), x);
    BOOST_REQUIRE_EQUAL(find_record(r.st(), fetch.short_id)->recovery_epoch, 0U);
    r.host.admit(r.node, r.c);
    r.wait_active(r.c);
    BOOST_REQUIRE(!r.st().idle);
    const auto charged = peer_of(r.st(), r.peer(1))->claims_charged;
    const auto actions = r.say(r.peer(1), with(r, {r.c, x}));
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
    BOOST_CHECK(donor_known(*record, r.peer(1)));
    BOOST_CHECK(record->fetch_id == std::optional<FetchId>{fetch.fetch_id});
    BOOST_CHECK(holds(stats.reference, fetch.short_id));
    BOOST_CHECK_EQUAL(peer_of(stats, r.peer(1))->claims_charged, charged);
    const auto *item = find_item(stats, fetch.short_id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->preference == Preference::out);
    BOOST_CHECK_EQUAL(item->count_in + item->count_out, 0U);
    BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), 1U);
}

BOOST_AUTO_TEST_CASE(T19_row5_with_a_probation_mark_rejoins_pending_but_not_ref) {
    // Mutation: Ref as A plus all of P restores a probation ID to the decode reference.
    Rig r(0x743139723502ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto x = make_body(0x7c02);
    const auto id = r.id(x);
    const auto first = r.disclose(r.peer(0), x);
    r.not_found(first);
    BOOST_REQUIRE(holds(r.st().probation, id));
    const auto second = actions_of<FetchBody>(r.say(r.peer(1), IdSet{id}));
    BOOST_REQUIRE_EQUAL(second.size(), 1U);
    r.host.admit(r.node, r.c);
    r.wait_active(r.c);
    const auto actions = r.say(r.peer(2), with(r, {r.c, x}));
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto stats = r.st();
    const auto *record = find_record(stats, id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
    BOOST_CHECK(!record->in_reference);
    BOOST_CHECK(!holds(stats.reference, id));
    BOOST_CHECK(holds(stats.probation, id));
}

BOOST_AUTO_TEST_CASE(T19_row5_while_suspended_only_an_awaiting_record_retargets) {
    // Mutation: retargeting an in-flight record while suspended creates a new unadmitted claim in
    // this epoch; refusing an awaiting one breaks the admission obligation.
    Rig r(0x743139723503ULL, MIN_PEERS, 4, [](Config &c) { c.idle_poll_interval = 1000; c.awaiting_admission_limit = 3600000000; }, /*idle=*/true);
    const auto flying = make_body(0x7c03);
    const auto owed = make_body(0x7c04);
    const auto fly_fetch = r.disclose(r.peer(0), flying);
    const auto owe_fetch = r.disclose(r.peer(1), owed);
    r.admitted(owe_fetch, owed);
    r.host.admit(r.node, r.c);
    r.wait_active(r.c);
    r.suspend();
    {
        const auto stats = r.st();
        BOOST_REQUIRE(stats.suspended_unadmitted);
        BOOST_REQUIRE_EQUAL(find_record(stats, fly_fetch.short_id)->recovery_epoch, 0U);
        BOOST_REQUIRE_EQUAL(find_record(stats, owe_fetch.short_id)->recovery_epoch, 0U);
    }
    // A discloser under quota. Twelve peers cannot all be at quota before the ceiling is reached.
    PeerId fresh{};
    for (const auto p : r.s.peers) {
        const auto stats = r.st();
        if (!peer_of(stats, p)->over_quota) fresh = p;
    }
    BOOST_REQUIRE_NE(fresh, 0U);
    r.say(fresh, with(r, {r.c, flying}));
    BOOST_CHECK_EQUAL(find_record(r.st(), fly_fetch.short_id)->recovery_epoch, 0U);
    r.say(fresh, with(r, {r.c, owed}));
    const auto stats = r.st();
    const auto *retargeted = find_record(stats, owe_fetch.short_id);
    BOOST_REQUIRE(retargeted != nullptr);
    BOOST_CHECK_EQUAL(retargeted->recovery_epoch, stats.epoch);
    BOOST_CHECK(retargeted->state == RecordState::awaiting_admission);
}

BOOST_AUTO_TEST_CASE(T19_row5_idle_registers_and_stays_dormant_and_makes_a_cut_due, SNOWSTORM_SIM) {
    // Mutation: retargeting while idle puts an item in P with no W to vote against.
    Rig r(0x743139723504ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto x = make_body(0x7c05);
    const auto fetch = r.disclose(r.peer(0), x);
    r.host.run_for(1);
    const auto cuts_before = r.host.ledger(r.node).cuts.size();
    const auto actions = r.say(r.peer(1), IdSet{fetch.short_id});
    BOOST_CHECK(actions_of<FetchBody>(actions).empty());
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
    BOOST_CHECK(donor_known(*record, r.peer(1)));
    BOOST_CHECK(!holds(stats.reference, fetch.short_id));
    BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
    BOOST_CHECK(r.host.run_until([&](const Host &h) { return h.ledger(r.node).cuts.size() > cuts_before; }, r.host.now() + 1000000));
}

BOOST_AUTO_TEST_CASE(T19_row6_suspended_starts_no_new_claim) {
    // Mutation: allowing fetches while suspended lets a failure-mark flood keep growing the tables.
    for (const bool idle : {false, true}) {
        BOOST_TEST_CONTEXT("idle " << idle) {
            Rig r(0x743139723601ULL + idle, MIN_PEERS, 4, [](Config &c) { c.idle_poll_interval = 1000; }, idle);
            r.suspend();
            const auto x = make_body(0x7d01);
            r.stall_everywhere(x);
            IdSet raw{r.id(x)};
            if (!idle) raw.insert(r.cid());
            PeerId fresh{};
            for (const auto p : r.s.peers) {
                const auto stats = r.st();
                if (!peer_of(stats, p)->over_quota) fresh = p;
            }
            BOOST_REQUIRE_NE(fresh, 0U);
            const auto actions = r.say(fresh, raw);
            BOOST_CHECK(actions_of<FetchBody>(actions).empty());
            BOOST_CHECK(find_record(r.st(), r.id(x)) == nullptr);
            BOOST_CHECK(r.st().suspended_unadmitted);
        }
    }
}

BOOST_AUTO_TEST_CASE(T19_row7_probation_registers_and_may_fetch_outside_ref) {
    // Mutation: a later claim restoring Ref membership lets a peer's fabricated ID distort decoding
    // again, the thing probation exists to stop.
    for (const bool idle : {false, true}) {
        BOOST_TEST_CONTEXT("idle " << idle) {
            Rig r(0x743139723701ULL + idle, MIN_PEERS, 64, {}, idle);
            const auto x = make_body(0x7e01);
            const auto id = r.id(x);
            const auto first = r.disclose(r.peer(0), x);
            r.not_found(first);
            BOOST_REQUIRE(holds(r.st().probation, id));
            BOOST_REQUIRE(!holds(r.st().reference, id));
            IdSet raw{id};
            if (!idle) raw.insert(r.cid());
            r.say(r.peer(1), raw);
            const auto stats = r.st();
            BOOST_CHECK(!holds(stats.reference, id));
            BOOST_CHECK(holds(stats.probation, id));
            const auto *record = find_record(stats, id);
            BOOST_REQUIRE(record != nullptr);
            BOOST_CHECK(donor_known(*record, r.peer(1)));
            BOOST_CHECK(!record->in_reference);
        }
    }
}

BOOST_AUTO_TEST_CASE(T19_row8_nonidle_creates_a_target_and_a_fetch) {
    // Mutation: starting the item IN lets one peer disclose its way into W.
    Rig r(0x743139723801ULL);
    const auto x = make_body(0x7f01);
    const auto fetch = r.disclose(r.peer(0), x);
    BOOST_CHECK_EQUAL(fetch.peer, r.peer(0));
    BOOST_CHECK(!fetch.expected_tx_hash.has_value());
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(record->state == RecordState::in_flight);
    BOOST_CHECK_EQUAL(record->recovery_epoch, stats.epoch);
    BOOST_CHECK(holds(stats.reference, fetch.short_id));
    BOOST_CHECK(!holds(stats.advertised_ids, fetch.short_id));
    const auto *item = find_item(stats, fetch.short_id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->preference == Preference::out);
    BOOST_CHECK_EQUAL(peer_of(stats, r.peer(0))->claims_charged, 1U);
}

BOOST_AUTO_TEST_CASE(T19_row8_idle_creates_a_dormant_record_and_a_due_cut, SNOWSTORM_SIM) {
    // Mutation: using the nonidle column while idle classifies a body OUT at the node with no run to
    // protect, the behaviour D9 removes.
    Rig r(0x743139723802ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto x = make_body(0x7f02);
    const auto fetch = r.disclose(r.peer(0), x);
    auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
    BOOST_CHECK(!holds(stats.reference, fetch.short_id));
    BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
    const auto cuts_before = r.host.ledger(r.node).cuts.size();
    BOOST_CHECK_GT(stats.counters.idle_disclosures, 0U);
    BOOST_CHECK(r.host.run_until([&](const Host &h) { return h.ledger(r.node).cuts.size() > cuts_before; }, r.host.now() + 1000000));
    BOOST_CHECK(r.host.ledger(r.node).cuts.back().performed);
    BOOST_CHECK_EQUAL(r.host.ledger(r.node).cuts.back().selected, 0U);
    // The record stays: a body admitted now enters U and is selected IN by the next cut.
    r.host.admit(r.node, x);
    BOOST_CHECK(find_record(r.st(), fetch.short_id) == nullptr);
    r.wait_active(x);
    stats = r.st();
    BOOST_CHECK(find_body(stats, key_of(x))->effective_in);
}

BOOST_AUTO_TEST_CASE(T19_row8_auto_cut_off_counts_and_makes_no_cut_due, SNOWSTORM_SIM) {
    // Mutation: a due idle cut with auto_cut off batches at a peer's request, not the host's.
    Rig r(0x743139723803ULL, MIN_PEERS, 64, [](Config &c) { c.auto_cut = false; }, /*idle=*/true);
    const auto x = make_body(0x7f03);
    const auto before = r.st().counters.idle_disclosures;
    const auto fetch = r.disclose(r.peer(0), x); // §5.4: §7.1 still applies, so it can fetch.
    BOOST_CHECK_EQUAL(fetch.short_id, r.id(x));
    BOOST_CHECK_GT(r.st().counters.idle_disclosures, before);
    const auto cuts_before = r.host.ledger(r.node).cuts.size();
    r.host.run_for(2000000);
    BOOST_CHECK_EQUAL(r.host.ledger(r.node).cuts.size(), cuts_before);
}

// --- Other T19 obligations. ----------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T19_duplicate_disclosures_and_admissions_change_nothing) {
    // Mutation: one record per discovery, not per ID, starts a second fetch for a duplicate.
    Rig r(0x743139640001ULL);
    const auto x = make_body(0x8001);
    const auto fetch = r.disclose(r.peer(0), x);
    r.next_round();
    r.say(r.peer(0), with(r, {r.c, x}));
    {
        const auto stats = r.st();
        const auto *record = find_record(stats, fetch.short_id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK_EQUAL(std::count(record->donors.begin(), record->donors.end(), r.peer(0)), 1);
        BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), 1U);
    }
    const auto incarnation = r.host.admit(r.node, x);
    const auto before = r.st();
    r.host.apply(r.node, Event{TxAdmitted{AdmittedEntry{x, incarnation}, r.host.next_seq(r.node)}});
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::ok);
    check_state_unchanged(before, r.st());
    // A live key at another incarnation with no removal breaks the stream, and mutates nothing.
    r.host.apply(r.node, Event{TxAdmitted{AdmittedEntry{x, incarnation + 7}, r.host.next_seq(r.node)}});
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::host_contract_error);
    check_state_unchanged(before, r.st());
}

BOOST_AUTO_TEST_CASE(T19_removal_then_readmission_starts_over_in_open) {
    // Mutation: association by ID alone would attach the new incarnation to the ended lifetime.
    Rig r(0x743139640002ULL);
    const auto x = make_body(0x8002);
    const auto fetch = r.disclose(r.peer(0), x);
    const auto first = r.host.admit(r.node, x);
    BOOST_REQUIRE(has_class(r.st(), x, BodyClass::active));
    r.host.remove(r.node, key_of(x));
    {
        const auto stats = r.st();
        BOOST_CHECK(find_body(stats, key_of(x)) == nullptr);
        BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
        BOOST_CHECK(!holds(stats.advertised_ids, fetch.short_id));
    }
    const auto second = r.host.admit(r.node, x);
    BOOST_CHECK_GT(second, first);
    const auto stats = r.st();
    BOOST_CHECK(has_class(stats, x, BodyClass::open));
    BOOST_CHECK_EQUAL(find_body(stats, key_of(x))->incarnation, second);
    BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
    BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
}

BOOST_AUTO_TEST_CASE(T19_callback_before_and_after_result_reach_the_same_state) {
    // Mutation: requiring the result first leaves the record awaiting forever on the other order.
    const auto play = [](bool result_first) {
        auto r = std::make_unique<Rig>(0x743139640003ULL);
        const auto x = make_body(0x8003);
        const auto fetch = r->disclose(r->peer(0), x);
        const auto stale_before = r->st().counters.stale_body_outcomes;
        if (result_first) {
            r->admitted(fetch, x);
            BOOST_CHECK(find_record(r->st(), fetch.short_id)->state == RecordState::awaiting_admission);
            r->host.admit(r->node, x);
            BOOST_CHECK_EQUAL(r->st().counters.stale_body_outcomes, stale_before);
        } else {
            r->host.admit(r->node, x);
            BOOST_CHECK(find_record(r->st(), fetch.short_id) == nullptr);
            r->admitted(fetch, x); // A completed token.
            BOOST_CHECK(r->host.last_error(r->node) != ApiError::host_contract_error);
            BOOST_CHECK_EQUAL(r->st().counters.stale_body_outcomes, stale_before + 1);
        }
        BOOST_CHECK(find_record(r->st(), fetch.short_id) == nullptr);
        BOOST_CHECK(has_class(r->st(), x, BodyClass::active));
        return r->st();
    };
    check_same_sets(play(true), play(false));
}

BOOST_AUTO_TEST_CASE(T19_body_after_its_epoch_froze_enters_open_and_consumes_the_dormant_record) {
    // Mutation: keeping the target across a freeze votes a later epoch with old evidence, which §5.5
    // forbids; failing to consume it holds the reservation until the tip. `next` keeps W nonempty in
    // the next epoch, so §7.4 row 2 isn't what sends x to U.
    Rig r(0x743139640004ULL);
    const auto x = make_body(0x8004), next = make_body(0x8005);
    r.stall_everywhere(x);
    for (unsigned round = 0; round < 2; ++round) r.round_matching();
    // An inbound poll discloses x without spending the run.
    const auto fetches = actions_of<FetchBody>(r.poll_from(r.peer(0), with(r, {r.c, x})));
    BOOST_REQUIRE_EQUAL(fetches.size(), 1U);
    const auto id = fetches.front().short_id;
    const auto targeted = r.st();
    BOOST_REQUIRE_EQUAL(find_record(targeted, id)->recovery_epoch, targeted.epoch);
    r.host.admit(r.node, next);
    r.drive_freeze();
    const auto after_freeze = r.st();
    BOOST_REQUIRE_EQUAL(after_freeze.epoch, 2U);
    BOOST_REQUIRE(has_class(after_freeze, next, BodyClass::active));
    const auto *dormant = find_record(after_freeze, id);
    BOOST_REQUIRE(dormant != nullptr);
    BOOST_CHECK_NE(dormant->recovery_epoch, after_freeze.epoch);
    BOOST_CHECK(!holds(after_freeze.reference, id));
    BOOST_CHECK(dormant->fetch_id == std::optional<FetchId>{fetches.front().fetch_id});
    BOOST_CHECK(find_item(after_freeze, id) == nullptr); // §5.5 step 3.
    bool saw = false;
    r.host.observe([&](const Observation &o) {
        if (o.call != "admit") return;
        BOOST_CHECK(has_class(o.after, x, BodyClass::open));
        BOOST_CHECK(find_record(o.after, id) == nullptr);
        saw = true;
    });
    r.host.admit(r.node, x);
    BOOST_CHECK(saw);
    r.host.observe({});
}

BOOST_AUTO_TEST_CASE(T19_stale_token_is_ignored) {
    // Mutation: matching a token by ID applies an old operation's outcome to the record's new one.
    Rig r(0x743139640005ULL);
    const auto x = make_body(0x8005);
    const auto first = r.disclose(r.peer(0), x);
    r.not_found(first);
    const auto second = actions_of<FetchBody>(r.say(r.peer(1), with(r, {r.c, x})));
    BOOST_REQUIRE_EQUAL(second.size(), 1U);
    BOOST_CHECK_GT(second.front().fetch_id, first.fetch_id);
    const auto before = r.st();
    r.admitted(first, x);
    check_state_unchanged(before, r.st());
    BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, before.counters.stale_body_outcomes + 1);
    BOOST_CHECK(find_record(r.st(), first.short_id)->state == RecordState::in_flight);
}

// --- T24. ----------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T24_outcome_after_cancel_disconnect_and_reorg_is_stale_and_admission_arrives_by_journal) {
    // Mutation: applying an outcome to a dead token promotes a body the record no longer covers; the
    // real admission must instead take the ordinary path into U.
    enum class Way { cancel_by_final_out, disconnect, reorg };
    std::uint64_t seed = 0x7432340001ULL;
    for (const auto way : {Way::cancel_by_final_out, Way::disconnect, Way::reorg}) {
        BOOST_TEST_CONTEXT("way " << static_cast<int>(way)) {
            Rig r(++seed);
            const auto x = make_body(seed ^ 0x78ULL);
            const auto fetch = r.disclose(r.peer(0), x);
            if (way == Way::cancel_by_final_out) {
                const IdSet only_c = with(r, {r.c});
                BOOST_REQUIRE(r.rounds_until([&] { return find_record(r.st(), fetch.short_id) == nullptr; }, [&] { r.round_saying(only_c); }));
            } else if (way == Way::disconnect) {
                r.host.disconnect_peer(r.node, fetch.peer);
            } else {
                r.host.change_tip(r.node, tip_with({r.c}, 1));
            }
            BOOST_REQUIRE(r.st().records.empty());
            const auto before = r.st();
            r.admitted(fetch, x);
            BOOST_CHECK(r.host.last_error(r.node) != ApiError::host_contract_error);
            check_state_unchanged(before, r.st());
            BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, before.counters.stale_body_outcomes + 1);
            BOOST_CHECK(find_body(r.st(), key_of(x)) == nullptr);
            // The host's admission was a fact, and reaches the core as an ordinary journal entry.
            r.host.admit(r.node, x);
            BOOST_CHECK(has_class(r.st(), x, BodyClass::open));
        }
    }
}

BOOST_AUTO_TEST_CASE(T24_removed_and_readmitted_body_cannot_be_promoted_by_an_old_callback) {
    // Mutation: an outcome associating by ID activates the second incarnation.
    Rig r(0x7432340002ULL);
    const auto x = make_body(0x8101);
    const auto fetch = r.disclose(r.peer(0), x);
    r.host.admit(r.node, x);
    BOOST_REQUIRE(has_class(r.st(), x, BodyClass::active));
    r.host.remove(r.node, key_of(x));
    const auto second = r.host.admit(r.node, x);
    BOOST_REQUIRE(has_class(r.st(), x, BodyClass::open));
    r.admitted(fetch, x);
    const auto stats = r.st();
    BOOST_CHECK(has_class(stats, x, BodyClass::open));
    BOOST_CHECK_EQUAL(find_body(stats, key_of(x))->incarnation, second);
    BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
}

BOOST_AUTO_TEST_CASE(T24_stale_outcome_cannot_consume_a_newer_record) {
    // Mutation: tokens reused or matched by ID let a cancelled operation end its successor.
    Rig r(0x7432340003ULL);
    const auto x = make_body(0x8102);
    const auto first = r.disclose(r.peer(0), x);
    r.host.disconnect_peer(r.node, first.peer);
    BOOST_REQUIRE(find_record(r.st(), first.short_id) == nullptr);
    const auto second = actions_of<FetchBody>(r.say(r.peer(1), with(r, {r.c, x})));
    BOOST_REQUIRE_EQUAL(second.size(), 1U);
    BOOST_CHECK_GT(second.front().fetch_id, first.fetch_id);
    r.invalid(first, x);
    const auto stats = r.st();
    const auto *record = find_record(stats, first.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(record->fetch_id == std::optional<FetchId>{second.front().fetch_id});
    BOOST_CHECK(record->state == RecordState::in_flight);
    BOOST_CHECK(!holds(stats.rejected, first.short_id));
}

BOOST_AUTO_TEST_CASE(T24_record_bound_to_a_different_hash_remains, SNOWSTORM_DESIGN_PENDING) {
    // Mutation: matching by ID alone consumes the record on a colliding body, and gives that body
    // the item's votes.
    Rig r(0x7432340004ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    const auto bodies = collision_bodies();
    auto tip = default_tip();
    tip.key = COLLISION_KEY;
    tip.surviving = std::vector<TxHandle>{r.c};
    r.host.change_tip(r.node, tip);
    const auto fetch = r.disclose(r.peer(0), bodies[0]);
    BOOST_REQUIRE_EQUAL(fetch.short_id, COLLISION_ID);
    r.admitted(fetch, bodies[0]);
    BOOST_REQUIRE(find_record(r.st(), COLLISION_ID)->expected_tx_hash == bodies[0]->tx_hash());
    r.host.admit(r.node, bodies[1]);
    {
        const auto stats = r.st();
        BOOST_CHECK(has_class(stats, bodies[1], BodyClass::open));
        BOOST_CHECK(find_record(stats, COLLISION_ID) != nullptr);
    }
    r.host.admit(r.node, bodies[0]);
    const auto stats = r.st();
    BOOST_CHECK(has_class(stats, bodies[0], BodyClass::active));
    BOOST_CHECK(has_class(stats, bodies[1], BodyClass::open));
    BOOST_CHECK(find_record(stats, COLLISION_ID) == nullptr);
}

BOOST_AUTO_TEST_CASE(T24_capacity_refused_admission_ends_its_record_and_item) {
    // Mutation: keeping the record after a refused admission holds a reservation for a body that
    // will not be tracked, and with FINAL-in a freeze veto.
    for (const bool result_first : {false, true}) {
        BOOST_TEST_CONTEXT("result first " << result_first) {
            Rig r(0x7432340005ULL + result_first, MIN_PEERS, 2);
            const auto x = make_body(0x8103);
            const auto y = make_body(0x8104);
            const auto fetch = r.disclose(r.peer(0), x);
            if (result_first) r.admitted(fetch, x);
            r.host.admit(r.node, y); // M=2 is now full: c and y.
            BOOST_REQUIRE(r.host.last_error(r.node) == ApiError::ok);
            const auto before = r.st().counters.over_capacity_admissions;
            r.host.admit(r.node, x);
            BOOST_CHECK(r.host.last_error(r.node) == ApiError::capacity);
            const auto stats = r.st();
            BOOST_CHECK(find_body(stats, key_of(x)) == nullptr);
            BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
            BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
            BOOST_CHECK(!holds(stats.reference, fetch.short_id));
            BOOST_CHECK_EQUAL(stats.counters.over_capacity_admissions, before + 1);
        }
    }
}

BOOST_AUTO_TEST_CASE(T24_parent_closure_duty_at_the_host_fixture) {
    // Mutation: a host forwarding the child while its parent is untracked lets the core select it,
    // as the core cannot tell an untracked parent from a confirmed one. This fixture states the duty
    // of §1.5 item 5 in code.
    /** The host's rule, written out: hold a child while any in-mempool parent is untracked. */
    struct ClosureHost {
        Host &host;
        NodeId node;
        std::set<TxId> untracked;
        std::vector<std::pair<TxHandle, std::vector<TxHandle>>> held;
        void offer(const TxHandle &tx, const std::vector<TxHandle> &parents) {
            for (const auto &parent : parents) {
                if (untracked.contains(parent->txid())) {
                    held.emplace_back(tx, parents);
                    return;
                }
            }
            host.admit(node, tx);
            if (host.last_error(node) == ApiError::capacity) {
                host.remove_unnotified(node, key_of(tx));
                untracked.insert(tx->txid());
            } else {
                untracked.erase(tx->txid());
                release();
            }
        }
        void release() {
            auto waiting = std::move(held);
            held.clear();
            for (const auto &[tx, parents] : waiting) offer(tx, parents);
        }
        void forget_child(const TxHandle &tx) {
            held.erase(std::remove_if(held.begin(), held.end(), [&](const auto &entry) { return entry.first == tx; }), held.end());
        }
    };
    Rig r(0x7432340006ULL, MIN_PEERS, 3, [](Config &c) { c.auto_cut = false; }, /*idle=*/true);
    ClosureHost closure{r.host, r.node, {}, {}};
    const auto a = make_body(0x8201), b = make_body(0x8202), filler = make_body(0x8203);
    const auto parent = make_body(0x8204);
    const auto child = make_child(0x8205, {parent});
    const auto never = make_child(0x8206, {parent});
    closure.offer(a, {});
    closure.offer(b, {});
    closure.offer(filler, {});
    closure.offer(parent, {}); // M=3 is full, so this one returns capacity.
    BOOST_REQUIRE(closure.untracked.contains(parent->txid()));
    closure.offer(child, {parent});
    closure.offer(never, {parent});
    BOOST_CHECK_EQUAL(closure.held.size(), 2U);
    BOOST_CHECK(find_body(r.st(), key_of(child)) == nullptr);
    closure.forget_child(never); // A held child removed from the mempool is never forwarded.
    r.host.remove(r.node, key_of(filler));
    closure.offer(parent, {});
    BOOST_CHECK(!closure.untracked.contains(parent->txid()));
    BOOST_CHECK(closure.held.empty());
    // M=3 is full again with a, b and parent, so the released child drew capacity in its turn. A
    // host offers it again once there is room, now with its parent tracked.
    BOOST_CHECK(find_body(r.st(), key_of(child)) == nullptr);
    r.host.remove(r.node, key_of(b));
    closure.offer(child, {parent});
    const auto stats = r.st();
    BOOST_CHECK(find_body(stats, key_of(parent)) != nullptr);
    BOOST_CHECK(find_body(stats, key_of(child)) != nullptr);
    BOOST_CHECK(find_body(stats, key_of(never)) == nullptr);
    // With both tracked, a cut selects the parent and then its child.
    r.host.cut_request(r.node);
    const auto cut = r.st();
    BOOST_CHECK(has_class(cut, parent, BodyClass::active));
    BOOST_CHECK(has_class(cut, child, BodyClass::active));
}

// --- T31. ----------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T31_final_out_on_pending_ends_item_and_record) {
    // Mutation: retiring a body that does not exist, or keeping the record, blocks later recovery of
    // this ID; applying a late outcome would then find a live state it should not.
    for (const bool later_body : {true, false}) {
        BOOST_TEST_CONTEXT("later body " << later_body) {
            Rig r(0x7433310001ULL + later_body);
            const auto x = make_body(0x8301);
            const auto fetch = r.disclose(r.peer(0), x);
            const IdSet only_c = with(r, {r.c});
            BOOST_REQUIRE(r.rounds_until([&] { return find_item(r.st(), fetch.short_id) == nullptr; }, [&] { r.round_saying(only_c); }));
            {
                const auto stats = r.st();
                BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
                BOOST_CHECK(!holds(stats.reference, fetch.short_id));
                BOOST_CHECK(!holds(stats.rejected, fetch.short_id));
                BOOST_CHECK(!holds(stats.probation, fetch.short_id));
            }
            // The token still owed finds an unknown token.
            const auto stale = r.st().counters.stale_body_outcomes;
            r.admitted(fetch, x);
            BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, stale + 1);
            if (later_body) {
                r.host.admit(r.node, x);
                BOOST_CHECK(has_class(r.st(), x, BodyClass::open));
            } else {
                // A later claim starts afresh under row 8.
                const auto again = actions_of<FetchBody>(r.say(r.peer(1), with(r, {r.c, x})));
                BOOST_REQUIRE_EQUAL(again.size(), 1U);
                BOOST_CHECK_GT(again.front().fetch_id, fetch.fetch_id);
                const auto stats = r.st();
                const auto *item = find_item(stats, fetch.short_id);
                BOOST_REQUIRE(item != nullptr);
                BOOST_CHECK_EQUAL(item->count_in + item->count_out, 0U);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(T31_final_in_pending_after_not_found_waits_with_marks) {
    // Mutation: ending a FINAL-in record on not_found drops the freeze veto it holds.
    Rig r(0x7433310003ULL);
    const auto x = make_body(0x8302);
    const auto fetch = final_in_pending(r, x);
    exhaust_donors_with_not_found(r, fetch);
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(record->state == RecordState::final_in_waiting);
    BOOST_CHECK(!record->fetch_id.has_value());
    BOOST_CHECK(find_item(stats, fetch.short_id)->finality == Finality::final_in);
    BOOST_CHECK(holds(stats.probation, fetch.short_id));
    BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), 0U);
}

BOOST_AUTO_TEST_CASE(T31_a_final_in_refusal_makes_a_refused_id_for_any_reason) {
    // Mutation: a reason-dependent branch, a refusal that still enters final_in_waiting, or one that refetches a
    // locally rejected ID fails here. §7.3 (v5.37): policy, resource and context make a live record `refused`, which
    // keeps its expected hash and its FINAL-in item, is in Ref, and isn't fetched again within the tip. §7.5: it holds
    // no veto, so nothing is abandoned.
    for (const auto reason : {RefusalReason::policy, RefusalReason::resource, RefusalReason::context}) {
        BOOST_TEST_CONTEXT("reason " << static_cast<int>(reason)) {
            Rig r(0x7433310004ULL + static_cast<std::uint64_t>(reason));
            const auto x = make_body(0x8303);
            const auto fetch = final_in_pending(r, x);
            const auto actions = r.refused(fetch, x, reason);
            BOOST_CHECK(actions_of<PeerMisbehaved>(actions).empty());
            const auto stats = r.st();
            const auto *record = find_record(stats, fetch.short_id);
            BOOST_REQUIRE(record != nullptr);
            BOOST_CHECK(v537::has_refused_record(stats, fetch.short_id));
            BOOST_CHECK(!record->fetch_id.has_value());
            BOOST_CHECK(record->expected_tx_hash == x->tx_hash());
            BOOST_REQUIRE(find_item(stats, fetch.short_id) != nullptr);
            BOOST_CHECK(find_item(stats, fetch.short_id)->finality == Finality::final_in);
            BOOST_CHECK(holds(stats.reference, fetch.short_id));
            BOOST_CHECK(holds(stats.local_rejected, fetch.short_id));
            BOOST_CHECK(!holds(stats.rejected, fetch.short_id));
            const auto count = fetches_of(r.host, r.node, fetch.short_id);
            r.next_round();
            BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), count);
            BOOST_CHECK(v537::has_refused_record(r.st(), fetch.short_id));
            BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), 0U);
        }
    }
}

BOOST_AUTO_TEST_CASE(T31_disconnect_with_no_alternate_waits_and_adds_no_mark) {
    // Mutation: treating a disconnect as a fault marks an honest donor for leaving.
    Rig r(0x7433310008ULL);
    const auto x = make_body(0x8304);
    const auto fetch = final_in_pending(r, x);
    PeerId current = fetch.peer;
    for (unsigned i = 0; i < MIN_PEERS; ++i) {
        r.host.disconnect_peer(r.node, current);
        const auto retries = actions_of<FetchBody>(r.host.last_actions(r.node));
        BOOST_CHECK(actions_of<PeerMisbehaved>(r.host.last_actions(r.node)).empty());
        if (retries.empty()) break;
        current = retries.back().peer;
    }
    const auto stats = r.st();
    const auto *record = find_record(stats, fetch.short_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(record->state == RecordState::final_in_waiting);
    BOOST_CHECK(!holds(stats.probation, fetch.short_id));
    BOOST_CHECK(stats.rejected.empty());
    BOOST_CHECK(stats.local_rejected.empty());
    // And a non-FINAL record simply ends, again unmarked.
    Rig plain(0x7433310009ULL);
    const auto y = make_body(0x8305);
    const auto other = plain.disclose(plain.peer(0), y);
    plain.host.disconnect_peer(plain.node, other.peer);
    const auto after = plain.st();
    BOOST_CHECK(find_record(after, other.short_id) == nullptr);
    BOOST_CHECK(after.probation.empty());
}

BOOST_AUTO_TEST_CASE(T31_late_claim_supplies_a_donor_at_round_end) {
    // Mutation: retrying only the donors known at entry leaves the wait to reach its limit.
    Rig r(0x743331000aULL);
    const auto x = make_body(0x8306);
    const auto fetch = final_in_pending(r, x);
    exhaust_donors_with_not_found(r, fetch);
    BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::final_in_waiting);
    const auto count = fetches_of(r.host, r.node, fetch.short_id);
    const auto late = r.host.connect_wire(r.node, silent_peer());
    r.host.body_rule(r.node, late, fetch.short_id, r.stalled(x));
    r.poll_from(late, with(r, {r.c, x}));
    r.next_round();
    const auto stats = r.st();
    BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), count + 1);
    BOOST_CHECK_EQUAL(r.host.ledger(r.node).fetches.back().peer, late);
    BOOST_CHECK(find_record(stats, fetch.short_id)->state == RecordState::in_flight);
}

BOOST_AUTO_TEST_CASE(T31_retries_are_bounded_and_the_last_failure_abandons) {
    // Mutation: an unbounded retry loop keeps the veto and the fetch traffic for the whole tip.
    // §7.5 (v5.37): only a lost fetch enters final_in_waiting, and a refusal makes a refused ID instead, so each retry
    // fails with not_found here. A not_found donor is unavailable, so a late claim supplies the next one (§7.5).
    // No matched outcome gave the record a hash, so the retries' expected hash isn't checked (§7.3).
    Rig r(0x743331000bULL);
    const auto x = make_body(0x8307);
    auto fetch = final_in_pending(r, x);
    exhaust_donors_with_not_found(r, fetch);
    BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::final_in_waiting);
    const auto max_retries = Config{}.max_final_in_retries;
    BOOST_REQUIRE_EQUAL(max_retries, 3U);
    const auto first_count = fetches_of(r.host, r.node, fetch.short_id);
    const auto late_claim = [&] {
        const auto late = r.host.connect_wire(r.node, silent_peer());
        r.host.body_rule(r.node, late, fetch.short_id, r.stalled(x));
        r.poll_from(late, with(r, {r.c, x}));
    };
    for (std::uint32_t i = 0; i < max_retries; ++i) {
        if (i != 0) {
            r.not_found(fetch);
            BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::final_in_waiting);
        }
        late_claim();
        r.next_round();
        BOOST_REQUIRE_EQUAL(fetches_of(r.host, r.node, fetch.short_id), first_count + i + 1);
        fetch = r.host.ledger(r.node).fetches.back();
        BOOST_CHECK(find_record(r.st(), fetch.short_id)->state == RecordState::in_flight);
    }
    r.not_found(fetch);
    BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), 1U);
    const auto stats = r.st();
    BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
    BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
    r.next_round();
    BOOST_CHECK_EQUAL(fetches_of(r.host, r.node, fetch.short_id), first_count + max_retries);
}

BOOST_AUTO_TEST_CASE(T31_wait_limit_abandons_even_below_d37) {
    // Mutation: scheduling these timers only while polling leaves a FINAL-in veto with no exit but
    // the tip once D falls below 37 within a tip, which §§7.5 and 8.1 rule out.
    for (const bool few_peers : {false, true}) {
        BOOST_TEST_CONTEXT("D below 37 " << few_peers) {
            constexpr Time limit = 1000000;
            Rig r(0x743331000cULL + few_peers, MIN_PEERS, 64, [](Config &c) { c.final_in_wait_limit = limit; });
            const auto x = make_body(0x8308);
            const auto fetch = final_in_pending(r, x);
            exhaust_donors_with_not_found(r, fetch);
            const auto entered = r.host.now();
            BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::final_in_waiting);
            if (few_peers) {
                r.host.disconnect_peer(r.node, r.peer(0));
                r.host.disconnect_peer(r.node, r.peer(1));
                BOOST_REQUIRE_EQUAL(r.st().peers.size(), MIN_PEERS - 2);
            }
            BOOST_REQUIRE(r.host.run_until(
                [&](const Host &h) { return !h.ledger(r.node).anomalies.empty(); }, entered + limit + 1000000));
            BOOST_CHECK_GE(r.host.now(), entered + limit);
            BOOST_CHECK(r.host.ledger(r.node).anomalies.back().kind == Anomaly::final_in_wait_abandoned);
            const auto stats = r.st();
            BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
            BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
        }
    }
}

BOOST_AUTO_TEST_CASE(T31_awaiting_limit_for_final_and_nonfinal_records) {
    // Mutation: an awaiting record with no limit holds its reservation, and a FINAL-in one its veto,
    // forever when a TxAdmitted was lost to overflow.
    for (const bool final_in : {false, true}) {
        for (const bool few_peers : {false, true}) {
            BOOST_TEST_CONTEXT("final in " << final_in << ", D below 37 " << few_peers) {
                constexpr Time limit = 1000000;
                Rig r(0x7433310010ULL + 2 * final_in + few_peers, MIN_PEERS, 64, [](Config &c) { c.awaiting_admission_limit = limit; });
                const auto x = make_body(0x8309);
                const auto fetch = final_in ? final_in_pending(r, x) : r.disclose(r.peer(0), x);
                r.admitted(fetch, x);
                const auto entered = r.host.now();
                BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::awaiting_admission);
                if (few_peers) {
                    r.host.disconnect_peer(r.node, r.peer(1));
                    r.host.disconnect_peer(r.node, r.peer(2));
                }
                BOOST_REQUIRE(find_record(r.st(), fetch.short_id) != nullptr);
                const auto expired_before = r.st().counters.awaiting_admission_expired;
                BOOST_REQUIRE(r.host.run_until(
                    [&](const Host &h) { return find_record(h.stats(r.node), fetch.short_id) == nullptr; }, entered + limit + 1000000));
                BOOST_CHECK_GE(r.host.now(), entered + limit);
                const auto stats = r.st();
                BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
                BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), final_in ? 1U : 0U);
                BOOST_CHECK_EQUAL(stats.counters.awaiting_admission_expired, expired_before + (final_in ? 0U : 1U));
                // A later admission is ordinary, and a later outcome finds an unknown token.
                r.host.admit(r.node, x);
                BOOST_CHECK(has_class(r.st(), x, BodyClass::open));
                const auto stale = r.st().counters.stale_body_outcomes;
                r.admitted(fetch, x);
                BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, stale + 1);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(T31_final_in_pending_vetoes_freeze_until_it_exits) {
    // Mutation: omitting the veto freezes a batch with a decided body missing; holding it after the
    // exit stops the node freezing at all.
    // §7.5 (v5.37): a refusal makes a refused ID, which holds no veto, and its key is in W while it is IN, so the
    // batch freezes it as an absent member (§5.5), which v5.39 puts in the batch by key with incarnation 0 and no
    // handle. Abandonment is the wait limit after a lost fetch.
    enum class Exit { admission, consensus_invalid, abandonment, refusal };
    for (const auto way : {Exit::admission, Exit::consensus_invalid, Exit::abandonment, Exit::refusal}) {
        BOOST_TEST_CONTEXT("exit " << static_cast<int>(way)) {
            constexpr Time limit = 1000000;
            Rig r(0x7433310020ULL + static_cast<std::uint64_t>(way), MIN_PEERS, 64, [](Config &c) { c.final_in_wait_limit = limit; });
            const auto x = make_body(0x830a);
            auto fetch = final_in_pending(r, x);
            // More root successes than a K=37 run needs, with no freeze.
            for (unsigned round = 0; round < 32; ++round) r.round_matching();
            BOOST_CHECK(r.host.ledger(r.node).frozen.empty());
            BOOST_CHECK_GE(r.st().root_run_length, 24U);
            if (way == Exit::admission) {
                r.host.admit(r.node, x);
                BOOST_CHECK(has_class(r.st(), x, BodyClass::active));
            } else if (way == Exit::consensus_invalid) {
                r.invalid(fetch, x);
                BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_consensus_invalid), 1U);
            } else if (way == Exit::abandonment) {
                exhaust_donors_with_not_found(r, fetch);
                BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::final_in_waiting);
                const auto entered = r.host.now();
                for (unsigned round = 0; round < 4; ++round) r.round_matching();
                BOOST_CHECK(r.host.ledger(r.node).frozen.empty());
                BOOST_REQUIRE(r.host.run_until(
                    [&](const Host &h) { return !h.ledger(r.node).anomalies.empty(); }, entered + limit + 1000000));
                BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), 1U);
            } else {
                r.refused(fetch, x);
                BOOST_CHECK(v537::has_refused_record(r.st(), fetch.short_id));
                BOOST_CHECK_EQUAL(anomalies_of(r.host, r.node, Anomaly::final_in_wait_abandoned), 0U);
            }
            r.drive_freeze();
            const auto &frozen = r.host.ledger(r.node).frozen;
            BOOST_REQUIRE_EQUAL(frozen.size(), 1U);
            const bool holds_x = std::any_of(frozen.front().batch.begin(), frozen.front().batch.end(),
                                             [&](const auto &entry) { return entry.key == key_of(x); });
            BOOST_CHECK_EQUAL(holds_x, way == Exit::admission || way == Exit::refusal);
            if (way == Exit::refusal) {
                const auto absent = v537::absent_member_count(r.st());
                BOOST_CHECK_MESSAGE(absent.has_value(), "§10: frozen absent members aren't reported");
                if (absent) BOOST_CHECK_EQUAL(*absent, 1U);
                // §5.5 (v5.39): x is its key from the refusal's body_txid, with incarnation 0, no handle, and in overlay_view.
                BOOST_CHECK_MESSAGE(v539::outcome_has_txid, "§7.3 (v5.39): BodyOutcome::body_txid isn't declared");
                for (const auto &entry : frozen.front().batch) {
                    if (entry.key != key_of(x)) continue;
                    BOOST_CHECK(!entry.tx);
                    BOOST_CHECK_EQUAL(entry.incarnation, 0U);
                }
                BOOST_CHECK(view_contains(frozen.front().overlay_view, key_of(x)));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
