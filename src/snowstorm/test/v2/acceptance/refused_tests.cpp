// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.37 §7.3, "A refused ID follows the majority": a `refused`/matched outcome on a live current-epoch record
// keeps the ID, with its hash, donors and item, as a refused ID in N, inside A and Ref, and it votes. With effective
// preference IN its key is in W, it never vetoes a freeze, and in E_k it freezes as a frozen absent member (§5.5),
// which a later TxAdmitted makes a tracked frozen body (§5.2). FINAL-out, a freeze that leaves it out and every
// performed cut end it, and a dormant or idle record still ends on a refusal. Every expectation is by hand from those
// sections. The harness audit holds every POLL to an independent encoding of A and of the working root, frozen absent
// members included. These are T39 cases, since T39 holds §7.3's other refusals.
#include "../harness/stats_v537.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <random>
#include <set>

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
constexpr std::uint32_t K37 = 37;
constexpr Time WAIT = 30000000;
BodyRule refusal(const TxHandle &x, RefusalReason reason, Time delay = 100) {
    BodyRule rule;
    rule.status = BodyStatus::refused;
    rule.refusal = reason;
    rule.body_tx_hash = x->tx_hash();
    rule.deliver_admission = false;
    rule.result_delay = delay;
    if (reason == RefusalReason::hold_budget) rule.hold_scope = HoldScope::donor;
    return rule;
}
const char *name_of(RefusalReason reason) {
    switch (reason) {
    case RefusalReason::policy: return "policy";
    case RefusalReason::resource: return "resource";
    case RefusalReason::context: return "context";
    case RefusalReason::hold_limit: return "hold_limit";
    case RefusalReason::frozen_conflict: return "frozen_conflict";
    case RefusalReason::hold_budget: return "hold_budget";
    }
    return "?";
}
/** A node holding `c` whose 38 peers all hold `c` and `x`, and whose host refuses x from every donor. */
struct Refuser {
    TxHandle c, x;
    Scripted s;
    Driver d;
    ShortId idc{}, idx{};
    Refuser(std::uint64_t seed, RefusalReason reason, Time delay = 100)
        : c(make_body(seed)), x(make_body(seed + 1)), s(seed, K37 + 1, 512, {c}, no_min_time, long_first_round()), d(s.host, s.node) {
        idc = s.host.id_of(s.node, c);
        idx = s.host.id_of(s.node, x);
        rule_all(s.host, s.node, s.peers, idx, refusal(x, reason, delay));
    }
    const RecordObservation *record() const { return find_record(s.host.stats(s.node), idx); }
    /** Every slot answers DIFF from {c, x}, so x is disclosed and gets a YES from every voter. */
    void peers_hold_both() {
        d.await();
        d.answer_diff(claimed({idc, idx}));
    }
    /** Until the refusal lands: the record is no longer in flight, or has ended. */
    void await_refusal() {
        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto *r = find_record(h.stats(s.node), idx);
                return r == nullptr || !r->fetch_id.has_value();
            },
            s.host.now() + WAIT));
    }
    void expect_refused() {
        const auto st = s.host.stats(s.node);
        const auto *r = find_record(st, idx);
        BOOST_REQUIRE_MESSAGE(r != nullptr, "§7.3: a refusal on a live record keeps it, `refused`");
        const auto refused = v537::is_refused(*r);
        BOOST_CHECK_MESSAGE(refused.has_value(), "§10: RecordState::refused isn't reported");
        if (refused) BOOST_CHECK(*refused);
        BOOST_CHECK(!r->fetch_id.has_value());
        BOOST_REQUIRE(r->expected_tx_hash.has_value());
        BOOST_CHECK(*r->expected_tx_hash == x->tx_hash());
        BOOST_CHECK(find_item(st, idx) != nullptr);
        BOOST_CHECK(holds(st.advertised_ids, idx));
        BOOST_CHECK(find_body(st, key_of(x)) == nullptr);
        if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(holds(*ids, idx));
    }
};
bool frozen_with(const Host &host, NodeId node, const TxKey &key) {
    for (const auto &f : host.ledger(node).frozen) {
        for (const auto &member : f.batch) {
            if (member.key == key) return true;
        }
    }
    return false;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §7.3: "every RefusalReason but frozen_conflict, so policy, resource and context as well as hold_limit and hold_budget"
// make a live record `refused`. Its ID "leaves P and enters N, so it is in A and Ref: it's advertised, encoded in cells
// and counted in set_size, and its item votes like an active body's, from where its state stands, which for an item
// that had no votes is stored OUT. With effective preference IN its key is in W and the working root." Then x freezes
// as a frozen absent member (§5.5 step 2), and "A later TxAdmitted of that key is §5.2's archived body".
// Mutation: v5.36, which ends the record on these refusals, fails the record. Leaving x out of A, set_size or the cells
// fails the POLL. Keeping a refused ID out of W fails the root, and a node that won't freeze a key with no body never
// freezes. Treating the later admission as a fresh open body fails the class.
BOOST_AUTO_TEST_CASE(T39_a_refused_id_is_advertised_votes_from_stored_out_and_freezes_absent) {
    for (const auto reason : {RefusalReason::policy, RefusalReason::resource, RefusalReason::context, RefusalReason::hold_budget}) {
        BOOST_TEST_CONTEXT("reason " << name_of(reason)) {
            Refuser r(0x39a000 + static_cast<std::uint64_t>(reason) * 16, reason);
            auto &s = r.s;
            // The first round discloses x, and the record's fetch is refused.
            r.d.await();
            r.d.answer_diff(claimed({r.idc}));
            r.peers_hold_both();
            r.await_refusal();
            r.expect_refused();
            BOOST_CHECK(find_item(s.host.stats(s.node), r.idx)->preference == Preference::out);
            // The next POLL advertises x: set_size 2, cells of {c, x}, and a root of {c} alone, since x is stored OUT.
            r.d.await();
            {
                const auto poll = r.d.polls().front().poll;
                BOOST_CHECK_EQUAL(poll.set_size, 2U);
                BOOST_CHECK(poll.root == oracle_root({key_of(r.c)}));
                const std::set<std::uint64_t> a{r.idc, r.idx};
                BOOST_CHECK(poll.cells == snowstorm_oracle::encode(a, 0, poll.cells.size()));
            }
            // Every voter YES on x: t_out moves it IN, and its key joins W and the root.
            r.d.answer_diff(claimed({r.idc, r.idx}));
            r.d.await();
            BOOST_CHECK(find_item(s.host.stats(s.node), r.idx)->preference == Preference::in);
            BOOST_CHECK(r.d.polls().front().poll.root == oracle_root({key_of(r.c), key_of(r.x)}));
            r.expect_refused();
            // MATCH on {c, x} until the freeze: x is in the batch with no body, and its record ends.
            for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
                r.d.answer_match({r.idc, r.idx});
                if (s.host.ledger(s.node).frozen.empty()) r.d.await();
            }
            BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
            const auto &batch = s.host.ledger(s.node).frozen.front().batch;
            BOOST_CHECK_EQUAL(batch.size(), 2U);
            BOOST_CHECK(frozen_with(s.host, s.node, key_of(r.x)));
            auto st = s.host.stats(s.node);
            BOOST_CHECK(find_record(st, r.idx) == nullptr);
            BOOST_CHECK(find_body(st, key_of(r.x)) == nullptr);
            if (const auto absent = v537::absent_member_count(st)) BOOST_CHECK_EQUAL(*absent, 1U);
            // The host fetches and admits it (§1.5 item 9): a tracked frozen body.
            s.host.admit(s.node, r.x);
            st = s.host.stats(s.node);
            const auto *tracked = find_body(st, key_of(r.x));
            BOOST_REQUIRE(tracked != nullptr);
            BOOST_CHECK(tracked->body_class == BodyClass::frozen);
            if (const auto absent = v537::absent_member_count(st)) BOOST_CHECK_EQUAL(*absent, 0U);
        }
    }
}

// §7.5: a refusal "makes it a refused ID instead, which needs no veto, since its key is in W while it is IN", and
// §7.3: "It isn't Pending, so it never vetoes a freeze". A FINAL-in item whose fetch is refused keeps FINAL-in, and the
// node freezes it absent at once.
// Mutation: v5.36's final_in_waiting holds the veto and the freeze never comes. Dropping FINAL-in at the refusal takes x
// out of W and freezes {c} alone.
BOOST_AUTO_TEST_CASE(T39_a_final_in_refusal_is_a_refused_id_and_vetoes_no_freeze) {
    for (const auto reason : {RefusalReason::policy, RefusalReason::hold_budget}) {
        BOOST_TEST_CONTEXT("reason " << name_of(reason)) {
            Refuser r(0x39b000 + static_cast<std::uint64_t>(reason) * 16, reason, 20000000);
            auto &s = r.s;
            r.d.await();
            r.d.answer_diff(claimed({r.idc}));
            for (unsigned round = 0; round < 8 && find_item(s.host.stats(s.node), r.idx) == nullptr; ++round) r.peers_hold_both();
            for (unsigned round = 0; round < 12 && find_item(s.host.stats(s.node), r.idx)->finality != Finality::final_in; ++round) {
                r.peers_hold_both();
            }
            auto st = s.host.stats(s.node);
            BOOST_REQUIRE(find_item(st, r.idx)->finality == Finality::final_in);
            BOOST_REQUIRE(find_record(st, r.idx) != nullptr && find_record(st, r.idx)->fetch_id.has_value());
            r.await_refusal();
            r.expect_refused();
            st = s.host.stats(s.node);
            BOOST_CHECK(find_item(st, r.idx)->finality == Finality::final_in);
            BOOST_CHECK(find_record(st, r.idx)->state != RecordState::final_in_waiting);
            for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
                r.d.await();
                r.d.answer_match({r.idc, r.idx});
            }
            BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
            BOOST_CHECK(frozen_with(s.host, s.node, key_of(r.x)));
            BOOST_CHECK(frozen_with(s.host, s.node, key_of(r.c)));
        }
    }
}

// §7.3, "End": "FINAL-out ends it and its record", "At a freeze, one in E_k becomes a frozen absent member and the rest
// end", and "Every performed cut ends it, with its record and item, at the return step (§5.4)", whose "marks and
// backoffs stay". A policy refusal's local mark stays, so a later disclosure doesn't fetch it again.
// Mutation: keeping the refused ID past FINAL-out, past a freeze without it or past a cut fails that arm. Clearing the
// mark at the cut refetches.
BOOST_AUTO_TEST_CASE(T39_a_refused_id_ends_at_final_out_at_a_freeze_without_it_and_at_a_cut) {
    for (const int arm : {0, 1, 2}) {
        BOOST_TEST_CONTEXT((arm == 0 ? "FINAL-out" : arm == 1 ? "freeze without it" : "performed cut")) {
            Refuser r(0x39c000 + static_cast<std::uint64_t>(arm) * 16, RefusalReason::policy);
            auto &s = r.s;
            r.d.await();
            r.d.answer_diff(claimed({r.idc}));
            r.peers_hold_both();
            r.await_refusal();
            r.expect_refused();
            if (arm == 0) {
                // Every voter NO on x, which stays OUT, until FINAL-out ends it.
                for (unsigned round = 0; round < 24 && find_record(s.host.stats(s.node), r.idx) != nullptr; ++round) {
                    r.d.await();
                    r.d.answer_diff(claimed({r.idc}));
                }
            } else if (arm == 1) {
                // MATCH on {c}: the freeze takes c alone, and x ends with it.
                for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
                    r.d.await();
                    r.d.answer_match({r.idc});
                }
                BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
                BOOST_CHECK(!frozen_with(s.host, s.node, key_of(r.x)));
            } else {
                const auto cuts = s.host.stats(s.node).counters.cuts_performed;
                s.host.cut_request(s.node);
                BOOST_REQUIRE_GT(s.host.stats(s.node).counters.cuts_performed, cuts);
            }
            const auto st = s.host.stats(s.node);
            BOOST_CHECK(find_record(st, r.idx) == nullptr);
            BOOST_CHECK(!holds(st.advertised_ids, r.idx));
            BOOST_CHECK(holds(st.local_rejected, r.idx));
            if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(!holds(*ids, r.idx));
            // A later disclosure doesn't fetch it again: the local mark stays.
            const auto fetched = fetches_of(s.host, s.node, r.idx);
            for (unsigned round = 0; round < 3; ++round) {
                r.d.await();
                r.d.answer_diff(claimed({r.idc, r.idx}));
            }
            BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, r.idx), fetched);
        }
    }
}

// §7.3, "Refetch": "A refused ID with no locally rejected mark is fetched again, with its expected hash, from its first
// known donor with no backoff for it, at the first round end after it has one. A donor-scope hold_budget can therefore
// go to another donor at once", and "a refusal returns the record to refused". "Admission": a matching TxAdmitted "is
// §7.4 row 1: the body becomes active with the item's state, the record is consumed and the ID leaves N."
// Mutation: no refetch, a refetch from the backed-off donor, or one without the expected hash fails the second fetch.
// Ending the record at the second refusal fails the state. Not consuming it at admission fails the body.
BOOST_AUTO_TEST_CASE(T39_a_refused_id_refetches_from_a_donor_with_no_backoff_and_admission_consumes_it) {
    Refuser r(0x39d000, RefusalReason::hold_budget);
    auto &s = r.s;
    r.d.await();
    r.d.answer_diff(claimed({r.idc}));
    r.peers_hold_both();
    r.await_refusal();
    r.expect_refused();
    const auto &fetches = s.host.ledger(s.node).fetches;
    const auto first = std::find_if(fetches.rbegin(), fetches.rend(), [&](const FetchBody &f) { return f.short_id == r.idx; });
    BOOST_REQUIRE(first != fetches.rend());
    const auto first_donor = first->peer;
    const auto before = fetches_of(s.host, s.node, r.idx);
    // The next round end refetches from another donor.
    r.peers_hold_both();
    r.d.await();
    BOOST_REQUIRE_GT(fetches_of(s.host, s.node, r.idx), before);
    const auto second = std::find_if(fetches.rbegin(), fetches.rend(), [&](const FetchBody &f) { return f.short_id == r.idx; });
    BOOST_CHECK(second->peer != first_donor);
    BOOST_CHECK(second->expected_tx_hash == r.x->tx_hash());
    r.await_refusal();
    r.expect_refused();
    // The host admits x itself: the record is consumed, and x is an active body with the item's state.
    const auto item = *find_item(s.host.stats(s.node), r.idx);
    s.host.admit(s.node, r.x);
    const auto st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, r.idx) == nullptr);
    const auto *body = find_body(st, key_of(r.x));
    BOOST_REQUIRE(body != nullptr);
    BOOST_CHECK(body->body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(find_item(st, r.idx)->count_in, item.count_in);
    BOOST_CHECK_EQUAL(find_item(st, r.idx)->count_out, item.count_out);
    if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(!holds(*ids, r.idx));
}

// v5.38 §7.3, "Refetch failure": a refused ID's refetch ending in not_found "applies the usual donor charge and
// unavailable mark but no probation", "tries the next usable donor at the next round end, and with none returns the
// record to refused; never final_in_waiting, item unchanged". After a donor-scope hold_budget from the first donor,
// every other donor answers not_found.
// Mutation: applying the general not_found row marks probation, or enters final_in_waiting once the item is FINAL-in.
// Retrying at once on the failure fails the per-round count. Resetting the item fails its counters, and dropping the ID from N
// takes it out of A.
BOOST_AUTO_TEST_CASE(T39_a_refused_ids_failed_refetch_returns_it_to_refused_with_no_probation) {
    Refuser r(0x39d100, RefusalReason::hold_budget);
    auto &s = r.s;
    r.d.await();
    r.d.answer_diff(claimed({r.idc}));
    r.peers_hold_both();
    r.await_refusal();
    r.expect_refused();
    const auto first_donor = s.host.ledger(s.node).fetches.back().peer;
    BodyRule missing;
    missing.status = BodyStatus::not_found;
    missing.binding = BodyBinding::unbound;
    missing.result_delay = 100;
    for (const auto peer : s.peers) {
        if (peer != first_donor) s.host.body_rule(s.node, peer, r.idx, missing);
    }
    const auto count_reports = [&] {
        const auto &reports = s.host.ledger(s.node).reports;
        return static_cast<std::size_t>(std::count_if(reports.begin(), reports.end(), [](const PeerMisbehaved &m) { return m.reason == Misbehavior::body_not_found; }));
    };
    std::set<PeerId> asked;
    std::size_t failures = 0;
    for (unsigned round = 0; round < s.peers.size() + 4; ++round) {
        const auto fetched = fetches_of(s.host, s.node, r.idx);
        r.peers_hold_both();
        const auto now = fetches_of(s.host, s.node, r.idx);
        BOOST_CHECK_LE(now, fetched + 1);
        if (now == fetched) continue;
        const auto peer = s.host.ledger(s.node).fetches.back().peer;
        BOOST_CHECK(peer != first_donor);
        BOOST_CHECK(asked.insert(peer).second);
        const auto item = *find_item(s.host.stats(s.node), r.idx);
        r.await_refusal();
        ++failures;
        // The failure retries nothing before the next round end.
        BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, r.idx), now);
        const auto st = s.host.stats(s.node);
        const auto *record = find_record(st, r.idx);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state != RecordState::final_in_waiting);
        BOOST_CHECK(v537::is_refused(*record).value_or(true));
        BOOST_CHECK(!holds(st.probation, r.idx));
        BOOST_CHECK(holds(st.advertised_ids, r.idx));
        if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(holds(*ids, r.idx));
        const auto *after = find_item(st, r.idx);
        BOOST_REQUIRE(after != nullptr);
        BOOST_CHECK_EQUAL(after->count_in, item.count_in);
        BOOST_CHECK_EQUAL(after->count_out, item.count_out);
        BOOST_CHECK_EQUAL(after->run_length, item.run_length);
        BOOST_CHECK(after->finality == item.finality);
    }
    // Every other donor was asked once, charged and marked; then no usable donor is left, and the record is refused.
    BOOST_CHECK_EQUAL(asked.size(), s.peers.size() - 1);
    BOOST_CHECK_EQUAL(count_reports(), failures);
    r.expect_refused();
    BOOST_CHECK(!holds(s.host.stats(s.node).probation, r.idx));
}

// §7.3: "A dormant record, or one created while idle, has no item, and ends on those rows as before v5.37, with the same
// marks and backoffs." A node with an empty W discloses nothing of its own, so its record for x is created idle.
// Mutation: making an idle record `refused` keeps it and puts x in A.
BOOST_AUTO_TEST_CASE(T39_an_idle_record_still_ends_on_a_refusal) {
    const auto x = make_body(0x39e001);
    Scripted s(0x39e001, K37 + 1, 512, {}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idx = s.host.id_of(s.node, x);
    rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy));
    BOOST_REQUIRE(s.host.stats(s.node).idle);
    bool recorded = false;
    for (unsigned round = 0; round < 6 && !recorded; ++round) {
        d.await();
        d.answer_diff(claimed({idx}));
        recorded = fetches_of(s.host, s.node, idx) != 0;
    }
    BOOST_REQUIRE(recorded);
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return find_record(h.stats(s.node), idx) == nullptr; }, s.host.now() + WAIT));
    const auto st = s.host.stats(s.node);
    BOOST_CHECK(!holds(st.advertised_ids, idx));
    BOOST_CHECK(find_item(st, idx) == nullptr);
    BOOST_CHECK(holds(st.local_rejected, idx));
}

// §7.3, "Bounds": "The core counts a refused ID as a tracked body toward M", "A refusal that would take that count past
// M ends the record instead, as before v5.37", "A TxAdmitted that would take it past M is an admission beyond M (§1.5
// item 4): not tracked, capacity set and counted", and "Admitting a refused ID's or an absent member's own body
// replaces its count and never exceeds M." At M=2 the node tracks c, and x is refused: the count is 2.
// Mutation: not counting x admits y. Counting it twice refuses x's own body. Keeping z `refused` past M fails z's arm.
BOOST_AUTO_TEST_CASE(T39_refused_ids_count_toward_m_and_an_admission_past_it_is_capacity) {
    const auto c = make_body(0x39f001), x = make_body(0x39f002), y = make_body(0x39f003), z = make_body(0x39f004);
    Scripted s(0x39f001, K37 + 1, 2, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x), idz = s.host.id_of(s.node, z);
    rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::resource));
    rule_all(s.host, s.node, s.peers, idz, refusal(z, RefusalReason::resource));
    d.await();
    d.answer_diff(claimed({idc}));
    d.await();
    d.answer_diff(claimed({idc, idx}));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
        const auto *r = find_record(h.stats(s.node), idx);
        return r == nullptr || !r->fetch_id.has_value();
    }, s.host.now() + WAIT));
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE(find_record(st, idx) != nullptr);
    BOOST_CHECK(v537::is_refused(*find_record(st, idx)).value_or(false));
    // y would make three: capacity, untracked, counted.
    const auto over = st.counters.over_capacity_admissions;
    s.host.admit(s.node, y);
    BOOST_CHECK(s.host.last_error(s.node) == ApiError::capacity);
    st = s.host.stats(s.node);
    BOOST_CHECK(find_body(st, key_of(y)) == nullptr);
    BOOST_CHECK_EQUAL(st.counters.over_capacity_admissions, over + 1);
    // z's refusal would make three as well: its record ends, as before v5.37.
    d.await();
    d.answer_diff(claimed({idc, idx, idz}));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return fetches_of(h, s.node, idz) != 0 && find_record(h.stats(s.node), idz) == nullptr; },
                                   s.host.now() + WAIT));
    st = s.host.stats(s.node);
    BOOST_CHECK(!holds(st.advertised_ids, idz));
    BOOST_CHECK_EQUAL(st.counters.over_capacity_admissions, over + 1); // v5.38: no counter for the refusal past M.
    BOOST_CHECK(holds(st.advertised_ids, idx));
    // x's own body replaces its count.
    s.host.admit(s.node, x);
    BOOST_CHECK(s.host.last_error(s.node) == ApiError::ok);
    st = s.host.stats(s.node);
    BOOST_REQUIRE(find_body(st, key_of(x)) != nullptr);
    BOOST_CHECK(find_record(st, idx) == nullptr);
    BOOST_CHECK_EQUAL(st.counters.over_capacity_admissions, over + 1);
}

// §13 (v5.37): "Resolved by the owner's decision in v5.37: refused bodies stalled unrelated traffic in an honest network",
// in the model's `vr` shape: a valid body refused independently by a share of honest nodes, with unrelated traffic. A
// refuser now follows the majority (§7.3), so every node freezes the body, and each refuser holds it as a frozen absent
// member until its host fetches it (§§5.5, 1.5 item 9). Here 12 of 38 nodes refuse x by policy, x is held by the other
// 26, and 40 unrelated bodies are held by one node each. Every node must freeze all 49 keys on one prefix.
// Mutation: v5.36, where a refuser's root never covers x, leaves the refusers' roots apart and nothing freezes there,
// so the wait runs out.
BOOST_AUTO_TEST_CASE(T7_a_body_a_third_of_the_mesh_refuses_freezes_everywhere_and_refusers_hold_it_absent) {
    constexpr std::size_t refusers = 12, delta = 40;
    for (std::uint64_t trial = 0; trial < 3; ++trial) {
        BOOST_TEST_CONTEXT("trial " << trial) {
            const auto seed = 0x7a37000ULL + trial;
            std::mt19937_64 bodies(seed);
            std::vector<TxHandle> commons;
            for (unsigned i = 0; i < 8; ++i) commons.push_back(make_body(bodies()));
            const auto x = make_body(bodies());
            std::vector<std::vector<TxHandle>> held(MIN_NODES, commons);
            for (std::size_t n = refusers; n < MIN_NODES; ++n) held[n].push_back(x);
            for (std::size_t i = 0; i < delta; ++i) held[(i * 7 + trial) % MIN_NODES].push_back(make_body(bodies()));
            HostOptions options = light();
            options.observation_mode = ObservationMode::simulation_observation;
            recovery::Held mesh(seed, held, 2048, options);
            auto &host = mesh.host;
            for (NodeId n = 0; n < refusers; ++n) {
                for (NodeId peer = 0; peer < MIN_NODES; ++peer) {
                    if (peer != n) host.body_rule(n, mesh.peer_at(n, peer), host.id_of(n, x), refusal(x, RefusalReason::policy));
                }
            }
            const auto total = commons.size() + 1 + delta;
            const auto done = [&](const Host &h) {
                for (NodeId n = 0; n < MIN_NODES; ++n) {
                    std::size_t batched = 0;
                    for (const auto &batch : h.ledger(n).frozen) batched += batch.batch.size();
                    if (batched != total) return false;
                }
                const auto first = h.stats(0).prefix_root;
                for (NodeId n = 1; n < MIN_NODES; ++n) {
                    if (h.stats(n).prefix_root != first) return false;
                }
                return true;
            };
            BOOST_REQUIRE(host.run_until(done, 300000000, 50000000));
            for (NodeId n = 0; n < MIN_NODES; ++n) {
                BOOST_TEST_CONTEXT("node " << n) {
                    BOOST_CHECK(frozen_with(host, n, key_of(x)));
                    const auto *body = find_body(host.stats(n), key_of(x));
                    if (n < refusers) BOOST_CHECK(body == nullptr);
                    else BOOST_CHECK(body != nullptr && body->body_class == BodyClass::frozen);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
