// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.1 §§1.5 and 7.3 as the core sees them (T39, and the new rows of T10 and T31). The core
// can't tell where a body lives, so `held` behaves as `admitted`. The host's own limits, the daemon's
// journal and §1.5 item 12's drop job need a real mempool, so those parts live with the daemon boundary.
// What a hold_limit mark does afterwards is in contested_tests.cpp.
#include "fixture_v2.h"
#include "round_driver.h"
#include "../harness/stats_v537.h"
#include "vote_script.h"
#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
constexpr std::uint32_t K37 = 37;
struct Pair {
    TxHandle c, a, x;
    Scripted s;
    Driver d;
    ShortId idc{}, ida{}, idx{};
    PeerClaim all;
    explicit Pair(std::uint64_t seed)
        : c(make_body(seed)), a(make_body(seed + 1)), x(make_conflict(seed + 2, a)), s(seed, K37 + 1, 512, {c, a}, no_min_time, long_first_round()), d(s.host, s.node) {
        idc = s.host.id_of(s.node, c);
        ida = s.host.id_of(s.node, a);
        idx = s.host.id_of(s.node, x);
        all = claimed({idc, ida, idx});
    }
    void rule(const BodyRule &body_rule) { rule_all(s.host, s.node, s.peers, idx, body_rule); }
    void disclose() {
        d.await();
        d.answer_diff(all);
    }
    /** One donor's disclosure of every ID, as an inbound poll: the poller is the donor (§6.4 step 7). */
    void disclose_from(PeerId peer) {
        s.host.run_for(300000); // Refills the peer's responder budget, so the poll isn't refused for it (§12).
        const auto st = s.host.stats(s.node);
        oracle_wire::Poll poll;
        poll.header = {st.tip_context, st.epoch, st.prefix_root, next_poll_id++};
        poll.nonce.fill(0x39);
        poll.nonce[0] = static_cast<std::uint8_t>(next_poll_id); // A fresh nonce per poll.
        poll.nonce[1] = static_cast<std::uint8_t>(next_poll_id >> 8);
        poll.root = other_root(st.working_root);
        const std::set<std::uint64_t> ids{idc, ida, idx};
        poll.set_size = ids.size();
        poll.mode = 0;
        poll.n = 16;
        poll.cells = snowstorm_oracle::encode(ids, 0, poll.n);
        s.host.inject(s.node, peer, oracle_wire::encode(oracle_wire::Message{poll}));
    }
    /** §7.3 (v5.37): a refused ID refetches "at the first round end after it has one", so a count after a disclosure
     * waits for one: the open round's slots abstain and it ends. */
    void end_a_round() {
        d.await();
        d.abstain_all();
    }
    /** The donor the latest FetchBody for x went to. */
    PeerId last_donor() const {
        const auto &fetches = s.host.ledger(s.node).fetches;
        for (auto it = fetches.rbegin(); it != fetches.rend(); ++it) {
            if (it->short_id == idx) return it->peer;
        }
        throw std::runtime_error("no fetch for x");
    }
    std::uint64_t next_poll_id = 39000001;
};
BodyRule refusal(const TxHandle &x, RefusalReason reason, Time delay = 100) {
    BodyRule rule;
    rule.status = BodyStatus::refused;
    rule.refusal = reason;
    rule.body_tx_hash = x->tx_hash();
    rule.deliver_admission = false;
    rule.result_delay = delay;
    // §7.3 v5.13: hold_budget always carries a scope. donor is the per-donor count or bucket, the host's common case.
    if (reason == RefusalReason::hold_budget) rule.hold_scope = HoldScope::donor;
    return rule;
}
/** §7.3 (v5.37): a hold refusal of a live record makes it `refused`, which keeps the record. */
bool refused_now(const Host &h, NodeId node, ShortId id) { return v537::has_refused_record(h.stats(node), id); }
std::size_t fetches_from(const Host &host, NodeId node, ShortId id, PeerId peer) {
    const auto &all = host.ledger(node).fetches;
    return static_cast<std::size_t>(std::count_if(all.begin(), all.end(), [&](const auto &f) { return f.short_id == id && f.peer == peer; }));
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: treating held as anything but admitted fails the record's state, or leaves the body
// untracked. Admitting twice fails the body count. The second order delivers the admission first, and
// a node requiring the outcome first fails it.
BOOST_AUTO_TEST_CASE(T39_held_in_both_arrival_orders_without_double_admission) {
    for (const bool admission_first : {false, true}) {
        BOOST_TEST_CONTEXT("admission first " << admission_first) {
            Pair p(39000 + admission_first);
            BodyRule rule;
            rule.status = BodyStatus::held;
            rule.body = p.x;
            rule.admission_first = admission_first;
            rule.admission_delay = 200;
            rule.result_delay = 100;
            p.rule(rule);
            p.disclose();
            BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return find_body(h.stats(p.s.node), key_of(p.x)) != nullptr; }, p.s.host.now() + 30000000));
            const auto after = p.s.host.stats(p.s.node);
            BOOST_CHECK(observed(after, p.x).body_class == BodyClass::active);
            BOOST_CHECK(find_record(after, p.idx) == nullptr);
            BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
            BOOST_CHECK_EQUAL(std::count_if(after.bodies.begin(), after.bodies.end(), [&](const auto &b) { return b.key == key_of(p.x); }), 1);
            // Both sides are tracked in W's conflict set, and exactly one is kept.
            BOOST_CHECK(observed(after, p.a).effective_in != observed(after, p.x).effective_in);
            BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
        }
    }
}

// Mutation: an outcome on a dead token that touches state fails the sets; one that sets
// host_contract_error fails the error list.
BOOST_AUTO_TEST_CASE(T39_held_outcome_on_a_dead_token_is_ignored) {
    Pair p(39100);
    BodyRule rule;
    rule.status = BodyStatus::held;
    rule.body = p.x;
    rule.result_delay = 5000000;
    rule.deliver_admission = false;
    p.rule(rule);
    p.disclose();
    BOOST_REQUIRE(find_record(p.s.host.stats(p.s.node), p.idx) != nullptr);
    p.s.host.change_tip(p.s.node, tip_with({p.c, p.a}, 1));
    BOOST_CHECK(find_record(p.s.host.stats(p.s.node), p.idx) == nullptr);
    p.s.host.mutable_ledger(p.s.node).errors.clear();
    p.s.host.run_for(6000000);
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(find_body(after, key_of(p.x)) == nullptr);
    BOOST_CHECK(find_record(after, p.idx) == nullptr);
    // An ignored stale token may report stale_event. It is never a contract error.
    for (const auto error : p.s.host.ledger(p.s.node).errors) BOOST_CHECK(error != ApiError::host_contract_error);
}

// Mutation: a fetch for an ID in hold backoff fails the fetch count while it holds. Punishing the donor
// fails the reports and marks. Not clearing on the event, or clearing only on a tip, fails the refetch.
// §7.3 (v5.37): the record becomes `refused` and stays, and the refetch after the event is the refused ID's own,
// at the next round end.
BOOST_AUTO_TEST_CASE(T39_hold_backoff_stops_refetch_and_clears_on_hold_space_available) {
    Pair p(39200);
    auto refused = refusal(p.x, RefusalReason::hold_limit);
    refused.conflict_outpoints = {p.a->spent_inputs()[0]};
    p.rule(refused);
    p.disclose();
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
    BOOST_CHECK_GE(after.counters.hold_backoffs, 1U);
    BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
    for (unsigned round = 0; round < 3; ++round) {
        p.disclose();
        BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
        BOOST_CHECK(refused_now(p.s.host, p.s.node, p.idx));
    }
    BodyRule held;
    held.status = BodyStatus::held;
    held.body = p.x;
    p.rule(held);
    p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
    p.disclose();
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 2U);
}

// Mutation: a mark on hold_budget takes a out of W, which fails its flag: a transient limit mustn't
// remove a pair for the tip. Not entering backoff fails the fetch count, and a missing counter fails it.
// §7.3 (v5.37): the refused ID's refetch goes to the next donor at the next round end, and never to the refusing
// one until the event, which sends the next refetch to the first donor again.
BOOST_AUTO_TEST_CASE(T39_hold_budget_sets_no_mark_enters_backoff_and_clears_on_space) {
    Pair p(39250);
    p.rule(refusal(p.x, RefusalReason::hold_budget));
    p.disclose();
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
    const auto first = p.last_donor();
    auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(p.s.host.last_error(p.s.node) != ApiError::host_contract_error);
    BOOST_CHECK(observed(after, p.a).effective_in);
    BOOST_CHECK_EQUAL(after.counters.hold_budget_refusals, 1U);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
    for (const auto &peer : after.peers) BOOST_CHECK_EQUAL(peer.fault_marks_charged + peer.refusal_marks_charged, 0U);
    // v5.12: the backoff is on (donor, ID), so it's the refusing donor that doesn't fetch, and the next round end
    // refetches from another.
    p.disclose();
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 2U);
    BOOST_CHECK(p.last_donor() != first);
    BOOST_CHECK_EQUAL(fetches_from(p.s.host, p.s.node, p.idx, first), 1U);
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
    BodyRule held;
    held.status = BodyStatus::held;
    held.body = p.x;
    p.rule(held);
    p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
    const auto before_round = fetches_of(p.s.host, p.s.node, p.idx);
    p.disclose();
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), before_round + 1);
    BOOST_CHECK(p.last_donor() == first);
}

// §1.5 item 11, §7.3: a lone spender's hold_budget has no mark, bit or clock, and the refusing donor doesn't refetch until
// HoldSpaceAvailable (v5.12: other donors are the per-donor case below). Mutation: a mark or a bit shows in the flags. A clock started at the refusal fires at the first round end after
// the conflict arrives, since rounds past the bound have gone by, and a clock started when two are tracked hasn't.
BOOST_AUTO_TEST_CASE(T39_hold_budget_for_a_lone_spender_has_no_mark_bit_or_clock_and_waits_for_space_from_its_donor) {
    const auto c = make_body(39290), x = make_body(39291), y = make_conflict(39292, x);
    Scripted s(39290, K37 + 1, 512, {c}, [](Config &config) {
        no_min_time(config);
        config.contested_bound = 3;
    }, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::hold_budget));
    const auto all = claimed({idc, idx});
    d.await();
    d.answer_diff(all);
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return refused_now(h, s.node, idx); }, s.host.now() + 30000000));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), 1U);
    const auto refusing = s.host.ledger(s.node).fetches.back().peer;
    // §7.3 (v5.37): the refused ID refetches from each other donor in turn at round ends, each refused for its own
    // (donor, ID), and the refusing donor isn't asked again until the event.
    std::uint64_t poll_id = 39290001;
    for (unsigned i = 0; i < 5; ++i) { // The refusing donor names it again, past the bound's rounds.
        d.await();
        d.abstain_all();
        const auto st = s.host.stats(s.node);
        oracle_wire::Poll poll;
        poll.header = {st.tip_context, st.epoch, st.prefix_root, poll_id++};
        poll.nonce.fill(0x29);
        poll.root = other_root(st.working_root);
        const std::set<std::uint64_t> ids{idc, idx};
        poll.set_size = ids.size();
        poll.mode = 0;
        poll.n = 16;
        poll.cells = snowstorm_oracle::encode(ids, 0, poll.n);
        s.host.inject(s.node, refusing, oracle_wire::encode(oracle_wire::Message{poll}));
    }
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, idx, refusing), 1U);
    for (const auto peer : s.peers) BOOST_CHECK_LE(fetches_from(s.host, s.node, idx, peer), 1U);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return refused_now(h, s.node, idx); }, s.host.now() + 30000000));
    BodyRule held;
    held.status = BodyStatus::held;
    held.body = x;
    rule_all(s.host, s.node, s.peers, idx, held);
    s.host.apply(s.node, Event{HoldSpaceAvailable{}});
    const auto before_round = fetches_of(s.host, s.node, idx);
    d.await();
    d.answer_diff(all);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), before_round + 1);
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return find_body(h.stats(s.node), key_of(x)) != nullptr; }, s.host.now() + 30000000));
    s.host.admit(s.node, y);
    d.await();
    d.abstain_all();
    after = s.host.stats(s.node);
    BOOST_CHECK(observed(after, x).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(after.counters.contested_sets, 0U);
}

// v5.13 §7.3: hold_budget's backoff follows hold_scope. With donor, after P's refusal the refused ID's refetch goes to Q, a
// donor with no backoff, at the next round end (v5.37), and P waits for HoldSpaceAvailable. With node, no donor fetches until
// then. Q registers while x is Pending, through a REPLY_DIFF whose `missing` names x (§7.1 row 1): an inbound poll can't, since
// x is in Ref and cancels in its peel (§6.6), and after the refusal x is in A as well.
// Mutation: one backoff for both scopes fails one arm. No backoff at all fails P's count, and one the event doesn't clear
// fails the count after it.
BOOST_AUTO_TEST_CASE(T39_hold_budget_backs_off_by_hold_scope) {
    for (const auto scope : {HoldScope::donor, HoldScope::node}) {
        BOOST_TEST_CONTEXT((scope == HoldScope::donor ? "donor" : "node")) {
            Pair p(39300 + static_cast<std::uint64_t>(scope));
            auto rule = refusal(p.x, RefusalReason::hold_budget, 2000000);
            rule.hold_scope = scope;
            p.rule(rule);
            const auto peer_p = p.s.peers[0];
            p.disclose_from(peer_p);
            BOOST_REQUIRE_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
            BOOST_REQUIRE(p.last_donor() == peer_p);
            // While P's fetch is out, one sampled peer Q answers DIFF naming x in `missing`; the other slots abstain.
            p.d.await();
            const auto polls = p.d.polls();
            const auto q = std::find_if(polls.begin(), polls.end(), [&](const PollRecord &r) { return r.peer != peer_p; });
            BOOST_REQUIRE(q != polls.end());
            const auto peer_q = q->peer;
            auto claim = p.all;
            claim.root = other_root(q->poll.root);
            for (const auto &poll : polls) {
                if (poll.peer == peer_q) p.d.send(poll, diff_reply(poll, claim));
                else p.d.send(poll, abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED));
            }
            BOOST_REQUIRE_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
            BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
            BOOST_CHECK(p.s.host.last_error(p.s.node) != ApiError::host_contract_error);
            p.end_a_round();
            const std::size_t after_q = scope == HoldScope::donor ? 2 : 1;
            BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), after_q);
            if (scope == HoldScope::donor) {
                BOOST_CHECK(p.last_donor() == peer_q);
                BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
                p.end_a_round();
                BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), after_q);
            }
            p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
            p.end_a_round();
            BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), after_q + 1);
            BOOST_CHECK(p.last_donor() == peer_p);
        }
    }
}

// v5.13 §7.3: hold_scope is required with hold_budget and illegal otherwise, and is checked as conflict_outpoints is: a host
// contract error before anything changes. Mutation: dropping either check accepts that row, and fails its last_error.
BOOST_AUTO_TEST_CASE(T39_hold_scope_is_checked_before_anything_changes) {
    const auto a_input = [](const Pair &p) { return p.a->spent_inputs()[0]; };
    struct Row {
        const char *name;
        std::function<void(Pair &, BodyRule &)> make;
    };
    const std::vector<Row> rows{
        {"hold_budget without a scope", [](Pair &, BodyRule &rule) { rule.refusal = RefusalReason::hold_budget; rule.hold_scope.reset(); }},
        {"hold_limit with a scope", [&](Pair &p, BodyRule &rule) {
             rule.refusal = RefusalReason::hold_limit;
             rule.conflict_outpoints = {a_input(p)};
             rule.hold_scope = HoldScope::node;
         }},
        {"frozen_conflict with a scope", [](Pair &, BodyRule &rule) { rule.refusal = RefusalReason::frozen_conflict; rule.hold_scope = HoldScope::donor; }},
        {"policy with a scope", [](Pair &, BodyRule &rule) { rule.refusal = RefusalReason::policy; rule.hold_scope = HoldScope::node; }},
        {"held with a scope", [](Pair &p, BodyRule &rule) { rule.status = BodyStatus::held; rule.body = p.x; rule.hold_scope = HoldScope::donor; }},
        {"invalid with a scope", [](Pair &, BodyRule &rule) { rule.status = BodyStatus::invalid; rule.hold_scope = HoldScope::donor; }},
    };
    std::uint64_t seed = 39700;
    for (const auto &row : rows) {
        BOOST_TEST_CONTEXT(row.name) {
            Pair p(seed += 10);
            auto rule = refusal(p.x, RefusalReason::resource, 5000);
            row.make(p, rule);
            rule.deliver_admission = false;
            p.rule(rule);
            p.disclose();
            ApiError seen = ApiError::ok;
            BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) {
                seen = h.last_error(p.s.node);
                return seen == ApiError::host_contract_error || h.now() > p.s.host.now() + 20000;
            }, p.s.host.now() + 30000));
            BOOST_CHECK(seen == ApiError::host_contract_error);
            const auto after = p.s.host.stats(p.s.node);
            BOOST_CHECK_EQUAL(after.counters.hold_backoffs, 0U);
            BOOST_CHECK(observed(after, p.a).effective_in);
            BOOST_CHECK(after.rejected.empty());
            BOOST_CHECK(after.local_rejected.empty());
            BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
        }
    }
}

// v5.12 §7.3: hold_limit's backoff stays per ID, so after P's refusal no donor fetches until HoldSpaceAvailable. Mutation: a
// per-donor backoff for hold_limit fails Q's count.
BOOST_AUTO_TEST_CASE(T39_hold_limit_backs_off_every_donor) {
    Pair p(39310);
    auto refused = refusal(p.x, RefusalReason::hold_limit);
    refused.conflict_outpoints = {p.a->spent_inputs()[0]};
    p.rule(refused);
    const auto peer_p = p.s.peers[0], peer_q = p.s.peers[1];
    p.disclose_from(peer_p);
    BOOST_REQUIRE_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
    p.disclose_from(peer_q);
    p.disclose_from(peer_p);
    p.end_a_round(); // §7.3: the refetch would come at a round end, so the backoff is checked across one.
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 1U);
    p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
    p.disclose_from(peer_q);
    p.end_a_round();
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 2U);
}

// Mutation: a HoldSpaceAvailable that fetches on its own fails the count before the round. Backoff
// surviving the event, on either tip, fails the count after it. The event carries no tip context, so
// one arriving on a new tip with nothing in backoff is no error. §7.3 (v5.37): the refetch is the refused ID's, at
// the next round end, and on the new tip the refusal is node scope, so no other donor fetches before the event.
BOOST_AUTO_TEST_CASE(T39_hold_space_available_clears_backoff_then_a_disclosure_refetches_across_a_tip) {
    Pair p(39260);
    p.rule(refusal(p.x, RefusalReason::hold_budget));
    p.disclose();
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, p.idx); }, p.s.host.now() + 30000000));
    p.s.host.change_tip(p.s.node, tip_with({p.c, p.a}, 1));
    p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
    BOOST_CHECK(p.s.host.last_error(p.s.node) != ApiError::host_contract_error);
    const auto idc = p.s.host.id_of(p.s.node, p.c), ida = p.s.host.id_of(p.s.node, p.a), idx = p.s.host.id_of(p.s.node, p.x);
    const auto fetched = fetches_of(p.s.host, p.s.node, idx);
    auto node_scope = refusal(p.x, RefusalReason::hold_budget);
    node_scope.hold_scope = HoldScope::node;
    rule_all(p.s.host, p.s.node, p.s.peers, idx, node_scope);
    p.d.await();
    p.d.answer_diff(claimed({idc, ida, idx}));
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, idx), fetched + 1);
    BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) { return refused_now(h, p.s.node, idx); }, p.s.host.now() + 30000000));
    const auto refusing = p.last_donor();
    p.disclose_from(refusing);
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, idx), fetched + 1);
    p.s.host.apply(p.s.node, Event{HoldSpaceAvailable{}});
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, idx), fetched + 1);
    p.d.await();
    p.d.answer_diff(claimed({idc, ida, idx}));
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, idx), fetched + 2);
}

// Mutation: dropping any one format check accepts that row, and fails its last_error. A mutation on a
// rejected outcome fails the record, the backoff or the flag.
BOOST_AUTO_TEST_CASE(T39_conflict_outpoints_format_is_checked_before_anything_changes) {
    const auto list_of = [](std::uint64_t seed, std::size_t count) {
        std::vector<OutPointKey> list;
        for (std::size_t i = 0; i < count; ++i) list.push_back(make_body(seed + i)->spent_inputs()[0]);
        std::sort(list.begin(), list.end());
        return list;
    };
    const auto a_input = [](const Pair &p) { return p.a->spent_inputs()[0]; };
    struct Row {
        const char *name;
        std::function<void(Pair &, BodyRule &)> make;
    };
    const std::vector<Row> rows{
        {"hold_limit, empty", [](Pair &, BodyRule &rule) { rule.refusal = RefusalReason::hold_limit; rule.conflict_outpoints.clear(); }},
        {"hold_limit, unsorted", [&](Pair &p, BodyRule &rule) {
             rule.refusal = RefusalReason::hold_limit;
             rule.conflict_outpoints = list_of(p.a->spent_inputs()[0].index + 39500, 2);
             std::reverse(rule.conflict_outpoints.begin(), rule.conflict_outpoints.end());
         }},
        {"hold_limit, duplicate", [&](Pair &p, BodyRule &rule) { rule.refusal = RefusalReason::hold_limit; rule.conflict_outpoints = {a_input(p), a_input(p)}; }},
        {"hold_limit, oversized", [&](Pair &p, BodyRule &rule) {
             rule.refusal = RefusalReason::hold_limit;
             rule.conflict_outpoints = list_of(39600, p.s.host.stats(p.s.node).limits.max_inputs_per_body + 1);
         }},
        {"hold_budget with a list", [&](Pair &p, BodyRule &rule) {
             rule.refusal = RefusalReason::hold_budget;
             rule.hold_scope = HoldScope::donor;
             rule.conflict_outpoints = {a_input(p)};
         }},
        {"frozen_conflict with a list", [&](Pair &p, BodyRule &rule) { rule.refusal = RefusalReason::frozen_conflict; rule.conflict_outpoints = {a_input(p)}; }},
        {"policy with a list", [&](Pair &p, BodyRule &rule) { rule.refusal = RefusalReason::policy; rule.conflict_outpoints = {a_input(p)}; }},
        {"held with a list", [&](Pair &p, BodyRule &rule) { rule.status = BodyStatus::held; rule.body = p.x; rule.conflict_outpoints = {a_input(p)}; }},
        {"invalid with a list", [&](Pair &p, BodyRule &rule) { rule.status = BodyStatus::invalid; rule.conflict_outpoints = {a_input(p)}; }},
    };
    std::uint64_t seed = 39400;
    for (const auto &row : rows) {
        BOOST_TEST_CONTEXT(row.name) {
            Pair p(seed += 10);
            auto rule = refusal(p.x, RefusalReason::resource, 5000);
            row.make(p, rule);
            rule.deliver_admission = false;
            p.rule(rule);
            p.disclose();
            ApiError seen = ApiError::ok;
            BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) {
                seen = h.last_error(p.s.node);
                return seen == ApiError::host_contract_error || h.now() > p.s.host.now() + 20000;
            }, p.s.host.now() + 30000));
            BOOST_CHECK(seen == ApiError::host_contract_error);
            const auto after = p.s.host.stats(p.s.node);
            BOOST_CHECK_EQUAL(after.counters.hold_backoffs, 0U);
            BOOST_CHECK(observed(after, p.a).effective_in);
            BOOST_CHECK(after.rejected.empty());
            BOOST_CHECK(after.local_rejected.empty());
            BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
        }
    }
}

// Mutation: an event on any other path than FINAL-out, or one with a stale incarnation, fails a count.
BOOST_AUTO_TEST_CASE(T39_held_evictable_is_returned_on_final_out_only) {
    const auto c = make_body(39300), x = make_body(39301), y = make_body(39302);
    Scripted s(39300, K37 + 1, 512, {c, x, y}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x), idy = s.host.id_of(s.node, y);
    const auto incarnation = s.host.incarnation_of(s.node, key_of(x));
    BOOST_REQUIRE(incarnation.has_value());
    // Two NO rounds: stored OUT with a run, no FINAL, and nothing evictable. y goes to FINAL-in.
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        vote(d, K37, {{idc, K37}, {idy, K37}});
        BOOST_CHECK(s.host.ledger(s.node).evictable.empty());
    }
    BOOST_CHECK(find_item(s.host.stats(s.node), idx)->preference == Preference::out);
    d.await();
    vote(d, K37, {{idc, K37}, {idy, K37}});
    const auto after = s.host.stats(s.node);
    BOOST_REQUIRE(find_item(after, idx)->finality == Finality::final_out);
    BOOST_REQUIRE(find_item(after, idy)->finality == Finality::final_in);
    const auto &evictable = s.host.ledger(s.node).evictable;
    BOOST_REQUIRE_EQUAL(evictable.size(), 1U);
    BOOST_CHECK(evictable.front().key == key_of(x));
    BOOST_CHECK_EQUAL(evictable.front().incarnation, *incarnation);
}

namespace {
/** K37 rounds where every voter holds `in` and lacks the rest, until each of `out` is retired. */
void vote_out_until_retired(Scripted &s, Driver &d, const std::map<ShortId, std::uint32_t> &in, const std::vector<TxHandle> &out) {
    const auto all_retired = [&] {
        const auto st = s.host.stats(s.node);
        return std::all_of(out.begin(), out.end(), [&](const TxHandle &b) { return observed(st, b).body_class == BodyClass::retired; });
    };
    for (unsigned round = 0; round < 16 && !all_retired(); ++round) {
        d.await();
        vote(d, K37, in);
    }
    BOOST_REQUIRE(all_retired());
}
void await_performed_cut(Scripted &s, std::uint64_t cuts) {
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.cuts_performed > cuts; }, s.host.now() + 120000000));
}
std::size_t withdrawals_of(const Host &host, NodeId node, const TxKey &key) {
    const auto &w = host.ledger(node).withdrawn;
    return static_cast<std::size_t>(std::count_if(w.begin(), w.end(), [&](const auto &entry) { return entry.key == key; }));
}
} // namespace

// §5.4 Return step v5.32 (the owner's rule, Q1 corrected): a performed cut returns a retired body to U with its item state
// discarded, FINAL-out included, and selection takes it IN. x reaches FINAL-out while c holds W; removing c empties W, and
// the idle cut that follows selects x IN with zero counters.
// Mutation: a cut that keeps x retired, keeps its FINAL-out, or skips its ID at selection leaves x out.
BOOST_AUTO_TEST_CASE(T18_a_former_final_out_body_is_selected_in_at_the_next_performed_cut) {
    const auto c = make_body(39500), x = make_body(39501);
    Scripted s(39500, K37 + 1, 512, {c, x}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    vote_out_until_retired(s, d, {{idc, K37}}, {x});
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    d.end_round();
    s.host.remove(s.node, key_of(c));
    await_performed_cut(s, cuts);
    const auto st = s.host.stats(s.node);
    BOOST_CHECK(observed(st, x).body_class == BodyClass::active);
    BOOST_CHECK(observed(st, x).effective_in);
    const auto *item = find_item(st, idx);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->finality == Finality::none);
    BOOST_CHECK(item->preference == Preference::in);
    BOOST_CHECK_EQUAL(item->count_in + item->count_out, 0U);
}

// §5.4 Return step v5.32: every body named HeldEvictable whose item a cut discards gets HeldEvictableWithdrawn{key,
// incarnation}, in ascending key order. x1 and x2 reach FINAL-out and are named; the idle cut after c's removal returns
// both, and withdraws each once, at the cut, keys ascending.
// Mutation: no withdrawal at the return, one in another order, a stale incarnation, or a second one, fails a check.
BOOST_AUTO_TEST_CASE(T39_a_return_step_withdraws_every_named_body_in_key_order) {
    const auto c = make_body(39510), x1 = make_body(39511), x2 = make_body(39512);
    Scripted s(39510, K37 + 1, 512, {c, x1, x2}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    vote_out_until_retired(s, d, {{idc, K37}}, {x1, x2});
    const auto &ledger = s.host.ledger(s.node);
    std::set<TxKey> named;
    for (const auto &e : ledger.evictable) named.insert(e.key);
    BOOST_REQUIRE(named.contains(key_of(x1)) && named.contains(key_of(x2)));
    BOOST_REQUIRE(ledger.withdrawn.empty());
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    d.end_round();
    s.host.remove(s.node, key_of(c));
    await_performed_cut(s, cuts);
    const auto &withdrawn = s.host.ledger(s.node).withdrawn;
    BOOST_REQUIRE_EQUAL(withdrawn.size(), 2U);
    BOOST_CHECK(withdrawn[0].key < withdrawn[1].key);
    BOOST_CHECK(std::set<TxKey>({withdrawn[0].key, withdrawn[1].key}) == std::set<TxKey>({key_of(x1), key_of(x2)}));
    for (const auto &w : withdrawn) {
        BOOST_CHECK_EQUAL(w.incarnation, *s.host.incarnation_of(s.node, w.key));
        BOOST_CHECK_EQUAL(w.at, s.host.ledger(s.node).cut_at.back());
    }
    BOOST_CHECK(observed(s.host.stats(s.node), x1).body_class == BodyClass::active);
}

// §5.5 step 2 v5.32 (L7): at rollover a named body whose item the freeze discards is withdrawn, as the loser of a frozen
// rival is here, once; the later idle cut, which still returns nothing named, withdraws nothing more. l loses to b and is
// named at FINAL-out; matches on {c,b} freeze them, and l stays in U, conflicting with O.
// Mutation: no withdrawal at rollover, or a second one at the later cut, fails the count.
BOOST_AUTO_TEST_CASE(T39_a_rollover_withdraws_a_named_loser_once) {
    const auto c = make_body(39520), b = make_body(39521);
    const auto l = make_conflict(39522, b);
    Scripted s(39520, K37 + 1, 512, {c, b, l}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idb = s.host.id_of(s.node, b);
    vote_out_until_retired(s, d, {{idc, K37}, {idb, K37}}, {l});
    BOOST_REQUIRE(std::any_of(s.host.ledger(s.node).evictable.begin(), s.host.ledger(s.node).evictable.end(),
                              [&](const HeldEvictable &e) { return e.key == key_of(l); }));
    for (unsigned round = 0; round < 64 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        d.answer_match({idc, idb});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    BOOST_CHECK_EQUAL(withdrawals_of(s.host, s.node, key_of(l)), 1U);
    const auto &ledger = s.host.ledger(s.node);
    const auto it = std::find_if(ledger.withdrawn.begin(), ledger.withdrawn.end(), [&](const auto &w) { return w.key == key_of(l); });
    BOOST_REQUIRE(it != ledger.withdrawn.end());
    BOOST_CHECK_EQUAL(it->at, ledger.frozen_at.back());
    BOOST_CHECK(observed(s.host.stats(s.node), l).body_class == BodyClass::open);
    // A later cut finds l in U and unnamed: nothing more.
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    s.host.cut_request(s.node);
    BOOST_REQUIRE_GT(s.host.stats(s.node).counters.cuts_performed, cuts);
    BOOST_CHECK_EQUAL(withdrawals_of(s.host, s.node, key_of(l)), 1U);
}

// Mutation: a refusal mark or fault report for frozen_conflict fails the donor's checks. Not marking
// x locally rejected lets a later claim fetch.
BOOST_AUTO_TEST_CASE(T10_frozen_conflict_hold_limit_and_hold_budget_charge_no_donor) {
    for (const auto reason : {RefusalReason::frozen_conflict, RefusalReason::hold_limit, RefusalReason::hold_budget}) {
        BOOST_TEST_CONTEXT("reason " << static_cast<int>(reason)) {
            Pair p(39400 + static_cast<std::uint64_t>(reason));
            auto rule = refusal(p.x, reason);
            if (reason == RefusalReason::hold_limit) rule.conflict_outpoints = {p.a->spent_inputs()[0]};
            p.rule(rule);
            p.disclose();
            // §7.3 (v5.37): frozen_conflict ends the record, and the hold reasons make it `refused`.
            const bool ends = reason == RefusalReason::frozen_conflict;
            BOOST_REQUIRE(p.s.host.run_until([&](const Host &h) {
                return ends ? find_record(h.stats(p.s.node), p.idx) == nullptr : refused_now(h, p.s.node, p.idx);
            }, p.s.host.now() + 30000000));
            const auto after = p.s.host.stats(p.s.node);
            BOOST_CHECK(p.s.host.ledger(p.s.node).reports.empty());
            for (const auto &peer : after.peers) BOOST_CHECK_EQUAL(peer.fault_marks_charged + peer.refusal_marks_charged, 0U);
            if (reason == RefusalReason::frozen_conflict) BOOST_CHECK(holds(after.local_rejected, p.idx));
            BOOST_CHECK(after.rejected.empty());
        }
    }
}

// Mutation: ending a FINAL-in record on hold_limit, or entering final_in_waiting, fails the refused record. Keeping it
// on frozen_conflict, or not emitting its anomaly, fails the other arm. §7.5 (v5.37): a refusal makes a refused ID,
// which holds no veto, and §7.3 refetches it from a donor with no backoff: at once for hold_budget's donor scope,
// and for hold_limit only after HoldSpaceAvailable.
BOOST_AUTO_TEST_CASE(T31_final_in_record_on_a_hold_refusal_is_refused_and_on_frozen_conflict_ends) {
    for (const auto reason : {RefusalReason::hold_limit, RefusalReason::hold_budget, RefusalReason::frozen_conflict}) {
        BOOST_TEST_CONTEXT("reason " << static_cast<int>(reason)) {
            Pair p(31700 + static_cast<std::uint64_t>(reason) * 10);
            auto &s = p.s;
            const auto idx = p.idx;
            auto rule = refusal(p.x, reason, 20000000);
            if (reason == RefusalReason::hold_limit) rule.conflict_outpoints = {p.a->spent_inputs()[0]};
            p.rule(rule);
            for (unsigned round = 0; round < 4; ++round) p.disclose();
            auto after = s.host.stats(s.node);
            BOOST_REQUIRE(find_item(after, idx)->finality == Finality::final_in);
            BOOST_REQUIRE(find_record(after, idx)->state == RecordState::in_flight);
            BOOST_REQUIRE(s.host.run_until(
                [&](const Host &h) {
                    const auto stats = h.stats(s.node);
                    const auto *record = find_record(stats, idx);
                    return record == nullptr || record->state != RecordState::in_flight;
                },
                s.host.now() + 30000000));
            after = s.host.stats(s.node);
            BOOST_CHECK(s.host.ledger(s.node).reports.empty());
            if (reason != RefusalReason::frozen_conflict) {
                BOOST_REQUIRE(find_record(after, idx) != nullptr);
                BOOST_CHECK(v537::has_refused_record(after, idx));
                BOOST_CHECK(find_item(after, idx)->finality == Finality::final_in);
                BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::final_in_frozen_conflict), 0U);
                BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::final_in_wait_abandoned), 0U);
                const auto fetched = fetches_of(s.host, s.node, idx);
                const auto rounds_fetch = [&] {
                    for (unsigned round = 0; round < 4 && fetches_of(s.host, s.node, idx) == fetched; ++round) {
                        p.d.await();
                        p.d.answer_diff(p.all);
                    }
                    return fetches_of(s.host, s.node, idx) > fetched;
                };
                if (reason == RefusalReason::hold_limit) {
                    BOOST_CHECK(!rounds_fetch());
                    s.host.apply(s.node, Event{HoldSpaceAvailable{}});
                }
                BOOST_CHECK(rounds_fetch());
            } else {
                BOOST_CHECK(find_record(after, idx) == nullptr);
                BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::final_in_frozen_conflict), 1U);
                BOOST_CHECK(holds(after.local_rejected, idx));
            }
        }
    }
}

// Mutation: requiring both variants' parents fails the class. T38's cases pin row 2 for a contested
// body in both columns, and T39's backoff case pins row 4's new arm.
BOOST_AUTO_TEST_CASE(T19_row2_activates_an_open_rival_stored_out) {
    Pair p(19800);
    // Selected at the tip, so the rival arrives after the cut and waits in U until a peer names it.
    p.s.host.admit(p.s.node, p.x);
    BOOST_CHECK(observed(p.s.host.stats(p.s.node), p.x).body_class == BodyClass::open);
    p.disclose();
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK(observed(after, p.x).body_class == BodyClass::active);
    BOOST_CHECK(find_item(after, p.idx)->preference == Preference::out);
    BOOST_CHECK_EQUAL(fetches_of(p.s.host, p.s.node, p.idx), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
