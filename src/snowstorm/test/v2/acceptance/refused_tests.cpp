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
#include "../harness/v539.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <functional>
#include <random>
#include <set>

using snowstorm::PeerId;
using snowstorm::Root;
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
    Refuser(std::uint64_t seed, RefusalReason reason, Time delay = 100, const std::function<void(Config &)> &configure = no_min_time)
        : c(make_body(seed)), x(make_body(seed + 1)), s(seed, K37 + 1, 512, {c}, configure, long_first_round()), d(s.host, s.node) {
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
                const auto r_stats = h.stats(s.node);
                const auto *r = find_record(r_stats, idx);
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
void expect_counts(const Stats &stats, ShortId id, std::uint64_t in, std::uint64_t out, Preference preference) {
    const auto *item = find_item(stats, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, in);
    BOOST_CHECK_EQUAL(item->count_out, out);
    BOOST_CHECK(item->preference == preference);
}
bool frozen_with(const Host &host, NodeId node, const TxKey &key) {
    for (const auto &f : host.ledger(node).frozen) {
        for (const auto &member : f.batch) {
            if (member.key == key) return true;
        }
    }
    return false;
}
/** v5.39 §§3.1, 8.5: a node tracking c and v, whose 37 peers also hold x, a variant of v (one TxId, so v's inputs),
 * and whose host refuses x. The refusal carries x's TxId, so x is a refused ID with v's spent outpoints. */
struct VariantRefuser {
    TxHandle c, v, x;
    Scripted s;
    Driver d;
    ShortId idc{}, idv{}, idx{};
    VariantRefuser(std::uint64_t seed, RefusalReason reason, std::function<void(Config &)> configure = no_min_time, LinkOptions link = long_first_round())
        : c(make_body(seed)), v(make_body(seed + 1)), x(make_variant(seed + 2, v)), s(seed, K37 + 1, 512, {c, v}, std::move(configure), link),
          d(s.host, s.node) {
        idc = s.host.id_of(s.node, c);
        idv = s.host.id_of(s.node, v);
        idx = s.host.id_of(s.node, x);
        auto rule = refusal(x, reason);
        // §7.3: a hold_limit names the outpoints of the full H, here v's.
        if (reason == RefusalReason::hold_limit) rule.conflict_outpoints = {v->spent_inputs()[0]};
        rule_all(s.host, s.node, s.peers, idx, rule);
    }
    /** x's disclosure, then its refusal: x is refused, with its hash, and v is untouched. */
    void refuse() {
        v539::require_body_txid();
        BOOST_REQUIRE(x->txid() == v->txid() && x->tx_hash() != v->tx_hash());
        d.await();
        d.answer_diff(claimed({idc, idv}));
        d.await();
        d.answer_diff(claimed({idc, idv, idx}));
        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(s.node);
                const auto *r = find_record(r_stats, idx);
                return fetches_of(h, s.node, idx) != 0 && (r == nullptr || !r->fetch_id.has_value());
            },
            s.host.now() + WAIT));
        BOOST_REQUIRE_MESSAGE(v537::has_refused_record(s.host.stats(s.node), idx), "§7.3: a refusal on a live record keeps it, `refused`");
        BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(v)) != nullptr);
    }
    /** The root of the next POLL, which never names both keys of the one TxId. */
    Root next_root() {
        d.await();
        const auto root = d.polls().front().poll.root;
        BOOST_CHECK_MESSAGE(root != oracle_root({key_of(c), key_of(v), key_of(x)}), "§3.1 (v5.39): W holds two keys with one TxId");
        return root;
    }
};
/** §5.5 (v5.39): "A frozen absent member is in `batch` as its key with incarnation 0 and no handle", and "`overlay_view`
 * covers its key like any other's". The key is the refused body's, from the outcome's body_txid (§7.3). */
void expect_absent_entry(const Host &host, NodeId node, const TxKey &key) {
    BOOST_CHECK_MESSAGE(v539::outcome_has_txid, "§7.3 (v5.39): BodyOutcome::body_txid isn't declared");
    const FrozenEntry *entry = nullptr;
    const Frozen *batch = nullptr;
    for (const auto &f : host.ledger(node).frozen) {
        for (const auto &member : f.batch) {
            if (member.key == key) entry = &member, batch = &f;
        }
    }
    BOOST_REQUIRE_MESSAGE(entry != nullptr, "§5.5: the refused ID's key isn't in a Frozen batch");
    BOOST_CHECK(!entry->tx);
    BOOST_CHECK_EQUAL(entry->incarnation, 0U);
    BOOST_CHECK(batch->overlay_view && view_contains(batch->overlay_view, key));
}
/** auto_cut off: W stays empty until a requested cut (§5.4), so a record keeps its target after W empties. */
void no_auto_cut(Config &config) {
    no_min_time(config);
    config.auto_cut = false;
}
/** Every voter NO, for up to four rounds, until W is empty. */
void empty_w(Scripted &s, Driver &d) {
    for (unsigned round = 0; round < 4 && !s.host.stats(s.node).idle; ++round) {
        d.await();
        vote(d, K37, {});
    }
    BOOST_REQUIRE(s.host.stats(s.node).idle);
}
/** §7.4 row 1's frozen conflict. f freezes in epoch 1, so it's in O_{k-1} in epoch 2, and x spends f's input under another
 * TxId. Until its body arrives, x as a refused ID has no inputs at the core (§3.1), so nothing ties it to f. auto_cut is
 * off, so each cut is requested, and epoch 2's W is {w}. Every peer refuses x by policy. */
struct FrozenConflict {
    TxHandle c, f, w, x;
    Scripted s;
    Driver d;
    ShortId idc{}, idf{}, idw{}, idx{};
    FrozenConflict(std::uint64_t seed, Time delay)
        : c(make_body(seed)), f(make_body(seed + 1)), w(make_body(seed + 2)), x(make_conflict(seed + 3, f)),
          s(seed, K37 + 1, 512, {c, f}, no_auto_cut, long_first_round()), d(s.host, s.node) {
        idc = s.host.id_of(s.node, c);
        idf = s.host.id_of(s.node, f);
        idw = s.host.id_of(s.node, w);
        idx = s.host.id_of(s.node, x);
        rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy, delay));
        s.host.cut_request(s.node);
        for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
            d.await();
            d.answer_match({idc, idf});
        }
        BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
        BOOST_REQUIRE(frozen_with(s.host, s.node, key_of(f)));
        s.host.admit(s.node, w);
        s.host.cut_request(s.node);
        const auto st = s.host.stats(s.node);
        BOOST_REQUIRE(find_body(st, key_of(w)) != nullptr && find_body(st, key_of(w))->effective_in);
    }
    /** One round discloses x with `yes` YES votes, and every voter says YES to w. */
    void disclose(std::uint32_t yes) {
        d.await();
        vote(d, K37, {{idw, K37}, {idx, yes}});
        BOOST_REQUIRE_EQUAL(fetches_of(s.host, s.node, idx), 1U);
    }
    void await_outcome() {
        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(s.node);
                const auto *r = find_record(r_stats, idx);
                return r == nullptr || !r->fetch_id.has_value();
            },
            s.host.now() + WAIT));
        BOOST_REQUIRE_MESSAGE(v537::has_refused_record(s.host.stats(s.node), idx), "§7.3: a refusal on a live record keeps it, `refused`");
    }
    /** x's own TxAdmitted: tracked in U, its record consumed and its ID out of N. */
    Stats admit_x() {
        s.host.admit(s.node, x);
        BOOST_CHECK(s.host.last_error(s.node) == ApiError::ok);
        auto st = s.host.stats(s.node);
        const auto *body = find_body(st, key_of(x));
        BOOST_REQUIRE_MESSAGE(body != nullptr, "§7.4: the body is tracked");
        BOOST_CHECK(body->body_class == BodyClass::open);
        BOOST_CHECK(!body->effective_in);
        BOOST_CHECK_MESSAGE(find_record(st, idx) == nullptr, "§7.4: the record is consumed");
        BOOST_CHECK(!holds(st.advertised_ids, idx));
        if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(!holds(*ids, idx));
        return st;
    }
};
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
            // The round the disclosure's replies ended opened before the refusal landed, so its POLL captured x as
            // Pending (§6.2). It ends with every slot abstaining.
            r.d.await();
            r.d.abstain_all();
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
            expect_absent_entry(s.host, s.node, key_of(r.x));
            auto st = s.host.stats(s.node);
            BOOST_CHECK(find_record(st, r.idx) == nullptr);
            BOOST_CHECK(find_body(st, key_of(r.x)) == nullptr);
            if (const auto absent = v537::absent_member_count(st)) BOOST_CHECK_EQUAL(*absent, 1U);
            // The host fetches and admits it (§1.5 item 9): a tracked frozen body, with no second Frozen (v5.39 §5.5).
            const auto frozen = s.host.ledger(s.node).frozen.size();
            s.host.admit(s.node, r.x);
            st = s.host.stats(s.node);
            const auto *tracked = find_body(st, key_of(r.x));
            BOOST_REQUIRE(tracked != nullptr);
            BOOST_CHECK(tracked->body_class == BodyClass::frozen);
            BOOST_CHECK_EQUAL(s.host.ledger(s.node).frozen.size(), frozen);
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
                // §5.4: a cut "runs only when the epoch is idle", and c is IN in W. Every voter NO on c and x takes c
                // OUT (§8.2, y < t_in) and empties W. The idle cut that is then due, or a request, is performed.
                const auto cuts = s.host.stats(s.node).counters.cuts_performed;
                for (unsigned round = 0; round < 4 && !s.host.stats(s.node).idle; ++round) {
                    r.d.await();
                    r.d.answer_diff(claimed({}));
                }
                BOOST_REQUIRE(s.host.stats(s.node).idle || s.host.stats(s.node).counters.cuts_performed > cuts);
                if (s.host.stats(s.node).counters.cuts_performed == cuts) s.host.cut_request(s.node);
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
    // Every other donor was asked once, charged and marked; then no usable donor is left, and the record is refused. A
    // record holds "up to 8 usable donors" (§7.2), all from the one disclosing frame, and a refused ID is in Ref, so no
    // later disclosure decodes it to register another (§§6.6, 7.1 row 1).
    BOOST_CHECK_EQUAL(asked.size(), s.host.stats(s.node).limits.max_donors_per_id - 1);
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
        const auto r_stats = h.stats(s.node);
        const auto *r = find_record(r_stats, idx);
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

// v5.39 §3.1: "A refused ID, until the core tracks a body of its TxId (§8.5), and a frozen absent member have no inputs
// at the core, so the core treats each as directly conflicting with every other key of the same TxId", and §8.5: "from
// when the core first tracks a body of its TxId, the refused ID takes that body's spent outpoints", so "It never holds
// two keys with one TxId". Here v is tracked and IN, and every voter says YES to v and to x, its refused variant, so x
// goes IN too. Each POLL's root is {c} with one of them, never with both, and v's flag says why it's out when it is.
// Mutation: a refused ID with no inputs sits beside v in W once both are IN, and the POLL names {c, v, x}.
BOOST_AUTO_TEST_CASE(T39_a_refused_id_and_its_active_variant_are_never_both_in_w) {
    VariantRefuser r(0x39e100, RefusalReason::policy);
    r.refuse();
    const auto with_v = oracle_root({key_of(r.c), key_of(r.v)}), with_x = oracle_root({key_of(r.c), key_of(r.x)});
    bool x_in = false;
    for (unsigned round = 0; round < 8; ++round) {
        const auto root = r.next_root();
        BOOST_CHECK(root == with_v || root == with_x || root == oracle_root({key_of(r.c)}));
        const auto st = r.s.host.stats(r.s.node);
        x_in = x_in || find_item(st, r.idx)->preference == Preference::in;
        if (const auto *v = find_body(st, key_of(r.v)); v && !v->effective_in && find_item(st, r.idv)->preference == Preference::in) {
            BOOST_CHECK(v->blocked_by_conflict);
        }
        vote(r.d, K37, {{r.idc, K37}, {r.idv, K37}, {r.idx, K37}});
    }
    BOOST_CHECK_MESSAGE(x_in, "x never went IN, so the case tested nothing");
}

// v5.39 §8.5: with v's outpoints the refused ID "is a spender like any other, for direct conflict, conflict sets, clocks,
// marks and contested status", and §8.5's bound needs its rounds and "`contested_min_time` to have passed since its
// clock started", 2 s by default. x is refused for a donor-scope hold_budget beside v, and an even split moves neither.
// Rounds of about 1 ms run well past the bound inside the 2 s, with nothing contested; the first round end after the time
// marks the set, so v and x both leave W, and the root is {c}.
// Mutation: a refused ID with no outpoints is in no set, so nothing is ever contested and v stays in W. Ignoring the time
// marks at the 30th round.
BOOST_AUTO_TEST_CASE(T39_a_variant_refused_for_hold_budget_beside_a_live_variant_is_contested_after_the_bound_and_the_time) {
    constexpr Time min_time = 2000000;
    BOOST_REQUIRE_EQUAL(Config{}.contested_min_time, min_time);
    LinkOptions link;
    link.initial_rtt = 1000;
    VariantRefuser r(0x39e200, RefusalReason::hold_budget, {}, link);
    r.refuse();
    const auto refused_at = r.s.host.now();
    constexpr std::uint32_t even = K37 - 1, half = even / 2;
    for (std::uint32_t round = 0; round < 40; ++round) {
        r.next_root();
        vote(r.d, even, {{r.idc, even}, {r.idv, half}, {r.idx, half}});
    }
    BOOST_REQUIRE_LT(r.s.host.now(), refused_at + min_time);
    auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(st.counters.contested_sets, 0U);
    BOOST_CHECK(find_body(st, key_of(r.v))->effective_in);
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return h.stats(r.s.node).counters.contested_sets >= 1; }, refused_at + 120000000));
    BOOST_CHECK_GE(r.s.host.now(), refused_at + min_time);
    st = r.s.host.stats(r.s.node);
    BOOST_CHECK(!find_body(st, key_of(r.v))->effective_in);
    BOOST_CHECK(holds(st.exclusions, r.idv));
    BOOST_CHECK(holds(st.exclusions, r.idx));
    BOOST_CHECK(st.working_root == oracle_root({key_of(r.c)}));
}

// v5.39 §8.5: the refused ID is "a tracked spender for the denial-bit rules: an outpoint it shares with a lone variant has
// two spenders, so a `hold_limit` there starts a clock rather than a denial bit". x is refused for hold_limit naming v's
// outpoint: v keeps its place in W, unmarked, and an even split then reaches the bound at its 30th round.
// Mutation: counting only bodies as spenders sets the denial bit, takes v out of W at once and puts it in X.
BOOST_AUTO_TEST_CASE(T39_a_hold_limit_beside_a_lone_variant_starts_a_clock_not_a_denial_bit) {
    VariantRefuser r(0x39e300, RefusalReason::hold_limit);
    r.refuse();
    auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK(find_body(st, key_of(r.v))->effective_in);
    BOOST_CHECK(!holds(st.exclusions, r.idv));
    constexpr std::uint32_t bound = 30, even = K37 - 1, half = even / 2;
    for (std::uint32_t round = 0; round < bound; ++round) {
        BOOST_REQUIRE_EQUAL(r.s.host.stats(r.s.node).counters.contested_sets, 0U);
        r.next_root();
        vote(r.d, even, {{r.idc, even}, {r.idv, half}, {r.idx, half}});
    }
    st = r.s.host.stats(r.s.node);
    BOOST_CHECK_GE(st.counters.contested_sets, 1U);
    BOOST_CHECK(!find_body(st, key_of(r.v))->effective_in);
}

// v5.39 §8.5: "when it takes outpoints that carry a denial bit, that bit lifts as at a second tracked spender (lift 2)".
// v is tracked alone and z, another TxId on v's outpoint, is refused for hold_limit naming it, so the bit takes v out
// (T38's lone-body mark). Then x, v's variant, is refused by policy: it takes v's outpoints, the bit lifts, and v is back
// in W as the preferred member of {v, x}, with no contested set: lift 2 makes {v, x} "an ordinary conflict set whose clock
// starts there", so it isn't past the bound.
// Tagged @design_pending with T38's lone-body mark, which sets the bit here.
// Mutation: a refused ID that isn't a tracked spender for the lift leaves v out until the tip.
BOOST_AUTO_TEST_CASE(T39_a_refused_variant_taking_a_denied_outpoint_lifts_the_bit, SNOWSTORM_DESIGN_PENDING) {
    VariantRefuser r(0x39e400, RefusalReason::policy);
    const auto z = make_conflict(0x39e4ff, r.v);
    const auto idz = r.s.host.id_of(r.s.node, z);
    auto limit = refusal(z, RefusalReason::hold_limit);
    limit.conflict_outpoints = {r.v->spent_inputs()[0]};
    rule_all(r.s.host, r.s.node, r.s.peers, idz, limit);
    v539::require_body_txid();
    r.d.await();
    vote(r.d, K37, {{r.idc, K37}, {r.idv, K37}, {idz, 1}});
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return h.stats(r.s.node).counters.hold_backoffs >= 1; }, r.s.host.now() + WAIT));
    BOOST_REQUIRE_MESSAGE(!find_body(r.s.host.stats(r.s.node), key_of(r.v))->effective_in, "the denial bit didn't take v out");
    // contested_sets is a cumulative counter whose scope §10 doesn't state, so the denial's own mark may count in it.
    const auto contested_at_denial = r.s.host.stats(r.s.node).counters.contested_sets;
    r.d.await();
    vote(r.d, K37, {{r.idc, K37}, {r.idv, K37}, {r.idx, K37}});
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return v537::has_refused_record(h.stats(r.s.node), r.idx); }, r.s.host.now() + WAIT));
    const auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK(find_body(st, key_of(r.v))->effective_in);
    BOOST_CHECK(!holds(st.exclusions, r.idv));
    // Lift 2 starts a fresh clock for {v, x} (§8.5), so the lift contests nothing more.
    BOOST_CHECK_EQUAL(st.counters.contested_sets, contested_at_denial);
}

// v5.39 §3.1: "a variant of an absent member conflicts with `O_{k-1}` and is effectively OUT, so `O_{k-1} ∪ W` never holds
// two keys with one TxId either." x freezes as an absent member, as in the first T39 case; then the host admits v, a
// variant of x, with w, an unrelated body. However the voters back v, it never enters W or a POLL root, and it never
// freezes.
// Mutation: an absent member with no inputs leaves v free, so v joins W at the next cut and the root names both keys.
BOOST_AUTO_TEST_CASE(T39_an_admitted_variant_of_a_frozen_absent_member_is_effectively_out) {
    v539::require_body_txid();
    Refuser r(0x39e500, RefusalReason::policy);
    auto &s = r.s;
    r.d.await();
    r.d.answer_diff(claimed({r.idc}));
    r.peers_hold_both();
    r.await_refusal();
    r.expect_refused();
    r.d.await();
    r.d.answer_diff(claimed({r.idc, r.idx}));
    for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
        r.d.await();
        r.d.answer_match({r.idc, r.idx});
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    expect_absent_entry(s.host, s.node, key_of(r.x));
    // w, unrelated, keeps W nonempty so rounds go on.
    const auto v = make_variant(0x39e5ff, r.x), w = make_body(0x39e5fe);
    const auto idv = s.host.id_of(s.node, v), idw = s.host.id_of(s.node, w);
    s.host.admit(s.node, w);
    s.host.admit(s.node, v);
    BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(v)) != nullptr);
    const auto prefix = oracle_root({key_of(r.c), key_of(r.x)});
    for (unsigned round = 0; round < 8; ++round) {
        r.d.await();
        const auto poll = r.d.polls().front().poll;
        BOOST_CHECK(poll.header.prefix == prefix);
        BOOST_CHECK(poll.root != oracle_root({key_of(r.c), key_of(r.x), key_of(v)}));
        BOOST_CHECK(poll.root != oracle_root({key_of(r.c), key_of(r.x), key_of(w), key_of(v)}));
        const auto st = s.host.stats(s.node);
        BOOST_CHECK(!find_body(st, key_of(v))->effective_in);
        vote(r.d, K37, {{idv, K37}, {idw, K37}});
    }
    BOOST_CHECK(!frozen_with(s.host, s.node, key_of(v)));
}

// §13 (v5.39): "Two variants both refused at one node, with neither tracked there, form a conflict set with no clock, so
// §8.5's bound can't put that pair out, and it can hold this node's `W` until one side reaches FINAL-out or the tip." So
// x and y, variants of one TxId the node doesn't track, are both refused, go IN on YES votes, and an even split then
// runs well past the bound: nothing is contested and neither is in W with the other. Then every voter says NO to y: it reaches FINAL-out, ends, and
// x alone is left.
// Mutation: a clock on a key-only set contests the pair at the 30th round. Giving the pair no conflict puts both keys in W.
BOOST_AUTO_TEST_CASE(T39_two_refused_variants_with_none_tracked_have_no_clock_and_end_at_final_out) {
    v539::require_body_txid();
    const auto c = make_body(0x39e600), x = make_body(0x39e601), y = make_variant(0x39e602, x);
    Scripted s(0x39e600, K37 + 1, 512, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x), idy = s.host.id_of(s.node, y);
    rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy));
    rule_all(s.host, s.node, s.peers, idy, refusal(y, RefusalReason::policy));
    d.await();
    d.answer_diff(claimed({idc}));
    d.await();
    d.answer_diff(claimed({idc, idx, idy}));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
        const auto st = h.stats(s.node);
        return v537::has_refused_record(st, idx) && v537::has_refused_record(st, idy);
    }, s.host.now() + WAIT));
    const auto both = oracle_root({key_of(c), key_of(x), key_of(y)});
    // YES to both: both go IN, and only one is in W.
    for (unsigned round = 0; round < 3; ++round) {
        d.await();
        BOOST_CHECK(d.polls().front().poll.root != both);
        vote(d, K37, {{idc, K37}, {idx, K37}, {idy, K37}});
    }
    constexpr std::uint32_t even = K37 - 1, half = even / 2;
    for (std::uint32_t round = 0; round < 40; ++round) {
        d.await();
        BOOST_CHECK(d.polls().front().poll.root != both);
        vote(d, even, {{idc, even}, {idx, half}, {idy, half}});
    }
    BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.contested_sets, 0U);
    BOOST_CHECK(!holds(s.host.stats(s.node).exclusions, idx));
    for (unsigned round = 0; round < 24 && find_record(s.host.stats(s.node), idy) != nullptr; ++round) {
        d.await();
        BOOST_CHECK(d.polls().front().poll.root != both);
        vote(d, K37, {{idc, K37}, {idx, K37}});
    }
    const auto st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, idy) == nullptr);
    BOOST_CHECK(v537::has_refused_record(st, idx));
}

// §7.3's `admitted` row: the record "becomes awaiting_admission, keeping token, hash and reservation until the matching
// TxAdmitted, a resync that shows the body absent (§11.2), awaiting_admission_limit (§7.5), or tip reset". §7.5: "An
// awaiting_admission record ends with its item when awaiting_admission_limit has passed since it entered that state",
// and with an item that isn't FINAL-in "it counts awaiting_admission_expired". §11.2: "Any awaiting_admission record whose
// body is absent from entries ends, with its item". §7.3's refetch rule returns a record to `refused` only on a refusal, a
// failed refetch or a lost donor, so a refused ID's refetch that reached awaiting_admission ends at either exit like any
// other, and x leaves N and A. After a donor-scope hold_budget from the first donor, the next donor answers admitted with
// the TxAdmitted lost (§11.2), and the host doesn't hold the body when it resyncs.
// Mutation: returning the record to `refused` at either exit keeps the record, its item and x's place in N and A.
// Keeping the item when the record ends fails the item.
BOOST_AUTO_TEST_CASE(T39_a_refused_ids_awaiting_refetch_ends_with_its_item_at_the_limit_and_at_a_resync) {
    constexpr Time limit = 5000000;
    for (const bool resync : {false, true}) {
        BOOST_TEST_CONTEXT((resync ? "resync without the body" : "awaiting_admission_limit")) {
            Refuser r(0x39eb00 + static_cast<std::uint64_t>(resync) * 16, RefusalReason::hold_budget, 100, [](Config &config) {
                no_min_time(config);
                config.awaiting_admission_limit = limit;
            });
            auto &s = r.s;
            r.d.await();
            r.d.answer_diff(claimed({r.idc}));
            r.peers_hold_both();
            r.await_refusal();
            r.expect_refused();
            const auto first_donor = s.host.ledger(s.node).fetches.back().peer;
            BodyRule admitted;
            admitted.body = r.x;
            admitted.result_delay = 100;
            admitted.deliver_admission = false;
            for (const auto peer : s.peers) {
                if (peer != first_donor) s.host.body_rule(s.node, peer, r.idx, admitted);
            }
            const auto fetched = fetches_of(s.host, s.node, r.idx);
            r.peers_hold_both();
            BOOST_REQUIRE(s.host.run_until(
                [&](const Host &h) {
                    const auto st = h.stats(s.node);
                    const auto *record = find_record(st, r.idx);
                    return fetches_of(h, s.node, r.idx) > fetched && record != nullptr && record->state == RecordState::awaiting_admission;
                },
                s.host.now() + WAIT));
            BOOST_REQUIRE(s.host.ledger(s.node).fetches.back().peer != first_donor);
            const auto entered = s.host.now();
            const auto expired = s.host.stats(s.node).counters.awaiting_admission_expired;
            if (resync) {
                s.host.remove_unnotified(s.node, key_of(r.x));
                s.host.overflow_journal(s.node);
                s.host.resync(s.node);
            } else {
                // Past the limit either way, so the other arm still runs when the record stays.
                const auto ended = s.host.run_until([&](const Host &h) { return find_record(h.stats(s.node), r.idx) == nullptr; }, entered + limit + WAIT);
                if (ended) BOOST_CHECK_GE(s.host.now(), entered + limit);
            }
            const auto st = s.host.stats(s.node);
            BOOST_CHECK_MESSAGE(find_record(st, r.idx) == nullptr, "§§7.5, 11.2: the awaiting record ends");
            BOOST_CHECK(!v537::has_refused_record(st, r.idx));
            BOOST_CHECK(find_item(st, r.idx) == nullptr);
            BOOST_CHECK(find_body(st, key_of(r.x)) == nullptr);
            BOOST_CHECK(!holds(st.advertised_ids, r.idx));
            if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(!holds(*ids, r.idx));
            if (!resync) BOOST_CHECK_EQUAL(st.counters.awaiting_admission_expired, expired + 1);
            BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::final_in_wait_abandoned), 0U);
        }
    }
}

// §7.3: the refusal rows "make a live current-epoch record `refused`", and only "A dormant record, or one created while
// idle, has no item, and ends on those rows". x's record is created while W={c} is nonempty, so it targets the current
// epoch with an item stored OUT (§7.1 row 8). Every voter then says NO, c goes OUT and W empties, and with auto_cut off no
// cut runs (§5.4), so the record keeps its target and item. The policy refusal lands after that: the record is `refused`
// with its item, and x is in N, A and Ref, and stays there on later rounds. W being empty at the outcome doesn't make the
// record an idle one.
// Mutation: ending the record because W is empty when the refusal lands fails the record.
BOOST_AUTO_TEST_CASE(T39_a_current_record_with_an_item_is_refused_when_w_has_just_emptied) {
    const auto c = make_body(0x39e700), x = make_body(0x39e701);
    Scripted s(0x39e700, K37 + 1, 512, {c}, no_auto_cut, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy, 20000000));
    s.host.cut_request(s.node);
    BOOST_REQUIRE(!s.host.stats(s.node).idle);
    d.await();
    vote(d, K37, {{idc, K37}, {idx, 1}});
    BOOST_REQUIRE_EQUAL(fetches_of(s.host, s.node, idx), 1U);
    empty_w(s, d);
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE(find_record(st, idx) != nullptr && find_record(st, idx)->fetch_id.has_value());
    BOOST_REQUIRE(find_item(st, idx) != nullptr);
    BOOST_REQUIRE(s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(s.node);
            const auto *r = find_record(r_stats, idx);
            return r == nullptr || !r->fetch_id.has_value();
        },
        s.host.now() + WAIT));
    for (unsigned round = 0; round < 3; ++round) {
        st = s.host.stats(s.node);
        BOOST_TEST_CONTEXT("round " << round) {
            BOOST_REQUIRE(st.idle);
            BOOST_REQUIRE_MESSAGE(find_record(st, idx) != nullptr, "§7.3: a refusal on a current record with an item keeps it, `refused`");
            BOOST_CHECK(v537::is_refused(*find_record(st, idx)).value_or(true));
            BOOST_CHECK(find_item(st, idx) != nullptr);
            BOOST_CHECK(holds(st.advertised_ids, idx));
            BOOST_CHECK(holds(st.reference, idx));
            if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(holds(*ids, idx));
        }
        d.await();
        d.abstain_all();
    }
}

// §7.3, "Admission": "A matching TxAdmitted, after this fetch or by independent admission, is §7.4 row 1". §7.4 row 1: "A
// refused record (§7.3) is such a record, and its ID leaves N. ... A body with a direct conflict against O_{k-1} instead
// enters U, and the record is consumed; if its item was FINAL-in, emit final_in_frozen_conflict." x goes FINAL-in as a
// refused ID with W={w} nonempty, and its body spends f's input, f being in O_{k-1}.
// Mutation: making the body active with the item's state puts a body that conflicts with O_{k-1} in W. Keeping the record,
// or leaving x in N, fails the record. No anomaly fails the count.
BOOST_AUTO_TEST_CASE(T39_a_final_in_refused_ids_body_conflicting_with_o_k_minus_1_enters_u_with_final_in_frozen_conflict) {
    FrozenConflict r(0x39e800, 100);
    r.disclose(K37);
    r.await_outcome();
    for (unsigned round = 0; round < 24 && find_item(r.s.host.stats(r.s.node), r.idx)->finality != Finality::final_in; ++round) {
        r.d.await();
        vote(r.d, K37, {{r.idw, K37}, {r.idx, K37}});
    }
    auto st = r.s.host.stats(r.s.node);
    BOOST_REQUIRE(find_item(st, r.idx)->finality == Finality::final_in);
    BOOST_REQUIRE(v537::has_refused_record(st, r.idx));
    BOOST_REQUIRE(!st.idle);
    BOOST_REQUIRE_EQUAL(r.s.host.ledger(r.s.node).frozen.size(), 1U);
    const auto conflicts = anomalies_of(r.s.host, r.s.node, Anomaly::final_in_frozen_conflict);
    st = r.admit_x();
    BOOST_CHECK_EQUAL(anomalies_of(r.s.host, r.s.node, Anomaly::final_in_frozen_conflict), conflicts + 1);
    BOOST_CHECK(find_body(st, key_of(r.w))->effective_in);
}

// §7.4 row 2: "Otherwise the body enters U. ... A record targeting the current epoch while W is empty is consumed the same
// way, and its item state is discarded". x is refused with its item after W has emptied (§7.3, as in the case above it
// on an emptied W), and its body, which also conflicts with O_{k-1}, then arrives: U, the record consumed, the item
// discarded and x out of N. Row 2 emits nothing, and the item was never FINAL-in.
// Mutation: keeping the refused record, or the item, fails those checks. Applying row 1 with W empty makes the body active.
BOOST_AUTO_TEST_CASE(T39_a_refused_ids_body_with_w_empty_enters_u_and_discards_the_item) {
    FrozenConflict r(0x39e900, 20000000);
    r.disclose(1);
    empty_w(r.s, r.d);
    BOOST_REQUIRE(find_record(r.s.host.stats(r.s.node), r.idx) != nullptr);
    r.await_outcome();
    auto st = r.s.host.stats(r.s.node);
    BOOST_REQUIRE(st.idle);
    BOOST_REQUIRE(find_item(st, r.idx) != nullptr);
    st = r.admit_x();
    BOOST_CHECK_MESSAGE(find_item(st, r.idx) == nullptr, "§7.4 row 2: the item state is discarded");
    BOOST_CHECK_EQUAL(anomalies_of(r.s.host, r.s.node, Anomaly::final_in_frozen_conflict), 0U);
}

// v5.40 §7.4: "An admission refused for capacity (§1.5, item 4) ends any record matching it, along with that record's
// item, because the body will not be tracked. If the item was FINAL-in, the core emits final_in_wait_abandoned." §12:
// "An admission above a limit is a typed capacity error with no partial mutation", and its limits include indexed spent
// inputs. At max_indexed_inputs=2 the node indexes c's one input. x, with two, is refused by policy: a refused ID with no
// inputs at the core (§3.1), so it indexes none, and §7.3's M count doesn't apply here (M=512). x's own TxAdmitted would
// index three: capacity, and the matching refused record ends with its item, x leaving N and A. §1.5 item 4 names only M,
// so this reads §7.4's capacity as §12's typed error (CONTRACT-QUESTIONS, v5.40).
// Mutation: keeping the refused record past the capacity admission fails the record, its item and N. No anomaly on the
// FINAL-in arm fails the count.
BOOST_AUTO_TEST_CASE(T39_an_input_capacity_refused_admission_ends_the_refused_record_and_its_item) {
    for (const bool final_in : {false, true}) {
        BOOST_TEST_CONTEXT("FINAL-in " << final_in) {
            const std::uint64_t seed = 0x39ea00 + static_cast<std::uint64_t>(final_in) * 16;
            const auto c = make_body(seed);
            std::vector<OutPointKey> inputs{make_body(seed + 2)->spent_inputs()[0], make_body(seed + 3)->spent_inputs()[0]};
            std::sort(inputs.begin(), inputs.end());
            const auto x = make_spender(seed + 1, inputs);
            Scripted s(seed, K37 + 1, 512, {c}, [](Config &config) {
                no_min_time(config);
                config.max_indexed_inputs = 2;
                config.max_inputs_per_body = 2;
            }, long_first_round());
            Driver d(s.host, s.node);
            const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
            rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy));
            d.await();
            vote(d, K37, {{idc, K37}, {idx, K37}});
            BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return v537::has_refused_record(h.stats(s.node), idx); }, s.host.now() + WAIT));
            for (unsigned round = 0; final_in && round < 24 && find_item(s.host.stats(s.node), idx)->finality != Finality::final_in; ++round) {
                d.await();
                vote(d, K37, {{idc, K37}, {idx, K37}});
            }
            if (final_in) BOOST_REQUIRE(find_item(s.host.stats(s.node), idx)->finality == Finality::final_in);
            BOOST_REQUIRE(v537::has_refused_record(s.host.stats(s.node), idx));
            const auto abandoned = anomalies_of(s.host, s.node, Anomaly::final_in_wait_abandoned);
            s.host.admit(s.node, x);
            BOOST_CHECK(s.host.last_error(s.node) == ApiError::capacity);
            const auto st = s.host.stats(s.node);
            BOOST_CHECK(find_body(st, key_of(x)) == nullptr);
            BOOST_CHECK_MESSAGE(find_record(st, idx) == nullptr, "§7.4: a capacity admission ends the matching record");
            BOOST_CHECK(find_item(st, idx) == nullptr);
            BOOST_CHECK(!holds(st.advertised_ids, idx));
            if (const auto ids = v537::refused_ids(st)) BOOST_CHECK(!holds(*ids, idx));
            BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::final_in_wait_abandoned), abandoned + (final_in ? 1U : 0U));
        }
    }
}

// v5.39 §3.1: "a frozen absent member have no inputs at the core, so the core treats each as directly conflicting with
// every other key of the same TxId", and "Two bodies directly conflict when their spent inputs intersect". x freezes as
// an absent member. The host then admits v, x's variant, and z, another TxId on v's inputs. v conflicts with O_{k-1}
// through x and is effectively OUT. z shares no TxId with x, and x has no inputs, so z doesn't conflict with O_{k-1}: it
// conflicts with v alone, which is out, and with every voter's YES z is in W and the working root, and freezes.
// Mutation: giving the absent member its variant's inputs puts z in conflict with O_{k-1}, effectively OUT for good.
BOOST_AUTO_TEST_CASE(T39_a_spender_of_an_absent_members_variants_inputs_doesnt_conflict_with_o_k_minus_1_through_it) {
    v539::require_body_txid();
    Refuser r(0x39ec00, RefusalReason::policy);
    auto &s = r.s;
    r.d.await();
    r.d.answer_diff(claimed({r.idc}));
    r.peers_hold_both();
    r.await_refusal();
    r.expect_refused();
    r.d.await();
    r.d.answer_diff(claimed({r.idc, r.idx}));
    for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
        r.d.await();
        r.d.answer_match({r.idc, r.idx});
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    expect_absent_entry(s.host, s.node, key_of(r.x));
    const auto v = make_variant(0x39ecff, r.x), z = make_conflict(0x39ecfe, v);
    BOOST_REQUIRE(z->txid() != r.x->txid());
    const auto idv = s.host.id_of(s.node, v), idz = s.host.id_of(s.node, z);
    s.host.admit(s.node, v);
    s.host.admit(s.node, z);
    BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(v)) != nullptr);
    BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(z)) != nullptr);
    // §5.1: "The working root in epoch k is ρ(O_{k-1} ∪ W)", so epoch 2's covers c and x too (T20).
    const auto with_z = oracle_root({key_of(r.c), key_of(r.x), key_of(z)});
    bool z_in = false, rooted = false;
    for (unsigned round = 0; round < 8 && !rooted; ++round) {
        r.d.await();
        const auto st = s.host.stats(s.node);
        BOOST_CHECK(!find_body(st, key_of(v))->effective_in);
        z_in = find_body(st, key_of(z))->effective_in;
        rooted = z_in && r.d.polls().front().poll.root == with_z;
        vote(r.d, K37, {{idz, K37}, {idv, 0}});
    }
    BOOST_CHECK_MESSAGE(z_in, "§3.1: z conflicts with O_{k-1} through the absent member, so it's never effectively IN");
    BOOST_CHECK_MESSAGE(rooted, "§3.1: z isn't in the POLL root");
    for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.size() == 1; ++round) {
        r.d.await();
        r.d.answer_match({idz});
    }
    BOOST_CHECK(frozen_with(s.host, s.node, key_of(z)));
    BOOST_CHECK(!frozen_with(s.host, s.node, key_of(v)));
}

// §3.1 (v5.39): "a frozen absent member have no inputs at the core", with no exception, and §1.5: "A frozen absent member
// (item 9) counts once the host admits it, since only then are its inputs known." §8.5's "the refused ID takes that body's
// spent outpoints and keeps them until it ends" is about the refused ID; at a freeze it "becomes a frozen absent member:
// its key is in O_k with no body, and its record ends" (§5.5). Here x, refused beside v, its tracked variant, takes v's
// outpoints, goes IN and freezes absent. z, another TxId on v's inputs, is then admitted: it conflicts with v, which is
// out through x's TxId, and not with O_{k-1}, so with every voter's YES z is in W and the root, and freezes.
// Mutation: an absent member that keeps the outpoints it adopted as a refused ID puts z in conflict with O_{k-1}, OUT for
// good.
BOOST_AUTO_TEST_CASE(T39_an_absent_member_that_adopted_inputs_as_a_refused_id_has_none_once_frozen) {
    VariantRefuser r(0x39ed00, RefusalReason::policy);
    r.refuse();
    auto &s = r.s;
    const auto with_x = oracle_root({key_of(r.c), key_of(r.x)});
    bool x_rooted = false;
    for (unsigned round = 0; round < 12 && !x_rooted; ++round) {
        x_rooted = r.next_root() == with_x;
        vote(r.d, K37, {{r.idc, K37}, {r.idx, K37}});
    }
    BOOST_REQUIRE_MESSAGE(x_rooted, "x never displaced v in W, so it can't freeze");
    for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.empty(); ++round) {
        r.d.await();
        r.d.answer_match({r.idc, r.idx});
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    expect_absent_entry(s.host, s.node, key_of(r.x));
    BOOST_REQUIRE(!frozen_with(s.host, s.node, key_of(r.v)));
    const auto z = make_conflict(0x39edff, r.v);
    BOOST_REQUIRE(z->txid() != r.x->txid());
    const auto idz = s.host.id_of(s.node, z);
    s.host.admit(s.node, z);
    BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(z)) != nullptr);
    // §5.1: "The working root in epoch k is ρ(O_{k-1} ∪ W)".
    const auto with_z = oracle_root({key_of(r.c), key_of(r.x), key_of(z)});
    bool z_in = false, rooted = false;
    for (unsigned round = 0; round < 8 && !rooted; ++round) {
        r.d.await();
        const auto st = s.host.stats(s.node);
        z_in = find_body(st, key_of(z))->effective_in;
        rooted = z_in && r.d.polls().front().poll.root == with_z;
        vote(r.d, K37, {{idz, K37}, {r.idv, 0}});
    }
    BOOST_CHECK_MESSAGE(z_in, "§3.1: the absent member kept its adopted inputs, so z conflicts with O_{k-1}");
    BOOST_CHECK(rooted);
    for (unsigned round = 0; round < 12 && s.host.ledger(s.node).frozen.size() == 1; ++round) {
        r.d.await();
        r.d.answer_match({idz});
    }
    BOOST_CHECK(frozen_with(s.host, s.node, key_of(z)));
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
                    const auto body_stats = host.stats(n);
                    const auto *body = find_body(body_stats, key_of(x));
                    if (n < refusers) BOOST_CHECK(body == nullptr);
                    else BOOST_CHECK(body != nullptr && body->body_class == BodyClass::frozen);
                }
            }
        }
    }
}

// v5.41 §8.5, "Refused IDs at the last step. A refused ID has no incarnation. At the last step a body comes before a
// refused ID, and two refused IDs, which can only be key-only variants of one TxId (§3.1), go by lower TxKey. That step is
// reached only by members level on FINAL-in and margin with no incumbent among them." Here no member is kept until one
// unanimous round takes every member from stored OUT to stored IN at once, so none is an incumbent then. v is held open
// for its inputs (§3.1, v5.39 §8.5) and, in the first arm, disclosed with one voter, which moves nothing. Mutation:
// ordering a body and a refused ID by TxKey, as v5.40 did, keeps x in the first arm, which has x on the lower TxKey.
// Ordering two refused IDs by anything but the lower TxKey fails the second.
BOOST_AUTO_TEST_CASE(T39_the_last_step_takes_a_body_before_a_refused_id_and_two_refused_ids_by_lower_txkey) {
    v539::require_body_txid();
    // Every slot but the first abstains: one YES is under `a` outside a set, and nothing in one.
    const auto disclose = [](Driver &d, const IdSet &ids) {
        d.await();
        d.answer_diff(claimed(ids), 1, true);
    };
    const auto refused_by = [](Scripted &s, ShortId id) {
        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto st = h.stats(s.node);
                return find_record(st, id) == nullptr || v537::has_refused_record(st, id);
            },
            s.host.now() + WAIT));
        BOOST_REQUIRE_MESSAGE(v537::has_refused_record(s.host.stats(s.node), id), "§7.3: a refusal on a live record keeps it, `refused`");
    };
    { // A body before a refused ID.
        std::uint64_t seed = 41500;
        while (!(key_of(make_variant(seed + 2, make_body(seed + 1))) < key_of(make_body(seed + 1)))) seed += 10;
        const auto c = make_body(seed), v = make_body(seed + 1), x = make_variant(seed + 2, v);
        BOOST_REQUIRE(x->txid() == v->txid());
        Scripted s(seed, K37 + 1, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idv = s.host.id_of(s.node, v), idx = s.host.id_of(s.node, x);
        rule_all(s.host, s.node, s.peers, idx, refusal(x, RefusalReason::policy));
        s.host.admit(s.node, v);
        BOOST_REQUIRE(find_body(s.host.stats(s.node), key_of(v))->body_class == BodyClass::open);
        disclose(d, {idc, idx});
        refused_by(s, idx);
        disclose(d, {idc, idx, idv});
        auto after = s.host.stats(s.node);
        BOOST_REQUIRE(find_body(after, key_of(v))->body_class == BodyClass::active);
        BOOST_CHECK(find_item(after, idv)->preference == Preference::out);
        BOOST_CHECK(find_item(after, idx)->preference == Preference::out);
        BOOST_CHECK(after.working_root == oracle_root({key_of(c)}));
        d.end_round();
        d.await();
        vote(d, K37, {{idc, K37}, {idx, K37}, {idv, K37}});
        after = s.host.stats(s.node);
        expect_counts(after, idv, 1, 0, Preference::in);
        expect_counts(after, idx, 1, 0, Preference::in);
        BOOST_CHECK(find_body(after, key_of(v))->effective_in);
        BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(v)}));
        BOOST_CHECK(is_incumbent(*find_body(after, key_of(v))));
    }
    { // Two refused IDs, key-only variants of v, which stays open: the lower TxKey.
        const std::uint64_t seed = 41600;
        const auto c = make_body(seed), v = make_body(seed + 1), x1 = make_variant(seed + 2, v), x2 = make_variant(seed + 3, v);
        BOOST_REQUIRE(x1->txid() == v->txid() && x2->txid() == v->txid() && key_of(x1) != key_of(x2));
        const auto &lower = key_of(x1) < key_of(x2) ? x1 : x2;
        Scripted s(seed, K37 + 1, 512, {c}, no_min_time, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), id1 = s.host.id_of(s.node, x1), id2 = s.host.id_of(s.node, x2);
        rule_all(s.host, s.node, s.peers, id1, refusal(x1, RefusalReason::policy));
        rule_all(s.host, s.node, s.peers, id2, refusal(x2, RefusalReason::policy));
        s.host.admit(s.node, v);
        disclose(d, {idc, id1, id2});
        refused_by(s, id1);
        refused_by(s, id2);
        d.await();
        vote(d, K37, {{idc, K37}, {id1, K37}, {id2, K37}});
        const auto after = s.host.stats(s.node);
        expect_counts(after, id1, 1, 0, Preference::in);
        expect_counts(after, id2, 1, 0, Preference::in);
        BOOST_CHECK(find_body(after, key_of(v))->body_class == BodyClass::open);
        BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(lower)}));
    }
}

BOOST_AUTO_TEST_SUITE_END()
