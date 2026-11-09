// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.28, the owner's decision on Q1: an idle cut keeps the evidence. These cases are written from §5.4's Return step and
// Selection, §7.4 row 1, §8.1's relatch and §8.4's FINAL-out markers. Expected values come from that text and hand counts.
#include "../harness/stats_v527.h"
#include "fixture_v2.h"
#include "round_driver.h"
#include "vote_script.h"

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace v527 = snowstorm::v2::test::v527;

namespace {
constexpr std::uint32_t K8 = 8;
constexpr std::uint32_t K32 = 32;
constexpr Time FAR = 100000000;
void k8(Config &config) { config.sample_size = K8; }
PeerClaim holding(IdSet ids) {
    PeerClaim claim;
    claim.raw = ids;
    claim.candidates = std::move(ids);
    return claim;
}
/** Every peer serves x's fetch only after FAR and never delivers its admission, so x stays Pending. */
void stall(Scripted &s, ShortId id, const TxHandle &x) {
    BodyRule stalled;
    stalled.body = x;
    stalled.result_delay = FAR;
    stalled.deliver_admission = false;
    rule_all(s.host, s.node, s.peers, id, stalled);
}
/** Runs until one more cut than `cuts` has been performed. */
void await_cut(Scripted &s, std::uint64_t cuts) {
    const bool cut = s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.cuts_performed > cuts; }, s.host.now() + 120000000);
    if (!cut) {
        const auto st = s.host.stats(s.node);
        const auto &ledger = s.host.ledger(s.node);
        BOOST_TEST_MESSAGE("no cut: idle " << st.idle << " declined " << st.counters.cuts_declined << " reports " << ledger.cuts.size()
                                           << " last performed " << (ledger.cuts.empty() ? -1 : int(ledger.cuts.back().performed)) << " round open " << st.round.open);
    }
    BOOST_REQUIRE(cut);
}
struct Tally {
    std::uint64_t in{}, out{};
};
Tally tally_of(const Stats &stats, ShortId id) {
    const auto *item = find_item(stats, id);
    BOOST_REQUIRE(item != nullptr);
    return {item->count_in, item->count_out};
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §5.4 v5.28 Selection condition 1: a body in U conflicting with an active body kept from before the cut fails only condition
// 1, so it becomes active stored OUT with zero counters. The kept body is c, stored IN and blocked by its parent p, which the
// voters lack, so W is empty with c active. (A kept body stored OUT would be §8.5's candidate once its rival is tracked, and W
// wouldn't be empty.) r spends only c's own confirmed input, so its parent rule holds.
// Mutation: a selection that ignores kept active bodies selects r IN; one that defers r leaves it open; a return step that
// drops c's state fails its tally.
BOOST_AUTO_TEST_CASE(T18_a_body_conflicting_with_a_kept_active_body_activates_stored_out) {
    const auto p = make_body(0x18e0001);
    const auto c = make_child(0x18e0002, {p});
    std::vector<OutPointKey> own;
    for (const auto &input : c->spent_inputs()) {
        if (input.txid != p->txid()) own.push_back(input);
    }
    BOOST_REQUIRE_EQUAL(own.size(), 1U);
    const auto r = make_spender(0x18e0003, own);
    Scripted s(0x18e0001, K8 + 1, 256, {p, c}, k8);
    Driver d(s.host, s.node);
    const auto idp = s.host.id_of(s.node, p), idc = s.host.id_of(s.node, c), idr = s.host.id_of(s.node, r);
    d.await();
    vote(d, K8, {{idp, 0}, {idc, K8}}); // p goes OUT, so c is blocked, and W empties: an idle cut is due.
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE(st.idle);
    BOOST_REQUIRE(find_item(st, idc)->preference == Preference::in);
    await_cut(s, st.counters.cuts_performed);
    st = s.host.stats(s.node);
    BOOST_CHECK(observed(st, c).body_class == BodyClass::active);
    const auto kept = tally_of(st, idc);
    BOOST_CHECK_GE(kept.in, 1U);
    // r enters U, a cut is due, and the cut activates it stored OUT.
    const auto cuts = st.counters.cuts_performed;
    s.host.admit(s.node, r);
    BOOST_REQUIRE(s.host.stats(s.node).idle);
    await_cut(s, cuts);
    st = s.host.stats(s.node);
    BOOST_CHECK(observed(st, r).body_class == BodyClass::active);
    const auto *r_item = find_item(st, idr);
    BOOST_REQUIRE(r_item != nullptr);
    BOOST_CHECK(r_item->preference == Preference::out);
    BOOST_CHECK_EQUAL(r_item->count_in + r_item->count_out, 0U);
    BOOST_CHECK(observed(st, c).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(tally_of(st, idc).in, kept.in);
    BOOST_CHECK_EQUAL(tally_of(st, idc).out, kept.out);
}

// §7.4 row 1 from v5.28 (M3): a record targeting the current epoch makes its body active with W empty or not, and a record kept
// across an idle cut still targets the current epoch, so its tally carries to the body.
// Mutation: a return step that makes the record dormant, or drops its item, fails the kept record; an admission that takes
// row 2 while W is empty leaves x open, or starts it with fresh counters.
BOOST_AUTO_TEST_CASE(T18_a_record_kept_across_an_idle_cut_carries_its_tally_to_the_admitted_body) {
    const auto c = make_body(0x18e0101);
    const auto x = make_body(0x18e0102);
    Scripted s(0x18e0101, K8 + 1, 256, {c}, k8);
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    stall(s, idx, x);
    // Round 1 discloses x with W={c}: a targeted record (§7.1 row 8).
    d.await();
    d.answer_diff(holding({idc, idx}));
    auto st = s.host.stats(s.node);
    const auto *record = find_record(st, idx);
    BOOST_REQUIRE(record != nullptr);
    BOOST_REQUIRE_EQUAL(record->recovery_epoch, st.epoch);
    // Round 2 votes on the Pending item: five hold x and three don't.
    d.await();
    vote(d, K8, {{idc, K8}, {idx, 5}});
    st = s.host.stats(s.node);
    const auto before = tally_of(st, idx);
    BOOST_REQUIRE_GE(before.in + before.out, 1U);
    // W empties, and the idle cut keeps the record and its item.
    const auto cuts = st.counters.cuts_performed;
    s.host.remove(s.node, key_of(c));
    BOOST_REQUIRE(s.host.stats(s.node).idle);
    await_cut(s, cuts);
    st = s.host.stats(s.node);
    record = find_record(st, idx);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, st.epoch);
    BOOST_CHECK(holds(st.reference, idx));
    BOOST_CHECK_EQUAL(tally_of(st, idx).in, before.in);
    BOOST_CHECK_EQUAL(tally_of(st, idx).out, before.out);
    const auto preference = find_item(st, idx)->preference;
    // Admission with W empty: row 1 activates x with the record's counters and stored preference.
    s.host.admit(s.node, x);
    st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, idx) == nullptr);
    BOOST_CHECK(observed(st, x).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(tally_of(st, idx).in, before.in);
    BOOST_CHECK_EQUAL(tally_of(st, idx).out, before.out);
    BOOST_CHECK(find_item(st, idx)->preference == preference);
}

// §8.4 v5.28 (M4): FINAL-out on a Pending item ends its record, and its item stays as a FINAL-out marker until the freeze or the
// tip. A marker is outside P and Ref, a later claim is one for a retired ID, and a later body enters U and isn't selected at an
// idle cut (§5.4 condition 4). The tip ends the marker.
// Mutation: no marker refetches x on the later claim, or selects x at the idle cut; a marker kept in Ref fails the reference; a
// tip that keeps it leaves x open.
BOOST_AUTO_TEST_CASE(T18_a_pending_final_out_marker_keeps_a_later_body_out_until_the_tip) {
    const auto c = make_body(0x18e0201);
    const auto x = make_body(0x18e0202);
    Scripted s(0x18e0201, K8 + 1, 256, {c}, k8);
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    stall(s, idx, x);
    d.await();
    d.answer_diff(holding({idc, idx}));
    BOOST_REQUIRE(find_record(s.host.stats(s.node), idx) != nullptr);
    // Every voter lacks x until its item reaches FINAL-out, which ends the record.
    for (unsigned round = 0; round < 64 && find_record(s.host.stats(s.node), idx) != nullptr; ++round) {
        d.await();
        vote(d, K8, {{idc, K8}, {idx, 0}});
    }
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE(find_record(st, idx) == nullptr);
    BOOST_CHECK(!holds(st.reference, idx));
    const auto refused = v527::final_out_markers_refused(st);
    BOOST_CHECK_MESSAGE(refused.has_value(), "final_out_markers_refused is not reported");
    if (refused) BOOST_CHECK_EQUAL(*refused, 0U);
    // A later claim of x is one for a retired ID: no record and no fetch.
    const auto fetches = fetches_of(s.host, s.node, idx);
    d.await();
    d.answer_diff(holding({idc, idx}));
    st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, idx) == nullptr);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idx), fetches);
    BOOST_CHECK(!holds(st.reference, idx));
    // A later body enters U and isn't selected at an idle cut.
    s.host.admit(s.node, x);
    BOOST_CHECK(observed(s.host.stats(s.node), x).body_class == BodyClass::open);
    const auto cuts = s.host.stats(s.node).counters.cuts_performed;
    s.host.remove(s.node, key_of(c));
    await_cut(s, cuts);
    st = s.host.stats(s.node);
    BOOST_CHECK(st.idle);
    BOOST_CHECK(observed(st, x).body_class == BodyClass::open);
    BOOST_CHECK(!holds(st.advertised_ids, idx));
    // The tip ends the marker, and its cut selects x.
    s.host.change_tip(s.node, tip_with({x}, 1));
    st = s.host.stats(s.node);
    BOOST_CHECK(observed(st, x).body_class == BodyClass::active);
    BOOST_CHECK(observed(st, x).effective_in);
}

// §8.1 v5.28 (M5): a performed idle cut keeps item runs, and K is set to min(D,sample_size) at the first round after it, so a K
// lowered by a disconnect and raised there clears the kept nonterminal run and never the counters.
// Mutation: a raise that keeps the run fails the run length; a raise that clears the counters, or a return step that discards
// item state, fails the kept count; no raise at the idle cut fails K.
BOOST_AUTO_TEST_CASE(T30_k_raised_at_an_idle_cut_clears_kept_runs_and_keeps_counters) {
    const auto c = make_body(0x30e0001);
    Scripted s(0x30e0001, K32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, c);
    std::vector<PeerId> live = s.peers;
    d.await();
    d.abstain_all();
    // D falls to 19, so K follows it down at the next round start.
    while (live.size() > 19) {
        s.host.disconnect_peer(s.node, live.back());
        live.pop_back();
    }
    auto opened = d.await();
    BOOST_REQUIRE_EQUAL(opened.round.k, 19U);
    while (live.size() < K32) live.push_back(s.host.connect_wire(s.node, silent_peer(), long_first_round()));
    // At K=19 every voter lacks c: c goes OUT with an OUT run, and W empties.
    vote(d, 19, {{id, 0}});
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE(st.idle);
    const auto *item = find_item(st, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_REQUIRE_GE(item->run_length, 1U);
    BOOST_REQUIRE(item->finality == Finality::none);
    const auto kept = tally_of(st, id);
    BOOST_REQUIRE_GE(kept.out, 1U);
    const auto cuts = st.counters.cuts_performed;
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.cuts_performed > cuts; }, s.host.now() + 120000000));
    // The cut keeps c and its run until the next round starts, which raises K to 32.
    st = s.host.stats(s.node);
    BOOST_CHECK(observed(st, c).body_class == BodyClass::active);
    opened = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(opened.round.k, K32);
    item = find_item(opened, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
    BOOST_CHECK_EQUAL(item->count_in, kept.in);
    BOOST_CHECK_EQUAL(item->count_out, kept.out);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
constexpr std::uint64_t M8 = 8;
constexpr std::uint64_t P8 = 2 * M8 + 32;                          // §12: P=2M+32.
constexpr std::uint64_t DONOR8 = std::max<std::uint64_t>(16, P8 / 8); // §12: live records charged to one first donor.
/** Waits for a round that samples `peer`. That slot discloses `ids` with c, and the rest abstain. */
void disclose_from(Driver &d, PeerId peer, ShortId idc, IdSet ids) {
    ids.insert(idc);
    for (unsigned round = 0; round < 32; ++round) {
        d.await();
        const auto polls = d.polls();
        const auto mine = std::find_if(polls.begin(), polls.end(), [peer](const PollRecord &p) { return p.peer == peer; });
        if (mine == polls.end()) {
            d.abstain_all();
            continue;
        }
        for (const auto &poll : polls) {
            if (poll.peer != peer) {
                d.send(poll, abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED));
                continue;
            }
            auto claim = holding(ids);
            claim.root = other_root(poll.poll.root);
            d.send(poll, diff_reply(poll, claim));
        }
        return;
    }
    BOOST_FAIL("the peer was never sampled");
}
/** Bodies x_0.. that stay Pending at every peer, with their IDs. */
struct Stalled {
    std::vector<TxHandle> bodies;
    IdSet ids;
    Stalled(Scripted &s, std::uint64_t seed, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) {
            bodies.push_back(make_body(seed + i));
            const auto id = s.host.id_of(s.node, bodies.back());
            stall(s, id, bodies.back());
            ids.insert(id);
        }
    }
};
/** Every voter lacks each Pending ID until none of `ids` has a record left. */
void vote_out(Driver &d, Scripted &s, ShortId idc, const IdSet &ids) {
    const auto live = [&] {
        const auto st = s.host.stats(s.node);
        return std::any_of(ids.begin(), ids.end(), [&](ShortId id) { return find_record(st, id) != nullptr; });
    };
    for (unsigned round = 0; round < 64 && live(); ++round) {
        d.await();
        vote(d, K8, {{idc, K8}});
    }
    BOOST_REQUIRE(!live());
}
std::set<ShortId> markers_of(const Stats &st) {
    const auto markers = v527::final_out_markers(st);
    BOOST_REQUIRE_MESSAGE(markers.has_value(), "final_out_markers is not reported");
    return {markers->begin(), markers->end()};
}
bool contains_all(const std::set<ShortId> &set, const IdSet &ids) {
    return std::all_of(ids.begin(), ids.end(), [&](ShortId id) { return set.count(id) != 0; });
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §8.4 and §12 v5.29 (the reviewer's clause): a donor whose disclosures were voted out keeps its markers' live-record slots
// until the tip, within its max(16, floor(P/8)) limit. With M=8 that's 16. A donates 16 Pending IDs, which all end as markers.
// A's next disclosure is refused by its limit, while B's disclosure of the same ID makes a record. The tip ends the markers and
// frees A's slots.
// Mutation: releasing a donor's slot at FINAL-out lets A's disclosure make a record; keeping the charge across the tip refuses
// A's disclosure after it.
BOOST_AUTO_TEST_CASE(T18_a_donor_keeps_its_markers_live_record_slots_until_the_tip) {
    const auto c = make_body(0x18e0301);
    Scripted s(0x18e0301, K8 + 1, M8, {c}, k8);
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const PeerId a = s.peers[0], b = s.peers[1];
    Stalled xs(s, 0x18e0310, DONOR8);
    Stalled later(s, 0x18e0340, 2);
    const auto y = *later.ids.begin(), z = *later.ids.rbegin();
    disclose_from(d, a, idc, xs.ids);
    auto st = s.host.stats(s.node);
    for (const auto id : xs.ids) {
        const auto *record = find_record(st, id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_REQUIRE(!record->donors.empty());
        BOOST_CHECK_EQUAL(record->donors.front(), a);
    }
    vote_out(d, s, idc, xs.ids);
    st = s.host.stats(s.node);
    BOOST_REQUIRE(contains_all(markers_of(st), xs.ids));
    BOOST_CHECK_EQUAL(*v527::final_out_markers_refused(st), 0U);
    // A is at its limit with markers alone: its disclosure of y is refused, counted, and fetches nothing.
    const auto refusals = st.counters.donor_quota_refusals;
    disclose_from(d, a, idc, {y});
    st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, y) == nullptr);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, y), 0U);
    BOOST_CHECK_EQUAL(st.counters.donor_quota_refusals, refusals + 1);
    // B's limit is its own: its disclosure of y makes a record charged to B.
    disclose_from(d, b, idc, {y});
    st = s.host.stats(s.node);
    const auto *record = find_record(st, y);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->donors.front(), b);
    // The tip ends the markers, and A's slots with them.
    s.host.change_tip(s.node, tip_with({c}, 1));
    st = s.host.stats(s.node);
    BOOST_CHECK(markers_of(st).empty());
    disclose_from(d, a, idc, {z});
    st = s.host.stats(s.node);
    record = find_record(st, z);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->donors.front(), a);
}

// §8.4 and §12 v5.28/v5.29: markers share the bound P, 48 with M=8. Three donors fill it with 16 voted-out IDs each. A fourth
// donor's ID then reaches FINAL-out with no marker kept: final_out_markers_refused counts it, its item ends as before v5.28,
// and a later claim of it is an ordinary one, which makes a record and fetches.
// Mutation: a marker past P grows the bound and fails the count; a refused marker kept as a retired ID leaves the later claim
// without a record.
BOOST_AUTO_TEST_CASE(T18_at_the_marker_bound_a_final_out_item_ends_without_a_marker) {
    BOOST_REQUIRE_EQUAL(P8, 3 * DONOR8);
    const auto c = make_body(0x18e0401);
    Scripted s(0x18e0401, K8 + 1, M8, {c}, k8);
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    IdSet all;
    for (std::size_t donor = 0; donor < 3; ++donor) {
        Stalled xs(s, 0x18e0410 + 0x20 * donor, DONOR8);
        disclose_from(d, s.peers[donor], idc, xs.ids);
        all.insert(xs.ids.begin(), xs.ids.end());
    }
    BOOST_REQUIRE_EQUAL(all.size(), P8);
    vote_out(d, s, idc, all);
    auto st = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(markers_of(st).size(), P8);
    BOOST_CHECK_EQUAL(*v527::final_out_markers_refused(st), 0U);
    Stalled w(s, 0x18e0480, 1);
    const auto idw = *w.ids.begin();
    disclose_from(d, s.peers[3], idc, w.ids);
    BOOST_REQUIRE(find_record(s.host.stats(s.node), idw) != nullptr);
    vote_out(d, s, idc, w.ids);
    st = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(*v527::final_out_markers_refused(st), 1U);
    BOOST_CHECK_EQUAL(markers_of(st).size(), P8);
    BOOST_CHECK(markers_of(st).count(idw) == 0);
    BOOST_CHECK(find_item(st, idw) == nullptr);
    // A later claim of w is an ordinary claim (§7.1 row 8): a record, and another fetch.
    const auto fetches = fetches_of(s.host, s.node, idw);
    disclose_from(d, s.peers[4], idc, w.ids);
    st = s.host.stats(s.node);
    BOOST_CHECK(find_record(st, idw) != nullptr);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idw), fetches + 1);
}

BOOST_AUTO_TEST_SUITE_END()
