// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see the accompanying COPYING.
// §7.1's frames, contract v5.10 and v5.11, written from the text. Each case gives what it pins.
#include "../oracle/capture_model.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include <algorithm>
#include <map>
#include <optional>
#include <set>

using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace ow = oracle_wire;
namespace o = snowstorm_v2_oracle;

namespace {
constexpr std::uint32_t K37 = 37;
constexpr Time FAR = 100000000;
enum class Form { diff, peel };
const char *name_of(Form form) { return form == Form::diff ? "diff" : "peel"; }

/** One frame from one slot's peer: `raw` beyond the poll's A_cap is what it discloses. */
void send_frame(Driver &d, const PollRecord &poll, IdSet raw, Form form) {
    raw.insert(poll.a_cap.begin(), poll.a_cap.end());
    const PeerClaim claim{raw, raw, other_root(poll.poll.root)};
    d.send(poll, form == Form::diff ? diff_reply(poll, claim) : fallback_reply(poll.poll, claim, 128));
}
/** The output of `parent`, for spending alongside another outpoint. */
OutPointKey output_of(const TxHandle &parent) { return {parent->txid(), 0}; }
std::vector<OutPointKey> ordered(std::vector<OutPointKey> outpoints) {
    std::sort(outpoints.begin(), outpoints.end());
    return outpoints;
}

/** v5.41: the join route to an emptied W, which §7.1 row 2 leaves: "A body that joins a stored-IN or FINAL-in state is a
 * candidate at once and can change them". W={c} at K=37, and c is FINAL-in. x is the open twin of a Pending item under
 * the collision ID that is FINAL-in, awaiting admission and probation-marked, so it's outside Ref and row 2 joins x to it
 * (v5.40 T27_row_2_joins_a_live_pending_item). c spends x's only input, so the join makes two FINAL-in bodies in direct
 * conflict, and §8.5 keeps neither: W empties within the frame. `y` is open, and `z` is an ID nobody here holds. x's record
 * vetoes a freeze (§7.5), so the epoch can't end first. */
struct JoinLater {
    std::array<TxHandle, 2> pair;
    TxHandle c, x, y, z;
    Scripted s;
    Driver d;
    ShortId idc{}, idx{}, idy{}, idz{};
    JoinLater(std::uint64_t seed, std::optional<bool> y_below_x, std::function<void(Config &)> configure, bool request_cut = false, LinkOptions link = long_first_round())
        : pair(snowstorm::v2::test::recovery::collision_bodies()), c(std::make_shared<TestBody>(hash_from_seed(seed), hash_from_seed(seed + 1), std::vector<OutPointKey>{pair[1]->spent_inputs()[0]})),
          x(pair[1]), z(make_body(seed + 4)),
          s(seed, K37, 512, {c}, [configure](Config &config) {
                if (configure) configure(config);
                config.awaiting_admission_limit = 3600000000;
            }, link), d(s.host, s.node) {
        auto tip = tip_with({c}, 1);
        tip.key = snowstorm::v2::test::recovery::COLLISION_KEY;
        s.host.change_tip(s.node, tip);
        if (request_cut) s.host.cut_request(s.node);
        idc = s.host.id_of(s.node, c);
        idx = s.host.id_of(s.node, x);
        BOOST_REQUIRE_EQUAL(idx, snowstorm::v2::test::recovery::COLLISION_ID);
        y = pick_y(seed + 6000, y_below_x);
        idy = s.host.id_of(s.node, y);
        idz = s.host.id_of(s.node, z);
        // pair[0] is disclosed by every peer and voted, with c, to FINAL-in in four unanimous rounds. Its first donor's
        // not_found after that marks probation, and the next donor's admitted outcome, its TxAdmitted withheld, leaves the
        // record awaiting admission with pair[0]'s hash (§7.3).
        const IdSet holder{idc, idx};
        d.await();
        const auto polls = d.polls();
        for (const auto &poll : polls) {
            BodyRule rule;
            rule.body = pair[0];
            if (poll.peer == polls[0].peer) {
                rule.status = BodyStatus::not_found;
                rule.binding = BodyBinding::unbound;
                rule.result_delay = 3500;
            } else {
                rule.result_delay = 500;
                rule.deliver_admission = false;
            }
            s.host.body_rule(s.node, poll.peer, idx, rule);
        }
        for (unsigned round = 0; round < 4; ++round) {
            if (round) d.await();
            d.answer_diff(claimed(holder));
        }
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
            const auto st = h.stats(s.node);
            const auto *r = find_record(st, idx);
            return r != nullptr && r->state == RecordState::awaiting_admission && holds(st.probation, idx);
        }, s.host.now() + 16000000));
        const auto ready = s.host.stats(s.node);
        BOOST_REQUIRE(find_item(ready, idx)->finality == Finality::final_in);
        BOOST_REQUIRE(find_item(ready, idc)->finality == Finality::final_in);
        BOOST_REQUIRE(observed(ready, c).effective_in);
        d.await(120000000, 0);
        for (const auto &body : {x, y}) s.host.admit(s.node, body);
        BOOST_REQUIRE(observed(s.host.stats(s.node), x).body_class == BodyClass::open);
        BodyRule stalled;
        stalled.body = z;
        stalled.result_delay = FAR;
        stalled.deliver_admission = false;
        rule_all(s.host, s.node, s.peers, idz, stalled);
    }
    /** An open y whose ID is below or above x's, or any. */
    TxHandle pick_y(std::uint64_t seed, std::optional<bool> below) const {
        for (std::uint64_t i = 0; i < 4096; ++i) {
            auto body = make_body(seed + i);
            if (!below || (s.host.id_of(s.node, body) < idx) == *below) return body;
        }
        throw std::runtime_error("no such body found");
    }
    void rest_abstain() {
        const auto polls = d.polls();
        for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], abstain_reply(polls[i].poll, ow::RESOURCE_LIMITED));
    }
    std::uint64_t cuts() const { return s.host.stats(s.node).counters.cuts_performed; }
    void expect_end_of_frame() const {
        const auto st = s.host.stats(s.node);
        BOOST_CHECK(observed(st, x).body_class == BodyClass::active);
        BOOST_CHECK(observed(st, y).body_class == BodyClass::active);
        BOOST_REQUIRE(find_item(st, idy) != nullptr);
        BOOST_CHECK(find_item(st, idy)->preference == Preference::out);
        BOOST_CHECK(find_item(st, idx)->finality == Finality::final_in);
        BOOST_CHECK(!observed(st, y).effective_in);
        BOOST_CHECK(!observed(st, x).effective_in);
        BOOST_CHECK(!observed(st, c).effective_in);
        BOOST_CHECK(st.working_root == oracle_root({}));
        BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    }
};

/** Pending items joined by twins, under the ground collision pairs of recovery_support.h. Before a twin is admitted, each pair's
 * first hash is disclosed by every peer and voted, and its first donor's not_found marks probation, so the next donor's
 * admitted outcome, its TxAdmitted withheld, leaves the record awaiting admission and outside Ref (§7.3, §5.1). Its twin,
 * the pair's second hash with its own TxId and inputs, then sits in U, and a frame naming the ID joins it (§7.1 row 2). */
struct GroundJoin {
    TxHandle pending, twin;
    ShortId id{};
    GroundJoin(std::size_t pair, std::uint64_t seed, std::vector<OutPointKey> twin_inputs) {
        const auto &g = snowstorm::v2::test::recovery::GROUND_PAIRS.at(pair);
        std::sort(twin_inputs.begin(), twin_inputs.end());
        pending = std::make_shared<TestBody>(hash_from_seed(seed), snowstorm::v2::test::recovery::ground_hash(g.first, g.tag),
                                             std::vector<OutPointKey>{{hash_from_seed(seed + 1), 0}});
        twin = std::make_shared<TestBody>(hash_from_seed(seed + 2), snowstorm::v2::test::recovery::ground_hash(g.second, g.tag), std::move(twin_inputs));
        id = g.id;
    }
    /** Every peer's fetch of the pending body: the first donor fails after `delay`, the others admit it unnotified. */
    void rules(Host &host, NodeId node, const std::vector<PollRecord> &polls) const {
        for (const auto &poll : polls) {
            BodyRule rule;
            rule.body = pending;
            if (poll.peer == polls[0].peer) {
                rule.status = BodyStatus::not_found;
                rule.binding = BodyBinding::unbound;
                rule.result_delay = 3500;
            } else {
                rule.result_delay = 500;
                rule.deliver_admission = false;
            }
            host.body_rule(node, poll.peer, id, rule);
        }
    }
    bool ready(const Stats &st) const {
        const auto *r = find_record(st, id);
        return r != nullptr && r->state == RecordState::awaiting_admission && holds(st.probation, id);
    }
};
std::int64_t margin_of(const Stats &st, ShortId id) {
    const auto *item = find_item(st, id);
    if (!item) throw std::runtime_error("no item");
    return static_cast<std::int64_t>(item->count_in) - static_cast<std::int64_t>(item->count_out);
}
/** v5.41: W={c, e} at K=37 with a root run of one and an IN run on e. x, joined, conflicts c, and z, joined, conflicts x and has
 * an open parent q. z is admitted before x, so it has the lower incarnation and arrives first in a frame naming both (§8.5):
 * live FINAL-in, it holds x off, so x takes no role, and c keeps its role and its stored IN. By §8.5's order z, FINAL-in, is
 * kept first. x, stored IN, outranks c by margin but conflicts z. c, at margin 0, is kept, and closure then takes z out, so
 * a frame naming both leaves W as it was. x alone outranks c and changes W. With `x_spends_c` false, x spends a fresh
 * outpoint in place of c's, so it conflicts only z, and joined alone it adds to W. Margins outside a set are capped at 2 (§8.2), so the round that gives the root run has 23 MATCH, a's count,
 * and 14 slots asserting e alone: c counts OUT there (23 < t_in) and keeps IN at a tie, and x's item counts OUT too.
 * `w` is an open body for the two-frames case. */
struct Restore {
    TxHandle c, e, q, w;
    GroundJoin jx, jz;
    Scripted s;
    Driver d;
    ShortId idc{}, ide{}, idx{}, idz{}, idw{};
    const TxHandle &x() const { return jx.twin; }
    const TxHandle &z() const { return jz.twin; }
    static OutPointKey shared(std::uint64_t seed) { return {hash_from_seed(seed), 0}; }
    Restore(std::uint64_t seed, TxHandle open_w, bool x_spends_c = true, bool z_first = true)
        : c(make_body(seed)), e(make_body(seed + 1)), q(make_body(seed + 2)), w(std::move(open_w)),
          jx(0, seed + 10, {x_spends_c ? c->spent_inputs()[0] : shared(seed + 4), shared(seed + 3)}), jz(1, seed + 20, {shared(seed + 3), output_of(q)}),
          s(seed, K37, 512, {c, e}, [](Config &config) { config.awaiting_admission_limit = 3600000000; }, long_first_round()), d(s.host, s.node) {
        auto tip = tip_with({c, e}, 1);
        tip.key = snowstorm::v2::test::recovery::COLLISION_KEY;
        s.host.change_tip(s.node, tip);
        idc = s.host.id_of(s.node, c);
        ide = s.host.id_of(s.node, e);
        idx = s.host.id_of(s.node, x());
        idz = s.host.id_of(s.node, z());
        idw = s.host.id_of(s.node, w);
        BOOST_REQUIRE_EQUAL(idx, jx.id);
        BOOST_REQUIRE_EQUAL(s.host.id_of(s.node, jx.pending), jx.id);
        BOOST_REQUIRE_EQUAL(idz, jz.id);
        BOOST_REQUIRE_EQUAL(s.host.id_of(s.node, jz.pending), jz.id);
        // §8.2 outside a set: c 1:0, 2:0, 3:1 by the cap, then 15 YES counts OUT, 3:2. x's item counts IN at 26 to 4:2 (or
        // 3:1), with no run below the gate, and z's reaches FINAL-in. e stays IN at 30 with no run.
        const std::uint32_t c_yes[4] = {24, 24, 24, 15};
        for (unsigned round = 0; round < 4; ++round) {
            d.await();
            if (round == 0) {
                jx.rules(s.host, s.node, d.polls());
                jz.rules(s.host, s.node, d.polls());
            }
            vote(d, K37, {{idc, c_yes[round]}, {ide, 30}, {jx.id, 26}, {jz.id, K37}});
        }
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
            const auto st = h.stats(s.node);
            return jx.ready(st) && jz.ready(st);
        }, s.host.now() + 16000000));
        d.await();
        const auto polls = d.polls();
        for (std::size_t i = 0; i < polls.size(); ++i) {
            if (i < 23) {
                d.send(polls[i], match_reply(polls[i].poll, {idc, ide}));
            } else {
                auto claim = claimed({ide});
                claim.root = other_root(polls[i].poll.root);
                d.send(polls[i], diff_reply(polls[i], claim));
            }
        }
        const auto st = s.host.stats(s.node);
        BOOST_REQUIRE_EQUAL(st.root_run_length, 1U);
        BOOST_REQUIRE(find_item(st, idc)->preference == Preference::in);
        BOOST_REQUIRE_GE(find_item(st, ide)->run_length, 1U);
        BOOST_REQUIRE(find_item(st, jx.id)->preference == Preference::in);
        BOOST_REQUIRE(find_item(st, jx.id)->finality == Finality::none);
        BOOST_REQUIRE_GT(margin_of(st, jx.id), margin_of(st, idc));
        BOOST_REQUIRE(find_item(st, jz.id)->finality == Finality::final_in);
        d.await(120000000, 0);
        for (const auto &body : z_first ? std::vector<TxHandle>{q, z(), x(), w} : std::vector<TxHandle>{q, x(), z(), w}) s.host.admit(s.node, body);
        const auto opened = s.host.stats(s.node);
        BOOST_REQUIRE(observed(opened, x()).body_class == BodyClass::open);
        BOOST_REQUIRE(observed(opened, z()).body_class == BodyClass::open);
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §7.1, later IDs. Mutation: reading "idle" per ID leaves y open at the frame's end, and the first checks fail. A cut that doesn't
// come, or doesn't select y, fails the last ones.
BOOST_AUTO_TEST_CASE(T19_frame_later_ids_take_the_nonempty_column_and_the_cut_brings_them_back_in) {
    for (const auto form : {Form::diff, Form::peel}) {
        BOOST_TEST_CONTEXT(name_of(form)) {
            JoinLater r(19000 + static_cast<std::uint64_t>(form) * 10000, std::nullopt, {});
            const auto cuts = r.cuts();
            send_frame(r.d, r.d.polls().front(), {r.idx, r.idy}, form);
            r.expect_end_of_frame();
            BOOST_CHECK_EQUAL(r.cuts(), cuts); // Only a timer performs it.
            r.rest_abstain();
            BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return r.cuts() > cuts; }, r.s.host.now() + 30000000));
            const auto after = r.s.host.stats(r.s.node);
            BOOST_CHECK(observed(after, r.y).body_class == BodyClass::active);
            BOOST_CHECK(find_item(after, r.idy)->preference == Preference::in);
            BOOST_CHECK(observed(after, r.y).effective_in);
        }
    }
}

// §7.1, order. REPLY_DIFF's list is ascending on the wire, and a peel's isn't, so the two forms are the two orders, and y is
// tried on both sides of x. Mutation: a frame read in the order given leaves y's class to depend on the form or on the IDs.
BOOST_AUTO_TEST_CASE(T19_frame_order_gives_the_same_classes_w_root_and_due_cut) {
    for (const bool below : {false, true}) {
        std::vector<std::tuple<BodyClass, BodyClass, snowstorm::Root>> seen;
        for (const auto form : {Form::diff, Form::peel}) {
            BOOST_TEST_CONTEXT(name_of(form) << " below=" << below) {
                JoinLater r(19200 + static_cast<std::uint64_t>(below), below, {});
                const auto cuts = r.cuts();
                send_frame(r.d, r.d.polls().front(), {r.idx, r.idy}, form);
                r.expect_end_of_frame();
                const auto st = r.s.host.stats(r.s.node);
                seen.emplace_back(observed(st, r.x).body_class, observed(st, r.y).body_class, st.working_root);
                r.rest_abstain();
                BOOST_CHECK(r.s.host.run_until([&](const Host &h) { return r.cuts() > cuts; }, r.s.host.now() + 30000000));
            }
        }
        BOOST_CHECK(seen[0] == seen[1]);
    }
}

// §7.1, order at a quota. max_donor_claims fill as the frame goes, and IDs are tested ascending, so the lowest get records and the
// highest are refused, in both forms. Mutation: peel order at the quota refuses other IDs. It's a sort, so the peel form shows it.
BOOST_AUTO_TEST_CASE(T19_frame_crossing_a_donor_quota_refuses_the_same_ids_in_both_orders) {
    std::map<Form, std::set<ShortId>> refused;
    for (const auto form : {Form::diff, Form::peel}) {
        BOOST_TEST_CONTEXT(name_of(form)) {
            const auto c = make_body(19300);
            Scripted s(19300, K37 + 1, 32, {c}, {});
            Driver d(s.host, s.node);
            const auto limit = s.host.stats(s.node).limits.max_donor_claims;
            BOOST_REQUIRE_LE(limit, 64U);
            std::set<ShortId> ids;
            for (std::uint64_t i = 0; i < limit + 4; ++i) {
                const auto body = make_body(19400 + i);
                const auto id = s.host.id_of(s.node, body);
                ids.insert(id);
                BodyRule stalled;
                stalled.body = body;
                stalled.result_delay = FAR;
                stalled.deliver_admission = false;
                rule_all(s.host, s.node, s.peers, id, stalled);
            }
            d.await(120000000, 0);
            const auto before = s.host.stats(s.node).counters.donor_quota_refusals;
            send_frame(d, d.polls().front(), IdSet(ids.begin(), ids.end()), form);
            const auto after = s.host.stats(s.node);
            BOOST_CHECK_EQUAL(after.counters.donor_quota_refusals, before + 4);
            for (const auto id : ids) {
                if (find_record(after, id) == nullptr) refused[form].insert(id);
            }
            // The highest four.
            std::set<ShortId> highest;
            auto it = ids.rbegin();
            for (unsigned i = 0; i < 4; ++i, ++it) highest.insert(*it);
            BOOST_CHECK(refused[form] == highest);
        }
    }
    BOOST_CHECK(refused[Form::diff] == refused[Form::peel]);
}

// §7.1 v5.12, order at max_pending: row 8's records fill as the frame goes, ascending, so the highest IDs are refused, in both forms.
// Two other donors fill most of P first, below their own claim limit. Mutation: peel order at the limit refuses other IDs.
BOOST_AUTO_TEST_CASE(T19_frame_crossing_max_pending_refuses_the_same_ids_in_both_orders) {
    std::map<Form, std::set<ShortId>> refused;
    for (const auto form : {Form::diff, Form::peel}) {
        BOOST_TEST_CONTEXT(name_of(form)) {
            const auto c = make_body(19350);
            Scripted s(19350, K37 + 1, 1, {c}, {});
            Driver d(s.host, s.node);
            const auto limits = s.host.stats(s.node).limits;
            const auto room = limits.max_pending - 1; // c's ID holds no reservation; one left for the frame below.
            const auto stall = [&](std::uint64_t seed) {
                const auto body = make_body(seed);
                const auto id = s.host.id_of(s.node, body);
                BodyRule stalled;
                stalled.body = body;
                stalled.result_delay = FAR;
                stalled.deliver_admission = false;
                rule_all(s.host, s.node, s.peers, id, stalled);
                return id;
            };
            d.await(120000000, 0);
            auto polls = d.polls();
            BOOST_REQUIRE_GE(polls.size(), 3U);
            // Fill to `room - 4` through donors 1 and 2, each under its claim limit.
            std::uint64_t filled = 0, seed = 19360;
            IdSet held; // What donor 0 also holds, so its frame differs from Ref only by its own IDs.
            for (std::size_t donor = 1; donor <= 2; ++donor) {
                IdSet ids;
                for (; ids.size() < (room - 4) / 2 + (donor == 2 ? (room - 4) % 2 : 0); ++seed) ids.insert(stall(seed));
                BOOST_REQUIRE_LE(ids.size(), limits.max_donor_claims);
                send_frame(d, polls[donor], ids, Form::diff);
                filled += ids.size();
                held.insert(ids.begin(), ids.end());
            }
            BOOST_REQUIRE_EQUAL(s.host.stats(s.node).records.size(), filled);
            const auto before = s.host.stats(s.node).counters.recovery_records_refused;
            std::set<ShortId> ids;
            for (unsigned i = 0; i < 8; ++i, ++seed) ids.insert(stall(seed + 1000));
            BOOST_REQUIRE_LE(ids.size(), limits.max_donor_claims);
            // A fallback peels against Ref, which holds the filled records, so donor 0 holds those too. A DIFF names only its own.
            IdSet named(ids.begin(), ids.end());
            if (form == Form::peel) named.insert(held.begin(), held.end());
            send_frame(d, polls[0], named, form);
            const auto after = s.host.stats(s.node);
            const auto taken = limits.max_pending - filled;
            BOOST_CHECK_EQUAL(after.records.size(), limits.max_pending);
            BOOST_CHECK_EQUAL(after.counters.recovery_records_refused, before + (ids.size() - taken));
            for (const auto id : ids) {
                if (find_record(after, id) == nullptr) refused[form].insert(id);
            }
            std::set<ShortId> highest;
            auto it = ids.rbegin();
            for (std::size_t i = 0; i < ids.size() - taken; ++i, ++it) highest.insert(*it);
            BOOST_CHECK(refused[form] == highest);
        }
    }
    BOOST_CHECK(refused[Form::diff] == refused[Form::peel]);
}

// §7.1: "An idle frame stays idle". Mutation: reading the nonempty column activates y or targets z.
BOOST_AUTO_TEST_CASE(T19_frame_starting_idle_keeps_every_id_in_the_idle_column) {
    const auto y = make_body(19500), z = make_body(19501);
    Scripted s(19500, K37 + 1, 256, {}, [](Config &config) {
        config.min_cut_interval = 60000000;
    });
    s.host.run_for(1000);
    BOOST_REQUIRE(s.host.stats(s.node).idle);
    s.host.admit(s.node, y);
    const auto idy = s.host.id_of(s.node, y), idz = s.host.id_of(s.node, z);
    BodyRule stalled;
    stalled.body = z;
    stalled.result_delay = FAR;
    stalled.deliver_admission = false;
    rule_all(s.host, s.node, s.peers, idz, stalled);
    const auto st = s.host.stats(s.node);
    ow::Poll poll;
    poll.header = {st.tip_context, st.epoch, st.prefix_root, 919001};
    poll.nonce[0] = 0x19;
    poll.root = other_root(st.working_root);
    const std::set<std::uint64_t> raw{idy, idz};
    poll.set_size = raw.size();
    poll.mode = 0;
    poll.n = 32;
    poll.cells = snowstorm_oracle::encode(raw, 0, poll.n);
    s.host.inject(s.node, s.peers.front(), ow::encode(ow::Message{poll}));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK(after.idle);
    BOOST_CHECK(observed(after, y).body_class == BodyClass::open);
    const auto *record = find_record(after, idz);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
    BOOST_CHECK(find_item(after, idz) == nullptr);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idz), 1U);
}

// §7.1: a row 8 ID in the later-IDs frame gets a targeted record and a FetchBody, and the cut makes the record dormant.
// Mutation: per-ID "idle" makes it dormant at once. A record kept targeted through the cut fails the last check.
BOOST_AUTO_TEST_CASE(T19_frame_row_8_id_is_targeted_then_dormant_after_the_cut) {
    JoinLater r(19600, false, {});
    const auto cuts = r.cuts();
    send_frame(r.d, r.d.polls().front(), {r.idx, r.idy, r.idz}, Form::diff);
    r.expect_end_of_frame();
    const auto st = r.s.host.stats(r.s.node);
    const auto *targeted = find_record(st, r.idz);
    BOOST_REQUIRE(targeted != nullptr);
    BOOST_CHECK_EQUAL(targeted->recovery_epoch, st.epoch);
    BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, r.idz), 1U);
    r.rest_abstain();
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return r.cuts() > cuts; }, r.s.host.now() + 30000000));
    const auto after = r.s.host.stats(r.s.node);
    const auto *dormant = find_record(after, r.idz);
    BOOST_REQUIRE(dormant != nullptr);
    BOOST_CHECK_EQUAL(dormant->recovery_epoch, 0U);
    BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, r.idz), 1U);
}

// §§7.1, 8.6: a frame that changes W and restores it leaves both runs. One that leaves W changed clears them. Mutation: a recompute per
// ID clears the first. No recompute, or a comparison of nothing, leaves the second.
BOOST_AUTO_TEST_CASE(T19_frame_restoring_w_keeps_the_runs_and_one_that_changes_it_clears_them) {
    { // v5.41: z arrives first and holds x off, so c keeps its role; z is kept over x and leaves by closure, so W is {c, e} at
      // the frame's end.
        Restore r(19700, make_body(19705));
        const auto before = r.s.host.stats(r.s.node);
        const auto run = find_item(before, r.ide)->run_length;
        const auto root = before.working_root;
        send_frame(r.d, r.d.polls().front(), {r.idx, r.idz}, Form::diff);
        const auto after = r.s.host.stats(r.s.node);
        BOOST_CHECK(after.working_root == root);
        BOOST_CHECK(observed(after, r.c).effective_in);
        BOOST_CHECK_EQUAL(after.root_run_length, 1U);
        BOOST_CHECK_EQUAL(find_item(after, r.ide)->run_length, run);
        BOOST_CHECK(observed(after, r.z()).body_class == BodyClass::active);
        BOOST_CHECK(observed(after, r.x()).body_class == BodyClass::active);
        BOOST_CHECK(!observed(after, r.x()).effective_in);
        BOOST_CHECK(!observed(after, r.z()).effective_in);
    }
    { // x alone: W is {x, e}.
        Restore r(19710, make_body(19715));
        const auto root = r.s.host.stats(r.s.node).working_root;
        send_frame(r.d, r.d.polls().front(), {r.idx}, Form::diff);
        const auto after = r.s.host.stats(r.s.node);
        BOOST_CHECK(after.working_root != root);
        BOOST_CHECK(observed(after, r.x()).effective_in);
        BOOST_CHECK(!observed(after, r.c).effective_in);
        BOOST_CHECK_EQUAL(after.root_run_length, 0U);
        BOOST_CHECK_EQUAL(find_item(after, r.idc)->run_length, 0U);
    }
}

// v5.41 §8.5: "the activations of one disclosure frame ... arrive in the order the host admitted them, lower incarnation then
// lower TxKey". With x admitted before z, a frame naming both activates x first: stored IN, not held off, since z isn't yet
// a live FINAL-in body, it takes the role from c and from the open z (event 2), and c "is stored OUT". z then arrives
// FINAL-in and takes the role from x, which stays stored IN, since "the body taking the role is FINAL-in". z is kept over x
// and leaves by closure, and c is no candidate, so W is {e}. Mutation: activating by key or in frame order, z first, holds
// x off and leaves c IN and in W; a displacement that doesn't store OUT keeps c in W.
BOOST_AUTO_TEST_CASE(T19_a_frame_activating_x_before_z_stores_c_out_and_z_then_takes_the_role_from_x) {
    Restore r(19720, make_body(19725), true, false);
    const auto before = r.s.host.stats(r.s.node);
    BOOST_REQUIRE_LT(observed(before, r.x()).incarnation, observed(before, r.z()).incarnation);
    BOOST_REQUIRE(is_incumbent(observed(before, r.c)));
    const auto root = before.working_root;
    send_frame(r.d, r.d.polls().front(), {r.idz, r.idx}, Form::diff);
    const auto after = r.s.host.stats(r.s.node);
    BOOST_CHECK(observed(after, r.x()).body_class == BodyClass::active);
    BOOST_CHECK(observed(after, r.z()).body_class == BodyClass::active);
    BOOST_CHECK(find_item(after, r.idc)->preference == Preference::out);
    BOOST_CHECK(!is_incumbent(observed(after, r.c)));
    BOOST_CHECK(is_incumbent(observed(after, r.z())));
    BOOST_CHECK(!is_incumbent(observed(after, r.x())));
    BOOST_CHECK(find_item(after, r.idx)->preference == Preference::in);
    BOOST_CHECK(!observed(after, r.c).effective_in);
    BOOST_CHECK(!observed(after, r.x()).effective_in);
    BOOST_CHECK(!observed(after, r.z()).effective_in);
    BOOST_CHECK(observed(after, r.e).effective_in);
    BOOST_CHECK(after.working_root != root);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
}

// v5.41 §§7.1, 8.5, two frames in separate replies. As in Restore, z has the lower incarnation, so a frame naming both
// arrives z first and leaves c IN. Here x's frame comes first: "The open bodies row 2 selects are made active at the
// frame's end", and z, activated by a later frame, "is still open at an earlier one's arrival and holds nothing off then".
// So x takes the role from c, which is stored OUT, and x is kept. z's frame then makes z active, FINAL-in, and it takes the
// role from x, which stays stored IN; z leaves by closure, so W is {e}. Mutation: ordering the two frames' activations by
// incarnation across both, as one batch, holds x off and leaves c IN and in W.
BOOST_AUTO_TEST_CASE(T19_a_later_frame_activating_z_finds_x_already_holding_the_role) {
    Restore r(19740, make_body(19745), true, true);
    const auto before = r.s.host.stats(r.s.node);
    BOOST_REQUIRE_GT(observed(before, r.x()).incarnation, observed(before, r.z()).incarnation);
    BOOST_REQUIRE(is_incumbent(observed(before, r.c)));
    const auto root = before.working_root;
    const auto polls = r.d.polls();
    send_frame(r.d, polls[0], {r.idx}, Form::diff);
    const auto mid = r.s.host.stats(r.s.node);
    BOOST_CHECK(observed(mid, r.x()).body_class == BodyClass::active);
    BOOST_CHECK(observed(mid, r.z()).body_class == BodyClass::open);
    BOOST_CHECK(is_incumbent(observed(mid, r.x())));
    BOOST_CHECK(!is_incumbent(observed(mid, r.c)));
    BOOST_CHECK(find_item(mid, r.idc)->preference == Preference::out);
    BOOST_CHECK(observed(mid, r.x()).effective_in);
    BOOST_CHECK(!observed(mid, r.c).effective_in);
    send_frame(r.d, polls[1], {r.idz}, Form::diff);
    const auto after = r.s.host.stats(r.s.node);
    BOOST_CHECK(observed(after, r.z()).body_class == BodyClass::active);
    BOOST_CHECK(is_incumbent(observed(after, r.z())));
    BOOST_CHECK(!is_incumbent(observed(after, r.x())));
    BOOST_CHECK(!is_incumbent(observed(after, r.c)));
    BOOST_CHECK(find_item(after, r.idc)->preference == Preference::out);
    BOOST_CHECK(find_item(after, r.idx)->preference == Preference::in);
    BOOST_CHECK(!observed(after, r.c).effective_in);
    BOOST_CHECK(!observed(after, r.x()).effective_in);
    BOOST_CHECK(!observed(after, r.z()).effective_in);
    BOOST_CHECK(observed(after, r.e).effective_in);
    BOOST_CHECK(after.working_root != root);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
}

// §§7.1, 8.6: a frame that blocks a bucket's contributing body changes ρ and clears the root run. v5.41: only a row 2 join can do
// it. The set {b0, b1, d} has one spender that shares only b0's outpoint: x, the twin of a FINAL-in Pending item under a second
// colliding ID (GroundJoin), joins it and is kept ahead of the bucket, which isn't FINAL, so b0 is blocked, and closure then
// takes x out through its open parent. Mutation: no comparison at the frame's end keeps the run. A blocked contributor read
// as ineligible lets b1 take over, and fails the last two checks.
BOOST_AUTO_TEST_CASE(T19_frame_blocking_a_contributing_bucket_twin_clears_the_root_run) {
    using namespace snowstorm::v2::test::recovery;
    const auto [plain0, plain1] = collision_bodies();
    const bool first_lower = key_of(plain0) < key_of(plain1);
    const auto &low = first_lower ? plain0 : plain1;
    const auto &high = first_lower ? plain1 : plain0;
    const auto o_low = low->spent_inputs()[0], o_high = high->spent_inputs()[0];
    const auto q = make_body(19801);
    const GroundJoin jx(0, 19810, {o_low, output_of(q)});
    const auto &x = jx.twin;
    const auto other = make_spender(19820, ordered({o_low, o_high}));
    Host host(19800);
    auto tip = default_tip();
    tip.key = COLLISION_KEY;
    tip.surviving = {low, high, other};
    auto config = default_config(512, 19800);
    no_min_time(config);
    config.awaiting_admission_limit = 3600000000;
    const auto node = host.add_node(std::move(config), tip);
    for (std::uint32_t i = 0; i <= K37; ++i) host.connect_wire(node, silent_peer(), long_first_round());
    Driver d(host, node);
    const auto idd = host.id_of(node, other), idx = host.id_of(node, x);
    BOOST_REQUIRE_EQUAL(idx, jx.id);
    BOOST_REQUIRE_EQUAL(host.id_of(node, jx.pending), jx.id);
    // §8.2 in a set: 24 YES of 37 keeps the bucket IN with no run, below the gate, so it doesn't reach FINAL. `other` stays
    // stored OUT. x's item reaches FINAL-in.
    for (unsigned round = 0; round < 4; ++round) {
        d.await();
        if (round == 0) jx.rules(host, node, d.polls());
        vote(d, K37, {{COLLISION_ID, 24}, {idd, 0}, {jx.id, K37}});
    }
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return jx.ready(h.stats(node)); }, host.now() + 16000000));
    BOOST_REQUIRE(find_item(host.stats(node), jx.id)->finality == Finality::final_in);
    BOOST_REQUIRE(find_item(host.stats(node), COLLISION_ID)->finality == Finality::none);
    const auto low_root = oracle_root({key_of(low)});
    BOOST_REQUIRE(host.stats(node).working_root == low_root);
    d.await();
    d.answer_match({COLLISION_ID});
    BOOST_REQUIRE_EQUAL(host.stats(node).root_run_length, 1U);
    BOOST_REQUIRE(find_item(host.stats(node), COLLISION_ID)->finality == Finality::none);
    d.await(120000000, 0);
    host.admit(node, q);
    host.admit(node, x);
    BOOST_REQUIRE(observed(host.stats(node), x).body_class == BodyClass::open);
    send_frame(d, d.polls().front(), {idx}, Form::diff);
    const auto after = host.stats(node);
    BOOST_CHECK(observed(after, x).body_class == BodyClass::active);
    BOOST_CHECK(!observed(after, x).effective_in);
    BOOST_CHECK(after.working_root != low_root);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    // v5.12 §8.5's eligible: the conflict step doesn't change it, so the higher twin doesn't take over and the ID goes to X.
    BOOST_CHECK(!observed(after, high).effective_in);
    BOOST_CHECK(holds(after.exclusions, COLLISION_ID));
}

// §7.1: with auto_cut off the later IDs stay active stored OUT until a requested cut. Mutation: a cut without a request, or a
// move to IN without a cut, fails the wait.
BOOST_AUTO_TEST_CASE(T19_frame_later_ids_wait_for_a_request_with_auto_cut_off) {
    JoinLater r(19900, false, [](Config &config) {
        config.auto_cut = false;
    }, true);
    const auto cuts = r.cuts();
    send_frame(r.d, r.d.polls().front(), {r.idx, r.idy}, Form::diff);
    r.expect_end_of_frame();
    r.rest_abstain();
    r.s.host.run_for(20000000);
    auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(r.cuts(), cuts);
    BOOST_CHECK(observed(st, r.y).body_class == BodyClass::active);
    BOOST_CHECK(find_item(st, r.idy)->preference == Preference::out);
    r.s.host.cut_request(r.s.node);
    st = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(r.cuts(), cuts + 1);
    BOOST_CHECK(find_item(st, r.idy)->preference == Preference::in);
    BOOST_CHECK(observed(st, r.y).effective_in);
}

// §5.4: "An item in A with W empty loses its state at the next performed cut". Since v5.12 a cut that returns a body runs at the
// next TimerFired whatever min_cut_interval is, and the frame's own round can't vote on y, which its polls didn't cover. So with
// auto_cut on, y can't gain a vote before the cut, and this arm checks that the cut comes first. Votes before a cut need it held
// back, which auto_cut off does until EpochCutRequest, and that cut discards them. Mutation: keeping the item across the cut keeps
// the counter. Holding a returning cut to the 1 s interval lets a round open first, and fails the first arm.
BOOST_AUTO_TEST_CASE(T19_frame_votes_before_the_cut_are_discarded_by_it) {
    // The rest of the frame's round abstains: a vote for c there would put it back in W, and no cut would be due.
    const auto rest_without_y = [](JoinLater &r, const std::vector<PollRecord> &polls) {
        for (std::size_t i = 1; i < polls.size(); ++i) r.d.send(polls[i], abstain_reply(polls[i].poll, ow::RESOURCE_LIMITED));
    };
    { // auto_cut on, interval 1 s: the next timer cuts, before any round can vote on y.
        JoinLater r(19950, false, [](Config &config) {
            config.min_cut_interval = 1000000;
        });
        const auto cuts = r.cuts();
        const auto polls = r.d.polls();
        send_frame(r.d, polls.front(), {r.idx, r.idy}, Form::diff);
        r.expect_end_of_frame();
        rest_without_y(r, polls);
        BOOST_REQUIRE_EQUAL(r.cuts(), cuts);
        BOOST_CHECK_EQUAL(find_item(r.s.host.stats(r.s.node), r.idy)->count_out, 0U);
        BOOST_REQUIRE(!r.s.host.stats(r.s.node).round.open);
        BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return r.cuts() > cuts || h.stats(r.s.node).round.open; }, r.s.host.now() + 60000000));
        BOOST_CHECK_EQUAL(r.cuts(), cuts + 1);
        BOOST_CHECK_LT(r.s.host.now(), polls.front().sent + 1000000);
    }
    { // auto_cut off: y gains votes in later rounds, and the requested cut discards them.
        JoinLater r(19960, false, [](Config &config) {
            config.auto_cut = false;
            config.min_cut_interval = 1000000;
        }, true);
        const auto cuts = r.cuts();
        const auto polls = r.d.polls();
        send_frame(r.d, polls.front(), {r.idx, r.idy}, Form::diff);
        r.expect_end_of_frame();
        rest_without_y(r, polls);
        r.d.await();
        vote(r.d, K37, {{r.idy, 0}});
        auto st = r.s.host.stats(r.s.node);
        BOOST_REQUIRE_EQUAL(r.cuts(), cuts);
        BOOST_REQUIRE_GE(find_item(st, r.idy)->count_out, 1U);
        r.s.host.cut_request(r.s.node);
        BOOST_REQUIRE_EQUAL(r.cuts(), cuts + 1);
        st = r.s.host.stats(r.s.node);
        if (const auto *item = find_item(st, r.idy)) {
            BOOST_CHECK_EQUAL(item->count_in, 0U);
            BOOST_CHECK_EQUAL(item->count_out, 0U);
        }
    }
}

namespace {
/** §6.8 leaves the fallback's length to the policy: this one asks for all the room, so the fallback outruns the cells a poll reads. */
class WholeRoom final : public SizingPolicy {
public:
    void record(const SizingSample &) noexcept override {}
    PollShape next_poll(const RoundSizingSummary &, std::uint64_t, std::uint64_t cap) noexcept override { return {PollMode::prefix, std::min<std::uint64_t>(cap, 1)}; }
    std::uint64_t fallback_cells(const FallbackInput &, std::uint64_t cap) const noexcept override { return cap; }
    void on_epoch_rollover() noexcept override {}
    void on_tip_reset(std::uint64_t, std::uint64_t) noexcept override {}
};
} // namespace

// §6.4 step 7: a poll that peels and then can't pay for its fallback makes no frame: abstain, no fetch, no Ref change and no row 2.
// With budget the same poll does start them. A balance that pays the poll's cost and not the extension gets here, so a charge
// that stays tells this abstention from step 4's. Mutation: effects applied before the fallback is paid fail the last three.
BOOST_AUTO_TEST_CASE(T19_a_poll_that_abstains_after_peeling_makes_no_frame) {
    struct Outcome {
        bool abstained{}, replied{};
        std::uint64_t charged{}, fetches{}, active{}, records{};
        std::vector<ShortId> advertised, before;
    };
    std::vector<TxHandle> mine, theirs;
    for (unsigned i = 0; i < 128; ++i) mine.push_back(make_body(20000 + i));
    for (unsigned i = 0; i < 24; ++i) theirs.push_back(make_body(20200 + i));
    const auto ask = [&](bool rich, std::uint64_t m) {
        Scripted s(20000, K37 + 1, 512, mine, [rich](Config &config) {
            config.sizing_policy = std::make_shared<WholeRoom>();
            if (!rich) return;
            config.responder_budget.peer_units_per_second = std::uint64_t{1} << 40;
            config.responder_budget.peer_burst_units = std::uint64_t{1} << 40;
            config.responder_budget.node_units_per_second = std::uint64_t{1} << 40;
            config.responder_budget.node_burst_units = std::uint64_t{1} << 40;
        });
        if (rich) s.host.run_for(1000000); // The node reads no clock, so the poll brings in the refill. A new connection starts at C.
        for (unsigned i = 0; i < theirs.size() / 2; ++i) s.host.admit(s.node, theirs[i]);
        std::set<std::uint64_t> raw;
        for (const auto &body : mine) raw.insert(s.host.id_of(s.node, body));
        for (const auto &body : theirs) raw.insert(s.host.id_of(s.node, body));
        for (unsigned i = theirs.size() / 2; i < theirs.size(); ++i) {
            BodyRule stalled;
            stalled.body = theirs[i];
            stalled.result_delay = FAR;
            stalled.deliver_admission = false;
            rule_all(s.host, s.node, s.peers, s.host.id_of(s.node, theirs[i]), stalled);
        }
        const auto st = s.host.stats(s.node);
        const auto peer = s.peers.front();
        ow::Poll poll;
        poll.header = {st.tip_context, st.epoch, st.prefix_root, 920001};
        poll.nonce[0] = 0x20;
        poll.root = other_root(st.working_root);
        poll.set_size = raw.size();
        poll.mode = 0;
        poll.n = m;
        poll.cells = snowstorm_oracle::encode(raw, 0, m);
        const auto budget = peer_of(st, peer)->responder_budget;
        s.host.inject(s.node, peer, ow::encode(ow::Message{poll}));
        Outcome out;
        const auto after = s.host.stats(s.node);
        out.charged = budget - peer_of(after, peer)->responder_budget;
        for (const auto &send : sends_in(s.host.last_actions(s.node))) {
            if (send.peer != peer) continue;
            const auto parsed = ow::parse(send.bytes);
            if (parsed.verdict != ow::Verdict::ok) continue;
            if (const auto *abstain = std::get_if<ow::Abstain>(&*parsed.message)) out.abstained = abstain->reason == ow::RESOURCE_LIMITED;
            if (std::holds_alternative<ow::Reply>(*parsed.message)) out.replied = true;
        }
        for (const auto &body : theirs) {
            const auto id = s.host.id_of(s.node, body);
            out.fetches += fetches_of(s.host, s.node, id);
            out.records += find_record(after, id) != nullptr ? 1 : 0;
        }
        for (unsigned i = 0; i < theirs.size() / 2; ++i) out.active += observed(after, theirs[i]).body_class == BodyClass::active ? 1 : 0;
        out.advertised = after.advertised_ids;
        out.before = st.advertised_ids;
        return out;
    };
    bool found = false;
    for (std::uint64_t m = 4; m <= 128 && !found; m += 4) {
        const auto paid = ask(true, m);
        if (!paid.replied || paid.fetches == 0 || paid.active == 0) continue;
        const auto low = ask(false, m);
        if (!low.abstained || low.charged == 0) continue;
        found = true;
        BOOST_CHECK_EQUAL(low.fetches, 0U);
        BOOST_CHECK_EQUAL(low.records, 0U);
        BOOST_CHECK_EQUAL(low.active, 0U);
        BOOST_CHECK(low.advertised == low.before);
    }
    BOOST_CHECK(found);
}

namespace {
/** A prefix length over `both` at which a peel gets nothing, while with `known` in Ref it peels the rest. A cell decodes one or
 * two items (§6.8), so it takes three IDs to stick. */
std::optional<std::uint64_t> cells_for_rescue(const std::set<std::uint64_t> &both, std::uint64_t known) {
    std::set<std::uint64_t> rest = both;
    rest.erase(known);
    for (std::uint64_t m = 1; m <= 32; ++m) {
        std::vector<std::uint64_t> indices;
        for (std::uint64_t i = 0; i < m; ++i) indices.push_back(i);
        const auto alone = o::capture::peel(snowstorm_oracle::encode(both, 0, m), indices, {});
        const auto after = o::capture::peel(snowstorm_oracle::encode(rest, 0, m), indices, {});
        if (!alone.complete && !alone.contradiction && alone.partial.positive.empty() && after.complete) return m;
    }
    return std::nullopt;
}
} // namespace

// §7.1, two frames. A reply's frame and a rescue's in one apply each apply §§8.5 and 8.6 for themselves. Mutation: taking the two as one
// frame keeps the run in the first part, and takes the nonempty column in the second.
BOOST_AUTO_TEST_CASE(T19_two_frames_in_one_apply_read_w_as_the_first_left_it) {
    { // v5.41: the reply's frame joins x, which conflicts only z and adds to W, and the rescue's joins z, which takes the role
        // from x, is kept over it and leaves by closure, so W is as it was: the run stays cleared. An x spending c's input would
        // take c's role and store c OUT (§8.5), and W couldn't return.
        // The rescue decodes z and w only with a w whose ID leaves them alone in some cell, so w is searched for first.
        const auto key = snowstorm::v2::test::recovery::COLLISION_KEY;
        const auto idx = snowstorm::v2::test::recovery::GROUND_PAIRS[0].id, idz = snowstorm::v2::test::recovery::GROUND_PAIRS[1].id;
        std::optional<std::uint64_t> found, cells;
        for (std::uint64_t seed = 21005; seed < 21005 + 4096 && !found; ++seed) {
            const auto idw = o::short_id(key.k0, key.k1, make_body(seed)->tx_hash());
            if ((cells = cells_for_rescue({idx, idz, idw}, idx))) found = seed;
        }
        BOOST_REQUIRE(found.has_value());
        Restore r(21000, make_body(*found), false);
        const auto root = r.s.host.stats(r.s.node).working_root;
        const auto polls = r.d.polls();
        IdSet raw(polls[1].a_cap.begin(), polls[1].a_cap.end());
        raw.insert(r.idx);
        raw.insert(r.idz);
        raw.insert(r.idw);
        // Undecodable on arrival: neither ID is alone in any cell.
        r.d.send(polls[1], fallback_reply(polls[1].poll, PeerClaim{raw, raw, other_root(polls[1].poll.root)}, *cells));
        BOOST_REQUIRE(observed(r.s.host.stats(r.s.node), r.z()).body_class == BodyClass::open);
        r.s.host.run_for(Config{}.rescue_interval);
        send_frame(r.d, polls[0], {r.idx}, Form::diff);
        const auto after = r.s.host.stats(r.s.node);
        BOOST_REQUIRE(observed(after, r.z()).body_class == BodyClass::active); // The rescue ran in this apply.
        BOOST_CHECK(after.working_root == root);
        BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    }
    { // The reply's frame empties W, so the rescue's IDs take the idle column: an open body stays open, and a row 8 ID gets a dormant record.
        bool built = false;
        for (std::uint64_t seed = 31000; seed < 31000 + 64 * 400 && !built; seed += 400) {
            JoinLater r(seed, false, {});
            const auto m = cells_for_rescue({r.idx, r.idz, r.idy}, r.idx);
            if (!m) continue;
            built = true;
            const auto polls = r.d.polls();
            IdSet raw(polls[1].a_cap.begin(), polls[1].a_cap.end());
            raw.insert(r.idx);
            raw.insert(r.idz);
            raw.insert(r.idy);
            r.d.send(polls[1], fallback_reply(polls[1].poll, PeerClaim{raw, raw, other_root(polls[1].poll.root)}, *m));
            BOOST_REQUIRE(find_record(r.s.host.stats(r.s.node), r.idz) == nullptr);
            r.s.host.run_for(Config{}.rescue_interval);
            send_frame(r.d, polls[0], {r.idx}, Form::diff);
            const auto after = r.s.host.stats(r.s.node);
            const auto *record = find_record(after, r.idz);
            BOOST_REQUIRE(record != nullptr); // The rescue ran in this apply.
            BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
            BOOST_CHECK(find_item(after, r.idz) == nullptr);
            BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, r.idz), 1U);
            BOOST_CHECK(observed(after, r.y).body_class == BodyClass::open);
            BOOST_CHECK(find_item(after, r.idy) == nullptr);
        }
        BOOST_CHECK(built);
    }
}

// v5.41 §§7.1, 8.5, two frames in one apply, where their order moves a role. As T19_two_frames' first part, but x spends c's
// input. The reply's frame makes x active while z is still open, so x takes the role from c, which "is stored OUT", and the
// rescue's frame then makes z active, FINAL-in, and it takes the role from x, which stays stored IN; z leaves by closure,
// so W is {e}. z has the lower incarnation, so one batch of both, by incarnation, would hold x off and leave c IN and in W.
// Mutation: a rescue applied before the reply's frame, or with it as one frame, leaves c IN.
BOOST_AUTO_TEST_CASE(T19_a_rescue_after_a_reply_frame_finds_x_holding_the_role_it_took_from_c) {
    const auto key = snowstorm::v2::test::recovery::COLLISION_KEY;
    const auto idx = snowstorm::v2::test::recovery::GROUND_PAIRS[0].id, idz = snowstorm::v2::test::recovery::GROUND_PAIRS[1].id;
    std::optional<std::uint64_t> found, cells;
    for (std::uint64_t seed = 21405; seed < 21405 + 4096 && !found; ++seed) {
        const auto idw = o::short_id(key.k0, key.k1, make_body(seed)->tx_hash());
        if ((cells = cells_for_rescue({idx, idz, idw}, idx))) found = seed;
    }
    BOOST_REQUIRE(found.has_value());
    Restore r(21400, make_body(*found), true);
    const auto before = r.s.host.stats(r.s.node);
    BOOST_REQUIRE_GT(observed(before, r.x()).incarnation, observed(before, r.z()).incarnation);
    BOOST_REQUIRE(is_incumbent(observed(before, r.c)));
    const auto root = before.working_root;
    const auto polls = r.d.polls();
    IdSet raw(polls[1].a_cap.begin(), polls[1].a_cap.end());
    raw.insert(r.idx);
    raw.insert(r.idz);
    raw.insert(r.idw);
    r.d.send(polls[1], fallback_reply(polls[1].poll, PeerClaim{raw, raw, other_root(polls[1].poll.root)}, *cells));
    BOOST_REQUIRE(observed(r.s.host.stats(r.s.node), r.z()).body_class == BodyClass::open);
    r.s.host.run_for(Config{}.rescue_interval);
    send_frame(r.d, polls[0], {r.idx}, Form::diff);
    const auto after = r.s.host.stats(r.s.node);
    BOOST_REQUIRE(observed(after, r.z()).body_class == BodyClass::active); // The rescue ran in this apply.
    BOOST_CHECK(observed(after, r.x()).body_class == BodyClass::active);
    BOOST_CHECK(is_incumbent(observed(after, r.z())));
    BOOST_CHECK(!is_incumbent(observed(after, r.x())));
    BOOST_CHECK(!is_incumbent(observed(after, r.c)));
    BOOST_CHECK(find_item(after, r.idc)->preference == Preference::out);
    BOOST_CHECK(find_item(after, r.idx)->preference == Preference::in);
    BOOST_CHECK(!observed(after, r.c).effective_in);
    BOOST_CHECK(!observed(after, r.x()).effective_in);
    BOOST_CHECK(!observed(after, r.z()).effective_in);
    BOOST_CHECK(observed(after, r.e).effective_in);
    BOOST_CHECK(after.working_root != root);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
