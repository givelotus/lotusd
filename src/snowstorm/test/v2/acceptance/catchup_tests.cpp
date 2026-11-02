// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.3 §6.11's mechanics (T42, T43, T44, T46) and its frozen-loser row (T45). Peers are scripted and
// quiet, and their replies wait 200 ms where a case says so.
//
// Not required here, as v5.3 lists them as evidence only: catch-up converging under traffic or loss, and a
// recovered node rejoining past the bound. Whether a node that froze the loser should have a second lineage
// or a batch-only match is the owner's, and no case asks for one.
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"
#include "vote_script.h"
#include "wire_literals.h"

using snowstorm::Byte;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;
namespace ow = oracle_wire;

namespace {
constexpr std::uint32_t K8 = 8, K32 = 32, K37 = 37;
/** One live node, K=D unless `extra` peers are added, and every POLL it sends. */
struct Rig {
    struct Sent {
        Time time{};
        PeerId peer{};
        ow::Poll poll;
    };
    Scripted s;
    Driver d;
    std::uint32_t k;
    std::vector<Sent> sent;
    Rig(std::uint64_t seed, std::uint32_t k_value, std::size_t peers, std::vector<TxHandle> bodies, LinkOptions link = {})
        : s(seed, peers, 2048, std::move(bodies), [k_value](Config &config) { config.sample_size = k_value; }, link), d(s.host, s.node), k(k_value) {
        s.host.observe_actions([this](NodeId node, Time time, std::string_view, std::span<const Action> actions) {
            if (node != s.node) return;
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (!send) continue;
                const auto parsed = ow::parse(send->bytes);
                if (parsed.verdict != ow::Verdict::ok) continue;
                if (const auto *poll = std::get_if<ow::Poll>(&*parsed.message)) sent.push_back({time, send->peer, *poll});
            }
        });
    }
    std::uint32_t a() const { return threshold(k); }
    /** This round's K polls. A probe may or may not be listed among the slots, so it is filtered. */
    std::vector<PollRecord> polls() const {
        std::vector<PollRecord> out;
        for (auto &poll : d.polls()) {
            if (!is_probe(poll.poll) || !in_catchup_round()) out.push_back(std::move(poll));
        }
        return out;
    }
    static bool is_probe(const ow::Poll &poll) { return poll.mode == 1 && poll.n == 0 && poll.cells.size() == 1; }
    bool in_catchup_round() const {
        for (const auto &poll : d.polls()) {
            if (poll.poll.mode == 2) return true;
        }
        return false;
    }
    /** Every probe sent at or after `from`. */
    std::vector<Sent> probes_since(Time from) const {
        std::vector<Sent> out;
        for (const auto &entry : sent) {
            if (entry.time >= from && entry.poll.mode != 2 && is_probe(entry.poll)) out.push_back(entry);
        }
        return out;
    }
    /** A round where `count` slots abstain with `reason` and the rest as resource_limited. */
    Stats abstain_round(std::uint32_t count, std::uint8_t reason = ow::PREFIX_MISMATCH) {
        const auto opened = d.await();
        const auto all = polls();
        for (std::uint32_t i = 0; i < all.size(); ++i) d.send(all[i], abstain_reply(all[i].poll, i < count ? reason : ow::RESOURCE_LIMITED));
        return opened;
    }
    /** Enters catch-up through item 1, and leaves no round open. */
    void enter() {
        abstain_round(k - a() + 1);
        abstain_round(k - a() + 1);
    }
    /** The probe of the round just opened, if one has been sent. */
    std::optional<PollRecord> open_probe(Time round_start) const {
        const auto probes = probes_since(round_start);
        if (probes.empty()) return std::nullopt;
        return s.host.poll_record(s.node, probes.back().peer, probes.back().poll.header.poll_id);
    }
    void answer_probe(Time round_start, std::optional<std::uint8_t> abstain_reason) {
        const auto probe = open_probe(round_start);
        if (!probe) return;
        s.host.inject(s.node, probe->peer, abstain_reason ? abstain_reply(probe->poll, *abstain_reason) : match_reply(probe->poll, {}));
    }
};
std::uint64_t cumulative_polls(const Rig &r) {
    return static_cast<std::uint64_t>(std::count_if(r.sent.begin(), r.sent.end(), [](const Rig::Sent &e) { return e.poll.mode == 2; }));
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a trigger at K/2 fires at K-a or below, at K=32 and 37 alike, where K-a isn't K/2. Firing on one
// round, or on two that aren't consecutive, fails the zero cumulative polls. prefix_isolated_rounds at K/2,
// or at K-a or more, fails its exact count.
BOOST_AUTO_TEST_CASE(T42_trigger_is_more_than_k_minus_a_in_two_consecutive_rounds) {
    for (const std::uint32_t k : {K32, K37}) {
        BOOST_TEST_CONTEXT("K " << k) {
            const auto c = make_body(42000 + k);
            Rig r(42000 + k, k, k + 1, {c});
            const auto limit = k - r.a();
            for (unsigned round = 0; round < 6; ++round) r.abstain_round(limit);
            BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).counters.prefix_isolated_rounds, 0U);
            BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
            // One round past it, then one at it: no two in a row.
            r.abstain_round(limit + 1);
            r.abstain_round(limit);
            r.abstain_round(limit + 1);
            r.abstain_round(limit);
            BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).counters.prefix_isolated_rounds, 2U);
            BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
            r.abstain_round(limit + 1);
            BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
            r.abstain_round(limit + 1);
            BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).counters.prefix_isolated_rounds, 4U);
            // The next round is cumulative, in every one of K places.
            r.d.await();
            BOOST_CHECK_EQUAL(cumulative_polls(r), k);
            for (const auto &entry : r.sent) {
                if (entry.poll.mode == 2) BOOST_CHECK_EQUAL(entry.poll.set_size, r.s.host.stats(r.s.node).advertised_ids.size());
            }
            for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
            BOOST_CHECK_GE(r.s.host.stats(r.s.node).counters.catchup_rounds, 1U);
        }
    }
}

// The larger side of a split, at a 35% other-prefix share: 65% of K=37 don't draw a mismatch on average,
// so a majority-of-K trigger would never fire, while K-a=14 does. Mutation: any other count, or a node
// counting peers rather than slots, enters on a different round from this script's count.
BOOST_AUTO_TEST_CASE(T42_trigger_fires_on_the_larger_side_of_a_split) {
    constexpr std::size_t population = 100, other_side = 35;
    const auto c = make_body(42100);
    Rig r(42100, K37, population, {c});
    const std::set<PeerId> other(r.s.peers.begin(), r.s.peers.begin() + other_side);
    unsigned consecutive = 0, rounds = 0;
    bool fired = false;
    while (!fired && rounds < 2000) {
        ++rounds;
        r.d.await();
        const auto all = r.polls();
        BOOST_REQUIRE_EQUAL(all.size(), K37);
        BOOST_REQUIRE_EQUAL(cumulative_polls(r), 0U);
        std::uint32_t drawn = 0;
        for (const auto &poll : all) {
            const bool theirs = other.contains(poll.peer);
            drawn += theirs ? 1 : 0;
            r.d.send(poll, abstain_reply(poll.poll, theirs ? ow::PREFIX_MISMATCH : ow::RESOURCE_LIMITED));
        }
        consecutive = o::vote::past_catchup_trigger(drawn, K37, r.a()) ? consecutive + 1 : 0;
        fired = consecutive == 2;
    }
    BOOST_REQUIRE(fired);
    r.d.await();
    BOOST_CHECK_EQUAL(cumulative_polls(r), K37);
}

// Mutation: letting inbound polls feed the trigger enters catch-up with no round of its own.
BOOST_AUTO_TEST_CASE(T42_inbound_polls_do_not_fire_the_trigger) {
    const auto c = make_body(42200);
    Rig r(42200, K8, K8 + 1, {c});
    r.s.host.run_for(1000);
    for (unsigned i = 0; i < 50; ++i) {
        const auto stats = r.s.host.stats(r.s.node);
        ow::Poll poll;
        poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, 900000 + i};
        poll.header.prefix[0] ^= 0x5a;
        poll.nonce[0] = static_cast<Byte>(i + 1);
        poll.root[0] = 0x5a;
        poll.set_size = 0;
        poll.mode = 0;
        poll.n = 1;
        poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>{}, 0, 1);
        r.s.host.inject(r.s.node, r.s.peers[i % r.s.peers.size()], ow::encode(ow::Message{poll}));
        r.s.host.run_for(1000);
    }
    const auto after = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(after.counters.prefix_isolated_rounds, 0U);
    BOOST_CHECK_EQUAL(after.counters.catchup_rounds, 0U);
    r.abstain_round(0);
    BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
}

// Mutation: a wait other than 60 s fires too early, or too late for the last check. A wait that doesn't need
// the count to hold continuously fires across the break. behind_epoch counts here and not in item 1.
BOOST_AUTO_TEST_CASE(T42_behind_or_mismatched_continuously_for_the_wait) {
    BOOST_REQUIRE_EQUAL(Config{}.catchup_behind_wait, 60000000);
    const auto c = make_body(42300);
    Rig r(42300, K32, K32 + 1, {c}, long_first_round());
    const auto limit = K32 - r.a();
    const auto wait = Config{}.catchup_behind_wait;
    // A break at about 40 s restarts the wait.
    Time start = r.s.host.now();
    while (r.s.host.now() < start + 40000000) r.abstain_round(limit + 1, ow::BEHIND_EPOCH);
    r.abstain_round(limit, ow::BEHIND_EPOCH);
    BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
    start = r.s.host.now();
    while (r.s.host.now() < start + wait - 20000000) r.abstain_round(limit + 1, ow::BEHIND_EPOCH);
    BOOST_CHECK_EQUAL(cumulative_polls(r), 0U);
    // Past the wait, it fires within a few rounds.
    for (unsigned round = 0; round < 8 && cumulative_polls(r) == 0; ++round) r.abstain_round(limit + 1, ow::BEHIND_EPOCH);
    BOOST_CHECK_GE(cumulative_polls(r), K32);
    BOOST_CHECK_GE(r.s.host.now(), start + wait);
}

// Rounds at K=3,D=3 and K=D=37, every peer answering after 200 ms: the run reaches its length. Mutation: a
// probe taking one of K's places makes y<a at K=3, and the run never starts. Spacing rounds below the interval
// fails the check, and a cleared run fails the exact length.
BOOST_AUTO_TEST_CASE(T43_catchup_rounds_reach_a_run_at_k3_and_k37_on_200ms_links) {
    for (const std::uint32_t k : {3U, K37}) {
        BOOST_TEST_CONTEXT("K=D=" << k) {
            const auto c = make_body(43000 + k);
            LinkOptions link;
            link.initial_rtt = 200000;
            Rig r(43000 + k, k, k, {c}, link);
            const auto idc = r.s.host.id_of(r.s.node, c);
            r.enter();
            std::optional<Time> previous;
            std::uint64_t length = 0;
            for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
                const auto opened = r.d.await(120000000, 0);
                const auto start = opened.round.start;
                if (previous) BOOST_CHECK_GE(start - *previous, Config{}.catchup_poll_interval);
                previous = start;
                r.s.host.run_for(200000);
                const auto all = r.polls();
                BOOST_REQUIRE_EQUAL(all.size(), k);
                for (const auto &poll : all) BOOST_REQUIRE_EQUAL(static_cast<unsigned>(poll.poll.mode), 2U);
                // The probe is outside K, one per round, and has its own poll_id.
                const auto probes = r.probes_since(start);
                BOOST_REQUIRE_EQUAL(probes.size(), 1U);
                BOOST_CHECK(probes.front().peer == r.d.polls().front().peer);
                for (const auto &poll : all) BOOST_CHECK(poll.poll.header.poll_id != probes.front().poll.header.poll_id);
                r.answer_probe(start, ow::RESOURCE_LIMITED);
                for (const auto &poll : all) r.d.send(poll, match_reply(poll.poll, {idc}));
                ++length;
                if (frozen_count(r.s.host, r.s.node) == 0) BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).root_run_length, length);
            }
            BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
            BOOST_CHECK_GE(r.s.host.stats(r.s.node).counters.catchup_rounds, length);
        }
    }
}

// Mutation: letting the probe vote moves the run or the counters. Parsing it reports the frame that no
// parser accepts, and a sizing sample or fetch from it fails the last checks.
BOOST_AUTO_TEST_CASE(T43_the_probe_casts_no_vote_and_is_never_parsed) {
    const auto c = make_body(43100), hidden = make_body(43101);
    Rig r(43100, K8, K8, {c});
    const auto idc = r.s.host.id_of(r.s.node, c), idh = r.s.host.id_of(r.s.node, hidden);
    r.enter();
    const auto opened = r.d.await(120000000, 0);
    const auto probe = r.open_probe(opened.round.start);
    BOOST_REQUIRE(probe.has_value());
    // §6.11: the probe follows the round's polls.
    BOOST_REQUIRE_GE(r.sent.size(), K8 + 1U);
    BOOST_CHECK(Rig::is_probe(r.sent.back().poll) && r.sent.back().poll.mode != 2);
    for (std::size_t i = r.sent.size() - K8 - 1; i + 1 < r.sent.size(); ++i) BOOST_CHECK_EQUAL(r.sent[i].poll.mode, 2U);
    const auto before = r.s.host.stats(r.s.node);
    auto claim = claimed({idc, idh});
    claim.root = other_root(probe->poll.root);
    r.s.host.inject(r.s.node, probe->peer, diff_reply(*probe, claim));
    auto after = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, idh), 0U);
    BOOST_CHECK(after.last_call.decodes.empty());
    BOOST_CHECK(after.reference == before.reference);
    for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
    after = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_in, find_item(before, idc)->count_in);
    BOOST_CHECK_EQUAL(find_item(after, idc)->count_out, find_item(before, idc)->count_out);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    BOOST_CHECK(r.s.host.ledger(r.s.node).reports.empty());
    // Exactly the fixed bytes, of a reply kind: nothing past offset 81 is read.
    const auto second = r.d.await(120000000, 0);
    const auto next_probe = r.open_probe(second.round.start);
    BOOST_REQUIRE(next_probe.has_value());
    auto bare = match_reply(next_probe->poll, {idc});
    bare.resize(ow::HEADER);
    r.s.host.inject(r.s.node, next_probe->peer, bare);
    BOOST_CHECK(r.s.host.ledger(r.s.node).reports.empty());
    for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
}

// §6.11 and §8.4: FINAL-out works in catch-up as it does elsewhere. Mutation: suspending the retire step
// during catch-up leaves x active.
BOOST_AUTO_TEST_CASE(T43_final_out_works_in_catchup_as_elsewhere) {
    const auto c = make_body(43300), x = make_body(43301);
    Rig r(43300, K8, K8, {c, x});
    const auto idc = r.s.host.id_of(r.s.node, c);
    r.enter();
    bool retired = false;
    for (unsigned round = 0; round < 16 && !retired; ++round) {
        r.d.await(120000000, 0);
        BOOST_REQUIRE(r.in_catchup_round());
        for (const auto &poll : r.polls()) {
            auto claim = claimed({idc});
            claim.root = other_root(poll.poll.root);
            r.d.send(poll, diff_reply(poll, claim));
        }
        retired = observed(r.s.host.stats(r.s.node), x).body_class == BodyClass::retired;
    }
    BOOST_CHECK(retired);
}

// Mutation: leaving on a freeze alone fails the arm where the probe abstains. Leaving on a good probe alone
// fails the arm with W nonempty and no freeze. Refusing to leave once both hold fails the rest.
BOOST_AUTO_TEST_CASE(T43_exit_needs_a_probe_answer_and_a_freeze_or_w_empty) {
    {
        // A good probe with W nonempty and no freeze: it stays.
        const auto c = make_body(43200);
        Rig r(43200, K8, K8, {c});
        r.enter();
        for (unsigned round = 0; round < 3; ++round) {
            const auto opened = r.d.await(120000000, 0);
            r.answer_probe(opened.round.start, std::nullopt);
            for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
        }
        const auto seen = cumulative_polls(r);
        r.d.await(120000000, 0);
        BOOST_CHECK_GT(cumulative_polls(r), seen);
    }
    {
        // W empty: a good probe lets an idle node leave, and an abstaining one doesn't.
        const auto c = make_body(43300);
        Rig r(43300, K8, K8, {c});
        r.enter();
        r.s.host.remove(r.s.node, key_of(c));
        BOOST_REQUIRE(r.s.host.stats(r.s.node).idle);
        auto opened = r.d.await(120000000, 0);
        r.answer_probe(opened.round.start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
        auto seen = cumulative_polls(r);
        opened = r.d.await(120000000, 0);
        BOOST_CHECK_GT(cumulative_polls(r), seen);
        r.answer_probe(opened.round.start, std::nullopt);
        for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
        seen = cumulative_polls(r);
        r.d.await(120000000, 0);
        BOOST_CHECK_EQUAL(cumulative_polls(r), seen);
    }
    {
        // A freeze with the probe abstaining stays, and a later probe answer leaves.
        const auto c = make_body(43400);
        Rig r(43400, K8, K8, {c});
        const auto idc = r.s.host.id_of(r.s.node, c);
        r.enter();
        for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
            const auto opened = r.d.await(120000000, 0);
            r.answer_probe(opened.round.start, ow::RESOURCE_LIMITED);
            for (const auto &poll : r.polls()) r.d.send(poll, match_reply(poll.poll, {idc}));
        }
        BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
        auto opened = r.d.await(120000000, 0);
        r.answer_probe(opened.round.start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
        auto seen = cumulative_polls(r);
        opened = r.d.await(120000000, 0);
        BOOST_CHECK_GT(cumulative_polls(r), seen);
        r.answer_probe(opened.round.start, std::nullopt);
        for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
        seen = cumulative_polls(r);
        r.d.await(120000000, 0);
        BOOST_CHECK_EQUAL(cumulative_polls(r), seen);
    }
}

// A superset: this node froze x, and peers assert everything but x, so no root of theirs can match. Mutation:
// a node that freezes without a root match fails the batch count. Staying at the poll interval past the wait
// fails the spacing, and moving to the standing interval before the wait fails it the other way.
BOOST_AUTO_TEST_CASE(T44_a_superset_nobody_selects_freezes_nothing_more_and_moves_to_the_standing_interval) {
    BOOST_REQUIRE_EQUAL(Config{}.catchup_standing_interval, 10000000);
    const auto x = make_body(44000), c = make_body(44001);
    Rig r(44000, K8, K8, {x});
    const auto idx = r.s.host.id_of(r.s.node, x), idc = r.s.host.id_of(r.s.node, c);
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await();
        r.d.answer_match({idx});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    r.s.host.admit(r.s.node, c);
    r.enter();
    const auto entered = r.s.host.now();
    const auto wait = Config{}.catchup_behind_wait;
    std::optional<Time> previous;
    bool standing_seen = false;
    while (r.s.host.now() < entered + wait + 45000000) {
        const auto opened = r.d.await(120000000, 0);
        const auto start = opened.round.start;
        if (previous) {
            const auto gap = start - *previous;
            BOOST_CHECK_GE(gap, Config{}.catchup_poll_interval);
            // Past the wait, by one round's margin, the standing interval holds.
            if (*previous >= entered + wait + Config{}.catchup_standing_interval) {
                BOOST_CHECK_GE(gap, Config{}.catchup_standing_interval);
                standing_seen = true;
            }
            if (start < entered + wait) BOOST_CHECK_LT(gap, Config{}.catchup_standing_interval);
        }
        previous = start;
        r.answer_probe(start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) {
            auto claim = claimed({idc});
            claim.root = other_root(poll.poll.root);
            r.d.send(poll, diff_reply(poll, claim));
        }
    }
    BOOST_CHECK(standing_seen);
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).batches.size(), 1U);
}

// The row the review cleared: a node that froze the loser. Mutation: no anomaly, or one outside catch-up, fails
// its count. A later batch or a rewritten one fails the batches. A punished donor fails the reports. A tip
// that keeps catch-up fails the last check.
BOOST_AUTO_TEST_CASE(T45_a_node_that_froze_the_loser_stays_split_at_the_standing_interval_until_the_tip) {
    const auto a = make_body(45000), b = make_conflict(45001, a);
    Rig r(45000, K8, K8, {a});
    const auto ida = r.s.host.id_of(r.s.node, a), idb = r.s.host.id_of(r.s.node, b);
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await();
        r.d.answer_match({ida});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    const auto overlay = r.s.host.stats(r.s.node).batches.front().overlay_root;
    BodyRule refused;
    refused.status = BodyStatus::refused;
    refused.refusal = RefusalReason::frozen_conflict;
    refused.body_tx_hash = b->tx_hash();
    refused.deliver_admission = false;
    rule_all(r.s.host, r.s.node, r.s.peers, idb, refused);
    r.enter();
    const auto entered = r.s.host.now();
    const auto wait = Config{}.catchup_behind_wait;
    std::optional<Time> previous;
    bool standing_seen = false;
    while (r.s.host.now() < entered + wait + 45000000) {
        const auto opened = r.d.await(120000000, 0);
        const auto start = opened.round.start;
        if (previous && *previous >= entered + wait + Config{}.catchup_standing_interval) {
            BOOST_CHECK_GE(start - *previous, Config{}.catchup_standing_interval);
            standing_seen = true;
        }
        previous = start;
        r.answer_probe(start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) {
            auto claim = claimed({idb});
            claim.root = other_root(poll.poll.root);
            r.d.send(poll, diff_reply(poll, claim));
        }
    }
    auto after = r.s.host.stats(r.s.node);
    BOOST_CHECK(standing_seen);
    BOOST_CHECK_EQUAL(anomalies_of(r.s.host, r.s.node, Anomaly::frozen_conflict_with_network), 1U);
    BOOST_CHECK(holds(after.local_rejected, idb));
    BOOST_REQUIRE_EQUAL(after.batches.size(), 1U);
    BOOST_CHECK(after.batches.front().overlay_root == overlay);
    BOOST_CHECK(r.s.host.ledger(r.s.node).reports.empty());
    BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, idb), 1U);
    // A tip resets it: the next rounds aren't cumulative.
    r.s.host.change_tip(r.s.node, tip_with({b}, 1));
    const auto seen = cumulative_polls(r);
    const auto idb_new = r.s.host.id_of(r.s.node, b);
    r.d.await();
    BOOST_CHECK_EQUAL(cumulative_polls(r), seen);
    for (const auto &poll : r.polls()) r.d.send(poll, match_reply(poll.poll, {idb_new}));
}

namespace {
struct Responder {
    Rig r;
    TxHandle x, c;
    ShortId idx{}, idc{};
    std::uint64_t next_id{800000};
    explicit Responder(std::uint64_t seed) : r(seed, K8, K8 + 3, {make_body(seed)}), x(r.s.host.bodies(r.s.node).front()), c(make_body(seed + 1)) {
        idx = r.s.host.id_of(r.s.node, x);
        idc = r.s.host.id_of(r.s.node, c);
        for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
            r.d.await();
            r.d.answer_match({idx});
        }
        BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
        r.s.host.admit(r.s.node, c);
        BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return find_body(h.stats(r.s.node), key_of(c))->body_class == BodyClass::active; }, r.s.host.now() + 30000000));
        r.d.await();
    }
    ow::Poll cumulative(const snowstorm::Root &root, const std::set<std::uint64_t> &ids) {
        const auto stats = r.s.host.stats(r.s.node);
        ow::Poll poll;
        poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, ++next_id};
        poll.nonce[0] = static_cast<Byte>(next_id);
        poll.nonce[1] = 0x46;
        poll.root = root;
        poll.set_size = ids.size();
        poll.mode = 2;
        poll.n = 4;
        poll.cells = snowstorm_oracle::encode(ids, 0, 4);
        return poll;
    }
    ow::Message ask(PeerId peer, const ow::Poll &poll) {
        r.s.host.inject(r.s.node, peer, ow::encode(ow::Message{poll}));
        const auto sends = sends_in(r.s.host.last_actions(r.s.node));
        const auto it = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == peer; });
        BOOST_REQUIRE(it != sends.end());
        const auto parsed = ow::parse(it->bytes);
        BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
        return *parsed.message;
    }
    bool refused(const ow::Message &message) const {
        const auto *abstain = std::get_if<ow::Abstain>(&message);
        return abstain != nullptr && abstain->reason == ow::RESOURCE_LIMITED;
    }
};
} // namespace

// Mutation: one timer for mode 2 and REPAIR_REQ refuses the second kind of request here, in either order.
BOOST_AUTO_TEST_CASE(T46_mode_2_and_repair_requests_keep_separate_timers) {
    Responder p(46200);
    const std::set<std::uint64_t> both{p.idx, p.idc};
    const auto repair = [&](PeerId peer) {
        const auto stats = p.r.s.host.stats(p.r.s.node);
        ow::RepairReq request;
        request.header = {stats.tip_context, stats.epoch, stats.prefix_root, ++p.next_id};
        request.nonce[0] = static_cast<Byte>(p.next_id);
        request.root = stats.working_root;
        request.scope = 1;
        request.ranges = {{1, ~std::uint64_t{0}}};
        p.r.s.host.inject(p.r.s.node, peer, ow::encode(ow::Message{request}));
        for (const auto &send : sends_in(p.r.s.host.last_actions(p.r.s.node))) {
            const auto parsed = ow::parse(send.bytes);
            if (parsed.verdict == ow::Verdict::ok && std::holds_alternative<ow::RepairReply>(*parsed.message)) return true;
        }
        return false;
    };
    const auto root = p.r.s.host.stats(p.r.s.node).working_root;
    const auto poll_first = p.r.s.peers[0], repair_first = p.r.s.peers[1];
    BOOST_CHECK(!p.refused(p.ask(poll_first, p.cumulative(root, both))));
    BOOST_CHECK(repair(poll_first));
    BOOST_CHECK(repair(repair_first));
    BOOST_CHECK(!p.refused(p.ask(repair_first, p.cumulative(root, both))));
    // Each timer still stands on its own.
    BOOST_CHECK(p.refused(p.ask(poll_first, p.cumulative(root, both))));
    BOOST_CHECK(!repair(repair_first));
}

// Mutation: a 1 s interval fails the served poll at 500 ms. A refusal restarting the interval fails it too. An
// interval shared between connections fails the second peer. Selecting the state by prefix fails the set's proof.
BOOST_AUTO_TEST_CASE(T46_responder_interval_is_500ms_and_a_refusal_does_not_restart_it) {
    BOOST_REQUIRE_EQUAL(Config{}.catchup_serve_interval, 500000);
    Responder p(46000);
    const std::set<std::uint64_t> both{p.idx, p.idc};
    const auto peer = p.r.s.peers[0], other = p.r.s.peers[1];
    const auto root = p.r.s.host.stats(p.r.s.node).working_root;
    const auto first = p.cumulative(root, both);
    const auto served = p.ask(peer, first);
    const auto *match = std::get_if<ow::Match>(&served);
    BOOST_REQUIRE(match != nullptr);
    BOOST_CHECK(match->proof == o::candidate_proof(first.nonce, std::vector<std::uint64_t>(both.begin(), both.end())));
    p.r.s.host.run_for(100000);
    BOOST_CHECK(p.refused(p.ask(peer, p.cumulative(root, both))));
    BOOST_CHECK(!p.refused(p.ask(other, p.cumulative(root, both))));
    p.r.s.host.run_for(399000);
    BOOST_CHECK(p.refused(p.ask(peer, p.cumulative(root, both))));
    p.r.s.host.run_for(2000);
    BOOST_CHECK(!p.refused(p.ask(peer, p.cumulative(root, both))));
    // Served again, so the interval runs from there.
    p.r.s.host.run_for(100000);
    BOOST_CHECK(p.refused(p.ask(peer, p.cumulative(root, both))));
}

// Mutation: a retained overlay's root drawing anything but MATCH, or a proof over the working set, fails here.
// A charge taken after the proof, or none, fails the budget. A probe that goes uncharged fails the last check.
BOOST_AUTO_TEST_CASE(T46_retained_overlay_root_matches_and_polls_and_probes_are_charged) {
    Responder p(46100);
    const auto peer = p.r.s.peers[0];
    const auto stats = p.r.s.host.stats(p.r.s.node);
    const auto budget = peer_of(stats, peer)->responder_budget;
    const auto overlay = stats.batches.front().overlay_root;
    const std::set<std::uint64_t> cumulative{p.idx, p.idc};
    const auto poll = p.cumulative(overlay, cumulative);
    const auto reply = p.ask(peer, poll);
    const auto *match = std::get_if<ow::Match>(&reply);
    BOOST_REQUIRE(match != nullptr);
    const std::vector<std::uint64_t> prefix_ids{p.idx};
    BOOST_CHECK(match->proof == o::candidate_proof(poll.nonce, prefix_ids));
    const auto after_poll = peer_of(p.r.s.host.stats(p.r.s.node), peer)->responder_budget;
    BOOST_CHECK_LT(after_poll, budget);
    // A probe-mode poll over the ordinary state is charged like any poll.
    const auto second = p.r.s.peers[1];
    const auto probing = peer_of(p.r.s.host.stats(p.r.s.node), second)->responder_budget;
    const auto now = p.r.s.host.stats(p.r.s.node);
    ow::Poll probe;
    probe.header = {now.tip_context, now.epoch, now.prefix_root, ++p.next_id};
    probe.nonce[0] = 0x47;
    probe.root = now.working_root;
    probe.set_size = now.advertised_ids.size();
    probe.mode = 1;
    probe.n = 0;
    probe.cells = {snowstorm_oracle::encode(std::set<std::uint64_t>(now.advertised_ids.begin(), now.advertised_ids.end()), 0, 1).front()};
    p.ask(second, probe);
    BOOST_CHECK_LT(peer_of(p.r.s.host.stats(p.r.s.node), second)->responder_budget, probing);
}

BOOST_AUTO_TEST_SUITE_END()
