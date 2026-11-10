// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.3 §6.11's mechanics (T42, T43, T44, T46) and its frozen-loser row (T45). Peers are scripted and
// quiet, and their replies wait 200 ms where a case says so.
//
// Not required here, as v5.3 lists them as evidence only: catch-up converging under traffic or loss, and a
// recovered node rejoining past the bound. Whether a node that froze the loser should have a second lineage
// or a batch-only match is the owner's, and no case asks for one.
#include "../harness/stats_v527.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "round_driver.h"
#include "vote_script.h"
#include "wire_literals.h"

using snowstorm::Byte;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::Root;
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
    Rig(std::uint64_t seed, std::uint32_t k_value, std::size_t peers, std::vector<TxHandle> bodies, LinkOptions link = {},
        const std::function<void(Config &)> &configure = {})
        : s(seed, peers, 2048, std::move(bodies), [k_value, configure](Config &config) {
              config.sample_size = k_value;
              if (configure) configure(config);
          }, link), d(s.host, s.node), k(k_value) {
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

// §6.11 "Yielding to the network" (v5.29, v5.30), helpers. Expected roots and thresholds come from the text, the
// independent root oracle and the run table.
std::set<TxKey> keys(const std::vector<TxHandle> &bodies) {
    std::set<TxKey> out;
    for (const auto &body : bodies) out.insert(key_of(body));
    return out;
}
/** One ordinary catch-up round already open: slot i's DIFF claims claims[i], and slots past the list abstain. */
void answer_ordinary(Rig &r, const std::vector<IdSet> &claims) {
    const auto polls = r.polls();
    for (std::size_t i = 0; i < polls.size(); ++i) {
        if (i >= claims.size()) {
            r.d.send(polls[i], abstain_reply(polls[i].poll, ow::RESOURCE_LIMITED));
            continue;
        }
        auto claim = claimed(claims[i]);
        claim.root = other_root(polls[i].poll.root);
        r.d.send(polls[i], diff_reply(polls[i], claim));
    }
}
/** True when every mode=2 poll of the open round carries `root`: a trial when `root` is the yield root. */
bool polls_carry(const Rig &r, const Root &root) {
    const auto polls = r.polls();
    if (polls.empty()) return false;
    for (const auto &poll : polls) {
        if (poll.poll.mode != 2 || poll.poll.root != root) return false;
    }
    return true;
}
/** The first `count` slots answer REPLY_MATCH over `ids`, and the rest abstain. */
void answer_trial(Rig &r, const IdSet &ids, std::size_t count = SIZE_MAX) {
    const auto polls = r.polls();
    for (std::size_t i = 0; i < polls.size(); ++i) {
        if (i < count) r.d.send(polls[i], match_reply(polls[i].poll, ids));
        else r.d.send(polls[i], abstain_reply(polls[i].poll, ow::RESOURCE_LIMITED));
    }
}
/** A node at K=8 with tip {b, children...} whose own votes retire every child, then in catch-up. */
struct RetiredChildren {
    TxHandle b;
    std::vector<TxHandle> children;
    Rig r;
    ShortId idb{};
    std::vector<ShortId> ids;
    RetiredChildren(std::uint64_t seed, std::size_t count)
        : b(make_body(seed)), children(make_children(seed, b, count)), r(seed, K8, K8, with(b, children)) {
        idb = r.s.host.id_of(r.s.node, b);
        for (const auto &child : children) ids.push_back(r.s.host.id_of(r.s.node, child));
        std::map<ShortId, std::uint32_t> votes{{idb, K8}};
        for (const auto id : ids) votes[id] = 0;
        for (unsigned round = 0; round < 24 && !all_retired(); ++round) {
            r.d.await();
            vote(r.d, K8, votes);
        }
        BOOST_REQUIRE(all_retired());
        BOOST_REQUIRE(r.s.host.stats(r.s.node).working_root == oracle_root({key_of(b)}));
        r.enter();
    }
    static std::vector<TxHandle> make_children(std::uint64_t seed, const TxHandle &parent, std::size_t count) {
        std::vector<TxHandle> out;
        // Each child spends its own output of the parent, so siblings don't conflict.
        for (std::size_t i = 0; i < count; ++i) out.push_back(make_spender(seed + 1 + i, {{parent->txid(), static_cast<std::uint32_t>(i)}}));
        return out;
    }
    static std::vector<TxHandle> with(const TxHandle &parent, const std::vector<TxHandle> &rest) {
        std::vector<TxHandle> out{parent};
        out.insert(out.end(), rest.begin(), rest.end());
        return out;
    }
    bool all_retired() const {
        const auto st = r.s.host.stats(r.s.node);
        return std::all_of(children.begin(), children.end(), [&](const TxHandle &c) { return observed(st, c).body_class == BodyClass::retired; });
    }
    BodyClass class_of(std::size_t child) const { return observed(r.s.host.stats(r.s.node), children[child]).body_class; }
    IdSet held(std::size_t children_held) const {
        IdSet out{idb};
        for (std::size_t i = 0; i < children_held; ++i) out.insert(ids[i]);
        return out;
    }
    Root yield_root(std::size_t children_held) const {
        std::vector<TxHandle> bodies{b};
        for (std::size_t i = 0; i < children_held; ++i) bodies.push_back(children[i]);
        return oracle_root(keys(bodies));
    }
    std::vector<IdSet> everyone(const IdSet &claim) const { return std::vector<IdSet>(K8, claim); }
};
/** §8.3's root table at K=8: the length of a unanimous run that first qualifies. */
unsigned unanimous_rounds_to_qualify() {
    const auto law = root_law(K8);
    ov::RootRun run;
    for (unsigned rounds = 1; rounds <= 64; ++rounds) {
        run.round(K8, law);
        if (run.qualifies(law)) return rounds;
    }
    return 0;
}
v527::YieldCounters yield_counters(const Rig &r) {
    const auto counters = v527::yield_counters(r.s.host.stats(r.s.node));
    if (!counters) throw std::runtime_error("§10 yield counters not reported");
    return *counters;
}
std::set<TxKey> last_batch(const Rig &r) {
    std::set<TxKey> out;
    for (const auto &entry : r.s.host.ledger(r.s.node).frozen.back().batch) out.insert(entry.key);
    return out;
}
/** Catch-up rounds until `done` or `rounds` run out: a round polling `yield_root` draws a match over `ids` from
 * every slot, and any other round draws `lists`. Returns the number of trial rounds. The first round must already
 * be open. */
unsigned follow(Rig &r, const Root &yield_root, const IdSet &ids, const std::vector<IdSet> &lists, const std::function<bool()> &done,
                unsigned rounds = 40) {
    unsigned trials = 0;
    for (unsigned round = 0; round < rounds; ++round) {
        if (round != 0) r.d.await(120000000, 0);
        if (polls_carry(r, yield_root)) {
            ++trials;
            answer_trial(r, ids);
        } else {
            answer_ordinary(r, lists);
        }
        if (done()) break;
    }
    return trials;
}
/** §7.5: a Pending item's fetch refused with its hash known, so a FINAL-in record waits and keeps retrying. The
 * first result arrives after `delay`. */
BodyRule refused_with_hash(const TxHandle &body, Time delay) {
    BodyRule rule;
    rule.status = BodyStatus::refused;
    rule.refusal = RefusalReason::policy;
    rule.body_tx_hash = body->tx_hash();
    rule.result_delay = delay;
    rule.deliver_admission = false;
    return rule;
}
/** A veto that outlasts a case: retries and the wait limit are out of reach. */
void long_veto(Config &config) {
    config.max_final_in_retries = 1000000;
    config.final_in_wait_limit = 1000000000000ULL;
}
bool final_in_pending(const Stats &s, ShortId id) {
    const auto *item = find_item(s, id);
    const auto *record = find_record(s, id);
    return record != nullptr && record->recovery_epoch == s.epoch && item != nullptr && item->finality == Finality::final_in;
}
bool retired(const Stats &s, const TxHandle &body) {
    const auto *found = find_body(s, key_of(body));
    return found != nullptr && found->body_class == BodyClass::retired;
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

// Rounds at K=D=7 and K=D=37, every peer answering after 200 ms: the run reaches its length. Mutation: a
// probe taking one of K's places fails the count of polls at K. Spacing rounds below the interval fails the
// check, and a cleared run fails the exact length.
BOOST_AUTO_TEST_CASE(T43_catchup_rounds_reach_a_run_at_k7_and_k37_on_200ms_links) {
    for (const std::uint32_t k : {7U, K37}) {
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

// §6.11: "the decode reference is Ref ∪ IDs(O_{k-1})". A peer one body ahead of a large O answers in few cells.
// Mutation: a reference without O leaves 60 differences in 16 cells, so x isn't decoded or fetched.
BOOST_AUTO_TEST_CASE(T43_a_short_reply_decodes_against_the_frozen_ids) {
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 60; ++i) bodies.push_back(make_body(43500 + i));
    Rig r(43500, K8, K8, bodies);
    IdSet frozen;
    for (const auto &body : bodies) frozen.insert(r.s.host.id_of(r.s.node, body));
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await();
        r.d.answer_match(frozen);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    const auto c = make_body(43600), x = make_body(43601);
    r.s.host.admit(r.s.node, c);
    const auto idc = r.s.host.id_of(r.s.node, c), idx = r.s.host.id_of(r.s.node, x);
    r.enter();
    r.d.await(120000000, 0);
    const auto polls = r.polls();
    BOOST_REQUIRE_EQUAL(polls.front().poll.mode, 2U);
    auto raw = frozen;
    raw.insert(idc);
    raw.insert(idx);
    const PeerClaim claim{raw, raw, other_root(polls.front().poll.root)};
    r.d.send(polls.front(), fallback_reply(polls.front().poll, claim, 16));
    BOOST_CHECK_EQUAL(fetches_of(r.s.host, r.s.node, idx), 1U);
}

// §§6.5, 6.11: a probe is correlated by its peer as well as its poll_id. Mutation: accepting another peer's echo counts
// no stale reply, and lets the idle node of the second part leave catch-up.
BOOST_AUTO_TEST_CASE(T43_a_probe_answer_from_another_peer_is_stale_and_exits_nothing) {
    const auto c = make_body(43620);
    Rig r(43620, K8, K8, {c});
    r.enter();
    r.s.host.remove(r.s.node, key_of(c));
    BOOST_REQUIRE(r.s.host.stats(r.s.node).idle);
    const auto opened = r.d.await(120000000, 0);
    const auto probe = r.open_probe(opened.round.start);
    BOOST_REQUIRE(probe.has_value());
    const auto other = *std::find_if(r.s.peers.begin(), r.s.peers.end(), [&](PeerId peer) { return peer != probe->peer; });
    const auto stale = r.s.host.stats(r.s.node).counters.stale_replies;
    r.s.host.inject(r.s.node, other, match_reply(probe->poll, {}));
    BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).counters.stale_replies, stale + 1);
    r.s.host.inject(r.s.node, probe->peer, abstain_reply(probe->poll, ow::RESOURCE_LIMITED));
    for (const auto &poll : r.polls()) r.d.send(poll, abstain_reply(poll.poll, ow::RESOURCE_LIMITED));
    const auto seen = cumulative_polls(r);
    r.d.await(120000000, 0);
    BOOST_CHECK_GT(cumulative_polls(r), seen);
}

// §6.11: "The run isn't cleared on leaving, since the root doesn't change." Mutation: clearing it leaves a run of 0.
BOOST_AUTO_TEST_CASE(T43_leaving_catchup_keeps_the_root_run) {
    const auto c = make_body(43640), extra = make_body(43641);
    Rig r(43640, K8, K8, {c});
    const auto idc = r.s.host.id_of(r.s.node, c);
    r.enter();
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        const auto opened = r.d.await(120000000, 0);
        r.answer_probe(opened.round.start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) r.d.send(poll, match_reply(poll.poll, {idc}));
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    r.s.host.admit(r.s.node, extra);
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return find_body(h.stats(r.s.node), key_of(extra))->body_class == BodyClass::active; }, r.s.host.now() + 60000000));
    // This round's probe answers, and every slot matches the root. Leaving keeps the round's score.
    const auto opened = r.d.await(120000000, 0);
    r.answer_probe(opened.round.start, std::nullopt);
    const auto polls = r.polls();
    BOOST_REQUIRE_EQUAL(polls.front().poll.mode, 2U);
    for (const auto &poll : polls) r.d.send(poll, match_reply(poll.poll, poll.candidates));
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).root_run_length, 1U);
    const auto seen = cumulative_polls(r);
    r.d.await(120000000, 0);
    BOOST_CHECK_EQUAL(cumulative_polls(r), seen);
    BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).root_run_length, 1U);
}

// §6.11: a probe "ends at round end". Mutation: a good answer kept from an earlier round lets a later freeze leave,
// with every probe since abstaining.
BOOST_AUTO_TEST_CASE(T43_a_probe_answer_does_not_carry_over_to_a_later_freeze) {
    const auto c = make_body(43660);
    Rig r(43660, K8, K8, {c});
    const auto idc = r.s.host.id_of(r.s.node, c);
    r.enter();
    bool first = true;
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round, first = false) {
        const auto opened = r.d.await(120000000, 0);
        if (first) r.answer_probe(opened.round.start, std::nullopt);
        else r.answer_probe(opened.round.start, ow::RESOURCE_LIMITED);
        for (const auto &poll : r.polls()) r.d.send(poll, match_reply(poll.poll, {idc}));
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    const auto seen = cumulative_polls(r);
    r.d.await(120000000, 0);
    BOOST_CHECK_GT(cumulative_polls(r), seen);
}

// §6.11: "if it is fetched in catch-up the core emits frozen_conflict_with_network". Outside catch-up, it doesn't.
// Mutation: emitting it on any frozen_conflict outcome fails the count. T45's standing case holds the other side.
BOOST_AUTO_TEST_CASE(T45_a_frozen_conflict_outside_catchup_is_no_network_conflict) {
    const auto a = make_body(45100), b = make_conflict(45101, a), c = make_body(45102);
    Rig r(45100, K8, K8, {a});
    const auto ida = r.s.host.id_of(r.s.node, a), idb = r.s.host.id_of(r.s.node, b), idc = r.s.host.id_of(r.s.node, c);
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await();
        r.d.answer_match({ida});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    r.s.host.admit(r.s.node, c);
    BodyRule refused;
    refused.status = BodyStatus::refused;
    refused.refusal = RefusalReason::frozen_conflict;
    refused.body_tx_hash = b->tx_hash();
    refused.deliver_admission = false;
    rule_all(r.s.host, r.s.node, r.s.peers, idb, refused);
    r.d.await();
    BOOST_REQUIRE_EQUAL(cumulative_polls(r), 0U);
    for (const auto &poll : r.polls()) {
        auto claim = claimed({idc, idb});
        claim.root = other_root(poll.poll.root);
        r.d.send(poll, diff_reply(poll, claim));
    }
    BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return holds(h.stats(r.s.node).local_rejected, idb); }, r.s.host.now() + 30000000));
    BOOST_REQUIRE_EQUAL(cumulative_polls(r), 0U);
    BOOST_CHECK_EQUAL(anomalies_of(r.s.host, r.s.node, Anomaly::frozen_conflict_with_network), 0U);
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

// §6.11: the interval's edges. A poll exactly the interval after the last one served is read as not within it, as §6.9's
// "no closer than" reads for the poller. Mutation: one microsecond either way moves one of these checks.
BOOST_AUTO_TEST_CASE(T46_the_responder_interval_is_exact_to_the_microsecond) {
    const auto interval = Config{}.catchup_serve_interval;
    Responder p(46200);
    const auto peer = p.r.s.peers[0];
    const auto root = p.r.s.host.stats(p.r.s.node).working_root;
    const std::set<std::uint64_t> both{p.idx, p.idc};
    BOOST_REQUIRE(!p.refused(p.ask(peer, p.cumulative(root, both))));
    p.r.s.host.run_for(interval - 1);
    BOOST_CHECK(p.refused(p.ask(peer, p.cumulative(root, both))));
    p.r.s.host.run_for(1);
    BOOST_CHECK(!p.refused(p.ask(peer, p.cumulative(root, both))));
}

// §6.11: "Budget is charged at §6.4 step 4 on this raw set", the cumulative one. §12's charge is 64 + raw + cells.
// Mutation: charging the ordinary set takes 60 too few.
BOOST_AUTO_TEST_CASE(T46_mode_2_is_charged_on_the_cumulative_raw_set) {
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 60; ++i) bodies.push_back(make_body(46300 + i));
    Rig r(46300, K8, K8, bodies);
    IdSet frozen;
    for (const auto &body : bodies) frozen.insert(r.s.host.id_of(r.s.node, body));
    for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await();
        r.d.answer_match(frozen);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    const auto now = r.s.host.stats(r.s.node);
    const auto peer = r.s.peers.front();
    ow::Poll poll;
    poll.header = {now.tip_context, now.epoch, now.prefix_root, 777001};
    poll.nonce[0] = 0x46;
    poll.root = now.working_root;
    poll.set_size = frozen.size();
    poll.mode = 2;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(frozen.begin(), frozen.end()), 0, 1);
    const auto before = peer_of(now, peer)->responder_budget;
    r.s.host.inject(r.s.node, peer, ow::encode(ow::Message{poll}));
    const auto after = peer_of(r.s.host.stats(r.s.node), peer)->responder_budget;
    BOOST_CHECK_EQUAL(before - after, 64 + frozen.size() + now.advertised_ids.size() + 1);
}

// §6.11: the cumulative state's exclusions are X, so a reply to mode=2 lists them. Mutation: an empty list.
BOOST_AUTO_TEST_CASE(T46_a_cumulative_fallback_lists_the_exclusions) {
    const auto a = make_body(46400), b = make_conflict(46401, a);
    Rig r(46400, K8, K8, {a, b});
    r.d.await(120000000, 0);
    const auto now = r.s.host.stats(r.s.node);
    BOOST_REQUIRE_EQUAL(now.exclusions.size(), 1U);
    ow::Poll poll;
    poll.header = {now.tip_context, now.epoch, now.prefix_root, 777002};
    poll.nonce[0] = 0x47;
    poll.root = other_root(now.working_root);
    std::set<std::uint64_t> many;
    for (std::uint64_t i = 1; i <= 200; ++i) many.insert(0x4242000ULL + i * 131);
    poll.set_size = many.size();
    poll.mode = 2;
    poll.n = 2;
    poll.cells = snowstorm_oracle::encode(many, 0, 2);
    r.s.host.inject(r.s.node, r.s.peers.front(), ow::encode(ow::Message{poll}));
    bool replied = false;
    for (const auto &send : sends_in(r.s.host.last_actions(r.s.node))) {
        const auto parsed = ow::parse(send.bytes);
        if (parsed.verdict != ow::Verdict::ok) continue;
        const auto *reply = std::get_if<ow::Reply>(&*parsed.message);
        if (reply == nullptr) continue;
        replied = true;
        BOOST_CHECK(reply->exclusions == std::vector<std::uint64_t>(now.exclusions.begin(), now.exclusions.end()));
    }
    BOOST_CHECK(replied);
}

// §6.11: a retained overlay root draws MATCH "with the proof over that set's IDs", "however far the responder has moved
// on". Mutation: a count off by one makes each older overlay's proof wrong, which the newest alone can't show.
BOOST_AUTO_TEST_CASE(T46_every_retained_overlay_root_matches_over_its_own_ids) {
    Rig r(46500, K8, K8, {make_body(46500), make_body(46501)});
    std::vector<IdSet> epochs;
    IdSet current{r.s.host.id_of(r.s.node, make_body(46500)), r.s.host.id_of(r.s.node, make_body(46501))};
    for (unsigned batch = 0; batch < 3; ++batch) {
        const auto before = frozen_count(r.s.host, r.s.node);
        for (unsigned round = 0; round < 64 && frozen_count(r.s.host, r.s.node) == before; ++round) {
            r.d.await();
            r.d.answer_match(current);
        }
        BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), before + 1);
        epochs.push_back(current);
        current.clear();
        for (unsigned i = 0; i < 3; ++i) {
            const auto body = make_body(46600 + batch * 10 + i);
            r.s.host.admit(r.s.node, body);
            current.insert(r.s.host.id_of(r.s.node, body));
        }
        BOOST_REQUIRE(r.s.host.run_until([&](const Host &h) { return !h.stats(r.s.node).idle; }, r.s.host.now() + 60000000));
    }
    const auto now = r.s.host.stats(r.s.node);
    BOOST_REQUIRE_EQUAL(now.batches.size(), 3U);
    std::set<std::uint64_t> upto;
    for (std::size_t e = 0; e < 3; ++e) {
        upto.insert(epochs[e].begin(), epochs[e].end());
        ow::Poll poll;
        poll.header = {now.tip_context, now.epoch, now.prefix_root, 778000 + e};
        poll.nonce[0] = static_cast<Byte>(0x50 + e);
        poll.root = now.batches[e].overlay_root;
        poll.set_size = upto.size();
        poll.mode = 2;
        poll.n = 1;
        poll.cells = snowstorm_oracle::encode(upto, 0, 1);
        const auto peer = r.s.peers[e];
        r.s.host.inject(r.s.node, peer, ow::encode(ow::Message{poll}));
        bool matched = false;
        for (const auto &send : sends_in(r.s.host.last_actions(r.s.node))) {
            const auto parsed = ow::parse(send.bytes);
            if (parsed.verdict != ow::Verdict::ok) continue;
            if (const auto *match = std::get_if<ow::Match>(&*parsed.message)) {
                matched = true;
                BOOST_CHECK(match->proof == o::candidate_proof(poll.nonce, std::vector<std::uint64_t>(upto.begin(), upto.end())));
            }
        }
        BOOST_CHECK(matched);
    }
}

// §8.1: K is set "at the first round after a tip reset, a rollover or a performed idle cut". Mutation: with auto_cut off a
// rollover performs no cut, so a K relatched only at a cut stays at 7.
BOOST_AUTO_TEST_CASE(T18_k_relatches_at_a_rollover_with_auto_cut_off) {
    const auto body = make_body(0x18f301);
    Scripted s(0x18f301, MIN_PEERS, 256, {body}, [](Config &config) {
        config.auto_cut = false;
        config.sample_size = 8;
    });
    Driver d(s.host, s.node);
    const auto id = s.host.id_of(s.node, body);
    s.host.cut_request(s.node);
    const auto opened = d.await(120000000, 0);
    BOOST_REQUIRE_EQUAL(opened.round.k, 7U);
    s.host.connect_wire(s.node, silent_peer());
    for (unsigned round = 0; round < 64 && s.host.ledger(s.node).frozen.empty(); ++round) {
        d.answer_match({id});
        if (s.host.ledger(s.node).frozen.empty()) d.await(120000000, 0);
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    const auto next = d.await(120000000, 0);
    BOOST_CHECK_EQUAL(next.round.k, 8U);
    BOOST_CHECK_EQUAL(next.latched_k, 8U);
}

// §6.7: decoding reads the current reference. With auto_cut off a freeze performs no cut, so nothing else drops a cache a
// fallback reply filled. Mutation: no invalidation at the freeze decodes against the frozen bodies, 16 differences more
// than 8 cells carry, and y isn't fetched. The abort build also sees it, on any read.
BOOST_AUTO_TEST_CASE(T18_a_reply_after_a_freeze_with_auto_cut_off_decodes_against_the_new_reference) {
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 16; ++i) bodies.push_back(make_body(0x18f400 + i));
    Scripted s(0x18f400, MIN_PEERS, 256, bodies, [](Config &config) {
        config.auto_cut = false;
        config.sample_size = MIN_PEERS;
    });
    Driver d(s.host, s.node);
    IdSet ids;
    for (const auto &body : bodies) ids.insert(s.host.id_of(s.node, body));
    s.host.cut_request(s.node);
    d.await(120000000, 0);
    auto polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{ids, ids, other_root(polls[0].poll.root)}, 64));
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], match_reply(polls[i].poll, ids));
    for (unsigned round = 0; round < 64 && s.host.ledger(s.node).frozen.empty(); ++round) {
        d.await(120000000, 0);
        d.answer_match(ids);
    }
    BOOST_REQUIRE_EQUAL(s.host.ledger(s.node).frozen.size(), 1U);
    const auto x = make_body(0x18f420), y = make_body(0x18f421);
    s.host.admit(s.node, x);
    d.await(120000000, 0);
    polls = d.polls();
    const auto idy = s.host.id_of(s.node, y);
    const auto advertised = s.host.stats(s.node).advertised_ids;
    IdSet raw(advertised.begin(), advertised.end());
    raw.insert(idy);
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{raw, raw, other_root(polls[0].poll.root)}, 8));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idy), 1U);
}

// §6.7, the same at an idle cut with nothing to select: contested pairs leave the return step's reference empty, and no
// selection touches it. Mutation: no invalidation in the return step decodes against 16 old bodies in 8 cells.
BOOST_AUTO_TEST_CASE(T18_a_reply_after_a_return_step_that_selects_nothing_decodes_against_the_new_reference) {
    constexpr std::uint32_t k = 8;
    std::vector<TxHandle> bodies;
    for (unsigned i = 0; i < 8; ++i) {
        bodies.push_back(make_body(0x18f500 + 2 * i));
        bodies.push_back(make_conflict(0x18f501 + 2 * i, bodies.back()));
    }
    // One more peer than K, so §8.2's coin isn't drawn and y=n stays still.
    Scripted s(0x18f500, k + 1, 256, bodies, [](Config &config) {
        config.sample_size = k;
        config.contested_min_time = 0;
    });
    Driver d(s.host, s.node);
    IdSet ids;
    std::map<ShortId, std::uint32_t> even;
    for (const auto &body : bodies) {
        ids.insert(s.host.id_of(s.node, body));
        even[s.host.id_of(s.node, body)] = k / 2;
    }
    d.await(120000000, 0);
    auto polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{ids, ids, other_root(polls[0].poll.root)}, 64));
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], abstain_reply(polls[i].poll, oracle_wire::RESOURCE_LIMITED));
    for (unsigned round = 0; round < 80 && s.host.stats(s.node).counters.contested_sets == 0; ++round) {
        d.await(120000000, 0);
        vote(d, k, even);
    }
    BOOST_REQUIRE_GE(s.host.stats(s.node).counters.contested_sets, 1U);
    // Replies naming them would disclose them, so peers now abstain, and the idle cut leaves everything open.
    for (unsigned round = 0; round < 8 && !s.host.stats(s.node).advertised_ids.empty(); ++round) {
        d.await(120000000, 0);
        d.abstain_all();
    }
    const auto y = make_body(0x18f520);
    const auto idy = s.host.id_of(s.node, y);
    BOOST_REQUIRE(s.host.stats(s.node).advertised_ids.empty());
    d.await(120000000, 0);
    polls = d.polls();
    d.send(polls[0], fallback_reply(polls[0].poll, PeerClaim{{idy}, {idy}, other_root(polls[0].poll.root)}, 8));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, idy), 1U);
}

// §6.11 v5.29 (the owner's decision on H1), replacing T27_a_node_that_retired_a_child_peers_froze_waits_for_its_own_root:
// the node retired B0, peers froze {B,B0}. In catch-up an ordinary round where every decoded reply lists B0 makes it a
// candidate, trial rounds poll the yield root rho({B,B0}), and a qualifying run of yield matches yields B0 and freezes
// {B,B0} at that round end.
// Mutation: no yield leaves the node frozen at nothing; a trial over the working root never matches; a yield that doesn't
// carry the run into the root run freezes later or not at all, and fails the round count.
BOOST_AUTO_TEST_CASE(T27_a_node_that_retired_a_child_peers_froze_yields_it_and_freezes_both) {
    RetiredChildren n(28000, 1);
    auto &r = n.r;
    r.d.await(120000000, 0);
    BOOST_REQUIRE(r.in_catchup_round());
    answer_ordinary(r, n.everyone(n.held(1)));
    unsigned trials = 0;
    for (unsigned round = 0; round < 32 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await(120000000, 0);
        if (polls_carry(r, n.yield_root(1))) {
            ++trials;
            answer_trial(r, n.held(1));
        } else {
            answer_ordinary(r, n.everyone(n.held(1)));
        }
    }
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    const auto &frozen = r.s.host.ledger(r.s.node).frozen.back();
    std::set<TxKey> batch;
    for (const auto &entry : frozen.batch) batch.insert(entry.key);
    BOOST_CHECK(batch == keys({n.b, n.children[0]}));
    const auto needed = unanimous_rounds_to_qualify();
    BOOST_REQUIRE_GT(needed, 0U);
    BOOST_CHECK_EQUAL(trials, needed); // Yielded and frozen at the round end where the run qualified.
}

// §6.11 abuse rows: one claim yields nothing. A single listing makes no candidate, a single yield match makes no yield and
// the next round captures the working root, and a run that doesn't qualify yields nothing.
// Mutation: candidates from one listing open a trial; a yield on one match, or on a run below the table, revives B0; trials
// in consecutive rounds after a failure fail the pacing check.
BOOST_AUTO_TEST_CASE(T27_one_listing_one_match_or_a_short_run_yields_nothing) {
    RetiredChildren n(28100, 1);
    auto &r = n.r;
    const auto working = oracle_root({key_of(n.b)});
    // One listing.
    r.d.await(120000000, 0);
    std::vector<IdSet> one_lists = n.everyone(n.held(0));
    one_lists[0] = n.held(1);
    answer_ordinary(r, one_lists);
    r.d.await(120000000, 0);
    BOOST_CHECK(!polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(polls_carry(r, working));
    // Every slot lists B0 now, so the next round is a trial; one match there yields nothing.
    answer_ordinary(r, n.everyone(n.held(1)));
    r.d.await(120000000, 0);
    BOOST_REQUIRE(polls_carry(r, n.yield_root(1)));
    answer_trial(r, n.held(1), 1);
    BOOST_CHECK(n.class_of(0) == BodyClass::retired);
    // A trial without success: the next round captures the working root.
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, working));
    answer_ordinary(r, n.everyone(n.held(1)));
    // A run shorter than the table's, then a trial below a.
    const auto needed = unanimous_rounds_to_qualify();
    BOOST_REQUIRE_GE(needed, 2U);
    for (unsigned round = 0; round + 1 < needed; ++round) {
        r.d.await(120000000, 0);
        BOOST_REQUIRE(polls_carry(r, n.yield_root(1)));
        answer_trial(r, n.held(1));
        BOOST_CHECK(n.class_of(0) == BodyClass::retired);
    }
    r.d.await(120000000, 0);
    BOOST_REQUIRE(polls_carry(r, n.yield_root(1)));
    answer_trial(r, n.held(1), r.a() - 1);
    BOOST_CHECK(n.class_of(0) == BodyClass::retired);
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
}

// §6.11 abuse row, review Y1: a poisoned listing. Z, another ID retired here, is listed by a-1 responders, one short of
// support, beside B0, which every responder lists. Only IDs at least `a` slots list are candidates, so the trial's root
// leaves Z out, and the yield follows the supported set. The harness recomputes W_y from each ordinary round's decoded
// listings and requires every trial poll to carry rho(O ∪ W_y).
// Mutation: counting fewer than `a` listers puts Z in W_y and the trial root, which no responder's match proves.
BOOST_AUTO_TEST_CASE(T27_a_poisoned_listing_adds_nothing_to_a_trial) {
    RetiredChildren n(28200, 2); // children[0] is B0, which peers froze; children[1] is Z, which they didn't.
    auto &r = n.r;
    r.d.await(120000000, 0);
    auto lists = n.everyone(n.held(1));
    for (std::uint32_t i = 0; i + 1 < r.a(); ++i) lists[i].insert(n.ids[1]);
    answer_ordinary(r, lists);
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(!polls_carry(r, n.yield_root(2)));
    follow(r, n.yield_root(1), n.held(1), lists, [&] { return frozen_count(r.s.host, r.s.node) != 0; });
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK(last_batch(r) == keys({n.b, n.children[0]})); // Z isn't in it; the rollover then ends its item (§5.5).
}

// §6.11 abuse row, review Z3: an undecoded round. Every slot's reply holds B0, but only a-1 decode: the rest are fallback
// REPLYs of one cell over B0 and three IDs nobody here holds, which can't peel. Support counts only decoded replies, so
// the round has no candidates and the next round isn't a trial; with `a` decoded, the next round is one.
// Mutation: counting undecoded replies toward support opens a trial after the first round.
BOOST_AUTO_TEST_CASE(T27_a_round_with_fewer_than_a_decoded_replies_opens_no_trial) {
    RetiredChildren n(28300, 1);
    auto &r = n.r;
    const auto working = oracle_root({key_of(n.b)});
    IdSet undecodable = n.held(1);
    for (std::uint64_t i = 0; i < 3; ++i) undecodable.insert(r.s.host.id_of(r.s.node, make_body(28310 + i)));
    r.d.await(120000000, 0);
    const auto polls = r.polls();
    for (std::size_t i = 0; i < polls.size(); ++i) {
        if (i + 1 < r.a()) {
            auto claim = claimed(n.held(1));
            claim.root = other_root(polls[i].poll.root);
            r.d.send(polls[i], diff_reply(polls[i], claim));
        } else {
            r.d.send(polls[i], fallback_reply(polls[i].poll, claimed(undecodable), 1, other_root(polls[i].poll.root)));
        }
    }
    r.d.await(120000000, 0);
    BOOST_CHECK(!polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(polls_carry(r, working));
    answer_ordinary(r, std::vector<IdSet>(r.a(), n.held(1)));
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(n.class_of(0) == BodyClass::retired);
}

// §6.11, the core review's rows: a reply that excludes B0, holding it but not IN, doesn't list it as support, and nor
// does a reply that decodes only in part. With a-1 replies listing B0 IN, two holding it but excluding it, and the rest
// partly decoded fallback REPLYs over B0, the next round isn't a trial; a listing IN from `a` slots opens one.
// Mutation: counting an excluded positive, or a partly decoded reply's positives, opens a trial after the first round.
BOOST_AUTO_TEST_CASE(T27_a_reply_excluding_the_id_or_partly_decoded_adds_no_support) {
    RetiredChildren n(28350, 1);
    auto &r = n.r;
    const auto working = oracle_root({key_of(n.b)});
    IdSet partial = n.held(1);
    for (std::uint64_t i = 0; i < 6; ++i) partial.insert(r.s.host.id_of(r.s.node, make_body(28360 + i)));
    const auto before = v527::decode_outcomes(r.s.host.stats(r.s.node));
    r.d.await(120000000, 0);
    const auto polls = r.polls();
    const std::size_t listing = r.a() - 1, excluding = 2;
    for (std::size_t i = 0; i < polls.size(); ++i) {
        PeerClaim claim = claimed(n.held(1));
        if (i >= listing && i < listing + excluding) claim.candidates = n.held(0);
        claim.root = other_root(polls[i].poll.root);
        if (i < listing + excluding) r.d.send(polls[i], diff_reply(polls[i], claim));
        else r.d.send(polls[i], fallback_reply(polls[i].poll, claimed(partial), 4, other_root(polls[i].poll.root)));
    }
    r.d.await(120000000, 0);
    BOOST_CHECK(!polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(polls_carry(r, working));
    const auto after = v527::decode_outcomes(r.s.host.stats(r.s.node));
    BOOST_REQUIRE(before && after);
    BOOST_TEST_MESSAGE("partly decoded fallbacks: " << after->partial - before->partial << ", undecoded: " << after->none - before->none);
    BOOST_CHECK_GT(after->partial + after->none, before->partial + before->none);
    answer_ordinary(r, std::vector<IdSet>(r.a(), n.held(1)));
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, n.yield_root(1)));
}

// §6.11 v5.30, the owner's decision that yielding is symmetric: a node FINAL-in on X whose rival Y the network froze. Y is
// an in-rival candidate, the trial polls rho({Y}), and a qualifying run drops X's FINAL-in by the mirror rule and freezes Y.
// Mutation: a node that doesn't treat Y as a candidate never trials; one that keeps X's FINAL-in keeps Y out of W.
BOOST_AUTO_TEST_CASE(T27_a_node_final_in_on_x_yields_to_a_network_that_froze_its_rival) {
    const auto x = make_body(28400);
    const auto y = make_conflict(28401, x);
    Rig r(28400, K8, K8, {x, y});
    const auto idx = r.s.host.id_of(r.s.node, x), idy = r.s.host.id_of(r.s.node, y);
    for (unsigned round = 0; round < 24 && find_item(r.s.host.stats(r.s.node), idx)->finality != Finality::final_in; ++round) {
        r.d.await();
        vote(r.d, K8, {{idx, K8}, {idy, 0}});
    }
    BOOST_REQUIRE(find_item(r.s.host.stats(r.s.node), idx)->finality == Finality::final_in);
    r.enter();
    const auto yield_root = oracle_root({key_of(y)});
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idy}));
    bool trialled = false;
    for (unsigned round = 0; round < 32 && frozen_count(r.s.host, r.s.node) == 0; ++round) {
        r.d.await(120000000, 0);
        if (polls_carry(r, yield_root)) {
            trialled = true;
            answer_trial(r, IdSet{idy});
        } else {
            answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idy}));
        }
    }
    BOOST_CHECK(trialled);
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    std::set<TxKey> batch;
    for (const auto &entry : r.s.host.ledger(r.s.node).frozen.back().batch) batch.insert(entry.key);
    BOOST_CHECK(batch == std::set<TxKey>{key_of(y)});
    BOOST_CHECK_EQUAL(anomalies_of(r.s.host, r.s.node, Anomaly::conflict_double_final_in), 0U);
}

// §6.11 "The candidates are the IDs supported in the latest ordinary catch-up round": recomputed each ordinary round, never
// accumulated. Every slot lists B0 and Z, both retired here, so the trial polls rho({B,B0,Z}); it draws no match, and the
// next round is ordinary. Then every slot lists B0 only, and the next trial polls rho({B,B0}), which freezes.
// Mutation: accumulating candidates keeps Z in the second trial's root; a trial right after the failed one fails the
// working-root check.
BOOST_AUTO_TEST_CASE(T27_candidates_are_recomputed_each_ordinary_round_and_never_accumulate) {
    RetiredChildren n(28500, 2);
    auto &r = n.r;
    const auto working = oracle_root({key_of(n.b)});
    r.d.await(120000000, 0);
    answer_ordinary(r, n.everyone(n.held(2)));
    r.d.await(120000000, 0);
    BOOST_REQUIRE(polls_carry(r, n.yield_root(2)));
    answer_trial(r, n.held(2), 0);
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, working));
    answer_ordinary(r, n.everyone(n.held(1)));
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, n.yield_root(1)));
    BOOST_CHECK(!polls_carry(r, n.yield_root(2)));
    follow(r, n.yield_root(1), n.held(1), n.everyone(n.held(1)), [&] { return frozen_count(r.s.host, r.s.node) != 0; });
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK(last_batch(r) == keys({n.b, n.children[0]}));
}

// H1, the owner's decision, settled by the yield: "when the node learns through catch-up that peers froze an epoch containing
// the transaction, it drops its own 'out' verdict on it and follows the network." This node voted B itself out while C holds
// W, and its peers froze {C,B}. From v5.32 an empty W would let the next cut return B (§5.4), so H1's case is the one between
// cuts, with W nonempty. In catch-up every slot lists C and B, the trial polls rho({C,B}), and a qualifying run yields B and
// freezes {C,B}, within the tip.
// Mutation: a node that keeps B's FINAL-out until the tip freezes nothing.
BOOST_AUTO_TEST_CASE(T27_h1_a_node_final_out_on_a_body_peers_froze_recovers_within_the_tip) {
    const auto c = make_body(28549), b = make_body(28550);
    Rig r(28550, K8, K8, {c, b});
    const auto idc = r.s.host.id_of(r.s.node, c), idb = r.s.host.id_of(r.s.node, b);
    for (unsigned round = 0; round < 24 && !retired(r.s.host.stats(r.s.node), b); ++round) {
        r.d.await();
        vote(r.d, K8, {{idc, K8}, {idb, 0}});
    }
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), b));
    BOOST_REQUIRE(!r.s.host.stats(r.s.node).idle);
    r.enter();
    r.d.await(120000000, 0);
    BOOST_REQUIRE(r.in_catchup_round());
    const IdSet held{idc, idb};
    answer_ordinary(r, std::vector<IdSet>(K8, held));
    r.d.await(120000000, 0);
    const auto yield_root = oracle_root(keys({c, b}));
    BOOST_CHECK(polls_carry(r, yield_root));
    const auto trials = follow(r, yield_root, held, std::vector<IdSet>(K8, held), [&] { return frozen_count(r.s.host, r.s.node) != 0; });
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK(last_batch(r) == keys({c, b}));
    BOOST_CHECK_EQUAL(trials, unanimous_rounds_to_qualify());
    BOOST_CHECK_EQUAL(yield_counters(r).yields, 1U);
}

// §5.3 and §6.11 v5.33 (retired removal): removing the last body of a retired item ends the item, so its ID is no longer
// FINAL-out here and isn't a candidate. B is voted out while C holds W, and the host removes B. Every slot of the next
// ordinary catch-up rounds lists C and B: no trial opens and the polls carry the working root rho({C}). B is then an
// untracked ID, so the listing is an ordinary disclosure (§7.1 row 8), whose fetch is allowed; no yield fetch exists.
// Mutation: a node that keeps B's FINAL-out item past the removal trials rho({C,B}).
BOOST_AUTO_TEST_CASE(T27_a_removed_retired_body_leaves_no_candidate) {
    const auto c = make_body(28560), b = make_body(28561);
    Rig r(28560, K8, K8, {c, b});
    const auto idc = r.s.host.id_of(r.s.node, c), idb = r.s.host.id_of(r.s.node, b);
    for (unsigned round = 0; round < 24 && !retired(r.s.host.stats(r.s.node), b); ++round) {
        r.d.await();
        vote(r.d, K8, {{idc, K8}, {idb, 0}});
    }
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), b));
    r.s.host.remove(r.s.node, key_of(b));
    BOOST_REQUIRE(!r.s.host.stats(r.s.node).idle);
    r.enter();
    const auto working = oracle_root({key_of(c)});
    for (unsigned round = 0; round < 3; ++round) {
        r.d.await(120000000, 0);
        BOOST_REQUIRE(r.in_catchup_round());
        BOOST_CHECK(polls_carry(r, working));
        answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idb}));
    }
    BOOST_CHECK_EQUAL(yield_counters(r).trial_rounds, 0U);
}

// §6.11 "More than one batch": peers' roots are cumulative, so a node whose divergence spans two of their batches, {B,B0}
// and then {B1}, matches their later overlay when W_y holds both batches' members, and freezes them as one batch with the
// same root (§1.6).
// Mutation: a yield limited to one candidate per trial polls a root no peer holds and never freezes.
BOOST_AUTO_TEST_CASE(T27_a_divergence_over_two_peer_batches_freezes_as_one_batch_with_their_root) {
    RetiredChildren n(28600, 2);
    auto &r = n.r;
    r.d.await(120000000, 0);
    answer_ordinary(r, n.everyone(n.held(2)));
    r.d.await(120000000, 0);
    BOOST_REQUIRE(polls_carry(r, n.yield_root(2)));
    follow(r, n.yield_root(2), n.held(2), n.everyone(n.held(2)), [&] { return frozen_count(r.s.host, r.s.node) != 0; });
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK(last_batch(r) == keys({n.b, n.children[0], n.children[1]}));
    BOOST_CHECK(r.s.host.ledger(r.s.node).frozen.back().overlay_root == n.yield_root(2));
}

// §6.11 "Supported descendants" (Z1, and v5.31 C6): G, relayed while its parent B0 was retired, sits in U, since
// selection never takes it (§5.4 condition 2). Its other parent is B, in W. Supported, it is a follower: it enters W_y and
// freezes with B0. Listed by fewer than `a` slots, it isn't, and the yield freezes {B,B0} without it.
// Mutation: requiring every parent to be a candidate or follower (before C6) leaves G out; taking an unsupported child
// puts it in the root.
BOOST_AUTO_TEST_CASE(T27_a_supported_u_child_of_a_candidate_follows_it_and_freezes_with_it) {
    for (const bool supported : {true, false}) {
        BOOST_TEST_CONTEXT("supported=" << supported) {
            RetiredChildren n(28650 + supported, 1);
            auto &r = n.r;
            const auto g = make_spender(28660 + supported, {{n.children[0]->txid(), 0}, {n.b->txid(), 5}});
            r.s.host.admit(r.s.node, g);
            BOOST_REQUIRE(observed(r.s.host.stats(r.s.node), g).body_class == BodyClass::open);
            const auto idg = r.s.host.id_of(r.s.node, g);
            auto lists = n.everyone(n.held(1));
            for (std::uint32_t i = 0; i < (supported ? K8 : r.a() - 1); ++i) lists[i].insert(idg);
            auto ids = n.held(1);
            if (supported) ids.insert(idg);
            const auto yield_root = supported ? oracle_root(keys({n.b, n.children[0], g})) : n.yield_root(1);
            r.d.await(120000000, 0);
            answer_ordinary(r, lists);
            r.d.await(120000000, 0);
            BOOST_CHECK(polls_carry(r, yield_root));
            follow(r, yield_root, ids, lists, [&] { return frozen_count(r.s.host, r.s.node) != 0; });
            BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
            BOOST_CHECK(last_batch(r) == (supported ? keys({n.b, n.children[0], g}) : keys({n.b, n.children[0]})));
        }
    }
}

// §6.11 "FINAL-in waiting" and §8.7 step 4: a Pending FINAL-in item P, unrelated to the yield, keeps its veto. The yield at
// the qualifying trial's round end carries the yield run as the root run, since §8.5 then gives W_y, and the veto holds
// the freeze; the carried run goes on growing on matches, with nothing frozen.
// Mutation: clearing the yield run at the yield restarts the root run at zero; freezing through the veto fails the count;
// dropping P's FINAL-in or its record at the yield fails the record check.
BOOST_AUTO_TEST_CASE(T27_a_yield_held_by_a_pending_veto_carries_its_run_as_the_root_run) {
    const auto b = make_body(28750);
    const auto b0 = make_child(28751, {b});
    const auto p = make_body(28752);
    Rig r(28750, K8, K8, {b, b0}, {}, long_veto);
    const auto idb = r.s.host.id_of(r.s.node, b), id0 = r.s.host.id_of(r.s.node, b0), idp = r.s.host.id_of(r.s.node, p);
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    for (unsigned round = 0; round < 32; ++round) {
        const auto st = r.s.host.stats(r.s.node);
        if (retired(st, b0) && final_in_pending(st, idp)) break;
        r.d.await();
        vote(r.d, K8, {{idb, K8}, {id0, 0}, {idp, K8}});
    }
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), b0));
    BOOST_REQUIRE(final_in_pending(r.s.host.stats(r.s.node), idp));
    r.enter();
    const IdSet held{idb, id0};
    const auto yield_root = oracle_root(keys({b, b0}));
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, held));
    r.d.await(120000000, 0);
    const auto trials = follow(r, yield_root, held, std::vector<IdSet>(K8, held), [&] { return yield_counters(r).yields != 0; });
    BOOST_REQUIRE_EQUAL(yield_counters(r).yields, 1U);
    BOOST_CHECK_EQUAL(trials, unanimous_rounds_to_qualify());
    auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    BOOST_CHECK(st.working_root == yield_root);
    BOOST_CHECK_EQUAL(st.root_run_length, trials);
    BOOST_CHECK(final_in_pending(st, idp));
    auto length = st.root_run_length;
    for (unsigned round = 0; round < 3; ++round) {
        r.d.await(120000000, 0);
        BOOST_REQUIRE(polls_carry(r, yield_root));
        answer_trial(r, held);
        r.d.end_round();
        st = r.s.host.stats(r.s.node);
        BOOST_CHECK_GT(st.root_run_length, length);
        length = st.root_run_length;
        BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    }
}

// §6.11 "Pinned" (v5.31, C1 and P1): a candidate is pinned only when a direct rival W_y would take OUT is now active and
// stored IN and an earlier yield since the last performed cut moved it IN; "a rival already stored OUT doesn't pin". X is
// FINAL-in here and Y and Z, its rivals, are retired; C, independent of them, holds W throughout, so no cut runs. P, a
// Pending FINAL-in item, holds every freeze. The first yield moves Y IN and X OUT. Rounds lacking Y, with every third
// holding it so its OUT run stays short of FINAL-out, then take Y to stored OUT while it stays active. When every slot lists
// Z, Y doesn't pin it: the very next round is a trial on rho({C,Z}), and a qualifying run yields Z.
// Mutation: a node that pins on "an earlier yield moved it IN" alone, ignoring the stored preference, opens no trial there.
BOOST_AUTO_TEST_CASE(T27_a_rival_moved_in_and_now_stored_out_pins_no_candidate) {
    const auto c = make_body(28809);
    const auto x = make_body(28810);
    const auto y = make_conflict(28811, x);
    const auto z = make_conflict(28812, x);
    const auto p = make_body(28813);
    // The yield drops X's FINAL-in, so §8.5's bound would mark the set before Y goes OUT; a large bound keeps it out of the case.
    Rig r(28810, K8, K8, {c, x, y, z}, {}, [](Config &config) {
        long_veto(config);
        config.contested_bound = 1000;
    });
    const auto idc = r.s.host.id_of(r.s.node, c), idx = r.s.host.id_of(r.s.node, x), idy = r.s.host.id_of(r.s.node, y),
               idz = r.s.host.id_of(r.s.node, z), idp = r.s.host.id_of(r.s.node, p);
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    const auto ready_to_start = [&] {
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idx);
        return item && item->finality == Finality::final_in && retired(st, y) && retired(st, z) && final_in_pending(st, idp);
    };
    for (unsigned round = 0; round < 40 && !ready_to_start(); ++round) {
        r.d.await();
        vote(r.d, K8, {{idc, K8}, {idx, K8}, {idy, 0}, {idz, 0}, {idp, K8}});
    }
    BOOST_REQUIRE(ready_to_start());
    const auto cuts = r.s.host.stats(r.s.node).counters.cuts_performed;
    r.enter();
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idy}));
    r.d.await(120000000, 0);
    follow(r, oracle_root(keys({c, y})), IdSet{idc, idy}, std::vector<IdSet>(K8, IdSet{idc, idy}),
           [&] { return yield_counters(r).yields != 0; });
    BOOST_REQUIRE_EQUAL(yield_counters(r).yields, 1U);
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    const auto y_out = [&] {
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idy);
        return item != nullptr && item->preference == Preference::out;
    };
    for (unsigned round = 0; round < 90 && !y_out(); ++round) {
        r.d.await(120000000, 0);
        answer_ordinary(r, std::vector<IdSet>(K8, round % 3 == 2 ? IdSet{idc, idy} : IdSet{idc}));
    }
    {
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idy);
        BOOST_REQUIRE(item != nullptr);
        BOOST_REQUIRE(item->finality == Finality::none);
        BOOST_REQUIRE(observed(st, y).body_class == BodyClass::active);
        BOOST_REQUIRE(item->preference == Preference::out);
        BOOST_REQUIRE(retired(st, z));
        BOOST_REQUIRE_EQUAL(st.counters.cuts_performed, cuts);
    }
    // Every slot lists Z, and the next round is a trial on rho({C,Z}).
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idz}));
    r.d.await(120000000, 0);
    {
        // The listing round counted Y OUT once more, and it is still active, stored OUT and nonfinal when W_y is chosen.
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idy);
        BOOST_REQUIRE(item != nullptr);
        BOOST_REQUIRE(item->finality == Finality::none);
        BOOST_REQUIRE(item->preference == Preference::out);
        BOOST_REQUIRE(observed(st, y).body_class == BodyClass::active);
    }
    const auto zroot = oracle_root(keys({c, z}));
    BOOST_REQUIRE(polls_carry(r, zroot));
    follow(r, zroot, IdSet{idc, idz}, std::vector<IdSet>(K8, IdSet{idc, idz}), [&] { return yield_counters(r).yields == 2; });
    BOOST_CHECK_EQUAL(yield_counters(r).yields, 2U);
    const auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK(observed(st, z).body_class == BodyClass::active);
    BOOST_CHECK(observed(st, z).effective_in);
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
}

// §6.11 "No reversal between cuts" (S1, scoped in v5.32) and "Pinned" (v5.31, C1). X is FINAL-in here, and Y and Z, its rivals, are retired;
// peers froze Y. A Pending FINAL-in item P holds every freeze. The first yield moves Y IN and X OUT. Once Y is FINAL-in,
// every slot lists X and Z too: X, an in-rival now, can't be moved IN against the first yield, and Z is pinned by Y, which a
// yield moved IN and which is stored IN. No candidate is ready, so no trial opens, and ordinary rounds go on. v5.32 releases
// the direction record at every performed cut; W is never empty here, so no cut runs, which the case checks.
// Mutation: a yield that reverses X, or a node that trials a pinned Z, opens a trial; one that ignores the veto freezes.
BOOST_AUTO_TEST_CASE(T27_no_yield_reverses_an_earlier_one_and_a_pinned_candidate_opens_no_trial) {
    const auto x = make_body(28800);
    const auto y = make_conflict(28801, x);
    const auto z = make_conflict(28802, x);
    const auto p = make_body(28803);
    Rig r(28800, K8, K8, {x, y, z}, {}, long_veto);
    const auto idx = r.s.host.id_of(r.s.node, x), idy = r.s.host.id_of(r.s.node, y), idz = r.s.host.id_of(r.s.node, z),
               idp = r.s.host.id_of(r.s.node, p);
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    const auto ready_to_start = [&] {
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idx);
        return item && item->finality == Finality::final_in && retired(st, y) && retired(st, z) && final_in_pending(st, idp);
    };
    for (unsigned round = 0; round < 40 && !ready_to_start(); ++round) {
        r.d.await();
        vote(r.d, K8, {{idx, K8}, {idy, 0}, {idz, 0}, {idp, K8}});
    }
    BOOST_REQUIRE(ready_to_start());
    r.enter();
    const auto yield_root = oracle_root({key_of(y)});
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idy}));
    r.d.await(120000000, 0);
    follow(r, yield_root, IdSet{idy}, std::vector<IdSet>(K8, IdSet{idy}), [&] { return yield_counters(r).yields != 0; });
    BOOST_REQUIRE_EQUAL(yield_counters(r).yields, 1U);
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    const auto cuts = r.s.host.stats(r.s.node).counters.cuts_performed;
    // Matches on the working root, now {Y}, take Y to FINAL-in.
    for (unsigned round = 0; round < 24 && find_item(r.s.host.stats(r.s.node), idy)->finality != Finality::final_in; ++round) {
        r.d.await(120000000, 0);
        answer_trial(r, IdSet{idy});
    }
    BOOST_REQUIRE(find_item(r.s.host.stats(r.s.node), idy)->finality == Finality::final_in);
    const auto trials = yield_counters(r).trial_rounds;
    // A round without success clears the root run, and every slot lists X and Z beside Y.
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idx, idy, idz}));
    for (unsigned round = 0; round < 2; ++round) {
        r.d.await(120000000, 0);
        BOOST_CHECK(r.in_catchup_round());
        BOOST_CHECK(polls_carry(r, yield_root)); // The working root: rho({Y}), and no trial.
        answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idx, idy, idz}));
    }
    BOOST_CHECK_EQUAL(yield_counters(r).trial_rounds, trials);
    BOOST_CHECK_EQUAL(yield_counters(r).yields, 1U);
    const auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK(find_item(st, idx)->preference == Preference::out);
    BOOST_CHECK(retired(st, z));
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    BOOST_CHECK_EQUAL(st.counters.cuts_performed, cuts); // Still between the same cuts.
}

// §6.11 "Pinned" (v5.31, C1): a pinned candidate is not ready, and W_y is §8.5's W with only ready candidates taken IN, so
// a pinned candidate listed beside a ready one is left out of W_y. As in the case above, X is FINAL-in and Y and Z, its
// rivals, are retired, and the first yield moves Y IN; P vetoes every freeze. Q, independent of them, is retired too. Right
// after, with Y active, stored IN and nonfinal, every slot lists Y, Z and Q: Z is pinned by Y and Q is ready, so the next
// round is a trial on rho({Y,Q}), not on a root holding Z, and a qualifying run yields Q alone.
// Mutation: a node that takes a pinned candidate into W_y trials another root, or none.
BOOST_AUTO_TEST_CASE(T27_a_pinned_candidate_is_left_out_of_the_yield_root) {
    const auto x = make_body(28890);
    const auto y = make_conflict(28891, x);
    const auto z = make_conflict(28892, x);
    const auto q = make_body(28893);
    const auto p = make_body(28894);
    Rig r(28890, K8, K8, {x, y, z, q}, {}, long_veto);
    const auto idx = r.s.host.id_of(r.s.node, x), idy = r.s.host.id_of(r.s.node, y), idz = r.s.host.id_of(r.s.node, z),
               idq = r.s.host.id_of(r.s.node, q), idp = r.s.host.id_of(r.s.node, p);
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    const auto ready_to_start = [&] {
        const auto st = r.s.host.stats(r.s.node);
        const auto *item = find_item(st, idx);
        return item && item->finality == Finality::final_in && retired(st, y) && retired(st, z) && retired(st, q) && final_in_pending(st, idp);
    };
    for (unsigned round = 0; round < 40 && !ready_to_start(); ++round) {
        r.d.await();
        vote(r.d, K8, {{idx, K8}, {idy, 0}, {idz, 0}, {idq, 0}, {idp, K8}});
    }
    BOOST_REQUIRE(ready_to_start());
    r.enter();
    const auto y_root = oracle_root({key_of(y)});
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idy}));
    r.d.await(120000000, 0);
    follow(r, y_root, IdSet{idy}, std::vector<IdSet>(K8, IdSet{idy}), [&] { return yield_counters(r).yields != 0; });
    BOOST_REQUIRE_EQUAL(yield_counters(r).yields, 1U);
    const auto cuts = r.s.host.stats(r.s.node).counters.cuts_performed;
    BOOST_REQUIRE(find_item(r.s.host.stats(r.s.node), idy)->finality == Finality::none);
    BOOST_REQUIRE(find_item(r.s.host.stats(r.s.node), idy)->preference == Preference::in);
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), z));
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), q));
    // A round without success clears the root run, and every slot lists Y, Z and Q.
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idy, idz, idq}));
    r.d.await(120000000, 0);
    BOOST_REQUIRE(find_item(r.s.host.stats(r.s.node), idy)->finality == Finality::none);
    BOOST_REQUIRE(observed(r.s.host.stats(r.s.node), y).body_class == BodyClass::active);
    const auto yq_root = oracle_root(keys({y, q}));
    BOOST_REQUIRE(polls_carry(r, yq_root));
    follow(r, yq_root, IdSet{idy, idq}, std::vector<IdSet>(K8, IdSet{idy, idz, idq}), [&] { return yield_counters(r).yields == 2; });
    BOOST_CHECK_EQUAL(yield_counters(r).yields, 2U);
    const auto st = r.s.host.stats(r.s.node);
    BOOST_CHECK(observed(st, q).body_class == BodyClass::active);
    BOOST_CHECK(observed(st, q).effective_in);
    BOOST_CHECK(retired(st, z));
    BOOST_CHECK(find_item(st, idy)->preference == Preference::in);
    BOOST_CHECK_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    BOOST_CHECK_EQUAL(st.counters.cuts_performed, cuts);
}

// §12 "Yield directions between cuts" (v5.31, C4; v5.32): "At most M+P IDs per direction ... At the cap a yield that would
// add an entry leaves that candidate not ready, counted as yield_moves_refused (§10)." M is 3, so M+P is 41. C holds W
// and P, a Pending FINAL-in item, vetoes every freeze, so no cut runs and no entry is released. Each cycle lists a new
// body B_i in every slot, so §7.1 row 8 fetches it and §7.4 item 1 makes it active; rounds without it take it to
// FINAL-out, and a listing round then trials rho({C,B_i}) and yields it, adding an IN entry. The host removes B_i, ending
// its item, and W stays {C}. After 41 yields the next B is refused: no trial opens, yield_moves_refused rises, and B
// stays retired.
// Mutation: a node with no cap, or one that counts released IDs past their removal differently, trials the last B.
BOOST_AUTO_TEST_CASE(T27_a_full_in_direction_record_leaves_a_new_candidate_not_ready) {
    const auto c = make_body(28900);
    const auto p = make_body(28901);
    Rig r(28900, K8, K8, {c}, {}, [](Config &config) {
        long_veto(config);
        config.max_set_size = 3;
    });
    const auto idc = r.s.host.id_of(r.s.node, c), idp = r.s.host.id_of(r.s.node, p);
    const std::uint64_t cap = r.s.host.stats(r.s.node).limits.max_item_records;
    BOOST_REQUIRE_EQUAL(cap, 3U + (2U * 3U + 32U));
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    for (unsigned round = 0; round < 40 && !final_in_pending(r.s.host.stats(r.s.node), idp); ++round) {
        r.d.await();
        vote(r.d, K8, {{idc, K8}, {idp, K8}});
    }
    BOOST_REQUIRE(final_in_pending(r.s.host.stats(r.s.node), idp));
    const auto cuts = r.s.host.stats(r.s.node).counters.cuts_performed;
    r.enter();
    r.d.await(120000000, 0);
    for (std::uint64_t i = 0; i <= cap; ++i) {
        BOOST_TEST_CONTEXT("cycle " << i) {
            const auto b = make_body(28910 + i);
            const auto idb = r.s.host.id_of(r.s.node, b);
            BodyRule deliver;
            deliver.body = b;
            rule_all(r.s.host, r.s.node, r.s.peers, idb, deliver);
            const auto active = [&] {
                const auto st = r.s.host.stats(r.s.node);
                const auto *found = find_body(st, key_of(b));
                return found != nullptr && found->body_class == BodyClass::active;
            };
            for (unsigned round = 0; round < 8 && !active(); ++round) {
                answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idb}));
                r.d.await(120000000, 0);
            }
            BOOST_REQUIRE(active());
            for (unsigned round = 0; round < 40 && !retired(r.s.host.stats(r.s.node), b); ++round) {
                answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc}));
                r.d.await(120000000, 0);
            }
            BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), b));
            const auto before = yield_counters(r);
            const auto refused = v527::yield_moves_refused(r.s.host.stats(r.s.node));
            BOOST_REQUIRE(refused.has_value());
            answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idb}));
            r.d.await(120000000, 0);
            const auto root = oracle_root(keys({c, b}));
            if (i < cap) {
                BOOST_REQUIRE(polls_carry(r, root));
                follow(r, root, IdSet{idc, idb}, std::vector<IdSet>(K8, IdSet{idc, idb}), [&] { return yield_counters(r).yields == before.yields + 1; });
                BOOST_REQUIRE_EQUAL(yield_counters(r).yields, before.yields + 1);
                BOOST_REQUIRE(active());
                r.s.host.remove(r.s.node, key_of(b));
                // The next cycle opens on this round.
                r.d.await(120000000, 0);
            } else {
                BOOST_CHECK(!polls_carry(r, root));
                BOOST_CHECK(polls_carry(r, oracle_root({key_of(c)})));
                answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idc, idb}));
                r.d.await(120000000, 0);
                BOOST_CHECK(polls_carry(r, oracle_root({key_of(c)})));
                const auto st = r.s.host.stats(r.s.node);
                BOOST_CHECK_GT(*v527::yield_moves_refused(st), *refused);
                BOOST_CHECK_EQUAL(yield_counters(r).trial_rounds, before.trial_rounds);
                BOOST_CHECK_EQUAL(yield_counters(r).yields, cap);
                BOOST_CHECK(retired(st, b));
            }
            BOOST_REQUIRE_EQUAL(r.s.host.stats(r.s.node).counters.cuts_performed, cuts);
            BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
        }
    }
}

// §6.11 "No reversal between cuts" (v5.32): "a body moved IN whose later FINAL-in rival, such as a Pending FINAL-in item whose body
// arrived, takes W from it can be followed again". B0, retired here, yields while P, its Pending FINAL-in rival, vetoes the
// freeze. P's body then arrives and takes W from B0. Every slot lists B0 again, an in-rival of P now: a second qualifying
// run on rho({B,B0}) yields again, drops P's FINAL-in, and freezes {B,B0}. Both yields fall between the same cuts, which
// the case checks, so the first one's direction record still stands at the second.
// Mutation: treating a second yield the same way as a reversal never trials again; reusing the first run freezes early.
BOOST_AUTO_TEST_CASE(T27_a_late_pending_final_in_rival_needs_a_second_qualifying_run) {
    const auto b = make_body(28850);
    const auto b0 = make_child(28851, {b});
    const auto p = make_conflict(28852, b0);
    Rig r(28850, K8, K8, {b, b0}, {}, long_veto);
    const auto idb = r.s.host.id_of(r.s.node, b), id0 = r.s.host.id_of(r.s.node, b0), idp = r.s.host.id_of(r.s.node, p);
    rule_all(r.s.host, r.s.node, r.s.peers, idp, refused_with_hash(p, 3000000));
    for (unsigned round = 0; round < 32; ++round) {
        const auto st = r.s.host.stats(r.s.node);
        if (retired(st, b0) && final_in_pending(st, idp)) break;
        r.d.await();
        vote(r.d, K8, {{idb, K8}, {id0, 0}, {idp, K8}});
    }
    BOOST_REQUIRE(retired(r.s.host.stats(r.s.node), b0));
    BOOST_REQUIRE(final_in_pending(r.s.host.stats(r.s.node), idp));
    r.enter();
    const IdSet held{idb, id0};
    const auto yield_root = oracle_root(keys({b, b0}));
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, held));
    r.d.await(120000000, 0);
    follow(r, yield_root, held, std::vector<IdSet>(K8, held), [&] { return yield_counters(r).yields != 0; });
    BOOST_REQUIRE_EQUAL(yield_counters(r).yields, 1U);
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    BOOST_CHECK(final_in_pending(r.s.host.stats(r.s.node), idp)); // A Pending item is no one's rival.
    const auto cuts = r.s.host.stats(r.s.node).counters.cuts_performed;
    // P's body arrives at its next retry, FINAL-in, and takes W from B0.
    BodyRule deliver;
    deliver.body = p;
    rule_all(r.s.host, r.s.node, r.s.peers, idp, deliver);
    const auto p_in_w = [&] {
        const auto st = r.s.host.stats(r.s.node);
        const auto *found = find_body(st, key_of(p));
        return found != nullptr && found->body_class == BodyClass::active && found->effective_in;
    };
    for (unsigned round = 0; round < 40 && !p_in_w(); ++round) {
        r.d.await(120000000, 0);
        answer_ordinary(r, std::vector<IdSet>(K8, IdSet{idb, idp}));
    }
    BOOST_REQUIRE(p_in_w());
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 0U);
    BOOST_CHECK_EQUAL(r.s.host.stats(r.s.node).counters.cuts_performed, cuts);
    r.d.await(120000000, 0);
    answer_ordinary(r, std::vector<IdSet>(K8, held));
    r.d.await(120000000, 0);
    BOOST_CHECK(polls_carry(r, yield_root));
    const auto second = follow(r, yield_root, held, std::vector<IdSet>(K8, held), [&] { return frozen_count(r.s.host, r.s.node) != 0; });
    BOOST_REQUIRE_EQUAL(frozen_count(r.s.host, r.s.node), 1U);
    BOOST_CHECK(last_batch(r) == keys({b, b0}));
    BOOST_CHECK_EQUAL(yield_counters(r).yields, 2U);
    BOOST_CHECK_EQUAL(second, unanimous_rounds_to_qualify());
}

BOOST_AUTO_TEST_SUITE_END()
