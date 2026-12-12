// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T55: contract v5.27 §10's backlog, unfinished-epoch, epoch-duration, decode-outcome and sizing-digest fields, and
// the harness's censored latency report. The Stats members are read through harness/stats_v527.h, which reports a
// missing member as "not reported": these cases fail until the node lane adds the fields.
#include "../harness/stats_v527.h"
#include "../../oracle/schedule.h"
#include "fixture_v2.h"
#include "round_driver.h"
#include <algorithm>

using snowstorm::Byte;
using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace v527 = snowstorm::v2::test::v527;

namespace {
constexpr std::uint32_t K37 = 37;
PeerClaim claim_of(IdSet raw, Root root) {
    PeerClaim claim;
    claim.candidates = raw;
    claim.raw = std::move(raw);
    claim.root = other_root(root);
    return claim;
}
std::uint64_t open_bodies(const Stats &stats) {
    return static_cast<std::uint64_t>(
        std::count_if(stats.bodies.begin(), stats.bodies.end(), [](const BodyObservation &b) { return b.live && b.body_class == BodyClass::open; }));
}
/** The host time of the last performed cut, which starts the working epoch. */
std::optional<Time> last_cut(const Host &host, NodeId node) {
    const auto &ledger = host.ledger(node);
    std::optional<Time> out;
    for (std::size_t i = 0; i < ledger.cuts.size(); ++i) {
        if (ledger.cuts[i].performed) out = ledger.cut_at[i];
    }
    return out;
}
/** Nonzero IDs, ascending from `from`, that index 1 includes or not, by the independent schedule oracle. */
std::vector<ShortId> ids_at_one(std::uint64_t from, bool included, std::size_t count) {
    std::vector<ShortId> out;
    for (std::uint64_t v = from; out.size() < count; ++v) {
        if (snowstorm_oracle::includes(v, 1) == included) out.push_back(v);
    }
    return out;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// §10 "Backlog age": the open backlog's size and the admitting-event time of its oldest body. Two bodies admitted
// while W is nonempty stay open; removing the older moves the oldest to the newer. Mutation: a time taken at the
// cut instead of the admission, or a size counting active bodies, fails the comparison.
BOOST_AUTO_TEST_CASE(T55_stats_report_backlog_size_and_oldest_open_admission) {
    const auto c = make_body(55001), x = make_body(55002), y = make_body(55003);
    Scripted s(55001, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    d.await();
    const auto t1 = s.host.now();
    s.host.admit(s.node, x);
    s.host.run_for(1000);
    const auto t2 = s.host.now();
    s.host.admit(s.node, y);
    auto stats = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(open_bodies(stats), 2U);
    const auto size = v527::open_backlog(stats);
    const auto oldest = v527::oldest_open_admitted(stats);
    BOOST_REQUIRE_MESSAGE(size && oldest, "v5.27 §10: Stats doesn't report the open backlog and its oldest admission");
    BOOST_CHECK_EQUAL(*size, 2U);
    BOOST_REQUIRE(oldest->has_value());
    BOOST_CHECK_EQUAL(**oldest, t1);
    s.host.remove(s.node, key_of(x));
    stats = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(*v527::open_backlog(stats), 1U);
    BOOST_REQUIRE(v527::oldest_open_admitted(stats)->has_value());
    BOOST_CHECK_EQUAL(**v527::oldest_open_admitted(stats), t2);
    s.host.remove(s.node, key_of(y));
    stats = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(*v527::open_backlog(stats), 0U);
    BOOST_CHECK(!v527::oldest_open_admitted(stats)->has_value());
}

// §10 "Unfinished epoch": the working epoch's start, which is its cut, its elapsed time, and its rounds so far, one
// more per round. The core reads no clock (§1.4), so elapsed time runs to the latest event it received, not to the
// harness clock. Mutation: a start reset at each round, or rounds counted per tip, fails the start or the count.
BOOST_AUTO_TEST_CASE(T55_stats_report_the_unfinished_epoch) {
    const auto c = make_body(55011);
    Scripted s(55011, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    d.await();
    const auto cut = last_cut(s.host, s.node);
    BOOST_REQUIRE(cut.has_value());
    auto stats = s.host.stats(s.node);
    const auto started = v527::epoch_started(stats);
    const auto elapsed = v527::epoch_elapsed(stats);
    const auto rounds = v527::epoch_rounds(stats);
    BOOST_REQUIRE_MESSAGE(started && elapsed && rounds, "v5.27 §10: Stats doesn't report the unfinished epoch");
    BOOST_CHECK_EQUAL(*started, *cut);
    BOOST_CHECK_EQUAL(*elapsed, s.host.last_call_time(s.node) - *cut);
    BOOST_CHECK_GE(*rounds, 1U);
    for (unsigned round = 0; round < 3; ++round) {
        d.end_round();
        d.await();
    }
    stats = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(stats.epoch, 1U);
    BOOST_CHECK_EQUAL(*v527::epoch_started(stats), *cut);
    BOOST_CHECK_EQUAL(*v527::epoch_elapsed(stats), s.host.last_call_time(s.node) - *cut);
    BOOST_CHECK_EQUAL(*v527::epoch_rounds(stats), *rounds + 3);
}

// §10 "Unfinished epoch" v5.32 (v5.31's C7 reverted): the epoch's start time, elapsed time and rounds are measured from
// the last performed cut, idle or not, since item state restarts there (§5.4). The only body is removed after some rounds,
// so W empties and the idle cut that follows is performed. The epoch number doesn't advance, but its stats restart there.
// Mutation: stats measured from the epoch's first cut keep the old start and round count.
BOOST_AUTO_TEST_CASE(T55_an_idle_cut_restarts_the_unfinished_epoch_stats) {
    const auto c = make_body(55015);
    Scripted s(55015, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    d.await();
    const auto cut = last_cut(s.host, s.node);
    BOOST_REQUIRE(cut.has_value());
    for (unsigned round = 0; round < 3; ++round) {
        d.end_round();
        d.await();
    }
    auto stats = s.host.stats(s.node);
    const auto epoch = stats.epoch;
    const auto rounds = v527::epoch_rounds(stats);
    BOOST_REQUIRE_MESSAGE(rounds && v527::epoch_started(stats), "v5.27 §10: Stats doesn't report the unfinished epoch");
    BOOST_REQUIRE_EQUAL(*v527::epoch_started(stats), *cut);
    BOOST_REQUIRE_GE(*rounds, 4U);
    const auto cuts = stats.counters.cuts_performed;
    d.end_round();
    s.host.remove(s.node, key_of(c));
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return h.stats(s.node).counters.cuts_performed > cuts; }, s.host.now() + 120000000));
    const auto idle_cut = last_cut(s.host, s.node);
    BOOST_REQUIRE(*idle_cut > *cut);
    stats = s.host.stats(s.node);
    BOOST_CHECK(stats.idle);
    BOOST_CHECK_EQUAL(stats.epoch, epoch);
    BOOST_CHECK_EQUAL(*v527::epoch_started(stats), *idle_cut);
    BOOST_CHECK_LT(*v527::epoch_rounds(stats), *rounds);
    BOOST_CHECK_EQUAL(*v527::epoch_elapsed(stats), s.host.last_call_time(s.node) - *idle_cut);
}

// §10 "Epoch duration": each batch's time from its epoch's cut to its freeze, beside its size. Mutation: a duration
// measured from the first round, or from the tip, fails the comparison.
BOOST_AUTO_TEST_CASE(T55_stats_report_each_batch_epoch_duration) {
    const auto c = make_body(55021);
    Scripted s(55021, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    d.await();
    const auto cut = last_cut(s.host, s.node);
    BOOST_REQUIRE(cut.has_value());
    for (unsigned round = 0; round < 64 && frozen_count(s.host, s.node) == 0; ++round) {
        if (round) d.await();
        d.answer_match({idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    const auto frozen_at = s.host.ledger(s.node).frozen_at.at(0);
    const auto stats = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(stats.batches.size(), 1U);
    BOOST_CHECK_EQUAL(stats.batches[0].size, 1U);
    const auto duration = v527::batch_duration(stats.batches[0]);
    BOOST_REQUIRE_MESSAGE(duration, "v5.27 §10: BatchObservation doesn't report its epoch duration");
    BOOST_CHECK_EQUAL(*duration, frozen_at - *cut);
}

// §10 "Decode outcomes": fallback replies that decoded fully, partly or not at all, one each in one round. The partial
// one has two cells: index 1 holds one of five unknown IDs, and index 0 the other four. Mutation: counting a partial
// decode as none, or a pair decode as partial, fails a count.
BOOST_AUTO_TEST_CASE(T55_stats_count_fallback_decode_outcomes) {
    const auto c = make_body(55031);
    Scripted s(55031, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    d.await();
    const auto polls = d.polls();
    BOOST_REQUIRE_GE(polls.size(), 3U);
    const auto before = v527::decode_outcomes(s.host.stats(s.node));
    // Full: a pair at index 0.
    IdSet full{idc};
    const auto pair = ids_at_one(0x55310000, false, 2);
    for (const auto id : pair) full.insert(id);
    d.send(polls[0], fallback_reply(polls[0].poll, claim_of(full, polls[0].poll.root), 1));
    // Partial: one item alone at index 1, four together at index 0.
    IdSet partial{idc};
    const auto alone = ids_at_one(0x55320000, true, 1);
    const auto stuck = ids_at_one(0x55330000, false, 4);
    partial.insert(alone[0]);
    for (const auto id : stuck) partial.insert(id);
    d.send(polls[1], fallback_reply(polls[1].poll, claim_of(partial, polls[1].poll.root), 2));
    // None: three unknown items in one cell.
    IdSet none{idc};
    const auto three = ids_at_one(0x55340000, false, 3);
    for (const auto id : three) none.insert(id);
    d.send(polls[2], fallback_reply(polls[2].poll, claim_of(none, polls[2].poll.root), 1));
    // What each decoded, seen through §7.1's fetches: the pair, the lone item, and nothing.
    for (const auto id : pair) BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id), 1U);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, alone[0]), 1U);
    for (const auto id : stuck) BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id), 0U);
    for (const auto id : three) BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, id), 0U);
    BOOST_REQUIRE_MESSAGE(before, "v5.27 §10: Stats doesn't count fallback decode outcomes");
    const auto after = *v527::decode_outcomes(s.host.stats(s.node));
    BOOST_CHECK_EQUAL(after.full - before->full, 1U);
    BOOST_CHECK_EQUAL(after.partial - before->partial, 1U);
    BOOST_CHECK_EQUAL(after.none - before->none, 1U);
    BOOST_CHECK_EQUAL(after.rescues, before->rescues);
}

// §10 "Decode outcomes": a rescue completion. An undecoded reply is retained; a DIFF then puts one of its IDs in Ref,
// and the next retry decodes the rest. Mutation: counting the rescue as a reply decode, or not at all, fails a count.
BOOST_AUTO_TEST_CASE(T55_stats_count_rescue_completions) {
    const auto c = make_body(55041);
    Scripted s(55041, K37, 128, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c);
    const auto unknown = ids_at_one(0x55410000, false, 3);
    BodyRule hold;
    hold.status = BodyStatus::not_found;
    hold.binding = BodyBinding::unbound;
    hold.result_delay = 60000000;
    for (const auto id : unknown) rule_all(s.host, s.node, s.peers, id, hold);
    IdSet raw{idc, unknown[0], unknown[1], unknown[2]};
    d.await();
    const auto polls = d.polls();
    const auto before = v527::decode_outcomes(s.host.stats(s.node));
    d.send(polls[0], fallback_reply(polls[0].poll, claim_of(raw, polls[0].poll.root), 1));
    const auto undecoded = v527::decode_outcomes(s.host.stats(s.node));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, unknown[1]), 0U);
    d.send(polls[1], diff_reply(polls[1], claim_of({idc, unknown[0]}, polls[1].poll.root)));
    s.host.run_for(Config{}.rescue_interval);
    s.host.timer(s.node);
    BOOST_REQUIRE(holds(s.host.stats(s.node).reference, unknown[0]));
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, unknown[1]), 1U);
    BOOST_CHECK_EQUAL(fetches_of(s.host, s.node, unknown[2]), 1U);
    BOOST_REQUIRE_MESSAGE(before, "v5.27 §10: Stats doesn't count rescue completions");
    BOOST_CHECK_EQUAL(undecoded->none - before->none, 1U);
    const auto after = *v527::decode_outcomes(s.host.stats(s.node));
    BOOST_CHECK_EQUAL(after.rescues - before->rescues, 1U);
    BOOST_CHECK_EQUAL(after.full, before->full);
}

// §§6.8, 10 "Sizing digest": all zero for the built-in model, and the model's own digest when Config supplies one.
// Mutation: reporting the run table's digest, or a constant, fails one arm.
BOOST_AUTO_TEST_CASE(T55_stats_report_the_sizing_digest) {
    class TaggedModel final : public SizingModel {
    public:
        std::uint64_t required_symbols(std::uint64_t difference) const noexcept override { return difference == 0 ? 1 : difference + 8; }
        snowstorm::v2::Rational decode_probability(std::uint64_t difference, std::uint64_t prefix) const noexcept override {
            return {prefix >= required_symbols(difference) ? 1U : 0U, 1};
        }
        std::array<Byte, 32> digest() const noexcept override {
            std::array<Byte, 32> out{};
            for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<Byte>(0x55 + i);
            return out;
        }
    };
    const auto c = make_body(55051);
    Scripted builtin(55051, MIN_PEERS, 128, {c});
    const auto zero = v527::sizing_digest(builtin.host.stats(builtin.node));
    BOOST_REQUIRE_MESSAGE(zero, "v5.27 §10: Stats doesn't report the sizing digest");
    BOOST_CHECK((*zero == std::array<Byte, 32>{}));
    const auto model = std::make_shared<TaggedModel>();
    Scripted tagged(55052, MIN_PEERS, 128, {c}, [model](Config &config) { config.sizing_model = model; });
    const auto reported = v527::sizing_digest(tagged.host.stats(tagged.node));
    BOOST_REQUIRE(reported);
    BOOST_CHECK(*reported == model->digest());
}

// §10, "A harness reports unfinished epochs and still-open bodies as censored data beside completed latencies, and
// never drops them." The harness's report, from its own times: c's admission-to-freeze latency is completed. After
// the freeze, x is admitted and selected, so it's active; y, admitted while x is in W, stays open. They're reported
// apart, open being §10's "still-open bodies", with their total, and the unfinished epoch 2 with its age. Mutation:
// a report that keeps only completed latencies, or folds the classes together, fails the censored entries.
BOOST_AUTO_TEST_CASE(T55_harness_reports_censored_latencies_beside_completed_ones) {
    const auto c = make_body(55061), x = make_body(55062), y = make_body(55063);
    Scripted s(55061, K37, 128, {}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    s.host.run_for(1000);
    const auto c_admitted = s.host.now();
    s.host.admit(s.node, c);
    const auto idc = s.host.id_of(s.node, c);
    for (unsigned round = 0; round < 64 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        d.answer_match({idc});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    const auto frozen_at = s.host.ledger(s.node).frozen_at.at(0);
    s.host.run_for(1000);
    const auto x_admitted = s.host.now();
    s.host.admit(s.node, x);
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
        const auto st = h.stats(s.node);
        const auto *body = find_body(st, key_of(x));
        return body != nullptr && body->body_class == BodyClass::active;
    }, s.host.now() + 10000000));
    s.host.run_for(1000);
    const auto y_admitted = s.host.now();
    s.host.admit(s.node, y);
    s.host.run_for(5000);
    const auto stats = s.host.stats(s.node);
    BOOST_REQUIRE(find_body(stats, key_of(x))->body_class == BodyClass::active);
    BOOST_REQUIRE(find_body(stats, key_of(y))->body_class == BodyClass::open);
    const auto report = s.host.latency_report(s.node);
    BOOST_REQUIRE_EQUAL(report.completed.size(), 1U);
    BOOST_CHECK_EQUAL(report.completed[0], frozen_at - c_admitted);
    BOOST_REQUIRE_EQUAL(report.open_ages.size(), 1U);
    BOOST_CHECK_EQUAL(report.open_ages[0], s.host.now() - y_admitted);
    BOOST_REQUIRE_EQUAL(report.active_ages.size(), 1U);
    BOOST_CHECK_EQUAL(report.active_ages[0], s.host.now() - x_admitted);
    BOOST_CHECK_EQUAL(report.unfinished_bodies(), 2U);
    BOOST_REQUIRE(report.unfinished_epoch_elapsed.has_value());
    const auto cut = last_cut(s.host, s.node);
    BOOST_REQUIRE(cut.has_value());
    BOOST_CHECK_EQUAL(*report.unfinished_epoch_elapsed, s.host.now() - *cut);
}

BOOST_AUTO_TEST_SUITE_END()
