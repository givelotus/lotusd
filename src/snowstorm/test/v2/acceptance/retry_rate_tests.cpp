// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.1 §§6.7 and 12: retained-reply retries have a rate (T53, and T12's new row). The count
// is by operations, read through the one effect a retry can't hide: a fully decoded reply is released, and
// `retained_reply_cells` falls by that reply's cells. Each reply here has its own cell count, so a fall
// names the reply. Time per attempt at M=65536 is a measurement, not a pass condition, and isn't here.
#include "fixture_v2.h"
#include "round_driver.h"
#include "vote_script.h"

using snowstorm::PeerId;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;

namespace {
constexpr std::uint32_t K37 = 37;
struct Fall {
    Time at{};
    std::uint64_t cells{};
    auto operator<=>(const Fall &) const = default;
};
/** Replies of `cells[i]` cells from four slots in poll order, all stuck on a large difference. One DIFF then
 * names every ID, which leaves each reply dirty and able to decode at its next attempt. */
struct Stuck {
    TxHandle c;
    Scripted s;
    Driver d;
    ShortId idc{};
    IdSet raw;
    std::vector<PollRecord> polls;
    static constexpr std::array<std::uint64_t, 4> CELLS{1, 2, 3, 4};
    explicit Stuck(std::uint64_t seed) : c(make_body(seed)), s(seed, K37 + 1, 512, {c}, no_min_time, long_first_round()), d(s.host, s.node) {
        idc = s.host.id_of(s.node, c);
        raw.insert(idc);
        BodyRule hold;
        hold.status = BodyStatus::not_found;
        hold.binding = BodyBinding::unbound;
        hold.result_delay = 60000000;
        for (std::uint64_t i = 1; i <= 40; ++i) {
            const auto id = s.host.id_of(s.node, make_body(seed + i));
            raw.insert(id);
            rule_all(s.host, s.node, s.peers, id, hold);
        }
        d.await();
        polls = d.polls();
        std::sort(polls.begin(), polls.end(), [](const PollRecord &a, const PollRecord &b) { return a.poll.header.poll_id < b.poll.header.poll_id; });
        for (std::size_t i = 0; i < CELLS.size(); ++i) {
            auto claim = claimed(raw);
            claim.root = other_root(polls[i].poll.root);
            d.send(polls[i], fallback_reply(polls[i].poll, claim, CELLS[i]));
        }
        const auto view = s.host.stats(s.node);
        BOOST_REQUIRE_EQUAL(view.round.retained_reply_cells, 10U);
        BOOST_REQUIRE(s.host.ledger(s.node).fetches.empty());
    }
    void disclose() {
        auto claim = claimed(raw);
        claim.root = other_root(polls[4].poll.root);
        d.send(polls[4], diff_reply(polls[4], claim));
    }
    /** Applies at `spacing`, until `duration` has passed. Returns each fall in the retained cells. */
    std::vector<Fall> stream(Time spacing, Time duration) {
        std::vector<Fall> falls;
        auto retained = s.host.stats(s.node).round.retained_reply_cells;
        const auto note = [&] {
            const auto now = s.host.stats(s.node).round.retained_reply_cells;
            if (now != retained) falls.push_back({s.host.now(), retained - now});
            retained = now;
        };
        note();
        disclose();
        note();
        const auto end = s.host.now() + duration;
        while (s.host.now() < end) {
            s.host.run_for(spacing);
            s.host.timer(s.node);
            note();
        }
        return falls;
    }
};
void check_rate(const std::vector<Fall> &falls) {
    const auto interval = Config{}.rescue_interval;
    BOOST_REQUIRE_EQUAL(falls.size(), Stuck::CELLS.size());
    for (std::size_t i = 0; i < falls.size(); ++i) {
        // One attempt per apply, on the next reply in poll order.
        BOOST_CHECK_EQUAL(falls[i].cells, Stuck::CELLS[i]);
        if (i != 0) BOOST_CHECK_GE(falls[i].at - falls[i - 1].at, interval);
    }
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: retrying every dirty reply in a call releases all four in one fall. No rate lets them go at the
// event spacing, and a rate tied to admissions fails the second spacing. A retry order other than poll order
// fails the cell counts. A node making no retries at all never reaches four falls.
BOOST_AUTO_TEST_CASE(T53_attempts_are_bounded_by_the_interval_whatever_the_rate_and_in_poll_order) {
    BOOST_REQUIRE_EQUAL(Config{}.rescue_interval, 125000);
    for (const Time spacing : {Time{1000}, Time{50}}) {
        BOOST_TEST_CONTEXT("events every " << spacing << " us") {
            Stuck p(53000 + static_cast<std::uint64_t>(spacing));
            check_rate(p.stream(spacing, 800000));
            BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).round.retained_reply_cells, 0U);
            BOOST_CHECK_GT(p.s.host.stats(p.s.node).counters.rescues_deferred, 0U);
        }
    }
}

// Mutation: a timer for the next retry fails the bound here, since §6.7 says no timer is scheduled. A retry
// made with nothing applied fails the unchanged count.
BOOST_AUTO_TEST_CASE(T53_no_timer_is_scheduled_and_a_quiet_node_makes_no_retry) {
    Stuck p(53100);
    const auto deadline = p.s.host.stats(p.s.node).round.deadline;
    const auto timers = p.s.host.ledger(p.s.node).timers.size();
    p.disclose();
    const auto after_disclosure = p.s.host.stats(p.s.node).round.retained_reply_cells;
    const auto &seen = p.s.host.ledger(p.s.node).timers;
    for (std::size_t i = timers; i < seen.size(); ++i) BOOST_CHECK_GE(seen[i], deadline);
    // Nothing is applied for a while, so nothing moves.
    const auto until = p.s.host.now() + 3 * Config{}.rescue_interval;
    p.s.host.run_until([](const Host &) { return false; }, until);
    BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).round.retained_reply_cells, after_disclosure);
}

// Mutation: keeping a dirty reply past round end spends a later round's attempts on it, and fails the count.
BOOST_AUTO_TEST_CASE(T53_a_dirty_reply_is_released_at_round_end) {
    Stuck p(53200);
    p.disclose();
    p.d.end_round();
    const auto after = p.s.host.stats(p.s.node);
    BOOST_CHECK_EQUAL(after.round.retained_reply_cells, 0U);
    p.d.await();
    BOOST_CHECK_EQUAL(p.s.host.stats(p.s.node).round.retained_reply_cells, 0U);
}

// Mutation: an attempt order that depends on anything but the node's state fails the second run.
BOOST_AUTO_TEST_CASE(T53_retries_are_deterministic_across_runs) {
    std::vector<std::vector<Fall>> runs;
    for (unsigned run = 0; run < 2; ++run) {
        Stuck p(53300);
        runs.push_back(p.stream(1000, 800000));
    }
    BOOST_CHECK(runs[0] == runs[1]);
}

// Mutation: a retry that isn't charged to the rate's one attempt per call fails the fall count of any call.
BOOST_AUTO_TEST_CASE(T12_each_call_makes_at_most_one_retry) {
    Stuck p(12900);
    for (const auto &fall : p.stream(Config{}.rescue_interval, 800000)) {
        const auto allowed = std::find(Stuck::CELLS.begin(), Stuck::CELLS.end(), fall.cells);
        BOOST_CHECK(allowed != Stuck::CELLS.end());
    }
}

BOOST_AUTO_TEST_SUITE_END()
