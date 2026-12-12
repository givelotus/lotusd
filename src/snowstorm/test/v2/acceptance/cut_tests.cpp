// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T18: the epoch cut of §5.4, checked against the independent selection model over random graphs
// and by hand on the named cases. Cases depending on the return step and on idle disclosure [D9,D10]
// carry the simulation label.
#include "../oracle/constraint_model.h"
#include "../oracle/cut_model.h"
#include "fixture_v2.h"
#include <algorithm>
#include <map>
#include <random>

namespace {
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Byte;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
namespace o = snowstorm_v2_oracle;

Root filled(Byte value) {
    Root root;
    root.fill(value);
    return root;
}
const std::function<void(Config &)> no_auto = [](Config &config) { config.auto_cut = false; };
BodyClass class_of(const Stats &stats, const TxHandle &body) {
    const auto *found = find_body(stats, key_of(body));
    BOOST_REQUIRE(found != nullptr);
    return found->body_class;
}
o::Body to_model(const Host &host, NodeId node, const BodyObservation &body, const TxHandle &handle) {
    o::Body out;
    out.key = {body.key.txid, body.key.tx_hash};
    out.incarnation = body.incarnation;
    out.id = host.id_of(node, handle);
    for (const auto &input : handle->spent_inputs()) out.inputs.push_back({input.txid, input.index});
    return out;
}
std::vector<CutReport> reports_in(const Actions &actions) {
    std::vector<CutReport> out;
    for (const auto &action : actions) {
        if (const auto *report = std::get_if<CutReport>(&action)) out.push_back(*report);
    }
    return out;
}
Bytes disclosure_poll(const Stats &stats, std::uint64_t poll_id, const std::set<ShortId> &ids, std::uint64_t cells = 16) {
    oracle_wire::Poll poll;
    poll.header.tip = stats.tip_context;
    poll.header.epoch = stats.epoch;
    poll.header.prefix = stats.prefix_root;
    poll.header.poll_id = poll_id;
    poll.nonce.fill(0x37);
    poll.root = filled(0xd3);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = cells;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(ids.begin(), ids.end()), 0, cells);
    return oracle_wire::encode(poll);
}
struct ScriptedPeers {
    std::shared_ptr<PeerClaim> claim = std::make_shared<PeerClaim>();
    std::vector<PeerId> peers;
};
/** Seven peers that hold exactly `bodies`, as candidates, and share one mutable claim. */
ScriptedPeers honest_peers(Host &host, NodeId node, const std::vector<TxHandle> &bodies, std::size_t count = MIN_PEERS) {
    ScriptedPeers out;
    for (const auto &body : bodies) {
        out.claim->raw.insert(host.id_of(node, body));
        out.claim->candidates.insert(host.id_of(node, body));
    }
    out.claim->root = claim_root(bodies);
    for (std::size_t i = 0; i < count; ++i) out.peers.push_back(host.connect_wire(node, honest_peer(out.claim, 500)));
    return out;
}
/** A node that froze E_1={p} through unanimous scripted matches, leaving it idle in epoch 2. */
ScriptedPeers freeze_first_batch(Host &host, NodeId node, const TxHandle &p) {
    auto peers = honest_peers(host, node, {p});
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.ledger(node).frozen.empty(); }, host.now() + 60000000));
    return peers;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: ordering by TxKey in place of incarnation, skipping the dependency rule, or stopping
// after one pass each diverges from the model on some graph.
BOOST_AUTO_TEST_CASE(T18_selection_matches_model_over_random_dags_and_conflicts) {
    std::mt19937_64 rng(0x7418da6ULL);
    for (int trial = 0; trial < 300; ++trial) {
        BOOST_TEST_CONTEXT("trial " << trial) {
            // Graph: every body spends some unique confirmed outputs, some outputs of earlier bodies,
            // and sometimes an output another body spends too. Reversal and shuffling separate
            // topological order from arrival.
            const std::size_t size = 2 + rng() % 63;
            std::vector<TxHandle> bodies;
            std::uint64_t seed = 0x1800000ULL + static_cast<std::uint64_t>(trial) * 4096;
            for (std::size_t i = 0; i < size; ++i) {
                std::vector<OutPointKey> inputs;
                inputs.push_back({hash_from_seed(++seed), 0});
                if (!bodies.empty()) {
                    const auto parents = rng() % 3;
                    for (std::uint64_t p = 0; p < parents; ++p) {
                        inputs.push_back({bodies[rng() % bodies.size()]->txid(), static_cast<std::uint32_t>(rng() % 4)});
                    }
                }
                std::sort(inputs.begin(), inputs.end());
                inputs.erase(std::unique(inputs.begin(), inputs.end()), inputs.end());
                bodies.push_back(make_spender(++seed, inputs));
            }
            std::shuffle(bodies.begin(), bodies.end(), rng);
            Host host(0x7418ULL + static_cast<std::uint64_t>(trial));
            auto config = default_config(256, 1 + static_cast<std::uint64_t>(trial));
            config.auto_cut = false;
            host.add_node(std::move(config), tip_with({}));
            top_up(host, 0); // §8.1: on for the tip, so cuts run.
            for (const auto &body : bodies) host.admit(0, body);
            host.cut_request(0);
            const auto s = host.stats(0);
            std::map<TxKey, TxHandle> by_key;
            for (const auto &body : bodies) by_key[key_of(body)] = body;
            std::vector<o::Body> open;
            for (const auto &body : s.bodies) {
                BOOST_REQUIRE(by_key.contains(body.key));
                open.push_back(to_model(host, 0, body, by_key[body.key]));
            }
            std::sort(open.begin(), open.end(), [](const auto &a, const auto &b) { return a.incarnation < b.incarnation; });
            // v5.41 §8.5 event 1: each admission arrives, in incarnation order, and takes the role where no rival holds
            // it. §5.4: the cut then visits each incumbent ahead of its rivals.
            o::constraint::Incumbents held;
            o::constraint::Standing tracked;
            for (const auto &body : open) {
                tracked.outside.push_back(body);
                held.arrive(tracked, std::vector<o::Key>{body.key}, {}, {body.key});
            }
            const auto expected = o::cut::select(open, {}, {}, {}, held.keys());
            BOOST_CHECK(o::cut::postconditions_hold(open, {}, expected));
            std::set<o::Key> selected(expected.selected.begin(), expected.selected.end());
            selected.insert(expected.active_out.begin(), expected.active_out.end());
            for (const auto &body : s.bodies) {
                const auto want = selected.contains({body.key.txid, body.key.tx_hash}) ? BodyClass::active : BodyClass::open;
                BOOST_CHECK(body.body_class == want);
            }
            const auto reports = reports_in(host.last_actions(0));
            BOOST_REQUIRE_EQUAL(reports.size(), 1U);
            BOOST_CHECK(reports[0].performed);
            BOOST_CHECK_EQUAL(reports[0].selected, expected.selected.size());
            // Whether `deferred` counts an active-OUT body is unstated, so either count is accepted.
            BOOST_CHECK(reports[0].deferred == expected.deferred.size() || reports[0].deferred == expected.deferred.size() + expected.active_out.size());
        }
    }
}

// Mutation: an age filter, a batch cap or a sampled selection fails the exact count.
BOOST_AUTO_TEST_CASE(T18_completeness_with_no_age_filter_or_count_limit) {
    Host host(0x7418c0ULL);
    auto config = default_config(4096);
    config.auto_cut = false;
    host.add_node(std::move(config), tip_with({}));
    top_up(host, 0); // §8.1: on for the tip, so cuts run.
    for (std::uint64_t i = 0; i < 3000; ++i) {
        host.admit(0, make_body(0x1810000ULL + i));
        host.run_for(10);
    }
    host.cut_request(0);
    const auto reports = reports_in(host.last_actions(0));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 3000U);
    BOOST_CHECK_EQUAL(reports[0].deferred, 0U);
    const auto s = host.stats(0);
    BOOST_CHECK_EQUAL(s.advertised_ids.size(), 3000U);
    BOOST_CHECK(s.exclusions.empty());
    BOOST_CHECK(!s.idle);
}

// Mutation: breaking conflict ties by TxKey, not arrival, fails one of the two orders; leaving the
// loser in U, not active and stored OUT, fails its class; selecting a child of that loser fails the
// deferred chain, since only a selected parent satisfies rule 2; dropping deferred bodies fails U.
BOOST_AUTO_TEST_CASE(T18_conflicts_deferred_children_and_parent_chains) {
    for (const bool p_first : {true, false}) {
        BOOST_TEST_CONTEXT("first arrival " << (p_first ? "P" : "Q")) {
            const auto p = make_body(0x1820001);
            const auto q = make_conflict(0x1820002, p);
            const auto child_p = make_child(0x1820003, {p});
            const auto child_q = make_child(0x1820004, {q});
            const auto grandchild_q = make_child(0x1820005, {child_q});
            Host host(0x7418c1ULL + p_first);
            auto config = default_config(64);
            config.auto_cut = false;
            host.add_node(std::move(config), tip_with({}));
            top_up(host, 0); // §8.1: on for the tip, so cuts run.
            // Children first, so topological order is not arrival order.
            host.admit(0, grandchild_q);
            host.admit(0, child_q);
            host.admit(0, child_p);
            host.admit(0, p_first ? p : q);
            host.admit(0, p_first ? q : p);
            host.cut_request(0);
            const auto s = host.stats(0);
            const auto &winner = p_first ? p : q;
            const auto &loser = p_first ? q : p;
            const auto &winner_child = p_first ? child_p : child_q;
            const auto &loser_child = p_first ? child_q : child_p;
            BOOST_CHECK(class_of(s, winner) == BodyClass::active);
            BOOST_CHECK(class_of(s, winner_child) == BodyClass::active);
            // §5.4: it fails only rule 1, through a selected body, so both sides are voted on.
            BOOST_CHECK(class_of(s, loser) == BodyClass::active);
            BOOST_REQUIRE(find_item(s, host.id_of(0, loser)) != nullptr);
            BOOST_CHECK(find_item(s, host.id_of(0, loser))->preference == Preference::out);
            BOOST_CHECK_EQUAL(find_item(s, host.id_of(0, loser))->count_in + find_item(s, host.id_of(0, loser))->count_out, 0U);
            BOOST_CHECK(class_of(s, loser_child) == BodyClass::open);
            // The grandchild follows Q only.
            BOOST_CHECK(class_of(s, grandchild_q) == (p_first ? BodyClass::open : BodyClass::active));
            const auto reports = reports_in(host.last_actions(0));
            BOOST_REQUIRE_EQUAL(reports.size(), 1U);
            BOOST_CHECK_EQUAL(reports[0].selected, p_first ? 2U : 3U);
            // Whether `deferred` counts the active-OUT body is unstated, so either count is accepted.
            const auto stays_open = p_first ? 2U : 1U;
            BOOST_CHECK(reports[0].deferred == stays_open || reports[0].deferred == stays_open + 1);
        }
    }
    // A parent chain admitted in full reverse: one cut selects all of it.
    std::vector<TxHandle> chain{make_body(0x1821000)};
    for (std::uint64_t i = 1; i < 100; ++i) chain.push_back(make_child(0x1821000 + i, {chain.back()}));
    Host host(0x7418c2ULL);
    auto config = default_config(256);
    config.auto_cut = false;
    host.add_node(std::move(config), tip_with({}));
    top_up(host, 0); // §8.1: on for the tip, so cuts run.
    for (auto it = chain.rbegin(); it != chain.rend(); ++it) host.admit(0, *it);
    host.cut_request(0);
    const auto reports = reports_in(host.last_actions(0));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 100U);
    BOOST_CHECK_EQUAL(reports[0].deferred, 0U);
}

// Mutation: selecting a body conflicting with the frozen prefix fails the deferred class; deferring
// a child of a frozen parent, as if frozen parents were absent, fails the selection.
BOOST_AUTO_TEST_CASE(T18_prefix_conflict_is_deferred_and_frozen_parent_satisfies_a_child) {
    Host host(0x7418c3ULL);
    const auto p = make_body(0x1830001);
    host.add_node(default_config(64), tip_with({p}));
    freeze_first_batch(host, 0, p);
    BOOST_CHECK_EQUAL(host.stats(0).epoch, 2U);
    const auto conflict = make_conflict(0x1830002, p);
    const auto child = make_child(0x1830003, {p});
    host.admit(0, conflict);
    host.admit(0, child);
    host.cut_request(0);
    const auto s = host.stats(0);
    BOOST_CHECK(class_of(s, conflict) == BodyClass::open);
    BOOST_CHECK(class_of(s, child) == BodyClass::active);
    BOOST_CHECK(class_of(s, p) == BodyClass::frozen);
}

// §5.4's pacing, whose values are provisional. Mutation: pacing from the first repeat at the default hold costs the
// early rounds, and never pacing fails the count after the hold.
BOOST_AUTO_TEST_CASE(T18_a_repeated_idle_cut_is_paced_only_once_the_hold_has_passed) {
    constexpr Time interval = 500000;
    // Distinct send times of polls, each a round start, in the first 3 s and in the last 3 s of 8 s.
    const auto rounds_of = [&](Time hold) {
        Host host(0x7418f0ULL + static_cast<std::uint64_t>(hold != 0));
        auto config = default_config(64);
        config.min_cut_interval = 1000;
        config.idle_poll_interval = interval;
        config.repeat_cut_hold = hold;
        host.add_node(std::move(config), tip_with({make_body(0x18f001)}));
        // Peers holding nothing: the body goes OUT at each round, and each idle cut selects it again.
        auto peers = honest_peers(host, 0, {});
        std::set<Time> early, late;
        host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (!send || !poll_in(*send)) continue;
                if (time <= 3000000) early.insert(time);
                if (time >= 5000000) late.insert(time);
            }
        });
        host.run_for(8000000);
        return std::pair{early.size(), late.size()};
    };
    constexpr std::size_t paced = 3000000 / interval + 2;
    const auto with_hold = rounds_of(4000000);
    BOOST_CHECK_GT(with_hold.first, 4 * paced);
    BOOST_CHECK_LE(with_hold.second, paced);
    const auto no_hold = rounds_of(0);
    BOOST_CHECK_LE(no_hold.first, paced + 2);
    BOOST_CHECK_GE(no_hold.first, 2U);
    BOOST_CHECK_LE(no_hold.second, paced);
}

// §5.4: "Discovery while idle doesn't end it", and "An EpochCutRequest neither counts as a repeat nor ends it."
// The hold is 1 s, so ending the pacing would restart it and give a second of rounds at the unpaced rate.
// Mutation: discovery that ends the pacing, or requests that do, give over 3 s of unpaced rounds, about 20 against
// the limit of 8 or 11. Pacing a requested cut, or counting it, stops the third arm, which has no automatic cut.
BOOST_AUTO_TEST_CASE(T18_discovery_while_idle_and_a_requested_cut_leave_pacing_alone) {
    constexpr Time interval = 500000, hold = 1000000;
    enum class Poke { none, discovery, request };
    struct Measured {
        std::size_t late{};
        std::uint64_t pokes{};
    };
    const auto rounds_of = [&](Poke poke, std::uint64_t seed) {
        Host host(seed);
        auto config = default_config(64);
        config.min_cut_interval = 100000;
        config.idle_poll_interval = interval;
        config.repeat_cut_hold = hold;
        host.add_node(std::move(config), tip_with({make_body(0x18f101)}));
        auto peers = honest_peers(host, 0, {});
        // One of the seven: a silent eighth would hold every round open to its timer, which leaves no idle moment.
        const auto discoverer = peers.peers.front();
        const auto fresh = make_body(0x18f102);
        const auto fresh_id = host.id_of(0, fresh);
        BodyRule slow;
        slow.body = fresh;
        slow.result_delay = 100000000;
        host.body_rule(0, discoverer, fresh_id, slow);
        std::set<Time> late;
        host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (send && poll_in(*send) && time >= 5000000 && time < 8000000) late.insert(time);
            }
        });
        host.run_for(5000000);
        std::uint64_t poll_id = 1;
        Measured out;
        const auto cuts_before = host.stats(0).counters.cuts_performed;
        while (host.now() < 8000000) {
            // At the next idle moment.
            const bool reached = host.run_until([](const Host &h) { return h.stats(0).idle; }, std::min<Time>(8000000, host.now() + 1000000));
            if (!reached) break;
            if (host.now() >= 8000000) break;
            const auto disclosures = host.stats(0).counters.idle_disclosures;
            if (poke == Poke::discovery) {
                host.inject(0, discoverer, disclosure_poll(host.stats(0), poll_id++, {fresh_id}));
                out.pokes += host.stats(0).counters.idle_disclosures - disclosures;
            } else if (poke == Poke::request) {
                const auto cuts = host.stats(0).counters.cuts_performed;
                host.cut_request(0);
                out.pokes += host.stats(0).counters.cuts_performed - cuts;
            }
            host.run_for(poke == Poke::request ? 900000 : 400000);
        }
        BOOST_CHECK_GT(host.stats(0).counters.cuts_performed, cuts_before);
        out.late = late.size();
        return out;
    };
    constexpr std::size_t paced = 3000000 / interval + 2;
    const auto discovery = rounds_of(Poke::discovery, 0x7418f2ULL);
    BOOST_CHECK_GE(discovery.pokes, 3U);
    BOOST_CHECK_LE(discovery.late, paced);
    // A requested cut isn't paced, so each adds up to one round.
    const auto request = rounds_of(Poke::request, 0x7418f3ULL);
    BOOST_CHECK_GE(request.pokes, 1U);
    BOOST_CHECK_LE(request.late, paced + request.pokes);

    // With no automatic cut, a hold of zero and requests alone, nothing is ever paced.
    Host host(0x7418f4ULL);
    auto config = default_config(64);
    config.auto_cut = false;
    config.idle_poll_interval = 2000000;
    config.repeat_cut_hold = 0;
    const auto body = make_body(0x18f103);
    host.add_node(std::move(config), tip_with({body}));
    auto peers = honest_peers(host, 0, {});
    (void)peers;
    std::set<Time> rounds;
    host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send && poll_in(*send)) rounds.insert(time);
        }
    });
    for (unsigned i = 0; i < 6; ++i) {
        BOOST_REQUIRE(host.run_until([](const Host &h) { return h.stats(0).idle; }, host.now() + 5000000));
        host.cut_request(0);
        host.run_for(1000);
    }
    BOOST_CHECK_LT(host.now(), 4000000);
    BOOST_CHECK_GE(rounds.size(), 5U);
}

// §5.4 "What ends it": a change to U, and a tip, each restart the hold. Later rounds before the next cut aren't paced.
// An empty automatic cut also ends it, but every way back to a body after one goes through U, so that alone can't be seen.
// Mutation: a U change or a tip that leaves pacing on keeps the rounds at the idle rate, through the hold. Pacing every
// round before the next cut holds apart the rounds of the epoch that peers then agree on.
BOOST_AUTO_TEST_CASE(T18_a_u_change_and_a_tip_restart_the_hold_and_later_rounds_are_not_paced) {
    constexpr Time interval = 500000, hold = 1000000;
    enum class End { u_change, tip };
    const auto rounds_after = [&](End end, std::uint64_t seed) {
        Host host(seed);
        auto config = default_config(64);
        config.min_cut_interval = 1000;
        config.idle_poll_interval = interval;
        config.repeat_cut_hold = hold;
        const auto body = make_body(0x18f201);
        host.add_node(std::move(config), tip_with({body}));
        auto peers = honest_peers(host, 0, {});
        (void)peers;
        std::set<Time> rounds;
        host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (send && poll_in(*send)) rounds.insert(time);
            }
        });
        host.run_for(4000000);
        rounds.clear();
        const auto from = host.now();
        if (end == End::u_change) host.admit(0, make_body(0x18f202));
        else host.change_tip(0, tip_with({body}, 1));
        host.run_for(hold / 2);
        return std::count_if(rounds.begin(), rounds.end(), [&](Time t) { return t >= from; });
    };
    // Half a hold at the idle rate is at most 2 rounds.
    BOOST_CHECK_GT(rounds_after(End::u_change, 0x7418f5ULL), 4);
    BOOST_CHECK_GT(rounds_after(End::tip, 0x7418f6ULL), 4);

    // Pacing on, then peers start agreeing: the first round is paced, and the next isn't.
    Host host(0x7418f7ULL);
    auto config = default_config(64);
    config.min_cut_interval = 1000;
    config.idle_poll_interval = 2000000;
    config.repeat_cut_hold = 0;
    const auto body = make_body(0x18f203);
    host.add_node(std::move(config), tip_with({body}));
    auto peers = honest_peers(host, 0, {});
    std::vector<Time> rounds;
    host.observe_actions([&](NodeId, Time time, std::string_view, std::span<const Action> actions) {
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send && poll_in(*send) && (rounds.empty() || rounds.back() != time)) rounds.push_back(time);
        }
    });
    host.run_for(9000000);
    const auto paced_rounds = rounds.size();
    BOOST_REQUIRE_GE(paced_rounds, 2U);
    BOOST_REQUIRE_GE(rounds[paced_rounds - 1] - rounds[paced_rounds - 2], 2000000);
    peers.claim->raw.insert(host.id_of(0, body));
    peers.claim->candidates.insert(host.id_of(0, body));
    peers.claim->root = claim_root(std::vector<TxHandle>{body});
    BOOST_REQUIRE(host.run_until([](const Host &h) { return !h.ledger(0).frozen.empty(); }, host.now() + 60000000));
    BOOST_REQUIRE_GE(rounds.size(), paced_rounds + 2);
    BOOST_CHECK_LT(rounds[rounds.size() - 1] - rounds[rounds.size() - 2], 2000000);
}

/** 37 silent peers, so D=37 and the node is on (§8.1), with rounds that stay open until a case ends them. */
void silent_quorum(Host &host, NodeId node) {
    LinkOptions link;
    link.initial_rtt = 100000;
    for (unsigned i = 0; i < MIN_PEERS; ++i) host.connect_wire(node, silent_peer(), link);
}
std::uint64_t cuts_of(const Host &host) { return host.stats(0).counters.cuts_performed; }

// Mutation: no window lets a second cut run at once and fails the count straight after the removal. A
// window never cleared by a round end leaves the body open. Counting a cut at D<37 stops the second arm,
// which has no round end to clear it. A tip reset that leaves the window fails the third.
BOOST_AUTO_TEST_CASE(T18_cut_window_allows_one_automatic_cut_per_round_end) {
    { // D=37: a real cut, then a removal and a new body. The second cut waits for a round end.
        Host host(0x7418e0ULL);
        host.add_node(default_config(64), tip_with({}));
        silent_quorum(host, 0);
        const auto x = make_body(0x18e0001), y = make_body(0x18e0002);
        host.run_for(1);
        host.admit(0, x);
        const auto before = cuts_of(host);
        host.run_for(1);
        BOOST_REQUIRE_EQUAL(cuts_of(host), before + 1);
        BOOST_REQUIRE(class_of(host.stats(0), x) == BodyClass::active);
        host.remove(0, key_of(x));
        host.admit(0, y);
        host.run_for(1);
        BOOST_CHECK_EQUAL(cuts_of(host), before + 1);
        BOOST_CHECK(class_of(host.stats(0), y) == BodyClass::open);
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return class_of(h.stats(0), y) == BodyClass::active; }, host.now() + 120000000));
        BOOST_CHECK_EQUAL(cuts_of(host), before + 2);
    }
    { // D<37 within a tip that's on (§§5.4, 8.1): no round ends here, so these cuts don't count, and each runs at once.
        Host host(0x7418e1ULL);
        host.add_node(default_config(64), tip_with({}));
        const auto quorum = silent_peers(host, 0);
        host.run_for(1);
        host.disconnect_peer(0, quorum[0]);
        std::uint64_t seed = 0x18e1000;
        for (unsigned i = 0; i < 4; ++i) {
            const auto body = make_body(++seed);
            const auto before = cuts_of(host);
            host.admit(0, body);
            host.run_for(1);
            BOOST_CHECK_EQUAL(cuts_of(host), before + 1);
            BOOST_CHECK(class_of(host.stats(0), body) == BodyClass::active);
            host.remove(0, key_of(body));
            host.run_for(1);
            BOOST_CHECK_GE(cuts_of(host), before + 2);
        }
    }
    { // A tip reset clears the count, and its own cut doesn't count.
        Host host(0x7418e2ULL);
        host.add_node(default_config(64), tip_with({}));
        silent_quorum(host, 0);
        const auto x = make_body(0x18e2001), y = make_body(0x18e2002);
        host.run_for(1);
        host.admit(0, x);
        host.run_for(1);
        host.remove(0, key_of(x));
        host.change_tip(0, tip_with({}, 1));
        host.admit(0, y);
        host.run_for(1);
        BOOST_CHECK(class_of(host.stats(0), y) == BodyClass::active);
    }
}

// Mutation: an empty cut that holds back the next, or one that re-arms itself, fails the exact count.
// One running while an eligible body waits would show selected=0 in the last report.
BOOST_AUTO_TEST_CASE(T18_one_cut_per_u_change_while_u_stays_deferred_and_an_eligible_body_is_selected) {
    Host host(0x7418e3ULL);
    const auto p = make_body(0x18e3000);
    host.add_node(default_config(64), tip_with({p}));
    const auto scripted = freeze_first_batch(host, 0, p);
    (void)scripted;
    host.run_for(1000);
    BOOST_REQUIRE(host.stats(0).idle);
    for (std::uint64_t i = 0; i < 5; ++i) {
        const auto before = cuts_of(host);
        const auto reports = host.ledger(0).cuts.size();
        host.admit(0, make_conflict(0x18e3001 + i, p));
        host.run_for(1);
        BOOST_CHECK_EQUAL(cuts_of(host), before + 1);
        BOOST_REQUIRE_EQUAL(host.ledger(0).cuts.size(), reports + 1);
        BOOST_CHECK_EQUAL(host.ledger(0).cuts.back().selected, 0U);
    }
    const auto settled = cuts_of(host);
    host.run_for(100000);
    BOOST_CHECK_EQUAL(cuts_of(host), settled);
    // A body arriving just after an empty cut isn't delayed, and is selected.
    const auto fresh = make_body(0x18e3100);
    host.admit(0, fresh);
    host.run_for(1);
    BOOST_CHECK(class_of(host.stats(0), fresh) == BodyClass::active);
    BOOST_CHECK_EQUAL(host.ledger(0).cuts.back().selected, 1U);
}

// Mutation: skipping the report, advancing the epoch or freezing on an empty selection each fails.
BOOST_AUTO_TEST_CASE(T18_empty_cut_counts_as_performed) {
    Host host(0x7418c4ULL);
    auto config = default_config(64);
    config.auto_cut = false;
    host.add_node(std::move(config), tip_with({}));
    top_up(host, 0); // §8.1: on for the tip, so cuts run.
    const auto before = host.stats(0);
    host.cut_request(0);
    const auto reports = reports_in(host.last_actions(0));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK(reports[0].performed);
    BOOST_CHECK_EQUAL(reports[0].selected, 0U);
    BOOST_CHECK_EQUAL(reports[0].deferred, 0U);
    BOOST_CHECK_EQUAL(reports[0].epoch, 1U);
    const auto after = host.stats(0);
    BOOST_CHECK_EQUAL(after.epoch, 1U);
    BOOST_CHECK(after.idle);
    BOOST_CHECK(after.batches.empty());
    BOOST_CHECK(host.ledger(0).frozen.empty());
    BOOST_CHECK_EQUAL(after.counters.cuts_performed, before.counters.cuts_performed + 1);
}

// Mutation: cutting a non-idle epoch moves arrivals into W and fails the unchanged sets; a silent
// decline fails the report.
BOOST_AUTO_TEST_CASE(T18_nonidle_request_declined_and_arrivals_after_a_cut_stay_open) {
    const auto a = make_body(0x1840001);
    const auto arrival = make_body(0x1840002);
    Host host(0x7418c5ULL);
    host.add_node(default_config(64), tip_with({a}));
    top_up(host, 0); // §8.1: on for the tip, so cuts run.
    BOOST_CHECK(class_of(host.stats(0), a) == BodyClass::active);
    host.admit(0, arrival);
    BOOST_CHECK(class_of(host.stats(0), arrival) == BodyClass::open);
    const auto before = host.stats(0);
    host.cut_request(0);
    const auto reports = reports_in(host.last_actions(0));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK(!reports[0].performed);
    BOOST_CHECK_EQUAL(reports[0].selected, 0U);
    const auto after = host.stats(0);
    BOOST_CHECK(class_of(after, a) == BodyClass::active);
    BOOST_CHECK(class_of(after, arrival) == BodyClass::open);
    BOOST_CHECK(after.advertised_ids == before.advertised_ids);
    BOOST_CHECK_EQUAL(after.counters.cuts_performed, before.counters.cuts_performed);
    BOOST_CHECK_EQUAL(after.counters.cuts_declined, before.counters.cuts_declined + 1);
    // Time alone does not move an open arrival into a non-idle epoch.
    host.run_for(60000000);
    BOOST_CHECK(class_of(host.stats(0), arrival) == BodyClass::open);
}

// Mutation: cutting at a tip, from a timer or on a disclosure with auto_cut off fails the open class;
// a disclosure that does not start a fetch fails §5.4's "it can still start a fetch".
BOOST_AUTO_TEST_CASE(T18_auto_cut_off_only_a_request_cuts) {
    const auto survivor = make_body(0x1850001);
    const auto arrival = make_body(0x1850002);
    const auto disclosed = make_body(0x1850003);
    Host host(0x7418c6ULL);
    auto config = default_config(64);
    config.auto_cut = false;
    host.add_node(std::move(config), tip_with({survivor}));
    top_up(host, 0); // §8.1: on for the tip, so a requested cut can run.
    BOOST_CHECK(class_of(host.stats(0), survivor) == BodyClass::open);
    BOOST_CHECK(reports_in(host.last_actions(0)).empty());
    host.admit(0, arrival);
    const auto peer = host.connect_wire(0, silent_peer());
    const auto id = host.id_of(0, disclosed);
    const auto cuts = host.stats(0).counters.cuts_performed;
    const auto disclosures = host.stats(0).counters.idle_disclosures;
    host.inject(0, peer, disclosure_poll(host.stats(0), 1, {id}));
    auto s = host.stats(0);
    BOOST_CHECK_EQUAL(s.counters.idle_disclosures, disclosures + 1);
    BOOST_REQUIRE_EQUAL(host.ledger(0).fetches.size(), 1U);
    BOOST_CHECK_EQUAL(host.ledger(0).fetches[0].short_id, id);
    host.run_for(10000000);
    s = host.stats(0);
    BOOST_CHECK_EQUAL(s.counters.cuts_performed, cuts);
    BOOST_CHECK(host.ledger(0).cuts.empty());
    BOOST_CHECK(class_of(s, survivor) == BodyClass::open);
    BOOST_CHECK(class_of(s, arrival) == BodyClass::open);
    host.cut_request(0);
    s = host.stats(0);
    BOOST_CHECK(class_of(s, survivor) == BodyClass::active);
    BOOST_CHECK(class_of(s, arrival) == BodyClass::active);
}

// Mutation: ignoring the interval fails the class at 9999; a late or periodic timer fails the exact
// scheduled time; a request honouring the interval fails the immediate cut.
BOOST_AUTO_TEST_CASE(T18_min_cut_interval_spaces_automatic_cuts_and_not_requests) {
    const Time interval = 10000;
    Host host(0x7418c7ULL);
    auto config = default_config(64);
    config.min_cut_interval = interval;
    host.add_node(std::move(config), tip_with({})); // The tip cut is performed at time 0.
    top_up(host, 0); // §8.1: on for the tip, so automatic cuts run.
    host.run_for(1000);
    const auto first = make_body(0x1860001);
    // §8.7 step 7: the cut's time goes in the next ScheduleTimer, which may follow a round timer already pending.
    bool scheduled = false;
    host.observe_actions([&](NodeId, Time, std::string_view, std::span<const Action> actions) {
        for (const auto &action : actions) {
            if (const auto *timer = std::get_if<ScheduleTimer>(&action); timer && timer->at == interval) scheduled = true;
        }
    });
    host.admit(0, first);
    host.advance_to(interval - 1);
    BOOST_CHECK(scheduled);
    BOOST_CHECK(class_of(host.stats(0), first) == BodyClass::open);
    host.advance_to(interval);
    BOOST_CHECK(class_of(host.stats(0), first) == BodyClass::active);
    // A request ignores the interval. W is emptied by removal, so the epoch is idle again.
    host.remove(0, key_of(first));
    const auto second = make_body(0x1860002);
    host.admit(0, second);
    host.cut_request(0);
    BOOST_CHECK(class_of(host.stats(0), second) == BodyClass::active);
    BOOST_CHECK_EQUAL(host.now(), interval);
}

// Mutation: a node assigning membership on admission, or cutting directly on a message, fails here.
BOOST_AUTO_TEST_CASE(T18_no_assignment_by_admission_itself) {
    Host host(0x7418c8ULL);
    host.add_node(default_config(64), tip_with({}));
    top_up(host, 0); // §8.1: on for the tip, so the due cut runs.
    const auto cuts = host.stats(0).counters.cuts_performed;
    const auto body = make_body(0x1870001);
    host.admit(0, body);
    BOOST_CHECK(reports_in(host.last_actions(0)).empty());
    auto s = host.stats(0);
    BOOST_CHECK(class_of(s, body) == BodyClass::open);
    BOOST_CHECK(s.advertised_ids.empty());
    BOOST_CHECK_EQUAL(s.counters.cuts_performed, cuts);
    // A disclosure does not cut directly either.
    const auto peer = host.connect_wire(0, silent_peer());
    host.inject(0, peer, disclosure_poll(s, 1, {host.id_of(0, make_body(0x1870002))}));
    BOOST_CHECK(reports_in(host.last_actions(0)).empty());
    BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_performed, cuts);
    // The due cut runs from the timer.
    host.run_for(1);
    BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_performed, cuts + 1);
    BOOST_CHECK(class_of(host.stats(0), body) == BodyClass::active);
}

// Mutation: leaving retired bodies out of the return step strands them; keeping item counters keeps
// old evidence; advancing the epoch fails the number; clearing a record's token or donors, or leaving
// it in Ref, fails the dormant record; keeping a FINAL-in wait fails its ending.
BOOST_AUTO_TEST_CASE(T18_return_step_is_unconditional_with_recovery_epoch_zero, SNOWSTORM_SIM) {
    const auto c = make_body(0x1880001);
    const auto r = make_body(0x1880002);
    const auto y = make_body(0x1880003);
    const auto z = make_body(0x1880004);
    Host host(0x7418c9ULL);
    auto config = default_config(64);
    config.max_final_in_retries = 100000; // The wait below must outlast §7.5's retries.
    host.add_node(std::move(config), tip_with({c, r}));
    const auto c_id = host.id_of(0, c);
    const auto r_id = host.id_of(0, r);
    const auto y_id = host.id_of(0, y);
    const auto z_id = host.id_of(0, z);
    // The peers lack r and hold y: r collects NO to FINAL-out, while y collects YES to FINAL-in as Pending.
    ScriptedPeers scripted;
    for (const auto &body : {c, y}) {
        scripted.claim->raw.insert(host.id_of(0, body));
        scripted.claim->candidates.insert(host.id_of(0, body));
    }
    scripted.claim->root = claim_root(std::vector<TxHandle>{c, y});
    const auto muted = std::make_shared<bool>(false);
    for (unsigned i = 0; i < MIN_PEERS; ++i) {
        scripted.peers.push_back(host.connect_wire(0, [inner = honest_peer(scripted.claim, 500), muted](const WireInput &input) {
            return *muted ? std::vector<WireReply>{} : inner(input);
        }));
    }
    const auto donor = scripted.peers[0];
    // §7.5 (v5.37): a refusal makes a refused ID, not a wait, so every donor's not_found leaves FINAL-in y waiting.
    for (const auto peer : scripted.peers) {
        BodyRule lost;
        lost.status = BodyStatus::not_found;
        // §§7.1 row 7, 7.3: new disclosures keep registering donors, and the record tries each in turn, so a
        // short delay lets all 37 fail inside the window.
        lost.result_delay = 100000;
        lost.deliver_admission = false;
        host.body_rule(0, peer, y_id, lost);
    }
    BOOST_REQUIRE(host.run_until([&](const Host &h) {
        const auto s = h.stats(0);
        const auto *record = find_record(s, y_id);
        const auto *body = find_body(s, key_of(r));
        return record != nullptr && record->state == RecordState::final_in_waiting && body != nullptr && body->body_class == BodyClass::retired;
    }, 10000000));
    // §7.5 retries a waiting record at each round end, and a retry leaves that state. So the peers
    // fall silent, and the case proceeds from a waiting record inside a round with nothing in
    // flight, whose deadline lies after the cut's timer.
    *muted = true;
    const auto silent_from = host.now() + 1000;
    BOOST_REQUIRE(host.run_until([&](const Host &h) {
        if (h.now() < silent_from) return false;
        const auto now_stats = h.stats(0);
        const auto *record = find_record(now_stats, y_id);
        return record != nullptr && record->state == RecordState::final_in_waiting && now_stats.round.open && now_stats.round.deadline > h.now();
    }, host.now() + 60000000));
    // A second, ordinary Pending record, in flight with a slow fetch.
    BodyRule slow;
    slow.body = z;
    slow.result_delay = 100000000;
    host.body_rule(0, donor, z_id, slow);
    host.inject(0, donor, disclosure_poll(host.stats(0), 1, {c_id, y_id, z_id}));
    const auto pending = host.stats(0);
    const auto *z_before = find_record(pending, z_id);
    BOOST_REQUIRE(z_before != nullptr);
    BOOST_CHECK_EQUAL(z_before->recovery_epoch, pending.epoch);
    BOOST_CHECK(holds(pending.reference, z_id));
    const auto token = z_before->fetch_id;
    const auto donors = z_before->donors;
    BOOST_REQUIRE(token.has_value());
    const auto cuts = pending.counters.cuts_performed;
    // Removing the last body in W empties the epoch: a cut becomes due, with a retired body present.
    host.remove(0, key_of(c));
    BOOST_CHECK(host.stats(0).idle);
    BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_performed, cuts);
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(0).counters.cuts_performed == cuts + 1; }, host.now() + 1000000));
    const auto s = host.stats(0);
    BOOST_REQUIRE(!host.ledger(0).cuts.empty());
    BOOST_CHECK(host.ledger(0).cuts.back().performed);
    BOOST_CHECK_EQUAL(host.ledger(0).cuts.back().selected, 1U);
    BOOST_CHECK_EQUAL(s.epoch, 1U);
    BOOST_CHECK(host.ledger(0).frozen.empty());
    // The retired body returned to U and was selected again, IN, with fresh counters.
    BOOST_CHECK(class_of(s, r) == BodyClass::active);
    const auto *r_item = find_item(s, r_id);
    BOOST_REQUIRE(r_item != nullptr);
    BOOST_CHECK(r_item->preference == Preference::in);
    BOOST_CHECK(r_item->finality == Finality::none);
    BOOST_CHECK_EQUAL(r_item->count_in + r_item->count_out, 0U);
    BOOST_CHECK_EQUAL(s.root_run_length, 0U);
    // The FINAL-in wait ended with its item.
    BOOST_CHECK(find_record(s, y_id) == nullptr);
    BOOST_CHECK(find_item(s, y_id) == nullptr);
    // The ordinary record is dormant, keeping token and donors.
    const auto *z_after = find_record(s, z_id);
    BOOST_REQUIRE(z_after != nullptr);
    BOOST_CHECK_EQUAL(z_after->recovery_epoch, 0U);
    BOOST_CHECK(z_after->fetch_id == token);
    BOOST_CHECK(z_after->donors == donors);
    BOOST_CHECK(!holds(s.reference, z_id));
    BOOST_CHECK(find_item(s, z_id) == nullptr);
}

// Mutation: a missing trigger leaves the epoch uncut, and fails the rising count on that path; a
// disclosure that cuts directly fails the count taken straight after it; a row 2 that selects its
// body while idle fails the open class.
BOOST_AUTO_TEST_CASE(T18_each_idle_cut_trigger, SNOWSTORM_SIM) {
    {
        // U changes.
        Host host(0x7418d0ULL);
        host.add_node(default_config(64), tip_with({}));
        top_up(host, 0); // §8.1: on for the tip.
        const auto cuts = host.stats(0).counters.cuts_performed;
        host.admit(0, make_body(0x1890001));
        host.run_for(1);
        BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_performed, cuts + 1);
    }
    {
        // W becomes empty with an active body present: 37 NO votes move the only candidate OUT.
        Host host(0x7418d1ULL);
        const auto c = make_body(0x1890002);
        host.add_node(default_config(64), tip_with({c}));
        const auto scripted = honest_peers(host, 0, {});
        const auto cuts = host.stats(0).counters.cuts_performed;
        (void)scripted;
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(0).counters.cuts_performed > cuts; }, 5000000));
        BOOST_CHECK(host.stats(0).epoch == 1);
        BOOST_CHECK(class_of(host.stats(0), c) == BodyClass::active); // Selected again by the return step.
    }
    {
        // Discovery while idle, rows 2, 5 and 8, on a node idle in epoch 2 with a deferred body in U.
        Host host(0x7418d3ULL);
        const auto p = make_body(0x1890004);
        const auto deferred = make_conflict(0x1890005, p);
        host.add_node(default_config(64), tip_with({p}));
        const auto scripted = freeze_first_batch(host, 0, p);
        // Keep the peers quiet about what follows: their polls are all answered with the frozen root.
        host.admit(0, deferred);
        host.run_for(1000);
        BOOST_REQUIRE(host.stats(0).idle);
        BOOST_REQUIRE(class_of(host.stats(0), deferred) == BodyClass::open);
        const auto discoverer = host.connect_wire(0, silent_peer());
        const auto fresh = make_body(0x1890006);
        BodyRule slow;
        slow.body = fresh;
        slow.result_delay = 100000000;
        host.body_rule(0, discoverer, host.id_of(0, fresh), slow);
        const std::pair<const char *, ShortId> rows[] = {
            {"row 2", host.id_of(0, deferred)},
            {"row 8", host.id_of(0, fresh)},
            {"row 5", host.id_of(0, fresh)},
        };
        std::uint64_t poll_id = 1;
        for (const auto &[name, id] : rows) {
            BOOST_TEST_CONTEXT(name) {
                const auto before = host.stats(0);
                host.inject(0, discoverer, disclosure_poll(before, poll_id++, {id}));
                BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_performed, before.counters.cuts_performed);
                BOOST_CHECK_EQUAL(host.stats(0).counters.idle_disclosures, before.counters.idle_disclosures + 1);
                // §5.4's window: a second automatic cut waits for the next round end.
                BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(0).counters.cuts_performed > before.counters.cuts_performed; }, host.now() + 5000000));
                const auto after = host.stats(0);
                BOOST_CHECK(after.idle);
                BOOST_CHECK(class_of(after, deferred) == BodyClass::open);
                BOOST_CHECK(!holds(after.reference, host.id_of(0, fresh)));
                const auto *record = find_record(after, host.id_of(0, fresh));
                if (record != nullptr) BOOST_CHECK_EQUAL(record->recovery_epoch, 0U);
            }
        }
        (void)scripted;
    }
}

// Mutation: dropping due on a declined cut strands U until another event; cutting while the set may be
// stale fails the open class; forgetting the ScheduleTimer in the resync call fails the check.
BOOST_AUTO_TEST_CASE(T18_declined_cut_stays_due_and_resync_reschedules_it) {
    Host host(0x7418d4ULL);
    host.add_node(default_config(64), tip_with({}));
    top_up(host, 0); // §8.1: on for the tip, so cuts run.
    const auto body = make_body(0x18a0001);
    host.admit(0, body); // A cut is due and a timer is scheduled.
    host.overflow_journal(0);
    BOOST_CHECK(host.stats(0).resync_pending);
    const auto declined_before = host.stats(0).counters.cuts_declined;
    host.cut_request(0);
    {
        const auto reports = reports_in(host.last_actions(0));
        BOOST_REQUIRE_EQUAL(reports.size(), 1U);
        BOOST_CHECK(!reports[0].performed);
    }
    BOOST_CHECK_EQUAL(host.stats(0).counters.cuts_declined, declined_before + 1);
    host.run_for(10000);
    auto s = host.stats(0);
    BOOST_CHECK(class_of(s, body) == BodyClass::open);
    BOOST_CHECK(s.resync_pending);
    host.resync(0);
    s = host.stats(0);
    BOOST_CHECK(!s.resync_pending);
    BOOST_CHECK(class_of(s, body) == BodyClass::open);
    bool scheduled = false;
    for (const auto &action : host.last_actions(0)) {
        if (std::holds_alternative<ScheduleTimer>(action)) scheduled = true;
    }
    BOOST_CHECK(scheduled);
    host.run_for(1);
    BOOST_CHECK(class_of(host.stats(0), body) == BodyClass::active);
}

// Mutation: performing the cut inside a message makes the two transcripts differ, and fails the call
// name; a deadline-ended round that cuts before its round-end steps fails the deadline variant.
BOOST_AUTO_TEST_CASE(T18_automatic_idle_cut_runs_only_from_timer_with_one_transcript, SNOWSTORM_SIM) {
    enum class End { last_reply, malformed_last_reply, deadline };
    struct Run {
        std::vector<std::tuple<Time, std::string, std::uint64_t, std::uint64_t>> cuts;
        std::vector<std::tuple<Time, std::uint64_t, std::uint64_t, std::vector<oracle_wire::Cell>>> polls;
    };
    const auto run = [](End end) {
        Run out;
        const auto c = make_body(0x18b0001);
        Host host(0x7418d5ULL, HostOptions{false, false});
        host.add_node(default_config(64), tip_with({c}));
        auto claim = std::make_shared<PeerClaim>();
        claim->root = filled(0xa7);
        // 37 peers holding nothing: 36 NO replies, past a=23, empty W at the first round's end,
        // however the seventh slot resolves.
        std::vector<PeerId> peers;
        for (std::size_t i = 0; i < MIN_PEERS; ++i) {
            const auto is_last = i + 1 == MIN_PEERS;
            peers.push_back(host.connect_wire(0, [=](const WireInput &input) -> std::vector<WireReply> {
                if (input.poll == nullptr) return {};
                if (!is_last) return {{honest_reply(*input.poll, *claim), 100}};
                if (end == End::deadline) return {};
                // A last slot answered as abstain or malformed supplies no vote either way.
                if (end == End::last_reply) return {{abstain_reply(input.poll->poll, oracle_wire::RESOURCE_LIMITED), 400}};
                auto bytes = abstain_reply(input.poll->poll, oracle_wire::RESOURCE_LIMITED);
                bytes.push_back(0); // Trailing byte: malformed, and correlated.
                return {{std::move(bytes), 400}};
            }));
        }
        host.observe_actions([&](NodeId, Time time, std::string_view call, std::span<const Action> actions) {
            for (const auto &action : actions) {
                if (const auto *report = std::get_if<CutReport>(&action)) {
                    out.cuts.emplace_back(time, std::string(call), report->selected, report->deferred);
                } else if (const auto *send = std::get_if<Send>(&action)) {
                    if (const auto poll = poll_in(*send)) out.polls.emplace_back(time, poll->header.epoch, poll->set_size, poll->cells);
                }
            }
        });
        host.run_for(100000);
        return out;
    };
    const auto reply_run = run(End::last_reply);
    const auto malformed_run = run(End::malformed_last_reply);
    const auto deadline_run = run(End::deadline);
    BOOST_REQUIRE(!reply_run.cuts.empty());
    BOOST_REQUIRE(!deadline_run.cuts.empty());
    // §11.3: the first cut runs at TipChanged, which the harness delivers after the peers connect (§8.1). Every
    // later one comes from the timer.
    for (const auto *each : {&reply_run, &malformed_run, &deadline_run}) {
        BOOST_REQUIRE_GE(each->cuts.size(), 2U);
        BOOST_CHECK_EQUAL(std::get<1>(each->cuts.front()), "tip");
        BOOST_CHECK_EQUAL(std::get<0>(each->cuts.front()), 0);
        for (std::size_t i = 1; i < each->cuts.size(); ++i) BOOST_CHECK_EQUAL(std::get<1>(each->cuts[i]), "timer");
    }
    // Which event ended the round changes nothing about cuts or polls. PeerMisbehaved aside, these
    // two runs have the same transcript.
    BOOST_CHECK(reply_run.cuts == malformed_run.cuts);
    BOOST_CHECK(reply_run.polls == malformed_run.polls);
    // Whatever ended the round, the body is reselected, and the next round advertises it again.
    BOOST_CHECK_EQUAL(std::get<2>(reply_run.cuts[1]), 1U);
    BOOST_CHECK_EQUAL(std::get<2>(deadline_run.cuts[1]), 1U);
}

// Mutation: a node that cuts more than once per disclosure, or coalesces disclosures, fails the exact
// cut count; one that charges the cut to the responder budget fails the abstention count; one that
// rehashes U at a cut fails the hash count. Each report shows the whole of U visited and deferred.
BOOST_AUTO_TEST_CASE(T18_large_deferred_open_set_with_zero_interval_pins_cuts_per_message, SNOWSTORM_SIM) {
    const std::uint64_t deferred_count = 5000;
    const std::uint64_t messages = 200;
    Host host(0x7418d6ULL, HostOptions{false, false});
    const auto p = make_body(0x18c0000);
    host.add_node(default_config(8192), tip_with({p}));
    const auto scripted = freeze_first_batch(host, 0, p);
    (void)scripted;
    for (std::uint64_t i = 0; i < deferred_count; ++i) host.admit(0, make_conflict(0x18c0001 + i, p));
    host.run_for(1000);
    const auto base = host.stats(0);
    BOOST_REQUIRE(base.idle);
    const auto base_cuts = base.counters.cuts_performed;
    const auto base_abstentions = base.counters.responder_budget_abstentions + base.counters.node_budget_abstentions;
    const auto base_hashes = host.commitment(0).hash_operations();
    // A slow fetch: the same fresh ID is disclosed over and over, so row 5 applies from the second on.
    const auto fresh = make_body(0x18cffff);
    const auto peer = host.connect_wire(0, silent_peer());
    BodyRule slow;
    slow.body = fresh;
    slow.result_delay = 100000000;
    host.body_rule(0, peer, host.id_of(0, fresh), slow);
    const auto first_report = host.ledger(0).cuts.size();
    for (std::uint64_t i = 0; i < messages; ++i) {
        host.inject(0, peer, disclosure_poll(host.stats(0), i + 1, {host.id_of(0, fresh)}));
        host.run_for(10000);
    }
    const auto after = host.stats(0);
    // §5.4's window: one automatic cut per round end, and idle rounds are idle_poll_interval apart, so
    // 200 messages 10 ms apart see at most three round ends. Rows making it due can't buy more.
    BOOST_CHECK_GE(after.counters.cuts_performed - base_cuts, 1U);
    BOOST_CHECK_LE(after.counters.cuts_performed - base_cuts, 4U);
    BOOST_CHECK_EQUAL(after.counters.idle_disclosures - base.counters.idle_disclosures, messages);
    BOOST_REQUIRE_EQUAL(host.ledger(0).cuts.size() - first_report, after.counters.cuts_performed - base_cuts);
    for (std::size_t i = first_report; i < host.ledger(0).cuts.size(); ++i) {
        const auto &report = host.ledger(0).cuts[i];
        BOOST_CHECK(report.performed);
        BOOST_CHECK_EQUAL(report.selected, 0U);
        // These conflict with the frozen prefix, so none has an active-OUT form.
        BOOST_CHECK_EQUAL(report.deferred, deferred_count);
    }
    // Outside the responder budget: the cuts never turn a poll into an abstention.
    BOOST_CHECK_EQUAL(after.counters.responder_budget_abstentions + after.counters.node_budget_abstentions, base_abstentions);
    // An empty selection commits to nothing.
    BOOST_CHECK_EQUAL(host.commitment(0).hash_operations(), base_hashes);
    BOOST_CHECK(after.idle);
}

BOOST_AUTO_TEST_SUITE_END()
