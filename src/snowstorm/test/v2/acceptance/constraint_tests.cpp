// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§7.5,8.5 (T27): derived constraints and the FINAL-in freeze veto. Every call is also audited
// against the brute-force fixed point in test/v2/oracle/constraint_model.
#include <sstream>
#include "../oracle/constraint_model.h"
#include "../oracle/constraint_scenario.h"
#include "fixture_v2.h"
#include <algorithm>
#include "recovery_support.h"
#include <optional>
#include <set>
#include "round_driver.h"

using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
namespace o = snowstorm_v2_oracle;

namespace {
constexpr std::uint32_t K32 = 32;
PeerClaim claim_of(IdSet raw, IdSet candidates) {
    PeerClaim claim;
    claim.raw = std::move(raw);
    claim.candidates = std::move(candidates);
    return claim;
}
/** A DIFF asserting exactly these candidates, from the first `count` slots; the rest abstain. */
void assert_set(Driver &d, const IdSet &asserted, std::size_t count = SIZE_MAX) {
    d.answer_diff(claim_of(asserted, asserted), count, true);
}
const BodyObservation &body_of(const Stats &stats, const TxHandle &body) {
    const auto *found = find_body(stats, key_of(body));
    if (!found) throw std::runtime_error("body not tracked");
    return *found;
}
BodyRule failing(BodyStatus status, BodyBinding binding, Time delay = 100) {
    BodyRule rule;
    rule.status = status;
    rule.binding = binding;
    rule.result_delay = delay;
    return rule;
}
/** One live node, 32 scripted peers, W={c}, and x disclosed by every peer and voted to FINAL-in
 * while its first fetch stays outstanding. The next round is not yet awaited. */
struct FinalInPending {
    TxHandle c, x;
    Scripted s;
    Driver d;
    ShortId idc{}, idx{};
    PeerId first_donor{};
    FinalInPending(std::uint64_t seed, const std::function<BodyRule(const TxHandle &)> &first_rule,
                   const std::function<BodyRule(const TxHandle &)> &other_rule, const std::function<void(Config &)> &configure = {})
        : FinalInPending(seed, make_body(seed + 1), std::nullopt, first_rule, other_rule, configure) {}
    /** The same with a chosen x, and optionally a new tip under `key`, so a twin can share x's short ID. */
    FinalInPending(std::uint64_t seed, TxHandle chosen, std::optional<snowstorm::ShortIdKey> key, const std::function<BodyRule(const TxHandle &)> &first_rule,
                   const std::function<BodyRule(const TxHandle &)> &other_rule, const std::function<void(Config &)> &configure = {})
        : c(make_body(seed)), x(std::move(chosen)), s(seed, 32, 512, {c}, configure, long_first_round()), d(s.host, s.node) {
        if (key) {
            auto tip = tip_with({c}, 1);
            tip.key = *key;
            s.host.change_tip(s.node, tip);
        }
        idc = s.host.id_of(s.node, c);
        idx = s.host.id_of(s.node, x);
        const auto holder = claim_of({idc, idx}, {idc, idx});
        // Round 1 discloses x, in `missing`, with first_rule on the first replier.
        d.await();
        const auto polls = d.polls();
        first_donor = polls[0].peer;
        for (const auto &poll : polls) {
            s.host.body_rule(s.node, poll.peer, idx, poll.peer == first_donor ? first_rule(x) : other_rule(x));
        }
        d.answer_diff(holder);
        // Three unanimous rounds pass the item's T_3 at K=32: 3*e'(32)=1131>=585.
        for (unsigned round = 0; round < 3; ++round) {
            d.await();
            d.answer_diff(holder);
        }
    }
    const ItemObservation &item() const { return require_item(idx); }
    const ItemObservation &require_item(ShortId id) const {
        stats_ = s.host.stats(s.node);
        const auto *found = find_item(stats_, id);
        if (!found) throw std::runtime_error("no item");
        return *found;
    }
    /** MATCH rounds on W={c}, each with no freeze while the veto holds. */
    void vetoed_match_rounds(unsigned rounds) {
        for (unsigned round = 0; round < rounds; ++round) {
            d.await();
            d.answer_match({idc});
            BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
        }
    }
    void final_match_round_freezes() {
        d.await();
        d.answer_match({idc});
        BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
    }
private:
    mutable Stats stats_;
};
namespace sc = o::scenario;
constexpr std::uint32_t K8 = 8;
/** Every entry's class, W membership, parents, votes and run, for a failure message. */
std::string describe(const sc::Scenario &model) {
    std::ostringstream out;
    for (const auto &entry : model.entries()) {
        out << "\n  " << entry.body.id % 100000 << " class " << static_cast<int>(entry.cls) << (model.result().working.contains(entry.body.key) ? " W" : " -")
            << (entry.item.stored_in ? " stored-in " : " stored-out ") << entry.item.count_in << ":" << entry.item.count_out << " run " << static_cast<int>(entry.item.run_side) << "/" << entry.item.run_length
            << " final " << static_cast<int>(entry.item.final_side) << " conflict " << model.result().blocked_by_conflict.contains(entry.body.key) << " dep " << model.result().blocked_by_dependency.contains(entry.body.key);
        for (const auto &other : model.entries()) {
            if (o::spends(entry.body, other.body)) out << " parent " << other.body.id % 100000;
            if (&other != &entry && o::directly_conflict(entry.body, other.body)) out << " rival " << other.body.id % 100000;
        }
    }
    return out.str();
}
/** One epoch of a scenario against one node: every round, every body and item are compared with
 * the model of the votes. The host audit also checks each call's W against §8.5's brute force. */
void run_against_node(std::uint64_t seed, const sc::Graph &graph, std::uint32_t rounds,
                      const std::function<std::map<std::uint64_t, std::uint32_t>(const std::vector<o::Body> &, const sc::Scenario &, std::uint32_t)> &script,
                      sc::Coverage &total) {
    auto tip = default_tip(0);
    const auto bodies = sc::materialize(graph, seed, tip.key.k0, tip.key.k1);
    std::vector<TxHandle> handles;
    for (const auto &body : bodies) {
        std::vector<OutPointKey> inputs;
        for (const auto &input : body.inputs) inputs.push_back({input.txid, input.index});
        handles.push_back(std::make_shared<TestBody>(body.key.txid, body.key.hash, std::move(inputs)));
    }
    tip.surviving = handles;
    HostOptions options;
    options.retain_observations = false;
    options.retain_transcript = false;
    Host host(seed, options);
    auto config = default_config(4096, seed);
    config.sample_size = K8;
    config.contested_min_time = 0; // As the scenario's mark store: it counts rounds alone.
    const auto node = host.add_node(std::move(config), tip);
    // One more peer than K, so n<D and §8.2's coin isn't drawn: these votes are then a pure function.
    for (std::uint32_t i = 0; i <= K8; ++i) host.connect_wire(node, silent_peer(), long_first_round());
    Driver d(host, node);
    sc::Scenario model(K8, item_law(K8), bodies);
    bool pair_seen = false;
    const auto compare = [&] {
        const auto stats = host.stats(node);
        for (const auto &entry : model.entries()) {
            TxKey key{entry.body.key.txid, entry.body.key.hash};
            const auto *body = find_body(stats, key);
            BOOST_REQUIRE(body != nullptr);
            const auto wanted = entry.cls == sc::Class::open ? BodyClass::open : entry.cls == sc::Class::active ? BodyClass::active : BodyClass::retired;
            BOOST_CHECK(body->body_class == wanted);
            if (entry.cls != sc::Class::active) continue;
            BOOST_CHECK_EQUAL(body->effective_in, model.result().working.contains(entry.body.key));
            // §10: why a body, stored IN or OUT, is blocked.
            BOOST_CHECK_EQUAL(body->blocked_by_conflict, model.result().blocked_by_conflict.contains(entry.body.key));
            BOOST_CHECK_EQUAL(body->blocked_by_dependency, model.result().blocked_by_dependency.contains(entry.body.key));
            BOOST_TEST_CONTEXT("item " << entry.body.id % 100000 << " of: " << describe(model)) {
                check_item(stats, entry.body.id, entry.item);
            }
        }
        pair_seen = pair_seen || model.double_final_pairs() != 0;
        BOOST_CHECK_EQUAL(anomalies_of(host, node, Anomaly::conflict_double_final_in), pair_seen ? 1U : 0U);
        BOOST_CHECK(!stats.idle);
    };
    BOOST_TEST_CONTEXT("seed " << seed) {
        compare();
        for (std::uint32_t round = 0; round < rounds; ++round) {
            BOOST_TEST_CONTEXT("round " << round) {
                d.await();
                const auto support = script(bodies, model, round);
                const auto polls = d.polls();
                BOOST_REQUIRE_EQUAL(polls.size(), K8);
                for (std::uint32_t slot = 0; slot < K8; ++slot) {
                    IdSet asserted;
                    for (const auto &[id, count] : support) {
                        if (slot < count) asserted.insert(id);
                    }
                    auto claim = claim_of(asserted, asserted);
                    claim.root = other_root(polls[slot].poll.root);
                    d.send(polls[slot], diff_reply(polls[slot], claim));
                }
                if (!model.round(support)) break;
                compare();
            }
        }
    }
    BOOST_CHECK_EQUAL(frozen_count(host, node), 0U); // No MATCH was ever sent.
    BOOST_CHECK(host.ledger(node).reports.empty());
    total.add(model.coverage());
}
std::map<std::uint64_t, std::uint32_t> everyone(const std::vector<o::Body> &bodies) {
    std::map<std::uint64_t, std::uint32_t> support;
    for (const auto &body : bodies) support[body.id] = K8;
    return support;
}
/** Every graph with every per-body vote target: round 0 discloses all, then the targets run. */
sc::Coverage exhaustive_small_graphs(std::uint64_t first_seed, bool dependencies, std::span<const sc::Target> targets) {
    sc::Coverage total;
    std::uint64_t seed = first_seed;
    for (const auto &graph : sc::small_graphs(3, dependencies)) {
        for (const auto t1 : targets) {
            for (const auto t2 : targets) {
                for (const auto t3 : targets) {
                    const std::array<sc::Target, 3> chosen{t1, t2, t3};
                    run_against_node(++seed, graph, sc::TARGET_ROUNDS + 1,
                                     [&](const std::vector<o::Body> &bodies, const sc::Scenario &model, std::uint32_t round) {
                                         if (round == 0) return model.settled(everyone(bodies));
                                         std::map<std::uint64_t, std::uint32_t> support;
                                         support[bodies[0].id] = K8;
                                         for (std::size_t i = 0; i < 3; ++i) support[bodies[i + 1].id] = sc::support_for(chosen[i], round - 1);
                                         return model.settled(std::move(support));
                                     },
                                     total);
                }
            }
        }
    }
    return total;
}
sc::Coverage random_graphs(std::uint64_t seed, std::uint32_t graphs, std::uint32_t min_bodies, std::uint32_t max_bodies, std::uint32_t parent_ppm, std::uint32_t conflict_ppm, std::uint32_t rounds) {
    sc::Coverage total;
    o::SplitMix64 rng{seed};
    for (std::uint32_t i = 0; i < graphs; ++i) {
        const auto n = min_bodies + static_cast<std::uint32_t>(rng.bounded(max_bodies - min_bodies + 1));
        const auto graph = sc::random_graph(rng, n, parent_ppm, conflict_ppm);
        std::vector<sc::Target> mode(n + 1);
        for (auto &value : mode) value = sc::ALL_TARGETS[rng.bounded(sc::ALL_TARGETS.size())];
        run_against_node(seed + i, graph, rounds,
                         [&](const std::vector<o::Body> &bodies, const sc::Scenario &model, std::uint32_t round) {
                             if (round == 0) return model.settled(everyone(bodies));
                             return model.settled(sc::random_support(rng, bodies, mode, K8));
                         },
                         total);
    }
    return total;
}
BodyRule holds_forever(const TxHandle &) { return failing(BodyStatus::not_found, BodyBinding::unbound, 600000000); }
/** Fails after FINAL-in is reached in round 4, about 3 ms after the fetch. */
std::function<BodyRule(const TxHandle &)> fails_after_final(BodyStatus status, BodyBinding binding, Time delay = 3500) {
    return [=](const TxHandle &) { return failing(status, binding, delay); };
}
std::function<BodyRule(const TxHandle &)> fails_at_once(BodyStatus status, BodyBinding binding) {
    return [=](const TxHandle &) { return failing(status, binding); };
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: closure checking only direct parents leaves a grandchild in W. Not restoring it when
// the parent returns strands the chain until the tip. Both fail the sets below.
BOOST_AUTO_TEST_CASE(T27_dependency_closure_on_chains, SNOWSTORM_SIM) {
    const auto anchor = make_body(27001), p = make_body(27002);
    const auto c1 = make_child(27003, {p}), c2 = make_child(27004, {c1});
    // c3 has both as parents. It spends c1's output 1, because c2 spends output 0 and a shared
    // output would be a direct conflict (§3.1), not a dependency.
    std::vector<OutPointKey> c3_inputs{{c1->txid(), 1}, {c2->txid(), 0}};
    std::sort(c3_inputs.begin(), c3_inputs.end());
    const auto c3 = make_spender(27005, std::move(c3_inputs));
    Scripted s(27001, 32, 512, {anchor, p, c1, c2, c3}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto ida = s.host.id_of(s.node, anchor), idp = s.host.id_of(s.node, p);
    const auto id1 = s.host.id_of(s.node, c1), id2 = s.host.id_of(s.node, c2), id3 = s.host.id_of(s.node, c3);
    const IdSet all{ida, idp, id1, id2, id3}, without_p{ida, id1, id2, id3};

    d.await();
    BOOST_CHECK_EQUAL(d.polls()[0].poll.set_size, 5U);
    assert_set(d, all, 21);
    // Two rounds of 21 NO on p only: 1-1 keeps IN, then 1-2 moves it OUT. Too few for a run to qualify.
    d.await();
    assert_set(d, without_p, 21);
    BOOST_CHECK(body_of(s.host.stats(s.node), p).effective_in);
    d.await();
    assert_set(d, without_p, 21);
    auto after = s.host.stats(s.node);
    BOOST_CHECK(!body_of(after, p).effective_in);
    for (const auto &child : {c1, c2, c3}) {
        const auto &observed = body_of(after, child);
        BOOST_CHECK(observed.body_class == BodyClass::active);
        BOOST_CHECK(!observed.effective_in);
        BOOST_CHECK(observed.blocked_by_dependency);
        BOOST_CHECK(!observed.blocked_by_conflict);
        // Stored IN is unchanged, the counters stand, and no FINAL-out is fabricated.
        const auto *item = find_item(after, s.host.id_of(s.node, child));
        BOOST_REQUIRE(item != nullptr);
        BOOST_CHECK(item->preference == Preference::in);
        BOOST_CHECK_EQUAL(item->count_in, 3U);
        BOOST_CHECK_EQUAL(item->count_out, 1U); // §8.2: the third IN raises the smaller counter.
        BOOST_CHECK(item->finality == Finality::none);
        BOOST_CHECK_EQUAL(item->run_length, 0U);
    }
    BOOST_CHECK((std::set<ShortId>(after.exclusions.begin(), after.exclusions.end()) == IdSet{idp, id1, id2, id3}));
    BOOST_CHECK(body_of(after, anchor).effective_in);

    // Two majorities for p: 2-2 keeps OUT, then 3-2 moves IN and restores the closure.
    d.await();
    assert_set(d, all, 21);
    BOOST_CHECK(!body_of(s.host.stats(s.node), c3).effective_in);
    const auto changes = s.host.stats(s.node).counters.root_changes;
    d.await();
    assert_set(d, all, 21);
    after = s.host.stats(s.node);
    for (const auto &member : {anchor, p, c1, c2, c3}) {
        BOOST_CHECK(body_of(after, member).effective_in);
        BOOST_CHECK(!body_of(after, member).blocked_by_dependency);
    }
    BOOST_CHECK(after.exclusions.empty());
    BOOST_CHECK_EQUAL(after.counters.root_changes, changes + 1);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U);
    d.await();
    BOOST_CHECK(d.polls()[0].poll.root == oracle_root({key_of(anchor), key_of(p), key_of(c1), key_of(c2), key_of(c3)}));
}

// Mutation: ordering by incarnation, by count_in alone, or letting a higher margin beat FINAL-in
// picks the wrong member in one arm. Ignoring a stored-OUT candidate fails the first arm for the
// key order in which it has the lower TxKey.
BOOST_AUTO_TEST_CASE(T27_effective_conflict_resolution_and_tiebreaks) {
    // Both key orders: the lower TxKey is preferred at a tie, even when the cut stored it OUT.
    bool saw_lower = false, saw_higher = false;
    for (std::uint64_t seed = 27100; seed < 27200 && !(saw_lower && saw_higher); ++seed) {
        const auto c = make_body(seed), a = make_body(seed + 1000), b = make_conflict(seed + 2000, a);
        const bool first_lower = key_of(a) < key_of(b);
        if (first_lower ? saw_lower : saw_higher) continue;
        (first_lower ? saw_lower : saw_higher) = true;
        Scripted s(seed, 32, 512, {c, a, b}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
        const auto &winner = first_lower ? a : b, &loser = first_lower ? b : a;
        // §5.4: the first in arrival order is selected, and the other is active and stored OUT.
        const auto opening = s.host.stats(s.node);
        BOOST_CHECK(body_of(opening, a).body_class == BodyClass::active);
        BOOST_CHECK(body_of(opening, b).body_class == BodyClass::active);
        BOOST_CHECK(find_item(opening, ida)->preference == Preference::in);
        BOOST_CHECK(find_item(opening, idb)->preference == Preference::out);
        BOOST_CHECK(body_of(opening, winner).effective_in);
        BOOST_CHECK(!body_of(opening, loser).effective_in);
        // Unanimous for both: y>K/2 counts IN in a conflict set, so the margins stay equal.
        d.await();
        assert_set(d, {idc, ida, idb});
        auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, 1U);
        BOOST_CHECK_EQUAL(find_item(after, idb)->count_in, 1U);
        BOOST_CHECK(find_item(after, idb)->preference == Preference::in);
        BOOST_CHECK(body_of(after, winner).effective_in);
        BOOST_CHECK(!body_of(after, loser).effective_in);
        BOOST_CHECK(body_of(after, loser).blocked_by_conflict);
        BOOST_CHECK(!body_of(after, winner).blocked_by_conflict);
        BOOST_CHECK(holds(after.exclusions, s.host.id_of(s.node, loser)));
        BOOST_CHECK_EQUAL(find_item(after, s.host.id_of(s.node, loser))->run_length, 0U);
    }
    BOOST_CHECK(saw_lower && saw_higher);

    { // A larger margin beats a lower key. Exactly K/2 on each side of the lower key's item counts nothing.
        std::uint64_t seed = 27300;
        while (!(key_of(make_body(seed + 1)) < key_of(make_conflict(seed + 2, make_body(seed + 1))))) seed += 10;
        const auto c = make_body(seed), a = make_body(seed + 1), b = make_conflict(seed + 2, a);
        Scripted s(seed, 32, 512, {c, a, b}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
        d.await();
        const auto polls = d.polls();
        for (std::size_t i = 0; i < polls.size(); ++i) {
            const auto claim_set = i < 16 ? IdSet{idc, ida, idb} : IdSet{idc, idb};
            auto claim = claim_of(claim_set, claim_set);
            claim.root = other_root(polls[i].poll.root);
            d.send(polls[i], diff_reply(polls[i], claim));
        }
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, 0U);
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_out, 0U);
        BOOST_CHECK_EQUAL(find_item(after, idb)->count_in, 1U);
        BOOST_CHECK(find_item(after, ida)->preference == Preference::in);
        BOOST_CHECK(body_of(after, b).effective_in);
        BOOST_CHECK(body_of(after, a).blocked_by_conflict);
    }
    { // FINAL-in comes first, whatever the margins, and a blocked item gains no IN run.
        std::uint64_t seed = 27400;
        while (!(key_of(make_body(seed + 1)) < key_of(make_conflict(seed + 2, make_body(seed + 1))))) seed += 10;
        const auto c = make_body(seed), a = make_body(seed + 1), b = make_conflict(seed + 2, a);
        Scripted s(seed, 32, 512, {c, a, b}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b);
        for (unsigned round = 0; round < 3; ++round) {
            d.await();
            assert_set(d, {idc, ida, idb});
        }
        auto after = s.host.stats(s.node);
        BOOST_REQUIRE(find_item(after, ida)->finality == Finality::final_in);
        BOOST_CHECK(body_of(after, b).blocked_by_conflict);
        const auto in_a = find_item(after, ida)->count_in, out_a = find_item(after, ida)->count_out;
        for (unsigned round = 0; round < 5; ++round) {
            d.await();
            assert_set(d, {idc, idb});
            after = s.host.stats(s.node);
            BOOST_CHECK(body_of(after, a).effective_in);
            BOOST_CHECK(body_of(after, b).blocked_by_conflict);
            BOOST_CHECK_EQUAL(find_item(after, idb)->run_length, 0U);
            BOOST_CHECK(find_item(after, idb)->finality == Finality::none);
        }
        // FINAL is immutable, and b's larger margin dethroned nothing.
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_in, in_a);
        BOOST_CHECK_EQUAL(find_item(after, ida)->count_out, out_a);
        BOOST_CHECK_GT(find_item(after, idb)->count_in, in_a);
    }
    { // A frozen winner cannot be replaced within a tip.
        std::uint64_t seed = 27500;
        while (!(key_of(make_body(seed)) < key_of(make_conflict(seed + 1, make_body(seed))))) seed += 10;
        const auto a = make_body(seed), b = make_conflict(seed + 1, a), next = make_body(seed + 2);
        Scripted s(seed, 32, 512, {a, b}, sample_32, long_first_round());
        Driver d(s.host, s.node);
        const auto ida = s.host.id_of(s.node, a), idb = s.host.id_of(s.node, b), idn = s.host.id_of(s.node, next);
        s.host.admit(s.node, next);
        for (unsigned round = 0; round < 3; ++round) {
            d.await();
            d.answer_match({ida});
        }
        BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
        auto after = s.host.stats(s.node);
        BOOST_CHECK(body_of(after, b).body_class == BodyClass::open); // It conflicts with O: no active-OUT form.
        BOOST_CHECK(body_of(after, next).body_class == BodyClass::active);
        d.await();
        assert_set(d, {idn, idb});
        after = s.host.stats(s.node);
        BOOST_CHECK(body_of(after, b).body_class == BodyClass::active);
        for (unsigned round = 0; round < 2; ++round) {
            d.await();
            assert_set(d, {idn, idb});
            after = s.host.stats(s.node);
            BOOST_CHECK(!body_of(after, b).effective_in);
        }
        BOOST_CHECK(find_item(after, idb)->preference == Preference::in);
        BOOST_CHECK(body_of(after, b).blocked_by_conflict);
        BOOST_CHECK(body_of(after, next).effective_in);
    }
}

// Mutation: keeping the lower key of two FINAL-in bodies fails W. Emitting at every recomputation
// fails the single anomaly. Letting traversal order pick a winner fails the same assertions.
BOOST_AUTO_TEST_CASE(T27_double_final_in_anomaly_keeps_neither_and_emits_once) {
    // §8.5 keeps one candidate of a set and blocks the rest, so tallies alone can't make two FINAL-in
    // members. It takes a conflict the node learns late: x reaches FINAL-in while Pending, with no
    // body to conflict with, against a body that reached FINAL-in on its own. The host holds x's body.
    const auto c = make_body(27600), a = make_body(27601), x = make_conflict(27602, a);
    Scripted s(27600, 32, 512, {c, a}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), ida = s.host.id_of(s.node, a), idx = s.host.id_of(s.node, x);
    BodyRule rule;
    rule.status = BodyStatus::held;
    rule.body = x;
    rule.result_delay = 60000000;
    rule_all(s.host, s.node, s.peers, idx, rule);
    const auto all = claim_of({idc, ida, idx}, {idc, ida, idx});
    // Round 1 discloses x. Three more unanimous rounds put x past T_3, and a is past it a round sooner.
    for (unsigned round = 0; round < 4; ++round) {
        d.await();
        d.answer_diff(all);
    }
    auto after = s.host.stats(s.node);
    BOOST_REQUIRE(find_item(after, ida)->finality == Finality::final_in);
    BOOST_REQUIRE(find_item(after, idx)->finality == Finality::final_in);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 0U);
    // The outcome comes due while the node keeps polling, and the association makes both FINAL-in live.
    BOOST_REQUIRE(s.host.run_until(
        [&](const Host &h) { return find_body(h.stats(s.node), key_of(x)) != nullptr; }, s.host.now() + 70000000));
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    BOOST_CHECK(!body_of(after, a).effective_in);
    BOOST_CHECK(!body_of(after, x).effective_in);
    BOOST_CHECK(body_of(after, c).effective_in);
    BOOST_CHECK(holds(after.exclusions, ida));
    BOOST_CHECK(holds(after.exclusions, idx));
    // Never again, and the batch holds neither.
    for (unsigned round = 0; round < 8 && frozen_count(s.host, s.node) == 0; ++round) {
        d.await();
        d.answer_match({idc});
        BOOST_CHECK_EQUAL(anomalies_of(s.host, s.node, Anomaly::conflict_double_final_in), 1U);
    }
    BOOST_REQUIRE_EQUAL(frozen_count(s.host, s.node), 1U);
    const auto &batch = s.host.ledger(s.node).frozen.front().batch;
    BOOST_REQUIRE_EQUAL(batch.size(), 1U);
    BOOST_CHECK(batch.front().key == key_of(c));
}

// Mutation: fabricating FINAL-out on a blocked child fails its finality. Letting it keep a run
// while blocked fails its run. Clearing its counters fails count_in.
BOOST_AUTO_TEST_CASE(T27_run_clearing_and_no_fabricated_final_out) {
    const auto c = make_body(27700), p = make_body(27701), child = make_child(27702, {p});
    Scripted s(27700, 32, 512, {c, p, child}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idp = s.host.id_of(s.node, p), idh = s.host.id_of(s.node, child);
    const auto law = item_law(K32);
    // The item gate of K=32: an item run needs at least this much YES.
    const std::uint32_t gate = ov::thresholds(K32, threshold(K32)).gate;
    d.await();
    assert_set(d, {idc, idp, idh}, gate);
    BOOST_CHECK_EQUAL(find_item(s.host.stats(s.node), idh)->run_length, 1U);
    d.await();
    assert_set(d, {idc, idh}, gate);
    BOOST_CHECK_EQUAL(find_item(s.host.stats(s.node), idh)->run_length, 2U);
    d.await();
    assert_set(d, {idc, idh}, gate);
    auto after = s.host.stats(s.node);
    // p went OUT in this round, which blocks the child. Its IN run clears, and counters stay.
    BOOST_CHECK(!body_of(after, p).effective_in);
    BOOST_CHECK(body_of(after, child).blocked_by_dependency);
    const auto *item = find_item(after, idh);
    BOOST_CHECK_EQUAL(item->run_length, 0U);
    BOOST_CHECK_EQUAL(item->run_score, 0U);
    BOOST_CHECK_EQUAL(item->count_in, 3U);
    BOOST_CHECK_EQUAL(item->count_out, 1U); // §8.2: the third IN raises the smaller counter.
    BOOST_CHECK(item->preference == Preference::in);
    BOOST_CHECK(item->finality == Finality::none);
    // Unanimous support cannot give a blocked item an IN run, and no tally turns it FINAL-out.
    ov::ItemState parent;
    parent.stored_in = true;
    parent.round(K32, gate, 0, law);
    parent.round(K32, 0, gate, law);
    parent.round(K32, 0, gate, law);
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        assert_set(d, {idc, idh});
        parent.round(K32, 0, K32, law);
        after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(find_item(after, idh)->run_length, 0U);
        BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
    }
    // p reaches a real FINAL-out through its own NO votes: retired, and the child stays blocked.
    BOOST_REQUIRE(parent.final_side == ov::Side::out);
    BOOST_CHECK(body_of(after, p).body_class == BodyClass::retired);
    BOOST_CHECK(!holds(after.advertised_ids, idp));
    BOOST_CHECK(body_of(after, child).blocked_by_dependency);
    BOOST_CHECK(find_item(after, idh)->finality == Finality::none);
    BOOST_CHECK(body_of(after, c).effective_in);
    BOOST_CHECK(s.host.ledger(s.node).anomalies.empty());
}

// v5.12 §7.1 row 2: a body under a probation-marked FINAL-in Pending item's ID, with another hash, sits in U (§7.4 step 2). A
// disclosure then joins it to the live item: active, sharing FINAL-in, with the record and its veto kept and nothing reset.
// Mutation: a fresh item resets the counters and finality. Ending the record, or dropping its veto, fails the record and the freeze
// checks. Fetching on the disclosure fails the count.
BOOST_AUTO_TEST_CASE(T27_row_2_joins_a_live_pending_item) {
    const auto refuse_with_hash = [](const TxHandle &x) {
        auto rule = failing(BodyStatus::refused, BodyBinding::matched, 3500);
        rule.refusal = RefusalReason::policy; // A FINAL-in record waits, with the hash known and no backoff.
        rule.body_tx_hash = x->tx_hash();
        rule.deliver_admission = false;
        return rule;
    };
    const auto [x, twin] = snowstorm::v2::test::recovery::collision_bodies();
    FinalInPending f(27900, x, snowstorm::v2::test::recovery::COLLISION_KEY, refuse_with_hash, fails_at_once(BodyStatus::not_found, BodyBinding::unbound));
    BOOST_REQUIRE(f.item().finality == Finality::final_in);
    // The first donor's refusal gave the hash and the wait. Its retry now finds nothing, which marks probation (§7.3).
    const auto waiting_now = [&] {
        const auto st = f.s.host.stats(f.s.node);
        const auto *r = find_record(st, f.idx);
        return r != nullptr && r->state == RecordState::final_in_waiting;
    };
    for (unsigned step = 0; step < 1000 && !waiting_now(); ++step) f.s.host.run_for(1000);
    BOOST_REQUIRE(waiting_now());
    f.s.host.body_rule(f.s.node, f.first_donor, f.idx, failing(BodyStatus::not_found, BodyBinding::unbound));
    for (unsigned round = 0; round < 12 && !holds(f.s.host.stats(f.s.node).probation, f.idx); ++round) f.vetoed_match_rounds(1);
    auto before = f.s.host.stats(f.s.node);
    BOOST_REQUIRE(holds(before.probation, f.idx));
    const auto *waiting = find_record(before, f.idx);
    BOOST_REQUIRE(waiting != nullptr);
    BOOST_REQUIRE(waiting->state == RecordState::final_in_waiting);
    BOOST_REQUIRE(waiting->expected_tx_hash == f.x->tx_hash());
    BOOST_REQUIRE_EQUAL(f.s.host.id_of(f.s.node, twin), f.idx);
    f.s.host.admit(f.s.node, twin);
    before = f.s.host.stats(f.s.node);
    BOOST_REQUIRE(body_of(before, twin).body_class == BodyClass::open);
    const auto item = *find_item(before, f.idx);
    const auto record = *find_record(before, f.idx);
    const auto fetched = fetches_of(f.s.host, f.s.node, f.idx);
    // One donor's disclosure, as an inbound poll, so no vote lands with it.
    oracle_wire::Poll poll;
    poll.header = {before.tip_context, before.epoch, before.prefix_root, 27900001};
    poll.nonce.fill(0x27);
    poll.root = before.working_root;
    poll.root[0] ^= 0xff; // Any other root, so the poll peels.
    const std::set<std::uint64_t> ids{f.idc, f.idx};
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = 16;
    poll.cells = snowstorm_oracle::encode(ids, 0, poll.n);
    f.s.host.inject(f.s.node, f.s.peers.back(), oracle_wire::encode(oracle_wire::Message{poll}));
    const auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(body_of(after, twin).body_class == BodyClass::active);
    const auto *joined = find_item(after, f.idx);
    BOOST_REQUIRE(joined != nullptr);
    BOOST_CHECK(joined->finality == Finality::final_in);
    BOOST_CHECK_EQUAL(joined->count_in, item.count_in);
    BOOST_CHECK_EQUAL(joined->count_out, item.count_out);
    BOOST_CHECK_EQUAL(joined->run_length, item.run_length);
    BOOST_CHECK(joined->preference == item.preference);
    const auto *kept = find_record(after, f.idx);
    BOOST_REQUIRE(kept != nullptr);
    BOOST_CHECK(kept->state == record.state);
    BOOST_CHECK(kept->expected_tx_hash == record.expected_tx_hash);
    BOOST_CHECK_EQUAL(fetches_of(f.s.host, f.s.node, f.idx), fetched);
    // The veto stands: rounds that match the whole root freeze nothing.
    for (unsigned round = 0; round < 3; ++round) {
        f.d.await();
        const auto now = f.s.host.stats(f.s.node);
        f.d.answer_match(IdSet(now.advertised_ids.begin(), now.advertised_ids.end()));
        BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U);
    }
}

// v5.13 §7.5: after row 2 joins a twin to the FINAL-in Pending item, a retry that fails puts the record back in final_in_waiting
// with its veto, since an active body under the ID neither ends the record nor exempts it from waiting. Once the twin is active,
// x is in `Ref` and no peer can name it, so the retry's donor is registered under row 7 before the join. The retry limit is
// raised so the failure cannot be the last retry. Mutation: ending the record on the failure because a body is active fails
// the record checks, and a dropped veto fails the freeze count.
BOOST_AUTO_TEST_CASE(T27_after_a_row_2_join_a_failed_retry_waits_with_its_veto) {
    const auto refuse_with_hash = [](const TxHandle &x) {
        auto rule = failing(BodyStatus::refused, BodyBinding::matched, 3500);
        rule.refusal = RefusalReason::policy;
        rule.body_tx_hash = x->tx_hash();
        rule.deliver_admission = false;
        return rule;
    };
    const auto [x, twin] = snowstorm::v2::test::recovery::collision_bodies();
    FinalInPending f(27950, x, snowstorm::v2::test::recovery::COLLISION_KEY, refuse_with_hash, fails_at_once(BodyStatus::not_found, BodyBinding::unbound),
                     [](Config &config) { config.max_final_in_retries = 1000; });
    BOOST_REQUIRE(f.item().finality == Finality::final_in);
    const auto state_is = [&](RecordState state) {
        const auto st = f.s.host.stats(f.s.node);
        const auto *r = find_record(st, f.idx);
        return r != nullptr && r->state == state;
    };
    for (unsigned step = 0; step < 1000 && !state_is(RecordState::final_in_waiting); ++step) f.s.host.run_for(1000);
    BOOST_REQUIRE(state_is(RecordState::final_in_waiting));
    f.s.host.body_rule(f.s.node, f.first_donor, f.idx, failing(BodyStatus::not_found, BodyBinding::unbound));
    for (unsigned round = 0; round < 12 && !holds(f.s.host.stats(f.s.node).probation, f.idx); ++round) f.vetoed_match_rounds(1);
    BOOST_REQUIRE(holds(f.s.host.stats(f.s.node).probation, f.idx));
    for (unsigned step = 0; step < 1000 && !state_is(RecordState::final_in_waiting); ++step) f.s.host.run_for(1000);
    BOOST_REQUIRE(state_is(RecordState::final_in_waiting));
    BOOST_REQUIRE_EQUAL(f.s.host.id_of(f.s.node, twin), f.idx);
    auto st = f.s.host.stats(f.s.node);
    const auto donors = find_record(st, f.idx)->donors;
    std::vector<PeerId> fresh;
    for (const auto peer : f.s.peers) {
        if (peer != f.first_donor && std::find(donors.begin(), donors.end(), peer) == donors.end()) fresh.push_back(peer);
    }
    BOOST_REQUIRE_GE(fresh.size(), 2U);
    const auto disclose = [&](PeerId peer, std::uint64_t poll_id, std::uint8_t nonce) {
        const auto now = f.s.host.stats(f.s.node);
        oracle_wire::Poll poll;
        poll.header = {now.tip_context, now.epoch, now.prefix_root, poll_id};
        poll.nonce.fill(nonce);
        poll.root = now.working_root;
        poll.root[0] ^= 0xff;
        const std::set<std::uint64_t> ids{f.idc, f.idx};
        poll.set_size = ids.size();
        poll.mode = 0;
        poll.n = 16;
        poll.cells = snowstorm_oracle::encode(ids, 0, poll.n);
        f.s.host.inject(f.s.node, peer, oracle_wire::encode(oracle_wire::Message{poll}));
    };
    const auto fetched = fetches_of(f.s.host, f.s.node, f.idx);
    // In probation with no open body, row 7 registers the first fresh peer. Its fetch, now or at the round end, fails after the join.
    f.s.host.body_rule(f.s.node, fresh[0], f.idx, failing(BodyStatus::not_found, BodyBinding::unbound, 3500));
    disclose(fresh[0], 27950001, 0x75);
    st = f.s.host.stats(f.s.node);
    const auto *registered = find_record(st, f.idx);
    BOOST_REQUIRE(registered != nullptr);
    BOOST_REQUIRE(std::find(registered->donors.begin(), registered->donors.end(), fresh[0]) != registered->donors.end() ||
                  fetches_of(f.s.host, f.s.node, f.idx) > fetched);
    // The twin arrives and the second fresh peer discloses: row 2 joins the twin to the FINAL-in item.
    f.s.host.admit(f.s.node, twin);
    disclose(fresh[1], 27950002, 0x76);
    st = f.s.host.stats(f.s.node);
    BOOST_REQUIRE(body_of(st, twin).body_class == BodyClass::active);
    BOOST_REQUIRE(find_record(st, f.idx) != nullptr);
    BOOST_REQUIRE(find_item(st, f.idx)->finality == Finality::final_in);
    // The retry to the registered donor runs and fails.
    for (unsigned round = 0; round < 12 && fetches_of(f.s.host, f.s.node, f.idx) == fetched; ++round) f.vetoed_match_rounds(1);
    BOOST_REQUIRE_GT(fetches_of(f.s.host, f.s.node, f.idx), fetched);
    BOOST_REQUIRE(f.s.host.run_until([&](const Host &) { return state_is(RecordState::final_in_waiting); }, f.s.host.now() + 1000000));
    BOOST_CHECK(f.item().finality == Finality::final_in);
    BOOST_CHECK(body_of(f.s.host.stats(f.s.node), twin).body_class == BodyClass::active);
    for (unsigned round = 0; round < 3; ++round) {
        f.d.await();
        const auto now = f.s.host.stats(f.s.node);
        f.d.answer_match(IdSet(now.advertised_ids.begin(), now.advertised_ids.end()));
        BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U);
    }
    BOOST_CHECK(state_is(RecordState::final_in_waiting) || state_is(RecordState::in_flight));
}

// Mutation: ending the record on any no-alternate failure drops the veto. Marking a disconnect as
// a fault adds a report or a probation mark. Each entry path checks one of these.
BOOST_AUTO_TEST_CASE(T27_each_entry_to_final_in_waiting) {
    const auto assert_waiting = [](const FinalInPending &f) {
        const auto after = f.s.host.stats(f.s.node);
        const auto *record = find_record(after, f.idx);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state == RecordState::final_in_waiting);
        BOOST_CHECK(!record->fetch_id.has_value());
        BOOST_CHECK(find_item(after, f.idx)->finality == Finality::final_in);
    };
    const auto settle = [](FinalInPending &f, Misbehavior reason, std::size_t reports) {
        BOOST_REQUIRE(f.s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(f.s.node);
                const auto *r = find_record(r_stats, f.idx);
                return r != nullptr && r->state == RecordState::final_in_waiting;
            },
            f.s.host.now() + 16000000));
        const auto &ledger = f.s.host.ledger(f.s.node);
        const auto count = std::count_if(ledger.reports.begin(), ledger.reports.end(), [&](const PeerMisbehaved &m) { return m.reason == reason; });
        BOOST_CHECK_EQUAL(static_cast<std::size_t>(count), reports);
    };
    { // not_found from all eight donors: the first after FINAL-in, the alternates at once.
        FinalInPending f(27800, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound));
        BOOST_REQUIRE(f.item().finality == Finality::final_in);
        settle(f, Misbehavior::body_not_found, 8);
        assert_waiting(f);
        BOOST_CHECK(holds(f.s.host.stats(f.s.node).probation, f.idx));
    }
    { // invalid/unbound from all eight.
        FinalInPending f(27810, fails_after_final(BodyStatus::invalid, BodyBinding::unbound), fails_at_once(BodyStatus::invalid, BodyBinding::unbound));
        settle(f, Misbehavior::wrong_body_binding, 8);
        assert_waiting(f);
    }
    { // Disconnects: no unavailable mark, no probation and no donor charge.
        FinalInPending f(27820, holds_forever, holds_forever);
        BOOST_REQUIRE(f.item().finality == Finality::final_in);
        for (unsigned guard = 0; guard < 16; ++guard) {
            const auto record_stats = f.s.host.stats(f.s.node);
            const auto *record = find_record(record_stats, f.idx);
            if (record == nullptr || record->state == RecordState::final_in_waiting) break;
            const auto stats = f.s.host.stats(f.s.node);
            const auto token = find_record(stats, f.idx)->fetch_id;
            BOOST_REQUIRE(token.has_value());
            const auto &fetches = f.s.host.ledger(f.s.node).fetches;
            const auto fetch = std::find_if(fetches.begin(), fetches.end(), [&](const FetchBody &value) { return value.fetch_id == *token; });
            BOOST_REQUIRE(fetch != fetches.end());
            f.s.host.disconnect_peer(f.s.node, fetch->peer);
        }
        assert_waiting(f);
        const auto after = f.s.host.stats(f.s.node);
        BOOST_CHECK(!holds(after.probation, f.idx));
        BOOST_CHECK(f.s.host.ledger(f.s.node).reports.empty());
    }
    // Any refusal, for each reason, is immediate, whatever donors remain, and nonpunitive.
    for (const auto reason : {RefusalReason::policy, RefusalReason::resource, RefusalReason::context}) {
        const auto refuse = [reason](const TxHandle &x) {
            BodyRule rule;
            rule.status = BodyStatus::refused;
            rule.binding = BodyBinding::matched;
            rule.body_tx_hash = x->tx_hash();
            rule.refusal = reason;
            rule.result_delay = 3500;
            return rule;
        };
        FinalInPending f(27830 + static_cast<std::uint64_t>(reason), refuse, holds_forever);
        BOOST_REQUIRE(f.s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(f.s.node);
                const auto *r = find_record(r_stats, f.idx);
                return r != nullptr && r->state == RecordState::final_in_waiting;
            },
            f.s.host.now() + 1000000));
        BOOST_CHECK_EQUAL(fetches_of(f.s.host, f.s.node, f.idx), 1U);
        BOOST_CHECK(f.s.host.ledger(f.s.node).reports.empty());
        // A refusal establishes nothing: a FINAL-in record is not locally rejected.
        BOOST_CHECK(!holds(f.s.host.stats(f.s.node).local_rejected, f.idx));
        BOOST_CHECK(!holds(f.s.host.stats(f.s.node).rejected, f.idx));
    }
}

// Mutation: a veto with no exit stalls a node until the tip. Each arm below exercises one exit,
// and a veto not lifted fails the freeze that follows.
BOOST_AUTO_TEST_CASE(T27_veto_exit_by_actual_admission) {
    FinalInPending f(27900, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound));
    BOOST_REQUIRE(f.s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(f.s.node);
            const auto *r = find_record(r_stats, f.idx);
            return r != nullptr && r->state == RecordState::final_in_waiting;
        },
        f.s.host.now() + 16000000));
    f.vetoed_match_rounds(3);
    BOOST_CHECK_GE(f.s.host.stats(f.s.node).root_run_length, 3U);
    f.s.host.admit(f.s.node, f.x);
    auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(find_record(after, f.idx) == nullptr);
    BOOST_CHECK(body_of(after, f.x).body_class == BodyClass::active);
    BOOST_CHECK(find_item(after, f.idx)->finality == Finality::final_in);
    BOOST_CHECK(body_of(after, f.x).effective_in);
    BOOST_CHECK_EQUAL(after.root_run_length, 0U); // W gained x: a fresh run for the new root.
    BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U);
    for (unsigned round = 0; round < 3; ++round) {
        f.d.await();
        f.d.answer_match({f.idc, f.idx});
    }
    BOOST_REQUIRE_EQUAL(frozen_count(f.s.host, f.s.node), 1U);
    BOOST_CHECK_EQUAL(f.s.host.ledger(f.s.node).frozen.front().batch.size(), 2U);
    BOOST_CHECK(f.s.host.ledger(f.s.node).anomalies.empty());
}

BOOST_AUTO_TEST_CASE(T27_veto_exit_by_consensus_invalid_disposition) {
    const auto invalid = [](const TxHandle &x) {
        BodyRule rule;
        rule.status = BodyStatus::invalid;
        rule.binding = BodyBinding::matched;
        rule.body_tx_hash = x->tx_hash();
        rule.result_delay = 7500; // Arrives during the round after three vetoed MATCH rounds.
        return rule;
    };
    FinalInPending f(27910, invalid, holds_forever);
    f.vetoed_match_rounds(3);
    BOOST_CHECK_GE(f.s.host.stats(f.s.node).root_run_length, 3U);
    f.d.await();
    // The outcome is due within this round, whose slots stay unanswered until the answer below.
    BOOST_REQUIRE(f.s.host.run_until([&](const Host &h) { return find_record(h.stats(f.s.node), f.idx) == nullptr; }, f.s.host.now() + 1000000));
    auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(holds(after.rejected, f.idx));
    BOOST_CHECK_EQUAL(anomalies_of(f.s.host, f.s.node, Anomaly::final_in_consensus_invalid), 1U);
    const auto &reports = f.s.host.ledger(f.s.node).reports;
    BOOST_CHECK_EQUAL(std::count_if(reports.begin(), reports.end(), [](const PeerMisbehaved &m) { return m.reason == Misbehavior::invalid_body; }), 1);
    BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U); // No early freeze outside round end.
    f.d.answer_match({f.idc});
    BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 1U);
}

// §7.5 v5.28, the owner's decision on Q1: an idle cut keeps the waiting record and its item, so the
// veto survives it. It ends at admission, consensus-invalid, a resync showing the body absent,
// retries or final_in_wait_limit, or the tip, which the other T27 cases cover.
// Mutation: a return step that ends waiting records, or discards their item, freezes d below.
BOOST_AUTO_TEST_CASE(T27_an_idle_cut_does_not_end_the_veto, SNOWSTORM_SIM) {
    FinalInPending f(27920, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound),
                     [](Config &config) { config.max_final_in_retries = 100000; });
    BOOST_REQUIRE(f.s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(f.s.node);
            const auto *r = find_record(r_stats, f.idx);
            return r != nullptr && r->state == RecordState::final_in_waiting;
        },
        f.s.host.now() + 16000000));
    const auto d = make_body(27925);
    f.s.host.admit(f.s.node, d);
    const auto cuts = f.s.host.stats(f.s.node).counters.cuts_performed;
    f.s.host.remove(f.s.node, key_of(f.c));
    BOOST_CHECK(f.s.host.stats(f.s.node).idle);
    BOOST_REQUIRE(f.s.host.run_until([&](const Host &h) { return h.stats(f.s.node).counters.cuts_performed == cuts + 1; }, f.s.host.now() + 16000000));
    const auto after = f.s.host.stats(f.s.node);
    // The return step keeps the waiting record, its recovery_epoch and its FINAL-in item.
    const auto *record = find_record(after, f.idx);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_EQUAL(record->recovery_epoch, after.epoch);
    const auto *item = find_item(after, f.idx);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->finality == Finality::final_in);
    BOOST_CHECK(body_of(after, d).effective_in);
    const auto idd = f.s.host.id_of(f.s.node, d);
    // §6.6 keeps a round open across a cut, and its capture holds the old root. A match over d
    // belongs to the next round, which opens when this one reaches its deadline.
    if (after.round.open) f.s.host.advance_to(std::max(after.round.deadline, f.s.host.now()));
    for (unsigned round = 0; round < 3; ++round) {
        f.d.await();
        f.d.answer_match({idd});
        BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U);
    }
    const auto later = f.s.host.stats(f.s.node);
    BOOST_CHECK_GE(later.root_run_length, 3U);
    const auto *still = find_item(later, f.idx);
    BOOST_REQUIRE(still != nullptr);
    BOOST_CHECK(still->finality == Finality::final_in);
}

BOOST_AUTO_TEST_CASE(T27_veto_exit_by_resync_showing_the_body_absent) {
    const auto admitted_unnotified = [](const TxHandle &x) {
        BodyRule rule;
        rule.body = x;
        rule.result_delay = 500;
        rule.deliver_admission = false; // A TxAdmitted lost to the overflow below.
        return rule;
    };
    FinalInPending f(27930, admitted_unnotified, holds_forever);
    auto after = f.s.host.stats(f.s.node);
    BOOST_REQUIRE(find_record(after, f.idx)->state == RecordState::awaiting_admission);
    BOOST_REQUIRE(find_item(after, f.idx)->finality == Finality::final_in);
    f.vetoed_match_rounds(3);
    BOOST_CHECK_GE(f.s.host.stats(f.s.node).root_run_length, 3U);
    f.s.host.remove_unnotified(f.s.node, key_of(f.x));
    f.s.host.overflow_journal(f.s.node);
    f.s.host.resync(f.s.node);
    after = f.s.host.stats(f.s.node);
    BOOST_CHECK(find_record(after, f.idx) == nullptr);
    BOOST_CHECK(find_item(after, f.idx) == nullptr);
    BOOST_CHECK(!after.resync_pending);
    BOOST_CHECK_GE(after.root_run_length, 3U); // W did not change.
    f.d.await();
    f.d.answer_match({f.idc});
    BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 1U);
}

BOOST_AUTO_TEST_CASE(T27_veto_exit_by_tip_reset) {
    FinalInPending f(27940, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound));
    BOOST_REQUIRE(f.s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(f.s.node);
            const auto *r = find_record(r_stats, f.idx);
            return r != nullptr && r->state == RecordState::final_in_waiting;
        },
        f.s.host.now() + 16000000));
    f.vetoed_match_rounds(3);
    f.s.host.change_tip(f.s.node, tip_with({f.c}, 1));
    const auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(after.records.empty());
    BOOST_CHECK(after.probation.empty());
    BOOST_CHECK_EQUAL(after.epoch, 1U);
    BOOST_CHECK(f.s.host.ledger(f.s.node).anomalies.empty());
    const auto idc = f.s.host.id_of(f.s.node, f.c);
    for (unsigned round = 0; round < 3; ++round) {
        f.d.await();
        f.d.answer_match({idc});
    }
    BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 1U);
}

// Mutation: unlimited retries keep the veto, and more than max_final_in_retries FetchBody fails.
BOOST_AUTO_TEST_CASE(T27_veto_exit_by_abandonment_after_the_last_retry) {
    FinalInPending f(27950, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound));
    BOOST_REQUIRE(f.s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(f.s.node);
            const auto *r = find_record(r_stats, f.idx);
            return r != nullptr && r->state == RecordState::final_in_waiting;
        },
        f.s.host.now() + 16000000));
    const auto initial_fetches = fetches_of(f.s.host, f.s.node, f.idx);
    BOOST_REQUIRE_EQUAL(initial_fetches, 8U);
    // Each round one fresh peer claims x in `missing`, which supplies a usable donor, and fails.
    std::set<PeerId> used;
    for (const auto &fetch : f.s.host.ledger(f.s.node).fetches) used.insert(fetch.peer);
    for (const auto peer : f.s.peers) f.s.host.body_rule(f.s.node, peer, f.idx, failing(BodyStatus::not_found, BodyBinding::unbound));
    unsigned rounds = 0;
    while (anomalies_of(f.s.host, f.s.node, Anomaly::final_in_wait_abandoned) == 0 && rounds < 12) {
        ++rounds;
        f.d.await();
        const auto polls = f.d.polls();
        bool claimed = false;
        for (const auto &poll : polls) {
            if (!claimed && !used.contains(poll.peer)) {
                claimed = true;
                used.insert(poll.peer);
                auto holder = claim_of({f.idc, f.idx}, {f.idc, f.idx});
                holder.root = other_root(poll.poll.root);
                f.d.send(poll, diff_reply(poll, holder));
            } else {
                f.d.send(poll, abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED));
            }
        }
        BOOST_CHECK_EQUAL(frozen_count(f.s.host, f.s.node), 0U);
        f.s.host.run_for(1000); // Each retry's result arrives.
    }
    BOOST_CHECK_EQUAL(anomalies_of(f.s.host, f.s.node, Anomaly::final_in_wait_abandoned), 1U);
    const auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(find_record(after, f.idx) == nullptr);
    BOOST_CHECK(find_item(after, f.idx) == nullptr);
    BOOST_CHECK_LE(fetches_of(f.s.host, f.s.node, f.idx), initial_fetches + 3);
}

// Mutation: timing the limit from the last retry, or not scheduling it at D<7, fails here.
BOOST_AUTO_TEST_CASE(T27_veto_exit_by_wait_limit_even_below_three_peers) {
    constexpr Time limit = 1000000;
    FinalInPending f(27960, fails_after_final(BodyStatus::not_found, BodyBinding::unbound), fails_at_once(BodyStatus::not_found, BodyBinding::unbound),
                     [](Config &config) { config.final_in_wait_limit = limit; });
    BOOST_REQUIRE(f.s.host.run_until(
        [&](const Host &h) {
            const auto r_stats = h.stats(f.s.node);
            const auto *r = find_record(r_stats, f.idx);
            return r != nullptr && r->state == RecordState::final_in_waiting;
        },
        f.s.host.now() + 16000000));
    const auto entered = f.s.host.now();
    for (const auto peer : f.s.peers) f.s.host.disconnect_peer(f.s.node, peer);
    BOOST_CHECK(f.s.host.stats(f.s.node).peers.empty() || f.s.host.stats(f.s.node).peers.size() < 3);
    f.s.host.advance_to(entered + limit - 1);
    BOOST_CHECK(find_record(f.s.host.stats(f.s.node), f.idx) != nullptr);
    BOOST_CHECK_EQUAL(anomalies_of(f.s.host, f.s.node, Anomaly::final_in_wait_abandoned), 0U);
    f.s.host.advance_to(entered + limit + 1);
    const auto after = f.s.host.stats(f.s.node);
    BOOST_CHECK(find_record(after, f.idx) == nullptr);
    BOOST_CHECK_EQUAL(anomalies_of(f.s.host, f.s.node, Anomaly::final_in_wait_abandoned), 1U);
}

// Mutation: an awaiting_admission reservation with no limit holds a veto forever when its
// TxAdmitted is lost. A later body then finds no record and enters U.
BOOST_AUTO_TEST_CASE(T27_veto_exit_by_awaiting_admission_limit) {
    constexpr Time limit = 1000000;
    const auto admitted_unnotified = [](const TxHandle &x) {
        BodyRule rule;
        rule.body = x;
        rule.result_delay = 500;
        rule.deliver_admission = false;
        return rule;
    };
    { // FINAL-in: abandoned with an anomaly.
        FinalInPending f(27970, admitted_unnotified, holds_forever, [](Config &config) {
            config.sample_size = 32;
            config.awaiting_admission_limit = limit;
        });
        BOOST_REQUIRE(find_record(f.s.host.stats(f.s.node), f.idx)->state == RecordState::awaiting_admission);
        const auto cap = f.s.host.now() + limit + 16000000;
        BOOST_REQUIRE(f.s.host.run_until([&](const Host &h) { return find_record(h.stats(f.s.node), f.idx) == nullptr; }, cap));
        BOOST_CHECK_EQUAL(anomalies_of(f.s.host, f.s.node, Anomaly::final_in_wait_abandoned), 1U);
        BOOST_CHECK_EQUAL(f.s.host.stats(f.s.node).counters.awaiting_admission_expired, 0U);
        // The late notification of the real admission is ordinary.
        f.s.host.admit(f.s.node, f.x);
        BOOST_CHECK(body_of(f.s.host.stats(f.s.node), f.x).body_class == BodyClass::open);
    }
    { // Not FINAL: counted, with no anomaly.
        const auto c = make_body(27980), x = make_body(27981);
        Scripted s(27980, 32, 512, {c}, [](Config &config) {
            config.sample_size = 32;
            config.awaiting_admission_limit = limit;
        }, long_first_round());
        Driver d(s.host, s.node);
        const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
        rule_all(s.host, s.node, s.peers, idx, admitted_unnotified(x));
        d.await();
        assert_set(d, {idc, idx});
        BOOST_REQUIRE(s.host.run_until(
            [&](const Host &h) {
                const auto r_stats = h.stats(s.node);
                const auto *r = find_record(r_stats, idx);
                return r != nullptr && r->state == RecordState::awaiting_admission;
            },
            s.host.now() + 1000000));
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) { return find_record(h.stats(s.node), idx) == nullptr; }, s.host.now() + limit + 16000000));
        BOOST_CHECK_EQUAL(s.host.stats(s.node).counters.awaiting_admission_expired, 1U);
        BOOST_CHECK(s.host.ledger(s.node).anomalies.empty());
    }
}

// Mutation: vetoing on any Pending item makes a nonfinal claim block a freeze.
BOOST_AUTO_TEST_CASE(T27_nonfinal_pending_never_vetoes) {
    const auto c = make_body(27990), x = make_body(27991);
    Scripted s(27990, 32, 512, {c}, sample_32, long_first_round());
    Driver d(s.host, s.node);
    const auto idc = s.host.id_of(s.node, c), idx = s.host.id_of(s.node, x);
    rule_all(s.host, s.node, s.peers, idx, failing(BodyStatus::not_found, BodyBinding::unbound, 600000000));
    for (unsigned round = 0; round < 2; ++round) {
        d.await();
        d.answer_match({idc});
    }
    d.await();
    const auto polls = d.polls();
    auto holder = claim_of({idc, idx}, {idc, idx});
    holder.root = other_root(polls[0].poll.root);
    d.send(polls[0], diff_reply(polls[0], holder));
    BOOST_REQUIRE(find_record(s.host.stats(s.node), idx) != nullptr);
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 0U);
    for (std::size_t i = 1; i < polls.size(); ++i) d.send(polls[i], match_reply(polls[i].poll, {idc}));
    BOOST_CHECK_EQUAL(frozen_count(s.host, s.node), 1U);
    // Rollover leaves it dormant: it keeps its token, and it is out of P and Ref.
    const auto after = s.host.stats(s.node);
    const auto *record = find_record(after, idx);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK(record->recovery_epoch != after.epoch);
    BOOST_CHECK(record->fetch_id.has_value());
    BOOST_CHECK(!holds(after.reference, idx));
}

// Mutation: any wrong tiebreak or stage order moves W or a flag in one of the exhaustive scripts. These
// cover all conflict patterns on three bodies. Tallies alone can't make two FINAL-in members under §8.5,
// so a double FINAL-in picking a winner is T27_double_final_in_anomaly_keeps_neither_and_emits_once's.
BOOST_AUTO_TEST_CASE(T27_exhaustive_small_conflict_graphs_against_the_model) {
    const auto total = exhaustive_small_graphs(2710000, false, sc::ALL_TARGETS_WITH_LATE);
    BOOST_CHECK_GT(total.won_by_final, 0U);
    BOOST_CHECK_GT(total.won_by_margin, 0U);
    BOOST_CHECK_GT(total.won_by_key, 0U);
    BOOST_CHECK_GT(total.final_out, 0U);
    BOOST_CHECK_GT(total.unblocked, 0U);
    BOOST_CHECK_GT(total.in_run_cleared, 0U);
}

// Mutation: closure stopping early, or a child treated as blocked after its parent returned, moves
// a flag. All 64 conflict and dependency patterns on three bodies, each with 125 vote targets.
BOOST_AUTO_TEST_CASE(T27_exhaustive_small_mixed_graphs_against_the_model, SNOWSTORM_SIM) {
    const auto total = exhaustive_small_graphs(2720000, true, sc::ALL_TARGETS);
    BOOST_CHECK_GT(total.dependency_blocked, 0U);
    BOOST_CHECK_GT(total.won_by_key, 0U);
    BOOST_CHECK_GT(total.unblocked, 0U);
}

// Mutation: as above, under graphs and sustained churn no hand-picked case reaches.
BOOST_AUTO_TEST_CASE(T27_random_conflict_graphs_at_scale) {
    const auto total = random_graphs(2730000, 2000, 4, 12, 0, 200000, 25);
    BOOST_CHECK_EQUAL(total.stopped, 0U);
    BOOST_CHECK_GT(total.won_by_final, 0U);
    BOOST_CHECK_GT(total.won_by_margin, 0U);
    BOOST_CHECK_GT(total.won_by_key, 0U);
    BOOST_CHECK_GT(total.unblocked, 0U);
}
BOOST_AUTO_TEST_CASE(T27_random_mixed_graphs_at_scale, SNOWSTORM_SIM) {
    const auto total = random_graphs(2740000, 2000, 4, 12, 150000, 200000, 25);
    BOOST_CHECK_EQUAL(total.stopped, 0U);
    BOOST_CHECK_GT(total.dependency_blocked, 0U);
    BOOST_CHECK_GT(total.won_by_key, 0U);
}
// Above the audit's brute-force limit, where a linear scan and a wrong recomputation part ways.
BOOST_AUTO_TEST_CASE(T27_random_large_graphs, SNOWSTORM_SIM) {
    const auto total = random_graphs(2750000, 100, 16, 40, 60000, 60000, 25);
    // A scenario stops when the model reaches something it declines to pin. That follows from the
    // model and script alone, so it says nothing about the node, and only a rare stop is expected.
    BOOST_CHECK_LE(total.stopped, 2U);
    BOOST_CHECK_GT(total.dependency_blocked, 0U);
    BOOST_CHECK_GT(total.conflict_blocked, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
