// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T17 ordinary arrival, T29 staggered and idle arrival, T32 prefix selection and isolation, and T33
// the host-refused split. T29 and T33 depend on the idle rules [D9,D10] and carry the simulation label.
#include "../oracle/set_class_model.h"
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
using snowstorm::TxHash;
namespace o = snowstorm_v2_oracle;

Root filled(Byte value) {
    Root root;
    root.fill(value);
    return root;
}
oracle_wire::Poll make_poll(const Stats &stats, std::uint64_t poll_id, const std::set<ShortId> &ids, std::uint64_t cells = 16) {
    oracle_wire::Poll poll;
    poll.header.tip = stats.tip_context;
    poll.header.epoch = stats.epoch;
    poll.header.prefix = stats.prefix_root;
    poll.header.poll_id = poll_id;
    poll.nonce.fill(0x41);
    poll.root = filled(0xd7);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = cells;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(ids.begin(), ids.end()), 0, cells);
    return poll;
}
Bytes disclosure_poll(const Stats &stats, std::uint64_t poll_id, const std::set<ShortId> &ids) {
    return oracle_wire::encode(make_poll(stats, poll_id, ids));
}
std::vector<ShortId> sorted(std::vector<ShortId> ids) {
    std::sort(ids.begin(), ids.end());
    return ids;
}
std::set<TxKey> keys_with(const Stats &stats, BodyClass cls) {
    std::set<TxKey> out;
    for (const auto &body : stats.bodies) {
        if (body.body_class == cls) out.insert(body.key);
    }
    return out;
}
std::set<TxKey> working_of(const Stats &stats) {
    std::set<TxKey> out;
    for (const auto &body : stats.bodies) {
        if (body.body_class == BodyClass::active && body.effective_in) out.insert(body.key);
    }
    return out;
}
std::set<TxKey> key_set(const std::vector<TxHandle> &bodies) {
    std::set<TxKey> out;
    for (const auto &body : bodies) out.insert(key_of(body));
    return out;
}
o::Key to_model(const TxKey &key) { return {key.txid, key.tx_hash}; }
std::set<o::Key> to_model(const std::set<TxKey> &keys) {
    std::set<o::Key> out;
    for (const auto &key : keys) out.insert(to_model(key));
    return out;
}
o::Body to_model(const Host &host, NodeId node, const TxHandle &body, Incarnation incarnation) {
    o::Body out;
    out.key = {body->txid(), body->tx_hash()};
    out.incarnation = incarnation;
    out.id = host.id_of(node, body);
    for (const auto &input : body->spent_inputs()) out.inputs.push_back({input.txid, input.index});
    return out;
}
/** The node's sets, against the independent event-sequence model. */
void check_against_model(const Stats &stats, const o::set_class::Model &model) {
    BOOST_CHECK(to_model(keys_with(stats, BodyClass::open)) == model.open_set());
    BOOST_CHECK(to_model(working_of(stats)) == model.working());
    BOOST_CHECK(std::set<std::uint64_t>(stats.advertised_ids.begin(), stats.advertised_ids.end()) == model.advertised());
    BOOST_CHECK(std::set<std::uint64_t>(stats.exclusions.begin(), stats.exclusions.end()) == model.exclusions());
    BOOST_CHECK(std::set<std::uint64_t>(stats.reference.begin(), stats.reference.end()) == model.reference());
}
struct Peers {
    std::shared_ptr<PeerClaim> claim = std::make_shared<PeerClaim>();
    std::vector<PeerId> ids;
};
void set_claim(const Host &host, NodeId node, PeerClaim &claim, const std::vector<TxHandle> &raw, const std::vector<TxHandle> &cumulative) {
    claim.raw.clear();
    claim.candidates.clear();
    for (const auto &body : raw) {
        claim.raw.insert(host.id_of(node, body));
        claim.candidates.insert(host.id_of(node, body));
    }
    claim.root = claim_root(cumulative);
}
Peers honest_peers(Host &host, NodeId node, const std::vector<TxHandle> &raw, const std::vector<TxHandle> &cumulative, std::size_t count = MIN_PEERS) {
    Peers out;
    set_claim(host, node, *out.claim, raw, cumulative);
    for (std::size_t i = 0; i < count; ++i) out.ids.push_back(host.connect_wire(node, honest_peer(out.claim, 500)));
    return out;
}
/** Runs a node's scripted peers until it has frozen `batches` batches. */
void require_frozen(Host &host, NodeId node, std::size_t batches) {
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.ledger(node).frozen.size() >= batches; }, host.now() + 60000000));
}
bool class_of_open(const Stats &stats, const TxHandle &body) {
    const auto *found = find_body(stats, key_of(body));
    return found != nullptr && found->body_class == BodyClass::open;
}
enum class Order { e_before_c, e_after_c, c_already_open };
const char *name_of(Order order) {
    switch (order) {
    case Order::e_before_c: return "E before C's admission";
    case Order::e_after_c: return "E after C's admission";
    case Order::c_already_open: return "C reached the node ordinarily first";
    }
    return "";
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: putting E into W, A or a cell fails the watched run and the unchanged poll; clearing the
// run on an admission fails it too; a C entering IN at once fails the OUT start and the run; fetching
// a C the node already holds fails the fetch count; admitting it twice fails the incarnation.
BOOST_AUTO_TEST_CASE(T17_ordinary_arrival_changes_no_root_cell_vote_capture_or_run) {
    for (const auto order : {Order::e_before_c, Order::e_after_c, Order::c_already_open}) {
        BOOST_TEST_CONTEXT(name_of(order)) {
            const auto A = make_body(0x1701), B = make_body(0x1702), C = make_body(0x1703);
            const auto D = make_body(0x1704), E = make_body(0x1705);
            Host host(0x7417ULL + static_cast<std::uint64_t>(order));
            host.add_node(default_config(64), tip_with({A, B}));
            const NodeId n = 0;
            const auto c_id = host.id_of(n, C);
            const auto ab = std::set<TxKey>{key_of(A), key_of(B)};
            auto peers = honest_peers(host, n, {A, B}, {A, B});
            BodyRule delayed;
            delayed.body = C;
            delayed.result_delay = 1500;
            host.body_rule(n, peers.ids[0], c_id, delayed);
            std::vector<o::Body> tip_bodies;
            for (const auto &body : {A, B}) tip_bodies.push_back(to_model(host, n, body, *host.incarnation_of(n, key_of(body))));
            o::set_class::Model model({});
            model.tip(tip_bodies);
            check_against_model(host.stats(n), model);

            // "Cut selects A,B", then a run on the root of AB, with K=7 unanimous matches.
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(n).root_run_length >= 3; }, 1000000));
            {
                const auto poll = host.last_poll(n, peers.ids[0]);
                BOOST_REQUIRE(poll.has_value());
                BOOST_CHECK(poll->poll.root == oracle_root(ab));
            }

            // "D admitted": none of the fixed state moves in that call.
            const auto arrival_changes_nothing = [&](const TxHandle &body) {
                const auto before = host.stats(n);
                const auto incarnation = host.admit(n, body);
                model.admit(to_model(host, n, body, incarnation));
                const auto after = host.stats(n);
                BOOST_CHECK(class_of_open(after, body));
                BOOST_CHECK(after.advertised_ids == before.advertised_ids);
                BOOST_CHECK(after.exclusions == before.exclusions);
                BOOST_CHECK(after.reference == before.reference);
                BOOST_CHECK(after.working_root == before.working_root);
                BOOST_CHECK_EQUAL(after.root_run_length, before.root_run_length);
                BOOST_CHECK_EQUAL(after.root_run_score, before.root_run_score);
                BOOST_CHECK_EQUAL(after.items.size(), before.items.size());
                BOOST_CHECK_EQUAL(after.round.captured_records, before.round.captured_records);
                BOOST_CHECK(after.round.captured_root == before.round.captured_root);
                BOOST_CHECK(sends_in(host.last_actions(n)).empty());
                check_against_model(after, model);
            };
            arrival_changes_nothing(D);

            if (order == Order::c_already_open) {
                const auto incarnation = host.admit(n, C);
                model.admit(to_model(host, n, C, incarnation));
            }
            // "Peer cells decode +C": one peer's POLL discloses it, and the unanimous matches continue.
            const auto before_disclosure = host.stats(n);
            host.inject(n, peers.ids[0], disclosure_poll(before_disclosure, 1, {host.id_of(n, A), host.id_of(n, B), c_id}));
            const auto disclosure = model.discover(c_id, peers.ids[0]);
            auto s = host.stats(n);
            BOOST_CHECK_EQUAL(s.root_run_length, before_disclosure.root_run_length);
            BOOST_CHECK(s.working_root == before_disclosure.working_root);
            if (order == Order::c_already_open) {
                BOOST_CHECK(disclosure.row == o::set_class::Row::two);
                BOOST_CHECK(host.ledger(n).fetches.empty());
                BOOST_CHECK(holds(s.advertised_ids, c_id));
                BOOST_CHECK(holds(s.exclusions, c_id));
                BOOST_CHECK(find_record(s, c_id) == nullptr);
                BOOST_CHECK_EQUAL(find_body(s, key_of(C))->incarnation, *host.incarnation_of(n, key_of(C)));
            } else {
                BOOST_CHECK(disclosure.row == o::set_class::Row::eight);
                BOOST_REQUIRE_EQUAL(host.ledger(n).fetches.size(), 1U);
                BOOST_CHECK(holds(s.reference, c_id));
                BOOST_CHECK(!holds(s.advertised_ids, c_id));
            }
            check_against_model(s, model);

            if (order == Order::e_before_c) arrival_changes_nothing(E);

            if (order != Order::c_already_open) {
                // "C admitted with its target live": active, still outside W.
                model.outcome(c_id, peers.ids[0], o::set_class::Outcome::admitted_matched, C->tx_hash());
                host.observe([&](const Observation &observation) {
                    if (observation.call != "admit") return;
                    BOOST_CHECK_EQUAL(observation.after.root_run_length, observation.before.root_run_length);
                    BOOST_CHECK(!observation.after.last_call.candidate_changed);
                });
                BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(n).advertised_ids, c_id); }, host.now() + 1000000));
                host.observe({});
                const auto incarnation = *host.incarnation_of(n, key_of(C));
                model.admit(to_model(host, n, C, incarnation));
                s = host.stats(n);
                BOOST_CHECK(holds(s.exclusions, c_id));
                BOOST_CHECK(find_record(s, c_id) == nullptr);
                BOOST_CHECK(working_of(s) == ab);
                check_against_model(s, model);
            }
            if (order != Order::e_before_c) arrival_changes_nothing(E);

            // "Majority moves C IN": the peers now hold ABC, and the run for AB does not carry over.
            set_claim(host, n, *peers.claim, {A, B, C}, {A, B, C});
            bool changed_call_seen = false;
            host.observe([&](const Observation &observation) {
                if (!observation.after.last_call.candidate_changed) return;
                changed_call_seen = true;
                BOOST_CHECK_EQUAL(observation.after.root_run_length, 0U);
                BOOST_CHECK_EQUAL(observation.after.root_run_score, 0U);
            });
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return working_of(h.stats(n)).contains(key_of(C)); }, host.now() + 1000000));
            host.observe({});
            BOOST_CHECK(changed_call_seen);
            s = host.stats(n);
            BOOST_CHECK_EQUAL(s.root_run_length, 0U);
            BOOST_REQUIRE(model.item(c_id) != nullptr);
            model.item(c_id)->stored_in = true;
            check_against_model(s, model);
            BOOST_CHECK(working_of(s) == key_set({A, B, C}));
            BOOST_CHECK(keys_with(s, BodyClass::open) == key_set({D, E}));
            BOOST_CHECK(sorted(s.exclusions).empty());
            // Fresh runs score only the new root.
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(n).root_run_length >= 1; }, host.now() + 1000000));
            const auto poll = host.last_poll(n, peers.ids[1]);
            BOOST_REQUIRE(poll.has_value());
            BOOST_CHECK(poll->poll.root == oracle_root(key_set({A, B, C})));
            BOOST_CHECK_EQUAL(poll->poll.set_size, 3U);
            BOOST_CHECK(!poll->a_cap.contains(host.id_of(n, D)));
            BOOST_CHECK(!poll->a_cap.contains(host.id_of(n, E)));
            host.audit();
        }
    }
}

// At these seeds C reaches W first, in both orders, and the epoch freezes ABC, so this pins that branch and the worked
// case's end state. T13 and T17's other cases pin admissions and one peer's disclosure. Mutation: `E` reaching a peer or
// fetched fails the wire check, E or D in the epoch fails the open class, and C missing from the batch fails the end.
BOOST_AUTO_TEST_CASE(T17_worked_case_end_state_on_four_live_nodes) {
    for (const auto order : {Order::e_before_c, Order::e_after_c}) {
        BOOST_TEST_CONTEXT(name_of(order)) {
            const auto A = make_body(0x1711), B = make_body(0x1712), C = make_body(0x1713);
            const auto D = make_body(0x1714), E = make_body(0x1715);
            Host host(0x7418a0ULL + static_cast<std::uint64_t>(order));
            host.add_node(default_config(64, 1), tip_with({A, B}));
            for (std::uint64_t i = 2; i <= MIN_NODES; ++i) host.add_node(default_config(64, i), tip_with({A, B, C}));
            for (NodeId n = 0; n < MIN_NODES; ++n) host.admit(n, D);
            const auto e_id = host.id_of(0, E);
            std::vector<Connection> links;
            for (NodeId a = 0; a < MIN_NODES; ++a) {
                for (NodeId b = a + 1; b < MIN_NODES; ++b) links.push_back(host.connect(a, b));
            }
            BodyRule delayed;
            delayed.body = C;
            delayed.result_delay = 3000;
            for (const auto &link : links) {
                if (link.left == 0) host.body_rule(0, link.left_peer, host.id_of(0, C), delayed);
            }
            if (order == Order::e_before_c) host.admit(0, E);
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).advertised_ids, h.id_of(0, C)); }, 1000000));
            if (order == Order::e_after_c) host.admit(0, E);
            // N1 lacks C until its slow fetch ends, so AB can freeze first: §5.7's last paragraph. So both branches are legal, and E stays out of
            // the first batch in each.
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return working_of(h.stats(0)).contains(key_of(C)) || !h.ledger(0).frozen.empty(); }, host.now() + 60000000));
            const auto s = host.stats(0);
            BOOST_REQUIRE(host.ledger(0).frozen.empty());
            {
                BOOST_CHECK(working_of(s) == key_set({A, B, C}));
                BOOST_CHECK(keys_with(s, BodyClass::open) == key_set({D, E}));
                BOOST_CHECK_EQUAL(s.epoch, 1U);
                for (NodeId n = 0; n < MIN_NODES; ++n) {
                    for (const auto &fetch : host.ledger(n).fetches) BOOST_CHECK(fetch.short_id != e_id);
                }
                for (NodeId n = 1; n < MIN_NODES; ++n) BOOST_CHECK(!host.truth(n).contains(e_id));
            }
            // Fresh confidence, then a freeze of ABC, with D and E not touched.
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return !h.ledger(0).frozen.empty(); }, host.now() + 60000000));
            const auto &batch = host.ledger(0).frozen.front();
            std::set<TxKey> frozen;
            for (const auto &entry : batch.batch) frozen.insert(entry.key);
            BOOST_CHECK(frozen == key_set({A, B, C}));
            BOOST_CHECK(batch.overlay_root == oracle_root(frozen));
            host.audit();
        }
    }
}

// Mutation: rewriting E_1 when C is admitted fails the retained batch; associating a dormant record
// with an epoch fails the open class; keeping C's Pending in Ref across rollover fails the record.
BOOST_AUTO_TEST_CASE(T17_if_ab_froze_first_it_is_not_rewritten) {
    const auto A = make_body(0x1721), B = make_body(0x1722), C = make_body(0x1723), E = make_body(0x1725);
    Host host(0x7419ULL);
    host.add_node(default_config(64), tip_with({A, B}));
    const NodeId n = 0;
    const auto c_id = host.id_of(n, C);
    auto peers = honest_peers(host, n, {A, B}, {A, B});
    BodyRule slow;
    slow.body = C;
    slow.result_delay = 1000000;
    host.body_rule(n, peers.ids[0], c_id, slow);
    // A disclosure late in the run, so that C never accumulates enough NO to end before the freeze.
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(n).root_run_length >= 3; }, 1000000));
    host.inject(n, peers.ids[0], disclosure_poll(host.stats(n), 1, {host.id_of(n, A), host.id_of(n, B), c_id}));
    BOOST_REQUIRE(find_record(host.stats(n), c_id) != nullptr);
    host.admit(n, E); // Stays in U, and is selected by the cut at rollover.
    require_frozen(host, n, 1);
    const auto frozen = host.ledger(n).frozen.front();
    BOOST_CHECK_EQUAL(frozen.epoch, 1U);
    BOOST_REQUIRE_EQUAL(frozen.batch.size(), 2U);
    auto s = host.stats(n);
    BOOST_CHECK_EQUAL(s.epoch, 2U);
    BOOST_CHECK(s.prefix_root == oracle_root(key_set({A, B})));
    BOOST_CHECK(working_of(s) == key_set({E})); // The cut at rollover selected E, not C.
    // C's record is dormant: out of P and Ref, keeping its fetch.
    const auto *record = find_record(s, c_id);
    BOOST_REQUIRE(record != nullptr);
    BOOST_CHECK_NE(record->recovery_epoch, s.epoch);
    BOOST_CHECK(!holds(s.reference, c_id));
    BOOST_CHECK(find_item(s, c_id) == nullptr);
    // The body arrives. It enters U, E_1 is not rewritten, and C waits for a later cut.
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_body(h.stats(n), key_of(C)) != nullptr; }, host.now() + 2000000));
    s = host.stats(n);
    BOOST_CHECK(find_body(s, key_of(C))->body_class == BodyClass::open);
    BOOST_CHECK(find_record(s, c_id) == nullptr);
    BOOST_REQUIRE_EQUAL(s.batches.size(), 1U);
    BOOST_CHECK(s.batches[0].overlay_root == oracle_root(key_set({A, B})));
    BOOST_CHECK(s.prefix_root == oracle_root(key_set({A, B})));
}

// [D9,D10] Every clause below is under simulation, so its bound is provisional until that lane reports.

// Mutation: a selection that consults disclosures fails the truth check; a cut that advances without host
// admission fails it; a tip that keeps retired bodies fails the last loop.
BOOST_AUTO_TEST_CASE(T29_arrival_spread_over_many_rounds_with_staggered_cuts, SNOWSTORM_SIM) {
    const std::size_t nodes = 8;
    const std::size_t bodies = 40;
    Host host(0x7429ULL, HostOptions{false, false});
    for (NodeId n = 0; n < nodes; ++n) {
        auto config = default_config(256, 0x7429ULL + n);
        // Staggers the nodes' cuts, by arrival and by interval.
        config.min_cut_interval = static_cast<Time>(1000 + 500 * n);
        host.add_node(std::move(config), tip_with({}));
    }
    for (NodeId a = 0; a < nodes; ++a) {
        for (NodeId b = a + 1; b < nodes; ++b) host.connect(a, b);
    }
    std::mt19937_64 rng(0x7429aULL);
    std::vector<TxHandle> all;
    std::vector<std::tuple<Time, NodeId, std::size_t>> arrivals;
    for (std::size_t i = 0; i < bodies; ++i) {
        all.push_back(make_body(0x2900000 + i));
        const auto start = static_cast<Time>(rng() % 200000);
        for (NodeId n = 0; n < nodes; ++n) arrivals.emplace_back(start + static_cast<Time>(rng() % 50000), n, i);
    }
    std::sort(arrivals.begin(), arrivals.end());
    for (const auto &[at, n, i] : arrivals) {
        host.advance_to(at);
        // A body may have reached the node as a recovered fetch first.
        if (!host.truth(n).contains(host.id_of(n, all[i]))) host.admit(n, all[i]);
    }
    host.run_for(60000000, 40000000);
    std::uint64_t frozen_nodes = 0;
    for (NodeId n = 0; n < nodes; ++n) {
        const auto s = host.stats(n);
        const auto truth = host.truth(n);
        for (const auto &body : s.bodies) BOOST_CHECK(truth.contains(body.item));
        frozen_nodes += !s.batches.empty();
        std::set<TxKey> seen;
        for (const auto &frozen : host.ledger(n).frozen) {
            for (const auto &entry : frozen.batch) BOOST_CHECK(seen.insert(entry.key).second);
        }
    }
    BOOST_CHECK_EQUAL(frozen_nodes, nodes);
    // §5.4 v5.28's stranding bound: a retired body in an idle epoch stays retired until the freeze or
    // the tip (the owner's decision on Q1), so at most one tip interval. Before v5.28 the next due cut
    // returned it. The tip ends it at every node.
    for (NodeId n = 0; n < nodes; ++n) {
        host.change_tip(n, tip_with({}, 1));
        BOOST_CHECK(keys_with(host.stats(n), BodyClass::retired).empty());
    }
}

// Mutation: a recipient classifying the disclosed ID OUT while idle (the old rule) never reaches W, and
// fails the frozen root; a holder that retires its only body strands it and fails the same way.
BOOST_AUTO_TEST_CASE(T29_single_holder_reaches_every_idle_node, SNOWSTORM_SIM) {
    const std::size_t nodes = MIN_NODES;
    const auto x = make_body(0x2910001);
    Host host(0x7430ULL, HostOptions{false, false});
    host.add_node(default_config(64, 1), tip_with({x}));
    for (NodeId n = 1; n < nodes; ++n) host.add_node(default_config(64, 1 + n), tip_with({}));
    for (NodeId a = 0; a < nodes; ++a) {
        for (NodeId b = a + 1; b < nodes; ++b) host.connect(a, b);
    }
    const auto expected = oracle_root(key_set({x}));
    bool done = false;
    for (Time t = 0; t < 300000000 && !done; t += 100000) {
        host.run_for(100000, 2000000);
        done = true;
        for (NodeId n = 0; n < nodes; ++n) done = done && !host.ledger(n).frozen.empty();
    }
    BOOST_REQUIRE(done);
    for (NodeId n = 0; n < nodes; ++n) {
        BOOST_CHECK(host.ledger(n).frozen.front().overlay_root == expected);
        BOOST_CHECK(host.truth(n).contains(host.id_of(n, x)));
    }
}

// Mutation: a disclosure that places its ID into a cut, or into Ref while idle, fails the equal content
// of the two runs and the checks on the never-admitted ID.
BOOST_AUTO_TEST_CASE(T29_disclosing_peer_changes_timing_never_content, SNOWSTORM_SIM) {
    const auto a = make_body(0x2920001), b = make_body(0x2920002);
    const auto never_admitted = make_body(0x2920003);
    const auto run = [&](bool disclose) {
        Host host(0x7431ULL, HostOptions{false, false});
        auto config = default_config(64);
        config.min_cut_interval = 5000;
        host.add_node(std::move(config), tip_with({}));
        const auto peer = host.connect_wire(0, silent_peer());
        host.admit(0, a);
        host.run_for(6000); // The cut at 5000 selects a.
        BOOST_REQUIRE(working_of(host.stats(0)) == key_set({a}));
        host.remove(0, key_of(a));
        host.admit(0, b);
        if (disclose) {
            BodyRule rule;
            rule.status = BodyStatus::not_found;
            rule.binding = BodyBinding::unbound;
            rule.result_delay = 100000000;
            host.body_rule(0, peer, host.id_of(0, never_admitted), rule);
            host.inject(0, peer, disclosure_poll(host.stats(0), 1, {host.id_of(0, never_admitted)}));
        }
        host.run_for(10000);
        const auto s = host.stats(0);
        BOOST_CHECK(holds(s.advertised_ids, host.id_of(0, b)));
        BOOST_CHECK(!holds(s.advertised_ids, host.id_of(0, never_admitted)));
        BOOST_CHECK(!holds(s.reference, host.id_of(0, never_admitted)));
        BOOST_CHECK_EQUAL(s.counters.idle_disclosures, disclose ? 1U : 0U);
        return working_of(s);
    };
    const auto quiet = run(false);
    const auto disclosed = run(true);
    BOOST_CHECK(quiet == disclosed);
    BOOST_CHECK(quiet == key_set({b}));
}

namespace {
/** One node at tip {c} whose seven peers hold nothing, run until their NO votes take c to FINAL-out. */
struct VotedOut {
    TxHandle c;
    Host host;
    Peers peers;
    explicit VotedOut(std::uint64_t seed, Time interval = 0) : c(make_body(seed)), host(seed) {
        auto config = default_config(64);
        config.min_cut_interval = interval;
        config.idle_poll_interval = 1000; // §5.4's pacing is provisional, and these cases don't test it.
        host.add_node(std::move(config), tip_with({c}));
        peers = honest_peers(host, 0, {}, {});
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return keys_with(h.stats(0), BodyClass::retired).contains(key_of(c)); }, 10000000));
    }
    ShortId id() const { return host.id_of(0, c); }
};
} // namespace

// §5.4 v5.28 Selection condition 4 and the Return step (the owner's decision on Q1): a body whose ID is
// FINAL-out this epoch stays retired through idle cuts and isn't voted again, until the freeze, whose
// rollover cut selects it. Mutation: a return step that returns retired bodies, or a selection without
// condition 4, reselects c at the idle cuts that d's admissions make due; a rollover that keeps it
// retired fails the freeze's class.
BOOST_AUTO_TEST_CASE(T18_a_final_out_body_is_not_reselected_at_an_idle_cut_until_the_freeze, SNOWSTORM_SIM) {
    VotedOut v(0x1890001);
    const auto key = key_of(v.c);
    std::size_t idle_cuts = 0, reselected = 0;
    bool at_freeze_selected = false, froze = false;
    v.host.observe([&](const Observation &o) {
        const bool performed = std::any_of(o.actions.begin(), o.actions.end(), [](const Action &action) {
            const auto *report = std::get_if<CutReport>(&action);
            return report != nullptr && report->performed;
        });
        const bool frozen = std::any_of(o.actions.begin(), o.actions.end(), [](const Action &a) { return std::holds_alternative<Frozen>(a); });
        const auto *after = find_body(o.after, key);
        if (frozen && !froze) {
            froze = true;
            at_freeze_selected = after != nullptr && after->body_class == BodyClass::active;
            return;
        }
        if (froze || !performed) return;
        ++idle_cuts;
        if (after == nullptr || after->body_class != BodyClass::retired) ++reselected;
    });
    // Two unrelated bodies the peers lack make idle cuts due; each is voted out in turn.
    for (const auto seed : {0x1890011ULL, 0x1890012ULL}) {
        v.host.admit(0, make_body(seed));
        v.host.run_for(2000000);
    }
    BOOST_CHECK_GE(idle_cuts, 2U);
    BOOST_CHECK_EQUAL(reselected, 0U);
    auto s = v.host.stats(0);
    BOOST_CHECK(keys_with(s, BodyClass::retired).contains(key));
    BOOST_CHECK(!holds(s.advertised_ids, v.id()));
    BOOST_CHECK_EQUAL(s.epoch, 1U);
    // The peers now hold e, which freezes: the rollover ends c's item, and the rollover's cut selects c again.
    const auto e = make_body(0x1890013);
    set_claim(v.host, 0, *v.peers.claim, {e}, {e});
    v.host.admit(0, e);
    require_frozen(v.host, 0, 1);
    BOOST_CHECK(froze);
    BOOST_CHECK(at_freeze_selected);
}

// §5.4 v5.28's stranding bound: with no other traffic a FINAL-out body waits until the freeze or the tip,
// so at most one tip interval, and the tip ends the wait: c is selected and voted again. min_cut_interval
// now delays every automatic idle cut, so a 1 s interval changes nothing here.
// Mutation: a node that returns c at an idle cut fails the long wait; a tip that keeps it retired fails
// the end.
BOOST_AUTO_TEST_CASE(T29_stranding_bound_a_final_out_body_waits_until_the_tip, SNOWSTORM_SIM) {
    VotedOut v(0x2930001, 1000000);
    const auto key = key_of(v.c);
    std::size_t returned = 0;
    v.host.observe([&](const Observation &o) {
        const auto *after = find_body(o.after, key);
        if (after == nullptr || after->body_class != BodyClass::retired) ++returned;
    });
    v.host.run_for(20000000);
    BOOST_CHECK_EQUAL(returned, 0U);
    auto s = v.host.stats(0);
    BOOST_CHECK(s.idle);
    BOOST_CHECK(v.host.ledger(0).frozen.empty());
    BOOST_CHECK(keys_with(s, BodyClass::retired).contains(key));
    v.host.observe({});
    // The tip, with c surviving, ends the item lifetime, and its cut selects c with fresh counters.
    v.host.change_tip(0, tip_with({v.c}, 1));
    s = v.host.stats(0);
    const auto *body = find_body(s, key);
    BOOST_REQUIRE(body != nullptr);
    BOOST_CHECK(body->body_class == BodyClass::active);
    const auto *item = find_item(s, v.host.id_of(0, v.c));
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->finality == Finality::none);
    BOOST_CHECK_EQUAL(item->count_in + item->count_out, 0U);
}

// Mutation: selecting state by epoch number, not prefix root, draws abstentions here and fails the
// recovery of G across epoch numbers 2 and 3.
BOOST_AUTO_TEST_CASE(T32_identical_overlays_with_different_epochs_reconcile_by_prefix) {
    const auto A = make_body(0x3201), B = make_body(0x3202), C = make_body(0x3203);
    const auto F = make_body(0x3204), G = make_body(0x3205);
    Host host(0x7432a0ULL);
    host.add_node(default_config(64, 1), tip_with({A, B}));
    host.add_node(default_config(64, 2), tip_with({A, B, C}));
    // Node 0: E_1=AB, E_2=C.
    auto left = honest_peers(host, 0, {A, B}, {A, B});
    require_frozen(host, 0, 1);
    set_claim(host, 0, *left.claim, {C}, {A, B, C});
    host.admit(0, C);
    require_frozen(host, 0, 2);
    BOOST_CHECK_EQUAL(host.stats(0).epoch, 3U);
    // Node 1: E_1=ABC.
    auto right = honest_peers(host, 1, {A, B, C}, {A, B, C});
    require_frozen(host, 1, 1);
    BOOST_CHECK_EQUAL(host.stats(1).epoch, 2U);
    BOOST_CHECK(host.stats(0).prefix_root == host.stats(1).prefix_root);
    BOOST_CHECK(host.stats(0).prefix_root == oracle_root(key_set({A, B, C})));
    // Both now work on F, and node 1 also holds G. The scripted peers track each node's own W.
    const auto left_cumulative = std::vector<TxHandle>{A, B, C, F};
    set_claim(host, 0, *left.claim, {F}, left_cumulative);
    set_claim(host, 1, *right.claim, {F, G}, {A, B, C, F, G});
    host.admit(0, F);
    host.admit(1, F);
    host.admit(1, G);
    host.connect(0, 1);
    const auto isolated_before = host.stats(0).counters.prefix_isolated_rounds;
    host.observe([&](const Observation &o) {
        for (const auto &slot : o.after.round.slots) {
            BOOST_CHECK(slot.cause != TerminalCause::abstain_behind_epoch);
            BOOST_CHECK(slot.cause != TerminalCause::abstain_prefix_mismatch);
        }
    });
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_record(h.stats(0), h.id_of(0, G)) != nullptr || h.truth(0).contains(h.id_of(0, G)); },
                                 host.now() + 10000000));
    BOOST_CHECK(host.truth(1).contains(host.id_of(1, G)));
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.truth(0).contains(h.id_of(0, G)); }, host.now() + 10000000));
    BOOST_CHECK_EQUAL(host.stats(0).counters.prefix_isolated_rounds, isolated_before);
    BOOST_CHECK(host.ledger(0).reports.empty());
    BOOST_CHECK(host.ledger(1).reports.empty());
}

namespace {
struct Captured {
    std::vector<oracle_wire::Message> replies;
};
PeerId capture_peer(Host &host, NodeId node, std::shared_ptr<Captured> captured) {
    return host.connect_wire(node, [captured](const WireInput &input) -> std::vector<WireReply> {
        const auto parsed = oracle_wire::parse(input.bytes);
        if (parsed.verdict == oracle_wire::Verdict::ok && !std::holds_alternative<oracle_wire::Poll>(*parsed.message)) {
            captured->replies.push_back(*parsed.message);
        }
        return {};
    });
}
} // namespace

// Mutation: rejecting on the epoch hint fails the own-prefix and historical polls at epoch 99; choosing
// the reason by prefix alone fails behind_epoch; a responder editing the header fails the echo.
BOOST_AUTO_TEST_CASE(T32_abstention_reason_follows_the_epoch_hint_and_state_selection_does_not) {
    const auto A = make_body(0x3211), B = make_body(0x3212);
    Host host(0x7433ULL);
    host.add_node(default_config(64), tip_with({A, B}));
    auto scripted = honest_peers(host, 0, {A, B}, {A, B});
    require_frozen(host, 0, 1);
    const auto base = host.stats(0);
    BOOST_REQUIRE_EQUAL(base.epoch, 2U);
    const auto own_prefix = base.prefix_root;
    const auto historical_prefix = oracle_root({});
    const auto unknown_prefix = filled(0x5c);
    const auto ids = std::set<ShortId>{host.id_of(0, A), host.id_of(0, B)};
    const auto ask = [&](oracle_wire::Header header, const std::optional<Root> &root = std::nullopt) {
        auto captured = std::make_shared<Captured>();
        const auto peer = capture_peer(host, 0, captured);
        auto poll = make_poll(base, 7, ids);
        poll.header = header;
        if (root) poll.root = *root;
        host.inject(0, peer, oracle_wire::encode(poll));
        host.run_for(2000);
        BOOST_REQUIRE_EQUAL(captured->replies.size(), 1U);
        return std::make_pair(captured->replies[0], poll);
    };
    const auto header = [&](const Root &prefix, std::uint64_t epoch) {
        oracle_wire::Header out;
        out.tip = base.tip_context;
        out.epoch = epoch;
        out.prefix = prefix;
        out.poll_id = 7;
        return out;
    };
    const auto check_abstain = [&](const oracle_wire::Message &reply, std::uint8_t reason, const oracle_wire::Header &asked) {
        const auto *abstain = std::get_if<oracle_wire::Abstain>(&reply);
        BOOST_REQUIRE(abstain != nullptr);
        BOOST_CHECK_EQUAL(abstain->reason, reason);
        BOOST_CHECK(abstain->header == asked);
    };
    // An unknown prefix: the epoch hint picks the reason.
    {
        const auto asked = header(unknown_prefix, 99);
        check_abstain(ask(asked).first, oracle_wire::BEHIND_EPOCH, asked);
    }
    for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{2}}) {
        const auto asked = header(unknown_prefix, epoch);
        check_abstain(ask(asked).first, oracle_wire::PREFIX_MISMATCH, asked);
    }
    // A wrong tip comes before state selection.
    {
        auto asked = header(own_prefix, 2);
        asked.tip[0] ^= 0xff;
        check_abstain(ask(asked).first, oracle_wire::TIP_MISMATCH, asked);
    }
    // A known prefix selects its state whatever the hint says, and the reply echoes the hint.
    for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{99}}) {
        const auto asked = header(own_prefix, epoch);
        const auto [reply, poll] = ask(asked);
        BOOST_CHECK(!std::holds_alternative<oracle_wire::Abstain>(reply));
        BOOST_CHECK(std::visit([](const auto &m) -> oracle_wire::Header {
            if constexpr (std::is_same_v<std::decay_t<decltype(m)>, oracle_wire::Poll>) return {};
            else return m.header;
        }, reply) == asked);
    }
    // The historical state: raw and candidates IDs(E_1), root ρ(O_1), and no exclusions.
    for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{99}}) {
        const auto asked = header(historical_prefix, epoch);
        const auto [reply, poll] = ask(asked, oracle_root(key_set({A, B})));
        const auto *match = std::get_if<oracle_wire::Match>(&reply);
        BOOST_REQUIRE(match != nullptr);
        BOOST_CHECK(match->header == asked);
        const std::vector<std::uint64_t> sorted_ids(ids.begin(), ids.end());
        BOOST_CHECK(match->proof == snowstorm_v2_oracle::candidate_proof(poll.nonce, sorted_ids));
    }
    // Serving all of that created no record, vote or fetch.
    const auto after = host.stats(0);
    BOOST_CHECK(after.records.empty());
    BOOST_CHECK(host.ledger(0).reports.empty());
    (void)scripted;
}

// §6.11's first row, on a quiet network: K=D=7 and 200 ms links. Mutation: a node with no path back keeps its
// prefix, and fails the wait. A rewritten batch fails the first batch's root. A penalty for a prefix split fails the
// reports.
BOOST_AUTO_TEST_CASE(T32_a_node_that_froze_a_subset_appends_and_reaches_its_peers_root) {
    const auto A = make_body(0x3221), B = make_body(0x3222), C = make_body(0x3223);
    Host host(0x7434ULL);
    host.add_node(default_config(64, 1), tip_with({A, B}));
    for (std::uint64_t i = 2; i <= MIN_NODES; ++i) host.add_node(default_config(64, i), tip_with({A, B, C}));
    std::vector<Peers> scripted;
    scripted.push_back(honest_peers(host, 0, {A, B}, {A, B}));
    for (NodeId n = 1; n < MIN_NODES; ++n) scripted.push_back(honest_peers(host, n, {A, B, C}, {A, B, C}));
    for (NodeId n = 0; n < MIN_NODES; ++n) require_frozen(host, n, 1);
    const auto first = host.stats(0).batches.front();
    LinkOptions link;
    link.delay = 100000;
    link.initial_rtt = 200000;
    for (NodeId a = 0; a < MIN_NODES; ++a) {
        for (NodeId b = a + 1; b < MIN_NODES; ++b) host.connect(a, b, link);
    }
    for (NodeId n = 0; n < MIN_NODES; ++n) {
        for (const auto peer : scripted[n].ids) host.disconnect_peer(n, peer);
    }
    const auto target = oracle_root(key_set({A, B, C}));
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(0).batches.size() == 2 && h.stats(0).batches.back().overlay_root == target; }, host.now() + 180000000));
    const auto s = host.stats(0);
    BOOST_CHECK(s.batches.front().overlay_root == first.overlay_root);
    BOOST_CHECK(s.prefix_root == target);
    BOOST_CHECK(host.truth(0).contains(host.id_of(0, C)));
    BOOST_CHECK_GE(s.counters.catchup_rounds, 1U);
    for (NodeId n = 0; n <= 3; ++n) {
        BOOST_CHECK(host.stats(n).prefix_root == target);
        for (const auto &report : host.ledger(n).reports) BOOST_ERROR("a prefix split drew a report: " << static_cast<unsigned>(report.reason));
    }
}

namespace {
/** §13's population: 40 nodes, 39 peers each at K=37. Each node starts with one side of the pair and with
 * every body of `others`. The other side reaches it by a fetch that its host keeps, which the core can't
 * tell from an admission (§1.5 item 11). */
struct Split {
    Host host;
    TxHandle one, other;
    std::vector<TxHandle> others;
    std::size_t nodes;
    Split(std::uint64_t seed, std::size_t nodes_, std::size_t first_side, std::size_t common)
        : host(seed, HostOptions{false, false}), one(make_body(seed)), other(make_conflict(seed + 1, one)), nodes(nodes_) {
        for (std::size_t i = 0; i < common; ++i) others.push_back(make_body(seed + 2 + i));
        for (NodeId n = 0; n < nodes; ++n) {
            auto held = others;
            held.push_back(n < first_side ? one : other);
            host.add_node(default_config(64, seed * 1000003 + n), tip_with(held));
        }
        for (NodeId a = 0; a < nodes; ++a) {
            for (NodeId b = a + 1; b < nodes; ++b) host.connect(a, b);
        }
    }
    bool frozen(NodeId n) const { return !host.ledger(n).frozen.empty(); }
    bool batch_has(NodeId n, const TxHandle &body) const {
        for (const auto &batch : host.ledger(n).frozen) {
            for (const auto &member : batch.batch) {
                if (member.key == key_of(body)) return true;
            }
        }
        return false;
    }
    /** Every listed body in some batch at every node, or the deadline. Only bodies, not the pair. */
    bool others_frozen_everywhere(Time deadline) {
        return host.run_until(
            [&](const Host &) {
                for (NodeId n = 0; n < nodes; ++n) {
                    for (const auto &body : others) {
                        if (!batch_has(n, body)) return false;
                    }
                }
                return true;
            },
            deadline, 200000000);
    }
};
} // namespace

// Mutation: a node stalling on a pair that won't resolve fails the common body's freeze. A node with
// both bodies in W fails the audit on every call. Freezing the side away from an 80/20 majority fails
// the batch check. Stated population, K=37 and a fixture with others in W; no simulated rate is pinned.
BOOST_AUTO_TEST_CASE(T33_stated_splits_flip_or_exit_contested_and_other_items_freeze, SNOWSTORM_SIM) {
    for (const std::size_t first_side : {std::size_t{36}, std::size_t{26}, std::size_t{20}}) { // 90/10, 65/35, even.
        BOOST_TEST_CONTEXT("first side " << first_side) {
            Split split(0x7433a0ULL + first_side, 40, first_side, 1);
            BOOST_REQUIRE(split.others_frozen_everywhere(300000000));
            for (NodeId n = 0; n < split.nodes; ++n) {
                const auto stats = split.host.stats(n);
                // §8.5 per node: never both bodies frozen or effective at one node.
                BOOST_CHECK(!(split.batch_has(n, split.one) && split.batch_has(n, split.other)));
                const auto *one = find_body(stats, key_of(split.one));
                const auto *other = find_body(stats, key_of(split.other));
                if (one && other) BOOST_CHECK(!(one->effective_in && other->effective_in));
                BOOST_CHECK(stats.rejected.empty());
                BOOST_CHECK(split.host.ledger(n).reports.empty());
            }
            // The flip: where one side leads, the minority takes it, and nobody freezes the other.
            // At the even split, either side may win or the pair may go contested, per node.
            if (first_side != 20) {
                BOOST_CHECK(split.host.run_until(
                    [&](const Host &) {
                        for (NodeId n = 0; n < split.nodes; ++n) {
                            if (!split.batch_has(n, split.one)) return false;
                        }
                        return true;
                    },
                    split.host.now() + 300000000, 200000000));
                for (NodeId n = 0; n < split.nodes; ++n) BOOST_CHECK(!split.batch_has(n, split.other));
            }
        }
    }
}

// Mutation: a tip that keeps the old pair's state, or a mark that outlives it, fails the recovery. A node
// holding both bodies in one batch fails the first check.
BOOST_AUTO_TEST_CASE(T33_pair_alone_freezes_at_most_one_side_per_node_and_the_next_tip_recovers, SNOWSTORM_SIM) {
    Split split(0x7433c0ULL, 40, 20, 0);
    split.host.run_for(60000000, 200000000);
    for (NodeId n = 0; n < split.nodes; ++n) BOOST_CHECK(!(split.batch_has(n, split.one) && split.batch_has(n, split.other)));
    const auto tip = tip_with({split.one}, 1);
    for (NodeId n = 0; n < split.nodes; ++n) {
        split.host.mutable_ledger(n).clear();
        split.host.change_tip(n, tip);
    }
    BOOST_REQUIRE(split.host.run_until(
        [&](const Host &) {
            for (NodeId n = 0; n < split.nodes; ++n) {
                if (!split.frozen(n)) return false;
            }
            return true;
        },
        split.host.now() + 300000000, 200000000));
    for (NodeId n = 0; n < split.nodes; ++n) BOOST_CHECK(split.host.ledger(n).frozen.front().overlay_root == oracle_root(key_set({split.one})));
}

BOOST_AUTO_TEST_SUITE_END()
