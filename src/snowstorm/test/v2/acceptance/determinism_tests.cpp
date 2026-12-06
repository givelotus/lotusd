// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T15 and the host's transport and body-service behaviour, on typed apply().
//
// The v1 Host_* cases ran on two nodes. A node is off below 37 peers (§8.1), so these run on 38 live nodes with the
// same transport and body assertions. Node 0 holds {c} and nodes 1 to 37 hold {c,x} from their first cut, which gives
// node 0 one body to recover. Each donor can be tried, so a count that v1 made once per run is made once per fetch
// token here. A disconnect leaves a node below 37 for the rest of its tip, so no round opens there (§8.1).
#include "fixture_v2.h"
#include "../../oracle/model.h"
#include "../oracle/common.h"
#include <algorithm>
#include <cstdlib>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>

namespace {
using snowstorm::Bytes;
using snowstorm::ByteSpan;
using snowstorm::FetchId;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::RemovalReason;
using snowstorm::ShortId;
using snowstorm::Time;
using snowstorm::TipContext;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
namespace o = snowstorm_v2_oracle;
namespace ow = snowstorm_v2_oracle::wire;

/** What the core has been told: the journal model's live IDs. */
std::set<ShortId> projected(const Host &h, NodeId n) {
    std::set<ShortId> out;
    for (const auto &[key, body] : h.journal_model(n).live()) out.insert(body.id);
    return out;
}

/** 38 nodes, with node 0 lacking x. Nothing moves until connect(). */
struct Recovery {
    TxHandle c, x;
    Host h;
    std::vector<Connection> links;
    explicit Recovery(std::uint64_t seed, HostOptions options = HostOptions{false, true})
        : c(make_body(seed * 4 + 1)), x(make_body(seed * 4 + 2)), h(seed, options) {
        h.add_node(default_config(128, seed + 1), tip_with({c}));
        for (NodeId n = 1; n < MIN_NODES; ++n) h.add_node(default_config(128, seed + 1 + n), tip_with({c, x}));
    }
    void connect(LinkOptions link = {}) {
        for (NodeId a = 0; a < MIN_NODES; ++a) {
            for (NodeId b = a + 1; b < MIN_NODES; ++b) links.push_back(h.connect(a, b, link));
        }
    }
    /** Node 0's link to the donor it fetched from. */
    Connection donor_link(PeerId peer) const {
        for (const auto &l : links) {
            if (l.left == 0 && l.left_peer == peer) return l;
        }
        throw std::logic_error("no such donor link");
    }
    /** Ends every way node 0 could start another fetch. */
    void isolate_recovering_node() {
        for (const auto &l : links) {
            if (l.left == 0) h.disconnect(l);
        }
    }
};

/** A correlated abstention for a poll this test saw leave. */
Bytes abstain_for(const WireInput &input) {
    const auto parsed = ow::parse(input.bytes);
    BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
    return ow::encode(ow::Abstain{std::get<ow::Poll>(*parsed.message).header, ow::RESOURCE_LIMITED});
}
bool is_poll(ByteSpan bytes) {
    const auto parsed = ow::parse(bytes);
    return parsed.verdict == ow::Verdict::ok && std::holds_alternative<ow::Poll>(*parsed.message);
}

/** Byte-identical over apply, including a freeze and a recovery. Each of five nodes lacks three
 * bodies the other four hold, so all five recover, and the 10% link loss exercises the same
 * paths as v1. */
Bytes deterministic_transcript(bool write) {
    constexpr std::uint64_t seed = 0x715deadbeef;
    std::vector<std::vector<TxHandle>> own(MIN_NODES);
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        for (unsigned j = 0; j < 3; ++j) own[i].push_back(make_body(100 * i + j + 1));
    }
    Host host(seed, HostOptions{false, true});
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        std::vector<TxHandle> held;
        for (std::size_t other = 0; other < MIN_NODES; ++other) {
            if (other != i) held.insert(held.end(), own[other].begin(), own[other].end());
        }
        host.add_node(default_config(128, seed + i), tip_with(held));
    }
    std::vector<Connection> links;
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        for (std::size_t j = i + 1; j < MIN_NODES; ++j) links.push_back(host.connect(i, j, LinkOptions{750, 100, 100000, 1000}));
    }
    BOOST_REQUIRE(host.run_until(
        [](const Host &h) {
            for (NodeId n = 0; n < h.size(); ++n) {
                if (h.truth(n).size() != 3 * MIN_NODES) return false;
            }
            return true;
        },
        120000000, 8000000));
    // A qualifying run is out of reach at 10% loss (T16's comment gives the means), so recovery runs
    // lossy and the freeze this transcript must contain runs with the loss lifted.
    for (const auto &link : links) host.set_link(link, LinkOptions{750, 100, 0, 1000});
    BOOST_REQUIRE(host.run_until(
        [](const Host &h) {
            for (NodeId n = 0; n < h.size(); ++n) {
                if (!h.ledger(n).frozen.empty()) return true;
            }
            return false;
        },
        host.now() + 120000000, 8000000));
    for (const auto &link : links) host.set_link(link, LinkOptions{750, 100, 100000, 1000});
    host.run_for(2000000, 2000000);
    host.audit();
    BOOST_REQUIRE(host.equal_truth());
    BOOST_REQUIRE_EQUAL(host.truth(0).size(), 3 * MIN_NODES);
    for (NodeId n = 0; n < MIN_NODES; ++n) BOOST_REQUIRE(!host.ledger(n).fetches.empty());

    host.disconnect(links.front());
    host.connect(0, 1, LinkOptions{1500, 200, 100000, 1000});
    const auto y = make_body(999);
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        auto bodies = host.bodies(i);
        if (i != 4) bodies.push_back(y);
        host.change_tip(i, tip_with(bodies, 1));
    }
    BOOST_REQUIRE(host.run_until([](const Host &h) { return h.truth(4).size() == 3 * MIN_NODES + 1; }, host.now() + 60000000, 8000000));
    host.run_for(2000000, 2000000);
    host.audit();
    BOOST_REQUIRE(host.equal_truth());
    BOOST_REQUIRE_EQUAL(host.truth(0).size(), 3 * MIN_NODES + 1);
    BOOST_REQUIRE_GT(host.traffic().dropped, 0U);
    BOOST_REQUIRE_GT(host.traffic().delivered, 0U);
    BOOST_REQUIRE(!host.transcript().bytes().empty());
    if (write) host.transcript().write_from_environment();
    return host.transcript().bytes();
}

struct HostRun {
    Bytes transcript, actions;
    std::vector<std::set<ShortId>> actual, projected;
    std::vector<std::vector<TxHash>> hashes;
    Traffic traffic;
};
/** Nodes 0 and 1 each lack one body the other holds; nodes 2 and 3 hold both. */
HostRun observation_run(HostOptions options, const std::function<void(Host &)> &configure = {}) {
    constexpr std::uint64_t seed = 0x7150b5e;
    Host host(seed, options);
    if (configure) configure(host);
    Transcript actual_actions;
    host.observe_actions([&](NodeId node, Time time, std::string_view, std::span<const Action> actions) {
        for (const auto &a : actions) actual_actions.action(node, time, a);
    });
    const auto c = make_body(150000), x = make_body(150001), y = make_body(150002);
    host.add_node(default_config(128, seed + 1), tip_with({c, y}));
    host.add_node(default_config(128, seed + 2), tip_with({c, x}));
    host.add_node(default_config(128, seed + 3), tip_with({c, x, y}));
    for (std::uint64_t n = 4; n <= MIN_NODES; ++n) host.add_node(default_config(128, seed + n), tip_with({c, x, y}));
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        for (std::size_t j = 0; j < i; ++j) host.connect(i, j);
    }
    host.run_for(200000, 1000000);
    if (options.observation_mode == ObservationMode::full_every_call) host.audit();
    BOOST_REQUIRE(host.equal_truth());
    BOOST_REQUIRE_EQUAL(host.truth(0).size(), 3U);
    HostRun run;
    run.transcript = host.transcript().bytes();
    run.actions = actual_actions.bytes();
    run.traffic = host.traffic();
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        run.actual.push_back(host.truth(i));
        run.projected.push_back(projected(host, i));
        BOOST_CHECK(run.actual.back() == run.projected.back());
        std::vector<TxHash> hashes;
        for (const auto &body : host.bodies(i)) hashes.push_back(body->tx_hash());
        std::sort(hashes.begin(), hashes.end());
        run.hashes.push_back(std::move(hashes));
    }
    BOOST_REQUIRE(!run.actions.empty());
    BOOST_REQUIRE(!run.transcript.empty());
    return run;
}
void require_same_run(const HostRun &a, const HostRun &b) {
    BOOST_CHECK_EQUAL_COLLECTIONS(a.actions.begin(), a.actions.end(), b.actions.begin(), b.actions.end());
    BOOST_CHECK_EQUAL_COLLECTIONS(a.transcript.begin(), a.transcript.end(), b.transcript.begin(), b.transcript.end());
    BOOST_CHECK(a.actual == b.actual);
    BOOST_CHECK(a.projected == b.projected);
    BOOST_CHECK(a.hashes == b.hashes);
    BOOST_CHECK_EQUAL(a.traffic.sent, b.traffic.sent);
    BOOST_CHECK_EQUAL(a.traffic.delivered, b.traffic.delivered);
    BOOST_CHECK_EQUAL(a.traffic.dropped, b.traffic.dropped);
    BOOST_CHECK_EQUAL(a.traffic.bytes, b.traffic.bytes);
    BOOST_CHECK_EQUAL(a.traffic.calls, b.traffic.calls);
}

struct BodyEvent {
    TrafficClass traffic_class;
    DeliveryStage stage;
    ApplicationDisposition disposition;
    std::uint64_t packet;
    std::optional<FetchId> token;
    Time time;
    std::optional<Time> arrival;
    std::size_t bytes;
    std::optional<BodyStatus> result;
    std::optional<std::uint64_t> parent;
    std::optional<NodeId> sender, receiver;
    NodeId local_node;
    PeerId local_peer;
    std::uint64_t generation;
    std::optional<ShortId> item;
    TipContext tip;
    Bytes payload;
    bool operator==(const BodyEvent &) const = default;
};
BodyServicePolicy body_policy(Time timeout = 10000, Time service = 20, Time admission = 0) {
    BodyServicePolicy policy;
    policy.timeout = timeout;
    policy.max_payload_bytes = 256;
    policy.request_bytes = [](const BodyFetchContext &) { return Bytes(17, 0x51); };
    policy.serve = [=](const BodyRequestDelivery &delivery) {
        BodyResponsePlan plan;
        plan.bytes = Bytes(64, 0x52);
        plan.service_delay = service;
        plan.result.result_delay = 0;
        plan.result.admission_delay = admission;
        if (delivery.available_body) {
            plan.result.body = delivery.available_body;
            plan.result.body_tx_hash = delivery.available_body->tx_hash();
            plan.result.status = BodyStatus::admitted;
            plan.result.binding = BodyBinding::matched;
        } else {
            plan.result.status = BodyStatus::not_found;
            plan.result.binding = BodyBinding::unbound;
        }
        return plan;
    };
    return policy;
}
void collect_body(Host &host, std::vector<BodyEvent> &events) {
    host.observe_delivery([&events](const DeliveryObservation &d) {
        BOOST_CHECK_EQUAL(d.byte_count, d.bytes.size());
        events.push_back({d.traffic_class, d.stage, d.disposition, d.packet_id, d.fetch_id, d.time, d.scheduled_arrival,
                          d.byte_count, d.result, d.parent_packet_id, d.sender, d.receiver, d.local_node, d.local_peer,
                          d.connection_generation, d.item, d.tip, Bytes(d.bytes.begin(), d.bytes.end())});
    });
}
/** Exactly one terminal per token. A token offered less than `timeout` before `now` may still
 * be running, so it owes at most one. */
void exactly_one_terminal_per_token(const std::vector<BodyEvent> &events, Time now = std::numeric_limits<Time>::max(), Time timeout = 0) {
    // Tokens are unique per node only (§7.3), so each is keyed by its requesting node.
    using Token = std::pair<NodeId, FetchId>;
    const auto token_of = [](const BodyEvent &e) {
        // A response's packet, and a result delivered through it, belong to the donor's end.
        const auto requester = e.traffic_class == TrafficClass::body_request ? e.local_node : e.receiver.value_or(e.local_node);
        return Token{requester, *e.token};
    };
    std::map<Token, Time> issued;
    std::map<Token, unsigned> results, admissions;
    std::map<Token, std::uint64_t> requests;
    std::set<std::uint64_t> packets;
    for (const auto &e : events) {
        if (e.stage == DeliveryStage::offered) {
            BOOST_CHECK_NE(e.packet, 0U);
            BOOST_CHECK(packets.insert(e.packet).second);
            BOOST_CHECK_EQUAL(e.generation, e.local_peer);
        }
        if (e.traffic_class == TrafficClass::body_request && e.stage == DeliveryStage::offered) {
            BOOST_REQUIRE(e.token);
            issued[token_of(e)] = e.time;
            requests[token_of(e)] = e.packet;
        }
        if (e.traffic_class == TrafficClass::body_response && e.stage == DeliveryStage::offered) {
            BOOST_REQUIRE(e.token);
            BOOST_REQUIRE(e.parent);
            BOOST_CHECK_EQUAL(*e.parent, requests.at(token_of(e)));
        }
        if (e.stage == DeliveryStage::result_callback) {
            BOOST_REQUIRE(e.token);
            ++results[token_of(e)];
        }
        if (e.stage == DeliveryStage::admission_callback) {
            BOOST_REQUIRE(e.token);
            ++admissions[token_of(e)];
        }
    }
    BOOST_REQUIRE(!issued.empty());
    for (const auto &[token, offered] : issued) {
        if (now == std::numeric_limits<Time>::max() || offered + timeout < now) BOOST_CHECK_EQUAL(results[token], 1U);
        else BOOST_CHECK_LE(results[token], 1U);
        BOOST_CHECK_LE(admissions[token], 1U);
    }
}
bool scheduled_phase(const std::vector<BodyEvent> &events, TrafficClass phase) {
    return std::any_of(events.begin(), events.end(), [&](const BodyEvent &e) { return e.traffic_class == phase && e.stage == DeliveryStage::scheduled; });
}
HostOptions light_options() {
    HostOptions light;
    light.retain_observations = false;
    light.retain_transcript = true;
    light.observation_mode = ObservationMode::simulation_observation;
    return light;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a node reading an address-dependent order, or an unseeded clock, fails the byte comparison.
BOOST_AUTO_TEST_CASE(T15_same_process_full_transcript) {
    const auto a = deterministic_transcript(false);
    const auto b = deterministic_transcript(false);
    BOOST_CHECK_EQUAL_COLLECTIONS(a.begin(), a.end(), b.begin(), b.end());
}
// Mutation: per-process hash seeding or ASLR-ordered iteration passes in one process and fails across two.
BOOST_AUTO_TEST_CASE(T15_transcript_process) {
    // Ordinary full-suite runs also exercise this scenario. The process checker sets the path
    // and compares the complete artifacts of independent runs.
    const bool output_requested = std::getenv("SNOWSTORM_TRANSCRIPT_FILE") != nullptr;
    const auto bytes = deterministic_transcript(output_requested);
    BOOST_REQUIRE(!bytes.empty());
}
BOOST_AUTO_TEST_CASE(Host_observation_mode_preserves_actual_actions_and_truth) {
    const HostOptions full{false, true};
    const auto a = observation_run(full);
    const auto b = observation_run(light_options());
    require_same_run(a, b);
    BOOST_CHECK_GT(a.traffic.audits, 0U);
    BOOST_CHECK_GT(a.traffic.decode_checks, 0U);
    BOOST_CHECK_EQUAL(b.traffic.audits, 0U);
    BOOST_CHECK_EQUAL(b.traffic.decode_checks, 0U);
}
BOOST_AUTO_TEST_CASE(Host_fixed_transport_policy_preserves_default_delivery) {
    const auto absent = observation_run(HostOptions{false, true});
    std::uint64_t calls = 0;
    const auto fixed = observation_run(HostOptions{false, true}, [&](Host &h) {
        h.set_transport_policy([&](const TransportInput &input) {
            ++calls;
            BOOST_CHECK(!input.from_wire_peer);
            BOOST_REQUIRE(input.sender.has_value());
            BOOST_REQUIRE(input.receiver.has_value());
            BOOST_REQUIRE(input.receiver_peer.has_value());
            BOOST_CHECK(!input.bytes.empty());
            return TransportDecision{500, false};
        });
    });
    BOOST_CHECK_GT(calls, 0U);
    require_same_run(absent, fixed);
}
BOOST_AUTO_TEST_CASE(Host_transport_policy_directed_byte_queue_and_reverse_reply_loss) {
    using Direction = std::tuple<NodeId, PeerId, bool>;
    Recovery r(0x715b17e);
    Host &h = r.h;
    std::map<Direction, Time> free_at;
    std::map<Direction, std::uint64_t> ordinals;
    std::multiset<std::pair<NodeId, Time>> expected_messages, expected_reverse;
    std::multiset<std::tuple<NodeId, PeerId, Time, Bytes>> expected_wire, expected_ready;
    std::set<std::size_t> payload_sizes;
    std::uint64_t honest_calls = 0, outbound_wire_calls = 0, reverse_calls = 0;
    std::uint64_t policy_drops = 0, queued = 0, received_messages = 0, received_wire = 0;
    std::uint64_t reverse_drop = 0, reverse_delivery = 0;
    h.set_transport_policy([&](const TransportInput &input) {
        BOOST_REQUIRE(!input.bytes.empty());
        payload_sizes.insert(input.bytes.size());
        const Direction direction{input.local_node, input.local_peer, input.from_wire_peer};
        const Time start = std::max(input.now, free_at[direction]);
        if (start > input.now) ++queued;
        // Independent per-directed-link serializer: 20us/byte plus 20us propagation.
        free_at[direction] = start + Time(input.bytes.size()) * 20;
        const Time delay = free_at[direction] - input.now + 20;
        const auto ordinal = ++ordinals[direction];
        const bool drop = input.from_wire_peer ? ordinal % 3 == 0 : ordinal % 7 == 0;
        if (drop) ++policy_drops;
        if (input.from_wire_peer) {
            ++reverse_calls;
            const auto ready = expected_ready.find({input.local_node, input.local_peer, input.now, Bytes(input.bytes.begin(), input.bytes.end())});
            BOOST_REQUIRE(ready != expected_ready.end());
            expected_ready.erase(ready);
            if (drop) ++reverse_drop;
            BOOST_CHECK(!input.sender.has_value());
            BOOST_REQUIRE(input.receiver.has_value());
            BOOST_CHECK_EQUAL(*input.receiver, input.local_node);
            BOOST_REQUIRE(input.receiver_peer.has_value());
            BOOST_CHECK_EQUAL(*input.receiver_peer, input.local_peer);
            BOOST_CHECK_EQUAL(input.bytes[1], static_cast<unsigned>(ow::ABSTAIN));
            if (!drop) {
                expected_messages.insert({*input.receiver, input.now + delay});
                expected_reverse.insert({*input.receiver, input.now + delay});
            }
        } else {
            BOOST_REQUIRE(input.sender.has_value());
            BOOST_CHECK_EQUAL(*input.sender, input.local_node);
            if (input.receiver) {
                ++honest_calls;
                BOOST_REQUIRE(input.receiver_peer.has_value());
                if (!drop) expected_messages.insert({*input.receiver, input.now + delay});
            } else {
                ++outbound_wire_calls;
                BOOST_CHECK(!input.receiver_peer.has_value());
                if (!drop) expected_wire.insert({input.local_node, input.local_peer, input.now + delay, Bytes(input.bytes.begin(), input.bytes.end())});
            }
        }
        return TransportDecision{delay, drop};
    });
    h.observe_actions([&](NodeId node, Time now, std::string_view call, std::span<const Action>) {
        if (call != "message") return;
        const auto expected = expected_messages.find({node, now});
        BOOST_REQUIRE(expected != expected_messages.end());
        expected_messages.erase(expected);
        const auto reverse = expected_reverse.find({node, now});
        if (reverse != expected_reverse.end()) {
            expected_reverse.erase(reverse);
            ++reverse_delivery;
        }
        ++received_messages;
    });
    // The link options would drop everything: the policy alone decides.
    r.connect(LinkOptions{999999, 0, 1000000, 1000});
    h.connect_wire(0, [&](const WireInput &input) {
        const auto expected = expected_wire.find({input.node, input.peer, input.time, input.bytes});
        BOOST_REQUIRE(expected != expected_wire.end());
        expected_wire.erase(expected);
        ++received_wire;
        std::vector<WireReply> out;
        if (is_poll(input.bytes)) {
            auto bytes = abstain_for(input);
            expected_ready.insert({input.node, input.peer, input.time + 17, bytes});
            out.push_back({std::move(bytes), 17});
        }
        return out;
    }, LinkOptions{999999, 0, 1000000, 1000});
    h.run_for(200000, 1000000);
    BOOST_CHECK_GT(honest_calls, 0U);
    BOOST_CHECK_GT(outbound_wire_calls, 0U);
    BOOST_CHECK_GT(reverse_calls, 0U);
    BOOST_CHECK_GT(reverse_drop, 0U);
    BOOST_CHECK_GT(reverse_delivery, 0U);
    BOOST_CHECK_GT(policy_drops, 0U);
    BOOST_CHECK_GT(queued, 0U);
    BOOST_CHECK_GT(received_messages, 0U);
    BOOST_CHECK_GT(received_wire, 0U);
    BOOST_CHECK_GE(payload_sizes.size(), 2U);
    BOOST_CHECK_EQUAL(h.traffic().dropped, policy_drops);
    for (const auto &[node, at] : expected_messages) {
        (void)node;
        BOOST_CHECK_GT(at, h.now());
    }
    for (const auto &entry : expected_wire) BOOST_CHECK_GT(std::get<2>(entry), h.now());
    for (const auto &entry : expected_ready) BOOST_CHECK_GT(std::get<2>(entry), h.now());
    h.audit();
}
BOOST_AUTO_TEST_CASE(Host_transport_rejects_negative_and_overflow_delays_in_both_directions) {
    for (const Time delay : {Time{-1}, std::numeric_limits<Time>::max()}) {
        for (bool drop : {false, true}) {
            for (bool reverse : {false, true}) {
                Host h(0x715bad);
                h.advance_to(1); // max Time plus the current time necessarily overflows.
                h.add_node(default_config(128, 1), tip_with({make_body(1)}));
                std::uint64_t message_calls = 0;
                h.observe_actions([&](NodeId, Time, std::string_view call, std::span<const Action>) {
                    if (call == "message") ++message_calls;
                });
                h.set_transport_policy([&](const TransportInput &input) {
                    if (input.from_wire_peer == reverse) return TransportDecision{delay, drop};
                    return TransportDecision{0, false};
                });
                const auto attempt = [&] {
                    for (unsigned i = 0; i < MIN_PEERS; ++i) {
                        h.connect_wire(0, [](const WireInput &input) {
                            std::vector<WireReply> replies;
                            if (is_poll(input.bytes)) replies.push_back({abstain_for(input), 3});
                            return replies;
                        });
                    }
                    h.run_for(10000);
                };
                BOOST_CHECK_THROW(attempt(), std::runtime_error);
                BOOST_CHECK_EQUAL(message_calls, 0U);
            }
        }
    }
}
BOOST_AUTO_TEST_CASE(Host_default_seeded_nonzero_jitter_and_loss_matches_independent_draws) {
    constexpr std::uint64_t seed = 0;
    constexpr Time base_delay = 31, jitter_bound = 97;
    constexpr std::uint32_t loss_per_million = 300000;
    Host h(seed);
    h.add_node(default_config(128, 1), tip_with({make_body(1)}));
    o::SplitMix64 independent{seed};
    std::uint64_t loss_draws = 0, jitter_draws = 0, expected_drops = 0, delivered = 0;
    std::multiset<std::pair<Time, Bytes>> expected;
    std::set<Time> observed_jitters;
    h.observe_actions([&](NodeId node, Time now, std::string_view, std::span<const Action> actions) {
        BOOST_CHECK_EQUAL(node, 0U);
        for (const auto &a : actions) {
            const auto *send = std::get_if<Send>(&a);
            if (!send) continue;
            // A separate SplitMix64, with no access to the host's generator.
            const auto loss_draw = independent.next();
            if (loss_draws == 0) BOOST_CHECK_EQUAL(loss_draw, 0xe220a8397b1dcdafULL);
            ++loss_draws;
            if (loss_draw % 1000000 < loss_per_million) {
                ++expected_drops;
                continue;
            }
            const auto draw = independent.next();
            ++jitter_draws;
            const Time jitter = Time(draw % (static_cast<std::uint64_t>(jitter_bound) + 1));
            observed_jitters.insert(jitter);
            expected.insert({now + base_delay + jitter, send->bytes});
        }
    });
    const auto handler = [&](const WireInput &input) {
        const auto match = expected.find({input.time, input.bytes});
        BOOST_REQUIRE(match != expected.end());
        expected.erase(match);
        ++delivered;
        return std::vector<WireReply>{};
    };
    for (unsigned i = 0; i < MIN_PEERS; ++i) h.connect_wire(0, handler, LinkOptions{base_delay, jitter_bound, loss_per_million, 1000});
    h.run_for(100000, 1000000);
    BOOST_CHECK_GT(loss_draws, 10U);
    BOOST_CHECK_GT(jitter_draws, 0U);
    BOOST_CHECK_GT(expected_drops, 0U);
    BOOST_CHECK_GT(delivered, 0U);
    BOOST_CHECK_GT(observed_jitters.size(), 1U);
    BOOST_CHECK_EQUAL(h.traffic().sent, loss_draws);
    BOOST_CHECK_EQUAL(h.traffic().dropped, expected_drops);
    BOOST_CHECK_EQUAL(h.traffic().delivered, delivered);
    BOOST_CHECK_EQUAL(jitter_draws, delivered + expected.size());
    for (const auto &[at, bytes] : expected) {
        (void)bytes;
        BOOST_CHECK_GT(at, h.now());
    }
    h.audit();
}
BOOST_AUTO_TEST_CASE(Host_reverse_queue_reserves_in_service_ready_order) {
    Host h(0x7155e12);
    h.add_node(default_config(128, 1), tip_with({make_body(1)}));
    std::vector<PollId> creation_order, reservation_order;
    std::map<PollId, Time> expected_ready;
    std::vector<Time> expected_arrivals, actual_arrivals;
    Time free_at = 0;
    h.set_transport_policy([&](const TransportInput &input) {
        if (!input.from_wire_peer) return TransportDecision{0, false};
        const auto id = ow::poll_id_of(input.bytes);
        BOOST_REQUIRE(id.has_value());
        BOOST_REQUIRE(expected_ready.count(*id));
        BOOST_CHECK_EQUAL(input.now, expected_ready.at(*id));
        reservation_order.push_back(*id);
        const Time start = std::max(input.now, free_at);
        free_at = start + Time(input.bytes.size()) * 10;
        expected_arrivals.push_back(free_at);
        return TransportDecision{free_at - input.now, false};
    });
    h.observe_actions([&](NodeId, Time now, std::string_view call, std::span<const Action>) {
        if (call == "message") actual_arrivals.push_back(now);
    });
    bool emitted = false;
    const auto handler = [&](const WireInput &input) {
        std::vector<WireReply> replies;
        if (emitted || !is_poll(input.bytes)) return replies;
        const auto parsed = ow::parse(input.bytes);
        const auto &poll = std::get<ow::Poll>(*parsed.message);
        emitted = true;
        // Deliberately create the slow service first. Only the fast reply correlates to a live
        // slot, and the late one is harmless stale data.
        for (const auto [id, service] : {std::pair<PollId, Time>{poll.header.poll_id + 100000, 100}, std::pair<PollId, Time>{poll.header.poll_id, 2}}) {
            auto header = poll.header;
            header.poll_id = id;
            auto wire = ow::encode(ow::Abstain{header, ow::RESOURCE_LIMITED});
            BOOST_REQUIRE_EQUAL(wire.size(), 83U);
            creation_order.push_back(id);
            expected_ready.emplace(id, input.time + service);
            replies.push_back({std::move(wire), service});
        }
        return replies;
    };
    for (unsigned i = 0; i < MIN_PEERS; ++i) h.connect_wire(0, handler);
    h.run_for(2000, 100000);
    BOOST_REQUIRE_EQUAL(creation_order.size(), 2U);
    BOOST_REQUIRE_EQUAL(reservation_order.size(), 2U);
    BOOST_CHECK_EQUAL(reservation_order[0], creation_order[1]);
    BOOST_CHECK_EQUAL(reservation_order[1], creation_order[0]);
    // The polls leave at one time t. First readiness is t+2, and each 83-byte frame takes 830us.
    // The later readiness t+100 falls before the first transmission ends at t+832, so it queues.
    BOOST_REQUIRE_EQUAL(expected_arrivals.size(), 2U);
    BOOST_CHECK_EQUAL(expected_arrivals[1] - expected_arrivals[0], 830);
    BOOST_CHECK_EQUAL_COLLECTIONS(actual_arrivals.begin(), actual_arrivals.end(), expected_arrivals.begin(), expected_arrivals.end());
    h.audit();
}
BOOST_AUTO_TEST_CASE(Host_body_service_phase_loss_deadline_tie_and_late_once) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    using AD = ApplicationDisposition;
    constexpr Time timeout = 1000;
    // Request drop, response drop, exact deadline, one microsecond late, timely.
    for (unsigned scenario = 0; scenario < 5; ++scenario) {
        Recovery r(0x715b000 + scenario);
        Host &h = r.h;
        std::vector<BodyEvent> events;
        collect_body(h, events);
        unsigned serves = 0;
        h.set_transport_policy([&](const TransportInput &in) {
            if (in.traffic_class == TC::reconciliation) {
                BOOST_CHECK(!in.fetch_id);
                BOOST_CHECK(!in.tip_context);
                return TransportDecision{300, false};
            }
            BOOST_REQUIRE(in.fetch_id);
            BOOST_REQUIRE(in.tip_context);
            if (in.traffic_class == TC::body_request) return TransportDecision{10, scenario == 0};
            BOOST_CHECK(in.traffic_class == TC::body_response);
            return TransportDecision{scenario == 2 ? 970 : scenario == 3 ? 971 : 10, scenario == 1};
        });
        auto policy = body_policy(timeout, 20, 5);
        const auto serve = policy.serve;
        policy.serve = [&](const BodyRequestDelivery &in) {
            ++serves;
            return serve(in);
        };
        h.set_body_service_policy(policy);
        r.connect();
        h.run_for(20000, 1000000);
        exactly_one_terminal_per_token(events, h.now(), timeout);
        std::map<FetchId, Time> offered;
        unsigned results = 0, admissions = 0, timeouts = 0, arrivals = 0, drops = 0, settled = 0;
        for (const auto &e : events) {
            if (e.traffic_class == TC::body_request && e.stage == DS::offered) {
                offered[*e.token] = e.time;
                if (e.time + timeout < h.now()) ++settled;
            }
            if (e.stage == DS::result_callback) {
                ++results;
                BOOST_REQUIRE(e.result);
                BOOST_CHECK(*e.result == (scenario == 4 ? BodyStatus::admitted : BodyStatus::not_found));
                if (scenario != 4) BOOST_CHECK_EQUAL(e.time, offered.at(*e.token) + timeout);
            }
            if (e.stage == DS::admission_callback) ++admissions;
            if (e.stage == DS::terminal_timeout) ++timeouts;
            if (e.traffic_class == TC::body_response && e.stage == DS::arrived) {
                ++arrivals;
                if (scenario == 2 || scenario == 3) BOOST_CHECK(e.disposition == AD::expired);
            }
            if (e.traffic_class != TC::reconciliation && e.stage == DS::policy_drop) ++drops;
        }
        BOOST_REQUIRE_GE(settled, 1U);
        if (scenario == 4) {
            BOOST_CHECK_EQUAL(serves, 1U);
            BOOST_CHECK_EQUAL(results, 1U);
            BOOST_CHECK_EQUAL(timeouts, 0U);
        } else {
            BOOST_CHECK_GE(results, settled);
            BOOST_CHECK_EQUAL(timeouts, results);
            if (scenario == 0) {
                BOOST_CHECK_EQUAL(serves, 0U);
                BOOST_CHECK_EQUAL(drops, offered.size());
            } else {
                BOOST_CHECK_GE(serves, settled);
                BOOST_CHECK_LE(serves, offered.size());
            }
            if (scenario == 1) BOOST_CHECK_EQUAL(drops, serves);
            if (scenario >= 2) {
                BOOST_CHECK_EQUAL(drops, 0U);
                BOOST_CHECK_GE(arrivals, settled);
            }
        }
        BOOST_CHECK_EQUAL(admissions, scenario == 4 ? 1U : 0U);
        if (scenario < 2) BOOST_CHECK_EQUAL(arrivals, 0U);
        BOOST_CHECK_EQUAL(h.truth(0).size(), scenario == 4 ? 2U : 1U);
        // Once no fetch can start and every phase and deadline has drained, replacement is legal.
        r.isolate_recovering_node();
        h.run_for(10000, 1000000);
        BOOST_CHECK_NO_THROW(h.set_body_service_policy(std::nullopt));
    }
}
BOOST_AUTO_TEST_CASE(Host_body_cancellation_preserves_physical_arrivals_and_terminal_once) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    using AD = ApplicationDisposition;
    for (bool response_phase : {false, true}) {
        for (bool tip_change : {false, true}) {
            Recovery r(0x715ca11);
            Host &h = r.h;
            std::vector<BodyEvent> events;
            collect_body(h, events);
            unsigned serves = 0;
            h.set_transport_policy([&](const TransportInput &in) {
                if (in.traffic_class == TC::reconciliation) return TransportDecision{300, false};
                return TransportDecision{in.traffic_class == TC::body_request ? (response_phase ? 10 : 1000) : 1000, false};
            });
            auto policy = body_policy(2000, 20);
            const auto serve = policy.serve;
            policy.serve = [&](const BodyRequestDelivery &in) {
                ++serves;
                return serve(in);
            };
            h.set_body_service_policy(policy);
            r.connect();
            const auto phase = response_phase ? TC::body_response : TC::body_request;
            BOOST_REQUIRE(h.run_until([&](const Host &) { return scheduled_phase(events, phase); }, 10000));
            BOOST_CHECK_THROW(h.set_body_service_policy(std::nullopt), std::exception);
            BOOST_CHECK_THROW(h.set_transport_policy({}), std::exception);
            if (tip_change) h.change_tip(0, default_tip(1));
            else r.isolate_recovering_node();
            h.run_for(10000, 1000000);
            exactly_one_terminal_per_token(events);
            unsigned physically_arrived = 0;
            for (const auto &e : events) {
                if (e.traffic_class != phase || e.stage != DS::arrived) continue;
                ++physically_arrived;
                BOOST_CHECK(e.disposition == AD::canceled || e.disposition == AD::stale);
                BOOST_CHECK_EQUAL(e.bytes, response_phase ? 64U : 17U);
            }
            BOOST_CHECK_EQUAL(physically_arrived, 1U);
            BOOST_CHECK_EQUAL(serves, response_phase ? 1U : 0U);
            // Node 0 never held x. A new tip with an empty live set also drops c.
            BOOST_CHECK_EQUAL(h.truth(0).size(), tip_change ? 0U : 1U);
            BOOST_CHECK_NO_THROW(h.set_body_service_policy(std::nullopt));
        }
    }
}
BOOST_AUTO_TEST_CASE(Host_body_observer_noninterference_and_full_light_equivalence) {
    const auto baseline = observation_run(HostOptions{false, true});
    std::uint64_t observations = 0;
    const auto observed = observation_run(HostOptions{false, true}, [&](Host &h) {
        h.observe_delivery([&](const DeliveryObservation &) { ++observations; });
    });
    BOOST_CHECK_GT(observations, 0U);
    require_same_run(baseline, observed); // An absent body policy retains the defaults exactly.
    const auto configure = [](Host &h) {
        h.set_transport_policy([](const TransportInput &in) {
            return TransportDecision{in.traffic_class == TrafficClass::reconciliation ? 500 : 100, false};
        });
        h.set_body_service_policy(body_policy(10000, 50));
    };
    std::vector<BodyEvent> full_events, light_events;
    const auto full = observation_run(HostOptions{false, true}, [&](Host &h) {
        configure(h);
        collect_body(h, full_events);
    });
    const auto simulation = observation_run(light_options(), [&](Host &h) {
        configure(h);
        collect_body(h, light_events);
    });
    require_same_run(full, simulation);
    BOOST_CHECK(full_events == light_events);
}
BOOST_AUTO_TEST_CASE(Host_body_and_reconciliation_share_service_ready_directed_queue) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    using Direction = std::tuple<NodeId, PeerId, bool>;
    struct Offered {
        Direction direction;
        TC kind;
        Time ready, arrival;
        std::size_t bytes;
    };
    Recovery r(0x7150ee);
    Host &h = r.h;
    std::vector<BodyEvent> events;
    collect_body(h, events);
    std::vector<Offered> offered;
    std::map<Direction, Time> free_at;
    std::uint64_t body_contended = 0;
    h.set_transport_policy([&](const TransportInput &in) {
        const Direction key{in.local_node, in.local_peer, in.from_wire_peer};
        const Time start = std::max(in.now, free_at[key]);
        if (in.traffic_class != TC::reconciliation && start > in.now) ++body_contended;
        free_at[key] = start + Time(in.bytes.size()) * 10;
        const auto arrival = free_at[key] + 20;
        offered.push_back({key, in.traffic_class, in.now, arrival, in.bytes.size()});
        if (in.traffic_class == TC::body_response) {
            BOOST_REQUIRE(in.sender);
            BOOST_REQUIRE(in.receiver);
            BOOST_CHECK_NE(*in.sender, 0U);
            BOOST_CHECK_EQUAL(*in.receiver, 0U);
            BOOST_CHECK(!in.from_wire_peer);
        }
        return TransportDecision{arrival - in.now, false};
    });
    h.set_body_service_policy(body_policy(50000, 5000));
    r.connect();
    BOOST_REQUIRE(h.run_until([&](const Host &) {
        return std::any_of(events.begin(), events.end(), [](const BodyEvent &e) { return e.traffic_class == TC::body_request && e.stage == DS::arrived; });
    }, 40000));
    const Time request_time = h.now();
    const auto fetch = h.ledger(0).fetches.back();
    const auto donor_link = r.donor_link(fetch.peer);
    const NodeId donor = donor_link.right;
    h.advance_to(request_time + 4999);
    // A valid extra poll makes a reply ready one microsecond before the body service finishes,
    // on the same directed link, forcing real cross-class FIFO contention.
    const auto donor_state = h.stats(donor);
    ow::Poll extra;
    extra.header = {donor_state.tip_context, donor_state.epoch, donor_state.prefix_root, 0x715dddd};
    extra.nonce[0] = 1;
    extra.root[0] = 0x5a;
    extra.set_size = 0;
    extra.mode = 0;
    extra.n = 1;
    extra.cells = snowstorm_oracle::encode({}, 0, 1);
    h.inject(donor, donor_link.right_peer, ow::encode(extra));
    h.run_for(100000, 1000000);
    BOOST_REQUIRE_EQUAL(h.truth(0).size(), 2U);
    exactly_one_terminal_per_token(events);
    const auto response = std::find_if(offered.begin(), offered.end(), [](const Offered &e) { return e.kind == TC::body_response; });
    BOOST_REQUIRE(response != offered.end());
    std::optional<Time> request_arrival;
    for (const auto &e : events) {
        if (e.traffic_class == TC::body_request && e.stage == DS::arrived) request_arrival = e.time;
    }
    BOOST_REQUIRE(request_arrival);
    BOOST_CHECK_EQUAL(response->ready, *request_arrival + 5000);
    BOOST_CHECK(std::any_of(offered.begin(), offered.end(), [&](const Offered &e) {
        return e.kind == TC::reconciliation && e.direction == response->direction && e.ready > *request_arrival && e.ready < response->ready;
    }));
    // One map handles every class. Check all physical arrivals against the policy's exact queue
    // outputs, not against a separate body delay model.
    for (const auto &e : events) {
        if (e.stage == DS::arrived && e.traffic_class == TC::body_response) BOOST_CHECK_EQUAL(e.time, response->arrival);
    }
    BOOST_CHECK_GT(body_contended, 0U);
}
BOOST_AUTO_TEST_CASE(Host_body_callback_guards_and_policy_install_boundaries) {
    for (bool light : {false, true}) {
        Recovery r(0x7159a1, light ? light_options() : HostOptions{false, true});
        Host &h = r.h;
        BOOST_CHECK_THROW(h.set_body_service_policy(body_policy()), std::exception);
        h.set_transport_policy([](const TransportInput &) { return TransportDecision{10, false}; });
        for (unsigned invalid = 0; invalid < 5; ++invalid) {
            auto p = body_policy();
            if (invalid == 0) p.timeout = 0;
            if (invalid == 1) p.max_payload_bytes = 0;
            if (invalid == 2) p.max_payload_bytes = 16 * 1024 * 1024 + 1;
            if (invalid == 3) p.request_bytes = {};
            if (invalid == 4) p.serve = {};
            BOOST_CHECK_THROW(h.set_body_service_policy(p), std::exception);
        }
        auto boundary = body_policy();
        boundary.max_payload_bytes = 16 * 1024 * 1024;
        BOOST_CHECK_NO_THROW(h.set_body_service_policy(boundary));
        BOOST_CHECK_NO_THROW(h.set_body_service_policy(std::nullopt));
        unsigned observer_checks = 0, policy_checks = 0;
        const auto mutations_rejected = [&] {
            BOOST_CHECK_THROW(h.timer(0), std::exception);
            BOOST_CHECK_THROW(h.run_for(1), std::exception);
            BOOST_CHECK_THROW(h.admit(0, make_body(715777)), std::exception);
            BOOST_CHECK_THROW(h.connect(0, 1), std::exception);
            BOOST_CHECK_THROW(h.set_body_service_policy(std::nullopt), std::exception);
            BOOST_CHECK_THROW(h.set_transport_policy({}), std::exception);
            BOOST_CHECK_THROW(h.observe_delivery({}), std::exception);
            BOOST_CHECK_THROW(h.body_rule(0, 1, 1, BodyRule{}), std::exception);
            BOOST_CHECK_GE(h.now(), 0); // Read-only access remains permitted.
        };
        h.observe_delivery([&](const DeliveryObservation &) {
            if (observer_checks++ == 0) mutations_rejected();
        });
        h.set_transport_policy([&](const TransportInput &) {
            if (policy_checks++ == 0) mutations_rejected();
            return TransportDecision{10, false};
        });
        h.set_body_service_policy(body_policy());
        r.connect();
        h.run_for(20000, 1000000);
        BOOST_CHECK_GT(observer_checks, 0U);
        BOOST_CHECK_GT(policy_checks, 0U);
        BOOST_CHECK_EQUAL(h.truth(0).size(), 2U);
        if (light) BOOST_CHECK_EQUAL(h.observation_count(), 0U);
    }
}
BOOST_AUTO_TEST_CASE(Host_body_payload_and_time_boundaries) {
    // Valid one-byte payloads, oversized request and response, negative service, forbidden
    // result delay, negative admission, service and admission overflow, and timeout overflow.
    for (unsigned scenario = 0; scenario < 9; ++scenario) {
        Recovery r(0x715b0ad + scenario);
        Host &h = r.h;
        h.set_transport_policy([](const TransportInput &) { return TransportDecision{10, false}; });
        auto p = body_policy(1000, 0);
        p.max_payload_bytes = 1;
        if (scenario == 8) p.timeout = std::numeric_limits<Time>::max();
        p.request_bytes = [=](const BodyFetchContext &) { return Bytes(scenario == 1 ? 2 : 1, 0x51); };
        const auto serve = p.serve;
        p.serve = [=](const BodyRequestDelivery &in) {
            auto plan = serve(in);
            plan.bytes = Bytes(scenario == 2 ? 2 : 1, 0x52);
            if (scenario == 3) plan.service_delay = -1;
            if (scenario == 4) plan.result.result_delay = 1;
            if (scenario == 5) plan.result.admission_delay = -1;
            if (scenario == 6) plan.service_delay = std::numeric_limits<Time>::max();
            if (scenario == 7) plan.result.admission_delay = std::numeric_limits<Time>::max();
            return plan;
        };
        h.set_body_service_policy(p);
        r.connect();
        h.advance_to(1); // After the links: advancing time delivers the first tips, and §8.1 decides on/off there.
        if (scenario == 0) {
            BOOST_CHECK_NO_THROW(h.run_for(20000, 1000000));
            BOOST_CHECK_EQUAL(h.truth(0).size(), 2U);
        } else {
            BOOST_CHECK_THROW(h.run_for(20000, 1000000), std::exception);
        }
    }
}
BOOST_AUTO_TEST_CASE(Host_body_terminal_does_not_release_late_phase_policy_ownership) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    Recovery r(0x7151a7e);
    Host &h = r.h;
    std::vector<BodyEvent> events;
    collect_body(h, events);
    h.set_transport_policy([](const TransportInput &in) { return TransportDecision{in.traffic_class == TC::body_response ? 5000 : 10, false}; });
    h.set_body_service_policy(body_policy(1000, 20));
    r.connect();
    BOOST_REQUIRE(h.run_until([&](const Host &) {
        return std::any_of(events.begin(), events.end(), [](const BodyEvent &e) { return e.stage == DS::result_callback; });
    }, 20000));
    BOOST_CHECK_THROW(h.set_body_service_policy(std::nullopt), std::exception);
    BOOST_CHECK_THROW(h.set_transport_policy({}), std::exception);
    r.isolate_recovering_node();
    h.run_for(20000, 1000000);
    exactly_one_terminal_per_token(events);
    BOOST_CHECK_NO_THROW(h.set_body_service_policy(std::nullopt));
    BOOST_CHECK_NO_THROW(h.set_transport_policy({}));
}
BOOST_AUTO_TEST_CASE(Host_body_admitted_notification_survives_disconnect_but_not_tip) {
    using DS = DeliveryStage;
    for (bool tip : {false, true}) {
        Recovery r(0x715ad01);
        Host &h = r.h;
        std::vector<BodyEvent> events;
        collect_body(h, events);
        h.set_transport_policy([](const TransportInput &) { return TransportDecision{10, false}; });
        h.set_body_service_policy(body_policy(1000, 20, 5000));
        r.connect();
        BOOST_REQUIRE(h.run_until([&](const Host &) {
            return std::any_of(events.begin(), events.end(), [](const BodyEvent &e) { return e.stage == DS::result_callback && e.result == BodyStatus::admitted; });
        }, 20000));
        BOOST_CHECK_EQUAL(h.truth(0).size(), 2U);
        BOOST_CHECK_EQUAL(projected(h, 0).size(), 1U); // Only c: the notification is still owed.
        if (tip) h.change_tip(0, default_tip(1));
        else r.isolate_recovering_node();
        h.run_for(10000, 1000000);
        exactly_one_terminal_per_token(events);
        const auto callbacks = std::count_if(events.begin(), events.end(), [](const BodyEvent &e) { return e.stage == DS::admission_callback; });
        BOOST_CHECK_EQUAL(callbacks, tip ? 0 : 1);
        BOOST_CHECK_EQUAL(projected(h, 0).size(), tip ? 0U : 2U);
    }
}
BOOST_AUTO_TEST_CASE(Host_scheduled_reconciliation_disconnect_counts_both_honest_directions) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    using AD = ApplicationDisposition;
    Recovery r(0x715d15c);
    Host &h = r.h;
    std::vector<BodyEvent> events;
    collect_body(h, events);
    r.connect(LinkOptions{1000, 0, 0, 1000});
    const auto connection = r.links.front();
    const auto in_flight = [&](const BodyEvent &e) {
        const bool on_link = (e.local_node == connection.left && e.local_peer == connection.left_peer) ||
                             (e.local_node == connection.right && e.local_peer == connection.right_peer);
        return on_link && e.traffic_class == TC::reconciliation && e.stage == DS::scheduled && e.arrival && *e.arrival > h.now();
    };
    // Both directions poll in the first round, one link delay before anything can arrive.
    BOOST_REQUIRE(h.run_until([&](const Host &) {
        std::set<NodeId> senders;
        for (const auto &e : events) {
            if (in_flight(e) && e.sender) senders.insert(*e.sender);
        }
        return senders.size() == 2;
    }, 1000000));
    std::vector<BodyEvent> scheduled;
    std::set<std::pair<NodeId, NodeId>> directions;
    for (const auto &e : events) {
        if (!in_flight(e)) continue;
        BOOST_REQUIRE(e.sender);
        BOOST_REQUIRE(e.receiver);
        scheduled.push_back(e);
        directions.insert({*e.sender, *e.receiver});
    }
    BOOST_REQUIRE_EQUAL(directions.size(), 2U);
    BOOST_CHECK(directions.count({connection.left, connection.right}));
    BOOST_CHECK(directions.count({connection.right, connection.left}));
    h.disconnect(connection);
    h.run_for(2000);
    for (const auto &packet : scheduled) {
        unsigned arrivals = 0;
        for (const auto &e : events) {
            if (e.packet != packet.packet || e.stage != DS::arrived) continue;
            ++arrivals;
            BOOST_REQUIRE(packet.arrival);
            BOOST_CHECK_EQUAL(e.time, *packet.arrival);
            BOOST_CHECK_EQUAL(e.bytes, packet.bytes);
            BOOST_CHECK(e.payload == packet.payload);
            // A canceled arrival never reaches the core.
            BOOST_CHECK(e.disposition == AD::canceled || e.disposition == AD::stale);
            BOOST_CHECK_EQUAL(e.generation, packet.generation);
        }
        BOOST_CHECK_EQUAL(arrivals, 1U);
    }
}
BOOST_AUTO_TEST_CASE(Host_scheduled_reconciliation_wire_disconnect_counts_outbound_and_reply) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    using AD = ApplicationDisposition;
    for (bool reverse : {false, true}) {
        Host h(0x715d15d);
        h.add_node(default_config(128, 1), tip_with({make_body(1)}));
        std::vector<BodyEvent> events;
        collect_body(h, events);
        std::map<PeerId, unsigned> service_calls;
        h.set_transport_policy([&](const TransportInput &in) { return TransportDecision{in.from_wire_peer || !reverse ? 1000 : 10, false}; });
        for (unsigned i = 0; i < MIN_PEERS; ++i) {
            h.connect_wire(0, [&](const WireInput &input) {
                ++service_calls[input.peer];
                std::vector<WireReply> replies;
                if (is_poll(input.bytes)) replies.push_back({abstain_for(input), 3});
                return replies;
            });
        }
        const auto selected = [&](const BodyEvent &e) {
            return e.traffic_class == TC::reconciliation && e.stage == DS::scheduled && (reverse ? !e.sender.has_value() : !e.receiver.has_value());
        };
        BOOST_REQUIRE(h.run_until([&](const Host &) { return std::any_of(events.begin(), events.end(), selected); }, 60000000));
        const auto packet = *std::find_if(events.begin(), events.end(), selected);
        h.disconnect_peer(0, packet.local_peer);
        h.run_for(2000);
        unsigned arrivals = 0;
        for (const auto &e : events) {
            if (e.packet != packet.packet || e.stage != DS::arrived) continue;
            ++arrivals;
            BOOST_REQUIRE(packet.arrival);
            BOOST_CHECK_EQUAL(e.time, *packet.arrival);
            BOOST_CHECK_EQUAL(e.bytes, packet.bytes);
            BOOST_CHECK(e.payload == packet.payload);
            BOOST_CHECK(e.disposition == AD::canceled || e.disposition == AD::stale);
        }
        BOOST_CHECK_EQUAL(arrivals, 1U);
        BOOST_CHECK_EQUAL(service_calls[packet.local_peer], reverse ? 1U : 0U);
    }
}
BOOST_AUTO_TEST_CASE(Host_body_request_and_serve_callbacks_reject_mutation) {
    for (bool light : {false, true}) {
        Recovery r(0x715ca11, light ? light_options() : HostOptions{false, true});
        Host &h = r.h;
        unsigned request_calls = 0, serve_calls = 0;
        const auto reject_mutation = [&] {
            BOOST_CHECK_THROW(h.timer(0), std::exception);
            BOOST_CHECK_THROW(h.step(), std::exception);
            BOOST_CHECK_THROW(h.run_for(1), std::exception);
            BOOST_CHECK_THROW(h.admit(0, make_body(715778)), std::exception);
            BOOST_CHECK_THROW(h.connect(0, 1), std::exception);
            BOOST_CHECK_THROW(h.set_body_service_policy(std::nullopt), std::exception);
            BOOST_CHECK_THROW(h.set_transport_policy({}), std::exception);
            BOOST_CHECK_THROW(h.observe_delivery({}), std::exception);
            BOOST_CHECK_THROW(h.body_rule(0, 1, 1, BodyRule{}), std::exception);
            BOOST_CHECK_GE(h.now(), 0);
            BOOST_CHECK_EQUAL(h.truth(1).size(), 2U);
        };
        h.set_transport_policy([](const TransportInput &) { return TransportDecision{10, false}; });
        auto policy = body_policy();
        const auto request = policy.request_bytes;
        const auto serve = policy.serve;
        policy.request_bytes = [&](const BodyFetchContext &in) {
            ++request_calls;
            reject_mutation();
            return request(in);
        };
        policy.serve = [&](const BodyRequestDelivery &in) {
            ++serve_calls;
            reject_mutation();
            return serve(in);
        };
        h.set_body_service_policy(policy);
        r.connect();
        h.run_for(20000, 1000000);
        BOOST_CHECK_EQUAL(request_calls, 1U);
        BOOST_CHECK_EQUAL(serve_calls, 1U);
        BOOST_CHECK_EQUAL(h.truth(0).size(), 2U);
    }
}
BOOST_AUTO_TEST_CASE(Host_body_inventory_is_looked_up_at_request_arrival) {
    using TC = TrafficClass;
    using DS = DeliveryStage;
    for (bool admit_after_fetch : {false, true}) {
        Recovery r(0x71510ca);
        Host &h = r.h;
        std::vector<BodyEvent> events;
        collect_body(h, events);
        unsigned serves = 0, served_with_body = 0;
        h.set_transport_policy([](const TransportInput &in) { return TransportDecision{in.traffic_class == TC::body_request ? 2000 : 300, false}; });
        auto policy = body_policy(10000, 20);
        const auto serve = policy.serve;
        const auto expected_hash = r.x->tx_hash();
        policy.serve = [&](const BodyRequestDelivery &in) {
            // Former holders can fetch x too, from one another's polls. This case is about node 0's.
            if (in.fetch.requester != NodeId{0}) return serve(in);
            ++serves;
            if (in.available_body) {
                ++served_with_body;
                BOOST_CHECK(in.available_body->tx_hash() == expected_hash);
            }
            return serve(in);
        };
        h.set_body_service_policy(policy);
        r.connect();
        const auto x_key = key_of(r.x);
        const auto remove_from_holders = [&] {
            for (NodeId n = 1; n < MIN_NODES; ++n) h.remove(n, x_key);
        };
        if (admit_after_fetch) {
            // Keep each holder's poll in flight, carrying x, while removing the actual body
            // from every donor before the poll can trigger a FetchBody at node 0.
            BOOST_REQUIRE(h.run_until([&](const Host &) {
                std::set<NodeId> senders;
                for (const auto &e : events) {
                    if (e.traffic_class == TC::reconciliation && e.stage == DS::scheduled && e.receiver == NodeId{0} && e.sender && is_poll(e.payload)) senders.insert(*e.sender);
                }
                return senders.size() == 3;
            }, 1000000));
            BOOST_REQUIRE(h.ledger(0).fetches.empty());
            remove_from_holders();
        }
        BOOST_REQUIRE(h.run_until([&](const Host &) { return !h.ledger(0).fetches.empty(); }, h.now() + 1000000));
        if (admit_after_fetch) {
            const auto donor = r.donor_link(h.ledger(0).fetches.front().peer).right;
            BOOST_CHECK(!h.truth(donor).contains(h.id_of(donor, r.x)));
            h.admit(donor, r.x);
        } else {
            for (NodeId n = 1; n < MIN_NODES; ++n) BOOST_CHECK(h.truth(n).contains(h.id_of(n, r.x)));
            remove_from_holders();
        }
        h.run_for(40000, 1000000);
        BOOST_CHECK_GE(serves, 1U);
        BOOST_CHECK_EQUAL(served_with_body, admit_after_fetch ? 1U : 0U);
        if (admit_after_fetch) BOOST_CHECK_EQUAL(serves, 1U);
        exactly_one_terminal_per_token(events);
        BOOST_CHECK_EQUAL(h.truth(0).size(), admit_after_fetch ? 2U : 1U);
    }
}
BOOST_AUTO_TEST_CASE(Host_removal_flushes_token_associated_admission_once_before_removal) {
    using DS = DeliveryStage;
    using TC = TrafficClass;
    for (bool body_specific : {false, true}) {
        for (bool light : {false, true}) {
            Recovery r(0x715f105, light ? light_options() : HostOptions{false, true});
            Host &h = r.h;
            std::vector<std::string> order;
            std::optional<FetchId> token;
            std::optional<ShortId> item;
            std::optional<std::uint64_t> response_packet;
            std::map<FetchId, unsigned> terminal, notification;
            std::vector<Time> notification_times;
            h.observe_actions([&](NodeId node, Time, std::string_view call, std::span<const Action>) {
                if (node == 0 && (call == "admit" || call == "remove")) order.emplace_back(call);
            });
            h.observe_delivery([&](const DeliveryObservation &d) {
                if (d.stage == DS::result_callback) {
                    BOOST_REQUIRE(d.fetch_id);
                    ++terminal[*d.fetch_id];
                    if (d.result == BodyStatus::admitted) {
                        token = d.fetch_id;
                        item = d.item;
                        response_packet = d.packet_id;
                    }
                }
                if (d.stage == DS::admission_callback) {
                    BOOST_REQUIRE(d.fetch_id);
                    BOOST_REQUIRE(token);
                    BOOST_CHECK(d.traffic_class == TC::body_admission);
                    BOOST_CHECK_EQUAL(*d.fetch_id, *token);
                    BOOST_CHECK(d.item == item);
                    BOOST_REQUIRE(response_packet);
                    BOOST_CHECK_EQUAL(d.packet_id, *response_packet);
                    BOOST_CHECK(d.result == BodyStatus::admitted);
                    BOOST_CHECK(d.disposition == ApplicationDisposition::delivered_to_core);
                    ++notification[*d.fetch_id];
                    notification_times.push_back(d.time);
                    order.emplace_back("admission_callback");
                }
            });
            h.set_transport_policy([](const TransportInput &) { return TransportDecision{10, false}; });
            h.set_body_service_policy(body_policy(1000, 20, 5000));
            r.connect();
            BOOST_REQUIRE(h.run_until([&](const Host &) { return token.has_value(); }, 20000));
            BOOST_REQUIRE(item);
            BOOST_CHECK_EQUAL(terminal[*token], 1U);
            BOOST_CHECK_EQUAL(notification[*token], 0U);
            BOOST_CHECK_EQUAL(h.truth(0).size(), 2U);
            BOOST_CHECK_EQUAL(projected(h, 0).size(), 1U);
            const Time removal_time = h.now();
            if (body_specific) h.remove(0, key_of(r.x), RemovalReason::trim);
            else h.remove_id(0, *item, RemovalReason::trim);
            const std::vector<std::string> expected{"admit", "admission_callback", "remove"};
            BOOST_CHECK_EQUAL_COLLECTIONS(order.begin(), order.end(), expected.begin(), expected.end());
            BOOST_CHECK_EQUAL(notification[*token], 1U);
            BOOST_REQUIRE_EQUAL(notification_times.size(), 1U);
            BOOST_CHECK_EQUAL(notification_times.front(), removal_time);
            BOOST_CHECK_EQUAL(h.truth(0).size(), 1U);
            BOOST_CHECK_EQUAL(projected(h, 0).size(), 1U);
            r.isolate_recovering_node(); // No unrelated later re-fetch of the removed body.
            h.run_for(10000, 1000000);
            BOOST_CHECK_EQUAL(terminal[*token], 1U);
            BOOST_CHECK_EQUAL(notification[*token], 1U);
            BOOST_CHECK_EQUAL_COLLECTIONS(order.begin(), order.end(), expected.begin(), expected.end());
            BOOST_CHECK_EQUAL(h.truth(0).size(), 1U);
            BOOST_CHECK_EQUAL(projected(h, 0).size(), 1U);
        }
    }
}
BOOST_AUTO_TEST_SUITE_END()
