// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// White-box behaviour of the contract v5 node, driven only through apply and real frames.
#include <boost/test/unit_test.hpp>
#include <snowstorm/short_id.h>
#include <snowstorm/v2/testing.h>
#include <snowstorm/v2/node.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <bit>
#include <cstdlib>
#include <string>
#include <map>
#include <queue>
#include <random>
#include <functional>
#include <iterator>
#include <set>
#include <snowstorm/peeler.h>
#include <snowstorm/schedule.h>
#include "../src/claim_index.h"
#include "../src/v2/node_vote_rules.h"
#include "../src/v2/siphash.h"
#include "../src/peeler_engine.h"
#include "../src/v2/reference_check.h"
#include "../src/v2/sizing_builtin.h"
#include "../src/v2/sizing_calibration.h"
#include "v2_impl_heap.h"
namespace snowstorm::v2 {
namespace {
TxId make_id(std::uint64_t value, Byte tag) {
    TxId id{};
    id[0] = tag;
    for (int i = 0; i < 8; ++i) id[1 + i] = static_cast<Byte>(value >> (8 * i));
    return id;
}
class Body final : public TxBody {
public:
    Body(std::uint64_t name, std::vector<OutPointKey> inputs, std::uint64_t variant = 0)
        : txid_(make_id(name, 1)), hash_(make_id(name * 2 + variant, 2)), inputs_(std::move(inputs)) {}
    TxId txid() const noexcept override { return txid_; }
    TxHash tx_hash() const noexcept override { return hash_; }
    std::span<const OutPointKey> spent_inputs() const noexcept override { return inputs_; }
private:
    TxId txid_;
    TxHash hash_;
    std::vector<OutPointKey> inputs_;
};
/** A set commitment by XOR of a mixed hash: path independent, and nothing else is needed here. */
class View final : public CommitmentView {
public:
    Root value{};
    std::uint64_t count{};
    Root root() const noexcept override { return value; }
    std::uint64_t size() const noexcept override { return count; }
};
class Commitment final : public CommitmentFunction {
public:
    CommitmentViewRef empty() const noexcept override { return std::make_shared<View>(); }
    CommitmentViewRef apply(const CommitmentViewRef &base, std::span<const TxHandle> inserted, std::span<const TxHandle> erased) const noexcept override {
        auto next = std::make_shared<View>(static_cast<const View &>(*base));
        const auto mix = [&](const TxHandle &tx) {
            const auto hash = tx->tx_hash();
            for (std::size_t i = 0; i < 32; ++i) next->value[i] ^= static_cast<Byte>(hash[i] * 167 + hash[(i + 1) % 32]);
        };
        for (const auto &tx : inserted) { mix(tx); ++next->count; }
        for (const auto &tx : erased) { mix(tx); --next->count; }
        return next;
    }
};
TxHandle tx(std::uint64_t name) { return std::make_shared<Body>(name, std::vector<OutPointKey>{{make_id(name + 1000000, 3), 0}}); }
Config base_config(std::uint64_t seed, std::uint64_t m = 256) {
    Config config;
    config.max_set_size = m;
    config.sample_size = 8;
    config.commitment = std::make_shared<Commitment>();
    config.rng_seed = seed;
    // Simulated rounds here are short, so a bound is by rounds unless a case asks for the time as well.
    config.contested_min_time = 0;
    return config;
}
const ShortIdKey KEY{11, 22};
TipContext tip_context() { TipContext tip{}; tip.fill(7); return tip; }
TipChanged tip_event(std::vector<AdmittedEntry> surviving, JournalSeq seq = 1) {
    TipChanged tip;
    tip.context = tip_context();
    tip.key = KEY;
    tip.seq = seq;
    tip.surviving = std::move(surviving);
    return tip;
}
/** A small deterministic network with one latency, and a host that fetches from a shared pool. */
struct Net {
    struct Pending {
        Time at;
        std::uint64_t order;
        std::size_t to;  // Index of the receiving node.
        PeerId from;
        Bytes bytes;
        bool operator>(const Pending &other) const { return std::tie(at, order) > std::tie(other.at, other.order); }
    };
    std::vector<SnowstormNode> nodes;
    std::priority_queue<Pending, std::vector<Pending>, std::greater<Pending>> wire;
    std::vector<std::optional<Time>> timers;
    std::map<ShortId, TxHandle> pool;
    std::vector<std::vector<Frozen>> frozen;
    std::vector<JournalSeq> seq;
    std::vector<std::map<FetchId, std::pair<PeerId, ShortId>>> fetches;
    std::vector<ProtocolAnomaly> anomalies;
    std::vector<PeerMisbehaved> faults;
    std::vector<std::string> transcript;
    bool answer_fetches{true};
    Time now{};
    std::uint64_t order{};
    Time latency{100};
    std::uint64_t next_incarnation{1};
    explicit Net(std::size_t count, std::uint64_t seed = 1, std::function<void(Config &)> tune = {}) {
        for (std::size_t i = 0; i < count; ++i) {
            auto config = base_config(seed + i);
            if (tune) tune(config);
            nodes.emplace_back(config);
        }
        timers.resize(count);
        frozen.resize(count);
        seq.assign(count, 1);
        fetches.resize(count);
        for (std::size_t i = 0; i < count; ++i) {
            for (std::size_t j = 0; j < count; ++j) {
                if (i != j) drive(i, PeerConnected{static_cast<PeerId>(j + 1), {WIRE_VERSION, 100, true}});
            }
        }
    }
    void note(std::size_t index, const Action &action) {
        std::string line = std::to_string(now) + ":" + std::to_string(index) + ":" + std::to_string(action.index());
        if (const auto *send = std::get_if<Send>(&action)) {
            std::uint64_t hash = 14695981039346656037ULL;
            for (const auto byte : send->bytes) hash = (hash ^ byte) * 1099511628211ULL;
            line += ":" + std::to_string(send->peer) + ":" + std::to_string(hash);
        }
        transcript.push_back(std::move(line));
    }
    void drive(std::size_t index, const Event &event) {
        auto actions = nodes[index].apply(event, now);
        for (auto &action : actions) {
            note(index, action);
            if (auto *send = std::get_if<Send>(&action)) {
                wire.push({now + latency, order++, static_cast<std::size_t>(send->peer - 1), static_cast<PeerId>(index + 1), std::move(send->bytes)});
            } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                fetches[index][fetch->fetch_id] = {fetch->peer, fetch->short_id};
            } else if (const auto *timer = std::get_if<ScheduleTimer>(&action)) {
                if (!timers[index] || timer->at < *timers[index]) timers[index] = timer->at;
            } else if (auto *batch = std::get_if<Frozen>(&action)) {
                frozen[index].push_back(std::move(*batch));
            } else if (const auto *anomaly = std::get_if<ProtocolAnomaly>(&action)) {
                anomalies.push_back(*anomaly);
            } else if (const auto *fault = std::get_if<PeerMisbehaved>(&action)) {
                faults.push_back(*fault);
            }
        }
    }
    void admit(std::size_t index, const TxHandle &body) {
        pool[short_id(KEY, body->tx_hash())] = body;
        drive(index, TxAdmitted{{body, next_incarnation++}, ++seq[index]});
    }
    void tip(std::size_t index, const std::vector<TxHandle> &bodies) {
        std::vector<AdmittedEntry> entries;
        for (const auto &body : bodies) {
            pool[short_id(KEY, body->tx_hash())] = body;
            entries.push_back({body, next_incarnation++});
        }
        drive(index, tip_event(std::move(entries), ++seq[index]));
    }
    void serve_fetches() {
        if (!answer_fetches) return;
        for (std::size_t i = 0; i < nodes.size(); ++i) {
            auto taken = std::move(fetches[i]);
            fetches[i].clear();
            for (const auto &[token, what] : taken) {
                const auto found = pool.find(what.second);
                BodyOutcome outcome;
                outcome.fetch_id = token;
                if (found == pool.end()) {
                    outcome.status = BodyStatus::not_found;
                    drive(i, outcome);
                    continue;
                }
                outcome.status = BodyStatus::admitted;
                outcome.binding = BodyBinding::matched;
                outcome.body_tx_hash = found->second->tx_hash();
                drive(i, outcome);
                drive(i, TxAdmitted{{found->second, next_incarnation++}, ++seq[i]});
            }
        }
    }
    /** Run until `until` returns true or time passes `limit`. */
    template <typename Stop> bool run(Time limit, Stop stop) {
        while (now <= limit) {
            if (stop()) return true;
            serve_fetches();
            std::optional<Time> next;
            if (!wire.empty()) next = wire.top().at;
            for (const auto &timer : timers) if (timer && (!next || *timer < *next)) next = *timer;
            if (!next) return stop();
            now = std::max(now, *next);
            // §1.5 item 8: replies before timers at equal time.
            if (!wire.empty() && wire.top().at <= now) {
                auto message = wire.top();
                wire.pop();
                drive(message.to, WireMessage{message.from, message.bytes});
                continue;
            }
            for (std::size_t i = 0; i < timers.size(); ++i) {
                if (timers[i] && *timers[i] <= now) {
                    timers[i].reset();
                    drive(i, TimerFired{});
                }
            }
        }
        return stop();
    }
};
std::vector<ShortId> open_ids(const Stats &stats) {
    std::vector<ShortId> out;
    for (const auto &body : stats.bodies) if (body.body_class == BodyClass::open) out.push_back(body.item);
    std::sort(out.begin(), out.end());
    return out;
}
ShortId id_of(const TxHandle &body) { return short_id(KEY, body->tx_hash()); }
const BodyObservation &body_of(const Stats &stats, const TxHandle &body) {
    const auto found = std::find_if(stats.bodies.begin(), stats.bodies.end(), [&](const auto &b) { return b.key.tx_hash == body->tx_hash(); });
    BOOST_REQUIRE(found != stats.bodies.end());
    return *found;
}
const AllocationObservation *allocation(const Stats &stats, std::string_view name) {
    for (const auto &a : stats.allocations) if (a.resource == name) return &a;
    return nullptr;
}
Bytes frame(const Message &message) {
    std::size_t size{};
    BOOST_REQUIRE(serialized_size(message, size));
    Bytes bytes(size);
    std::size_t written{};
    BOOST_REQUIRE(serialize(message, bytes, written));
    return bytes;
}
AbstainReason abstain_reason(const Actions &actions) {
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) {
            const auto parsed = parse(send->bytes);
            BOOST_REQUIRE(parsed.error == ParseError::ok);
            if (const auto *abstain = std::get_if<ReplyAbstain>(&*parsed.message)) return abstain->reason;
            BOOST_FAIL("the reply was not an abstention");
        }
    }
    BOOST_FAIL("no reply");
    return AbstainReason::behind_epoch;
}
Poll prefix_poll(const Stats &stats, std::uint64_t set_size, std::size_t cells) {
    Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, 1};
    poll.root.fill(0x55);
    poll.set_size = set_size;
    poll.n = cells;
    poll.cells.resize(cells);
    poll.cells[0].count = static_cast<std::int32_t>(set_size);
    return poll;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_impl_node)

BOOST_AUTO_TEST_CASE(same_mempool_freezes_one_batch) {
    Net net(10);
    const std::vector<TxHandle> bodies{tx(1), tx(2), tx(3)};
    for (std::size_t i = 0; i < 10; ++i) net.tip(i, bodies);
    BOOST_REQUIRE(net.run(60000000, [&] {
        return std::all_of(net.frozen.begin(), net.frozen.end(), [](const auto &list) { return !list.empty(); });
    }));
    for (const auto &list : net.frozen) {
        BOOST_CHECK_EQUAL(list.front().batch.size(), 3U);
        BOOST_CHECK(list.front().overlay_root == net.frozen[0].front().overlay_root);
        BOOST_CHECK_EQUAL(list.front().epoch, 1U);
    }
    BOOST_CHECK(net.faults.empty());
}

/** §5.7 row by row: AB|D, peers ABC|D. The result is ABC|DE with fresh confidence. */
BOOST_AUTO_TEST_CASE(worked_case_revises_candidate) {
    Net net(9);
    const auto a = tx(1), b = tx(2), c = tx(3), d = tx(4), e = tx(5);
    for (std::size_t i = 1; i < 9; ++i) net.tip(i, {a, b, c});
    net.tip(0, {a, b});
    net.answer_fetches = false;
    auto s = net.nodes[0].stats();
    BOOST_CHECK_EQUAL(s.advertised_ids.size(), 2U);
    BOOST_CHECK(!s.idle);
    const auto root_ab = s.working_root;
    net.admit(0, d);
    BOOST_CHECK(net.nodes[0].stats().working_root == root_ab);
    BOOST_CHECK(open_ids(net.nodes[0].stats()) == std::vector<ShortId>{id_of(d)});
    // Peer cells decode +C: a record, Pending and in Ref, with no change to W or A.
    BOOST_REQUIRE(net.run(30000000, [&] { return !net.fetches[0].empty(); }));
    s = net.nodes[0].stats();
    BOOST_CHECK_EQUAL(s.records.size(), 1U);
    BOOST_CHECK(s.records[0].item == id_of(c));
    BOOST_CHECK(s.records[0].in_reference);
    BOOST_CHECK_EQUAL(s.advertised_ids.size(), 2U);
    BOOST_CHECK(s.working_root == root_ab);
    // E admitted: only U.
    net.admit(0, e);
    BOOST_CHECK(net.nodes[0].stats().working_root == root_ab);
    // C admitted with its target live: active, stored preference unchanged.
    net.answer_fetches = true;
    BOOST_REQUIRE(net.run(30000000, [&] { return net.nodes[0].stats().advertised_ids.size() == 3; }));
    s = net.nodes[0].stats();
    BOOST_CHECK_EQUAL(open_ids(s).size(), 2U);
    BOOST_CHECK(s.records.empty());
    // The majority moves C IN, W changes, and the batch freezes as ABC.
    BOOST_REQUIRE(net.run(60000000, [&] { return !net.frozen[0].empty(); }));
    const auto &batch = net.frozen[0].front().batch;
    BOOST_CHECK_EQUAL(batch.size(), 3U);
    BOOST_CHECK(std::any_of(batch.begin(), batch.end(), [&](const auto &entry) { return entry.key.tx_hash == c->tx_hash(); }));
    s = net.nodes[0].stats();
    BOOST_CHECK(std::none_of(batch.begin(), batch.end(), [&](const auto &entry) { return entry.key.tx_hash == d->tx_hash() || entry.key.tx_hash == e->tx_hash(); }));
}

/** §5.7: if AB froze first, E_k is not rewritten and C joins the node's own next cut. */
BOOST_AUTO_TEST_CASE(frozen_batch_is_not_rewritten) {
    Net net(9);
    const auto a = tx(1), b = tx(2), c = tx(3);
    for (std::size_t i = 0; i < 8; ++i) net.tip(i, {a, b});
    net.tip(8, {a, b, c});
    net.answer_fetches = false;
    BOOST_REQUIRE(net.run(60000000, [&] { return !net.frozen[0].empty(); }));
    const auto batch = net.frozen[0].front();
    BOOST_CHECK_EQUAL(batch.batch.size(), 2U);
    // The fetch's outcome now finds at worst an unknown or dormant record, and C reaches U.
    net.drive(0, TxAdmitted{{c, 900}, ++net.seq[0]});
    auto s = net.nodes[0].stats();
    BOOST_CHECK_EQUAL(s.batches.size(), 1U);
    BOOST_CHECK(s.batches[0].overlay_root == batch.overlay_root);
    BOOST_CHECK(std::any_of(s.bodies.begin(), s.bodies.end(), [&](const auto &body) {
        return body.key.tx_hash == c->tx_hash() && body.body_class == BodyClass::open; }));
    BOOST_CHECK_EQUAL(batch.overlay_view->size(), 2U);
}

/** Obligation M1: a poll beyond max_cells draws an abstention before the engine is reached. */
BOOST_AUTO_TEST_CASE(range_beyond_limit_is_refused) {
    SnowstormNode node(base_config(5, 1));
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto stats = node.stats();
    const auto limit = stats.limits.max_cells;
    auto poll = prefix_poll(stats, 1, static_cast<std::size_t>(limit) + 1);
    const auto bytes = frame(poll);
    const auto actions = node.apply(WireMessage{1, bytes}, 1);
    BOOST_CHECK(abstain_reason(actions) == AbstainReason::resource_limited);
    BOOST_CHECK_EQUAL(allocation(node.stats(), "sketch_symbols")->live_records, 0U);
}
/** §6.1: a local limit on set_size is not malformed, and draws no fault. */
BOOST_AUTO_TEST_CASE(huge_set_size_abstains) {
    SnowstormNode node(base_config(5));
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({}), 0);
    const auto actions = node.apply(WireMessage{1, frame(prefix_poll(node.stats(), 2147483647, 1))}, 1);
    BOOST_CHECK(abstain_reason(actions) == AbstainReason::resource_limited);
    BOOST_CHECK(std::none_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<PeerMisbehaved>(a); }));
}
/** §12: a probe is cached through the budgeted path, including the one index above max_cells. */
BOOST_AUTO_TEST_CASE(probe_cells_are_cached_within_the_limit) {
    const std::uint64_t m = 131072;
    SnowstormNode node(base_config(5, m));
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}, {tx(2), 2}, {tx(3), 3}}), 0);
    const auto stats = node.stats();
    BOOST_REQUIRE_EQUAL(stats.limits.max_cells, 74892U);
    BOOST_CHECK_EQUAL(stats.limits.max_cached_cells, 74893U);
    const auto probe = [&](std::uint64_t set_size, std::size_t cells) {
        Poll poll;
        poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, 1};
        poll.root.fill(0x55);
        poll.set_size = set_size;
        poll.mode = PollMode::probe;
        poll.cells.resize(cells);
        poll.cells[0].count = static_cast<std::int32_t>(set_size);
        return frame(poll);
    };
    // Indices 0,1,3,...,2^17-1, the last above max_cells. Fallback caches at most its own prefix.
    // Extension may need refills, and resumes between attempts (§12).
    bool replied = false;
    for (Time now = 1; now < 256000000 && !replied; now += 1000000) {
        const auto actions = node.apply(WireMessage{1, probe(m - 1, 18)}, now);
        replied = std::any_of(actions.begin(), actions.end(), [](const Action &a) {
            const auto *send = std::get_if<Send>(&a);
            return send != nullptr && !std::holds_alternative<ReplyAbstain>(*parse(send->bytes).message);
        });
    }
    BOOST_CHECK(replied);
    const auto cached = allocation(node.stats(), "sketch_symbols")->live_records;
    // Every prefix cell up to 65535, plus 131071, and never more than the contract's limit.
    BOOST_CHECK_GE(cached, 65537U);
    BOOST_CHECK_LE(cached, stats.limits.max_cached_cells);
}
/** L12: a peer cannot hold the node up by parking an extension. */
BOOST_AUTO_TEST_CASE(parked_extension_blocks_nothing) {
    auto config = base_config(5);
    // Enough for the poll's upfront charge and a short answer, not for this extension's work.
    config.responder_budget.peer_burst_units = 26000;
    config.responder_budget.peer_units_per_second = 1;
    // The budget above was sized for a 16-cell fallback floor, and this case isn't about the floor.
    config.sizing.fallback_floor_cells = 16;
    SnowstormNode node(config);
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, 0);
    node.apply(PeerConnected{2, {WIRE_VERSION, 100, true}}, 0);
    std::vector<AdmittedEntry> entries;
    for (std::uint64_t i = 1; i <= 200; ++i) entries.push_back({tx(i), i});
    node.apply(tip_event(entries), 0);
    const auto stats = node.stats();
    // Cost covers the poll's own charge and little of the 200-item, 900-cell extension.
    const auto bytes = frame(prefix_poll(stats, 200, 900));
    auto first = node.apply(WireMessage{1, bytes}, 1);
    const auto after = node.stats();
    BOOST_CHECK_EQUAL(allocation(after, "sketch_symbols")->live_records, 0U);
    BOOST_CHECK(abstain_reason(first) == AbstainReason::resource_limited);
    const auto peer_two = std::find_if(after.peers.begin(), after.peers.end(), [](const auto &p) { return p.peer == 2; });
    BOOST_REQUIRE(peer_two != after.peers.end());
    // Peer 2 asks for fewer cells than are staged and is served without touching them.
    auto second = node.apply(WireMessage{2, frame(prefix_poll(stats, 200, 8))}, 2);
    bool got_reply = false;
    for (const auto &action : second) {
        if (const auto *send = std::get_if<Send>(&action)) {
            const auto parsed = parse(send->bytes);
            BOOST_REQUIRE(parsed.error == ParseError::ok);
            got_reply = std::holds_alternative<Reply>(*parsed.message) || std::holds_alternative<ReplyDiff>(*parsed.message);
        }
    }
    BOOST_CHECK(got_reply);
}
/** §12: refusal refunds the room, and the extension's work stays charged and resumes. */
BOOST_AUTO_TEST_CASE(extension_resumes_after_refill) {
    auto config = base_config(5);
    config.responder_budget.peer_burst_units = 26000;
    config.responder_budget.peer_units_per_second = 2000;
    SnowstormNode node(config);
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, 0);
    std::vector<AdmittedEntry> entries;
    for (std::uint64_t i = 1; i <= 200; ++i) entries.push_back({tx(i), i});
    node.apply(tip_event(entries), 0);
    const auto stats = node.stats();
    const auto bytes = frame(prefix_poll(stats, 200, 900));
    Time now = 1;
    bool cached = false;
    for (int attempt = 0; attempt < 400 && !cached; ++attempt) {
        now += 1000000;
        node.apply(WireMessage{1, bytes}, now);
        cached = allocation(node.stats(), "sketch_symbols")->live_records >= 900;
    }
    BOOST_CHECK(cached);
}
/** §6.5: a reply to an earlier round is discarded, unparsed. */
BOOST_AUTO_TEST_CASE(replies_do_not_cross_rounds) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    auto actions = node.apply(TimerFired{}, 1);
    std::vector<std::pair<PeerId, Poll>> polls;
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) polls.emplace_back(send->peer, std::get<Poll>(*parse(send->bytes).message));
    }
    BOOST_REQUIRE_EQUAL(polls.size(), 8U);
    const auto deadline = node.stats().round.deadline;
    node.apply(TimerFired{}, deadline);
    auto stats = node.stats();
    // Nobody answered, so the next round opened at the deadline.
    BOOST_CHECK(stats.round.open);
    BOOST_CHECK_EQUAL(stats.round.start, deadline);
    const auto stale_before = stats.counters.stale_replies;
    const auto &[peer, poll] = polls[0];
    node.apply(WireMessage{peer, frame(ReplyAbstain{poll.header, AbstainReason::behind_epoch})}, deadline + 2);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.stale_replies, stale_before + 1);
    for (const auto &slot : stats.round.slots) BOOST_CHECK(slot.state == SlotState::unanswered);
}
/** §6.5, §8.1: terminal abstentions cast no vote and leave K at its latched value. */
BOOST_AUTO_TEST_CASE(terminal_slots_keep_k) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto actions = node.apply(TimerFired{}, 1);
    const auto k = node.stats().latched_k;
    BOOST_CHECK_EQUAL(k, 8U);
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) {
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, 2);
        }
    }
    const auto stats = node.stats();
    BOOST_CHECK(!stats.round.open);
    BOOST_CHECK_EQUAL(stats.latched_k, 8U);
    BOOST_REQUIRE_EQUAL(stats.items.size(), 1U);
    BOOST_CHECK_EQUAL(stats.items[0].count_in, 0U);
    BOOST_CHECK_EQUAL(stats.items[0].count_out, 0U);
    // §6.9: no observation, so the next round cannot open before start+duration.
    node.apply(TimerFired{}, 3);
    BOOST_CHECK(!node.stats().round.open);
    node.apply(TimerFired{}, stats.round.start + stats.round.duration);
    BOOST_CHECK(node.stats().round.open);
}
/** §5.2: ordinary admission reaches only U, with nothing else moving. */
BOOST_AUTO_TEST_CASE(ordinary_admission_touches_only_open_set) {
    SnowstormNode node(base_config(5));
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto before = node.stats();
    BOOST_REQUIRE(!before.idle);
    const auto actions = node.apply(TxAdmitted{{tx(2), 2}, 2}, 1);
    BOOST_CHECK(std::none_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<Send>(a) || std::holds_alternative<FetchBody>(a); }));
    const auto after = node.stats();
    BOOST_CHECK(after.working_root == before.working_root);
    BOOST_CHECK(after.advertised_ids == before.advertised_ids);
    BOOST_CHECK(after.reference == before.reference);
    BOOST_CHECK_EQUAL(open_ids(after).size(), 1U);
    // A live key at another incarnation is a contract error with no mutation.
    node.apply(TxAdmitted{{tx(2), 9}, 3}, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    // Stale and ghost events are counted.
    node.apply(TxAdmitted{{tx(3), 3}, 2}, 2);
    BOOST_CHECK(node.last_error() == ApiError::stale_event);
    node.apply(TxRemoved{{tx(9)->txid(), tx(9)->tx_hash()}, 9, RemovalReason::other, 5}, 2);
    BOOST_CHECK_EQUAL(node.stats().counters.ghost_removals, 1U);
    // Backward time returns nothing and changes nothing.
    BOOST_CHECK(node.apply(TimerFired{}, 1).empty());
    BOOST_CHECK(node.last_error() == ApiError::nonmonotonic_time);
}
/** §§5.4, 8.5: a conflict resolved at the cut, and a blocked child after removing its parent. */
BOOST_AUTO_TEST_CASE(cut_selection_and_dependency_closure) {
    SnowstormNode node(base_config(5));
    auto parent = std::make_shared<Body>(1, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    auto conflict = std::make_shared<Body>(2, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    auto child = std::make_shared<Body>(3, std::vector<OutPointKey>{{parent->txid(), 0}});
    auto late_child = std::make_shared<Body>(4, std::vector<OutPointKey>{{conflict->txid(), 0}});
    const auto actions = node.apply(tip_event({{child, 1}, {parent, 2}, {conflict, 3}, {late_child, 4}}), 0);
    const auto *report = std::get_if<CutReport>(&actions[0]);
    BOOST_REQUIRE(report != nullptr);
    BOOST_CHECK(report->performed);
    BOOST_CHECK_EQUAL(report->selected, 2U);
    // §5.4 [D6]: the second side of the conflict is voted on too. Its child waits in U.
    BOOST_CHECK_EQUAL(report->deferred, 1U);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.advertised_ids.size(), 3U);
    BOOST_CHECK(body_of(stats, conflict).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, late_child).body_class == BodyClass::open);
    // §8.5: at zero counters the lower TxKey is the preferred member, whichever side was selected.
    BOOST_CHECK(body_of(stats, parent).effective_in != body_of(stats, conflict).effective_in);
    BOOST_CHECK_EQUAL(body_of(stats, child).effective_in, body_of(stats, parent).effective_in);
    // A child whose parent left the mempool has no in-tip parent left, so it stays in W.
    node.apply(TxRemoved{{parent->txid(), parent->tx_hash()}, 2, RemovalReason::other, 2}, 1);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.advertised_ids.size(), 2U);
    BOOST_CHECK(body_of(stats, child).effective_in);
    BOOST_CHECK(!stats.idle);
}
/** §5.5: the return step: an idle cut re-selects excluded and retired bodies. */
BOOST_AUTO_TEST_CASE(idle_cut_returns_bodies) {
    auto config = base_config(5);
    config.min_cut_interval = 1000;
    SnowstormNode node(config);
    node.apply(tip_event({}), 0);
    BOOST_CHECK(node.stats().idle);
    const auto scheduled = node.apply(TxAdmitted{{tx(1), 1}, 2}, 1);
    BOOST_CHECK(node.stats().idle);
    node.apply(TimerFired{}, 2);
    BOOST_CHECK(std::any_of(scheduled.begin(), scheduled.end(), [](const Action &a) { return std::holds_alternative<ScheduleTimer>(a); }));
    BOOST_CHECK(node.stats().idle);
    const auto cut = node.apply(TimerFired{}, 1000);
    BOOST_CHECK(std::any_of(cut.begin(), cut.end(), [](const Action &a) { const auto *r = std::get_if<CutReport>(&a); return r != nullptr && r->performed && r->selected == 1; }));
    BOOST_CHECK(!node.stats().idle);
}
/** §11: the tip reset discards everything but connections and generators. */
BOOST_AUTO_TEST_CASE(tip_reset_and_resync) {
    SnowstormNode node(base_config(5));
    BOOST_CHECK(node.apply(TxAdmitted{{tx(1), 1}, 1}, 0).empty());
    BOOST_CHECK(node.last_error() == ApiError::no_tip);
    node.apply(tip_event({{tx(1), 1}, {tx(2), 2}}), 1);
    node.apply(JournalOverflowed{tip_context()}, 2);
    BOOST_CHECK(node.stats().resync_pending);
    auto actions = node.apply(EpochCutRequest{}, 3);
    BOOST_CHECK(std::any_of(actions.begin(), actions.end(), [](const Action &a) { const auto *r = std::get_if<CutReport>(&a); return r != nullptr && !r->performed; }));
    // The resync removes body 1, keeps body 2 and admits body 3 to U, in any entry order.
    MempoolResync resync;
    resync.context = tip_context();
    resync.seq = 5;
    resync.entries = {{tx(3), 3}, {tx(2), 2}};
    node.apply(resync, 4);
    auto stats = node.stats();
    BOOST_CHECK(!stats.resync_pending);
    BOOST_CHECK_EQUAL(stats.advertised_ids.size(), 1U);
    BOOST_CHECK_EQUAL(open_ids(stats).size(), 1U);
    node.apply(TxAdmitted{{tx(4), 4}, 5}, 5);
    BOOST_CHECK(node.last_error() == ApiError::stale_event);
    // Beyond M the tip still moves, tracks nothing and asks for a repair.
    auto small = base_config(5, 1);
    SnowstormNode little(small);
    little.apply(tip_event({{tx(1), 1}, {tx(2), 2}}), 0);
    BOOST_CHECK(little.last_error() == ApiError::capacity);
    stats = little.stats();
    BOOST_CHECK(stats.resync_pending);
    BOOST_CHECK(stats.bodies.empty());
}
/** §7.3: outcomes on a live token, through a real discovery. */
BOOST_AUTO_TEST_CASE(recovery_outcomes_and_stale_tokens) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto stranger = tx(77);
    const auto x = id_of(stranger);
    auto stats = node.stats();
    // A poll whose cells hold one more ID than the node: the node discovers x and fetches it.
    auto poll = prefix_poll(stats, 2, 4);
    poll.cells.assign(4, Cell{});
    const auto add = [&](ShortId id) {
        ScheduleIterator it(id, 3);
        while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    };
    add(id_of(tx(1)));
    add(x);
    const auto actions = node.apply(WireMessage{2, frame(poll)}, 1);
    const FetchBody *fetch = nullptr;
    for (const auto &action : actions) {
        if (const auto *f = std::get_if<FetchBody>(&action)) fetch = f;
        BOOST_TEST_MESSAGE("action " << action.index());
        if (const auto *m = std::get_if<PeerMisbehaved>(&action)) BOOST_TEST_MESSAGE("fault " << int(m->reason));
        if (const auto *send = std::get_if<Send>(&action)) BOOST_TEST_MESSAGE("kind " << int(send->bytes[1]) << " size " << send->bytes.size());
    }
    BOOST_REQUIRE(fetch != nullptr);
    BOOST_CHECK_EQUAL(fetch->short_id, x);
    stats = node.stats();
    BOOST_CHECK(std::binary_search(stats.reference.begin(), stats.reference.end(), x));
    BOOST_CHECK(!std::binary_search(stats.advertised_ids.begin(), stats.advertised_ids.end(), x));
    // Illegal values change nothing; a good outcome waits for admission; a repeat is stale.
    BodyOutcome outcome;
    outcome.fetch_id = fetch->fetch_id;
    outcome.status = BodyStatus::admitted;
    outcome.binding = BodyBinding::matched;
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    outcome.body_tx_hash = stranger->tx_hash();
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    BOOST_CHECK(node.stats().records[0].state == RecordState::awaiting_admission);
    node.apply(outcome, 3);
    BOOST_CHECK(node.last_error() == ApiError::stale_event);
    node.apply(TxAdmitted{{stranger, 9}, 2}, 4);
    stats = node.stats();
    BOOST_CHECK(stats.records.empty());
    BOOST_CHECK(std::binary_search(stats.advertised_ids.begin(), stats.advertised_ids.end(), x));
    BOOST_CHECK_EQUAL(stats.exclusions.size(), 1U);  // Recovered OUT, so W did not change.
}
/** §7.3 and §7.4: a failed donor leaves probation, a disconnect charges nothing. */
BOOST_AUTO_TEST_CASE(failed_fetch_enters_probation) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto x = id_of(tx(77));
    auto poll = prefix_poll(node.stats(), 2, 4);
    poll.cells.assign(4, Cell{});
    for (const auto id : {id_of(tx(1)), x}) {
        ScheduleIterator it(id, 3);
        while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    }
    const auto actions = node.apply(WireMessage{2, frame(poll)}, 1);
    FetchId token{};
    for (const auto &action : actions) if (const auto *f = std::get_if<FetchBody>(&action)) token = f->fetch_id;
    BodyOutcome outcome;
    outcome.fetch_id = token;
    outcome.status = BodyStatus::not_found;
    const auto result = node.apply(outcome, 2);
    BOOST_CHECK(std::any_of(result.begin(), result.end(), [](const Action &a) { const auto *m = std::get_if<PeerMisbehaved>(&a); return m != nullptr && m->reason == Misbehavior::body_not_found; }));
    auto stats = node.stats();
    BOOST_CHECK(stats.records.empty());
    BOOST_CHECK_EQUAL(stats.probation.size(), 1U);
    BOOST_CHECK(!std::binary_search(stats.reference.begin(), stats.reference.end(), x));
}
/** Hostile input: nothing asserts or grows beyond the limits, whatever the bytes. */
BOOST_AUTO_TEST_CASE(mutated_frames_are_contained) {
    Net net(9);
    const std::vector<TxHandle> bodies{tx(1), tx(2), tx(3), tx(4)};
    for (std::size_t i = 0; i < 9; ++i) net.tip(i, i == 0 ? std::vector<TxHandle>{tx(1), tx(2), tx(5)} : bodies);
    std::mt19937_64 random(99);
    auto config = base_config(77);
    SnowstormNode victim(config);
    for (PeerId peer = 1; peer <= 8; ++peer) victim.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    victim.apply(tip_event({{tx(1), 1}, {tx(9), 2}}), 0);
    Time now = 1;
    auto round = victim.apply(TimerFired{}, now);
    const auto limit = net.now + 2000000;
    net.answer_fetches = false;
    std::vector<Bytes> frames;
    (void)net.run(limit, [&] {
        while (!net.wire.empty() && frames.size() < 400 && net.wire.top().at <= net.now + 1) {
            frames.push_back(net.wire.top().bytes);
            break;
        }
        return frames.size() >= 400;
    });
    for (const auto &action : round) if (const auto *s = std::get_if<Send>(&action)) frames.push_back(s->bytes);
    BOOST_REQUIRE(!frames.empty());
    for (int trial = 0; trial < 4000; ++trial) {
        auto bytes = frames[random() % frames.size()];
        const int edits = 1 + static_cast<int>(random() % 4);
        for (int edit = 0; edit < edits; ++edit) {
            switch (random() % 4) {
            case 0: bytes[random() % bytes.size()] = static_cast<Byte>(random()); break;
            case 1: bytes.resize(1 + random() % bytes.size()); break;
            case 2: bytes.insert(bytes.begin() + static_cast<std::ptrdiff_t>(random() % bytes.size()), static_cast<Byte>(random())); break;
            default: if (bytes.size() > 90) bytes[74 + random() % 8] = static_cast<Byte>(random() % 8); break;
            }
            if (bytes.empty()) bytes.push_back(3);
        }
        now += 1 + static_cast<Time>(random() % 1000);
        (void)victim.apply(WireMessage{1 + random() % 4, bytes}, now);
        if (trial % 50 == 0) (void)victim.apply(TimerFired{}, now);
    }
    const auto stats = victim.stats();
    BOOST_CHECK_LE(stats.bodies.size(), stats.limits.max_set_size);
    for (const auto &a : stats.allocations) {
        if (a.maximum_records != 0) BOOST_CHECK_MESSAGE(a.capacity_records <= a.maximum_records, std::string(a.resource) + " over its maximum");
        BOOST_CHECK_MESSAGE(a.record_bytes <= 128 || a.resource == "fixed_node", std::string(a.resource) + " record too large");
    }
    BOOST_CHECK_LE(sizeof(void *) * 512, 4096U);
}
/** Open one round and answer every poll with a REPLY_DIFF asserting exactly `asserted`. */
Actions diff_round(SnowstormNode &node, Time &now, const std::vector<ShortId> &asserted, std::optional<Root> root = std::nullopt) {
    Actions results;
    const auto actions = node.apply(TimerFired{}, ++now);
    const auto stats = node.stats();
    BOOST_REQUIRE(stats.round.open);
    const auto &a_cap = stats.advertised_ids;
    for (const auto &action : actions) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        ReplyDiff diff;
        diff.header = poll.header;
        diff.root_vote.fill(0x77);
        if (root) diff.root_vote = *root;
        diff.set_size = asserted.size();
        diff.basis_check = basis_check(poll.nonce, asserted);
        std::set_difference(a_cap.begin(), a_cap.end(), asserted.begin(), asserted.end(), std::back_inserter(diff.wanted));
        std::set_difference(asserted.begin(), asserted.end(), a_cap.begin(), a_cap.end(), std::back_inserter(diff.missing));
        for (auto &result : node.apply(WireMessage{send->peer, frame(diff)}, now)) results.push_back(std::move(result));
    }
    BOOST_REQUIRE(!node.stats().round.open);
    return results;
}
/** §8.5 through wire votes: both stored IN, then the larger margin keeps its place, and it moves. */
BOOST_AUTO_TEST_CASE(conflict_goes_to_the_larger_margin) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const TxHandle mine = std::make_shared<Body>(1, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    const TxHandle theirs = std::make_shared<Body>(2, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    node.apply(tip_event({{mine, 1}}), 0);
    node.apply(TxAdmitted{{theirs, 2}, 2}, 0);
    Time now = 0;
    auto both = std::vector<ShortId>{id_of(mine), id_of(theirs)};
    std::sort(both.begin(), both.end());
    // Round 1 discloses theirs, which starts OUT. Round 2 moves it IN, behind mine's margin.
    diff_round(node, now, both);
    BOOST_CHECK(body_of(node.stats(), theirs).body_class == BodyClass::active);
    BOOST_CHECK(!body_of(node.stats(), theirs).effective_in);
    diff_round(node, now, both);
    auto stats = node.stats();
    BOOST_CHECK(body_of(stats, mine).effective_in);
    BOOST_CHECK(!body_of(stats, theirs).effective_in);
    BOOST_CHECK(body_of(stats, theirs).blocked_by_conflict);
    BOOST_CHECK(stats.exclusions == std::vector<ShortId>{id_of(theirs)});
    // Two rounds for theirs alone tie mine's counters, so it stays stored IN, and loses on margin.
    const auto root_before = stats.working_root;
    diff_round(node, now, {id_of(theirs)});
    diff_round(node, now, {id_of(theirs)});
    stats = node.stats();
    BOOST_CHECK(!body_of(stats, mine).effective_in);
    BOOST_CHECK(body_of(stats, mine).blocked_by_conflict);
    BOOST_CHECK(body_of(stats, theirs).effective_in);
    BOOST_CHECK(stats.working_root != root_before);
    BOOST_CHECK(stats.exclusions == std::vector<ShortId>{id_of(mine)});
}
/** §8.5 [D8]: a child is effectively OUT while its parent is outside O ∪ W, with no vote cast. */
BOOST_AUTO_TEST_CASE(child_follows_its_parent_out) {
    SnowstormNode node(base_config(5));
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const TxHandle parent = std::make_shared<Body>(1, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    const TxHandle child = std::make_shared<Body>(3, std::vector<OutPointKey>{{parent->txid(), 0}});
    node.apply(tip_event({{parent, 1}, {child, 2}}), 0);
    Time now = 0;
    diff_round(node, now, {id_of(child)});
    const auto stats = node.stats();
    BOOST_CHECK(!body_of(stats, parent).effective_in);
    BOOST_CHECK(!body_of(stats, child).effective_in);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
    BOOST_CHECK(stats.idle);
}
std::vector<CutReport> cut_reports(const Actions &actions) {
    std::vector<CutReport> out;
    for (const auto &action : actions) if (const auto *report = std::get_if<CutReport>(&action)) out.push_back(*report);
    return out;
}
const ItemObservation &item_of(const Stats &stats, ShortId id) {
    const auto found = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &item) { return item.item == id; });
    BOOST_REQUIRE(found != stats.items.end());
    return *found;
}
SnowstormNode connected_node(PeerId peers, std::uint32_t contested_bound = 0) {
    auto config = base_config(5);
    config.contested_bound = contested_bound;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= peers; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    return node;
}
TxRemoved removal(const TxHandle &body, Incarnation incarnation, JournalSeq seq) {
    return TxRemoved{{body->txid(), body->tx_hash()}, incarnation, RemovalReason::other, seq};
}
/** Contract review reproduction: 12 rounds of 19 NO at K=32, then unanimous YES. Before v4.4 the
 * item reached FINAL-in with stored OUT and stayed outside W for the rest of the tip. */
BOOST_AUTO_TEST_CASE(final_in_sets_stored_in_and_keeps_counters) {
    auto config = base_config(5);
    config.sample_size = 32;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 32; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto common = tx(1), x = tx(2);
    node.apply(tip_event({{common, 1}, {x, 2}}), 0);
    auto both = std::vector<ShortId>{id_of(common), id_of(x)};
    std::sort(both.begin(), both.end());
    const std::vector<ShortId> without{id_of(common)};
    Time now = 0;
    const auto vote_round = [&](std::size_t against) {
        const auto actions = node.apply(TimerFired{}, ++now);
        const auto stats = node.stats();
        BOOST_REQUIRE(stats.round.open);
        std::size_t index = 0;
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto &asserted = index++ < against ? without : both;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            ReplyDiff diff;
            diff.header = poll.header;
            diff.root_vote.fill(0x77);
            diff.set_size = asserted.size();
            diff.basis_check = basis_check(poll.nonce, asserted);
            const auto &a_cap = stats.advertised_ids;
            std::set_difference(a_cap.begin(), a_cap.end(), asserted.begin(), asserted.end(), std::back_inserter(diff.wanted));
            std::set_difference(asserted.begin(), asserted.end(), a_cap.begin(), a_cap.end(), std::back_inserter(diff.missing));
            node.apply(WireMessage{send->peer, frame(diff)}, now);
        }
        BOOST_REQUIRE_EQUAL(index, 32U);
        BOOST_REQUIRE(!node.stats().round.open);
    };
    for (int round = 0; round < 12; ++round) vote_round(19);
    {
        const auto stats = node.stats();
        const auto &item = item_of(stats, id_of(x));
        // §8.2: the cap keeps the counters two apart however long the NO rounds run.
        BOOST_CHECK_EQUAL(item.count_out, item.count_in + VOTE_COUNTER_CAP);
        BOOST_CHECK(item.preference == Preference::out);
        BOOST_CHECK(!body_of(stats, x).effective_in);
    }
    int rounds = 0;
    while (item_of(node.stats(), id_of(x)).finality != Finality::final_in) {
        BOOST_REQUIRE_LT(++rounds, 40);
        vote_round(0);
    }
    const auto stats = node.stats();
    const auto &item = item_of(stats, id_of(x));
    BOOST_CHECK(item.preference == Preference::in);
    BOOST_CHECK_LE(item.count_in, item.count_out + VOTE_COUNTER_CAP);
    BOOST_CHECK(body_of(stats, x).effective_in);
}
/** §7.5: a record that waited, retried and now awaits admission keeps that state's limit through an idle cut. */
BOOST_AUTO_TEST_CASE(awaiting_admission_limit_survives_an_idle_cut) {
    auto node = connected_node(8);
    const auto common = tx(1), stranger = tx(77);
    node.apply(tip_event({{common, 1}}), 0);
    auto both = std::vector<ShortId>{id_of(common), id_of(stranger)};
    std::sort(both.begin(), both.end());
    Time now = 0;
    std::optional<FetchBody> fetch;
    const auto round = [&] {
        const auto opened = node.apply(TimerFired{}, ++now);
        const auto stats = node.stats();
        BOOST_REQUIRE(stats.round.open);
        for (const auto &action : opened) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            ReplyDiff diff;
            diff.header = poll.header;
            diff.root_vote.fill(0x77);
            diff.set_size = both.size();
            diff.basis_check = basis_check(poll.nonce, both);
            std::set_difference(both.begin(), both.end(), stats.advertised_ids.begin(), stats.advertised_ids.end(), std::back_inserter(diff.missing));
            for (const auto &reply : node.apply(WireMessage{send->peer, frame(diff)}, now)) {
                if (const auto *f = std::get_if<FetchBody>(&reply)) fetch = *f;
            }
        }
        BOOST_REQUIRE(!node.stats().round.open);
    };
    const auto final_in = [&] {
        const auto stats = node.stats();
        const auto found = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &item) { return item.item == id_of(stranger); });
        return found != stats.items.end() && found->finality == Finality::final_in;
    };
    for (int i = 0; i < 40 && !final_in(); ++i) round();
    BOOST_REQUIRE(final_in());
    BOOST_REQUIRE(fetch.has_value());
    // A refusal enters final_in_waiting, and the next round end retries.
    BodyOutcome refused;
    refused.fetch_id = fetch->fetch_id;
    refused.status = BodyStatus::refused;
    refused.binding = BodyBinding::matched;
    refused.refusal = RefusalReason::policy;
    refused.body_tx_hash = stranger->tx_hash();
    node.apply(refused, ++now);
    const auto state = [&] { return node.stats().records.at(0).state; };
    BOOST_REQUIRE_EQUAL(node.stats().records.size(), 1U);
    BOOST_REQUIRE(state() == RecordState::final_in_waiting);
    node.apply(TimerFired{}, ++now);
    const auto wait_opened_stats = node.stats();
    BOOST_REQUIRE(wait_opened_stats.round.open);
    const auto ended = node.apply(TimerFired{}, wait_opened_stats.round.deadline);
    fetch.reset();
    for (const auto &action : ended) if (const auto *f = std::get_if<FetchBody>(&action)) fetch = *f;
    BOOST_REQUIRE(fetch.has_value());
    now = wait_opened_stats.round.deadline;
    BodyOutcome admitted;
    admitted.fetch_id = fetch->fetch_id;
    admitted.status = BodyStatus::admitted;
    admitted.binding = BodyBinding::matched;
    admitted.body_tx_hash = stranger->tx_hash();
    node.apply(admitted, ++now);
    BOOST_REQUIRE(state() == RecordState::awaiting_admission);
    // W empties. The idle cut's return step keeps the record and its FINAL-in item (v5.28).
    node.apply(removal(common, 1, 2), ++now);
    BOOST_REQUIRE(node.stats().idle);
    const auto before = node.stats().counters.cuts_performed;
    for (int i = 0; i < 4 && node.stats().counters.cuts_performed == before; ++i) {
        const auto stats = node.stats();
        now = stats.round.open ? std::max(now + 1, stats.round.deadline) : now + 1;
        node.apply(TimerFired{}, now);
    }
    BOOST_REQUIRE_GT(node.stats().counters.cuts_performed, before);
    BOOST_REQUIRE_EQUAL(node.stats().records.size(), 1U);
    BOOST_REQUIRE(state() == RecordState::awaiting_admission);
    BOOST_REQUIRE(final_in());
    const auto expired_before = node.stats().counters.awaiting_admission_expired;
    const auto expiry = node.apply(TimerFired{}, now + base_config(5).awaiting_admission_limit + 1);
    BOOST_CHECK(node.stats().records.empty());
    // The item was still FINAL-in, so the expiry is an abandoned wait, not a plain expiry.
    BOOST_CHECK_EQUAL(node.stats().counters.awaiting_admission_expired, expired_before);
    BOOST_CHECK(std::any_of(expiry.begin(), expiry.end(), [](const auto &action) {
        const auto *anomaly = std::get_if<ProtocolAnomaly>(&action);
        return anomaly != nullptr && anomaly->kind == Anomaly::final_in_wait_abandoned;
    }));
}
/** §3.1: a parent requirement is met by TxId, so a second tracked variant doesn't hold the child. */
BOOST_AUTO_TEST_CASE(parent_requirement_is_met_by_txid) {
    SnowstormNode node(base_config(5));
    const std::vector<OutPointKey> input{{make_id(50, 3), 0}};
    const TxHandle kept = std::make_shared<Body>(1, input, 0);
    const TxHandle variant = std::make_shared<Body>(1, input, 1);
    const TxHandle child = std::make_shared<Body>(3, std::vector<OutPointKey>{{kept->txid(), 0}});
    const auto actions = node.apply(tip_event({{child, 3}, {kept, 1}, {variant, 2}}), 0);
    const auto reports = cut_reports(actions);
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 2U);
    BOOST_CHECK_EQUAL(reports[0].deferred, 0U);
    auto stats = node.stats();
    BOOST_CHECK(body_of(stats, kept).effective_in != body_of(stats, variant).effective_in);
    BOOST_CHECK(body_of(stats, variant).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, child).effective_in);
    // A membership event recomputes §8.5's closure with the other variant still tracked.
    const TxHandle other = tx(9);
    node.apply(TxAdmitted{{other, 4}, 2}, 1);
    node.apply(removal(other, 4, 3), 1);
    node.apply(EpochCutRequest{}, 2);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, child).effective_in);
    BOOST_CHECK(!body_of(stats, child).blocked_by_dependency);
    // With no body of that TxId in O ∪ W, the child is out.
    const TxHandle orphaned_parent = std::make_shared<Body>(20, std::vector<OutPointKey>{{make_id(60, 3), 0}});
    const TxHandle orphan = std::make_shared<Body>(21, std::vector<OutPointKey>{{orphaned_parent->txid(), 0}});
    SnowstormNode second(base_config(6));
    for (PeerId peer = 1; peer <= 8; ++peer) second.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    second.apply(tip_event({{orphaned_parent, 1}, {orphan, 2}}), 0);
    Time now = 0;
    diff_round(second, now, {id_of(orphan)});
    BOOST_CHECK(body_of(second.stats(), orphan).blocked_by_dependency);
}
/** Selection doesn't depend on addresses even when a host repeats an incarnation. */
BOOST_AUTO_TEST_CASE(selection_tie_uses_the_key) {
    const std::vector<OutPointKey> input{{make_id(50, 3), 0}};
    const TxHandle a = std::make_shared<Body>(1, input), b = std::make_shared<Body>(2, input);
    const auto lower = a->txid() < b->txid() ? a : b;
    for (const auto &order : {std::vector<AdmittedEntry>{{a, 5}, {b, 5}}, std::vector<AdmittedEntry>{{b, 5}, {a, 5}}}) {
        SnowstormNode node(base_config(5));
        node.apply(tip_event(order), 0);
        BOOST_CHECK(body_of(node.stats(), lower).effective_in);
    }
}
/** §5.4 [D10]: one automatic idle cut between round ends, and a blocked cut sets no timer before the next one. */
BOOST_AUTO_TEST_CASE(one_idle_cut_between_round_ends) {
    auto node = connected_node(8);
    node.apply(tip_event({}), 0);
    const auto a = tx(1), b = tx(2);
    node.apply(TxAdmitted{{a, 1}, 2}, 1);
    auto reports = cut_reports(node.apply(TimerFired{}, 2));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 1U);
    BOOST_REQUIRE(node.stats().round.open);
    const auto deadline = node.stats().round.deadline;
    // W empties and U changes, but the cut already run this round wasn't empty.
    node.apply(removal(a, 1, 3), 3);
    const auto admitted = node.apply(TxAdmitted{{b, 2}, 4}, 4);
    for (const auto &action : admitted) {
        if (const auto *timer = std::get_if<ScheduleTimer>(&action)) BOOST_CHECK_GE(timer->at, deadline);
    }
    BOOST_CHECK(node.stats().idle);
    BOOST_CHECK(cut_reports(node.apply(TimerFired{}, 5)).empty());
    BOOST_CHECK_EQUAL(node.stats().counters.cuts_performed, 2U);  // The tip's and the first.
    // The round end clears the window, and the due cut runs in that same TimerFired.
    reports = cut_reports(node.apply(TimerFired{}, deadline));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 1U);
}
/** §5.4: an empty cut doesn't hold back a cut made due by U changing, and each such cut needs one. */
BOOST_AUTO_TEST_CASE(empty_cut_exception_needs_a_change_to_u) {
    auto node = connected_node(8);
    node.apply(tip_event({}), 0);
    const auto a = tx(1), b = tx(2), c = tx(3);
    node.apply(TxAdmitted{{a, 1}, 2}, 1);
    node.apply(removal(a, 1, 3), 1);
    auto actions = node.apply(TimerFired{}, 2);
    auto reports = cut_reports(actions);
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 0U);
    BOOST_REQUIRE(node.stats().round.open);
    // A disclosure makes a cut due, but not by changing U, so it waits for the round end.
    const auto stats = node.stats();
    std::vector<PeerId> polled;
    for (const auto &action : actions) if (const auto *send = std::get_if<Send>(&action)) polled.push_back(send->peer);
    BOOST_REQUIRE_EQUAL(polled.size(), 8U);
    const auto *first = [&]() -> const Send * {
        for (const auto &action : actions) if (const auto *send = std::get_if<Send>(&action)) return send;
        return nullptr;
    }();
    const auto poll = std::get<Poll>(*parse(first->bytes).message);
    const std::vector<ShortId> unknown{0x1234567};
    ReplyDiff diff;
    diff.header = poll.header;
    diff.root_vote.fill(0x77);
    diff.set_size = 1;
    diff.basis_check = basis_check(poll.nonce, unknown);
    diff.missing = unknown;
    const auto before = stats.counters.idle_disclosures;
    node.apply(WireMessage{first->peer, frame(diff)}, 3);
    BOOST_CHECK_EQUAL(node.stats().counters.idle_disclosures, before + 1);
    BOOST_CHECK(cut_reports(node.apply(TimerFired{}, 4)).empty());
    // A body arriving does change U, so the empty cut doesn't hold it back.
    node.apply(TxAdmitted{{b, 2}, 4}, 5);
    reports = cut_reports(node.apply(TimerFired{}, 6));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK_EQUAL(reports[0].selected, 1U);
    // That cut selected something, so the next waits even though U changes again.
    node.apply(removal(b, 2, 5), 7);
    node.apply(TxAdmitted{{c, 3}, 6}, 8);
    BOOST_CHECK(cut_reports(node.apply(TimerFired{}, 9)).empty());
}
/** Review N1: a tip reset clears the count, and requested cuts neither count nor clear it. */
BOOST_AUTO_TEST_CASE(cut_window_resets_and_uncounted_cuts) {
    auto node = connected_node(8);
    node.apply(tip_event({}), 0);
    const auto a = tx(1), b = tx(2), c = tx(3);
    node.apply(EpochCutRequest{}, 1);
    node.apply(TxAdmitted{{a, 1}, 2}, 2);
    BOOST_CHECK_EQUAL(cut_reports(node.apply(TimerFired{}, 3)).size(), 1U);  // The request didn't count.
    node.apply(removal(a, 1, 3), 4);
    node.apply(TxAdmitted{{b, 2}, 4}, 5);
    BOOST_CHECK(cut_reports(node.apply(TimerFired{}, 6)).empty());
    const auto reset = cut_reports(node.apply(tip_event({}, 5), 7));
    BOOST_CHECK_EQUAL(reset.size(), 1U);
    node.apply(TxAdmitted{{c, 3}, 6}, 8);
    BOOST_CHECK_EQUAL(cut_reports(node.apply(TimerFired{}, 9)).size(), 1U);
}
/** §5.4: with D<3 no round ends, so the limit doesn't apply, and those cuts leave no count behind. */
BOOST_AUTO_TEST_CASE(cuts_below_three_peers_do_not_count) {
    auto node = connected_node(6);
    node.apply(tip_event({}), 0);
    const auto a = tx(1), b = tx(2), c = tx(3);
    node.apply(TxAdmitted{{a, 1}, 2}, 1);
    BOOST_CHECK_EQUAL(cut_reports(node.apply(TimerFired{}, 2)).size(), 1U);
    node.apply(removal(a, 1, 3), 3);
    node.apply(TxAdmitted{{b, 2}, 4}, 3);
    BOOST_CHECK_EQUAL(cut_reports(node.apply(TimerFired{}, 4)).size(), 1U);
    node.apply(removal(b, 2, 5), 5);
    node.apply(TxAdmitted{{c, 3}, 6}, 5);
    node.apply(PeerConnected{3, {WIRE_VERSION, 100, true}}, 5);
    BOOST_CHECK_EQUAL(cut_reports(node.apply(TimerFired{}, 6)).size(), 1U);
}
/** One peel's claims against a model, with IDs that share long prefixes. */
BOOST_AUTO_TEST_CASE(claim_index_matches_a_map) {
    using snowstorm::detail::ClaimIndex;
    std::mt19937_64 rng(77);
    for (const std::uint64_t mask : {~std::uint64_t{0}, std::uint64_t{0xFF}, std::uint64_t{0xFFFF000000000000}}) {
        ClaimIndex index;
        index.reserve(5000);
        for (int pass = 0; pass < 3; ++pass) {
            index.clear();
            std::map<std::uint64_t, ClaimIndex::Pending> model;
            for (int i = 0; i < 5000; ++i) {
                const auto id = (rng() & mask) | 1;
                if (model.size() == 5000 && model.count(id) == 0) continue;
                const auto change = i % 3 == 0 ? ClaimIndex::Pending::remove : ClaimIndex::Pending::add;
                index.insert(id, change);
                model[id] = change;
            }
            BOOST_CHECK_EQUAL(index.size(), model.size());
            for (const auto &[id, change] : model) {
                BOOST_CHECK(index.contains(id));
                BOOST_CHECK(index.pending(id) == change);
            }
            BOOST_CHECK(!index.contains(0));
            std::vector<std::uint64_t> up, down, expected;
            for (const auto &[id, change] : model) expected.push_back(id);
            index.walk_pending(true, [&](std::uint64_t id, ClaimIndex::Pending) noexcept { up.push_back(id); });
            index.walk_pending(false, [&](std::uint64_t id, ClaimIndex::Pending) noexcept { down.push_back(id); });
            BOOST_CHECK(up == expected);
            std::reverse(down.begin(), down.end());
            BOOST_CHECK(down == expected);
            index.clear_pending();
            BOOST_CHECK(!index.has_pending());
            BOOST_CHECK(index.contains(expected.front()));
            BOOST_CHECK(index.pending(expected.front()) == ClaimIndex::Pending::none);
        }
    }
}
/** A peel adding and removing many IDs ends with the same reference a one-at-a-time edit would give. */
BOOST_AUTO_TEST_CASE(peel_merges_its_reference_changes_once) {
    std::mt19937_64 rng(78);
    std::set<ShortId> reference;
    while (reference.size() < 2000) reference.insert(rng() | 1);
    std::vector<ShortId> removed(reference.begin(), reference.end());
    std::shuffle(removed.begin(), removed.end(), rng);
    removed.resize(300);
    std::set<ShortId> added;
    while (added.size() < 300) { const auto id = rng() | 1; if (reference.count(id) == 0) added.insert(id); }
    constexpr std::size_t CELLS = 2000;
    std::vector<IndexedCell> residual(CELLS);
    for (std::size_t i = 0; i < CELLS; ++i) residual[i].index = i;
    const auto place = [&](ShortId id, Sign sign) {
        const auto powers = item_powers(id);
        ScheduleIterator iterator(id, CELLS - 1);
        while (const auto index = iterator.next()) (void)cell_add(residual[static_cast<std::size_t>(*index)].cell, powers, sign);
    };
    for (const auto id : added) place(id, Sign::positive);
    for (const auto id : removed) place(id, Sign::negative);
    Peeler peeler({reference.size() + 300, CELLS, 600, CELLS - 1});
    const std::vector<ShortId> sorted(reference.begin(), reference.end());
    BOOST_REQUIRE(peeler.reset(sorted) == Error::ok);
    BOOST_REQUIRE(peeler.append(residual) == Error::ok);
    std::vector<SignedItem> output(600);
    std::vector<DecodeAudit> audit(600);
    const auto result = peeler.run(output, audit);
    BOOST_REQUIRE(result.error == Error::ok);
    BOOST_CHECK(result.done);
    BOOST_CHECK_EQUAL(result.item_count, 600U);
    for (const auto id : added) BOOST_CHECK(peeler.contains(id));
    for (const auto id : removed) BOOST_CHECK(!peeler.contains(id));
    std::set<ShortId> gone(removed.begin(), removed.end());
    for (const auto id : reference) BOOST_CHECK(peeler.contains(id) == (gone.count(id) == 0));
    // Later single changes see the merged reference.
    BOOST_CHECK(peeler.reference_change(*added.begin(), Sign::positive) == Error::duplicate);
    BOOST_CHECK(peeler.reference_change(*gone.begin(), Sign::negative) == Error::not_found);
    BOOST_CHECK(peeler.reference_change(*added.begin(), Sign::negative) == Error::ok);
    BOOST_CHECK(!peeler.contains(*added.begin()));
    BOOST_CHECK(peeler.reference_change(*gone.begin(), Sign::positive) == Error::ok);
    BOOST_CHECK(peeler.contains(*gone.begin()));
}
/** §1.1: the same events give the same transcript, and a different seed gives another. */
BOOST_AUTO_TEST_CASE(transcript_is_deterministic) {
    const auto play = [](std::uint64_t seed) {
        Net net(8, seed);
        const auto a = tx(1), b = tx(2), c = tx(3), d = tx(4);
        for (std::size_t i = 0; i < 8; ++i) net.tip(i, i % 3 == 0 ? std::vector<TxHandle>{a, b} : std::vector<TxHandle>{a, b, c});
        net.admit(0, d);
        (void)net.run(40000000, [&] { return std::all_of(net.frozen.begin(), net.frozen.end(), [](const auto &list) { return !list.empty(); }); });
        return net.transcript;
    };
    const auto first = play(3), second = play(3), other = play(4);
    BOOST_CHECK(first == second);
    BOOST_CHECK(first != other);
    BOOST_CHECK_GT(first.size(), 50U);
}
/** §8.2: reversed hysteresis outside a conflict set, a strict majority inside one, and both caps. */
BOOST_AUTO_TEST_CASE(majority_rules_of_contract_v5) {
    const VoteThresholds bars{24, 19, 31};
    using rules::Majority;
    const auto update = [&](Majority now, std::uint32_t yes, std::uint32_t no, bool conflict = false) {
        return rules::update_majority(now, yes, no, 37, 29, bars, conflict, 29);
    };
    // Below `a` in total, nothing moves.
    auto m = update({3, 1, Preference::in}, 20, 8);
    BOOST_CHECK_EQUAL(m.count_in, 3U);
    BOOST_CHECK_EQUAL(m.count_out, 1U);
    // Staying IN takes 24, coming in takes 19.
    m = update({1, 0, Preference::in}, 23, 6);
    BOOST_CHECK_EQUAL(m.count_out, 1U);
    BOOST_CHECK(m.preference == Preference::in);  // Tied, so it keeps its value.
    m = update({1, 0, Preference::in}, 24, 5);
    BOOST_CHECK_EQUAL(m.count_in, 2U);
    m = update({0, 1, Preference::out}, 19, 10);
    BOOST_CHECK_EQUAL(m.count_in, 1U);
    BOOST_CHECK(m.preference == Preference::out);
    m = update({0, 1, Preference::out}, 18, 11);
    BOOST_CHECK_EQUAL(m.count_out, 2U);
    // The cap raises the smaller counter.
    m = update({5, 3, Preference::in}, 30, 0);
    BOOST_CHECK_EQUAL(m.count_in, 6U);
    BOOST_CHECK_EQUAL(m.count_out, 4U);
    // With no majority of K, the plurality moves a conflict set once enough answered, and a tie doesn't.
    m = update({0, 0, Preference::out}, 18, 12, true);
    BOOST_CHECK_EQUAL(m.count_in, 1U);
    BOOST_CHECK(m.preference == Preference::in);
    m = update({0, 0, Preference::in}, 12, 18, true);
    BOOST_CHECK_EQUAL(m.count_out, 1U);
    BOOST_CHECK(m.preference == Preference::out);
    m = update({1, 1, Preference::in}, 16, 12, true);  // 28 answers, below a=29.
    BOOST_CHECK_EQUAL(m.count_in, 1U);
    BOOST_CHECK_EQUAL(m.count_out, 1U);
    m = update({1, 1, Preference::in}, 15, 15, true);
    BOOST_CHECK_EQUAL(m.count_in, 1U);
    BOOST_CHECK_EQUAL(m.count_out, 1U);
    // Inside a conflict set, K/2 counts whatever the total, and the cap is 8.
    m = update({0, 0, Preference::out}, 19, 0, true);
    BOOST_CHECK_EQUAL(m.count_in, 1U);
    BOOST_CHECK(m.preference == Preference::in);
    m = update({2, 2, Preference::in}, 18, 18, true);
    BOOST_CHECK_EQUAL(m.count_in, 2U);
    BOOST_CHECK_EQUAL(m.count_out, 2U);
    m = update({10, 2, Preference::in}, 30, 0, true);
    BOOST_CHECK_EQUAL(m.count_in, 11U);
    BOOST_CHECK_EQUAL(m.count_out, 3U);
    // The coin skips only where neither side reached `a`.
    BOOST_CHECK(rules::coin_skips_update(true, 18, 18, 29));
    BOOST_CHECK(!rules::coin_skips_update(false, 18, 18, 29));
    BOOST_CHECK(!rules::coin_skips_update(true, 29, 8, 29));
    BOOST_CHECK(!rules::coin_skips_update(true, 8, 29, 29));
    // The IN side of a run starts at the gate g, and a round between `a` and g clears the run.
    BOOST_CHECK(rules::round_side(31, 0, 29, 31, false).side == detail::RunSide::in);
    BOOST_CHECK(rules::round_side(31, 0, 29, 31, true).side == detail::RunSide::none);
    BOOST_CHECK(rules::round_side(30, 0, 29, 31, false).side == detail::RunSide::none);
    BOOST_CHECK(rules::round_side(0, 29, 29, 31, false).side == detail::RunSide::out);
}
/** Published SipHash-2-4 vectors for key 00..0f, and the byte form against the fixed form. */
BOOST_AUTO_TEST_CASE(siphash_byte_form) {
    const std::uint64_t k0 = 0x0706050403020100ULL, k1 = 0x0f0e0d0c0b0a0908ULL;
    std::array<std::uint8_t, 41> message{};
    for (std::size_t i = 0; i < message.size(); ++i) message[i] = static_cast<std::uint8_t>(i);
    BOOST_CHECK_EQUAL(detail::siphash(k0, k1, message.data(), 0), 0x726fdb47dd0e0e31ULL);
    BOOST_CHECK_EQUAL(detail::siphash(k0, k1, message.data(), 8), 0x93f5f5799a932462ULL);
    const std::uint64_t x = 0x1122334455667788ULL;
    std::array<std::uint8_t, 9> fixed{};
    fixed[0] = 3;
    for (std::size_t i = 0; i < 8; ++i) fixed[1 + i] = static_cast<std::uint8_t>(x >> (8 * i));
    BOOST_CHECK_EQUAL(detail::siphash(k0, k1, fixed.data(), fixed.size()), detail::siphash_domain_id(k0, k1, 3, x));
}
/** §6.1: the repair kinds and cumulative mode round trip, and their grammar is enforced. */
BOOST_AUTO_TEST_CASE(wire_additions_of_contract_v5) {
    Header header;
    header.tip_context.fill(1);
    header.epoch = 1;
    header.poll_id = 9;
    RepairReq request;
    request.header = header;
    request.nonce.fill(2);
    request.root.fill(3);
    request.ranges = {{1, 5}, {6, 6}, {100, 200}};
    const auto parsed = parse(frame(request));
    BOOST_REQUIRE(parsed.error == ParseError::ok);
    const auto &back = std::get<RepairReq>(*parsed.message);
    BOOST_CHECK_EQUAL(back.ranges.size(), 3U);
    BOOST_CHECK_EQUAL(back.ranges[2].hi, 200U);
    const auto refused = [&](RepairReq bad) { return parse(frame(bad)).error == ParseError::invalid_field; };
    auto bad = request;
    bad.ranges = {};
    BOOST_CHECK(refused(bad));
    bad = request;
    bad.ranges = {{5, 1}};
    BOOST_CHECK(refused(bad));
    bad = request;
    bad.ranges = {{1, 5}, {5, 6}};
    BOOST_CHECK(refused(bad));
    bad = request;
    bad.scope = 2;
    BOOST_CHECK(refused(bad));
    bad = request;
    bad.ranges.clear();
    for (ShortId i = 0; i < 17; ++i) bad.ranges.push_back({i * 2 + 1, i * 2 + 1});
    BOOST_CHECK(refused(bad));
    RepairReply reply;
    reply.header = header;
    reply.root_vote.fill(4);
    reply.ranges.resize(1);
    reply.ranges[0].count = 1;
    reply.ranges[0].hashes.resize(4);
    const auto reply_bytes = frame(reply);
    const auto parsed_reply = parse(reply_bytes);
    BOOST_REQUIRE(parsed_reply.error == ParseError::ok);
    BOOST_CHECK_EQUAL(std::get<RepairReply>(*parsed_reply.message).ranges[0].hashes.size(), 4U);
    reply.ranges[0].hashes.resize(5);
    BOOST_CHECK(parse(frame(reply)).error == ParseError::invalid_field);
    // §6.5 correlates kinds 1 to 4 only.
    BOOST_CHECK(!peek_correlation(reply_bytes).has_value());
    Poll poll;
    poll.header = header;
    poll.mode = PollMode::cumulative;
    poll.set_size = 1;
    poll.n = 1;
    poll.cells.resize(1);
    poll.cells[0].count = 1;
    const auto parsed_poll = parse(frame(poll));
    BOOST_REQUIRE(parsed_poll.error == ParseError::ok);
    BOOST_CHECK(std::get<Poll>(*parsed_poll.message).mode == PollMode::cumulative);
    poll.n = 2;
    BOOST_CHECK(parse(frame(poll)).error == ParseError::invalid_field);
}
/** §8.5: 30 rounds on the clock mark a set contested. Its members leave W and cuts, the mark
 * and the members' active class survive an idle cut, and the mark clears at tip reset. */
BOOST_AUTO_TEST_CASE(conflict_set_becomes_contested_at_the_bound) {
    auto node = connected_node(8, 30);
    const TxHandle left = std::make_shared<Body>(1, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    const TxHandle right = std::make_shared<Body>(2, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    node.apply(tip_event({{left, 1}, {right, 2}}), 0);
    Time now = 0;
    // Abstentions keep the counters still, so no member reaches FINAL-in and only the clock runs.
    const auto abstain_round = [&] {
        now += 1000000;
        const auto actions = node.apply(TimerFired{}, now);
        BOOST_REQUIRE(node.stats().round.open);
        for (const auto &action : actions) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
        }
        BOOST_REQUIRE(!node.stats().round.open);
    };
    BOOST_CHECK(body_of(node.stats(), left).effective_in != body_of(node.stats(), right).effective_in);
    for (int round = 0; round < 29; ++round) abstain_round();
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 0U);
    BOOST_CHECK(body_of(node.stats(), left).effective_in != body_of(node.stats(), right).effective_in);
    abstain_round();
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
    // §8.5: both are contested and neither is blocked, so their items go on gaining evidence.
    // From v5.28 the idle cut keeps them active with their items, and the marks outlast it.
    now += 100000000;
    node.apply(EpochCutRequest{}, now);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, left).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, right).body_class == BodyClass::active);
    BOOST_CHECK(!body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 1U);
    // A tip reset clears the marks and clocks, and both sides are selected again.
    node.apply(tip_event({{left, 1}, {right, 2}}, 2), now);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, left).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, right).body_class == BodyClass::active);
}
namespace {
/** The poll of recovery_outcomes_and_stale_tokens: one ID more than the node holds. */
FetchBody fetch_stranger(SnowstormNode &node, const TxHandle &known, const TxHandle &stranger, PeerId peer, Time now) {
    auto poll = prefix_poll(node.stats(), 2, 4);
    poll.cells.assign(4, Cell{});
    const auto add = [&](ShortId id) {
        ScheduleIterator it(id, 3);
        while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    };
    add(id_of(known));
    add(id_of(stranger));
    for (const auto &action : node.apply(WireMessage{peer, frame(poll)}, now)) {
        if (const auto *fetch = std::get_if<FetchBody>(&action)) return *fetch;
    }
    BOOST_FAIL("no fetch");
    return {};
}
BodyOutcome refused_outcome(const FetchBody &fetch, const TxHandle &body, RefusalReason reason) {
    BodyOutcome outcome;
    outcome.fetch_id = fetch.fetch_id;
    outcome.status = BodyStatus::refused;
    outcome.binding = BodyBinding::matched;
    outcome.body_tx_hash = body->tx_hash();
    outcome.refusal = reason;
    if (reason == RefusalReason::hold_budget) outcome.hold_scope = HoldScope::donor;
    return outcome;
}
} // namespace
/** §7.3: hold_limit needs a valid list, marks its outpoints until the tip, and backs off fetches. */
BOOST_AUTO_TEST_CASE(hold_limit_outcome) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle known = std::make_shared<Body>(1, std::vector<OutPointKey>{shared});
    const TxHandle stranger = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    auto outcome = refused_outcome(fetch, stranger, RefusalReason::hold_limit);
    // Empty, repeated or unordered lists are illegal, and so is a list on another reason.
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    outcome.conflict_outpoints = {shared, shared};
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    outcome.conflict_outpoints = {{make_id(90, 3), 0}, shared};
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    auto other_reason = refused_outcome(fetch, stranger, RefusalReason::policy);
    other_reason.conflict_outpoints = {shared};
    node.apply(other_reason, 2);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    BOOST_CHECK_EQUAL(node.stats().counters.hold_backoffs, 0U);
    BOOST_CHECK(body_of(node.stats(), known).effective_in);
    outcome.conflict_outpoints = {shared};
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, 1U);
    // A lone body keeps the mark.
    BOOST_CHECK(!body_of(stats, known).effective_in);
    BOOST_CHECK(stats.records.empty());
    for (const auto &peer : stats.peers) BOOST_CHECK_EQUAL(peer.refusal_marks_charged + peer.fault_marks_charged, 0U);
    // §7.1 row 4: the backoff stops a later claim. HoldSpaceAvailable lets it fetch again.
    auto poll = prefix_poll(stats, 2, 4);
    const auto claim = [&](Time now) {
        poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, static_cast<PollId>(now)};
        poll.cells.assign(4, Cell{});
        for (const auto id : {id_of(known), id_of(stranger)}) {
            ScheduleIterator it(id, 3);
            while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
        }
        const auto actions = node.apply(WireMessage{3, frame(poll)}, now);
        return std::any_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<FetchBody>(a); });
    };
    BOOST_CHECK(!claim(3));
    node.apply(HoldSpaceAvailable{}, 4);
    BOOST_CHECK(claim(5));
    // An admission that gives the outpoint two tracked spenders lifts the denial bit, and it's a pair again.
    node.apply(TxAdmitted{{stranger, 9}, 2}, 6);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, known).effective_in || body_of(stats, stranger).effective_in);
}
/** §7.3: a mark is keyed on the outpoint, so it applies to a body that arrives later. */
BOOST_AUTO_TEST_CASE(hold_limit_mark_applies_to_a_later_body) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle known = tx(1);
    const TxHandle stranger = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    const TxHandle later = std::make_shared<Body>(3, std::vector<OutPointKey>{shared});
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    auto outcome = refused_outcome(fetch, stranger, RefusalReason::hold_limit);
    outcome.conflict_outpoints = {shared};
    node.apply(outcome, 2);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    BOOST_CHECK(body_of(node.stats(), known).effective_in);
    node.apply(TxAdmitted{{later, 5}, 2}, 3);
    const auto stats = node.stats();
    BOOST_CHECK(body_of(stats, later).body_class == BodyClass::open);
    const auto reports = cut_reports(node.apply(EpochCutRequest{}, 4));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK(!reports[0].performed);  // W holds `known`, so no cut runs, and `later` waits.
}
/** §7.3: hold_budget backs off and sets no mark, so the known side stays in W. */
BOOST_AUTO_TEST_CASE(hold_budget_sets_no_mark) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle known = std::make_shared<Body>(1, std::vector<OutPointKey>{shared});
    const TxHandle stranger = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    node.apply(refused_outcome(fetch, stranger, RefusalReason::hold_budget), 2);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_budget_refusals, 1U);
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, 1U);
    BOOST_CHECK(body_of(stats, known).effective_in);
    for (const auto &peer : stats.peers) BOOST_CHECK_EQUAL(peer.refusal_marks_charged + peer.fault_marks_charged, 0U);
}
/** §7.3: frozen_conflict ends the record with a local mark and charges no donor. */
BOOST_AUTO_TEST_CASE(frozen_conflict_outcome) {
    auto node = connected_node(8);
    const TxHandle known = tx(1);
    const TxHandle stranger = tx(2);
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    node.apply(refused_outcome(fetch, stranger, RefusalReason::frozen_conflict), 2);
    const auto stats = node.stats();
    BOOST_CHECK(stats.records.empty());
    for (const auto &peer : stats.peers) BOOST_CHECK_EQUAL(peer.refusal_marks_charged, 0U);
}
/** §7.3: held has admitted's effect, and is counted. */
BOOST_AUTO_TEST_CASE(held_outcome_waits_for_admission) {
    auto node = connected_node(8);
    const TxHandle known = tx(1);
    const TxHandle stranger = tx(2);
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    BodyOutcome outcome;
    outcome.fetch_id = fetch.fetch_id;
    outcome.status = BodyStatus::held;
    outcome.binding = BodyBinding::matched;
    outcome.body_tx_hash = stranger->tx_hash();
    node.apply(outcome, 2);
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.held_bodies, 1U);
    BOOST_CHECK(stats.records[0].state == RecordState::awaiting_admission);
}
/** §6.9: an answer after its round updates the estimate, casts no vote, and is counted once. */
BOOST_AUTO_TEST_CASE(late_reply_updates_the_estimate) {
    auto node = connected_node(8);
    node.apply(tip_event({{tx(1), 1}}), 0);
    const auto opened = node.apply(TimerFired{}, 1);
    std::vector<Send> sends;
    for (const auto &action : opened) if (const auto *send = std::get_if<Send>(&action)) sends.push_back(*send);
    BOOST_REQUIRE_EQUAL(sends.size(), 8U);
    const auto deadline = node.stats().round.deadline;
    node.apply(TimerFired{}, deadline);
    const auto poll = std::get<Poll>(*parse(sends[0].bytes).message);
    const auto late_at = deadline + 12;
    const auto before = node.stats().counters;
    const auto votes_before = item_of(node.stats(), id_of(tx(1))).count_in;
    ReplyAbstain abstain{poll.header, AbstainReason::resource_limited};
    node.apply(WireMessage{sends[0].peer, frame(abstain)}, late_at);
    BOOST_CHECK_EQUAL(node.stats().counters.late_replies, before.late_replies);
    // A REPLY_MATCH with a garbage proof still counts: only the fixed bytes are read.
    ReplyMatch match;
    match.header = poll.header;
    node.apply(WireMessage{sends[0].peer, frame(match)}, late_at);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.late_replies, before.late_replies + 1);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(tx(1))).count_in, votes_before);
    const auto observed = std::find_if(stats.peers.begin(), stats.peers.end(), [&](const auto &peer) { return peer.peer == sends[0].peer; });
    BOOST_REQUIRE(observed != stats.peers.end());
    BOOST_CHECK_EQUAL(observed->reply_estimate, late_at - 1);
    // The record is spent.
    node.apply(WireMessage{sends[0].peer, frame(match)}, late_at + 1);
    BOOST_CHECK_EQUAL(node.stats().counters.late_replies, before.late_replies + 1);
}
/** §8.7: an item reaching FINAL-out returns HeldEvictable for its bodies. A second body keeps W
 * nonempty, since an empty W would make an idle cut due and discard the item. */
BOOST_AUTO_TEST_CASE(final_out_returns_held_evictable) {
    auto node = connected_node(8);
    const TxHandle body = tx(1), anchor = tx(2);
    node.apply(tip_event({{body, 1}, {anchor, 2}}), 0);
    Time now = 0;
    bool seen = false;
    const std::vector<ShortId> asserted{id_of(anchor)};
    for (int round = 0; round < 60 && !seen; ++round) {
        now += 1000000;
        const auto opened = node.apply(TimerFired{}, now);
        const auto stats = node.stats();
        BOOST_REQUIRE(stats.round.open);
        const auto &a_cap = stats.advertised_ids;
        for (const auto &action : opened) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            ReplyDiff diff;
            diff.header = poll.header;
            diff.root_vote.fill(0x77);
            diff.set_size = asserted.size();
            diff.basis_check = basis_check(poll.nonce, asserted);
            std::set_difference(a_cap.begin(), a_cap.end(), asserted.begin(), asserted.end(), std::back_inserter(diff.wanted));
            std::set_difference(asserted.begin(), asserted.end(), a_cap.begin(), a_cap.end(), std::back_inserter(diff.missing));
            for (const auto &result : node.apply(WireMessage{send->peer, frame(diff)}, now)) {
                if (const auto *evictable = std::get_if<HeldEvictable>(&result)) {
                    BOOST_CHECK(evictable->key.tx_hash == body->tx_hash());
                    BOOST_CHECK_EQUAL(evictable->incarnation, 1U);
                    seen = true;
                }
            }
        }
    }
    BOOST_CHECK(seen);
}
/** §6.12: the responder charges both buckets, limits a connection and answers per range. */
BOOST_AUTO_TEST_CASE(repair_responder) {
    auto node = connected_node(8);
    const TxHandle first = tx(1), second = tx(2);
    node.apply(tip_event({{first, 1}, {second, 2}}), 0);
    auto stats = node.stats();
    RepairReq request;
    request.header = {stats.tip_context, stats.epoch, stats.prefix_root, 5};
    request.nonce.fill(9);
    request.root.fill(0x55);
    const auto low = std::min(id_of(first), id_of(second));
    const auto high = std::max(id_of(first), id_of(second));
    request.ranges = {{low, low}, {low + 1, UINT64_MAX}};
    const auto budget_before = stats.peers[0].responder_budget;
    const auto actions = node.apply(WireMessage{1, frame(request)}, 1);
    const RepairReply *reply = nullptr;
    ParseResult parsed;
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) {
            parsed = parse(send->bytes);
            BOOST_REQUIRE(parsed.error == ParseError::ok);
            reply = std::get_if<RepairReply>(&*parsed.message);
        }
    }
    BOOST_REQUIRE(reply != nullptr);
    BOOST_REQUIRE_EQUAL(reply->ranges.size(), 2U);
    BOOST_CHECK_EQUAL(reply->ranges[0].count, 1U);
    BOOST_CHECK_EQUAL(reply->ranges[0].hashes.size(), 1U);
    BOOST_CHECK_EQUAL(reply->ranges[1].count, 1U);
    BOOST_CHECK(reply->ranges[1].hashes.empty());
    BOOST_CHECK(reply->root_vote == stats.working_root);
    (void)high;
    (void)budget_before;
    // Domains 3 and 4, by the stated formula.
    Proof expected{};
    std::array<std::uint8_t, 41> message{};
    const auto hash = (id_of(first) == low ? first : second)->tx_hash();
    for (std::size_t i = 0; i < 8; ++i) message[1 + i] = static_cast<std::uint8_t>(low >> (8 * i));
    std::copy(hash.begin(), hash.end(), message.begin() + 9);
    const std::uint64_t k = 0x0909090909090909ULL;
    for (std::size_t half = 0; half < 2; ++half) {
        message[0] = static_cast<std::uint8_t>(3 + half);
        const auto word = detail::siphash(k, k, message.data(), message.size());
        for (std::size_t i = 0; i < 8; ++i) expected[half * 8 + i] = static_cast<std::uint8_t>(word >> (8 * i));
    }
    BOOST_CHECK(reply->ranges[0].xor_value == expected);
    // Another request inside the interval abstains, on this connection only.
    BOOST_CHECK(abstain_reason(node.apply(WireMessage{1, frame(request)}, 2)) == AbstainReason::resource_limited);
    const auto other = node.apply(WireMessage{2, frame(request)}, 2);
    BOOST_REQUIRE_EQUAL(other.size(), 1U);
    BOOST_CHECK(std::holds_alternative<RepairReply>(*parse(std::get<Send>(other[0]).bytes).message));
    // A malformed request is attributable.
    request.scope = 0;
    auto malformed = frame(request);
    malformed.pop_back();
    const auto faulted = node.apply(WireMessage{3, malformed}, 4);
    BOOST_CHECK(std::any_of(faulted.begin(), faulted.end(), [](const Action &a) { return std::holds_alternative<PeerMisbehaved>(a); }));
}
namespace {
/** Two hashes with one short ID under KEY, found by a cycle search over about 2^33 evaluations. */
constexpr std::uint64_t COLLIDING_A{17508456182207572859ULL}, COLLIDING_B{17703787892965044410ULL};
class Colliding final : public TxBody {
public:
    Colliding(std::uint64_t name, std::uint64_t x, std::vector<OutPointKey> inputs) : txid_(make_id(name, 1)), inputs_(std::move(inputs)) {
        hash_[0] = 0xC0;
        for (int i = 0; i < 8; ++i) hash_[1 + i] = static_cast<Byte>(x >> (8 * i));
    }
    TxId txid() const noexcept override { return txid_; }
    TxHash tx_hash() const noexcept override { return hash_; }
    std::span<const OutPointKey> spent_inputs() const noexcept override { return inputs_; }
private:
    TxId txid_;
    TxHash hash_{};
    std::vector<OutPointKey> inputs_;
};
TxHandle colliding(std::uint64_t name, std::uint64_t x) {
    return std::make_shared<Colliding>(name, x, std::vector<OutPointKey>{{make_id(name + 2000000, 3), 0}});
}
Root root_of(const std::vector<TxHandle> &bodies) {
    const Commitment commitment;
    return commitment.apply(commitment.empty(), bodies, {})->root();
}
std::optional<Send> repair_request_in(const Actions &actions) {
    for (const auto &action : actions) {
        const auto *send = std::get_if<Send>(&action);
        if (send != nullptr && (*send).bytes[1] == static_cast<Byte>(Kind::repair_req)) return *send;
    }
    return std::nullopt;
}
} // namespace
/** §8.5: one body per bucket. The other stays active, its ID stays out of X, and a root that `a`
 * replies report moves the bucket to the body that makes it. */
BOOST_AUTO_TEST_CASE(one_body_per_bucket_and_adoption) {
    const auto first = colliding(1, COLLIDING_A), second = colliding(2, COLLIDING_B);
    BOOST_REQUIRE_EQUAL(id_of(first), id_of(second));
    BOOST_REQUIRE(first->tx_hash() != second->tx_hash());
    auto node = connected_node(8);
    node.apply(tip_event({{first, 1}, {second, 2}}), 0);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.advertised_ids.size(), 1U);
    BOOST_CHECK(stats.exclusions.empty());
    BOOST_CHECK(body_of(stats, first).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, second).body_class == BodyClass::active);
    // The lower TxKey stands for the bucket.
    const bool first_low = first->txid() < second->txid();
    BOOST_CHECK_EQUAL(body_of(stats, first).effective_in, first_low);
    BOOST_CHECK_EQUAL(body_of(stats, second).effective_in, !first_low);
    const auto &other = first_low ? second : first;
    const auto &current = first_low ? first : second;
    // A root reported by fewer than `a` replies moves nothing: K=3 here, so use a different root each.
    Time now = 0;
    diff_round(node, now, {id_of(first)});
    stats = node.stats();
    BOOST_CHECK(body_of(stats, current).effective_in);
    diff_round(node, now, {id_of(first)}, root_of({other}));
    stats = node.stats();
    BOOST_CHECK(body_of(stats, other).effective_in);
    BOOST_CHECK(!body_of(stats, current).effective_in);
    BOOST_CHECK(stats.working_root == root_of({other}));
    BOOST_CHECK(stats.exclusions.empty());
}
/** §6.12: equal IDs under a different root from enough peers start one repair per round, with a
 * real responder narrowing to the differing bucket. The body joins the live item. */
BOOST_AUTO_TEST_CASE(repair_narrows_fetches_and_admits) {
    const auto mine = colliding(1, COLLIDING_A), theirs = colliding(2, COLLIDING_B);
    std::vector<AdmittedEntry> shared;
    std::vector<ShortId> ids{id_of(mine)};
    for (std::uint64_t i = 0; i < 40; ++i) {
        const auto body = tx(100 + i);
        shared.push_back({body, 10 + i});
        ids.push_back(id_of(body));
    }
    std::sort(ids.begin(), ids.end());
    auto with = [&](const TxHandle &body) {
        auto entries = shared;
        entries.push_back({body, 1});
        return entries;
    };
    auto node = connected_node(8);
    node.apply(tip_event(with(mine)), 0);
    SnowstormNode responder(base_config(6));
    for (PeerId peer = 1; peer <= 8; ++peer) responder.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    responder.apply(tip_event(with(theirs)), 0);
    Time now = 0;
    const auto actions = diff_round(node, now, ids);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.same_ids_different_root, 8U);
    BOOST_CHECK_EQUAL(stats.counters.repairs_started, 1U);
    auto request = repair_request_in(actions);
    BOOST_REQUIRE(request);
    const auto first_request = std::get<RepairReq>(*parse(request->bytes).message);
    BOOST_CHECK_EQUAL(first_request.ranges.size(), 16U);
    BOOST_CHECK_EQUAL(first_request.ranges.front().lo, 0U);
    BOOST_CHECK_EQUAL(first_request.ranges.back().hi, UINT64_MAX);
    std::optional<FetchBody> fetch;
    for (int step = 0; step < 6 && !fetch; ++step) {
        now += 2000000;
        const auto answered = responder.apply(WireMessage{request->peer, request->bytes}, now);
        const auto sent = std::find_if(answered.begin(), answered.end(), [](const Action &a) { return std::holds_alternative<Send>(a); });
        BOOST_REQUIRE(sent != answered.end());
        const auto &answer = std::get<Send>(*sent);
        BOOST_REQUIRE(std::holds_alternative<RepairReply>(*parse(answer.bytes).message));
        const auto next = node.apply(WireMessage{request->peer, answer.bytes}, now);
        for (const auto &action : next) {
            BOOST_CHECK(!std::holds_alternative<PeerMisbehaved>(action));
            if (const auto *found = std::get_if<FetchBody>(&action)) fetch = *found;
        }
        if (fetch) break;
        request = repair_request_in(next);
        BOOST_REQUIRE(request);
        // Narrowing asks for a smaller part of the space each time.
        BOOST_CHECK_LE(std::get<RepairReq>(*parse(request->bytes).message).ranges.size(), 16U);
    }
    BOOST_REQUIRE(fetch);
    BOOST_CHECK_EQUAL(fetch->short_id, id_of(theirs));
    BOOST_REQUIRE(fetch->expected_tx_hash);
    BOOST_CHECK(*fetch->expected_tx_hash == theirs->tx_hash());
    stats = node.stats();
    BOOST_CHECK_GE(stats.counters.repair_polls, 2U);
    BOOST_CHECK(stats.records.empty());  // Repair-bound, so the ID's own rows are untouched.
    BodyOutcome outcome;
    outcome.fetch_id = fetch->fetch_id;
    outcome.status = BodyStatus::admitted;
    outcome.binding = BodyBinding::matched;
    outcome.body_tx_hash = theirs->tx_hash();
    node.apply(outcome, now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    node.apply(TxAdmitted{{theirs, 99}, 2}, now);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.repair_bodies, 1U);
    BOOST_CHECK(body_of(stats, theirs).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, mine).effective_in != body_of(stats, theirs).effective_in);
    BOOST_CHECK_EQUAL(stats.advertised_ids.size(), ids.size());
    BOOST_CHECK(stats.exclusions.empty());
}
namespace {
/** Runs a round that starts a repair at K=3 and returns its request. */
Send started_repair(SnowstormNode &node, Time &now, const TxHandle &body) {
    const auto request = repair_request_in(diff_round(node, now, {id_of(body)}));
    BOOST_REQUIRE(request);
    return *request;
}
RepairReply reply_to(const RepairReq &request, std::uint64_t count, std::vector<TxHash> hashes) {
    RepairReply reply;
    reply.header = request.header;
    reply.root_vote.fill(0x77);
    reply.ranges.resize(request.ranges.size());
    reply.ranges[0].count = count;
    reply.ranges[0].xor_value.fill(0x5a);
    reply.ranges[0].hashes = std::move(hashes);
    return reply;
}
} // namespace
/** §6.12: a differing count ends a repair, a hash not mapping to the ID is attributable, a slot ends
 * at its deadline, and a peer starts at most one repair per interval. */
BOOST_AUTO_TEST_CASE(repair_ends_and_limits) {
    const auto mine = colliding(1, COLLIDING_A), theirs = colliding(2, COLLIDING_B), unrelated = tx(5);
    auto node = connected_node(8);
    node.apply(tip_event({{mine, 1}}), 0);
    Time now = 0;
    auto started = started_repair(node, now, mine);
    auto request = std::get<RepairReq>(*parse(started.bytes).message);
    BOOST_REQUIRE_EQUAL(request.ranges.size(), 1U);
    BOOST_CHECK_EQUAL(request.ranges[0].lo, id_of(mine));
    // Count differs: the premise failed, with no fault.
    auto actions = node.apply(WireMessage{started.peer, frame(reply_to(request, 2, {}))}, now);
    BOOST_CHECK(actions.empty());
    BOOST_CHECK_EQUAL(node.stats().counters.repair_aborted, 1U);
    // A repeat after the session ended is stale.
    const auto stale_before = node.stats().counters.stale_replies;
    node.apply(WireMessage{started.peer, frame(reply_to(request, 1, {}))}, now);
    BOOST_CHECK_EQUAL(node.stats().counters.stale_replies, stale_before + 1);
    // Another reporter in the next round. A hash under a different ID is attributable.
    const auto second = started_repair(node, now, mine);
    BOOST_CHECK_NE(second.peer, started.peer);
    request = std::get<RepairReq>(*parse(second.bytes).message);
    actions = node.apply(WireMessage{second.peer, frame(reply_to(request, 1, {unrelated->tx_hash()}))}, now);
    BOOST_REQUIRE_EQUAL(actions.size(), 1U);
    BOOST_CHECK(std::get<PeerMisbehaved>(actions[0]).reason == Misbehavior::inconsistent_reply);
    BOOST_CHECK_EQUAL(node.stats().counters.repair_aborted, 2U);
    // The third reporter's session runs out at its deadline.
    const auto third = started_repair(node, now, mine);
    BOOST_CHECK_NE(third.peer, started.peer);
    BOOST_CHECK_NE(third.peer, second.peer);
    // The other five peers start too. Every peer has now started within the interval, so another
    // round starts nothing.
    for (int peer = 0; peer < 5; ++peer) {
        const auto session = started_repair(node, now, mine);
        node.apply(WireMessage{session.peer, frame(ReplyAbstain{std::get<RepairReq>(*parse(session.bytes).message).header, AbstainReason::resource_limited})}, now);
    }
    const auto repairs_before = node.stats().counters.repairs_started;
    BOOST_CHECK(!repair_request_in(diff_round(node, now, {id_of(mine)})));
    BOOST_CHECK_EQUAL(node.stats().counters.repairs_started, repairs_before);
    const auto aborted_before = node.stats().counters.repair_aborted;
    now += 400000000;
    for (const auto &action : node.apply(TimerFired{}, now)) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
    }
    BOOST_CHECK_EQUAL(node.stats().counters.repair_aborted, aborted_before + 1);
    // An abstention ends a session too, and past the interval the peer is eligible again.
    now += 1000000;
    const auto again = started_repair(node, now, mine);
    request = std::get<RepairReq>(*parse(again.bytes).message);
    node.apply(WireMessage{again.peer, frame(ReplyAbstain{request.header, AbstainReason::resource_limited})}, now);
    BOOST_CHECK_EQUAL(node.stats().counters.repair_aborted, aborted_before + 2);
    // A failed body keys by hash, and a later reply doesn't fetch it again.
    now += 1000000;
    auto next = started_repair(node, now, mine);
    request = std::get<RepairReq>(*parse(next.bytes).message);
    const auto fetched = node.apply(WireMessage{next.peer, frame(reply_to(request, 1, {theirs->tx_hash()}))}, now);
    BOOST_REQUIRE_EQUAL(fetched.size(), 1U);
    BodyOutcome outcome;
    outcome.fetch_id = std::get<FetchBody>(fetched[0]).fetch_id;
    outcome.status = BodyStatus::not_found;
    node.apply(outcome, now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    BOOST_CHECK(node.stats().rejected.empty());
    next = started_repair(node, now, mine);
    request = std::get<RepairReq>(*parse(next.bytes).message);
    BOOST_CHECK(node.apply(WireMessage{next.peer, frame(reply_to(request, 1, {theirs->tx_hash()}))}, now).empty());
}
/** §8.1: K follows D down, and a round always samples K peers. */
BOOST_AUTO_TEST_CASE(k_follows_d_down) {
    auto config = base_config(5);
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    Time now = 0;
    diff_round(node, now, {id_of(tx(1))});
    BOOST_CHECK_EQUAL(node.stats().latched_k, 8U);
    // Raising D changes nothing inside an epoch.
    node.apply(PeerConnected{9, {WIRE_VERSION, 100, true}}, now);
    diff_round(node, now, {id_of(tx(1))});
    BOOST_CHECK_EQUAL(node.stats().latched_k, 8U);
    BOOST_CHECK_GT(item_of(node.stats(), id_of(tx(1))).run_length, 0U);
    // One below K: K falls with it, the runs clear and the counters stay.
    node.apply(PeerDisconnected{9}, now);
    node.apply(PeerDisconnected{8}, now);
    const auto counted = item_of(node.stats(), id_of(tx(1))).count_in;
    now += 1000000;
    const auto actions = node.apply(TimerFired{}, now);
    const auto sends = std::count_if(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<Send>(a); });
    BOOST_CHECK_EQUAL(node.stats().latched_k, 7U);
    BOOST_CHECK_EQUAL(sends, 7);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id_of(tx(1))).run_length, 0U);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id_of(tx(1))).count_in, counted);
}
namespace {
/** Answers every slot of an open round with a prefix_mismatch abstention. */
void isolated_round(SnowstormNode &node, Time &now) {
    now += 20000000;
    for (const auto &action : node.apply(TimerFired{}, now)) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::prefix_mismatch})}, now);
    }
}
std::vector<Poll> polls_in(const Actions &actions) {
    std::vector<Poll> polls;
    for (const auto &action : actions) {
        if (const auto *send = std::get_if<Send>(&action)) polls.push_back(std::get<Poll>(*parse(send->bytes).message));
    }
    return polls;
}
} // namespace
/** §6.11: two isolated rounds enter catch-up: K cumulative polls and one probe outside K. A real
 * reply to the probe with W empty, or after a freeze, leaves it. */
BOOST_AUTO_TEST_CASE(catchup_entry_polls_and_exit) {
    auto node = connected_node(8);
    node.apply(tip_event({{tx(1), 1}}), 0);
    Time now = 0;
    isolated_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.catchup_rounds, 0U);
    isolated_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.prefix_isolated_rounds, 2U);
    now += 20000000;
    const auto opened = node.apply(TimerFired{}, now);
    const auto polls = polls_in(opened);
    BOOST_REQUIRE_EQUAL(polls.size(), 9U);
    BOOST_CHECK_EQUAL(node.stats().counters.catchup_rounds, 1U);
    BOOST_CHECK_EQUAL(node.stats().round.slots.size(), 8U);
    for (std::size_t i = 0; i < 8; ++i) BOOST_CHECK(polls[i].mode == PollMode::cumulative);
    BOOST_CHECK(polls[8].mode == PollMode::probe);
    BOOST_CHECK_EQUAL(polls[8].n, 0U);
    BOOST_CHECK_EQUAL(polls[8].cells.size(), 1U);
    // Rounds open no closer than the catch-up interval.
    std::vector<PeerId> peers;
    for (const auto &action : opened) if (const auto *send = std::get_if<Send>(&action)) peers.push_back(send->peer);
    BOOST_CHECK_EQUAL(peers[8], peers[0]);
    // Answering the real slots ends the round. The probe's reply is read by kind alone.
    ReplyMatch garbage;
    garbage.header = polls[8].header;
    node.apply(WireMessage{peers[8], frame(garbage)}, now);
    BOOST_CHECK(node.stats().round.open);
    BOOST_CHECK(node.stats().round.slots[0].state == SlotState::unanswered);
    for (std::size_t i = 0; i < 8; ++i) {
        node.apply(WireMessage{peers[i], frame(ReplyAbstain{polls[i].header, AbstainReason::resource_limited})}, now);
    }
    BOOST_REQUIRE(!node.stats().round.open);
    // W is nonempty and nothing froze, so it stays in catch-up, one interval apart.
    BOOST_CHECK(polls_in(node.apply(TimerFired{}, now + 100)).empty());
    const auto next = polls_in(node.apply(TimerFired{}, now + 1000000));
    BOOST_REQUIRE_EQUAL(next.size(), 9U);
    BOOST_CHECK(next[0].mode == PollMode::cumulative);
}
/** §6.11: a responder selects the cumulative state, and limits a connection without a refusal
 * restarting its interval. The poll ID doesn't matter, and the prefix needn't be its own. */
BOOST_AUTO_TEST_CASE(cumulative_poll_service) {
    auto node = connected_node(8);
    const auto body = tx(1);
    node.apply(tip_event({{body, 1}}), 0);
    auto stats = node.stats();
    Poll poll;
    poll.header = {stats.tip_context, stats.epoch, Root{}, 1};
    poll.header.prefix_root.fill(0x33);
    poll.nonce.fill(4);
    poll.mode = PollMode::cumulative;
    poll.root = stats.working_root;
    poll.set_size = 1;
    poll.n = 4;
    poll.cells.assign(4, Cell{});
    ScheduleIterator it(id_of(body), 3);
    while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id_of(body), Sign::positive);
    const auto reply_of = [](const Actions &actions) {
        for (const auto &action : actions) {
            if (const auto *send = std::get_if<Send>(&action)) return *parse(send->bytes).message;
        }
        BOOST_FAIL("no reply");
        return Message{};
    };
    const auto first = reply_of(node.apply(WireMessage{1, frame(poll)}, 1));
    const auto *match = std::get_if<ReplyMatch>(&first);
    BOOST_REQUIRE(match != nullptr);
    const std::vector<ShortId> ids{id_of(body)};
    BOOST_CHECK(match->proof == candidate_proof(poll.nonce, ids));
    // Inside the interval: an abstention, which doesn't restart it.
    BOOST_CHECK(abstain_reason(node.apply(WireMessage{1, frame(poll)}, 400000)) == AbstainReason::resource_limited);
    BOOST_CHECK(std::holds_alternative<ReplyMatch>(reply_of(node.apply(WireMessage{1, frame(poll)}, 500001))));
    // Another connection has its own interval.
    BOOST_CHECK(std::holds_alternative<ReplyMatch>(reply_of(node.apply(WireMessage{2, frame(poll)}, 500001))));
}
/** §8.5: a contested body keeps gaining evidence, FINAL-in lifts its marks, and rollover doesn't clear them. */
BOOST_AUTO_TEST_CASE(final_in_lifts_a_mark) {
    auto node = connected_node(8, 30);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle left = std::make_shared<Body>(1, std::vector<OutPointKey>{shared});
    const TxHandle right = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    const TxHandle anchor = tx(3);  // Keeps W nonempty, so no idle cut discards the items.
    node.apply(tip_event({{left, 1}, {right, 2}, {anchor, 3}}), 0);
    Time now = 0;
    for (int round = 0; round < 30; ++round) {
        now += 1000000;
        for (const auto &action : node.apply(TimerFired{}, now)) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
        }
    }
    auto stats = node.stats();
    BOOST_REQUIRE_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
    BOOST_CHECK(body_of(stats, anchor).effective_in);
    auto asserted = std::vector<ShortId>{id_of(left), id_of(anchor)};
    std::sort(asserted.begin(), asserted.end());
    now += 1000000;
    int rounds = 0;
    while (item_of(node.stats(), id_of(left)).finality != Finality::final_in) {
        BOOST_REQUIRE_LT(++rounds, 40);
        diff_round(node, now, asserted);
        // It stays out of W until the lift.
        if (item_of(node.stats(), id_of(left)).finality != Finality::final_in) BOOST_CHECK(!body_of(node.stats(), left).effective_in);
    }
    stats = node.stats();
    BOOST_CHECK(body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
}
/** §8.5: a conflict set counts every tracked body, so an open body coming or going moves W at once. */
BOOST_AUTO_TEST_CASE(open_body_forms_and_ends_a_conflict_set) {
    auto node = connected_node(8);
    const auto keeper = tx(9);
    const TxHandle mine = std::make_shared<Body>(1, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    const TxHandle theirs = std::make_shared<Body>(2, std::vector<OutPointKey>{{make_id(50, 3), 0}});
    node.apply(tip_event({{mine, 1}, {keeper, 2}}), 0);
    Time now = 0;
    diff_round(node, now, {id_of(keeper)});
    auto stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(mine)).preference == Preference::out);
    BOOST_CHECK(!body_of(stats, mine).effective_in);
    node.apply(TxAdmitted{{theirs, 3}, 2}, now);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, theirs).body_class == BodyClass::open);
    BOOST_CHECK(body_of(stats, mine).effective_in);
    node.apply(TxRemoved{{theirs->txid(), theirs->tx_hash()}, 3, RemovalReason::other, 3}, now);
    BOOST_CHECK(!body_of(node.stats(), mine).effective_in);
}
/** §§3.1,8.5: a parent that arrives open holds its active child out of W until it leaves again. */
BOOST_AUTO_TEST_CASE(open_parent_holds_an_active_child) {
    auto node = connected_node(8);
    const auto keeper = tx(9);
    const auto parent = tx(7);
    const TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}});
    node.apply(tip_event({{child, 1}, {keeper, 2}}), 0);
    BOOST_CHECK(body_of(node.stats(), child).effective_in);
    node.apply(TxAdmitted{{parent, 3}, 2}, 0);
    BOOST_CHECK(!body_of(node.stats(), child).effective_in);
    BOOST_CHECK(body_of(node.stats(), child).blocked_by_dependency);
    node.apply(TxRemoved{{parent->txid(), parent->tx_hash()}, 3, RemovalReason::other, 3}, 0);
    BOOST_CHECK(body_of(node.stats(), child).effective_in);
}
/** §8.5: the other body of a bucket stands for it as soon as the first is removed. */
BOOST_AUTO_TEST_CASE(bucket_survivor_stands_after_a_removal) {
    const auto first = colliding(1, COLLIDING_A), second = colliding(2, COLLIDING_B);
    auto node = connected_node(8);
    node.apply(tip_event({{first, 1}, {second, 2}}), 0);
    const bool first_low = first->txid() < second->txid();
    const auto &low = first_low ? first : second;
    const auto &high = first_low ? second : first;
    const Incarnation low_incarnation = first_low ? 1 : 2;
    const auto changes = node.stats().counters.root_changes;
    node.apply(TxRemoved{{low->txid(), low->tx_hash()}, low_incarnation, RemovalReason::other, 2}, 0);
    BOOST_CHECK(body_of(node.stats(), high).effective_in);
    // One event, one change of W, though the survivor took the removed body's place in it.
    BOOST_CHECK_EQUAL(node.stats().counters.root_changes, changes + 1);
}
namespace {
/** One round with every peer abstaining: the counters stay still and only the clock runs. */
void quiet_round(SnowstormNode &node, Time &now) {
    now += 1000000;
    for (const auto &action : node.apply(TimerFired{}, now)) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
    }
}
TxHandle spender(std::uint64_t seed, const OutPointKey &outpoint) {
    return std::make_shared<Body>(seed, std::vector<OutPointKey>{outpoint});
}
/** A hold_limit for a body the node fetched from a peer, listing these outpoints. */
void deny(SnowstormNode &node, const TxHandle &known, const TxHandle &refused, std::vector<OutPointKey> outpoints, Time &now) {
    const auto fetch = fetch_stranger(node, known, refused, 2, ++now);
    auto outcome = refused_outcome(fetch, refused, RefusalReason::hold_limit);
    outcome.conflict_outpoints = std::move(outpoints);
    node.apply(outcome, ++now);
    BOOST_REQUIRE(node.last_error() == ApiError::ok);
}
} // namespace
/** §7.3: an outpoint with two tracked spenders takes no denial bit, and the bound covers the set. */
BOOST_AUTO_TEST_CASE(two_tracked_spenders_set_no_denial_bit) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared), refused = spender(4, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{left, 1}, {right, 2}, {anchor, 3}}), 0);
    const bool left_in = body_of(node.stats(), left).effective_in;
    BOOST_REQUIRE(left_in != body_of(node.stats(), right).effective_in);
    Time now = 0;
    deny(node, anchor, refused, {shared}, now);
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, 1U);
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 0U);
    BOOST_CHECK_EQUAL(body_of(stats, left).effective_in, left_in);
}
/** §8.5: the first lift on a running clock restarts it, once. The second leaves it, and the bound follows. */
BOOST_AUTO_TEST_CASE(a_lift_restarts_a_running_clock_once) {
    auto node = connected_node(8, 30);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto keeper = spender(1, shared), other = spender(2, shared), third = spender(5, shared), fourth = spender(6, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{keeper, 1}, {other, 2}, {anchor, 3}}), 0);
    Time now = 0;
    quiet_round(node, now);  // The clock is running from the tip.
    for (int round = 0; round < 9; ++round) quiet_round(node, now);
    // One spender leaves and the survivor is denied: 10 rounds on, then the second spender returns.
    node.apply(TxRemoved{{other->txid(), other->tx_hash()}, 2, RemovalReason::other, 2}, now);
    deny(node, anchor, spender(7, shared), {shared}, now);
    BOOST_CHECK(!body_of(node.stats(), keeper).effective_in);
    node.apply(TxAdmitted{{third, 4}, 3}, now);
    // Restarted, so 29 more rounds aren't enough, where the old clock would have fired after 20.
    node.apply(TxRemoved{{third->txid(), third->tx_hash()}, 4, RemovalReason::other, 4}, now);
    for (int round = 0; round < 29; ++round) quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 1U);  // Only the denial so far.
    // A second denial and lift uses no restart, and the bound follows at the next round end.
    deny(node, anchor, spender(8, shared), {shared}, now);
    node.apply(TxAdmitted{{fourth, 5}, 5}, now);
    quiet_round(node, now);
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 3U);  // Two denials and now the bound.
    BOOST_CHECK(!body_of(stats, keeper).effective_in);
    BOOST_CHECK(!body_of(stats, fourth).effective_in);
}
/** §8.5: a lift with no running clock starts one, and that doesn't use the restart. */
BOOST_AUTO_TEST_CASE(a_lift_with_no_clock_starts_one) {
    auto node = connected_node(8, 30);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto lone = spender(1, shared), second = spender(2, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{lone, 1}, {anchor, 3}}), 0);
    Time now = 0;
    deny(node, anchor, spender(7, shared), {shared}, now);
    BOOST_CHECK(!body_of(node.stats(), lone).effective_in);
    node.apply(TxAdmitted{{second, 4}, 2}, now);
    BOOST_CHECK(body_of(node.stats(), lone).body_class == BodyClass::active);
    BOOST_CHECK(body_of(node.stats(), lone).effective_in);
    for (int round = 0; round < 29; ++round) quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 1U);
    quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 2U);
}
/** §8.5: the bound fires on a body left alone on the outpoint. */
BOOST_AUTO_TEST_CASE(bound_fires_at_one_spender) {
    auto node = connected_node(8, 30);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto stays = spender(1, shared), leaves = spender(2, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{stays, 1}, {leaves, 2}, {anchor, 3}}), 0);
    Time now = 0;
    quiet_round(node, now);
    node.apply(TxRemoved{{leaves->txid(), leaves->tx_hash()}, 2, RemovalReason::other, 2}, now);
    for (int round = 0; round < 28; ++round) quiet_round(node, now);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 0U);
    BOOST_CHECK(body_of(stats, stays).effective_in);
    quiet_round(node, now);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, stays).effective_in);
}
/** §8.5: no bound bit under a denial bit. The lift then shows the clock wasn't past the bound's mark. */
BOOST_AUTO_TEST_CASE(no_bound_bit_under_a_denial_bit) {
    auto node = connected_node(8, 30);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto stays = spender(1, shared), leaves = spender(2, shared), returns = spender(5, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{stays, 1}, {leaves, 2}, {anchor, 3}}), 0);
    Time now = 0;
    quiet_round(node, now);
    node.apply(TxRemoved{{leaves->txid(), leaves->tx_hash()}, 2, RemovalReason::other, 2}, now);
    deny(node, anchor, spender(7, shared), {shared}, now);
    for (int round = 0; round < 40; ++round) quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 1U);  // The denial alone.
    node.apply(TxAdmitted{{returns, 4}, 3}, now);
    const auto stats = node.stats();
    // With a bound bit set under the denial, this lift would have left both bodies out.
    BOOST_CHECK(body_of(stats, stays).effective_in);
}
/** §8.5 at the limit: a set with no room for a record is contested with no record, and a denied lone
 * body isn't marked, and both are counted. A member's FINAL-in would end the first. */
BOOST_AUTO_TEST_CASE(no_room_for_a_record) {
    auto config = base_config(5);
    config.max_indexed_inputs = 8;
    config.max_inputs_per_body = 8;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto anchor = tx(3);
    node.apply(tip_event({{anchor, 3}}), 0);
    std::vector<OutPointKey> filler;
    for (std::uint32_t i = 0; i < 8; ++i) filler.push_back({make_id(70, 3), i});
    Time now = 0;
    deny(node, anchor, spender(7, filler[0]), filler, now);
    BOOST_REQUIRE_EQUAL(node.stats().counters.contested_marks_dropped, 0U);
    const OutPointKey other{make_id(71, 3), 0};
    const auto lone = spender(8, other);
    node.apply(TxAdmitted{{lone, 8}, 2}, now);
    deny(node, anchor, spender(9, other), {other}, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_marks_dropped, 1U);
    const OutPointKey shared{make_id(72, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared);
    node.apply(TxAdmitted{{left, 1}, 3}, now);
    node.apply(TxAdmitted{{right, 2}, 4}, now);
    quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_marks_dropped, 2U);
    // The contested pair stays in U at a cut, and the unmarked lone body goes in.
    node.apply(TxRemoved{{anchor->txid(), anchor->tx_hash()}, 3, RemovalReason::other, 5}, now);
    const auto reports = cut_reports(node.apply(EpochCutRequest{}, ++now));
    BOOST_REQUIRE_EQUAL(reports.size(), 1U);
    BOOST_CHECK(reports[0].performed);
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_marks_dropped, 2U);
    BOOST_CHECK(body_of(stats, left).body_class == BodyClass::open);
    BOOST_CHECK(body_of(stats, right).body_class == BodyClass::open);
    BOOST_CHECK(body_of(stats, lone).effective_in);
}
/** §7.7 with the flag off: no displacing fetch and no gate counter. The flag-on path isn't built. */
BOOST_AUTO_TEST_CASE(evidence_gate_stays_off) {
    auto node = connected_node(8);
    const auto known = tx(1), stranger = tx(2);
    node.apply(tip_event({{known, 1}}), 0);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1);
    BOOST_CHECK(!fetch.displace);
    BOOST_CHECK_EQUAL(node.stats().counters.gate_fetches, 0U);
    auto config = base_config(3);
    config.evidence_gate = true;
    BOOST_CHECK_THROW(SnowstormNode{config}, std::invalid_argument);
}
namespace {
std::vector<ShortId> sorted_ids(std::initializer_list<TxHandle> bodies) {
    std::vector<ShortId> ids;
    for (const auto &body : bodies) ids.push_back(id_of(body));
    std::sort(ids.begin(), ids.end());
    return ids;
}
/** One peer's complete difference: the asserted set, as a diff against the round's advertised set. */
ReplyDiff diff_for(const Poll &poll, const std::vector<ShortId> &advertised, const std::vector<ShortId> &asserted) {
    ReplyDiff diff;
    diff.header = poll.header;
    diff.root_vote.fill(0x77);
    diff.set_size = asserted.size();
    diff.basis_check = basis_check(poll.nonce, asserted);
    std::set_difference(advertised.begin(), advertised.end(), asserted.begin(), asserted.end(), std::back_inserter(diff.wanted));
    std::set_difference(asserted.begin(), asserted.end(), advertised.begin(), advertised.end(), std::back_inserter(diff.missing));
    return diff;
}
/** A round left open, with what it advertised and each peer's poll. */
struct OpenRound {
    std::vector<ShortId> advertised;
    std::vector<std::pair<PeerId, Poll>> polls;
};
OpenRound open_round(SnowstormNode &node, Time &now) {
    OpenRound round;
    now += 1000000;
    for (const auto &action : node.apply(TimerFired{}, now)) {
        if (const auto *send = std::get_if<Send>(&action)) round.polls.emplace_back(send->peer, std::get<Poll>(*parse(send->bytes).message));
    }
    const auto stats = node.stats();
    BOOST_REQUIRE(stats.round.open);
    round.advertised = stats.advertised_ids;
    return round;
}
void abstain_rest(SnowstormNode &node, const OpenRound &round, std::size_t first, Time now) {
    for (std::size_t i = first; i < round.polls.size(); ++i) {
        node.apply(WireMessage{round.polls[i].first, frame(ReplyAbstain{round.polls[i].second.header, AbstainReason::resource_limited})}, now);
    }
}
/** A host's policy: it answers one shape and counts the calls that reach it. */
class CountingPolicy final : public SizingPolicy {
public:
    std::uint64_t records{}, closes{};
    void record(const SizingSample &) noexcept override { ++records; }
    PollShape next_poll(const RoundSizingSummary &, std::uint64_t, std::uint64_t) noexcept override { ++closes; return {PollMode::prefix, 4}; }
    std::uint64_t fallback_cells(const FallbackInput &, std::uint64_t) const noexcept override { return 1; }
    void on_epoch_rollover() noexcept override {}
    void on_tip_reset(std::uint64_t, std::uint64_t) noexcept override {}
};
} // namespace
/** §8.5: the bound derived from K, pinned on the built-in table, and nothing outside the table. */
BOOST_AUTO_TEST_CASE(derived_contested_bound_table) {
    const auto &table = default_run_table();
    const std::array<std::uint32_t, 19> pinned{69, 43, 38, 73, 47, 47, 37, 34, 50, 39, 37, 32, 30, 38, 33, 31, 30, 30, 32};
    for (std::uint32_t k = 7; k <= 25; ++k) BOOST_CHECK_EQUAL(default_contested_bound(table, k), pinned[k - 7]);
    for (std::uint32_t k = 26; k <= 64; ++k) BOOST_CHECK_EQUAL(default_contested_bound(table, k), 30U);
    BOOST_CHECK_EQUAL(default_contested_bound(table, 2), 0U);
    BOOST_CHECK_EQUAL(default_contested_bound(table, table.max_k() + 1), 0U);
    BOOST_CHECK_EQUAL(default_contested_bound(RunTable{}, 8), 0U);
}
/** §8.5: zero reads the derived bound at the round's K, and a nonzero bound is the bound. */
BOOST_AUTO_TEST_CASE(contested_bound_zero_is_derived) {
    const auto rounds_to_mark = [](std::uint32_t configured, std::uint32_t limit) {
        auto node = connected_node(8, configured);
        const OutPointKey shared{make_id(50, 3), 0};
        node.apply(tip_event({{spender(1, shared), 1}, {spender(2, shared), 2}}), 0);
        Time now = 0;
        for (std::uint32_t round = 1; round <= limit; ++round) {
            quiet_round(node, now);
            if (node.stats().counters.contested_sets != 0) return round;
        }
        return std::uint32_t{0};
    };
    BOOST_CHECK_EQUAL(rounds_to_mark(0, 60), 43U);  // K=8 on the built-in table.
    BOOST_CHECK_EQUAL(rounds_to_mark(50, 60), 50U);
    BOOST_CHECK_EQUAL(rounds_to_mark(5, 60), 5U);
}
/** §8.5: a stored-OUT member not kept is blocked: no IN run, and its counters go on moving. Step 2
 * doesn't see its own counter updates, so overtaking gives no run that round. */
BOOST_AUTO_TEST_CASE(stored_out_member_not_kept_is_blocked) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto kept = spender(1, shared), member = spender(2, shared), anchor = tx(3);
    node.apply(tip_event({{kept, 1}, {anchor, 3}}), 0);
    node.apply(TxAdmitted{{member, 2}, 2}, 0);
    Time now = 0;
    // The disclosure activates it stored OUT with the higher key and level counters.
    auto round = open_round(node, now);
    const auto with_member = sorted_ids({kept, member, anchor});
    node.apply(WireMessage{round.polls[0].first, frame(diff_for(round.polls[0].second, round.advertised, with_member))}, now);
    auto stats = node.stats();
    BOOST_REQUIRE(body_of(stats, member).body_class == BodyClass::active);
    BOOST_CHECK(item_of(stats, id_of(member)).preference == Preference::out);
    BOOST_CHECK(body_of(stats, member).blocked_by_conflict);
    BOOST_CHECK(!body_of(stats, member).effective_in);
    BOOST_CHECK(body_of(stats, kept).effective_in);
    abstain_rest(node, round, 1, now);
    BOOST_REQUIRE(!node.stats().round.open);
    // Every peer now says YES to it and NO to the kept member.
    const auto asserted = sorted_ids({member, anchor});
    diff_round(node, now, asserted);
    stats = node.stats();
    const auto &item = item_of(stats, id_of(member));
    BOOST_CHECK_GT(item.count_in, 0U);
    BOOST_CHECK_EQUAL(item.run_length, 0U);
    BOOST_CHECK(!item.run_side.has_value());
    // It overtook at step 3, so the next round's votes give it a run.
    BOOST_CHECK(body_of(stats, member).effective_in);
    BOOST_CHECK(body_of(stats, kept).blocked_by_conflict);
    diff_round(node, now, asserted);
    stats = node.stats();
    BOOST_CHECK_EQUAL(item_of(stats, id_of(member)).run_length, 1U);
    BOOST_CHECK(item_of(stats, id_of(member)).run_side == Preference::in);
}
/** §8.5: a disclosure earlier in the round blocks a member before step 2 reads it. */
BOOST_AUTO_TEST_CASE(disclosure_blocks_before_the_round_scores) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto lower = spender(1, shared), higher = spender(2, shared), anchor = tx(3);
    node.apply(tip_event({{higher, 2}, {anchor, 3}}), 0);
    node.apply(TxAdmitted{{lower, 1}, 2}, 0);
    BOOST_CHECK(body_of(node.stats(), higher).effective_in);
    Time now = 0;
    const auto round = open_round(node, now);
    const auto asserted = sorted_ids({lower, higher, anchor});
    for (std::size_t i = 0; i < round.polls.size(); ++i) {
        node.apply(WireMessage{round.polls[i].first, frame(diff_for(round.polls[i].second, round.advertised, asserted))}, now);
        if (i != 0) continue;
        const auto stats = node.stats();
        BOOST_CHECK(body_of(stats, lower).effective_in);
        BOOST_CHECK(!body_of(stats, higher).effective_in);
        BOOST_CHECK(body_of(stats, higher).blocked_by_conflict);
    }
    BOOST_REQUIRE(!node.stats().round.open);
    const auto stats = node.stats();
    // Unanimous YES, read as blocked: the counters moved and there is no IN run.
    BOOST_CHECK_GT(item_of(stats, id_of(higher)).count_in, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(higher)).run_length, 0U);
}
/** §8.5: an open rival makes a conflict set, so a body activated beside one is a candidate at once. */
BOOST_AUTO_TEST_CASE(activation_beside_an_open_rival_recomputes) {
    const OutPointKey shared{make_id(50, 3), 0};
    const auto first = spender(1, shared), second = spender(2, shared), anchor = tx(3);
    {   // §7.1 row 2, from a reply.
        auto node = connected_node(8);
        node.apply(tip_event({{anchor, 3}}), 0);
        node.apply(TxAdmitted{{first, 1}, 2}, 0);
        node.apply(TxAdmitted{{second, 2}, 3}, 0);
        Time now = 0;
        const auto round = open_round(node, now);
        const auto asserted = sorted_ids({second, anchor});
        node.apply(WireMessage{round.polls[0].first, frame(diff_for(round.polls[0].second, round.advertised, asserted))}, now);
        const auto stats = node.stats();
        BOOST_REQUIRE(body_of(stats, second).body_class == BodyClass::active);
        BOOST_CHECK(body_of(stats, second).effective_in);
    }
    {   // §7.4 row 1, TxAdmitted with a live target.
        auto node = connected_node(8);
        node.apply(tip_event({{anchor, 3}}), 0);
        node.apply(TxAdmitted{{first, 1}, 2}, 0);
        const auto fetch = fetch_stranger(node, anchor, second, 2, 1);
        BodyOutcome outcome;
        outcome.fetch_id = fetch.fetch_id;
        outcome.status = BodyStatus::held;
        outcome.binding = BodyBinding::matched;
        outcome.body_tx_hash = second->tx_hash();
        node.apply(outcome, 2);
        node.apply(TxAdmitted{{second, 2}, 3}, 3);
        const auto stats = node.stats();
        BOOST_REQUIRE(body_of(stats, second).body_class == BodyClass::active);
        BOOST_CHECK(body_of(stats, second).effective_in);
    }
}
/** §6.7: at most one retry per rescue_interval, and a deferred one is counted per apply. */
BOOST_AUTO_TEST_CASE(retry_rate_limits_peel_attempts) {
    auto node = connected_node(8);
    const auto anchor = tx(1), x = tx(2), y = tx(3), z = tx(4);
    node.apply(tip_event({{anchor, 1}}), 0);
    Time now = 0;
    const auto round = open_round(node, now);
    // One cell holding three unknown items is stuck, and stays so until the reference changes.
    const auto stuck = [&](const Poll &poll) {
        Reply reply;
        reply.header = poll.header;
        reply.root_vote.fill(0x77);
        reply.set_size = 4;
        reply.cells.resize(1);
        for (const auto &body : {anchor, x, y, z}) (void)cell_add(reply.cells[0], id_of(body), Sign::positive);
        return reply;
    };
    const auto fetches = [](const Actions &actions) {
        return std::count_if(actions.begin(), actions.end(), [](const Action &action) { return std::holds_alternative<FetchBody>(action); });
    };
    const auto answer_abstain = [&](std::size_t slot, Time at) {
        return node.apply(WireMessage{round.polls[slot].first, frame(ReplyAbstain{round.polls[slot].second.header, AbstainReason::resource_limited})}, at);
    };
    for (std::size_t slot = 0; slot < 2; ++slot) {
        BOOST_CHECK_EQUAL(fetches(node.apply(WireMessage{round.polls[slot].first, frame(stuck(round.polls[slot].second))}, now)), 0);
    }
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 0U);
    // Disclosing x changes the reference: the end of this apply retries one reply, which yields y and z.
    const auto disclosed = node.apply(WireMessage{round.polls[2].first, frame(diff_for(round.polls[2].second, round.advertised, sorted_ids({anchor, x})))}, now);
    BOOST_CHECK_EQUAL(fetches(disclosed), 3);
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 0U);
    // The other reply is dirty, and inside the interval it waits.
    (void)answer_abstain(3, now + 1);
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 1U);
    (void)answer_abstain(4, now + 2);
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 2U);
    BOOST_REQUIRE(node.stats().round.open);
    // At the interval it runs, finishes, and nothing is left to defer.
    (void)answer_abstain(5, now + 125000);
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 2U);
    (void)answer_abstain(6, now + 125001);
    BOOST_CHECK_EQUAL(node.stats().counters.rescues_deferred, 2U);
}
/** §7.3: a frozen_conflict refusal is reported only during catch-up. */
BOOST_AUTO_TEST_CASE(frozen_conflict_with_network_only_in_catchup) {
    const auto reported = [](const Actions &actions) {
        return std::count_if(actions.begin(), actions.end(), [](const Action &action) {
            const auto *anomaly = std::get_if<ProtocolAnomaly>(&action);
            return anomaly != nullptr && anomaly->kind == Anomaly::frozen_conflict_with_network;
        });
    };
    auto node = connected_node(8);
    const auto known = tx(1), outside = tx(2), inside = tx(3);
    node.apply(tip_event({{known, 1}}), 0);
    const auto before = fetch_stranger(node, known, outside, 2, 1);
    BOOST_CHECK_EQUAL(reported(node.apply(refused_outcome(before, outside, RefusalReason::frozen_conflict), 2)), 0);
    Time now = 2;
    isolated_round(node, now);
    isolated_round(node, now);
    BOOST_REQUIRE_EQUAL(node.stats().counters.prefix_isolated_rounds, 2U);
    const auto during = fetch_stranger(node, known, inside, 2, ++now);
    BOOST_CHECK_EQUAL(reported(node.apply(refused_outcome(during, inside, RefusalReason::frozen_conflict), ++now)), 1);
}
/** §6.8: a cumulative round keeps its own prefix and samples: nothing reaches the normal bank, the
 * next cumulative poll is sized from them, and leaving catch-up clears them. */
BOOST_AUTO_TEST_CASE(cumulative_rounds_keep_their_own_sizing_bank) {
    auto policy = std::make_shared<CountingPolicy>();
    auto config = base_config(5);
    config.sizing_policy = policy;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto anchor = tx(1);
    node.apply(tip_event({{anchor, 1}}), 0);
    Time now = 0;
    isolated_round(node, now);
    isolated_round(node, now);
    const auto records = policy->records;
    const auto closes = policy->closes;
    now += 20000000;
    const auto opened = node.apply(TimerFired{}, now);
    const auto cold = polls_in(opened).front();
    BOOST_REQUIRE(cold.mode == PollMode::cumulative);
    // Every peer reports a gap of 40.
    std::vector<ShortId> gap;
    for (std::uint64_t name = 100; name < 140; ++name) gap.push_back(id_of(tx(name)));
    std::vector<ShortId> asserted = gap;
    asserted.push_back(id_of(anchor));
    std::sort(asserted.begin(), asserted.end());
    const auto advertised = node.stats().advertised_ids;
    for (const auto &action : opened) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        if (poll.mode != PollMode::cumulative) continue;
        node.apply(WireMessage{send->peer, frame(diff_for(poll, advertised, asserted))}, now);
    }
    BOOST_REQUIRE(!node.stats().round.open);
    BOOST_CHECK_EQUAL(policy->records, records);
    BOOST_CHECK_EQUAL(policy->closes, closes);
    now += 20000000;
    const auto second = node.apply(TimerFired{}, now);
    const auto sized = polls_in(second).front();
    BOOST_REQUIRE(sized.mode == PollMode::cumulative);
    BOOST_CHECK_GT(sized.n, cold.n);
    BOOST_CHECK_EQUAL(sized.n, 40U);  // The built-in model: 40 * 13 / 16 + 8.
    BOOST_CHECK_EQUAL(policy->closes, closes);
    // With W empty, a real reply to the probe leaves catch-up at the end of this round.
    node.apply(removal(anchor, 1, 2), now);
    for (const auto &action : second) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr || std::get<Poll>(*parse(send->bytes).message).mode != PollMode::probe) continue;
        ReplyMatch answer;
        answer.header = std::get<Poll>(*parse(send->bytes).message).header;
        node.apply(WireMessage{send->peer, frame(answer)}, now);
    }
    for (const auto &action : second) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        if (poll.mode == PollMode::cumulative) node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
    }
    BOOST_REQUIRE(!node.stats().round.open);
    now += 60000000;
    const auto normal = node.apply(TimerFired{}, now);
    BOOST_REQUIRE(!polls_in(normal).empty());
    BOOST_CHECK(polls_in(normal).front().mode == PollMode::prefix);
    BOOST_CHECK_EQUAL(polls_in(normal).front().n, 4U);
    for (const auto &action : normal) {
        const auto *send = std::get_if<Send>(&action);
        if (send != nullptr) node.apply(WireMessage{send->peer, frame(ReplyAbstain{std::get<Poll>(*parse(send->bytes).message).header, AbstainReason::prefix_mismatch})}, now);
    }
    BOOST_CHECK_GT(policy->closes, closes);
    // Entering again starts from nothing: the 40 cells are gone.
    isolated_round(node, now);
    now += 60000000;
    const auto again = polls_in(node.apply(TimerFired{}, now));
    BOOST_REQUIRE(!again.empty());
    BOOST_REQUIRE(again.front().mode == PollMode::cumulative);
    BOOST_CHECK_EQUAL(again.front().n, cold.n);
}
/** §8.2 at K=8, a=6: the fallback's edges, and the same rule on a node with two peers silent. */
BOOST_AUTO_TEST_CASE(conflict_fallback_at_k_8) {
    const auto bars = vote_thresholds(8, 6);
    const auto update = [&](rules::Majority now, std::uint32_t yes, std::uint32_t no) {
        return rules::update_majority(now, yes, no, 8, 6, bars, true, 6);
    };
    BOOST_CHECK_EQUAL(update({0, 0, Preference::out}, 4, 2).count_in, 1U);
    BOOST_CHECK_EQUAL(update({0, 0, Preference::in}, 2, 4).count_out, 1U);
    const auto tie = update({0, 0, Preference::in}, 3, 3);
    BOOST_CHECK_EQUAL(tie.count_in + tie.count_out, 0U);
    const auto few = update({0, 0, Preference::in}, 3, 2);
    BOOST_CHECK_EQUAL(few.count_in + few.count_out, 0U);
    BOOST_CHECK_EQUAL(update({0, 0, Preference::out}, 5, 0).count_in, 1U);  // A majority needs no quorum.

    // Floor `a`, since the default is 7 at K=8.
    auto config = base_config(5);
    config.conflict_plurality_floor = 1;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared), anchor = tx(3);
    node.apply(tip_event({{left, 1}, {right, 2}, {anchor, 3}}), 0);
    Time now = 0;
    const auto for_left = sorted_ids({left, anchor}), for_right = sorted_ids({right, anchor});
    // Four say left, two say right, two abstain: neither side has `a` or a majority of K.
    for (int round = 0; round < 8; ++round) {
        const auto opened = open_round(node, now);
        for (std::size_t i = 0; i < opened.polls.size(); ++i) {
            const auto &[peer, poll] = opened.polls[i];
            if (i < 4) node.apply(WireMessage{peer, frame(diff_for(poll, opened.advertised, for_left))}, now);
            else if (i < 6) node.apply(WireMessage{peer, frame(diff_for(poll, opened.advertised, for_right))}, now);
            else node.apply(WireMessage{peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
        }
        BOOST_REQUIRE(!node.stats().round.open);
    }
    const auto stats = node.stats();
    BOOST_CHECK_GT(item_of(stats, id_of(left)).count_in, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(left)).count_out, 0U);
    BOOST_CHECK_GT(item_of(stats, id_of(right)).count_out, 0U);
    BOOST_CHECK(body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
}
/** §§1.4, 8.1: sample_size starts at 7, and below 7 peers a node opens no round but still answers. */
BOOST_AUTO_TEST_CASE(floor_of_seven) {
    auto small = base_config(1);
    small.sample_size = 6;
    BOOST_CHECK_THROW(SnowstormNode{small}, std::invalid_argument);
    small.sample_size = 7;
    BOOST_CHECK_NO_THROW(SnowstormNode{small});
    Limits limits;
    BOOST_CHECK(derive_limits(256, 6, 8, 1024, 64, limits) == ApiError::invalid_argument);
    BOOST_CHECK(derive_limits(256, 7, 8, 1024, 64, limits) == ApiError::ok);

    auto node = connected_node(6);
    const auto known = tx(1);
    node.apply(tip_event({{known, 1}}), 0);
    const auto idle = node.apply(TimerFired{}, 1000000);
    BOOST_CHECK(polls_in(idle).empty());
    BOOST_CHECK(!node.stats().round.open);
    // A responder: an inbound poll draws a reply and its stranger a fetch.
    const auto stranger = tx(2);
    const auto fetch = fetch_stranger(node, known, stranger, 2, 1000001);
    BOOST_CHECK_EQUAL(fetch.short_id, id_of(stranger));
    // The seventh peer schedules the round with no other event.
    const auto seventh = node.apply(PeerConnected{7, {WIRE_VERSION, 100, true}}, 1000002);
    BOOST_CHECK(std::any_of(seventh.begin(), seventh.end(), [](const Action &action) { return std::holds_alternative<ScheduleTimer>(action); }));
    const auto opened = node.apply(TimerFired{}, 2000000);
    BOOST_CHECK_EQUAL(polls_in(opened).size(), 7U);
    BOOST_CHECK_EQUAL(node.stats().round.k, 7U);
}
/** §8.1: a drop below 7 finishes the open round and opens no more. Marks, clocks and K stay. */
BOOST_AUTO_TEST_CASE(open_round_and_marks_across_a_drop_below_seven) {
    auto node = connected_node(8, 5);
    const OutPointKey marked{make_id(50, 3), 0};
    const auto first = spender(1, marked), second = spender(2, marked), anchor = tx(9);
    node.apply(tip_event({{first, 1}, {second, 2}, {anchor, 3}}), 0);
    Time now = 0;
    for (int round = 0; round < 5; ++round) quiet_round(node, now);
    BOOST_REQUIRE_EQUAL(node.stats().counters.contested_sets, 1U);
    const auto opened = open_round(node, now);
    BOOST_REQUIRE_EQUAL(node.stats().round.k, 8U);
    node.apply(PeerDisconnected{opened.polls[0].first}, now);
    node.apply(PeerDisconnected{opened.polls[1].first}, now);
    BOOST_CHECK(node.stats().round.open);
    abstain_rest(node, opened, 2, now);
    BOOST_CHECK(!node.stats().round.open);
    now += 60000000;
    BOOST_CHECK(polls_in(node.apply(TimerFired{}, now)).empty());
    BOOST_CHECK(!node.stats().round.open);
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, first).effective_in);
    BOOST_CHECK(!body_of(stats, second).effective_in);
    BOOST_CHECK(body_of(stats, anchor).effective_in);
    // Back at 8, the epoch goes on with its K, and the mark still holds.
    const auto back = opened.polls[0].first, other = opened.polls[1].first;
    node.apply(PeerConnected{back, {WIRE_VERSION, 100, true}}, now);
    node.apply(PeerConnected{other, {WIRE_VERSION, 100, true}}, now);
    quiet_round(node, now);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.round.k, 8U);
    BOOST_CHECK_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, first).effective_in);
}
/** §8.5: a clock keeps its rounds across a drop below 7, since no round ends during it. */
BOOST_AUTO_TEST_CASE(a_clock_keeps_its_rounds_across_a_drop_below_seven) {
    auto node = connected_node(8, 10);
    const OutPointKey shared{make_id(50, 3), 0};
    node.apply(tip_event({{spender(1, shared), 1}, {spender(2, shared), 2}, {tx(9), 3}}), 0);
    Time now = 0;
    for (int round = 0; round < 7; ++round) quiet_round(node, now);
    node.apply(PeerDisconnected{1}, now);
    node.apply(PeerDisconnected{2}, now);
    now += 60000000;
    BOOST_CHECK(polls_in(node.apply(TimerFired{}, now)).empty());
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 0U);
    node.apply(PeerConnected{1, {WIRE_VERSION, 100, true}}, now);
    node.apply(PeerConnected{2, {WIRE_VERSION, 100, true}}, now);
    for (int round = 0; round < 2; ++round) quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 0U);
    quiet_round(node, now);
    BOOST_CHECK_EQUAL(node.stats().counters.contested_sets, 1U);
}
namespace {
/** Every peer votes the body out. W empties, so the next timer cuts and selects it again. */
void refuse_round(SnowstormNode &node, Time &now, const OpenRound &round) {
    for (const auto &[peer, poll] : round.polls) node.apply(WireMessage{peer, frame(diff_for(poll, round.advertised, {}))}, now);
    BOOST_REQUIRE(!node.stats().round.open);
}
/** Fires the timer in small steps until a round opens, and returns it. */
OpenRound next_round_when_due(SnowstormNode &node, Time &now, Time limit) {
    OpenRound round;
    for (const Time stop = now + limit; now < stop; now += 1000) {
        const auto actions = node.apply(TimerFired{}, now);
        if (!node.stats().round.open) continue;
        for (const auto &action : actions) {
            if (const auto *send = std::get_if<Send>(&action)) round.polls.emplace_back(send->peer, std::get<Poll>(*parse(send->bytes).message));
        }
        round.advertised = node.stats().advertised_ids;
        return round;
    }
    BOOST_FAIL("no round opened");
    return round;
}
} // namespace
/** §5.4 (v5.28): an idle cut keeps a voted-down body active with its tally and doesn't select it
 * again. With W empty its rounds come at the idle interval, and once FINAL-out it stays retired
 * until the tip. A new arrival is then selected and polled at once. */
BOOST_AUTO_TEST_CASE(an_idle_cut_keeps_a_voted_down_body) {
    auto config = base_config(5);
    config.idle_poll_interval = 500000;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto body = tx(1), arrival = tx(2);
    node.apply(tip_event({{body, 1}}), 0);
    Time now = 1000;
    constexpr Time LIMIT = 2000000;
    const auto start_of = [&] { return node.stats().round.start; };
    auto round = next_round_when_due(node, now, LIMIT);
    refuse_round(node, now, round);
    auto stats = node.stats();
    BOOST_REQUIRE(stats.idle);
    BOOST_CHECK(body_of(stats, body).body_class == BodyClass::active);
    const auto out_after_one = item_of(stats, id_of(body)).count_out;
    BOOST_CHECK_GT(out_after_one, 0U);
    const auto cuts = stats.counters.cuts_performed;
    auto previous = start_of();
    round = next_round_when_due(node, now, LIMIT);
    stats = node.stats();
    // W emptied, so a cut ran; it selected nothing and kept the body's class and counters.
    BOOST_CHECK_GT(stats.counters.cuts_performed, cuts);
    BOOST_CHECK(body_of(stats, body).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(body)).count_out, out_after_one);
    BOOST_CHECK_GE(start_of() - previous, 500000);
    // Refusals go on adding to the same tally until the item is FINAL-out and the body retired.
    for (int i = 0; i < 100 && body_of(node.stats(), body).body_class == BodyClass::active; ++i) {
        refuse_round(node, now, round);
        if (body_of(node.stats(), body).body_class != BodyClass::active) break;
        round = next_round_when_due(node, now, LIMIT);
    }
    stats = node.stats();
    BOOST_REQUIRE(body_of(stats, body).body_class == BodyClass::retired);
    BOOST_CHECK(item_of(stats, id_of(body)).finality == Finality::final_out);
    // Later idle rounds and cuts leave it retired: it isn't selected again before the tip.
    for (int i = 0; i < 5; ++i) {
        round = next_round_when_due(node, now, LIMIT);
        refuse_round(node, now, round);
    }
    BOOST_CHECK(body_of(node.stats(), body).body_class == BodyClass::retired);
    BOOST_CHECK(item_of(node.stats(), id_of(body)).finality == Finality::final_out);
    const auto admitted_at = now;
    node.apply(TxAdmitted{{arrival, 2}, 2}, now);
    round = next_round_when_due(node, now, LIMIT);
    BOOST_CHECK(body_of(node.stats(), arrival).body_class == BodyClass::active);
    BOOST_CHECK(body_of(node.stats(), body).body_class == BodyClass::retired);
    BOOST_CHECK_LT(start_of() - admitted_at, 500000);
}
/** §5.4: a tip reset ends the kept evidence, so a voted-down body is selected again and polled at once. */
BOOST_AUTO_TEST_CASE(a_tip_reset_ends_the_kept_evidence) {
    auto config = base_config(5);
    config.idle_poll_interval = 500000;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto body = tx(1);
    node.apply(tip_event({{body, 1}}), 0);
    Time now = 1000;
    constexpr Time LIMIT = 2000000;
    auto round = next_round_when_due(node, now, LIMIT);
    refuse_round(node, now, round);
    round = next_round_when_due(node, now, LIMIT);
    refuse_round(node, now, round);
    node.apply(tip_event({{body, 1}}, 2), now);
    const auto previous = now;
    (void)next_round_when_due(node, now, LIMIT);
    BOOST_CHECK_LT(now - previous, 500000);
}
namespace {
/** One round: each listed peer in turn asserts its set, and the rest abstain. */
void vote_round(SnowstormNode &node, Time &now, const std::vector<std::vector<ShortId>> &asserted) {
    const auto round = open_round(node, now);
    for (std::size_t i = 0; i < round.polls.size(); ++i) {
        const auto &[peer, poll] = round.polls[i];
        if (i < asserted.size()) node.apply(WireMessage{peer, frame(diff_for(poll, round.advertised, asserted[i]))}, now);
        else node.apply(WireMessage{peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
    }
    BOOST_REQUIRE(!node.stats().round.open);
}
} // namespace
/** §8.5: closure removing a kept member clears its IN run at that round's end, even stored OUT, and
 * it gains none until unblocked. Its counters go on moving. */
BOOST_AUTO_TEST_CASE(closure_clears_a_stored_out_members_run) {
    auto node = connected_node(8);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle parent = tx(5), anchor = tx(6);
    // The lower key, so the preferred member while both are stored OUT at level margins.
    const TxHandle member = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}, shared});
    const TxHandle rival = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    node.apply(tip_event({{parent, 1}, {anchor, 2}, {member, 3}, {rival, 4}}), 0);
    Time now = 0;
    const auto id = id_of(member);
    // Five of eight say NO to both members: a majority of K moves the counters, below `a` no run starts.
    const std::vector<std::vector<ShortId>> against(5, sorted_ids({parent, anchor}));
    for (int round = 0; round < 3; ++round) vote_round(node, now, against);
    auto stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_REQUIRE(item_of(stats, id_of(rival)).preference == Preference::out);
    BOOST_CHECK(body_of(stats, member).effective_in);
    // Seven YES, at the FINAL-in gate, while kept: an IN run while stored OUT. The parent is at 1:0.
    vote_round(node, now, std::vector<std::vector<ShortId>>(7, sorted_ids({parent, anchor, member})));
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 1U);
    BOOST_CHECK(item_of(stats, id).run_side == Preference::in);
    // The parent's NO votes tie it, then take it OUT at step 2, and closure removes the member at step 3.
    const std::vector<std::vector<ShortId>> without_parent(7, sorted_ids({anchor, member}));
    vote_round(node, now, without_parent);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id).run_length, 2U);
    BOOST_CHECK(body_of(node.stats(), member).effective_in);
    vote_round(node, now, without_parent);
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_CHECK(body_of(stats, member).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, member).effective_in);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_score, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id).count_in, 3U);
    // Still blocked: more YES moves the counters and gives no run.
    vote_round(node, now, without_parent);
    stats = node.stats();
    BOOST_CHECK_EQUAL(item_of(stats, id).count_in, 4U);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
}
/** §8.5: a stored-OUT child in no conflict set, whose parent leaves W, loses its IN run at that
 * round's step 3 and gains none. */
BOOST_AUTO_TEST_CASE(closure_blocks_a_stored_out_child_in_no_set) {
    auto node = connected_node(8);
    const TxHandle parent = tx(5), anchor = tx(6);
    const TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}});
    node.apply(tip_event({{parent, 1}, {anchor, 2}, {child, 3}}), 0);
    Time now = 0;
    const auto id = id_of(child);
    // Parent 2:1 and child 1:3, after the cap: six answers, six NO for the child, and the parent's bar is t_in=6.
    const std::vector<std::vector<ShortId>> keep_parent(6, sorted_ids({parent, anchor}));
    vote_round(node, now, keep_parent);
    vote_round(node, now, keep_parent);
    std::vector<std::vector<ShortId>> split(3, sorted_ids({parent, anchor}));
    split.resize(6, sorted_ids({anchor}));
    vote_round(node, now, split);
    auto stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::in);
    BOOST_CHECK(!body_of(stats, child).blocked_by_dependency);
    // Seven YES for the child and NO for the parent: 2:2 keeps the parent, and the child gets a run.
    const std::vector<std::vector<ShortId>> for_child(7, sorted_ids({child, anchor}));
    vote_round(node, now, for_child);
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::in);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 1U);
    BOOST_CHECK(item_of(stats, id).run_side == Preference::in);
    // 2:3 takes the parent out at step 2, and step 3 clears the child's run.
    vote_round(node, now, for_child);
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::out);
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, child).blocked_by_conflict);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_score, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, id).count_in, 3U);
    vote_round(node, now, for_child);
    stats = node.stats();
    BOOST_CHECK_EQUAL(item_of(stats, id).count_in, 4U);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
}
/** §8.5: a child of a stored-OUT parent is blocked from the start, and a run waits for the parent. */
BOOST_AUTO_TEST_CASE(closure_blocks_a_child_of_a_stored_out_parent) {
    auto node = connected_node(8);
    const TxHandle parent = tx(5), anchor = tx(6);
    const TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}});
    node.apply(tip_event({{parent, 1}, {anchor, 2}, {child, 3}}), 0);
    Time now = 0;
    const auto id = id_of(child);
    vote_round(node, now, std::vector<std::vector<ShortId>>(8, sorted_ids({anchor})));
    auto stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id).preference == Preference::out);
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::out);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
    // 1:1 for the child, and its votes give no run.
    vote_round(node, now, std::vector<std::vector<ShortId>>(7, sorted_ids({child, anchor})));
    stats = node.stats();
    BOOST_CHECK_EQUAL(item_of(stats, id).count_in, 1U);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
    // Three rounds bring the parent back at step 2 of the third. Step 2 read the child as blocked,
    // so its run starts one round later.
    const std::vector<std::vector<ShortId>> both(8, sorted_ids({parent, child, anchor}));
    for (int round = 0; round < 3; ++round) vote_round(node, now, both);
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::in);
    BOOST_CHECK(!body_of(stats, child).blocked_by_dependency);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
    vote_round(node, now, both);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id).run_length, 1U);
}
/** §8.5: a contested body keeps its run through the conflict step, but closure still names it. */
BOOST_AUTO_TEST_CASE(closure_blocks_a_contested_child) {
    auto node = connected_node(8, 3);
    const OutPointKey shared{make_id(50, 3), 0};
    const TxHandle parent = tx(5), anchor = tx(6);
    const TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}, shared});
    const TxHandle rival = std::make_shared<Body>(2, std::vector<OutPointKey>{shared});
    node.apply(tip_event({{parent, 1}, {anchor, 2}, {child, 3}, {rival, 4}}), 0);
    Time now = 0;
    const auto id = id_of(child);
    for (int round = 0; round < 3; ++round) quiet_round(node, now);
    auto stats = node.stats();
    BOOST_REQUIRE_EQUAL(stats.counters.contested_sets, 1U);
    BOOST_CHECK(!body_of(stats, child).blocked_by_conflict);
    BOOST_CHECK(!body_of(stats, child).blocked_by_dependency);
    vote_round(node, now, std::vector<std::vector<ShortId>>(7, sorted_ids({parent, anchor, child})));
    BOOST_CHECK_EQUAL(item_of(node.stats(), id).run_length, 1U);  // Contested isn't blocked.
    const std::vector<std::vector<ShortId>> without_parent(7, sorted_ids({anchor, child}));
    vote_round(node, now, without_parent);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id).run_length, 2U);
    vote_round(node, now, without_parent);
    stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(parent)).preference == Preference::out);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, child).blocked_by_conflict);
    BOOST_CHECK_EQUAL(item_of(stats, id).run_length, 0U);
    vote_round(node, now, without_parent);
    BOOST_CHECK_EQUAL(item_of(node.stats(), id).run_length, 0U);
}
/** §8.5: a child disclosed mid-round beside a parent out of W is blocked before step 2 reads it. */
BOOST_AUTO_TEST_CASE(activation_beside_an_out_parent_blocks_at_once) {
    auto node = connected_node(8);
    const TxHandle parent = tx(5), anchor = tx(6);
    const TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}});
    node.apply(tip_event({{parent, 1}, {anchor, 2}}), 0);
    Time now = 0;
    vote_round(node, now, std::vector<std::vector<ShortId>>(8, sorted_ids({anchor})));
    BOOST_REQUIRE(item_of(node.stats(), id_of(parent)).preference == Preference::out);
    node.apply(TxAdmitted{{child, 3}, 2}, now);
    const auto round = open_round(node, now);
    node.apply(WireMessage{round.polls[0].first, frame(diff_for(round.polls[0].second, round.advertised, sorted_ids({parent, anchor, child})))}, now);
    const auto stats = node.stats();
    BOOST_REQUIRE(body_of(stats, child).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
}
/** §8.2: the floor at K=37, its default, and a value above K or below `a`, in the rule. */
BOOST_AUTO_TEST_CASE(plurality_floor_values) {
    BOOST_CHECK_EQUAL(rules::plurality_floor(0, 37, 23), 30U);
    BOOST_CHECK_EQUAL(rules::plurality_floor(0, 8, 6), 7U);
    BOOST_CHECK_EQUAL(rules::plurality_floor(1, 37, 23), 23U);
    BOOST_CHECK_EQUAL(rules::plurality_floor(23, 37, 23), 23U);
    BOOST_CHECK_EQUAL(rules::plurality_floor(26, 37, 23), 26U);
    BOOST_CHECK_EQUAL(rules::plurality_floor(38, 37, 23), 38U);
    // The default never needs raising: it isn't below `a` at any K from 7.
    for (std::uint32_t k = 7; k <= 64; ++k) {
        std::uint32_t threshold{};
        BOOST_REQUIRE(success_threshold(k, base_config(5).beta_max, threshold) == ApiError::ok);
        BOOST_CHECK_GE(default_plurality_floor(k), threshold);
    }
    const auto bars = vote_thresholds(37, 23);
    const auto moved = [&](std::uint32_t yes, std::uint32_t no, std::uint32_t configured) {
        const auto floor = rules::plurality_floor(configured, 37, 23);
        const auto result = rules::update_majority({0, 0, Preference::out}, yes, no, 37, 23, bars, true, floor);
        return result.count_in + result.count_out;
    };
    // y+n of 29 and 30, with no majority of K, at the default.
    BOOST_CHECK_EQUAL(moved(15, 14, 0), 0U);
    BOOST_CHECK_EQUAL(moved(16, 14, 0), 1U);
    BOOST_CHECK_EQUAL(moved(15, 15, 0), 0U);  // A tie moves nothing.
    // Above K the fallback is off, as v5.5's rule, and a majority of K still counts.
    BOOST_CHECK_EQUAL(moved(18, 17, 38), 0U);
    BOOST_CHECK_EQUAL(moved(19, 17, 38), 1U);
    // Below `a` it's `a`, as v5.6's rule.
    BOOST_CHECK_EQUAL(moved(12, 10, 5), 0U);
    BOOST_CHECK_EQUAL(moved(12, 11, 5), 1U);
    // The floor doesn't touch an item outside a conflict set.
    const auto outside = rules::update_majority({0, 0, Preference::out}, 12, 11, 37, 23, bars, false, 38);
    BOOST_CHECK_EQUAL(outside.count_in + outside.count_out, 1U);
}
namespace {
/** Three rounds of `yes` for the left member and `no` for the right, the rest abstaining: left's
 * count_in, at 38 peers so that no coin applies. */
std::uint64_t plurality_rounds(std::uint32_t configured, std::size_t yes, std::size_t no) {
    auto config = base_config(5);
    config.sample_size = 37;
    config.conflict_plurality_floor = configured;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 38; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared), anchor = tx(3);
    node.apply(tip_event({{left, 1}, {right, 2}, {anchor, 3}}), 0);
    Time now = 0;
    const auto for_left = sorted_ids({left, anchor}), for_right = sorted_ids({right, anchor});
    std::vector<std::vector<ShortId>> asserted(yes, for_left);
    asserted.insert(asserted.end(), no, for_right);
    for (int round = 0; round < 3; ++round) vote_round(node, now, asserted);
    return item_of(node.stats(), id_of(left)).count_in;
}
} // namespace
/** §8.2: the Config value reaches the rule at a round end. */
BOOST_AUTO_TEST_CASE(plurality_floor_comes_from_config) {
    BOOST_CHECK_EQUAL(plurality_rounds(0, 15, 14), 0U);
    BOOST_CHECK_GT(plurality_rounds(0, 16, 14), 0U);
    BOOST_CHECK_EQUAL(plurality_rounds(38, 16, 14), 0U);
    BOOST_CHECK_EQUAL(plurality_rounds(1, 12, 10), 0U);
    BOOST_CHECK_GT(plurality_rounds(1, 12, 11), 0U);
    BOOST_CHECK_EQUAL(plurality_rounds(0, 12, 11), 0U);
}
namespace {
/** A node with `peers` peers whose one tip body was voted down in a round, so W is empty and the
 * body is kept active, stored OUT, with a nonterminal OUT run. */
struct KeptOut {
    SnowstormNode node;
    TxHandle body;
    Time now = 1000;
    OpenRound round;
    KeptOut(PeerId peers, TxHandle kept) : node(connected_node(peers)), body(std::move(kept)) {
        node.apply(tip_event({{body, 1}}), 0);
        round = next_round_when_due(node, now, 2000000);
        refuse_round(node, now, round);
        const auto stats = node.stats();
        BOOST_REQUIRE(stats.idle);
        BOOST_REQUIRE(body_of(stats, body).body_class == BodyClass::active);
        BOOST_REQUIRE(item_of(stats, id_of(body)).preference == Preference::out);
        BOOST_REQUIRE(item_of(stats, id_of(body)).finality == Finality::none);
        BOOST_REQUIRE_GT(item_of(stats, id_of(body)).run_length, 0U);
    }
    void cut() {
        const auto cuts = node.stats().counters.cuts_performed;
        for (int i = 0; i < 8 && node.stats().counters.cuts_performed == cuts; ++i) node.apply(TimerFired{}, now += 1000);
        BOOST_REQUIRE_GT(node.stats().counters.cuts_performed, cuts);
    }
};
} // namespace
/** §5.4 condition 1 (v5.28): an arrival conflicting only with a kept active body isn't selected. It
 * becomes active, stored OUT with zero counters, so both sides are voted on. The kept body is a child
 * of a kept parent stored OUT, so it doesn't contribute to W and the node stays idle for the cut. */
BOOST_AUTO_TEST_CASE(a_rival_of_a_kept_active_body_is_activated_out) {
    const OutPointKey shared{make_id(50, 3), 0};
    const auto parent = tx(5);
    const TxHandle kept = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}, shared});
    auto node = connected_node(8);
    node.apply(tip_event({{parent, 1}, {kept, 2}}), 0);
    Time now = 1000;
    auto round = next_round_when_due(node, now, 2000000);
    refuse_round(node, now, round);
    auto stats = node.stats();
    BOOST_REQUIRE(stats.idle);
    BOOST_REQUIRE(body_of(stats, kept).body_class == BodyClass::active);
    BOOST_REQUIRE(item_of(stats, id_of(kept)).preference == Preference::out);
    const auto tally = item_of(stats, id_of(kept)).count_out;
    const auto rival = spender(2, shared);
    node.apply(TxAdmitted{{rival, 3}, 2}, now);
    BOOST_REQUIRE(node.stats().idle);
    const auto cuts = node.stats().counters.cuts_performed;
    for (int i = 0; i < 8 && node.stats().counters.cuts_performed == cuts; ++i) node.apply(TimerFired{}, now += 1000);
    stats = node.stats();
    BOOST_REQUIRE_GT(stats.counters.cuts_performed, cuts);
    BOOST_CHECK(body_of(stats, rival).body_class == BodyClass::active);
    BOOST_CHECK(item_of(stats, id_of(rival)).preference == Preference::out);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(rival)).count_in + item_of(stats, id_of(rival)).count_out, 0U);
    BOOST_CHECK(body_of(stats, kept).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(kept)).count_out, tally);
}
/** §5.4 condition 2 (v5.28): a kept active parent, stored OUT, is neither in O nor selected, so its
 * child waits in U. */
BOOST_AUTO_TEST_CASE(a_kept_active_parent_leaves_its_child_in_u) {
    KeptOut f(8, tx(1));
    const TxHandle child = std::make_shared<Body>(3, std::vector<OutPointKey>{OutPointKey{f.body->txid(), 0}});
    f.node.apply(TxAdmitted{{child, 2}, 2}, f.now);
    f.cut();
    const auto stats = f.node.stats();
    BOOST_CHECK(body_of(stats, child).body_class == BodyClass::open);
    BOOST_CHECK(body_of(stats, f.body).body_class == BodyClass::active);
}
/** §8.1 (v5.28): a K raised at an idle cut clears the kept nonterminal runs at the next round, never
 * the counters. With K unchanged the run goes on. */
BOOST_AUTO_TEST_CASE(a_k_raise_at_an_idle_cut_clears_kept_runs_only) {
    const auto refuse_again = [](KeptOut &f) {
        f.round = next_round_when_due(f.node, f.now, 2000000);
        refuse_round(f.node, f.now, f.round);
    };
    KeptOut same(8, tx(1));
    const auto kept = item_of(same.node.stats(), id_of(same.body));
    refuse_again(same);
    BOOST_CHECK_EQUAL(same.node.stats().latched_k, 8U);
    BOOST_CHECK_EQUAL(item_of(same.node.stats(), id_of(same.body)).run_length, kept.run_length + 1);
    KeptOut raised(7, tx(1));
    const auto before = item_of(raised.node.stats(), id_of(raised.body));
    BOOST_REQUIRE_EQUAL(raised.node.stats().latched_k, 7U);
    raised.node.apply(PeerConnected{8, {WIRE_VERSION, 100, true}}, raised.now);
    refuse_again(raised);
    const auto stats = raised.node.stats();
    BOOST_CHECK_EQUAL(stats.latched_k, 8U);
    const auto after = item_of(stats, id_of(raised.body));
    // The run restarted with this round's votes, and the counters kept the earlier ones.
    BOOST_CHECK_EQUAL(after.run_length, 1U);
    BOOST_CHECK_GT(after.count_out, before.count_out);
    BOOST_CHECK_EQUAL(after.count_in, before.count_in);
    BOOST_CHECK(after.preference == Preference::out);
}
namespace {
bool has_marker(const Stats &stats, ShortId id) {
    return std::find(stats.final_out_markers.begin(), stats.final_out_markers.end(), id) != stats.final_out_markers.end();
}
bool has_record(const Stats &stats, ShortId id) {
    return std::any_of(stats.records.begin(), stats.records.end(), [&](const auto &record) { return record.item == id; });
}
/** One round in which `donor` asserts `theirs` and every other peer asserts `others`. */
void donor_round(SnowstormNode &node, Time &now, PeerId donor, const std::vector<ShortId> &theirs, const std::vector<ShortId> &others) {
    const auto round = open_round(node, now);
    for (const auto &[peer, poll] : round.polls) node.apply(WireMessage{peer, frame(diff_for(poll, round.advertised, peer == donor ? theirs : others))}, now);
    BOOST_REQUIRE(!node.stats().round.open);
}
} // namespace
/** §8.4 (v5.28): FINAL-out on a Pending item ends its record and keeps a marker for the ID. A later
 * claim is ignored as for a retired ID, an idle cut keeps the marker, a later body under the ID stays
 * in U (§5.4 condition 4), and the tip clears it. */
BOOST_AUTO_TEST_CASE(a_pending_final_out_keeps_a_marker_until_the_tip) {
    auto node = connected_node(8);
    const auto anchor = tx(6), stranger = tx(77);
    const auto id = id_of(stranger);
    node.apply(tip_event({{anchor, 1}}), 0);
    Time now = 0;
    // Peers' roots never match (diff_for), so nothing freezes here.
    vote_round(node, now, std::vector<std::vector<ShortId>>(7, sorted_ids({anchor, stranger})));
    BOOST_REQUIRE(has_record(node.stats(), id));
    const auto out = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    for (int i = 0; i < 80 && !has_marker(node.stats(), id); ++i) vote_round(node, now, out);
    auto stats = node.stats();
    BOOST_REQUIRE(has_marker(stats, id));
    BOOST_CHECK(!has_record(stats, id));
    BOOST_CHECK_EQUAL(stats.counters.final_out_markers_refused, 0U);
    // A later claim makes no record and no fetch.
    vote_round(node, now, std::vector<std::vector<ShortId>>(7, sorted_ids({anchor, stranger})));
    BOOST_CHECK(!has_record(node.stats(), id));
    BOOST_CHECK(has_marker(node.stats(), id));
    // The body arrives, and W empties: the idle cut skips it and keeps the marker.
    node.apply(TxAdmitted{{stranger, 2}, 2}, now);
    node.apply(removal(anchor, 1, 3), now);
    BOOST_REQUIRE(node.stats().idle);
    const auto cuts = node.stats().counters.cuts_performed;
    for (int i = 0; i < 4; ++i) node.apply(TimerFired{}, now += 1000000);
    stats = node.stats();
    BOOST_CHECK_GT(stats.counters.cuts_performed, cuts);
    BOOST_CHECK(body_of(stats, stranger).body_class == BodyClass::open);
    BOOST_CHECK(has_marker(stats, id));
    // The tip ends the marker, and the body is selected again.
    node.apply(tip_event({{stranger, 2}}, 4), now);
    stats = node.stats();
    BOOST_CHECK(stats.final_out_markers.empty());
    BOOST_CHECK(body_of(stats, stranger).body_class == BodyClass::active);
}
/** §8.4 (v5.28): a marker stays charged to its record's first donor, so a donor whose disclosures
 * were voted out can't open more records past its limit. Another donor still can. */
BOOST_AUTO_TEST_CASE(markers_stay_charged_to_the_first_donor) {
    auto node = connected_node(8);
    const auto anchor = tx(6);
    node.apply(tip_event({{anchor, 1}}), 0);
    // §12 at M=256: max(16, floor(P/8)) with P=2M+32.
    const std::uint64_t limit = std::max<std::uint64_t>(16, (2 * 256 + 32) / 8);
    std::vector<ShortId> strangers;
    for (std::uint64_t i = 0; i <= limit; ++i) strangers.push_back(id_of(tx(1000 + i)));
    const auto charged = std::vector<ShortId>(strangers.begin(), strangers.end() - 1);
    Time now = 0;
    const PeerId donor = 1;
    auto theirs = charged;
    theirs.push_back(id_of(anchor));
    std::sort(theirs.begin(), theirs.end());
    const auto only_anchor = sorted_ids({anchor});
    donor_round(node, now, donor, theirs, only_anchor);
    BOOST_REQUIRE_EQUAL(node.stats().records.size(), charged.size());
    const auto all_marked = [&] {
        const auto stats = node.stats();
        return std::all_of(charged.begin(), charged.end(), [&](ShortId id) { return has_marker(stats, id); });
    };
    for (int i = 0; i < 80 && !all_marked(); ++i) vote_round(node, now, std::vector<std::vector<ShortId>>(7, only_anchor));
    BOOST_REQUIRE(all_marked());
    BOOST_REQUIRE(node.stats().records.empty());
    // The donor's claims are all held by markers: its next disclosure is refused.
    auto next = only_anchor;
    next.push_back(strangers.back());
    std::sort(next.begin(), next.end());
    const auto refusals = node.stats().counters.donor_quota_refusals;
    donor_round(node, now, donor, next, only_anchor);
    BOOST_CHECK_GT(node.stats().counters.donor_quota_refusals, refusals);
    BOOST_CHECK(!has_record(node.stats(), strangers.back()));
    donor_round(node, now, 2, next, only_anchor);
    BOOST_CHECK(has_record(node.stats(), strangers.back()));
}
/** §8.4 (v5.31, C5): removing a FINAL-out item's last retired body keeps the ID voted out as a marker
 * charged to no donor. Both kinds of marker share the bound P, and at the cap the removal keeps none
 * and is counted. */
BOOST_AUTO_TEST_CASE(removing_the_last_retired_body_keeps_a_donorless_marker) {
    for (const bool at_cap : {false, true}) {
        auto config = base_config(5, at_cap ? 4 : 256);
        SnowstormNode node(config);
        for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
        const auto anchor = tx(6), lost = tx(7);
        const auto id = id_of(lost);
        node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
        Time now = 0;
        const auto only_anchor = sorted_ids({anchor});
        std::vector<ShortId> pending;
        if (at_cap) {
            // P=40 at M=4, filled by Pending markers from three donors within their limit of 16.
            const auto p = node.stats().limits.max_pending;
            BOOST_REQUIRE_EQUAL(p, 40U);
            for (PeerId donor = 1; donor <= 3; ++donor) {
                auto theirs = only_anchor;
                for (std::uint64_t i = 0; i < 16 && pending.size() < p; ++i) {
                    pending.push_back(id_of(tx(1000 + pending.size())));
                    theirs.push_back(pending.back());
                }
                std::sort(theirs.begin(), theirs.end());
                donor_round(node, now, donor, theirs, only_anchor);
            }
        }
        const auto settled = [&] {
            const auto stats = node.stats();
            return body_of(stats, lost).body_class == BodyClass::retired &&
                   std::all_of(pending.begin(), pending.end(), [&](ShortId p) { return has_marker(stats, p); });
        };
        for (int i = 0; i < 80 && !settled(); ++i) vote_round(node, now, std::vector<std::vector<ShortId>>(7, only_anchor));
        BOOST_REQUIRE(settled());
        BOOST_REQUIRE(!has_marker(node.stats(), id));
        BOOST_REQUIRE_EQUAL(node.stats().final_out_markers.size(), pending.size());
        const auto refused = node.stats().counters.final_out_markers_refused;
        node.apply(removal(lost, 2, 2), now);
        const auto stats = node.stats();
        BOOST_CHECK_EQUAL(has_marker(stats, id), !at_cap);
        BOOST_CHECK_EQUAL(stats.counters.final_out_markers_refused, refused + (at_cap ? 1U : 0U));
        BOOST_CHECK_LE(stats.final_out_markers.size(), stats.limits.max_pending);
    }
}
namespace {
/** A tip with a parent and an anchor, and a child this node has only as Pending, with its parent
 * voted out by peers who hold the child. */
struct PendingChild {
    SnowstormNode node = connected_node(8);
    TxHandle parent = tx(5), anchor = tx(6);
    TxHandle child = std::make_shared<Body>(1, std::vector<OutPointKey>{{parent->txid(), 0}});
    Time now = 0;
    ShortId id = id_of(child);
    std::vector<std::vector<ShortId>> votes = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor, child}));
    PendingChild() {
        node.apply(tip_event({{parent, 1}, {anchor, 2}}), 0);
        for (int round = 0;; ++round) {
            BOOST_REQUIRE_LT(round, 20);
            vote_round(node, now, votes);
            const auto stats = node.stats();
            const auto found = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &item) { return item.item == id; });
            if (found == stats.items.end()) continue;
            if (item_of(stats, id_of(parent)).preference == Preference::out && found->run_length > 0) break;
        }
    }
};
} // namespace
/** §8.5: a Pending item has no body to name its parents, so closure doesn't stop its run. */
BOOST_AUTO_TEST_CASE(closure_does_not_block_a_pending_child) {
    PendingChild f;
    const auto length = item_of(f.node.stats(), f.id).run_length;
    BOOST_REQUIRE(item_of(f.node.stats(), f.id).finality == Finality::none);
    vote_round(f.node, f.now, f.votes);
    BOOST_CHECK_EQUAL(item_of(f.node.stats(), f.id).run_length, length + 1);
}
/** §8.5: admission applies the rule. A nonterminal IN run clears and the body stays out of W. */
BOOST_AUTO_TEST_CASE(closure_clears_a_pending_childs_run_at_admission) {
    PendingChild f;
    BOOST_REQUIRE(item_of(f.node.stats(), f.id).finality == Finality::none);
    f.node.apply(TxAdmitted{{f.child, 3}, 3}, f.now);
    const auto stats = f.node.stats();
    BOOST_CHECK_EQUAL(item_of(stats, f.id).run_length, 0U);
    BOOST_CHECK_EQUAL(item_of(stats, f.id).run_score, 0U);
    BOOST_CHECK(body_of(stats, f.child).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, f.child).effective_in);
    // Still blocked, more YES gives no run.
    vote_round(f.node, f.now, f.votes);
    BOOST_CHECK_EQUAL(item_of(f.node.stats(), f.id).run_length, 0U);
}
/** §8.5: admission overwrites no terminal decision. A FINAL-in stands, out of W while its parent is. */
BOOST_AUTO_TEST_CASE(closure_leaves_a_pending_childs_final_in_at_admission) {
    PendingChild f;
    const std::vector<std::vector<ShortId>> every(8, f.votes.front());
    for (int round = 0; item_of(f.node.stats(), f.id).finality == Finality::none; ++round) {
        BOOST_REQUIRE_LT(round, 40);
        vote_round(f.node, f.now, every);
    }
    BOOST_REQUIRE(item_of(f.node.stats(), f.id).finality == Finality::final_in);
    f.node.apply(TxAdmitted{{f.child, 3}, 3}, f.now);
    const auto stats = f.node.stats();
    BOOST_CHECK(item_of(stats, f.id).finality == Finality::final_in);
    BOOST_CHECK(body_of(stats, f.child).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, f.child).effective_in);
}
namespace {
/** Bodies this node has only as Pending, voted to FINAL-in by peers who hold them, beside a kept anchor. */
struct FinalPending {
    SnowstormNode node = connected_node(8);
    TxHandle anchor = tx(9);
    Time now = 0;
    JournalSeq seq = 1;
    explicit FinalPending(std::vector<TxHandle> tracked = {}) {
        std::vector<AdmittedEntry> entries{{anchor, 1}};
        Incarnation incarnation = 2;
        for (const auto &body : tracked) entries.push_back({body, incarnation++});
        node.apply(tip_event(std::move(entries)), 0);
    }
    /** Half the peers also assert `split`, which so gets no run either way. */
    void finish(const std::vector<TxHandle> &pending, const std::vector<TxHandle> &split = {}) {
        auto listed = pending;
        listed.push_back(anchor);
        std::vector<ShortId> ids;
        for (const auto &body : listed) ids.push_back(id_of(body));
        auto with_split = ids;
        for (const auto &body : split) with_split.push_back(id_of(body));
        std::sort(ids.begin(), ids.end());
        std::sort(with_split.begin(), with_split.end());
        std::vector<std::vector<ShortId>> votes(4, ids);
        votes.insert(votes.end(), 4, with_split);
        for (int round = 0; round < 60; ++round) {
            vote_round(node, now, votes);
            const auto stats = node.stats();
            const bool done = std::all_of(pending.begin(), pending.end(), [&](const TxHandle &body) {
                const auto found = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &item) { return item.item == id_of(body); });
                return found != stats.items.end() && found->finality == Finality::final_in;
            });
            if (done) return;
        }
        BOOST_FAIL("never FINAL-in");
    }
    /** How many double FINAL-in anomalies its admission emitted. */
    std::size_t admit(const TxHandle &body, Incarnation incarnation) {
        std::size_t count = 0;
        for (const auto &action : node.apply(TxAdmitted{{body, incarnation}, ++seq}, now)) {
            if (const auto *anomaly = std::get_if<ProtocolAnomaly>(&action)) count += anomaly->kind == Anomaly::conflict_double_final_in;
        }
        return count;
    }
};
TxHandle spending(std::uint64_t name, std::vector<OutPointKey> inputs) { return std::make_shared<Body>(name, std::move(inputs)); }
const OutPointKey O1{make_id(61, 3), 0}, O2{make_id(62, 3), 0}, O3{make_id(63, 3), 0};
} // namespace
/** §8.5: once per unordered pair. On A-B, C-D and B-C, all FINAL-in, that's 3, where a flag per item
 * gave 2. */
BOOST_AUTO_TEST_CASE(double_final_in_is_once_per_pair) {
    const auto a = spending(1, {O1}), b = spending(2, {O1, O2}), c = spending(3, {O2, O3}), d = spending(4, {O3});
    {
        FinalPending f;
        f.finish({a, b, c, d});
        BOOST_CHECK_EQUAL(f.admit(a, 10), 0U);
        BOOST_CHECK_EQUAL(f.admit(b, 11), 1U);
        BOOST_CHECK_EQUAL(f.admit(d, 12), 0U);
        BOOST_CHECK_EQUAL(f.admit(c, 13), 2U);
        const auto stats = f.node.stats();
        for (const auto &body : {a, b, c, d}) BOOST_CHECK(!body_of(stats, body).effective_in);
    }
    {
        // A-B, then C-D, with B-C the last pair to form.
        FinalPending f;
        const auto e = spending(5, {O1}), g = spending(6, {O1, O2}), h = spending(7, {O2});
        f.finish({e, g, h});
        BOOST_CHECK_EQUAL(f.admit(h, 10) + f.admit(e, 11), 0U);
        BOOST_CHECK_EQUAL(f.admit(g, 12), 2U);
    }
    {
        // Two shared outpoints are one pair.
        FinalPending f;
        const auto one = spending(1, {O1, O2}), two = spending(2, {O1, O2});
        f.finish({one, two});
        BOOST_CHECK_EQUAL(f.admit(one, 10) + f.admit(two, 11), 1U);
    }
}
/** §8.5: a body conflicting a live FINAL-in body, kept or not, is effectively OUT and blocked. C
 * conflicts only B, B isn't kept, and C gains no IN run until B is gone. */
BOOST_AUTO_TEST_CASE(third_member_of_a_double_final_chain_stays_out) {
    const auto a = spending(1, {O1}), b = spending(2, {O1, O2}), c = spending(3, {O2});
    FinalPending f({c});
    // C gets no run while the pair finishes.
    f.finish({a, b}, {c});
    BOOST_REQUIRE(item_of(f.node.stats(), id_of(c)).finality == Finality::none);
    BOOST_CHECK_EQUAL(f.admit(a, 10), 0U);
    BOOST_CHECK_EQUAL(f.admit(b, 11), 1U);
    auto stats = f.node.stats();
    BOOST_CHECK(!body_of(stats, a).effective_in);
    BOOST_CHECK(!body_of(stats, b).effective_in);
    BOOST_CHECK(!body_of(stats, c).effective_in);
    BOOST_CHECK(body_of(stats, c).blocked_by_conflict);
    // YES on C moves its counters and gives no run.
    const auto counted = item_of(stats, id_of(c)).count_in;
    const std::vector<std::vector<ShortId>> yes(8, sorted_ids({a, b, c, f.anchor}));
    vote_round(f.node, f.now, yes);
    stats = f.node.stats();
    BOOST_CHECK_GT(item_of(stats, id_of(c)).count_in, counted);
    BOOST_CHECK_EQUAL(item_of(stats, id_of(c)).run_length, 0U);
    BOOST_CHECK(!body_of(stats, c).effective_in);
    // With B gone, nothing live conflicts C or A. C then follows its own preference, in no set.
    f.node.apply(removal(b, 11, ++f.seq), f.now);
    stats = f.node.stats();
    BOOST_CHECK(body_of(stats, a).effective_in);
    BOOST_CHECK(!body_of(stats, c).blocked_by_conflict);
}
/** §8.5: C reaching FINAL-in before B gives A-B and B-C, 2 anomalies, and all three stay out. */
BOOST_AUTO_TEST_CASE(a_chain_all_final_in_reports_each_pair) {
    const auto a = spending(1, {O1}), b = spending(2, {O1, O2}), c = spending(3, {O2});
    FinalPending f;
    f.finish({a, b, c});
    BOOST_CHECK_EQUAL(f.admit(a, 10), 0U);
    BOOST_CHECK_EQUAL(f.admit(c, 11), 0U);
    auto stats = f.node.stats();
    BOOST_CHECK(body_of(stats, a).effective_in);
    BOOST_CHECK(body_of(stats, c).effective_in);
    BOOST_CHECK_EQUAL(f.admit(b, 12), 2U);
    stats = f.node.stats();
    for (const auto &body : {a, b, c}) BOOST_CHECK(!body_of(stats, body).effective_in);
    // Another round reports nothing more, as the pairs already exist.
    const auto round = open_round(f.node, f.now);
    const auto every = sorted_ids({a, b, c, f.anchor});
    for (const auto &[peer, poll] : round.polls) {
        for (const auto &action : f.node.apply(WireMessage{peer, frame(diff_for(poll, round.advertised, every))}, f.now)) {
            const auto *anomaly = std::get_if<ProtocolAnomaly>(&action);
            BOOST_CHECK(anomaly == nullptr || anomaly->kind != Anomaly::conflict_double_final_in);
        }
    }
}
namespace {
SnowstormNode timed_node(std::uint32_t bound, Time min_time) {
    auto config = base_config(5);
    config.contested_bound = bound;
    config.contested_min_time = min_time;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    return node;
}
/** Abstaining rounds every `step` until a set is contested, and the time of that round's end. */
Time rounds_until_contested(SnowstormNode &node, Time &now, Time step, std::uint64_t already, Time limit) {
    while (now < limit) {
        now += step;
        for (const auto &action : node.apply(TimerFired{}, now)) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
        }
        if (node.stats().counters.contested_sets > already) return now;
    }
    BOOST_FAIL("never contested");
    return 0;
}
} // namespace
/** §8.5: rounds past the bound mark nothing before the time, and the first round end after it marks. */
BOOST_AUTO_TEST_CASE(contested_min_time_holds_the_bound) {
    BOOST_CHECK_EQUAL(Config{}.contested_min_time, 2000000);
    auto node = timed_node(5, 2000000);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared);
    node.apply(tip_event({{left, 1}, {right, 2}}), 0);
    Time now = 0;
    // Rounds every 100 ms pass a bound of 5 at 500 ms, and the clock started at the tip.
    const auto marked = rounds_until_contested(node, now, 100000, 0, 10000000);
    BOOST_CHECK_EQUAL(marked, 2000000);
    const auto stats = node.stats();
    BOOST_CHECK(!body_of(stats, left).effective_in);
    BOOST_CHECK(!body_of(stats, right).effective_in);
}
/** §8.5: it's a floor under the rounds and adds nothing once they've taken longer. */
BOOST_AUTO_TEST_CASE(contested_min_time_adds_nothing_to_slow_rounds) {
    auto node = timed_node(5, 2000000);
    const OutPointKey shared{make_id(50, 3), 0};
    node.apply(tip_event({{spender(1, shared), 1}, {spender(2, shared), 2}}), 0);
    Time now = 0;
    BOOST_CHECK_EQUAL(rounds_until_contested(node, now, 1000000, 0, 20000000), 5000000);
}
/** §8.5: zero turns it off, so the rounds alone decide. */
BOOST_AUTO_TEST_CASE(contested_min_time_zero_is_off) {
    auto node = timed_node(5, 0);
    const OutPointKey shared{make_id(50, 3), 0};
    node.apply(tip_event({{spender(1, shared), 1}, {spender(2, shared), 2}}), 0);
    Time now = 0;
    BOOST_CHECK_EQUAL(rounds_until_contested(node, now, 100000, 0, 2000000), 500000);
    auto config = base_config(5);
    config.contested_min_time = -1;
    BOOST_CHECK_THROW(SnowstormNode{config}, std::invalid_argument);
}
/** §8.5: a lift's restart gives the rounds back and doesn't move the time. */
BOOST_AUTO_TEST_CASE(a_restart_does_not_move_the_min_time) {
    auto node = timed_node(10, 30000000);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto keeper = spender(1, shared), other = spender(2, shared), third = spender(5, shared);
    const auto anchor = tx(3);
    node.apply(tip_event({{keeper, 1}, {other, 2}, {anchor, 3}}), 0);
    Time now = 0;
    for (int round = 0; round < 5; ++round) quiet_round(node, now);
    node.apply(TxRemoved{{other->txid(), other->tx_hash()}, 2, RemovalReason::other, 2}, now);
    deny(node, anchor, spender(7, shared), {shared}, now);
    BOOST_REQUIRE_EQUAL(node.stats().counters.contested_sets, 1U);  // The denial, which the time doesn't hold.
    node.apply(TxAdmitted{{third, 4}, 3}, now);
    // Well past the restarted clock's 10 rounds, and 30 s from the clock's first start, not the lift's.
    const auto marked = rounds_until_contested(node, now, 1000000, 1, 60000000);
    BOOST_CHECK_GE(marked, 30000000);
    BOOST_CHECK_LE(marked, 31000000);
}
/** §8.5: a set's time is its earliest clock's. A later outpoint joining the set doesn't move it, and
 * the set's shared outpoints are marked together. */
BOOST_AUTO_TEST_CASE(a_sets_min_time_is_its_earliest_clocks) {
    auto node = timed_node(5, 30000000);
    const OutPointKey first{make_id(50, 3), 0}, second{make_id(51, 3), 0};
    const auto a = spender(1, first);
    const TxHandle b = std::make_shared<Body>(2, std::vector<OutPointKey>{first, second});
    const auto c = spender(3, second);
    node.apply(tip_event({{a, 1}, {b, 2}}), 0);
    Time now = 0;
    for (int round = 0; round < 20; ++round) quiet_round(node, now);
    node.apply(TxAdmitted{{c, 3}, 2}, now);
    const auto marked = rounds_until_contested(node, now, 1000000, 0, 60000000);
    BOOST_CHECK_EQUAL(marked, 30000000);
    const auto stats = node.stats();
    BOOST_CHECK(!body_of(stats, a).effective_in);
    BOOST_CHECK(!body_of(stats, b).effective_in);
}
/** §8.5: a pair that reaches FINAL-in by voting, both admitted all along, reports at that round end.
 * Abstentions make it contested first, as no other route leaves both members with a run. */
BOOST_AUTO_TEST_CASE(a_pair_reaching_final_in_by_votes_reports_once) {
    const auto a = spending(1, {O1}), b = spending(2, {O1, O2}), c = spending(3, {O2});
    auto config = base_config(5);
    config.contested_bound = 3;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto anchor = tx(9);
    node.apply(tip_event({{anchor, 1}, {a, 2}, {b, 3}, {c, 4}}), 0);
    Time now = 0;
    for (int round = 0; round < 6; ++round) quiet_round(node, now);
    const auto wanted = sorted_ids({a, b, anchor});
    std::size_t reports = 0;
    for (int round = 0; round < 60; ++round) {
        const auto open = open_round(node, now);
        for (const auto &[peer, poll] : open.polls) {
            for (const auto &action : node.apply(WireMessage{peer, frame(diff_for(poll, open.advertised, wanted))}, now)) {
                const auto *anomaly = std::get_if<ProtocolAnomaly>(&action);
                reports += anomaly != nullptr && anomaly->kind == Anomaly::conflict_double_final_in;
            }
        }
    }
    const auto stats = node.stats();
    BOOST_REQUIRE(item_of(stats, id_of(a)).finality == Finality::final_in);
    BOOST_REQUIRE(item_of(stats, id_of(b)).finality == Finality::final_in);
    BOOST_CHECK_EQUAL(reports, 1U);
    BOOST_CHECK(!body_of(stats, a).effective_in);
    BOOST_CHECK(!body_of(stats, b).effective_in);
    BOOST_CHECK(!body_of(stats, c).effective_in);
    BOOST_CHECK(item_of(stats, id_of(c)).finality != Finality::final_in);
}
namespace {
/** A cumulative poll of an empty set, which the wire allows and a responder can serve. */
Poll cumulative_poll(const Stats &stats, std::uint64_t request) {
    Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, request};
    poll.nonce.fill(4);
    poll.mode = PollMode::cumulative;
    poll.root = stats.working_root;
    poll.set_size = 0;
    poll.n = 4;
    poll.cells.assign(4, Cell{});
    return poll;
}
} // namespace
/** §12: "charged before any work". A refused request walks no set, so it costs the same however much
 * the node holds. Time isn't stable enough to assert, while bytes on the heap are exact. */
BOOST_AUTO_TEST_CASE(a_refused_cumulative_request_builds_no_set) {
    BOOST_REQUIRE(heap_bytes_visible());
    constexpr std::uint64_t HELD = 4096;
    auto config = base_config(5, 8192);
    config.responder_budget.peer_units_per_second = 100;
    config.responder_budget.peer_burst_units = 100;
    config.responder_budget.poll_base_units = 1;
    config.responder_budget.node_units_per_second = 100;
    config.responder_budget.node_burst_units = 100;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    std::vector<AdmittedEntry> entries;
    for (std::uint64_t i = 0; i < HELD; ++i) entries.push_back({tx(i + 1), i + 1});
    node.apply(tip_event(std::move(entries)), 0);
    const auto stats = node.stats();
    BOOST_REQUIRE_EQUAL(stats.advertised_ids.size(), HELD);
    const auto measure = [&](PeerId peer, const Bytes &bytes) {
        const auto before = heap_bytes();
        const auto actions = node.apply(WireMessage{peer, bytes}, 1);
        const auto used = heap_bytes() - before;
        BOOST_CHECK(abstain_reason(actions) == AbstainReason::resource_limited);
        return used;
    };
    // Eight bytes an ID: a set would cost more than this however it was built.
    const auto limit = HELD * 8 / 2;
    BOOST_CHECK_LT(measure(1, frame(cumulative_poll(stats, 1))), limit);
    RepairReq request;
    request.header = {stats.tip_context, stats.epoch, stats.prefix_root, 2};
    request.nonce.fill(9);
    request.root = stats.working_root;
    request.scope = 1;
    request.ranges = {{0, UINT64_MAX}};
    BOOST_CHECK_LT(measure(2, frame(request)), limit);
}
/** The count a request is charged on is kept by hand. A freeze, a retirement and later admissions each
 * change it, and each served request compares it with the set it then builds. */
BOOST_AUTO_TEST_CASE(cumulative_size_count_follows_the_set) {
    Net net(10);
    const std::vector<TxHandle> bodies{tx(1), tx(2), tx(3)};
    for (std::size_t i = 0; i < 10; ++i) net.tip(i, bodies);
    detail::reference_cache_check = true;
    const auto mismatches = detail::reference_mismatches.load();
    const auto checks = detail::reference_checks.load();
    std::uint64_t request = 1000;
    PeerId peer = 2;
    const auto serve = [&] {
        const auto stats = net.nodes[0].stats();
        peer = peer == 10 ? 2 : peer + 1;
        net.nodes[0].apply(WireMessage{peer, frame(cumulative_poll(stats, ++request))}, net.now);
    };
    serve();
    BOOST_REQUIRE(net.run(60000000, [&] { return !net.frozen[0].empty(); }));
    serve();
    // The frozen IDs leave A as their retirement passes, and new bodies join it.
    for (int step = 0; step < 6; ++step) {
        net.run(net.now + 2000000, [] { return false; });
        serve();
        if (step == 2) {
            for (const auto &body : {tx(4), tx(5)}) {
                net.pool[id_of(body)] = body;
                for (std::size_t i = 0; i < 10; ++i) net.drive(i, TxAdmitted{{body, net.next_incarnation++}, ++net.seq[i]});
            }
            serve();
        }
    }
    detail::reference_cache_check = false;
    BOOST_CHECK_EQUAL(detail::reference_mismatches.load(), mismatches);
    BOOST_CHECK_GT(detail::reference_checks.load(), checks);
}
namespace {
/** A poll whose cells hold just `ids`, so a node finds each one it doesn't advertise. */
Bytes disclosing_poll(const Stats &stats, const std::vector<ShortId> &ids, std::uint64_t poll_id) {
    Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, poll_id};
    poll.nonce.fill(4);
    poll.mode = PollMode::prefix;
    poll.root.fill(0x55);
    poll.set_size = ids.size();
    poll.n = ids.size() * 3 / 2 + 8;
    poll.cells.assign(static_cast<std::size_t>(poll.n), Cell{});
    for (const auto id : ids) {
        ScheduleIterator it(id, poll.n - 1);
        while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    }
    return frame(poll);
}
/** A busy node's life, with frames disclosing many open bodies among conflicts and chains. Returns a
 * digest of all it did, and it counts the frames that reached a batched choice. */
struct DiscoveryRun {
    std::uint64_t digest{14695981039346656037ULL};
    std::uint64_t disclosures{}, active_conflicted{};
};
DiscoveryRun discovery_workload(std::uint64_t seed) {
    std::mt19937_64 random(seed);
    auto config = base_config(5, 2048);
    config.contested_bound = 4 + random() % 4;
    SnowstormNode node(config);
    DiscoveryRun run;
    const auto mix = [&](std::uint64_t value) { run.digest = (run.digest ^ value) * 1099511628211ULL; };
    std::map<ShortId, TxHandle> pool;
    std::map<FetchId, ShortId> fetches;
    std::vector<TxHandle> known;
    std::uint64_t next_name = 1;
    Incarnation incarnation = 1;
    JournalSeq seq = 1;
    Time now = 1;
    const auto note = [&](const Actions &actions) {
        for (const auto &action : actions) {
            mix(action.index());
            if (const auto *send = std::get_if<Send>(&action)) {
                mix(send->peer);
                for (const auto byte : send->bytes) mix(byte);
            } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                mix(fetch->short_id);
                fetches[fetch->fetch_id] = fetch->short_id;
            } else if (const auto *anomaly = std::get_if<ProtocolAnomaly>(&action)) {
                mix(static_cast<std::uint64_t>(anomaly->kind));
            }
        }
    };
    // Spends a shared coin, a parent's output, or both, so conflicts and chains mix.
    const auto fresh = [&] {
        const auto name = next_name++;
        std::vector<OutPointKey> inputs;
        if (random() % 3 == 0) inputs.push_back({make_id(50000 + random() % 40, 3), 0});
        if (!known.empty() && random() % 2 == 0) inputs.push_back({known[random() % known.size()]->txid(), static_cast<std::uint32_t>(name)});
        if (inputs.empty()) inputs.push_back({make_id(90000 + name, 3), 0});
        std::sort(inputs.begin(), inputs.end());
        auto body = spending(name, std::move(inputs));
        known.push_back(body);
        pool[id_of(body)] = body;
        return body;
    };
    for (PeerId peer = 1; peer <= 8; ++peer) note(node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0));
    note(node.apply(tip_event({}, seq), 0));
    const auto subset = [&] {
        std::vector<ShortId> ids;
        for (const auto &[id, body] : pool) if (random() % 4 != 0) ids.push_back(id);
        return ids;
    };
    for (int step = 0; step < 120; ++step) {
        now += 1 + static_cast<Time>(random() % 300000);
        switch (random() % 5) {
        case 0:
            for (auto count = random() % 16; count > 0; --count) note(node.apply(TxAdmitted{{fresh(), incarnation++}, ++seq}, now));
            break;
        case 1: {
            // A poll that names many IDs the node holds only open.
            note(node.apply(WireMessage{static_cast<PeerId>(1 + random() % 8), disclosing_poll(node.stats(), subset(), step + 1)}, now));
            break;
        }
        case 2:
            if (!fetches.empty()) {
                auto it = fetches.begin();
                std::advance(it, static_cast<std::ptrdiff_t>(random() % fetches.size()));
                BodyOutcome outcome;
                outcome.fetch_id = it->first;
                const auto body = pool.at(it->second);
                outcome.status = BodyStatus::held;
                outcome.binding = BodyBinding::matched;
                outcome.body_tx_hash = body->tx_hash();
                note(node.apply(outcome, now));
                note(node.apply(TxAdmitted{{body, incarnation++}, ++seq}, now));
                fetches.erase(it);
            }
            break;
        default: {
            // A round whose diffs each disclose a different share of what peers hold.
            now += 2000000;
            const auto opened = node.apply(TimerFired{}, now);
            note(opened);
            const auto advertised = node.stats().advertised_ids;
            const auto strangers = subset();
            for (const auto &action : opened) {
                const auto *send = std::get_if<Send>(&action);
                if (send == nullptr) continue;
                const auto parsed = parse(send->bytes);
                const auto *poll = parsed.message ? std::get_if<Poll>(&*parsed.message) : nullptr;
                if (poll == nullptr) continue;
                if (random() % 5 == 0) {
                    note(node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll->header, AbstainReason::resource_limited})}, now));
                    continue;
                }
                auto asserted = strangers;
                asserted.erase(std::remove_if(asserted.begin(), asserted.end(), [&](ShortId) { return random() % 8 == 0; }), asserted.end());
                note(node.apply(WireMessage{send->peer, frame(diff_for(*poll, advertised, asserted))}, now));
            }
            break;
        }
        }
        const auto stats = node.stats();
        mix(stats.epoch);
        mix(stats.idle);
        mix(stats.counters.idle_disclosures);
        for (const auto byte : stats.working_root) mix(byte);
        for (const auto &body : stats.bodies) {
            mix(body.item);
            mix(static_cast<std::uint64_t>(body.body_class));
            mix(body.effective_in * 4 + body.blocked_by_conflict * 2 + body.blocked_by_dependency);
            run.active_conflicted += body.body_class == BodyClass::active && body.blocked_by_conflict;
        }
        for (const auto &item : stats.items) {
            mix(item.item);
            mix(static_cast<std::uint64_t>(item.preference));
            mix(item.count_in);
            mix(item.count_out);
            mix(item.run_length);
            mix(static_cast<std::uint64_t>(item.finality));
        }
        run.disclosures = stats.counters.idle_disclosures;
    }
    return run;
}
/** A node at `bodies` open bodies, idle or not, and a poll that discloses them all. */
struct DisclosedCone {
    SnowstormNode node;
    Bytes poll;
    Time now;
};
DisclosedCone disclosed_cone(std::uint64_t bodies, bool busy, bool pairs) {
    auto config = base_config(5, 65536);
    config.auto_cut = busy;
    config.responder_budget = {std::uint64_t{1} << 40, std::uint64_t{1} << 40, 1, std::uint64_t{1} << 40, std::uint64_t{1} << 40};
    DisclosedCone cone{SnowstormNode(config), {}, 2000000};
    for (PeerId peer = 1; peer <= 8; ++peer) cone.node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto anchor = tx(1);
    cone.node.apply(tip_event(busy ? std::vector<AdmittedEntry>{{anchor, 1}} : std::vector<AdmittedEntry>{}), 0);
    if (busy) cone.node.apply(TimerFired{}, 1000000);
    std::vector<TxHandle> listed;
    for (std::uint64_t i = 0; i < bodies; ++i) {
        std::vector<OutPointKey> inputs;
        if (pairs) inputs.push_back({make_id(70000 + i / 2, 3), 0});
        else if (i < 2) inputs.push_back({make_id(70000, 3), 0});
        else inputs.push_back({listed[static_cast<std::size_t>((i - 2) / 2)]->txid(), static_cast<std::uint32_t>(i)});
        listed.push_back(spending(10 + i, std::move(inputs)));
        cone.node.apply(TxAdmitted{{listed.back(), i + 2}, i + 2}, cone.now);
    }
    const auto stats = cone.node.stats();
    auto ids = sorted_ids({anchor});
    if (!busy) ids.clear();
    for (const auto &body : listed) ids.push_back(id_of(body));
    std::sort(ids.begin(), ids.end());
    cone.poll = disclosing_poll(stats, ids, 1);
    return cone;
}
} // namespace
/** Batching a frame's discoveries changes the work: every frame, action, root and body's state matches a
 * node walking the sets for each ID. The one exception is a frame whose earlier IDs empty W, which is rare
 * enough that these seeds don't reach it (CONTRACT-QUESTIONS Q32 has the rate and what differs). */
BOOST_AUTO_TEST_CASE(batched_discovery_matches_one_by_one) {
    std::uint64_t disclosures = 0, conflicted = 0;
    std::set<std::uint64_t> seen;
    for (std::uint64_t seed = 1; seed <= 60; ++seed) {
        detail::discover_batch_disabled = true;
        const auto single = discovery_workload(seed);
        detail::discover_batch_disabled = false;
        const auto batched = discovery_workload(seed);
        BOOST_CHECK_EQUAL(batched.digest, single.digest);
        disclosures += batched.disclosures;
        conflicted += batched.active_conflicted;
        seen.insert(batched.digest);
    }
    // The workload did reach what it's here to compare.
    BOOST_CHECK_GT(disclosures, 200U);
    BOOST_CHECK_GT(conflicted, 500U);
    BOOST_CHECK_GT(seen.size(), 50U);
}
/** §7.1: while idle only a contested body activates. The sets are current for one frame and no longer: a
 * body that came in between frames, on a marked outpoint with no rival, is contested for the next. */
BOOST_AUTO_TEST_CASE(a_later_frame_sees_a_later_bodys_mark) {
    auto node = timed_node(5, 0);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared);
    node.apply(tip_event({{left, 1}, {right, 2}}), 0);
    Time now = 0;
    rounds_until_contested(node, now, 100000, 0, 2000000);
    JournalSeq seq = 1;
    node.apply(removal(left, 1, ++seq), now);
    node.apply(removal(right, 2, ++seq), now);
    BOOST_REQUIRE(node.stats().idle);
    const auto other = tx(40), late = spender(3, shared);
    node.apply(TxAdmitted{{other, 3}, ++seq}, now);
    const std::vector<ShortId> first{id_of(other)};
    node.apply(WireMessage{1, disclosing_poll(node.stats(), first, 1)}, ++now);
    BOOST_CHECK(body_of(node.stats(), other).body_class == BodyClass::open);
    node.apply(TxAdmitted{{late, 4}, ++seq}, now);
    const std::vector<ShortId> second{id_of(late)};
    node.apply(WireMessage{2, disclosing_poll(node.stats(), second, 2)}, ++now);
    BOOST_CHECK(body_of(node.stats(), late).body_class == BodyClass::active);
}
/** §7.1: a frame's IDs are tested in ascending order, because row 3 reads a quota that fills as the frame
 * goes. So a donor over its quota gets exactly its lowest IDs recorded, whatever order the peel found them
 * in, idle or not. */
BOOST_AUTO_TEST_CASE(a_frame_over_a_quota_records_its_lowest_ids) {
    for (const bool busy : {false, true}) {
        auto node = connected_node(8);
        node.apply(tip_event(busy ? std::vector<AdmittedEntry>{{tx(1), 1}} : std::vector<AdmittedEntry>{}), 0);
        if (busy) {
            node.apply(TimerFired{}, 1000000);
            BOOST_REQUIRE(!node.stats().idle);
        }
        const auto quota = node.stats().limits.max_donor_claims;
        std::vector<ShortId> ids;
        for (std::uint64_t i = 0; i < quota + 30; ++i) ids.push_back(id_of(tx(100 + i)));
        std::sort(ids.begin(), ids.end());
        const auto actions = node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 1)}, 1000001);
        std::vector<ShortId> fetched;
        for (const auto &action : actions) {
            if (const auto *fetch = std::get_if<FetchBody>(&action)) fetched.push_back(fetch->short_id);
        }
        // Ascending, and the first `quota` of the frame.
        BOOST_CHECK_EQUAL_COLLECTIONS(fetched.begin(), fetched.end(), ids.begin(), ids.begin() + static_cast<std::ptrdiff_t>(quota));
        BOOST_CHECK_EQUAL(node.stats().counters.donor_quota_refusals, 30U);
    }
}
namespace {
/** A node's life with a fixed pool of bodies whose parents arrive in any order: fans, chains and a few
 * conflicts, admitted, disclosed, fetched, voted on, removed and cut. The digest covers every action,
 * root, body and item, and the trace holds it after each step. */
struct ActivationRun {
    std::uint64_t digest{14695981039346656037ULL};
    std::vector<std::uint64_t> trace;
};
ActivationRun activation_workload(std::uint64_t seed) {
    std::mt19937_64 random(seed);
    auto config = base_config(5, 2048);
    config.contested_bound = 4 + random() % 8;
    // A nonzero time makes when a clock first started visible.
    if (random() % 3 != 0) config.contested_min_time = 500000 + static_cast<Time>(random() % 5000000);
    SnowstormNode node(config);
    ActivationRun run;
    const auto mix = [&](std::uint64_t value) { run.digest = (run.digest ^ value) * 1099511628211ULL; };
    // Shape: how often a body has a parent, how recent it is, and how often a coin is shared.
    const auto parent_share = 1 + random() % 8, reach = 1 + random() % 40, conflict_share = random() % 3 == 0 ? 0 : 8 + random() % 40;
    std::vector<TxHandle> pool;
    for (std::uint64_t name = 1, count = 40 + random() % 120; name <= count; ++name) {
        std::vector<OutPointKey> inputs;
        if (!pool.empty() && random() % 8 < parent_share) {
            const auto back = std::min<std::uint64_t>(pool.size(), 1 + random() % reach);
            inputs.push_back({pool[pool.size() - back]->txid(), static_cast<std::uint32_t>(name)});
        }
        if (conflict_share != 0 && random() % conflict_share == 0) inputs.push_back({make_id(60000 + random() % 8, 3), 0});
        if (inputs.empty()) inputs.push_back({make_id(90000 + name, 3), 0});
        std::sort(inputs.begin(), inputs.end());
        pool.push_back(spending(name, std::move(inputs)));
    }
    std::map<ShortId, TxHandle> by_id;
    for (const auto &body : pool) by_id[id_of(body)] = body;
    std::map<FetchId, ShortId> fetches;
    std::map<ShortId, Incarnation> admitted;
    Incarnation incarnation = 1;
    JournalSeq seq = 1;
    Time now = 1;
    const auto note = [&](const Actions &actions) {
        for (const auto &action : actions) {
            mix(action.index());
            if (const auto *send = std::get_if<Send>(&action)) {
                mix(send->peer);
                for (const auto byte : send->bytes) mix(byte);
            } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                mix(fetch->short_id);
                fetches[fetch->fetch_id] = fetch->short_id;
            } else if (const auto *anomaly = std::get_if<ProtocolAnomaly>(&action)) {
                mix(static_cast<std::uint64_t>(anomaly->kind));
            }
        }
    };
    const auto admit = [&](const TxHandle &body) {
        if (admitted.count(id_of(body)) != 0) return;
        admitted[id_of(body)] = incarnation;
        note(node.apply(TxAdmitted{{body, incarnation++}, ++seq}, now));
    };
    const auto any = [&] { return pool[random() % pool.size()]; };
    const auto subset = [&](std::uint64_t keep, std::uint64_t of) {
        std::vector<ShortId> ids;
        for (const auto &[id, body] : by_id) if (random() % of < keep) ids.push_back(id);
        return ids;
    };
    for (PeerId peer = 1; peer <= 8; ++peer) note(node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0));
    // An anchor every peer asserts keeps W nonempty for stretches, which is when a disclosure activates.
    const auto anchor = tx(1000000);
    by_id[id_of(anchor)] = anchor;
    note(node.apply(tip_event({{anchor, incarnation++}}, seq), 0));
    for (int step = 0; step < 300; ++step) {
        now += 1 + static_cast<Time>(random() % 200000);
        switch (random() % 9) {
        case 0:
            for (auto count = 1 + random() % 8; count > 0; --count) admit(any());
            break;
        case 1:
        case 2: {
            // One ID, the frame an attacker would split into.
            const std::vector<ShortId> one{id_of(any())};
            note(node.apply(WireMessage{static_cast<PeerId>(1 + random() % 8), disclosing_poll(node.stats(), one, static_cast<std::uint64_t>(step + 1))}, now));
            break;
        }
        case 3:
            note(node.apply(WireMessage{static_cast<PeerId>(1 + random() % 8), disclosing_poll(node.stats(), subset(1, 3), static_cast<std::uint64_t>(step + 1))}, now));
            break;
        case 4:
            for (auto count = 1 + random() % 6; count > 0 && !fetches.empty(); --count) {
                auto it = fetches.begin();
                std::advance(it, static_cast<std::ptrdiff_t>(random() % fetches.size()));
                const auto body = by_id.at(it->second);
                BodyOutcome outcome;
                outcome.fetch_id = it->first;
                if (random() % 6 == 0) {
                    outcome.status = BodyStatus::not_found;
                    outcome.binding = BodyBinding::unbound;
                    note(node.apply(outcome, now));
                } else {
                    outcome.status = BodyStatus::held;
                    outcome.binding = BodyBinding::matched;
                    outcome.body_tx_hash = body->tx_hash();
                    note(node.apply(outcome, now));
                    admit(body);
                }
                fetches.erase(it);
            }
            break;
        case 5: {
            const auto body = any();
            const auto found = admitted.find(id_of(body));
            if (found != admitted.end() && random() % 4 == 0) {
                note(node.apply(removal(body, found->second, ++seq), now));
                admitted.erase(found);
            }
            break;
        }
        case 6:
            if (random() % 6 == 0) note(node.apply(EpochCutRequest{}, now));
            break;
        default: {
            now += 2000000;
            const auto opened = node.apply(TimerFired{}, now);
            note(opened);
            const auto advertised = node.stats().advertised_ids;
            auto asserted = subset(1 + random() % 4, 4);
            if (!std::binary_search(asserted.begin(), asserted.end(), id_of(anchor))) asserted.insert(std::lower_bound(asserted.begin(), asserted.end(), id_of(anchor)), id_of(anchor));
            for (const auto &action : opened) {
                const auto *send = std::get_if<Send>(&action);
                if (send == nullptr) continue;
                const auto parsed = parse(send->bytes);
                const auto *poll = parsed.message ? std::get_if<Poll>(&*parsed.message) : nullptr;
                if (poll == nullptr) continue;
                if (random() % 6 == 0) note(node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll->header, AbstainReason::resource_limited})}, now));
                else note(node.apply(WireMessage{send->peer, frame(diff_for(*poll, advertised, asserted))}, now));
            }
            break;
        }
        }
        const auto stats = node.stats();
        mix(stats.epoch);
        mix(stats.idle);
        mix(stats.counters.root_changes);
        mix(stats.counters.idle_disclosures);
        mix(stats.counters.contested_sets);
        for (const auto byte : stats.working_root) mix(byte);
        for (const auto &body : stats.bodies) {
            mix(body.item);
            mix(static_cast<std::uint64_t>(body.body_class));
            mix(body.effective_in * 4 + body.blocked_by_conflict * 2 + body.blocked_by_dependency);
        }
        for (const auto &item : stats.items) {
            mix(item.item);
            mix(static_cast<std::uint64_t>(item.preference));
            mix(item.count_in);
            mix(item.count_out);
            mix(item.run_length);
            mix(item.run_score);
            mix(static_cast<std::uint64_t>(item.finality));
        }
        run.trace.push_back(run.digest);
    }
    return run;
}
} // namespace
/** §8.5: updating an activated child with no rival by itself matches walking every body, at every step, and
 * a walk run beside each update finds nothing to change. */
BOOST_AUTO_TEST_CASE(an_activated_child_alone_matches_the_walk) {
    const auto compared = [] {
        const char *text = std::getenv("SNOWSTORM_ALONE_SEEDS");
        return text != nullptr ? std::strtoull(text, nullptr, 10) : 60;
    }();
    const auto updates_before = detail::alone_updates.load();
    for (std::uint64_t seed = 1; seed <= compared; ++seed) {
        detail::alone_update_disabled = true;
        const auto walked = activation_workload(seed);
        detail::alone_update_disabled = false;
        const auto alone = activation_workload(seed);
        if (alone.digest != walked.digest) {
            const auto first = static_cast<std::size_t>(std::mismatch(alone.trace.begin(), alone.trace.end(), walked.trace.begin()).first - alone.trace.begin());
            BOOST_ERROR("seed " << seed << " first differs at step " << first);
        }
    }
    BOOST_TEST_MESSAGE("updates without a walk: " << detail::alone_updates.load() - updates_before);
    BOOST_CHECK_GT(detail::alone_updates.load(), updates_before + 150);
    const auto mismatches = detail::reference_mismatches.load();
    const auto checks = detail::reference_checks.load();
    detail::reference_cache_check = true;
    for (std::uint64_t seed = 1; seed <= compared; ++seed) (void)activation_workload(seed);
    detail::reference_cache_check = false;
    BOOST_CHECK_EQUAL(detail::reference_mismatches.load(), mismatches);
    BOOST_CHECK_GT(detail::reference_checks.load(), checks + 100);
}
/** §8.5: marks stay on an outpoint after its spenders go. A child arriving on one is contested, and only a
 * walk sets that, so it doesn't update alone, even with no rival left and nothing else stale. */
BOOST_AUTO_TEST_CASE(a_child_on_a_marked_outpoint_takes_the_walk) {
    auto node = timed_node(5, 0);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto left = spender(1, shared), right = spender(2, shared), parent = tx(40), anchor = tx(41);
    const auto child = spending(3, {OutPointKey{parent->txid(), 0}, shared});
    node.apply(tip_event({{left, 1}, {right, 2}}), 0);
    Time now = 0;
    rounds_until_contested(node, now, 100000, 0, 2000000);
    JournalSeq seq = 1;
    node.apply(removal(left, 1, ++seq), now);
    node.apply(removal(right, 2, ++seq), now);
    node.apply(TxAdmitted{{anchor, 3}, ++seq}, now);
    node.apply(EpochCutRequest{}, now);
    BOOST_REQUIRE(!node.stats().idle);
    node.apply(TxAdmitted{{parent, 4}, ++seq}, now);
    node.apply(TxAdmitted{{child, 5}, ++seq}, now);
    // The round's end walks, so nothing is stale when the child is disclosed.
    quiet_round(node, now);
    BOOST_REQUIRE(!node.stats().idle);
    auto ids = node.stats().advertised_ids;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), id_of(child)), id_of(child));
    const auto updates = detail::alone_updates.load();
    node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 1)}, ++now);
    BOOST_CHECK(body_of(node.stats(), child).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(detail::alone_updates.load(), updates);
}
/** §8.5: a conflict between two open bodies starts its clock at the next walk. Skipping that walk would
 * move the clock's start, so such an admission makes the next activation walk, unrelated as it is. */
BOOST_AUTO_TEST_CASE(an_open_conflict_makes_the_next_activation_walk) {
    auto node = timed_node(5, 2000000);
    const OutPointKey shared{make_id(50, 3), 0};
    const auto parent = tx(40), anchor = tx(41), left = spender(1, shared), right = spender(2, shared);
    const auto child = spending(3, std::vector<OutPointKey>{OutPointKey{parent->txid(), 0}});
    node.apply(tip_event({{anchor, 1}, {parent, 2}, {child, 3}}), 0);
    Time now = 0;
    node.apply(EpochCutRequest{}, now);
    // The cut made it active, and a frame activates only an open body, so it leaves and comes back.
    node.apply(removal(child, 3, 2), now);
    node.apply(TxAdmitted{{child, 4}, 3}, now);
    quiet_round(node, now);
    BOOST_REQUIRE(!node.stats().idle);
    node.apply(TxAdmitted{{left, 5}, 4}, now);
    node.apply(TxAdmitted{{right, 6}, 5}, now);
    auto ids = node.stats().advertised_ids;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), id_of(child)), id_of(child));
    const auto updates = detail::alone_updates.load();
    const auto walks = detail::conflict_refreshes.load();
    node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 1)}, ++now);
    BOOST_CHECK(body_of(node.stats(), child).body_class == BodyClass::active);
    BOOST_CHECK_EQUAL(detail::alone_updates.load(), updates);
    BOOST_CHECK_GT(detail::conflict_refreshes.load(), walks);
}
/** §8.5: O ∪ W stays dependency-closed. A parent fetched and admitted after its child entered W is
 * stored OUT and not kept, so the child leaves W in that same call, not at the next walk. */
BOOST_AUTO_TEST_CASE(a_parent_admitted_after_its_active_child_blocks_it_at_once) {
    auto node = connected_node(8);
    const auto parent = tx(40), anchor = tx(41);
    const auto child = spending(3, std::vector<OutPointKey>{OutPointKey{parent->txid(), 0}});
    node.apply(tip_event({{anchor, 1}, {child, 2}}), 0);
    Time now = 1000000;
    node.apply(EpochCutRequest{}, now);
    auto stats = node.stats();
    BOOST_REQUIRE(body_of(stats, child).body_class == BodyClass::active);
    BOOST_REQUIRE(body_of(stats, child).effective_in);
    auto ids = stats.advertised_ids;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), id_of(parent)), id_of(parent));
    FetchId fetch{};
    bool fetched = false;
    for (const auto &action : node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 1)}, ++now)) {
        if (const auto *f = std::get_if<FetchBody>(&action)) {
            fetch = f->fetch_id;
            fetched = true;
        }
    }
    BOOST_REQUIRE(fetched);
    BodyOutcome outcome;
    outcome.fetch_id = fetch;
    outcome.status = BodyStatus::held;
    outcome.binding = BodyBinding::matched;
    outcome.body_tx_hash = parent->tx_hash();
    node.apply(outcome, ++now);
    const auto root = node.stats().working_root;
    node.apply(TxAdmitted{{parent, 5}, 5}, now);
    BOOST_REQUIRE(node.last_error() == ApiError::ok);
    stats = node.stats();
    BOOST_CHECK(body_of(stats, parent).body_class == BodyClass::active);
    BOOST_CHECK(!body_of(stats, parent).effective_in);
    BOOST_CHECK(body_of(stats, child).blocked_by_dependency);
    BOOST_CHECK(!body_of(stats, child).effective_in);
    BOOST_CHECK(stats.working_root != root);
}
/** §§7.1 row 2, 7.5: a twin joined to a FINAL-in Pending item isn't one of the record's exits. When the
 * record's retry then fails, it waits again, keeping its expected hash and so its veto. */
BOOST_AUTO_TEST_CASE(a_joined_twin_keeps_a_final_in_record_waiting_and_its_veto) {
    const auto stranger = colliding(1, COLLIDING_A), twin = colliding(2, COLLIDING_B);
    BOOST_REQUIRE_EQUAL(id_of(stranger), id_of(twin));
    auto node = connected_node(8);
    const auto common = tx(1);
    node.apply(tip_event({{common, 1}}), 0);
    const auto id = id_of(stranger);
    auto both = std::vector<ShortId>{id_of(common), id};
    std::sort(both.begin(), both.end());
    Time now = 0;
    std::optional<FetchBody> fetch;
    const auto take_fetch = [&](const Actions &actions) {
        for (const auto &action : actions) if (const auto *f = std::get_if<FetchBody>(&action)) fetch = *f;
    };
    const auto final_in = [&] {
        const auto stats = node.stats();
        const auto found = std::find_if(stats.items.begin(), stats.items.end(), [&](const auto &item) { return item.item == id; });
        return found != stats.items.end() && found->finality == Finality::final_in;
    };
    for (int i = 0; i < 40 && !final_in(); ++i) take_fetch(diff_round(node, now, both));
    BOOST_REQUIRE(final_in());
    BOOST_REQUIRE(fetch.has_value());
    const auto refuse = [&] {
        BodyOutcome refused;
        refused.fetch_id = fetch->fetch_id;
        refused.status = BodyStatus::refused;
        refused.binding = BodyBinding::matched;
        refused.refusal = RefusalReason::policy;
        refused.body_tx_hash = stranger->tx_hash();
        node.apply(refused, ++now);
        BOOST_REQUIRE(node.last_error() == ApiError::ok);
        fetch.reset();
    };
    const auto state = [&] {
        const auto stats = node.stats();
        BOOST_REQUIRE_EQUAL(stats.records.size(), 1U);
        return stats.records.front().state;
    };
    const auto retry = [&] {
        for (int i = 0; i < 4 && !fetch; ++i) {
            node.apply(TimerFired{}, ++now);
            const auto stats = node.stats();
            if (stats.round.open) take_fetch(node.apply(TimerFired{}, now = std::max(now + 1, stats.round.deadline)));
        }
        BOOST_REQUIRE(fetch.has_value());
    };
    refuse();
    BOOST_REQUIRE(state() == RecordState::final_in_waiting);
    // A retry that finds nothing marks probation (§7.3), which takes the ID out of Ref, so row 2 can join.
    // The alternate it moves to refuses, and the record waits again with donors left.
    retry();
    BodyOutcome missing;
    missing.fetch_id = fetch->fetch_id;
    missing.status = BodyStatus::not_found;
    missing.binding = BodyBinding::unbound;
    fetch.reset();
    take_fetch(node.apply(missing, ++now));
    BOOST_REQUIRE(fetch.has_value());
    refuse();
    BOOST_REQUIRE(state() == RecordState::final_in_waiting);
    {
        const auto probation = node.stats().probation;
        BOOST_REQUIRE(std::find(probation.begin(), probation.end(), id) != probation.end());
    }
    // The twin has another hash, so it enters U, and a disclosure joins it to the live item.
    node.apply(TxAdmitted{{twin, 5}, 2}, ++now);
    BOOST_REQUIRE(body_of(node.stats(), twin).body_class == BodyClass::open);
    auto ids = node.stats().advertised_ids;
    if (!std::binary_search(ids.begin(), ids.end(), id)) ids.insert(std::lower_bound(ids.begin(), ids.end(), id), id);
    node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 9001)}, ++now);
    BOOST_REQUIRE(body_of(node.stats(), twin).body_class == BodyClass::active);
    BOOST_REQUIRE(state() == RecordState::final_in_waiting);
    // The next round end retries, and the retry is refused.
    retry();
    refuse();
    BOOST_CHECK(state() == RecordState::final_in_waiting);
    BOOST_CHECK(final_in());
    // The record is live and its item FINAL-in with no operation in flight, which is what §7.5's veto reads.
    // T27_row_2_joins_a_live_pending_item shows the freeze it holds back.
    const auto stats = node.stats();
    BOOST_CHECK(!stats.records.front().fetch_id.has_value());
    BOOST_CHECK(stats.records.front().expected_tx_hash == stranger->tx_hash());
    BOOST_CHECK(body_of(stats, twin).body_class == BodyClass::active);
}
namespace {
/** A frame from `peer` disclosing `body` beside every advertised ID, and the fetch of it, if any. */
std::optional<FetchBody> disclose_one(SnowstormNode &node, PeerId peer, const TxHandle &body, PollId poll_id, Time now) {
    auto ids = node.stats().advertised_ids;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), id_of(body)), id_of(body));
    for (const auto &action : node.apply(WireMessage{peer, disclosing_poll(node.stats(), ids, poll_id)}, now)) {
        if (const auto *fetch = std::get_if<FetchBody>(&action); fetch != nullptr && fetch->short_id == id_of(body)) return *fetch;
    }
    return std::nullopt;
}
} // namespace
/** §7.3: hold_budget in donor scope backs off that (donor, ID) only, so a second donor fetches the body at once and
 * the first doesn't until a space event. hold_limit still backs off the ID for every donor. */
BOOST_AUTO_TEST_CASE(hold_budget_backs_off_per_donor) {
    auto node = connected_node(8);
    const auto known = tx(1), body = tx(2), denied = tx(3);
    node.apply(tip_event({{known, 1}}), 0);
    Time now = 1;
    PollId poll = 0;
    const auto disclose = [&](PeerId peer, const TxHandle &t) { return disclose_one(node, peer, t, ++poll, ++now); };
    const auto first = disclose(2, body);
    BOOST_REQUIRE(first);
    node.apply(refused_outcome(*first, body, RefusalReason::hold_budget), ++now);
    BOOST_REQUIRE(node.last_error() == ApiError::ok);
    BOOST_CHECK(!disclose(2, body));
    const auto second = disclose(3, body);
    BOOST_REQUIRE(second);
    node.apply(refused_outcome(*second, body, RefusalReason::hold_budget), ++now);
    BOOST_CHECK(!disclose(3, body));
    BOOST_CHECK(!disclose(2, body));
    const auto third = disclose(4, denied);
    BOOST_REQUIRE(third);
    auto limit = refused_outcome(*third, denied, RefusalReason::hold_limit);
    limit.conflict_outpoints = {denied->spent_inputs().front()};
    node.apply(limit, ++now);
    BOOST_REQUIRE(node.last_error() == ApiError::ok);
    BOOST_CHECK(!disclose(5, denied));
    BOOST_CHECK(!disclose(4, denied));
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, 3U);
    BOOST_CHECK_EQUAL(stats.counters.hold_budget_refusals, 2U);
    for (const auto &peer : stats.peers) BOOST_CHECK_EQUAL(peer.refusal_marks_charged + peer.fault_marks_charged, 0U);
    node.apply(HoldSpaceAvailable{}, ++now);
    BOOST_CHECK(disclose(2, body));
    BOOST_CHECK(disclose(5, denied));
}
/** §§7.3, 12: a donor's (donor, ID) backoff is bounded by its mark quota. Past it, that donor backs off
 * every ID until the backoff clears, and other donors still fetch. The shared limit isn't reached. */
BOOST_AUTO_TEST_CASE(a_donor_s_budget_backoff_is_bounded) {
    auto config = base_config(5, 16);
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    node.apply(tip_event({{tx(1), 1}}), 0);
    Time now = 1;
    PollId poll = 0;
    const auto disclose = [&](PeerId peer, const TxHandle &t) { return disclose_one(node, peer, t, ++poll, ++now); };
    // §12 at M=16: max(16, (8*16+128)/64) = 16 entries for one donor.
    constexpr std::uint64_t SHARE = 16;
    for (std::uint64_t i = 0; i <= SHARE; ++i) {
        const auto t = tx(100 + i);
        const auto fetch = disclose(2, t);
        BOOST_REQUIRE(fetch);
        node.apply(refused_outcome(*fetch, t, RefusalReason::hold_budget), ++now);
        BOOST_REQUIRE(node.last_error() == ApiError::ok);
    }
    auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, SHARE);
    BOOST_CHECK_EQUAL(stats.counters.hold_budget_refusals, SHARE + 1);
    BOOST_CHECK(!stats.suspended_unadmitted);
    BOOST_CHECK(!disclose(2, tx(200)));
    BOOST_CHECK(disclose(3, tx(200)));
    BOOST_CHECK(disclose(3, tx(100)));
    node.apply(HoldSpaceAvailable{}, ++now);
    BOOST_CHECK(disclose(2, tx(201)));
    BOOST_CHECK(disclose(2, tx(101)));
}
/** §11.6: a disconnected donor's (donor, ID) backoff goes with it, and a tip reset clears all of it. */
BOOST_AUTO_TEST_CASE(budget_backoff_leaves_with_its_donor_and_the_tip) {
    auto node = connected_node(8);
    node.apply(tip_event({{tx(1), 1}}), 0);
    Time now = 1;
    PollId poll = 0;
    const auto disclose = [&](PeerId peer, const TxHandle &t) { return disclose_one(node, peer, t, ++poll, ++now); };
    const auto body = tx(2);
    for (const PeerId peer : {PeerId{2}, PeerId{3}}) {
        const auto fetch = disclose(peer, body);
        BOOST_REQUIRE(fetch);
        node.apply(refused_outcome(*fetch, body, RefusalReason::hold_budget), ++now);
    }
    const auto stored = [&] {
        for (const auto &a : node.stats().allocations) if (a.resource == "local_rejected") return a.live_records;
        return std::uint64_t{0};
    };
    BOOST_CHECK_EQUAL(stored(), 2U);
    node.apply(PeerDisconnected{2}, ++now);
    BOOST_CHECK_EQUAL(stored(), 1U);
    BOOST_CHECK(!disclose(3, body));
    node.apply(tip_event({{tx(1), 1}}, 2), ++now);
    BOOST_CHECK_EQUAL(stored(), 0U);
    BOOST_CHECK(disclose(3, body));
}
/** §7.3: hold_budget in node scope backs off the ID for every donor, so donors can't each refetch at
 * once and drain a node-wide limit. A space event clears it. */
BOOST_AUTO_TEST_CASE(hold_budget_in_node_scope_backs_off_every_donor) {
    auto node = connected_node(8);
    const auto body = tx(2);
    node.apply(tip_event({{tx(1), 1}}), 0);
    Time now = 1;
    PollId poll = 0;
    const auto disclose = [&](PeerId peer, const TxHandle &t) { return disclose_one(node, peer, t, ++poll, ++now); };
    const auto first = disclose(2, body);
    BOOST_REQUIRE(first);
    auto refused = refused_outcome(*first, body, RefusalReason::hold_budget);
    refused.hold_scope = HoldScope::node;
    node.apply(refused, ++now);
    BOOST_REQUIRE(node.last_error() == ApiError::ok);
    for (const PeerId peer : {PeerId{2}, PeerId{3}, PeerId{4}, PeerId{8}}) BOOST_CHECK(!disclose(peer, body));
    const auto stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.hold_backoffs, 1U);
    BOOST_CHECK_EQUAL(stats.counters.hold_budget_refusals, 1U);
    for (const auto &peer : stats.peers) BOOST_CHECK_EQUAL(peer.refusal_marks_charged + peer.fault_marks_charged, 0U);
    node.apply(HoldSpaceAvailable{}, ++now);
    BOOST_CHECK(disclose(3, body));
}
/** §7.3: hold_scope is required with hold_budget and illegal on any other outcome, checked before
 * anything changes, as conflict_outpoints is. */
BOOST_AUTO_TEST_CASE(hold_scope_is_required_with_hold_budget_and_illegal_otherwise) {
    struct Row {
        const char *name;
        BodyStatus status;
        RefusalReason reason;
        std::optional<HoldScope> scope;
    };
    const std::vector<Row> rows{
        {"hold_budget without a scope", BodyStatus::refused, RefusalReason::hold_budget, std::nullopt},
        {"policy with a scope", BodyStatus::refused, RefusalReason::policy, HoldScope::donor},
        {"hold_limit with a scope", BodyStatus::refused, RefusalReason::hold_limit, HoldScope::node},
        {"frozen_conflict with a scope", BodyStatus::refused, RefusalReason::frozen_conflict, HoldScope::donor},
        {"held with a scope", BodyStatus::held, RefusalReason::resource, HoldScope::donor},
        {"invalid with a scope", BodyStatus::invalid, RefusalReason::resource, HoldScope::node},
    };
    for (const auto &row : rows) {
        BOOST_TEST_CONTEXT(row.name) {
            auto node = connected_node(8);
            const auto body = tx(2);
            node.apply(tip_event({{tx(1), 1}}), 0);
            const auto fetch = disclose_one(node, 2, body, 1, 2);
            BOOST_REQUIRE(fetch);
            auto outcome = refused_outcome(*fetch, body, row.reason);
            outcome.status = row.status;
            outcome.hold_scope = row.scope;
            if (row.reason == RefusalReason::hold_limit) outcome.conflict_outpoints = {body->spent_inputs().front()};
            const auto before = node.stats();
            node.apply(outcome, 3);
            BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
            const auto after = node.stats();
            BOOST_CHECK_EQUAL(after.records.size(), before.records.size());
            BOOST_CHECK_EQUAL(after.counters.hold_backoffs, 0U);
            BOOST_CHECK_EQUAL(after.counters.hold_budget_refusals, 0U);
            // The token is still live, so a legal outcome is then accepted.
            auto legal = refused_outcome(*fetch, body, RefusalReason::hold_budget);
            node.apply(legal, 4);
            BOOST_CHECK(node.last_error() == ApiError::ok);
            BOOST_CHECK_EQUAL(node.stats().counters.hold_budget_refusals, 1U);
        }
    }
}
/** §5.4 (v5.28): `min_cut_interval` delays every automatic idle cut. A parent fetched after its child
 * leaves both active and out of W. When the anchor goes, the due cut waits for the interval, and when it
 * runs it keeps both active rather than returning them. A first selection waits for it too. */
BOOST_AUTO_TEST_CASE(min_cut_interval_delays_every_idle_cut) {
    constexpr Time INTERVAL = 1000000000;
    auto config = base_config(5);
    config.min_cut_interval = INTERVAL;
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    const auto parent = tx(40), anchor = tx(41);
    const auto child = spending(3, std::vector<OutPointKey>{OutPointKey{parent->txid(), 0}});
    node.apply(tip_event({{anchor, 1}, {child, 2}}), 0);
    Time now = 1000000;
    node.apply(EpochCutRequest{}, now);
    const auto requested_at = now;
    auto ids = node.stats().advertised_ids;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), id_of(parent)), id_of(parent));
    FetchId fetch{};
    bool fetched = false;
    for (const auto &action : node.apply(WireMessage{1, disclosing_poll(node.stats(), ids, 1)}, ++now)) {
        if (const auto *f = std::get_if<FetchBody>(&action)) {
            fetch = f->fetch_id;
            fetched = true;
        }
    }
    BOOST_REQUIRE(fetched);
    BodyOutcome outcome;
    outcome.fetch_id = fetch;
    outcome.status = BodyStatus::held;
    outcome.binding = BodyBinding::matched;
    outcome.body_tx_hash = parent->tx_hash();
    node.apply(outcome, ++now);
    node.apply(TxAdmitted{{parent, 5}, 5}, now);
    node.apply(removal(anchor, 1, 6), ++now);
    auto stats = node.stats();
    BOOST_REQUIRE(stats.idle);
    BOOST_REQUIRE(body_of(stats, parent).body_class == BodyClass::active);
    const auto cuts = stats.counters.cuts_performed;
    node.apply(TimerFired{}, ++now);
    BOOST_CHECK_EQUAL(node.stats().counters.cuts_performed, cuts);
    now = requested_at + INTERVAL;
    node.apply(TimerFired{}, now);
    stats = node.stats();
    BOOST_CHECK_EQUAL(stats.counters.cuts_performed, cuts + 1);
    BOOST_CHECK(body_of(stats, parent).body_class == BodyClass::active);
    BOOST_CHECK(body_of(stats, child).body_class == BodyClass::active);
    // Once both go, the next body waits for the interval from this cut.
    const auto cut_at = now;
    node.apply(removal(child, 2, 7), ++now);
    node.apply(removal(parent, 5, 8), ++now);
    const auto next = tx(42);
    node.apply(TxAdmitted{{next, 6}, 9}, ++now);
    BOOST_REQUIRE(node.stats().idle);
    node.apply(TimerFired{}, ++now);
    BOOST_CHECK(body_of(node.stats(), next).body_class == BodyClass::open);
    node.apply(TimerFired{}, cut_at + INTERVAL);
    BOOST_CHECK(body_of(node.stats(), next).body_class == BodyClass::active);
}
/** A cone disclosed one ID per frame, or fetched parents first, walks a few times however large it is.
 * Fetched children first, it walks at most once per admission. */
BOOST_AUTO_TEST_CASE(a_cone_activates_without_walking) {
    constexpr std::uint64_t BODIES = 400;
    std::vector<TxHandle> cone;
    for (std::uint64_t i = 0; i < BODIES; ++i) {
        const OutPointKey input = i == 0 ? OutPointKey{make_id(70000, 3), 0} : OutPointKey{cone[static_cast<std::size_t>((i - 1) / 2)]->txid(), static_cast<std::uint32_t>(i)};
        cone.push_back(spending(10 + i, std::vector<OutPointKey>{input}));
    }
    const auto busy_node = [] {
        auto config = base_config(5, 4096);
        config.responder_budget = {std::uint64_t{1} << 40, std::uint64_t{1} << 40, 1, std::uint64_t{1} << 40, std::uint64_t{1} << 40};
        SnowstormNode node(config);
        for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
        node.apply(tip_event({{tx(1), 1}}), 0);
        node.apply(TimerFired{}, 1000000);
        BOOST_REQUIRE(!node.stats().idle);
        return node;
    };
    {
        // Open bodies, then one frame per ID.
        auto node = busy_node();
        Time now = 1000001;
        JournalSeq seq = 1;
        for (std::uint64_t i = 0; i < BODIES; ++i) node.apply(TxAdmitted{{cone[static_cast<std::size_t>(i)], i + 2}, ++seq}, now);
        const auto before = detail::conflict_refreshes.load();
        for (std::uint64_t i = 0; i < BODIES; ++i) {
            const std::vector<ShortId> one{id_of(cone[static_cast<std::size_t>(i)])};
            // Every advertised ID has to cancel, so the poll holds them too.
            auto ids = node.stats().advertised_ids;
            ids.insert(std::lower_bound(ids.begin(), ids.end(), one[0]), one[0]);
            node.apply(WireMessage{static_cast<PeerId>(1 + i % 8), disclosing_poll(node.stats(), ids, i + 1)}, ++now);
        }
        BOOST_CHECK_LE(detail::conflict_refreshes.load() - before, 8U);
        BOOST_CHECK_EQUAL(node.stats().advertised_ids.size(), BODIES + 1);
    }
    for (const bool parents_first : {true, false}) {
        // Disclosed, then fetched.
        auto node = busy_node();
        Time now = 1000001;
        JournalSeq seq = 1;
        std::vector<ShortId> ids;
        for (const auto &body : cone) ids.push_back(id_of(body));
        std::sort(ids.begin(), ids.end());
        std::map<ShortId, FetchId> fetches;
        // Over a donor's quota, so a few frames from different peers.
        for (PeerId peer = 1; peer <= 8; ++peer) {
            for (const auto &action : node.apply(WireMessage{peer, disclosing_poll(node.stats(), ids, peer)}, ++now)) {
                if (const auto *fetch = std::get_if<FetchBody>(&action)) fetches[fetch->short_id] = fetch->fetch_id;
            }
        }
        BOOST_REQUIRE_GT(fetches.size(), BODIES / 8);
        auto order = cone;
        if (!parents_first) std::reverse(order.begin(), order.end());
        const auto before = detail::conflict_refreshes.load();
        std::uint64_t admitted = 0;
        for (const auto &body : order) {
            const auto found = fetches.find(id_of(body));
            if (found == fetches.end()) continue;
            BodyOutcome outcome;
            outcome.fetch_id = found->second;
            outcome.status = BodyStatus::held;
            outcome.binding = BodyBinding::matched;
            outcome.body_tx_hash = body->tx_hash();
            node.apply(outcome, ++now);
            node.apply(TxAdmitted{{body, ++admitted + 1}, ++seq}, now);
        }
        const auto walks = detail::conflict_refreshes.load() - before;
        BOOST_CHECK_GT(admitted, BODIES / 8);
        // Children first, each parent stored OUT takes its active child out of W, so it walks (§8.5).
        if (parents_first) BOOST_CHECK_LE(walks, 8U);
        else BOOST_CHECK_LE(walks, admitted + 8U);
    }
}
/** One frame walks the conflict sets a bounded number of times, whatever it discloses, idle or not, across
 * a cone or conflict pairs. Each walk is O(bodies), so one per ID was quadratic. */
BOOST_AUTO_TEST_CASE(a_frame_walks_the_conflict_sets_once) {
    for (const std::uint64_t bodies : {500U, 2000U}) {
        for (const auto &[busy, pairs] : {std::pair{false, false}, std::pair{true, false}, std::pair{true, true}}) {
            auto cone = disclosed_cone(bodies, busy, pairs);
            const auto before = detail::conflict_refreshes.load();
            const auto actions = cone.node.apply(WireMessage{1, cone.poll}, cone.now + 1);
            const auto walks = detail::conflict_refreshes.load() - before;
            BOOST_CHECK_LE(walks, 2U);
            BOOST_REQUIRE_EQUAL(actions.size() != 0, true);
            // It did discover: an idle node counted each ID, and a busy one activated them.
            const auto stats = cone.node.stats();
            if (busy) BOOST_CHECK_EQUAL(stats.advertised_ids.size(), bodies + 1);
            else BOOST_CHECK_EQUAL(stats.counters.idle_disclosures, bodies);
        }
    }
}
namespace {
/** The schedule step as first written, with exact integer arithmetic throughout. */
Error schedule_next_exact(SymbolIndex current, std::uint32_t draw, SymbolIndex max_index, SymbolIndex &next) {
    using Wide = unsigned __int128;
    constexpr auto scale = std::uint64_t{1} << 32;
    constexpr auto bound = std::uint64_t{1} << 40;
    const auto reaches = [](SymbolIndex index, std::uint64_t remaining, Wide target) {
        return Wide{remaining} * (Wide{index} + 1) * (Wide{index} + 2) >= target;
    };
    const auto root_of = [](Wide value) {
        const auto high = static_cast<std::uint64_t>(value >> 64);
        const auto bits = high ? 64 + std::bit_width(high) : std::bit_width(static_cast<std::uint64_t>(value));
        Wide root = Wide{1} << ((bits + 1) / 2);
        while (true) {
            const auto better = (root + value / root) / 2;
            if (better >= root) return root;
            root = better;
        }
    };
    if (current >= bound || max_index >= bound) return Error::invalid_range;
    if (current >= max_index) return Error::exhausted;
    const auto remaining = scale - draw;
    const Wide target = Wide{scale} * (Wide{current} + 1) * (Wide{current} + 2);
    if (!reaches(max_index, remaining, target)) return Error::exhausted;
    auto candidate = current + 1;
    if (!reaches(candidate, remaining, target)) {
        const auto threshold = (target + remaining - 1) / remaining;
        const auto root = root_of(4 * threshold + 1);
        candidate = std::max(candidate, static_cast<SymbolIndex>((root - 3) / 2));
        if (!reaches(candidate, remaining, target)) ++candidate;
        if (candidate > current + 1 && reaches(candidate - 1, remaining, target)) --candidate;
    }
    next = candidate;
    return Error::ok;
}
} // namespace
/** The search from a floating estimate gives the exact step, across the whole range of each input. */
BOOST_AUTO_TEST_CASE(schedule_step_matches_exact_arithmetic) {
    std::mt19937_64 random(99);
    constexpr auto bound = std::uint64_t{1} << 40;
    const auto index_like = [&]() -> SymbolIndex {
        switch (random() % 6) {
        case 0: return random() % 16;
        case 1: return random() % 74892;
        case 2: return 74892 + random() % 1024 - 512;
        case 3: return random() % bound;
        case 4: return bound - 1 - random() % 1024;
        default: return (std::uint64_t{1} << (random() % 40)) + random() % 8 - 4;
        }
    };
    const auto draw_like = [&]() -> std::uint32_t {
        switch (random() % 5) {
        case 0: return static_cast<std::uint32_t>(random() % 16);
        case 1: return UINT32_MAX - static_cast<std::uint32_t>(random() % 16);
        case 2: return static_cast<std::uint32_t>((std::uint64_t{1} << 32) - (std::uint64_t{1} << (random() % 32)));
        default: return static_cast<std::uint32_t>(random());
        }
    };
    std::uint64_t ok = 0;
    for (int trial = 0; trial < 3000000; ++trial) {
        const auto current = index_like();
        const auto draw = draw_like();
        const SymbolIndex max_index = random() % 2 == 0 ? bound - 1 : index_like();
        SymbolIndex fast = 0, exact = 0;
        const auto fast_error = schedule_next(current, draw, max_index, fast);
        const auto exact_error = schedule_next_exact(current, draw, max_index, exact);
        BOOST_REQUIRE(fast_error == exact_error);
        if (fast_error != Error::ok) continue;
        ++ok;
        if (fast != exact) BOOST_REQUIRE_EQUAL(fast, exact);
    }
    BOOST_CHECK_GT(ok, 1000000U);
}
namespace {
/** Random events on one node, with every reply shape that reaches the reference: a digest of all it
 * sends and asks for, and of where it ends. */
std::string reference_workload(std::uint64_t seed) {
    std::mt19937_64 random(seed);
    auto config = base_config(5, 1024);
    SnowstormNode node(config);
    std::string digest;
    std::uint64_t hash = 14695981039346656037ULL;
    const auto mix = [&](std::uint64_t value) { hash = (hash ^ value) * 1099511628211ULL; };
    std::map<ShortId, TxHandle> pool;
    std::map<FetchId, ShortId> fetches;
    std::vector<std::pair<TxHandle, Incarnation>> tracked;
    std::uint64_t next_name = 1;
    Incarnation next_incarnation = 1;
    JournalSeq seq = 1;
    Time now = 1;
    const auto fresh = [&] {
        auto body = tx(next_name++);
        pool[id_of(body)] = body;
        return body;
    };
    const auto note = [&](const Actions &actions) {
        for (const auto &action : actions) {
            mix(action.index());
            if (const auto *send = std::get_if<Send>(&action)) {
                mix(send->peer);
                for (const auto byte : send->bytes) mix(byte);
            } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                mix(fetch->short_id);
                fetches[fetch->fetch_id] = fetch->short_id;
            }
        }
    };
    const auto admit = [&](const TxHandle &body) {
        const auto incarnation = next_incarnation++;
        note(node.apply(TxAdmitted{{body, incarnation}, ++seq}, now));
        tracked.emplace_back(body, incarnation);
    };
    const auto new_tip = [&] {
        std::vector<AdmittedEntry> entries;
        tracked.clear();
        const auto count = random() % 3 == 0 ? 0 : random() % 40;
        for (std::uint64_t i = 0; i < count; ++i) {
            auto body = fresh();
            entries.push_back({body, next_incarnation});
            tracked.emplace_back(body, next_incarnation++);
        }
        fetches.clear();
        note(node.apply(tip_event(std::move(entries), ++seq), now));
    };
    for (PeerId peer = 1; peer <= 8; ++peer) note(node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0));
    new_tip();
    for (int step = 0; step < 200; ++step) {
        now += 1 + static_cast<Time>(random() % 300000);
        switch (random() % 8) {
        case 0: admit(fresh()); break;
        case 1:
            if (!tracked.empty()) {
                const auto at = random() % tracked.size();
                const auto [body, incarnation] = tracked[at];
                note(node.apply(removal(body, incarnation, ++seq), now));
                tracked.erase(tracked.begin() + static_cast<std::ptrdiff_t>(at));
            }
            break;
        case 2:
            if (!fetches.empty()) {
                // A fetch ends in a failure, or the body arrives.
                auto it = fetches.begin();
                std::advance(it, static_cast<std::ptrdiff_t>(random() % fetches.size()));
                BodyOutcome outcome;
                outcome.fetch_id = it->first;
                const auto body = pool.at(it->second);
                if (random() % 2 == 0) {
                    outcome.status = BodyStatus::not_found;
                    outcome.binding = BodyBinding::unbound;
                    note(node.apply(outcome, now));
                } else {
                    outcome.status = BodyStatus::held;
                    outcome.binding = BodyBinding::matched;
                    outcome.body_tx_hash = body->tx_hash();
                    note(node.apply(outcome, now));
                    admit(body);
                }
                fetches.erase(it);
            }
            break;
        case 3: note(node.apply(EpochCutRequest{}, now)); break;
        case 4:
            if (random() % 2 == 0) new_tip();
            break;
        default: {
            now += 20000000;
            const auto opened = node.apply(TimerFired{}, now);
            note(opened);
            const auto advertised = node.stats().advertised_ids;
            std::vector<ShortId> strangers;
            for (int i = 0; i < 6; ++i) strangers.push_back(id_of(fresh()));
            std::vector<ShortId> reference = node.stats().reference;
            for (const auto &action : opened) {
                const auto *send = std::get_if<Send>(&action);
                if (send == nullptr) continue;
                const auto poll = std::get<Poll>(*parse(send->bytes).message);
                switch (random() % 4) {
                case 0: note(node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now)); break;
                case 1: {
                    auto asserted = advertised;
                    asserted.insert(asserted.end(), strangers.begin(), strangers.begin() + static_cast<std::ptrdiff_t>(random() % 3));
                    std::sort(asserted.begin(), asserted.end());
                    asserted.erase(std::unique(asserted.begin(), asserted.end()), asserted.end());
                    if (!asserted.empty() && random() % 3 == 0) asserted.erase(asserted.begin());
                    note(node.apply(WireMessage{send->peer, frame(diff_for(poll, advertised, asserted))}, now));
                    break;
                }
                default: {
                    // Fallback cells, of a length that moves about, that may or may not fully decode.
                    const std::size_t length = 1 + random() % 64;
                    Reply reply;
                    reply.header = poll.header;
                    reply.root_vote.fill(0x77);
                    reply.cells.resize(length);
                    std::vector<ShortId> members = reference;
                    for (std::size_t i = 0; i < random() % strangers.size(); ++i) members.push_back(strangers[i]);
                    std::sort(members.begin(), members.end());
                    members.erase(std::unique(members.begin(), members.end()), members.end());
                    if (!members.empty() && random() % 3 == 0) members.erase(members.begin() + static_cast<std::ptrdiff_t>(random() % members.size()));
                    for (const auto id : members) {
                        ScheduleIterator it(id, length - 1);
                        while (const auto index = it.next()) (void)cell_add(reply.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
                    }
                    reply.set_size = members.size();
                    note(node.apply(WireMessage{send->peer, frame(reply)}, now));
                    break;
                }
                }
            }
            break;
        }
        }
    }
    const auto stats = node.stats();
    mix(stats.epoch);
    for (const auto id : stats.reference) mix(id);
    for (const auto id : stats.advertised_ids) mix(id);
    for (const auto byte : stats.working_root) mix(byte);
    mix(stats.counters.peel_contradictions);
    mix(stats.counters.reconstruction_mismatches);
    mix(stats.counters.rescues_deferred);
    mix(stats.counters.cuts_performed);
    for (const auto &item : stats.items) { mix(item.count_in); mix(item.count_out); mix(item.run_length); mix(item.run_score); }
    digest = std::to_string(hash) + ":" + std::to_string(stats.reference.size());
    return digest;
}
} // namespace
/** The cached Encode(Ref) changes nothing: the same events give the same bytes, votes and state with
 * the cache and with a fresh encoding at every use, and it equals that encoding at every use. */
BOOST_AUTO_TEST_CASE(cached_reference_matches_a_full_encoding) {
    std::set<std::string> seen;
    for (std::uint64_t seed = 1; seed <= 12; ++seed) {
        detail::reference_cache_disabled = false;
        detail::reference_cache_check = false;
        const auto cached = reference_workload(seed);
        detail::reference_cache_disabled = true;
        const auto full = reference_workload(seed);
        detail::reference_cache_disabled = false;
        BOOST_CHECK_EQUAL(cached, full);
        seen.insert(cached);
        detail::reference_cache_check = true;
        const auto mismatches = detail::reference_mismatches.load();
        const auto cell_checks = detail::reference_cell_checks.load();
        const auto checks = detail::reference_checks.load();
        BOOST_CHECK_EQUAL(reference_workload(seed), cached);
        BOOST_CHECK_EQUAL(detail::reference_mismatches.load(), mismatches);
        BOOST_CHECK_GT(detail::reference_checks.load(), checks);
        BOOST_CHECK_GT(detail::reference_cell_checks.load(), cell_checks + 50);
        detail::reference_cache_check = false;
    }
    BOOST_CHECK_GT(seen.size(), 8U);
}
/** A residual-only append changes nothing a run does, on dense and on sparse indices. */
BOOST_AUTO_TEST_CASE(residual_only_append_matches_a_full_append) {
    std::mt19937_64 random(41);
    for (int trial = 0; trial < 200; ++trial) {
        std::set<ShortId> reference;
        while (reference.size() < 50 + random() % 200) reference.insert(random() | 1);
        const bool dense = trial % 2 == 0;
        std::vector<SymbolIndex> indices;
        const auto length = 16 + random() % 400;
        for (SymbolIndex i = 0; indices.size() < length; ++i) {
            if (dense || random() % 3 != 0) indices.push_back(i);
        }
        std::vector<IndexedCell> residual(indices.size());
        for (std::size_t i = 0; i < indices.size(); ++i) residual[i].index = indices[i];
        const auto place = [&](ShortId id, Sign sign) {
            const auto powers = item_powers(id);
            ScheduleIterator it(id, indices.back());
            while (const auto index = it.next()) {
                const auto at = std::lower_bound(indices.begin(), indices.end(), *index);
                if (at != indices.end() && *at == *index) (void)cell_add(residual[static_cast<std::size_t>(at - indices.begin())].cell, powers, sign);
            }
        };
        const auto differences = random() % 300;
        for (std::uint64_t i = 0; i < differences; ++i) place(random() | 1, Sign::positive);
        for (const auto id : reference) if (random() % 16 == 0) place(id, Sign::negative);
        const std::vector<ShortId> sorted(reference.begin(), reference.end());
        const PeelerCapacity capacity{sorted.size() + 600, indices.back() + 1, 600, indices.back() + 1};
        snowstorm::detail::PeelerEngine full(capacity, capacity), fast(capacity, capacity);
        BOOST_REQUIRE(full.reset(sorted) == Error::ok);
        BOOST_REQUIRE(fast.reset(sorted) == Error::ok);
        BOOST_REQUIRE(full.append(residual) == Error::ok);
        BOOST_REQUIRE(fast.append_residual(residual) == Error::ok);
        std::vector<SignedItem> full_out(600), fast_out(600);
        std::vector<DecodeAudit> full_audit(600), fast_audit(600);
        const auto a = full.run(full_out, full_audit, {});
        const auto b = fast.run(fast_out, fast_audit, {});
        BOOST_CHECK(a.error == b.error);
        BOOST_CHECK_EQUAL(a.item_count, b.item_count);
        BOOST_CHECK_EQUAL(a.audit_count, b.audit_count);
        BOOST_CHECK_EQUAL(a.stuck, b.stuck);
        BOOST_CHECK_EQUAL(a.done, b.done);
        BOOST_CHECK_EQUAL(a.decode_steps, b.decode_steps);
        for (std::size_t i = 0; i < a.item_count; ++i) {
            BOOST_CHECK_EQUAL(full_out[i].item, fast_out[i].item);
            BOOST_CHECK(full_out[i].sign == fast_out[i].sign);
        }
        std::vector<ResidualObservation> observed(indices.size());
        std::size_t written{};
        BOOST_CHECK(full.observations(observed, written) == Error::ok);
        BOOST_CHECK(fast.observations(observed, written) == Error::invalid_argument);
    }
}
/** §12: first-peel cost on the owner thread, which the contract leaves to be measured. Not run by
 * default. In each of ROUNDS rounds the first HOSTILE slots send a reply of one shape, and the rest abstain. Run in
 * an optimised build with, for example:
 *   PEEL_M=65536 PEEL_BODIES=30000 PEEL_K=37 PEEL_HOSTILE=7 PEEL_CELLS=74892 PEEL_SHAPE=pairs \
 *     snowstorm-impl-tests --run_test=snowstorm_impl_node/measure_first_peel_cost --log_level=message
 * Shapes: decode (STRANGERS new IDs), fresh (the same, different for each slot), zero (the reference
 * itself), pairs (every residual cell counts 2 and is random, so each is tried as a pair and none
 * decodes), singles (the same at count 1), stuck (the same at count 3, which nothing tries). */
BOOST_AUTO_TEST_CASE(measure_first_peel_cost, *boost::unit_test::disabled()) {
    const auto env = [](const char *name, std::uint64_t fallback) {
        const char *value = std::getenv(name);
        return value != nullptr ? std::strtoull(value, nullptr, 10) : fallback;
    };
    const auto m = env("PEEL_M", 65536), bodies = env("PEEL_BODIES", 30000), strangers = env("PEEL_STRANGERS", 40000);
    const auto cells_count = env("PEEL_CELLS", 74892), k = env("PEEL_K", 8);
    const auto hostile = env("PEEL_HOSTILE", k);
    const std::string shape = std::getenv("PEEL_SHAPE") != nullptr ? std::getenv("PEEL_SHAPE") : "decode";
    auto config = base_config(5, m);
    config.sample_size = static_cast<std::uint32_t>(k);
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= k; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    std::vector<AdmittedEntry> entries;
    entries.reserve(bodies);
    for (std::uint64_t name = 1; name <= bodies; ++name) entries.push_back({tx(name), name});
    node.apply(tip_event(std::move(entries)), 0);
    Time now = 0;
    auto round = open_round(node, now);
    std::vector<Cell> cells(cells_count);
    const auto place = [&](ShortId id) {
        ScheduleIterator it(id, cells_count - 1);
        while (const auto index = it.next()) (void)cell_add(cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    };
    for (const auto id : round.advertised) place(id);
    std::uint64_t set_size = bodies;
    const auto base_cells = cells;
    if (shape == "fresh") {
        set_size += strangers;
    } else if (shape == "decode") {
        for (std::uint64_t name = bodies + 1; name <= bodies + strangers; ++name) place(id_of(tx(name)));
        set_size += strangers;
    } else if (shape != "zero") {
        const std::int32_t count = shape == "pairs" ? 2 : shape == "singles" ? 1 : 3;
        std::mt19937_64 random(7);
        for (auto &cell : cells) {
            cell.count += count;
            cell.s1 ^= random(); cell.s3 ^= random(); cell.s5 ^= random();
        }
        set_size += static_cast<std::uint64_t>(count);
    }
    const auto rounds = env("PEEL_ROUNDS", 2);
    for (std::uint64_t index = 0; index < rounds; ++index) {
        double hostile_us = 0, other_us = 0;
        std::uint64_t bytes_sent = 0, attempted = 0;
        for (std::size_t slot = 0; slot < round.polls.size(); ++slot) {
            Bytes bytes;
            if (slot < hostile) {
                if (shape == "fresh") {
                    // Each slot of each round claims its own IDs, so none is in Ref for the next.
                    cells = base_cells;
                    const auto first = bodies + 1 + (index * hostile + slot) * strangers;
                    for (std::uint64_t name = first; name < first + strangers; ++name) place(id_of(tx(name)));
                }
                Reply reply;
                reply.header = round.polls[slot].second.header;
                reply.root_vote.fill(0x77);
                reply.set_size = set_size;
                reply.cells = cells;
                bytes = frame(reply);
            } else {
                bytes = frame(ReplyAbstain{round.polls[slot].second.header, AbstainReason::resource_limited});
            }
            const auto start = std::chrono::steady_clock::now();
            const auto actions = node.apply(WireMessage{round.polls[slot].first, bytes}, now);
            const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count();
            if (slot < hostile) {
                hostile_us += static_cast<double>(elapsed);
                bytes_sent += bytes.size();
                ++attempted;
                BOOST_TEST_MESSAGE("round " << index << " slot " << slot << ": " << elapsed << " us, " << bytes.size() << " bytes, " << actions.size() << " actions");
            } else {
                other_us += static_cast<double>(elapsed);
            }
        }
        const auto stats = node.stats();
        BOOST_TEST_MESSAGE("round " << index << " hostile_us=" << hostile_us << " other_us=" << other_us << " slots=" << attempted
            << " bytes=" << bytes_sent << " contradictions=" << stats.counters.peel_contradictions << " reference=" << stats.reference.size());
        if (index + 1 < rounds) round = open_round(node, now);
    }
}
BOOST_AUTO_TEST_CASE(the_sizing_quantile_is_one_the_calibration_measured) {
    // §6.8: q picks a column of the calibration; there's no interpolation between them.
    auto config = base_config(1);
    BOOST_CHECK_EQUAL(config.sizing.fallback_floor_cells, 128u);
    BOOST_CHECK_EQUAL(config.sizing.fallback_quantile.num, 9u);
    BOOST_CHECK_EQUAL(config.sizing.fallback_quantile.den, 10u);
    for (const auto q : {Rational{1, 2}, Rational{3, 4}, Rational{9, 10}, Rational{19, 20}, Rational{99, 100}, Rational{90, 100}}) {
        config.sizing.fallback_quantile = q;
        BOOST_CHECK_NO_THROW(SnowstormNode{config});
    }
    for (const auto q : {Rational{8, 10}, Rational{1, 1}, Rational{0, 1}, Rational{9, 0}}) {
        config.sizing.fallback_quantile = q;
        BOOST_CHECK_THROW(SnowstormNode{config}, std::invalid_argument);
    }
}

/** §10 (v5.27): open backlog and its oldest admission, the working epoch, the sizing digest and
 * fallback decode outcomes. */
BOOST_AUTO_TEST_CASE(stats_report_backlog_epoch_sizing_and_decode_outcomes) {
    auto node = connected_node(8);
    const auto table = detail::CalibrationTable::builtin();
    BOOST_REQUIRE(table);
    auto s = node.stats();
    // The built-in model has no table.
    BOOST_CHECK((s.sizing_digest == std::array<Byte, 32>{}));
    BOOST_CHECK(!s.epoch_has_started);
    BOOST_CHECK_EQUAL(s.epoch_started, 0);
    BOOST_CHECK_EQUAL(s.open_backlog, 0U);
    BOOST_CHECK(!s.oldest_open_admitted);
    node.apply(tip_event({{tx(1), 1}}), 1000);
    s = node.stats();
    BOOST_CHECK(s.epoch_has_started);
    BOOST_CHECK_EQUAL(s.epoch_started, 1000);
    BOOST_CHECK_EQUAL(s.epoch_elapsed, 0);
    BOOST_CHECK_EQUAL(s.epoch_rounds, 0U);
    // The tip's cut selected tx(1), so nothing is open.
    BOOST_CHECK_EQUAL(s.open_backlog, 0U);
    BOOST_CHECK(!s.oldest_open_admitted);
    node.apply(TxAdmitted{{tx(2), 2}, 2}, 3000);
    node.apply(TxAdmitted{{tx(3), 3}, 3}, 4000);
    s = node.stats();
    BOOST_CHECK_EQUAL(s.open_backlog, 2U);
    BOOST_REQUIRE(s.oldest_open_admitted);
    BOOST_CHECK_EQUAL(*s.oldest_open_admitted, 3000);
    BOOST_CHECK_EQUAL(s.epoch_started, 1000);
    BOOST_CHECK_EQUAL(s.epoch_elapsed, 3000);
    // One round: a fallback that decodes fully, one too short to, and abstentions.
    const Time now = 20000000;
    const auto opened = node.apply(TimerFired{}, now);
    BOOST_CHECK_EQUAL(node.stats().epoch_rounds, 1U);
    const auto reference = node.stats().reference;
    const auto reply_with = [&](const Poll &poll, std::uint64_t strangers, std::size_t length) {
        std::vector<ShortId> members = reference;
        for (std::uint64_t i = 0; i < strangers; ++i) members.push_back(id_of(tx(5000 + i)));
        std::sort(members.begin(), members.end());
        Reply reply;
        reply.header = poll.header;
        reply.root_vote.fill(0x77);
        reply.cells.resize(length);
        for (const auto id : members) {
            ScheduleIterator it(id, length - 1);
            while (const auto index = it.next()) (void)cell_add(reply.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
        }
        reply.set_size = members.size();
        return frame(reply);
    };
    std::size_t sent{};
    for (const auto &action : opened) {
        const auto *send = std::get_if<Send>(&action);
        if (send == nullptr) continue;
        const auto poll = std::get<Poll>(*parse(send->bytes).message);
        if (sent == 0) node.apply(WireMessage{send->peer, reply_with(poll, 2, 64)}, now);
        else if (sent == 1) node.apply(WireMessage{send->peer, reply_with(poll, 60, 4)}, now);
        else node.apply(WireMessage{send->peer, frame(ReplyAbstain{poll.header, AbstainReason::resource_limited})}, now);
        ++sent;
    }
    BOOST_REQUIRE_GE(sent, 2U);
    const auto &counters = node.stats().counters;
    BOOST_CHECK_EQUAL(counters.fallback_decoded_full, 1U);
    BOOST_CHECK_EQUAL(counters.fallback_decoded_partial + counters.fallback_undecoded, 1U);
    BOOST_CHECK_EQUAL(node.stats().epoch_elapsed, now - 1000);
}
/** §§6.8,10 (v5.27): a host selects the calibration at its q, and Stats reports the table's digest. */
BOOST_AUTO_TEST_CASE(stats_report_the_calibration_digest_when_the_host_selects_it) {
    auto config = base_config(1);
    BOOST_CHECK(!calibrated_sizing_model({8, 10}));
    config.sizing_model = calibrated_sizing_model(config.sizing.fallback_quantile);
    BOOST_REQUIRE(config.sizing_model);
    BOOST_CHECK_EQUAL(config.sizing_model->required_symbols(40), 36U);
    SnowstormNode node(config);
    BOOST_CHECK(node.stats().sizing_digest == detail::CalibrationTable::builtin()->digest());
}
/** §6.8: a calibration read at another q than fallback_quantile is refused; a model the core didn't
 * make carries no q it can see, and isn't checked. */
BOOST_AUTO_TEST_CASE(a_calibration_at_another_quantile_than_the_policy_s_is_refused) {
    auto config = base_config(1);
    config.sizing_model = calibrated_sizing_model({1, 2});
    BOOST_CHECK_THROW(SnowstormNode{config}, std::invalid_argument);
    config.sizing.fallback_quantile = {1, 2};
    BOOST_CHECK_NO_THROW(SnowstormNode{config});
    config.sizing_model = detail::make_builtin_sizing_model();
    config.sizing.fallback_quantile = {99, 100};
    BOOST_CHECK_NO_THROW(SnowstormNode{config});
}
/** §10 (v5.27): a batch carries its epoch's cut and freeze times, and the next epoch starts at the
 * freeze's own cut. */
BOOST_AUTO_TEST_CASE(stats_report_each_batch_epoch_duration) {
    Net net(9);
    const auto a = tx(1), b = tx(2);
    for (std::size_t i = 0; i < 9; ++i) net.tip(i, {a, b});
    BOOST_REQUIRE(net.run(60000000, [&] { return !net.frozen[0].empty(); }));
    const auto s = net.nodes[0].stats();
    BOOST_REQUIRE_EQUAL(s.batches.size(), 1U);
    const auto &batch = s.batches[0];
    BOOST_CHECK_EQUAL(batch.cut_time, 0);
    BOOST_CHECK_GT(batch.freeze_time, batch.cut_time);
    BOOST_CHECK_EQUAL(batch.duration, batch.freeze_time - batch.cut_time);
    BOOST_CHECK_EQUAL(s.epoch_started, batch.freeze_time);
}

/** §10 (v5.31, C7): an empty performed cut starts the epoch, and a later cut while idle doesn't
 * restart it: the epoch's start and its rounds carry over. */
BOOST_AUTO_TEST_CASE(an_idle_cut_does_not_restart_the_epoch) {
    auto node = connected_node(8);
    node.apply(tip_event({}), 1000);
    auto s = node.stats();
    BOOST_REQUIRE(s.idle);
    BOOST_CHECK(s.epoch_has_started);
    BOOST_CHECK_EQUAL(s.epoch_started, 1000);
    node.apply(TimerFired{}, 20000000);
    const auto rounds = node.stats().epoch_rounds;
    node.apply(TxAdmitted{{tx(1), 1}, 1}, 20000001);
    node.apply(EpochCutRequest{}, 20000002);
    s = node.stats();
    BOOST_REQUIRE_EQUAL(s.counters.cuts_performed, 2U);
    BOOST_CHECK_EQUAL(s.epoch_started, 1000);
    BOOST_CHECK_GE(rounds, 1U);
    BOOST_CHECK_EQUAL(s.epoch_rounds, rounds);
}
/** §10 (v5.31, C7): after a freeze the epoch starts at the next performed cut, here the freeze's own
 * empty cut. */
BOOST_AUTO_TEST_CASE(an_empty_cut_after_a_freeze_starts_the_epoch) {
    Net net(9);
    const auto a = tx(1), b = tx(2);
    for (std::size_t i = 0; i < 9; ++i) net.tip(i, {a, b});
    BOOST_REQUIRE(net.run(60000000, [&] { return !net.frozen[0].empty(); }));
    const auto s = net.nodes[0].stats();
    BOOST_REQUIRE_EQUAL(s.batches.size(), 1U);
    BOOST_CHECK(s.idle);
    BOOST_CHECK(s.epoch_has_started);
    BOOST_CHECK_EQUAL(s.epoch_started, s.batches[0].freeze_time);
    BOOST_CHECK_EQUAL(s.epoch_rounds, 0U);
}
namespace {
std::uint64_t reservation_decodes{};
/** Replies and polls whose peels range from a full decode to a stuck one, with every action and every
 * committed decode audit written out as bytes, for comparison across claim reservation modes. */
std::string reservation_transcript(std::uint64_t seed) {
    std::mt19937_64 random(seed);
    auto config = base_config(seed, 1024);
    config.responder_budget.peer_burst_units = UINT64_MAX / 4;
    config.responder_budget.peer_units_per_second = UINT64_MAX / 4;
    config.responder_budget.node_burst_units = UINT64_MAX / 4;
    config.responder_budget.node_units_per_second = UINT64_MAX / 4;
    SnowstormNode node(config);
    std::string out;
    const auto put = [&](std::uint64_t value) { out.append(reinterpret_cast<const char *>(&value), sizeof(value)); };
    const auto note = [&](const Actions &actions) {
        for (const auto &action : actions) {
            put(action.index());
            if (const auto *send = std::get_if<Send>(&action)) {
                put(send->peer);
                out.append(send->bytes.begin(), send->bytes.end());
            } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                put(fetch->short_id);
                put(fetch->fetch_id);
            }
        }
        for (const auto &d : node.stats().last_call.decodes) {
            ++reservation_decodes;
            put(d.peer);
            put(d.inbound);
            put(d.decode.index);
            put(static_cast<std::uint64_t>(d.decode.decoded.kind));
            for (std::size_t j = 0; j < d.decode.decoded.size; ++j) {
                put(d.decode.decoded.items[j].item);
                put(static_cast<std::uint64_t>(d.decode.decoded.items[j].sign));
            }
            put(d.decode.pass);
        }
        const auto s = node.stats();
        for (const auto byte : s.working_root) put(byte);
        put(s.counters.fallback_decoded_full);
        put(s.counters.fallback_decoded_partial);
        put(s.counters.fallback_undecoded);
        put(s.counters.peel_contradictions);
    };
    for (PeerId peer = 1; peer <= 8; ++peer) note(node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0));
    std::vector<AdmittedEntry> entries;
    for (std::uint64_t i = 1; i <= 30; ++i) entries.push_back({tx(i), i});
    note(node.apply(tip_event(entries), 1));
    std::uint64_t stranger = 100000;
    const auto encode = [&](std::vector<ShortId> members, std::size_t length, std::vector<Cell> &cells) {
        std::sort(members.begin(), members.end());
        members.erase(std::unique(members.begin(), members.end()), members.end());
        cells.assign(length, Cell{});
        for (const auto id : members) {
            ScheduleIterator it(id, length - 1);
            while (const auto index = it.next()) (void)cell_add(cells[static_cast<std::size_t>(*index)], id, Sign::positive);
        }
        return members.size();
    };
    Time now = 1;
    for (int round = 0; round < 12; ++round) {
        now += 20000000;
        const auto opened = node.apply(TimerFired{}, now);
        note(opened);
        const auto reference = node.stats().reference;
        for (const auto &action : opened) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            std::vector<ShortId> members = reference;
            const auto extra = random() % 120;
            for (std::uint64_t j = 0; j < extra; ++j) members.push_back(id_of(tx(stranger++)));
            if (!members.empty() && random() % 3 == 0) members.erase(members.begin());
            Reply reply;
            reply.header = poll.header;
            reply.root_vote.fill(0x77);
            reply.set_size = encode(members, 1 + random() % 160, reply.cells);
            note(node.apply(WireMessage{send->peer, frame(reply)}, now));
        }
        // An inbound poll with its own difference against what this node advertises.
        const auto stats = node.stats();
        std::vector<ShortId> members = stats.advertised_ids;
        const auto extra = random() % 120;
        for (std::uint64_t j = 0; j < extra; ++j) members.push_back(id_of(tx(stranger++)));
        auto poll = prefix_poll(stats, 0, 1);
        poll.set_size = encode(members, 1 + random() % 160, poll.cells);
        poll.n = poll.cells.size();
        note(node.apply(WireMessage{1 + random() % 8, frame(poll)}, now));
    }
    return out;
}
} // namespace
/** §12 (v5.28, Q40): a peel whose claim reservation starts small and grows gives what the whole limit
 * reserved up front gives, byte for byte: the same actions, committed decodes, order and votes. */
BOOST_AUTO_TEST_CASE(a_growing_claim_reservation_changes_nothing_a_peel_gives) {
    for (std::uint64_t seed = 1; seed <= 6; ++seed) {
        testing::set_initial_claims(testing::InitialClaims::full_limit);
        reservation_decodes = 0;
        const auto full = reservation_transcript(seed);
        BOOST_CHECK_GT(reservation_decodes, 100U);
        BOOST_TEST_MESSAGE("seed " << seed << ": " << reservation_decodes << " committed decodes");
        testing::set_initial_claims(testing::InitialClaims::grown);
        const auto grown = reservation_transcript(seed);
        const auto before = testing::claim_regrowths();
        testing::set_initial_claims(testing::InitialClaims::one);
        const auto smallest = reservation_transcript(seed);
        const auto regrowths = testing::claim_regrowths() - before;
        testing::set_initial_claims(testing::InitialClaims::grown);
        BOOST_CHECK(full == grown);
        BOOST_CHECK(full == smallest);
        // Starting at one claim, the honest peels here have to grow.
        BOOST_CHECK_GT(regrowths, 0U);
        BOOST_CHECK_GT(full.size(), 1000U);
    }
}

/** §12 (v5.31, C3): a peel that outgrows its starting reservation grows straight to the limit, so a
 * poll decoding hundreds of strangers costs two attempts, not one per doubling. */
BOOST_AUTO_TEST_CASE(a_peel_makes_at_most_two_attempts) {
    auto node = connected_node(8);
    std::vector<AdmittedEntry> entries;
    for (std::uint64_t i = 1; i <= 30; ++i) entries.push_back({tx(i), i});
    node.apply(tip_event(entries), 1);
    const auto stats = node.stats();
    std::vector<ShortId> members = stats.advertised_ids;
    for (std::uint64_t j = 0; j < 400; ++j) members.push_back(id_of(tx(100000 + j)));
    std::sort(members.begin(), members.end());
    members.erase(std::unique(members.begin(), members.end()), members.end());
    auto poll = prefix_poll(stats, 0, 1);
    poll.cells.assign(1200, Cell{});
    for (const auto id : members) {
        ScheduleIterator it(id, poll.cells.size() - 1);
        while (const auto index = it.next()) (void)cell_add(poll.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
    }
    poll.set_size = members.size();
    poll.n = poll.cells.size();
    testing::set_initial_claims(testing::InitialClaims::one);
    const auto before = testing::claim_regrowths();
    (void)node.apply(WireMessage{1, frame(poll)}, 2);
    const auto regrowths = testing::claim_regrowths() - before;
    testing::set_initial_claims(testing::InitialClaims::grown);
    BOOST_CHECK_EQUAL(regrowths, 1U);
}

namespace {
/** §6.11: a node driven into catch-up, then through rounds whose every cumulative poll is answered. */
struct Yielding {
    SnowstormNode node;
    Time now = 0;
    /** A node with eight peers; a long contested bound keeps long-running conflict sets unmarked. */
    explicit Yielding(std::uint32_t contested_bound = 0) : node(connected_node(8, contested_bound)) {}
    Actions last;
    void enter_catchup() {
        isolated_round(node, now);
        isolated_round(node, now);
        BOOST_REQUIRE_EQUAL(node.stats().counters.prefix_isolated_rounds, 2U);
    }
    std::vector<Poll> open() {
        now += 20000000;
        last = node.apply(TimerFired{}, now);
        BOOST_REQUIRE(node.stats().round.open);
        return polls_in(last);
    }
    PeerId peer_of(std::size_t index) const {
        std::size_t seen = 0;
        for (const auto &action : last) {
            if (const auto *send = std::get_if<Send>(&action)) { if (seen++ == index) return send->peer; }
        }
        return 0;
    }
    /** An ordinary catch-up round: the first `listers` peers assert `asserted`, the rest abstain.
     * A cumulative poll's basis also holds this tip's `frozen` IDs. */
    void ordinary(const std::vector<ShortId> &asserted, std::size_t listers = 8, const std::vector<ShortId> &frozen = {}) {
        const auto polls = open();
        BOOST_REQUIRE(polls.front().mode == PollMode::cumulative);
        BOOST_REQUIRE(polls.front().root == node.stats().working_root);
        auto advertised = node.stats().advertised_ids;
        advertised.insert(advertised.end(), frozen.begin(), frozen.end());
        std::sort(advertised.begin(), advertised.end());
        for (std::size_t i = 0; i < polls.size(); ++i) {
            if (polls[i].mode != PollMode::cumulative) continue;
            if (i < listers) node.apply(WireMessage{peer_of(i), frame(diff_for(polls[i], advertised, asserted))}, now);
            else node.apply(WireMessage{peer_of(i), frame(ReplyAbstain{polls[i].header, AbstainReason::resource_limited})}, now);
        }
        BOOST_REQUIRE(!node.stats().round.open);
    }
    /** A trial: every slot proves the yield set `ids`, and the polled root is returned. */
    Root trial(const std::vector<ShortId> &ids, Actions &ended) {
        const auto polls = open();
        const auto root = polls.front().root;
        BOOST_REQUIRE(root != node.stats().working_root);
        for (std::size_t i = 0; i < polls.size(); ++i) {
            if (polls[i].mode != PollMode::cumulative) continue;
            BOOST_REQUIRE(polls[i].root == root);
            ReplyMatch match;
            match.header = polls[i].header;
            match.proof = candidate_proof(polls[i].nonce, ids);
            const auto actions = node.apply(WireMessage{peer_of(i), frame(match)}, now);
            ended.insert(ended.end(), actions.begin(), actions.end());
        }
        BOOST_REQUIRE(!node.stats().round.open);
        return root;
    }
};
template <typename T> std::size_t count_of(const Actions &actions) {
    return static_cast<std::size_t>(std::count_if(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<T>(a); }));
}
} // namespace
/** §6.11 (v5.29): a node that retired a body its peers froze yields on a qualifying run of matches on
 * the yield root, withdraws the name, takes the counter rule and freezes the network's batch. */
BOOST_AUTO_TEST_CASE(a_retired_body_peers_froze_yields_and_freezes) {
    Yielding f;
    const auto anchor = tx(1), lost = tx(2);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
    const auto keep = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    for (int i = 0; i < 60 && body_of(f.node.stats(), lost).body_class != BodyClass::retired; ++i) vote_round(f.node, f.now, keep);
    BOOST_REQUIRE(body_of(f.node.stats(), lost).body_class == BodyClass::retired);
    const auto out_before = item_of(f.node.stats(), id_of(lost)).count_out;
    f.enter_catchup();
    const auto both = sorted_ids({anchor, lost});
    f.ordinary(both);
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_trial_rounds, 0U);
    Actions ended;
    Root yield_root{};
    for (int i = 0; i < 20 && f.node.stats().counters.yields == 0; ++i) {
        const auto root = f.trial(both, ended);
        if (i > 0) BOOST_CHECK(root == yield_root);
        yield_root = root;
    }
    const auto stats = f.node.stats();
    BOOST_REQUIRE_EQUAL(stats.counters.yields, 1U);
    BOOST_CHECK_GT(stats.counters.yield_trial_rounds, 1U);
    BOOST_CHECK_EQUAL(count_of<HeldEvictableWithdrawn>(ended), 1U);
    // The network's batch froze at the yield's round end, with the yield run carried as the root run.
    BOOST_REQUIRE_EQUAL(count_of<Frozen>(ended), 1U);
    const auto frozen = std::find_if(ended.begin(), ended.end(), [](const Action &a) { return std::holds_alternative<Frozen>(a); });
    BOOST_CHECK(std::get<Frozen>(*frozen).overlay_root == yield_root);
    BOOST_CHECK_EQUAL(std::get<Frozen>(*frozen).batch.size(), 2U);
    BOOST_CHECK(body_of(stats, lost).body_class == BodyClass::frozen);
    (void)out_before;
}
/** §6.11 (review B3): withdrawals come out in body key order, whatever the bodies' addresses. */
BOOST_AUTO_TEST_CASE(yield_withdrawals_come_in_key_order) {
    Yielding f;
    const auto anchor = tx(1);
    std::vector<TxHandle> lost;
    std::vector<AdmittedEntry> tip{{anchor, 1}};
    for (std::uint64_t i = 0; i < 6; ++i) {
        lost.push_back(tx(40 + i));
        tip.push_back({lost.back(), 2 + i});
    }
    f.node.apply(tip_event(tip), 0);
    const auto keep = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    const auto all_retired = [&] {
        return std::all_of(lost.begin(), lost.end(), [&](const TxHandle &b) { return body_of(f.node.stats(), b).body_class == BodyClass::retired; });
    };
    for (int i = 0; i < 60 && !all_retired(); ++i) vote_round(f.node, f.now, keep);
    BOOST_REQUIRE(all_retired());
    f.enter_catchup();
    std::vector<TxHandle> network = lost;
    network.push_back(anchor);
    std::vector<ShortId> ids;
    for (const auto &body : network) ids.push_back(id_of(body));
    std::sort(ids.begin(), ids.end());
    f.ordinary(ids);
    Actions ended;
    for (int i = 0; i < 20 && f.node.stats().counters.yields == 0; ++i) (void)f.trial(ids, ended);
    BOOST_REQUIRE_EQUAL(f.node.stats().counters.yields, 1U);
    std::vector<TxKey> withdrawn;
    for (const auto &action : ended) {
        if (const auto *w = std::get_if<HeldEvictableWithdrawn>(&action)) withdrawn.push_back(w->key);
    }
    BOOST_REQUIRE_EQUAL(withdrawn.size(), lost.size());
    BOOST_CHECK(std::is_sorted(withdrawn.begin(), withdrawn.end()));
}
/** §6.11 (review B8): a candidate's body admitted onto a marked outpoint after the last walk is
 * contested, so it isn't ready and no trial opens, though no walk has run since it arrived. */
BOOST_AUTO_TEST_CASE(a_trial_reads_contested_flags_owed_since_the_last_walk) {
    Yielding f;
    const OutPointKey denied{make_id(60, 3), 0};
    const auto anchor = tx(6), stranger = spender(77, denied);
    const auto id = id_of(stranger);
    f.node.apply(tip_event({{anchor, 1}}), 0);
    vote_round(f.node, f.now, std::vector<std::vector<ShortId>>(7, sorted_ids({anchor, stranger})));
    const auto out = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    const auto marked = [&] {
        const auto markers = f.node.stats().final_out_markers;
        return std::find(markers.begin(), markers.end(), id) != markers.end();
    };
    for (int i = 0; i < 80 && !marked(); ++i) vote_round(f.node, f.now, out);
    BOOST_REQUIRE(marked());
    f.enter_catchup();
    f.ordinary(sorted_ids({anchor, stranger}));
    auto stats = f.node.stats();
    BOOST_REQUIRE_EQUAL(stats.counters.yield_fetches, 1U);
    const auto record = std::find_if(stats.records.begin(), stats.records.end(), [&](const auto &r) { return r.item == id; });
    BOOST_REQUIRE(record != stats.records.end() && record->fetch_id);
    // The yield fetch is refused for its outpoint, which marks it, and the host then admits the body.
    FetchBody fetch;
    fetch.fetch_id = *record->fetch_id;
    auto refusal = refused_outcome(fetch, stranger, RefusalReason::hold_limit);
    refusal.conflict_outpoints = {denied};
    f.node.apply(refusal, ++f.now);
    BOOST_REQUIRE(f.node.last_error() == ApiError::ok);
    f.node.apply(TxAdmitted{{stranger, 2}, 2}, ++f.now);
    BOOST_REQUIRE(body_of(f.node.stats(), stranger).body_class == BodyClass::open);
    (void)f.open();
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_trial_rounds, 0U);
}
/** §6.11 (review B2): planning a yield over 10,000 conflict pairs, every one a candidate with a
 * FINAL-in rival, costs what its walk does: the trial rounds and the yield stay well under a second
 * each (0.14 s a round here), where matching rivals to ready candidates pair by pair took 11 s. */
BOOST_AUTO_TEST_CASE(a_yield_over_ten_thousand_pairs_is_planned_in_linear_time) {
    constexpr std::uint64_t PAIRS = 10000;
    auto config = base_config(5, 32768);
    SnowstormNode node(config);
    for (PeerId peer = 1; peer <= 8; ++peer) node.apply(PeerConnected{peer, {WIRE_VERSION, 100, true}}, 0);
    std::vector<AdmittedEntry> tip;
    std::vector<ShortId> mine, theirs;
    for (std::uint64_t i = 0; i < PAIRS; ++i) {
        const OutPointKey shared{make_id(100000 + i, 3), 0};
        const auto left = std::make_shared<Body>(2 * i + 1, std::vector<OutPointKey>{shared});
        const auto right = std::make_shared<Body>(2 * i + 2, std::vector<OutPointKey>{shared});
        tip.push_back({left, 2 * i + 1});
        tip.push_back({right, 2 * i + 2});
        mine.push_back(id_of(left));
        theirs.push_back(id_of(right));
    }
    std::sort(mine.begin(), mine.end());
    std::sort(theirs.begin(), theirs.end());
    node.apply(tip_event(tip), 0);
    Time now = 0;
    const auto settled = [&] {
        const auto stats = node.stats();
        return stats.counters.yields == 0 && std::all_of(stats.items.begin(), stats.items.end(), [](const auto &item) { return item.finality != Finality::none; });
    };
    const auto votes = std::vector<std::vector<ShortId>>(8, mine);
    for (int i = 0; i < 80 && !settled(); ++i) vote_round(node, now, votes);
    BOOST_REQUIRE(settled());
    isolated_round(node, now);
    isolated_round(node, now);
    const auto answer = [&](bool trial) {
        now += 20000000;
        const auto opened = node.apply(TimerFired{}, now);
        const auto advertised = node.stats().advertised_ids;
        for (const auto &action : opened) {
            const auto *send = std::get_if<Send>(&action);
            if (send == nullptr) continue;
            const auto poll = std::get<Poll>(*parse(send->bytes).message);
            if (poll.mode != PollMode::cumulative) continue;
            if (trial) {
                ReplyMatch match;
                match.header = poll.header;
                match.proof = candidate_proof(poll.nonce, theirs);
                node.apply(WireMessage{send->peer, frame(match)}, now);
            } else {
                node.apply(WireMessage{send->peer, frame(diff_for(poll, advertised, theirs))}, now);
            }
        }
        BOOST_REQUIRE(!node.stats().round.open);
    };
    answer(false);
    const auto start = std::chrono::steady_clock::now();
    int trials = 0;
    for (; trials < 20 && node.stats().counters.yields == 0; ++trials) answer(true);
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    BOOST_REQUIRE_EQUAL(node.stats().counters.yields, 1U);
    BOOST_TEST_MESSAGE(trials << " trial rounds and the yield over " << PAIRS << " pairs in " << seconds << " s");
    BOOST_CHECK_LT(seconds / trials, 1.0);
    BOOST_CHECK_EQUAL(node.stats().batches.size(), 1U);
}
/** §6.11 (v5.30): FINAL-in on a body whose rival the network froze yields the same way: the rival
 * comes IN, the FINAL-in body goes OUT and isn't named, and the network's batch freezes. */
BOOST_AUTO_TEST_CASE(a_final_in_rival_of_the_networks_body_yields) {
    Yielding f;
    const OutPointKey shared{make_id(50, 3), 0};
    const auto anchor = tx(1), mine = spender(2, shared), theirs = spender(3, shared);
    f.node.apply(tip_event({{anchor, 1}, {mine, 2}, {theirs, 3}}), 0);
    const auto prefer_mine = std::vector<std::vector<ShortId>>(8, sorted_ids({anchor, mine}));
    for (int i = 0; i < 60 && item_of(f.node.stats(), id_of(mine)).finality != Finality::final_in; ++i) vote_round(f.node, f.now, prefer_mine);
    BOOST_REQUIRE(item_of(f.node.stats(), id_of(mine)).finality == Finality::final_in);
    // The rival is voted out by the same replies, so it may be retired too: an in-rival either way.
    BOOST_REQUIRE(body_of(f.node.stats(), theirs).body_class != BodyClass::frozen);
    const bool rival_retired = body_of(f.node.stats(), theirs).body_class == BodyClass::retired;
    const auto in_before = item_of(f.node.stats(), id_of(mine)).count_in;
    f.enter_catchup();
    const auto network = sorted_ids({anchor, theirs});
    f.ordinary(network);
    Actions ended;
    for (int i = 0; i < 20 && f.node.stats().counters.yields == 0; ++i) (void)f.trial(network, ended);
    const auto stats = f.node.stats();
    BOOST_REQUIRE_EQUAL(stats.counters.yields, 1U);
    // Only a retired rival had been named. The FINAL-in body is never named.
    BOOST_CHECK_EQUAL(count_of<HeldEvictableWithdrawn>(ended), rival_retired ? 1U : 0U);
    BOOST_CHECK_EQUAL(count_of<HeldEvictable>(ended), 0U);
    BOOST_REQUIRE_EQUAL(count_of<Frozen>(ended), 1U);
    BOOST_CHECK(body_of(stats, theirs).body_class == BodyClass::frozen);
    // The freeze ran at the yield's round end, so the dropped body is back in U with no item, and the
    // drop would take it as the outpoint's loser.
    BOOST_CHECK(body_of(stats, mine).body_class == BodyClass::open);
    (void)in_before;
}
/** §6.11: support needs at least `a` decoded listings in one ordinary round, so fewer make nothing a
 * candidate and open no trial. */
BOOST_AUTO_TEST_CASE(fewer_than_a_listings_make_no_candidate) {
    Yielding f;
    const auto anchor = tx(1), lost = tx(2);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
    const auto keep = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    for (int i = 0; i < 60 && body_of(f.node.stats(), lost).body_class != BodyClass::retired; ++i) vote_round(f.node, f.now, keep);
    BOOST_REQUIRE(body_of(f.node.stats(), lost).body_class == BodyClass::retired);
    f.enter_catchup();
    const auto a = f.node.stats().round.threshold;
    for (int i = 0; i < 3; ++i) f.ordinary(sorted_ids({anchor, lost}), a - 1);
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_trial_rounds, 0U);
    BOOST_CHECK(body_of(f.node.stats(), lost).body_class == BodyClass::retired);
}
/** §6.11: a candidate with no tracked body, here a marker, gets one yield fetch per tip from the
 * lowest-numbered peer that listed it, charged as a claim. */
BOOST_AUTO_TEST_CASE(a_marker_candidate_gets_one_yield_fetch) {
    Yielding f;
    const auto anchor = tx(6), stranger = tx(77);
    const auto id = id_of(stranger);
    f.node.apply(tip_event({{anchor, 1}}), 0);
    vote_round(f.node, f.now, std::vector<std::vector<ShortId>>(7, sorted_ids({anchor, stranger})));
    const auto out = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    const auto marked = [&] {
        const auto markers = f.node.stats().final_out_markers;
        return std::find(markers.begin(), markers.end(), id) != markers.end();
    };
    for (int i = 0; i < 80 && !marked(); ++i) vote_round(f.node, f.now, out);
    BOOST_REQUIRE(marked());
    f.enter_catchup();
    const auto both = sorted_ids({anchor, stranger});
    f.ordinary(both);
    std::vector<PeerId> listers;
    for (std::size_t i = 0; i < 8; ++i) listers.push_back(f.peer_of(i));
    auto stats = f.node.stats();
    BOOST_CHECK_EQUAL(stats.counters.yield_fetches, 1U);
    const auto record = std::find_if(stats.records.begin(), stats.records.end(), [&](const auto &r) { return r.item == id; });
    BOOST_REQUIRE(record != stats.records.end());
    BOOST_REQUIRE(!record->donors.empty());
    BOOST_CHECK_EQUAL(record->donors.front(), *std::min_element(listers.begin(), listers.end()));
    f.ordinary(both);
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_fetches, 1U);
}

namespace {
/** Whether a fallback of `length` cells over `residual` peels `wanted` without peeling everything,
 * on the core's own peeler. */
bool peels_partly_with(const std::vector<ShortId> &residual, std::size_t length, ShortId wanted) {
    std::vector<IndexedCell> cells(length);
    for (std::size_t i = 0; i < length; ++i) cells[i].index = i;
    for (const auto id : residual) {
        ScheduleIterator it(id, length - 1);
        while (const auto index = it.next()) (void)cell_add(cells[static_cast<std::size_t>(*index)].cell, id, Sign::positive);
    }
    Peeler peeler(PeelerCapacity{64, length, 64, 1U << 20});
    if (peeler.reset({}) != Error::ok || peeler.append(cells) != Error::ok) return false;
    std::vector<SignedItem> items(64);
    std::vector<DecodeAudit> audits(64);
    const auto result = peeler.run(items, audits);
    if (result.error != Error::ok || result.done) return false;
    return std::any_of(items.begin(), items.begin() + static_cast<std::ptrdiff_t>(result.item_count), [&](const SignedItem &item) { return item.item == wanted && item.sign == Sign::positive; });
}
} // namespace
/** §6.11 (review B5): a partly decoded reply that excludes an ID it decoded doesn't list it, so
 * `a` such replies make no candidate and open no trial. */
BOOST_AUTO_TEST_CASE(a_partial_reply_excluding_an_id_does_not_support_it) {
    Yielding f;
    const auto anchor = tx(1), lost = tx(2);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
    const auto keep = std::vector<std::vector<ShortId>>(7, sorted_ids({anchor}));
    for (int i = 0; i < 60 && body_of(f.node.stats(), lost).body_class != BodyClass::retired; ++i) vote_round(f.node, f.now, keep);
    BOOST_REQUIRE(body_of(f.node.stats(), lost).body_class == BodyClass::retired);
    f.enter_catchup();
    constexpr std::size_t LENGTH = 6;
    const auto polls = f.open();
    const auto partial_before = f.node.stats().counters.fallback_decoded_partial;
    std::uint64_t seed = 7000;
    for (std::size_t i = 0; i < polls.size(); ++i) {
        if (polls[i].mode != PollMode::cumulative) continue;
        std::vector<ShortId> residual;
        for (;; seed += 8) {
            residual = {id_of(lost)};
            for (std::uint64_t k = 0; k < 8; ++k) residual.push_back(id_of(tx(seed + k)));
            if (peels_partly_with(residual, LENGTH, id_of(lost))) break;
        }
        seed += 8;
        // Earlier replies' decoded strangers joined Ref, so each reply is built on Ref as it is now.
        std::vector<ShortId> members = f.node.stats().reference;
        members.insert(members.end(), residual.begin(), residual.end());
        std::sort(members.begin(), members.end());
        Reply reply;
        reply.header = polls[i].header;
        reply.root_vote.fill(0x77);
        reply.cells.resize(LENGTH);
        for (const auto id : members) {
            ScheduleIterator it(id, LENGTH - 1);
            while (const auto index = it.next()) (void)cell_add(reply.cells[static_cast<std::size_t>(*index)], id, Sign::positive);
        }
        reply.set_size = members.size();
        reply.exclusions = {id_of(lost)};
        f.node.apply(WireMessage{f.peer_of(i), frame(reply)}, f.now);
    }
    BOOST_REQUIRE(!f.node.stats().round.open);
    BOOST_REQUIRE_GE(f.node.stats().counters.fallback_decoded_partial - partial_before, f.node.stats().round.threshold);
    (void)f.open();
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_trial_rounds, 0U);
}

namespace {
/** Rounds in which every peer asserts `kept`, until `done` holds or 80 rounds have run. */
template <typename Done> void vote_until(Yielding &f, const std::vector<ShortId> &kept, Done done) {
    const auto votes = std::vector<std::vector<ShortId>>(7, kept);
    for (int i = 0; i < 80 && !done(); ++i) vote_round(f.node, f.now, votes);
    BOOST_REQUIRE(done());
}
/** Trials proving `ids` until a yield, returning what their round ends gave. */
Actions trial_until_yield(Yielding &f, const std::vector<ShortId> &ids) {
    Actions ended;
    const auto yields = f.node.stats().counters.yields;
    for (int i = 0; i < 20 && f.node.stats().counters.yields == yields; ++i) (void)f.trial(ids, ended);
    BOOST_REQUIRE_EQUAL(f.node.stats().counters.yields, yields + 1);
    return ended;
}
const Frozen &frozen_in(const Actions &actions) {
    const auto found = std::find_if(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<Frozen>(a); });
    BOOST_REQUIRE(found != actions.end());
    return std::get<Frozen>(*found);
}
/** Sets the yield direction cap for one case. */
struct DirectionCap {
    explicit DirectionCap(std::uint64_t cap) { detail::yield_direction_cap.store(cap); }
    ~DirectionCap() { detail::yield_direction_cap.store(0); }
};
} // namespace
/** §6.11 (v5.31, C2): a candidate with no body in W_y, here a child of a body still retired, is
 * dropped and W_y computed again without it, so its rival stays IN. After the yield §8.5 gives W_y,
 * and the network's batch freezes at once. */
BOOST_AUTO_TEST_CASE(a_candidate_with_no_body_in_w_y_is_dropped_and_w_y_recomputed) {
    Yielding f;
    const OutPointKey shared{make_id(61, 3), 0};
    const auto anchor = tx(1), lost = tx(2), parent = tx(3);
    std::vector<OutPointKey> inputs{{parent->txid(), 0}, shared};
    std::sort(inputs.begin(), inputs.end());
    const TxHandle orphan = std::make_shared<Body>(4, inputs);
    const auto rival = spender(5, shared);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}, {parent, 3}, {orphan, 4}, {rival, 5}}), 0);
    const auto retired = [&](const TxHandle &b) { return body_of(f.node.stats(), b).body_class == BodyClass::retired; };
    vote_until(f, sorted_ids({anchor, rival}), [&] { return retired(lost) && retired(parent) && retired(orphan); });
    BOOST_REQUIRE(body_of(f.node.stats(), rival).effective_in);
    f.enter_catchup();
    // The network froze lost, and peers list orphan as well, whose parent isn't in W_y.
    f.ordinary(sorted_ids({anchor, rival, lost, orphan}));
    const auto network = sorted_ids({anchor, rival, lost});
    const auto ended = trial_until_yield(f, network);
    const auto &frozen = frozen_in(ended);
    BOOST_CHECK_EQUAL(frozen.batch.size(), 3U);
    const auto stats = f.node.stats();
    BOOST_CHECK(body_of(stats, rival).body_class == BodyClass::frozen);
    BOOST_CHECK(body_of(stats, lost).body_class == BodyClass::frozen);
    BOOST_CHECK(body_of(stats, orphan).body_class != BodyClass::frozen);
}
/** §6.11 (v5.31, C6): a child relayed into U while one parent was retired, whose other parent is in
 * W, is a follower once peers list it: their listing makes it active stored OUT (§7.1 row 2), its
 * other parent is in W_y, and it freezes with the network's batch. */
BOOST_AUTO_TEST_CASE(a_listed_child_with_a_candidate_parent_and_a_parent_in_w_is_a_follower) {
    Yielding f;
    const auto anchor = tx(1), lost = tx(2);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
    vote_until(f, sorted_ids({anchor}), [&] { return body_of(f.node.stats(), lost).body_class == BodyClass::retired; });
    std::vector<OutPointKey> parents{{lost->txid(), 0}, {anchor->txid(), 0}};
    std::sort(parents.begin(), parents.end());
    const TxHandle child = std::make_shared<Body>(3, parents);
    f.node.apply(TxAdmitted{{child, 3}, 2}, f.now);
    BOOST_REQUIRE(body_of(f.node.stats(), child).body_class == BodyClass::open);
    BOOST_REQUIRE(body_of(f.node.stats(), anchor).effective_in);
    f.enter_catchup();
    const auto network = sorted_ids({anchor, lost, child});
    f.ordinary(network);
    const auto ended = trial_until_yield(f, network);
    BOOST_CHECK_EQUAL(frozen_in(ended).batch.size(), 3U);
    BOOST_CHECK(body_of(f.node.stats(), child).body_class == BodyClass::frozen);
}
/** §§6.11,12 (v5.31, C4): directions held in a tip are capped. With the cap at one, a second yield
 * in the tip that would move another ID IN leaves its candidate not ready, opens no trial and is
 * counted. */
BOOST_AUTO_TEST_CASE(a_yield_past_the_direction_cap_is_refused_and_counted) {
    const DirectionCap cap(1);
    Yielding f;
    const auto anchor = tx(1), lost = tx(2);
    f.node.apply(tip_event({{anchor, 1}, {lost, 2}}), 0);
    vote_until(f, sorted_ids({anchor}), [&] { return body_of(f.node.stats(), lost).body_class == BodyClass::retired; });
    f.enter_catchup();
    const auto network = sorted_ids({anchor, lost});
    f.ordinary(network);
    BOOST_CHECK_EQUAL(frozen_in(trial_until_yield(f, network)).batch.size(), 2U);
    BOOST_CHECK_EQUAL(f.node.stats().counters.yield_moves_refused, 0U);
    // The next epoch: another body voted out, which the network froze too.
    const auto anchor2 = tx(3), lost2 = tx(4);
    f.node.apply(TxAdmitted{{anchor2, 3}, 2}, f.now);
    f.node.apply(TxAdmitted{{lost2, 4}, 3}, f.now);
    f.node.apply(EpochCutRequest{}, ++f.now);
    BOOST_REQUIRE(body_of(f.node.stats(), lost2).body_class == BodyClass::active);
    // The node is still in catch-up, so peers vote through ordinary catch-up rounds.
    const auto frozen = sorted_ids({anchor, lost});
    const auto kept2 = sorted_ids({anchor, lost, anchor2});
    for (int i = 0; i < 80 && body_of(f.node.stats(), lost2).body_class != BodyClass::retired; ++i) f.ordinary(kept2, 8, frozen);
    BOOST_REQUIRE(body_of(f.node.stats(), lost2).body_class == BodyClass::retired);
    const auto trials = f.node.stats().counters.yield_trial_rounds;
    const auto network2 = sorted_ids({anchor, lost, anchor2, lost2});
    for (int i = 0; i < 3; ++i) f.ordinary(network2, 8, frozen);
    const auto stats = f.node.stats();
    BOOST_CHECK_GT(stats.counters.yield_moves_refused, 0U);
    BOOST_CHECK_EQUAL(stats.counters.yield_trial_rounds, trials);
    BOOST_CHECK(body_of(stats, lost2).body_class == BodyClass::retired);
}
/** §6.11 (v5.31, C1 and P1). A pending resync holds every freeze here, so yields leave their bodies
 * unfrozen. A yield moves Y IN against this node's FINAL-in X. While Y is stored IN, a candidate Z
 * whose rival is Y is pinned: no trial opens and ordinary rounds go on. Once Y is stored OUT it
 * doesn't pin, Z yields, and Y takes no mirror move and no OUT entry, so once Z is OUT a later yield
 * moves Y IN again. */
BOOST_AUTO_TEST_CASE(only_a_rival_moved_in_and_still_stored_in_pins_a_candidate) {
    Yielding f(1000);
    const OutPointKey first{make_id(62, 3), 0}, second{make_id(63, 3), 0};
    const auto anchor = tx(1), x = spender(2, first), z = spender(4, second);
    std::vector<OutPointKey> both{first, second};
    std::sort(both.begin(), both.end());
    const TxHandle y = std::make_shared<Body>(3, both);
    f.node.apply(tip_event({{anchor, 1}, {x, 2}, {y, 3}, {z, 4}}), 0);
    const auto stats = [&] { return f.node.stats(); };
    vote_until(f, sorted_ids({anchor, x}), [&] {
        const auto s = stats();
        return item_of(s, id_of(x)).finality == Finality::final_in && body_of(s, z).body_class == BodyClass::retired;
    });
    f.enter_catchup();
    f.node.apply(JournalOverflowed{tip_context()}, f.now);
    BOOST_REQUIRE(stats().resync_pending);
    // Yield 1: Y IN, X OUT.
    f.ordinary(sorted_ids({anchor, y}));
    (void)trial_until_yield(f, sorted_ids({anchor, y}));
    BOOST_REQUIRE(item_of(stats(), id_of(y)).preference == Preference::in);
    BOOST_REQUIRE(item_of(stats(), id_of(x)).preference == Preference::out);
    BOOST_REQUIRE(body_of(stats(), y).effective_in);
    // C1: Z is listed, but Y pins it, so every round stays ordinary.
    const auto trials = stats().counters.yield_trial_rounds;
    for (int i = 0; i < 3; ++i) f.ordinary(sorted_ids({anchor, y, z}));
    BOOST_CHECK_EQUAL(stats().counters.yield_trial_rounds, trials);
    BOOST_CHECK(body_of(stats(), z).body_class == BodyClass::retired);
    // P1: peers vote Y down. Their votes take it FINAL-out, so it's retired, no longer active and
    // stored IN, and Z isn't pinned.
    const auto pins = [&](const TxHandle &body) {
        const auto s = stats();
        return body_of(s, body).body_class == BodyClass::active && item_of(s, id_of(body)).preference == Preference::in;
    };
    for (int i = 0; i < 80 && pins(y); ++i) f.ordinary(sorted_ids({anchor}));
    BOOST_REQUIRE(!pins(y));
    const auto y_before = item_of(stats(), id_of(y));
    f.ordinary(sorted_ids({anchor, z}));
    (void)trial_until_yield(f, sorted_ids({anchor, z}));
    BOOST_CHECK(item_of(stats(), id_of(z)).preference == Preference::in);
    // No mirror move: Y keeps its state and counters.
    const auto y_after = item_of(stats(), id_of(y));
    BOOST_CHECK(y_after.finality == y_before.finality);
    BOOST_CHECK(y_after.preference == y_before.preference);
    BOOST_CHECK_EQUAL(y_after.count_out, y_before.count_out);
    // Peers vote Z down too. Once it no longer pins Y, a yield moves Y IN again: Y has no OUT entry.
    for (int i = 0; i < 80 && pins(z); ++i) f.ordinary(sorted_ids({anchor}));
    BOOST_REQUIRE(!pins(z));
    BOOST_REQUIRE(body_of(stats(), y).body_class == BodyClass::retired);
    f.ordinary(sorted_ids({anchor, y}));
    (void)trial_until_yield(f, sorted_ids({anchor, y}));
    BOOST_CHECK(item_of(stats(), id_of(y)).preference == Preference::in);
    BOOST_CHECK(body_of(stats(), y).effective_in);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2
