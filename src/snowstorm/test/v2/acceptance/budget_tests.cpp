// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T34 and T35: §§6.4 and 12, by hand count. Scripted polls are injected at one fixed Time, so no
// bucket refills between two reads and every balance can be computed from the §12 formulas:
//
//   M=128:  max_symbol_index=64M+4096=12288, max_cells=12289, room(0)=min(12289,74893)=12289,
//           C=64+128+2*12289=24770, node burst=max(2^22,4C)=4194304.
//   A one-cell poll against one raw ID costs 64+1+1+12289=12355 up front. A REPLY_MATCH sends no
//   cells, so the whole room part returns and the net charge is 66.
//   M=128:  F=1152, Q=max(16,18)=18, P=288, claims=max(16,36)=36, ceil(F/Q)=64.
//   M=1:    F=136, Q=max(16,2)=16, P=34, claims=16, ceil(F/Q)=9, max_cells=4161.
//   A not_found makes two new marks (unavailable and probation), a refusal one.
#include "fixture_v2.h"
#include "../harness/stats_v537.h"
#include "../../oracle/model.h"
#include "../oracle/common.h"
#include <algorithm>
#include <map>

namespace {
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::ShortId;
using snowstorm::Time;
namespace o = snowstorm_v2_oracle;
namespace ow = snowstorm_v2_oracle::wire;
using Ids = std::set<std::uint64_t>;

constexpr std::uint64_t B = 2097152;
std::uint64_t max_cells_of(std::uint64_t m) { return std::min<std::uint64_t>(std::min<std::uint64_t>((std::uint64_t{1} << 39) - 1, 64 * m + 4096) + 1, 74892); }
std::uint64_t room_of(std::uint64_t m, std::uint64_t x) { return std::min(max_cells_of(m), (B - 140 - 8 * x) / 28); }
std::uint64_t c_of(std::uint64_t m) { return 64 + m + 2 * max_cells_of(m); }
constexpr std::uint64_t NODE_BURST = 4194304;

std::vector<TxHandle> make_bodies(std::uint64_t seed, std::size_t count) {
    std::vector<TxHandle> out;
    for (std::size_t i = 0; i < count; ++i) out.push_back(make_body(seed + i));
    return out;
}
const PeerObservation &peer_of(const Stats &stats, PeerId peer) {
    const auto it = std::find_if(stats.peers.begin(), stats.peers.end(), [&](const PeerObservation &p) { return p.peer == peer; });
    BOOST_REQUIRE(it != stats.peers.end());
    return *it;
}
/** A prefix poll with an arbitrary header-valid identity, from the node's current state. */
ow::Poll poll_over(const Stats &stats, const Ids &ids, std::uint64_t n, PollId poll_id) {
    ow::Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, poll_id};
    poll.nonce[0] = static_cast<std::uint8_t>(poll_id);
    poll.nonce[1] = 0x35;
    poll.root[0] = 0x5a; // Differs from every root in these fixtures unless a case sets it.
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = n;
    poll.cells = snowstorm_oracle::encode(ids, 0, n);
    return poll;
}
ow::Message reply_to(Scripted &s, PeerId peer) {
    const auto sends = sends_in(s.host.last_actions(s.node));
    const auto it = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == peer; });
    BOOST_REQUIRE(it != sends.end());
    const auto parsed = ow::parse(it->bytes);
    BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
    return *parsed.message;
}
bool abstained(const ow::Message &message, ow::Reason reason) {
    const auto *abstain = std::get_if<ow::Abstain>(&message);
    return abstain != nullptr && abstain->reason == reason;
}
std::size_t count_reports(const Host &h, NodeId n, Misbehavior reason) {
    const auto &reports = h.ledger(n).reports;
    return static_cast<std::size_t>(std::count_if(reports.begin(), reports.end(), [&](const PeerMisbehaved &r) { return r.reason == reason; }));
}
std::size_t fetches_from(const Host &h, NodeId n, PeerId peer) {
    const auto &fetches = h.ledger(n).fetches;
    return static_cast<std::size_t>(std::count_if(fetches.begin(), fetches.end(), [&](const FetchBody &f) { return f.peer == peer; }));
}
/** One peer claims x with a poll: x is a poller-only positive, so §7.1 applies with it as donor. */
void claim(Scripted &s, const TxHandle &common, PeerId peer, ShortId x, PollId poll_id) {
    (void)common; // The poll omits it: x is positive and the common body negative, one decodable cell.
    const auto stats = s.host.stats(s.node);
    // §§5.1, 7.3 (v5.37): a refused ID stays in N, so in A and Ref. The poll holds the refused IDs too, so they
    // cancel and the cell still peels to x and the common body.
    Ids ids{x};
    if (const auto refused = v537::refused_ids(stats)) ids.insert(refused->begin(), refused->end());
    s.host.inject(s.node, peer, ow::encode(poll_over(stats, ids, 1, poll_id)));
    s.host.run_for(1000);
}
/** MATCHes every poll of a round, then waits for the next, until the first freeze. */
void freeze_by_matching(Scripted &s, Time deadline = 240000000) {
    PollId last = 0;
    while (s.host.stats(s.node).batches.empty()) {
        BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
            if (!h.stats(s.node).batches.empty()) return true;
            for (const auto peer : s.peers) {
                const auto poll = last_poll_of(h, s.node, peer);
                if (!poll || poll->poll.header.poll_id <= last) return false;
            }
            return true;
        }, deadline));
        if (!s.host.stats(s.node).batches.empty()) break;
        for (const auto peer : s.peers) {
            const auto record = s.last_poll(peer);
            last = std::max(last, record->poll.header.poll_id);
            s.host.inject(s.node, peer, match_reply(record->poll, record->candidates));
        }
    }
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

BOOST_AUTO_TEST_CASE(T34_derived_limits_and_reply_room_by_hand) {
    struct Row {
        std::uint64_t m, f, q, p, claims, ceiling;
    };
    for (const auto row : {Row{1, 136, 16, 34, 16, 9}, Row{112, 1024, 16, 256, 32, 64}, Row{128, 1152, 18, 288, 36, 64}}) {
        Limits limits;
        BOOST_REQUIRE(v537::derive_at_k37(row.m, 1024, 0, 0, limits) == ApiError::ok);
        BOOST_CHECK_EQUAL(limits.max_failure_marks, row.f);
        BOOST_CHECK_EQUAL(limits.max_donor_failure_marks, row.q);
        BOOST_CHECK_EQUAL(limits.max_pending, row.p);
        BOOST_CHECK_EQUAL(limits.max_donor_claims, row.claims);
        BOOST_CHECK_EQUAL((row.f + row.q - 1) / row.q, row.ceiling);
        BOOST_CHECK_EQUAL(limits.max_cells, max_cells_of(row.m));
        BOOST_CHECK_EQUAL(reply_cell_room(limits, 0), room_of(row.m, 0));
        BOOST_CHECK_EQUAL(reply_cell_room(limits, row.m), room_of(row.m, row.m));
    }
    // §12: at maximum M the room stays at least 4, since |X|<=M.
    Limits maximum;
    BOOST_REQUIRE(v537::derive_at_k37(262112, 1024, 0, 0, maximum) == ApiError::ok);
    BOOST_CHECK_EQUAL(maximum.max_cells, 74892U);
    BOOST_CHECK_EQUAL(reply_cell_room(maximum, 0), 74892U);
    BOOST_CHECK_EQUAL(reply_cell_room(maximum, 262112), 4U);
}
// Mutation: reserving exactly max_cells loses the one probe index above the prefix from M=131071; reserving it below wastes nothing but mis-states the bound.
BOOST_AUTO_TEST_CASE(T34_cached_cells_reach_max_cells_plus_one_only_from_m_131071) {
    // By hand: max_cells caps at 74892 from M=1107. The probe indices below it stay in the prefix,
    // and 2^17-1=131071 is the first at or above it. 2^18-1 exceeds the largest M, 262112.
    struct Row {
        std::uint64_t m, cached;
    };
    for (const auto row : {Row{128, 12289}, Row{131070, 74892}, Row{131071, 74893}, Row{262112, 74893}}) {
        Limits limits;
        BOOST_REQUIRE(v537::derive_at_k37(row.m, 1024, 0, 0, limits) == ApiError::ok);
        BOOST_CHECK_EQUAL(limits.max_cells, max_cells_of(row.m));
        BOOST_CHECK_EQUAL(limits.max_cached_cells, row.cached);
    }
    // The running node on both sides, with a full set and a probe poll through the whole list.
    for (const std::uint64_t m : {std::uint64_t{131070}, std::uint64_t{131071}}) {
        const auto tip = default_tip();
        TipChanged event;
        event.context = tip.context;
        event.key = tip.key;
        event.seq = 1;
        Ids ids;
        Incarnation incarnation = 1;
        for (std::uint64_t i = 0; i < m; ++i) {
            const auto body = make_body(734900000 + i);
            ids.insert(o::short_id(tip.key.k0, tip.key.k1, body->tx_hash()));
            event.surviving.push_back({body, incarnation++});
        }
        BOOST_REQUIRE_EQUAL(ids.size(), m);
        SnowstormNode node(default_config(m, 0x7348));
        // §8.1 (v5.38): an off node abstains resource_limited to every poll, so 37 peers connect before the tip.
        for (snowstorm::PeerId p = 1; p <= 37; ++p) node.apply(PeerConnected{p, PeerCaps{WIRE_VERSION, 1000, true}}, 0);
        node.apply(event, 0);
        const auto start = node.stats();
        ow::Poll poll;
        poll.header = {start.tip_context, start.epoch, start.prefix_root, 1};
        poll.nonce[0] = 1;
        poll.root[0] = 0x5a;
        poll.set_size = m;
        poll.mode = 1;
        poll.n = 0;
        for (const auto index : ow::probe_list(m)) poll.cells.push_back(snowstorm_oracle::encode(ids, index, index + 1).front());
        BOOST_CHECK_EQUAL(poll.cells.size(), m == 131071 ? 18U : 17U);
        const auto frame = ow::encode(poll);
        // Extension may need refills, and resumes between attempts (§12).
        Time now = 0;
        bool replied = false;
        for (unsigned attempt = 0; attempt < 256 && !replied; ++attempt) {
            const auto actions = node.apply(WireMessage{1, frame}, now);
            const auto sends = sends_in(actions);
            BOOST_REQUIRE_EQUAL(sends.size(), 1U);
            const auto parsed = ow::parse(sends[0].bytes);
            BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
            replied = !std::holds_alternative<ow::Abstain>(*parsed.message);
            now += 1000000;
        }
        BOOST_CHECK(replied);
        const auto after = node.stats();
        const auto cached = max_cells_of(m) + (m >= 131071 ? 1 : 0);
        BOOST_CHECK_EQUAL(after.limits.max_cached_cells, cached);
        bool cell_capacity_named = false;
        for (const auto &allocation : after.allocations) {
            BOOST_CHECK_LE(allocation.live_records, allocation.maximum_records);
            if (allocation.maximum_records == cached) cell_capacity_named = true;
        }
        BOOST_CHECK(cell_capacity_named);
    }
}
// Mutation: charging after the peel lets an unpayable poll do the work; never refunding the room part drains an honest peer in two polls.
BOOST_AUTO_TEST_CASE(T34_charge_before_work_and_refund_after_reply) {
    const auto c = make_body(734001);
    Scripted s(0x7340, 1, 128, {c});
    const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
    const auto id = s.host.id_of(s.node, c);
    const auto peer = s.peers[0];
    const auto start = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(peer_of(start, peer).responder_budget, c_of(128));
    BOOST_CHECK_EQUAL(start.node_responder_budget, NODE_BURST);

    // Steps 1 to 3 come before step 4: nothing here is charged.
    auto wrong_tip = poll_over(start, {id}, 1, 1);
    wrong_tip.header.tip[0] ^= 1;
    s.host.inject(s.node, peer, ow::encode(wrong_tip));
    BOOST_CHECK(abstained(reply_to(s, peer), ow::TIP_MISMATCH));
    auto wrong_prefix = poll_over(start, {id}, 1, 2);
    wrong_prefix.header.prefix[0] ^= 1;
    s.host.inject(s.node, peer, ow::encode(wrong_prefix));
    BOOST_CHECK(abstained(reply_to(s, peer), ow::PREFIX_MISMATCH));
    auto malformed = ow::encode(poll_over(start, {id}, 1, 3));
    malformed.push_back(0);
    s.host.inject(s.node, peer, malformed);
    auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(peer_of(after, peer).responder_budget, c_of(128));
    BOOST_CHECK_EQUAL(after.node_responder_budget, NODE_BURST);

    // A REPLY_MATCH: no cells sent, so the net charge is base + raw + m.
    auto matching = poll_over(start, {id}, 1, 4);
    matching.root = oracle_root({key_of(c)});
    s.host.inject(s.node, peer, ow::encode(matching));
    BOOST_CHECK(std::holds_alternative<ow::Match>(reply_to(s, peer)));
    after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(peer_of(after, peer).responder_budget, c_of(128) - 66);
    BOOST_CHECK_EQUAL(after.node_responder_budget, NODE_BURST - 66);

    // A fallback: three unknowns in one cell. Cells sent are not refunded. Extension work is
    // charged as it runs, so this is a bound rather than an exact balance.
    const auto peer_before = peer_of(after, peer).responder_budget;
    s.host.inject(s.node, peer, ow::encode(poll_over(after, {id, 11, 22, 33}, 1, 5)));
    const auto fallback = reply_to(s, peer);
    const auto *reply = std::get_if<ow::Reply>(&fallback);
    BOOST_REQUIRE(reply != nullptr);
    const auto sent = reply->cells.size();
    const auto charged = peer_before - peer_of(s.host.stats(s.node), peer).responder_budget;
    BOOST_CHECK_GE(charged, 64 + 1 + 1 + sent);
    BOOST_CHECK_LT(charged, 64 + 1 + 1 + room_of(128, 0));
}
// Mutation: checking only the peer bucket lets many peers exceed the node's; charging one bucket on a refused poll leaks allowance.
BOOST_AUTO_TEST_CASE(T34_both_buckets_are_checked_and_neither_charged_on_refusal) {
    const auto c = make_body(734002);
    const std::uint64_t unknown = 77;
    {
        // The peer bucket runs out. Each MATCH nets 66, and a poll needs 12355 available.
        // After k polls the balance is 24770-66k, so 188 leaves 12362, the 189th still pays and
        // leaves 12296, and the 190th cannot.
        Scripted s(0x7341, 1, 128, {c});
        const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
        const auto id = s.host.id_of(s.node, c);
        const auto peer = s.peers[0];
        for (PollId i = 1; i <= 189; ++i) {
            auto poll = poll_over(s.host.stats(s.node), {id}, 1, i);
            poll.root = oracle_root({key_of(c)});
            s.host.inject(s.node, peer, ow::encode(poll));
            BOOST_REQUIRE(std::holds_alternative<ow::Match>(reply_to(s, peer)));
        }
        const auto drained = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(peer_of(drained, peer).responder_budget, 12296U);
        BOOST_CHECK_EQUAL(drained.node_responder_budget, NODE_BURST - 189 * 66);
        s.host.inject(s.node, peer, ow::encode(poll_over(drained, {id, unknown}, 1, 190)));
        BOOST_CHECK(abstained(reply_to(s, peer), ow::RESOURCE_LIMITED));
        const auto refused = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(peer_of(refused, peer).responder_budget, 12296U);
        BOOST_CHECK_EQUAL(refused.node_responder_budget, drained.node_responder_budget);
        // Charged before any work: no peel, no record and no fetch.
        BOOST_CHECK(refused.last_call.decodes.empty());
        BOOST_CHECK(refused.records.empty());
        BOOST_CHECK(s.host.ledger(s.node).fetches.empty());
        // Refill caps at each burst: 16C per second tops up 4C within one second. A node reads no
        // clock (§1.1), so the next poll is what shows it: one MATCH nets 66 from each full bucket.
        s.host.run_for(1000000);
        auto match = poll_over(s.host.stats(s.node), {id}, 1, 191);
        match.root = oracle_root({key_of(c)});
        s.host.inject(s.node, peer, ow::encode(match));
        BOOST_REQUIRE(std::holds_alternative<ow::Match>(reply_to(s, peer)));
        const auto refilled = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(peer_of(refilled, peer).responder_budget, 4 * c_of(128) - 66);
        BOOST_CHECK_EQUAL(refilled.node_responder_budget, NODE_BURST - 66);
    }
    {
        // The node bucket cannot pay: the peer is not charged either.
        Scripted s(0x7342, 1, 128, {c}, [](Config &config) {
            config.responder_budget.node_units_per_second = 1;
            config.responder_budget.node_burst_units = 100;
        });
        const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
        const auto peer = s.peers[0];
        const auto id = s.host.id_of(s.node, c);
        s.host.inject(s.node, peer, ow::encode(poll_over(s.host.stats(s.node), {id, unknown}, 1, 1)));
        BOOST_CHECK(abstained(reply_to(s, peer), ow::RESOURCE_LIMITED));
        const auto after = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(peer_of(after, peer).responder_budget, c_of(128));
        BOOST_CHECK_EQUAL(after.node_responder_budget, 100U);
        BOOST_CHECK(s.host.ledger(s.node).fetches.empty());
    }
}
// Mutation: a per-peer-only limiter lets the third peer through.
BOOST_AUTO_TEST_CASE(T34_distinct_peers_cannot_exceed_the_node_bucket) {
    const auto c = make_body(734003);
    // Burst 12455: first MATCH leaves 12389, second 12323, and 12323 cannot pay 12355.
    Scripted s(0x7343, MIN_PEERS, 128, {c}, [](Config &config) {
        config.responder_budget.node_units_per_second = 1;
        config.responder_budget.node_burst_units = 12455;
    });
    const auto id = s.host.id_of(s.node, c);
    for (std::size_t i = 0; i < MIN_PEERS; ++i) {
        auto poll = poll_over(s.host.stats(s.node), {id}, 1, i + 1);
        poll.root = oracle_root({key_of(c)});
        s.host.inject(s.node, s.peers[i], ow::encode(poll));
        if (i < 2) BOOST_CHECK(std::holds_alternative<ow::Match>(reply_to(s, s.peers[i])));
        else BOOST_CHECK(abstained(reply_to(s, s.peers[i]), ow::RESOURCE_LIMITED));
    }
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(after.node_responder_budget, 12323U);
    BOOST_CHECK_EQUAL(peer_of(after, s.peers[0]).responder_budget, c_of(128) - 66);
    BOOST_CHECK_EQUAL(peer_of(after, s.peers[1]).responder_budget, c_of(128) - 66);
    BOOST_CHECK_EQUAL(peer_of(after, s.peers[2]).responder_budget, c_of(128));
}
// Mutation: a new connection starting at burst, not C, buys eight maximal polls per reconnect.
BOOST_AUTO_TEST_CASE(T34_new_connection_starts_at_c_and_reconnect_buys_one_poll) {
    // With raw=M and m=max_cells the upfront cost is exactly C: 64+128+12289+12289=24770.
    const auto bodies = make_bodies(734100, 128);
    Scripted s(0x7344, 1, 128, bodies);
    const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
    Ids ids;
    std::set<TxKey> keys;
    for (const auto &body : bodies) {
        ids.insert(s.host.id_of(s.node, body));
        keys.insert(key_of(body));
    }
    const auto maximal = [&](PollId id) {
        auto poll = poll_over(s.host.stats(s.node), ids, max_cells_of(128), id);
        poll.root = oracle_root(keys);
        return ow::encode(poll);
    };
    const auto first = s.peers[0];
    BOOST_CHECK_EQUAL(peer_of(s.host.stats(s.node), first).responder_budget, c_of(128));
    s.host.inject(s.node, first, maximal(1));
    BOOST_CHECK(std::holds_alternative<ow::Match>(reply_to(s, first)));
    BOOST_CHECK_EQUAL(peer_of(s.host.stats(s.node), first).responder_budget, c_of(128) - (64 + 128 + max_cells_of(128)));
    s.host.inject(s.node, first, maximal(2));
    BOOST_CHECK(abstained(reply_to(s, first), ow::RESOURCE_LIMITED));

    s.host.disconnect_peer(s.node, first);
    const auto second = s.host.connect_wire(s.node, silent_peer());
    BOOST_CHECK_EQUAL(peer_of(s.host.stats(s.node), second).responder_budget, c_of(128));
    s.host.inject(s.node, second, maximal(3));
    BOOST_CHECK(std::holds_alternative<ow::Match>(reply_to(s, second)));
    s.host.inject(s.node, second, maximal(4));
    BOOST_CHECK(abstained(reply_to(s, second), ow::RESOURCE_LIMITED));
}
// Mutation: keeping the room part on a mid-extension abstention, or restarting the extension from zero, fails the bounds.
BOOST_AUTO_TEST_CASE(T34_mid_extension_abstention_refunds_room_and_resumes) {
    // §12 fixes no exact extension units, so this asserts its stated bounds. A fresh connection
    // holds exactly C, the cost of this maximal poll, so nothing is left to pay for extension.
    const auto bodies = make_bodies(734300, 128);
    const auto maximal_poll = [&](Scripted &s, PollId id) {
        Ids ids;
        for (const auto &body : bodies) ids.insert(s.host.id_of(s.node, body));
        return ow::encode(poll_over(s.host.stats(s.node), ids, max_cells_of(128), id));
    };
    const std::uint64_t kept = 64 + 128 + max_cells_of(128);
    // A twin with an unlimited allowance measures the whole work, charged in one step.
    Scripted twin(0x7345, 1, 128, bodies, [](Config &config) {
        config.responder_budget.peer_units_per_second = std::uint64_t{1} << 40;
        config.responder_budget.peer_burst_units = std::uint64_t{1} << 40;
        config.responder_budget.node_units_per_second = std::uint64_t{1} << 40;
        config.responder_budget.node_burst_units = std::uint64_t{1} << 40;
    });
    const auto twin_quorum = silent_peers(twin.host, twin.node); // §8.1: 37 more pollable peers, so the node is on.
    // The node reads no clock (§1.1), so a first poll is what brings in the refill.
    twin.host.run_for(1000000);
    // A one-cell poll reads only the cached prefix, so the maximal poll below is still the first.
    Ids twin_ids;
    for (const auto &body : bodies) twin_ids.insert(twin.host.id_of(twin.node, body));
    twin.host.inject(twin.node, twin.peers[0], ow::encode(poll_over(twin.host.stats(twin.node), twin_ids, 1, 1)));
    (void)reply_to(twin, twin.peers[0]);
    const auto twin_before = peer_of(twin.host.stats(twin.node), twin.peers[0]).responder_budget;
    twin.host.inject(twin.node, twin.peers[0], maximal_poll(twin, 2));
    const auto twin_reply = reply_to(twin, twin.peers[0]);
    BOOST_REQUIRE(!std::holds_alternative<ow::Abstain>(twin_reply));
    const auto twin_cells = std::holds_alternative<ow::Reply>(twin_reply) ? std::get<ow::Reply>(twin_reply).cells.size() : 0;
    const auto whole_work = twin_before - peer_of(twin.host.stats(twin.node), twin.peers[0]).responder_budget - kept - twin_cells;

    Scripted s(0x7345, 1, 128, bodies);
    const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
    const auto peer = s.peers[0];
    const auto node_before = s.host.stats(s.node).node_responder_budget;
    s.host.inject(s.node, peer, maximal_poll(s, 1));
    const auto reply = reply_to(s, peer);
    const auto after = s.host.stats(s.node);
    if (!std::holds_alternative<ow::Abstain>(reply)) {
        // Everything was cached already, which the contract allows: nothing to extend.
        BOOST_CHECK_EQUAL(whole_work, 0U);
        return;
    }
    BOOST_CHECK(abstained(reply, ow::RESOURCE_LIMITED));
    // The balance stopped at zero, then the whole room part came back, and only that.
    BOOST_CHECK_EQUAL(peer_of(after, peer).responder_budget, room_of(128, 0));
    BOOST_CHECK_GE(node_before - after.node_responder_budget, kept);
    // Repeated polls make progress, and total extension work stays near one run of it.
    std::uint64_t attempts = 1, total_work = 0;
    bool finished = false;
    for (PollId id = 2; id < 200 && !finished; ++id) {
        // 100 ms refills 1.6C (§12), which pays for the poll. The node reads no clock (§1.1), so
        // the balance it is about to use comes from arithmetic and not from Stats.
        s.host.run_for(100000);
        const auto balance = std::min(4 * c_of(128), peer_of(s.host.stats(s.node), peer).responder_budget + 16 * c_of(128) / 10);
        ++attempts;
        s.host.inject(s.node, peer, maximal_poll(s, id));
        const auto next = reply_to(s, peer);
        const auto spent = balance + room_of(128, 0) - peer_of(s.host.stats(s.node), peer).responder_budget;
        const auto upfront = kept + room_of(128, 0);
        if (std::holds_alternative<ow::Abstain>(next)) {
            total_work += spent >= upfront ? spent - upfront : 0;
        } else {
            const auto cells = std::holds_alternative<ow::Reply>(next) ? std::get<ow::Reply>(next).cells.size() : 0;
            const auto charged = balance - peer_of(s.host.stats(s.node), peer).responder_budget;
            total_work += charged >= kept + cells ? charged - kept - cells : 0;
            finished = true;
        }
    }
    BOOST_CHECK(finished);
    BOOST_CHECK_LE(total_work, whole_work + whole_work / 2 + attempts * 128);
}
// Mutation: staging or caching an extension for a historical state fails the byte check; a charge beyond the poll's cost fails the exact balance.
BOOST_AUTO_TEST_CASE(T34_historical_service_stages_nothing) {
    const auto c = make_body(734004);
    Scripted s(0x7346, MIN_PEERS, 128, {c});
    freeze_by_matching(s);
    const auto fresh = s.host.connect_wire(s.node, silent_peer());
    const auto before = s.host.stats(s.node);
    BOOST_REQUIRE_EQUAL(before.batches.size(), 1U);
    BOOST_CHECK_EQUAL(peer_of(before, fresh).responder_budget, c_of(128));
    const auto id = s.host.id_of(s.node, c);
    // Epoch 1's retained state: raw {c}, and a root different from ρ(O_1), so it encodes E_1
    // afresh. Its encoding is covered by the poll's own cost.
    auto poll = poll_over(before, {id}, 64, 1);
    poll.header.epoch = 1;
    poll.header.prefix = oracle_root({});
    s.host.inject(s.node, fresh, ow::encode(poll));
    const auto reply = reply_to(s, fresh);
    BOOST_REQUIRE(std::holds_alternative<ow::Diff>(reply));
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(peer_of(after, fresh).responder_budget, c_of(128) - (64 + 1 + 64));
    BOOST_CHECK_EQUAL(after.total_requested_bytes, before.total_requested_bytes);
    // A historical responder never fetches.
    const auto fetches_before = s.host.ledger(s.node).fetches.size();
    s.host.inject(s.node, fresh, ow::encode([&] {
        auto extra = poll_over(after, {id, 99}, 1, 2);
        extra.header.epoch = 1;
        extra.header.prefix = oracle_root({});
        return extra;
    }()));
    BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches_before);
    BOOST_CHECK(s.host.stats(s.node).records.empty());
}
// Mutation: counting a cached ID as one record understates memory by the schedule row.
BOOST_AUTO_TEST_CASE(T34_byte_accounting_counts_item_and_schedule_records_per_id) {
    const auto measure = [](std::size_t count) {
        const auto bodies = make_bodies(734500, count);
        Scripted s(0x7347, 1, 128, bodies);
        const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
        Ids ids;
        for (const auto &body : bodies) ids.insert(s.host.id_of(s.node, body));
        // A fallback makes the responder encode, so the IDs are in the sketch cache.
        ids.insert({101, 102, 103});
        s.host.inject(s.node, s.peers[0], ow::encode(poll_over(s.host.stats(s.node), ids, 1, 1)));
        std::map<std::string, std::uint64_t> records;
        for (const auto &allocation : s.host.stats(s.node).allocations) records[std::string(allocation.resource)] = allocation.live_records;
        return records;
    };
    const auto small = measure(8), large = measure(16);
    unsigned per_id_resources = 0;
    for (const auto &[resource, count] : large) {
        if (small.contains(resource) && count >= small.at(resource) + 8) ++per_id_resources;
    }
    // At least the item record and the schedule row. §12 calls the slot table a share of the
    // row's accounting and names no resource for it, so it cannot be counted apart here.
    BOOST_CHECK_GE(per_id_resources, 2U);
}
// Mutation: no quota lets one peer fill the mark tables and suspend the node; a repeated report penalizes twice.
BOOST_AUTO_TEST_CASE(T35_one_peer_fabricating_ids_stops_at_quota_with_one_report) {
    const auto c = make_body(735001);
    Scripted s(0x7350, MIN_PEERS, 128, {c});
    const auto attacker = s.peers[0];
    for (std::uint64_t i = 0; i < 30; ++i) claim(s, c, attacker, 0x1000 + i, i + 1);
    const auto after = s.host.stats(s.node);
    const auto &charged = peer_of(after, attacker);
    // Two marks per not_found, so the ninth reaches Q=18, and every later claim is refused.
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, attacker), 9U);
    BOOST_CHECK_EQUAL(charged.fault_marks_charged, 18U);
    BOOST_CHECK_EQUAL(charged.refusal_marks_charged, 0U);
    BOOST_CHECK(charged.over_quota);
    BOOST_CHECK_EQUAL(after.probation.size(), 9U);
    BOOST_CHECK_EQUAL(after.counters.donor_quota_refusals, 21U);
    BOOST_CHECK_EQUAL(count_reports(s.host, s.node, Misbehavior::failure_quota), 1U);
    BOOST_CHECK_EQUAL(count_reports(s.host, s.node, Misbehavior::body_not_found), 9U);
    BOOST_CHECK(!after.suspended_unadmitted);
    // Another connection is unaffected.
    const auto other = peer_of(after, s.peers[1]);
    BOOST_CHECK(!other.over_quota);
    claim(s, c, s.peers[1], 0x2000, 1);
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, s.peers[1]), 1U);
}
// Mutation: charges that survive a tip permanently mute an honest peer with occasional not_found.
BOOST_AUTO_TEST_CASE(T35_charges_and_flag_reset_at_tip) {
    const auto c = make_body(735002);
    Scripted s(0x7351, MIN_PEERS, 128, {c});
    const auto peer = s.peers[0];
    for (std::uint64_t i = 0; i < 12; ++i) claim(s, c, peer, 0x3000 + i, i + 1);
    BOOST_REQUIRE(peer_of(s.host.stats(s.node), peer).over_quota);
    const auto fetches_before = fetches_from(s.host, s.node, peer);
    s.host.change_tip(s.node, tip_with({c}, 1));
    const auto reset = s.host.stats(s.node);
    const auto &view = peer_of(reset, peer);
    BOOST_CHECK(!view.over_quota);
    BOOST_CHECK_EQUAL(view.fault_marks_charged, 0U);
    BOOST_CHECK_EQUAL(view.refusal_marks_charged, 0U);
    BOOST_CHECK(reset.probation.empty());
    claim(s, c, peer, 0x4000, 100);
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, peer), fetches_before + 1);
    // At most once per tip per connection: a second tip's quota reports once more.
    for (std::uint64_t i = 1; i < 20; ++i) claim(s, c, peer, 0x4000 + i, 100 + i);
    BOOST_CHECK(peer_of(s.host.stats(s.node), peer).over_quota);
    BOOST_CHECK_EQUAL(count_reports(s.host, s.node, Misbehavior::failure_quota), 2U);
}
// Mutation: reporting a quota reached with refusals lets an attacker splitting spends get honest relays penalized.
BOOST_AUTO_TEST_CASE(T35_refusal_marks_reach_quota_without_a_report) {
    const auto c = make_body(735003);
    const auto refuse = [](Scripted &s, PeerId peer, const TxHandle &body) {
        BodyRule rule;
        rule.status = BodyStatus::refused;
        rule.binding = BodyBinding::matched;
        rule.body = body;
        s.host.body_rule(s.node, peer, s.host.id_of(s.node, body), rule);
    };
    {
        Scripted s(0x7352, MIN_PEERS, 128, {c});
        const auto peer = s.peers[0];
        const auto bodies = make_bodies(735100, 25);
        for (std::size_t i = 0; i < bodies.size(); ++i) {
            refuse(s, peer, bodies[i]);
            claim(s, c, peer, s.host.id_of(s.node, bodies[i]), i + 1);
        }
        const auto after = s.host.stats(s.node);
        const auto &view = peer_of(after, peer);
        BOOST_CHECK_EQUAL(view.refusal_marks_charged, 18U);
        BOOST_CHECK_EQUAL(view.fault_marks_charged, 0U);
        BOOST_CHECK(view.over_quota);
        BOOST_CHECK_EQUAL(after.local_rejected.size(), 18U);
        BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, peer), 18U);
        BOOST_CHECK_EQUAL(after.counters.donor_quota_refusals, 7U);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    }
    {
        // A mixture reaches Q together, but fault marks alone do not: 16 faults plus 2 refusals.
        Scripted s(0x7353, MIN_PEERS, 128, {c});
        const auto peer = s.peers[0];
        for (std::uint64_t i = 0; i < 8; ++i) claim(s, c, peer, 0x5000 + i, i + 1);
        const auto bodies = make_bodies(735200, 2);
        for (std::size_t i = 0; i < 2; ++i) {
            refuse(s, peer, bodies[i]);
            claim(s, c, peer, s.host.id_of(s.node, bodies[i]), 100 + i);
        }
        const auto after = s.host.stats(s.node);
        BOOST_CHECK(peer_of(after, peer).over_quota);
        BOOST_CHECK_EQUAL(count_reports(s.host, s.node, Misbehavior::failure_quota), 0U);
        BOOST_CHECK_EQUAL(count_reports(s.host, s.node, Misbehavior::body_not_found), 8U);
    }
}
// Mutation: charging records to no one lets one peer fill P with live claims.
BOOST_AUTO_TEST_CASE(T35_max_donor_claims_stops_one_peer_filling_pending) {
    const auto c = make_body(735004);
    Scripted s(0x7354, MIN_PEERS, 128, {c});
    const auto attacker = s.peers[0];
    // Outcomes come far later, so each record stays live.
    for (std::uint64_t i = 0; i < 100; ++i) {
        const ShortId x = 0x6000 + i;
        BodyRule rule;
        rule.status = BodyStatus::not_found;
        rule.binding = BodyBinding::unbound;
        rule.result_delay = 1000000000;
        s.host.body_rule(s.node, attacker, x, rule);
        claim(s, c, attacker, x, i + 1);
    }
    const auto after = s.host.stats(s.node);
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, attacker), 36U);
    BOOST_CHECK_EQUAL(peer_of(after, attacker).claims_charged, 36U);
    BOOST_CHECK_EQUAL(after.records.size(), 36U);
    BOOST_CHECK_EQUAL(after.counters.donor_quota_refusals, 64U);
    BOOST_CHECK_LT(after.records.size(), after.limits.max_pending);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
    // The limit is per first donor, so another peer can still claim.
    claim(s, c, s.peers[1], 0x7000, 1);
    BOOST_CHECK_EQUAL(fetches_from(s.host, s.node, s.peers[1]), 1U);
}
// Mutation: a global mark counter instead of a per-connection one lets an attacker block recovery from honest peers.
BOOST_AUTO_TEST_CASE(T35_worked_case_completes_through_other_peers) {
    // §5.7's shape at N1: it holds c and lacks x. Peers hold both, and a wire peer fabricates. §8.1 (v5.37): 38 nodes,
    // so every node is on at K=37.
    constexpr NodeId nodes = MIN_NODES;
    const auto c = make_body(735005), x = make_body(735006);
    Host h(0x7355);
    h.add_node(default_config(128, 1), tip_with({c}));
    for (NodeId n = 1; n < nodes; ++n) h.add_node(default_config(128, 1 + n), tip_with({c, x}));
    for (NodeId a = 0; a < nodes; ++a) {
        for (NodeId b = a + 1; b < nodes; ++b) h.connect(a, b);
    }
    const auto attacker = h.connect_wire(0, silent_peer());
    const auto start = h.stats(0);
    // One cell decodes at most two differences (§4.4), so a usable poll stays within two of the
    // node's raw set for as long as the node recovers x: it names c, x and one fabricated ID.
    const Ids shared{h.id_of(0, c), h.id_of(0, x)};
    for (std::uint64_t i = 0; i < 40; ++i) {
        Ids claimed = shared;
        claimed.insert(0x8000 + i);
        h.send_wire(0, attacker, ow::encode(poll_over(start, claimed, 1, i + 1)), static_cast<Time>(i * 200));
    }
    BOOST_REQUIRE(h.run_until([](const Host &host) { return converged_frozen(host); }, 240000000, 6000000));
    const auto after = h.stats(0);
    BOOST_CHECK(peer_of(after, attacker).over_quota);
    BOOST_CHECK(h.truth(0).contains(h.id_of(0, x)));
    BOOST_CHECK_EQUAL(count_reports(h, 0, Misbehavior::failure_quota), 1U);
    BOOST_CHECK(!after.suspended_unadmitted);
    // x froze, in whichever batch, and didn't just arrive. §8.1's peers keep it while N1 lacks it.
    const auto &batches = h.ledger(0).frozen;
    BOOST_CHECK(std::any_of(batches.begin(), batches.end(), [&](const Frozen &f) {
        return std::any_of(f.batch.begin(), f.batch.end(), [&](const FrozenEntry &e) { return e.key == key_of(x); });
    }));
    h.audit();
}
// Mutation: a ceiling reachable by fewer than ceil(F/Q) connections would let one attacker suspend recovery.
BOOST_AUTO_TEST_CASE(T35_global_ceiling_needs_ceil_f_over_q_peer_ids) {
    const auto c = make_body(735007);
    {
        // M=1: refusals make one mark each, so 8 peers at Q=16 hold 128 of F=136, and the
        // ninth peer reaches the ceiling after 8 more.
        Scripted s(0x7356, 9, 1, {c});
        const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
        const auto bodies = make_bodies(735300, 9 * 16);
        std::size_t next = 0;
        PollId poll_id = 1;
        const auto refused_claims = [&](PeerId peer, std::size_t count) {
            for (std::size_t i = 0; i < count; ++i) {
                const auto &body = bodies.at(next++);
                BodyRule rule;
                rule.status = BodyStatus::refused;
                rule.binding = BodyBinding::matched;
                rule.body = body;
                const auto id = s.host.id_of(s.node, body);
                s.host.body_rule(s.node, peer, id, rule);
                claim(s, c, peer, id, poll_id++);
            }
        };
        for (std::size_t p = 0; p < 8; ++p) refused_claims(s.peers[p], 16);
        auto view = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(view.local_rejected.size(), 128U);
        BOOST_CHECK(!view.suspended_unadmitted);
        refused_claims(s.peers[8], 8);
        view = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(view.local_rejected.size(), 136U);
        BOOST_CHECK(view.suspended_unadmitted);
        // §7.1 row 6: no new unadmitted claim or fetch, and no mark was evicted.
        const auto fetches_before = s.host.ledger(s.node).fetches.size();
        claim(s, c, s.peers[8], 0x9000, poll_id++);
        BOOST_CHECK_EQUAL(s.host.ledger(s.node).fetches.size(), fetches_before);
        BOOST_CHECK_EQUAL(s.host.stats(s.node).local_rejected.size(), 136U);
    }
    {
        // Not_found makes one probation mark and one unavailable mark: Q=16 is 8 IDs per peer,
        // so each table needs 17 peers, about twice the ceiling above.
        Scripted s(0x7357, 17, 1, {c});
        const auto s_quorum = silent_peers(s.host, s.node); // §8.1: 37 more pollable peers, so the node is on.
        PollId poll_id = 1;
        ShortId next = 0xa000;
        for (std::size_t p = 0; p < 16; ++p) {
            for (unsigned i = 0; i < 8; ++i) claim(s, c, s.peers[p], next++, poll_id++);
        }
        auto view = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(view.probation.size(), 128U);
        BOOST_CHECK(!view.suspended_unadmitted);
        for (unsigned i = 0; i < 8; ++i) claim(s, c, s.peers[16], next++, poll_id++);
        view = s.host.stats(s.node);
        BOOST_CHECK_EQUAL(view.probation.size(), 136U);
        BOOST_CHECK(view.suspended_unadmitted);
    }
}
BOOST_AUTO_TEST_SUITE_END()
