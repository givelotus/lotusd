// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5 §§6.1, 6.5, 6.12 and 8.5: repair frames, the exchange, and one body per bucket (T47 to T51,
// and the new obligations of T11, T12 and T23). The XOR comes from hand-written code here, and frames
// from the independent encoder or hand-written bytes. Starting values are read from Config, not assumed.
#include "../harness/stats_v537.h"
#include "../oracle/common.h"
#include "fixture_v2.h"
#include "peer_script.h"
#include "recovery_support.h"
#include "round_driver.h"
#include "vote_script.h"
#include "wire_literals.h"
#include <stdexcept>

using snowstorm::Byte;
using snowstorm::PeerId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::rounds;
using snowstorm::v2::test::recovery::COLLISION_ID;
using snowstorm::v2::test::recovery::COLLISION_KEY;
using snowstorm::v2::test::recovery::collision_bodies;
using snowstorm::v2::test::recovery::Held;
using snowstorm::Bytes;
namespace o = snowstorm_v2_oracle;
namespace ow = oracle_wire;

namespace {
/** §6.12 (v5.36): Config::repair_serve_interval trails in the contract's headers, so it's detected,
 * and a case that needs it fails with "not declared" until Config has it. */
template <class C> constexpr bool has_serve_interval = requires(C c) { c.repair_serve_interval; };
template <class C = Config> Time serve_interval() {
    if constexpr (has_serve_interval<C>) return C{}.repair_serve_interval;
    else throw std::runtime_error("§6.12 (v5.36): Config::repair_serve_interval isn't declared");
}
constexpr std::uint32_t K37 = 37;
/** §6.12: SipHash-2-4 under the nonce of b || LE64(id) || tx_hash, for b in {3,4}. */
o::Proof16 bucket_xor(const o::Nonce16 &nonce, const std::vector<std::pair<ShortId, TxHash>> &entries) {
    std::uint64_t k0 = 0, k1 = 0;
    for (unsigned i = 0; i < 8; ++i) {
        k0 |= static_cast<std::uint64_t>(nonce[i]) << (8 * i);
        k1 |= static_cast<std::uint64_t>(nonce[8 + i]) << (8 * i);
    }
    std::array<std::uint64_t, 2> out{};
    for (const auto &[id, hash] : entries) {
        for (unsigned b = 0; b < 2; ++b) {
            std::vector<Byte> data;
            data.push_back(static_cast<Byte>(3 + b));
            for (unsigned i = 0; i < 8; ++i) data.push_back(static_cast<Byte>(id >> (8 * i)));
            data.insert(data.end(), hash.begin(), hash.end());
            out[b] ^= o::siphash24(k0, k1, data);
        }
    }
    o::Proof16 proof{};
    for (unsigned b = 0; b < 2; ++b) {
        for (unsigned i = 0; i < 8; ++i) proof[8 * b + i] = static_cast<Byte>(out[b] >> (8 * i));
    }
    return proof;
}
/** A repair responder holding `truth`, by ID then hash. Records what it was asked. */
struct RepairPeer {
    std::vector<std::pair<ShortId, TxHash>> truth;
    std::vector<ow::RepairReq> asked;
    std::vector<PeerId> asked_by;
    std::function<void(ow::RepairReply &)> tamper;
    std::size_t silent_from{SIZE_MAX};
    ow::RepairReply answer(const ow::RepairReq &request) {
        ow::RepairReply reply;
        reply.header = request.header;
        reply.root_vote = request.root;
        for (const auto &range : request.ranges) {
            std::vector<std::pair<ShortId, TxHash>> inside;
            for (const auto &entry : truth) {
                if (entry.first >= range.lo && entry.first <= range.hi) inside.push_back(entry);
            }
            ow::RepairRangeReply row;
            // §6.12: the count is of candidate IDs. A hash list is the bodies under one.
            std::set<ShortId> ids;
            for (const auto &entry : inside) ids.insert(entry.first);
            row.count = ids.size();
            row.xor_value = bucket_xor(request.nonce, inside);
            if (range.lo == range.hi) {
                for (const auto &entry : inside) row.hashes.push_back(entry.second);
            }
            reply.ranges.push_back(std::move(row));
        }
        if (tamper) tamper(reply);
        return reply;
    }
};
/** Answers REPAIR_REQ through `peer` and swallows everything else. */
WireHandler repair_handler(std::shared_ptr<RepairPeer> peer) {
    return [peer](const WireInput &input) -> std::vector<WireReply> {
        const auto parsed = ow::parse(input.bytes);
        if (parsed.verdict != ow::Verdict::ok) return {};
        const auto *request = std::get_if<ow::RepairReq>(&*parsed.message);
        if (!request) return {};
        peer->asked.push_back(*request);
        peer->asked_by.push_back(input.peer);
        if (peer->asked.size() > peer->silent_from) return {};
        return {{ow::encode(ow::Message{peer->answer(*request)}), 100}};
    };
}
/** One node with the collision key, `surviving` at the tip and K=37 at K+1 repair peers. */
struct Rig {
    Host host;
    NodeId node{};
    std::vector<PeerId> peers;
    std::shared_ptr<RepairPeer> repair = std::make_shared<RepairPeer>();
    explicit Rig(std::uint64_t seed, std::vector<TxHandle> surviving, std::uint64_t max_set = 512, const std::function<void(Config &)> &configure = {}) : host(seed) {
        auto tip = default_tip();
        tip.key = COLLISION_KEY;
        tip.surviving = std::move(surviving);
        auto config = default_config(max_set, seed);
        if (configure) configure(config);
        node = host.add_node(std::move(config), tip);
        LinkOptions link;
        link.initial_rtt = 4000000;
        for (std::uint32_t i = 0; i <= K37; ++i) peers.push_back(host.connect_wire(node, repair_handler(repair), link));
    }
    /** A DIFF from the first `reporters` slots that names the same IDs under another root. */
    void report_same_ids(Driver &d, const IdSet &ids, std::uint32_t reporters, std::optional<Root> root = {}) {
        const auto polls = d.polls();
        for (std::uint32_t i = 0; i < polls.size(); ++i) {
            if (i >= reporters) {
                d.send(polls[i], abstain_reply(polls[i].poll, ow::RESOURCE_LIMITED));
                continue;
            }
            auto claim = claimed(ids);
            claim.root = root ? *root : other_root(polls[i].poll.root);
            d.send(polls[i], diff_reply(polls[i], claim));
        }
    }
    /** `reporters` name `root` in a DIFF, and the rest answer MATCH: every slot votes YES on `ids`, so the
     * items stay IN, while no root success forms below `a` matches. */
    void report_with_all_voting_yes(Driver &d, const IdSet &ids, std::uint32_t reporters, const Root &root) {
        const auto polls = d.polls();
        for (std::uint32_t i = 0; i < polls.size(); ++i) {
            if (i >= reporters) {
                d.send(polls[i], match_reply(polls[i].poll, ids));
                continue;
            }
            auto claim = claimed(ids);
            claim.root = root;
            d.send(polls[i], diff_reply(polls[i], claim));
        }
    }
};
ow::Header header_of(const Stats &stats, std::uint64_t poll_id) {
    ow::Header header;
    header.tip = stats.tip_context;
    header.epoch = stats.epoch;
    header.prefix = stats.prefix_root;
    header.poll_id = poll_id;
    return header;
}
std::uint32_t trigger_of(std::uint32_t k) { return std::max<std::uint32_t>(2, (k + 7) / 8); }
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: reordering any REPAIR field, or a width other than the table's, breaks the literal.
// Accepting a frame the structural rules rule out fails its row, against production and the oracle alike.
BOOST_AUTO_TEST_CASE(T11_repair_frames_goldens_and_malformed_rows) {
    using namespace literal;
    const auto request = [](Byte scope, std::vector<std::pair<u64, u64>> ranges, std::optional<u64> count = {}) {
        auto out = header(5);
        for (unsigned i = 0; i < 16; ++i) out.push_back(static_cast<Byte>(i));
        repeat(out, 0xcc, 32);
        out.push_back(scope);
        compact(out, count.value_or(ranges.size()));
        for (const auto &[lo, hi] : ranges) {
            le64(out, lo);
            le64(out, hi);
        }
        return out;
    };
    const auto reply = [](std::vector<std::vector<Byte>> rows, std::optional<u64> count = {}) {
        auto out = header(6);
        repeat(out, 0xdd, 32);
        compact(out, count.value_or(rows.size()));
        for (const auto &row : rows) out.insert(out.end(), row.begin(), row.end());
        return out;
    };
    const auto row = [](u64 count, std::size_t hashes) {
        Bytes out;
        le64(out, count);
        repeat(out, 0xee, 16);
        compact(out, hashes);
        repeat(out, 0x11, 32 * hashes);
        return out;
    };
    const auto parses_alike = [](const Bytes &bytes, bool valid) {
        const auto ours = parse(bytes);
        const auto theirs = ow::parse(bytes);
        BOOST_CHECK_EQUAL(ours.error == ParseError::ok, valid);
        BOOST_CHECK_EQUAL(theirs.verdict == ow::Verdict::ok, valid);
    };
    { // Golden REPAIR_REQ, byte for byte against the independent encoder.
        const auto bytes = request(0, {{5, 9}, {10, 10}});
        BOOST_CHECK_EQUAL(bytes.size(), 82U + 16 + 32 + 1 + 1 + 32);
        const auto parsed = parse(bytes);
        BOOST_REQUIRE(parsed.error == ParseError::ok);
        const auto *message = std::get_if<RepairReq>(&*parsed.message);
        BOOST_REQUIRE(message != nullptr);
        BOOST_CHECK_EQUAL(message->scope, 0U);
        BOOST_REQUIRE_EQUAL(message->ranges.size(), 2U);
        BOOST_CHECK_EQUAL(message->ranges[0].lo, 5U);
        BOOST_CHECK_EQUAL(message->ranges[1].hi, 10U);
        const auto model = ow::parse(bytes);
        BOOST_REQUIRE(model.verdict == ow::Verdict::ok);
        const auto again = ow::encode(*model.message);
        BOOST_CHECK_EQUAL_COLLECTIONS(again.begin(), again.end(), bytes.begin(), bytes.end());
    }
    { // Golden REPAIR_REPLY.
        const auto bytes = reply({row(2, 0), row(3, 4)});
        BOOST_CHECK_EQUAL(bytes.size(), 82U + 32 + 1 + (8 + 16 + 1) + (8 + 16 + 1 + 128));
        const auto parsed = parse(bytes);
        BOOST_REQUIRE(parsed.error == ParseError::ok);
        const auto *message = std::get_if<RepairReply>(&*parsed.message);
        BOOST_REQUIRE(message != nullptr);
        BOOST_REQUIRE_EQUAL(message->ranges.size(), 2U);
        BOOST_CHECK_EQUAL(message->ranges[1].count, 3U);
        BOOST_CHECK_EQUAL(message->ranges[1].hashes.size(), 4U);
        const auto model = ow::parse(bytes);
        BOOST_REQUIRE(model.verdict == ow::Verdict::ok);
        const auto again = ow::encode(*model.message);
        BOOST_CHECK_EQUAL_COLLECTIONS(again.begin(), again.end(), bytes.begin(), bytes.end());
        for (std::size_t n = 83; n < bytes.size(); ++n) parses_alike(Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(n)), false);
    }
    // Requests: at least 1 and at most 16 ranges, lo<=hi, strictly ascending and disjoint, scope 0.
    parses_alike(request(0, {{1, 1}}), true);
    parses_alike(request(1, {{1, 1}}), false); // v5.36: v5's cumulative scope is gone.
    parses_alike(request(2, {{1, 1}}), false);
    parses_alike(request(0, {}), false);
    std::vector<std::pair<std::uint64_t, std::uint64_t>> many;
    for (std::uint64_t i = 0; i < 16; ++i) many.emplace_back(i * 10 + 1, i * 10 + 2);
    parses_alike(request(0, many), true);
    many.emplace_back(1000, 1001);
    parses_alike(request(0, many), false);
    parses_alike(request(0, {{9, 5}}), false);
    parses_alike(request(0, {{5, 9}, {9, 12}}), false);
    parses_alike(request(0, {{10, 12}, {5, 9}}), false);
    // Replies: hash_count at most 4. Whether a nonzero count fits its range needs the request (§6.12).
    parses_alike(reply({row(4, 4)}), true);
    parses_alike(reply({row(5, 5)}), false);
    // Kinds from 7 are the unknown kind.
    for (const auto kind : {Byte{7}, Byte{8}, Byte{255}}) {
        const auto bytes = header(kind);
        parses_alike(bytes, false);
        BOOST_CHECK(parse(bytes).error == ParseError::unknown_kind);
    }
}

// §6.1 v5.36: "Any other mode, including v5's cumulative mode 2, is malformed", and REPAIR_REQ's scope is "0, the selected
// state; any other value is malformed". §6.4 step 1: "A malformed poll draws PeerMisbehaved and no reply", and §6.10 lists
// malformed grammar among the faults, so the request is reported too. Mutation: a parser keeping v5's mode 2 or scope 1
// accepts a row here, and a node serving either sends a reply and reports nothing.
BOOST_AUTO_TEST_CASE(T11_a_poll_with_mode_2_and_a_repair_request_with_scope_1_are_malformed) {
    using namespace literal;
    const auto a = make_body(11360);
    Scripted s(11360, MIN_PEERS, 256, {a});
    const auto stats = s.host.stats(s.node);
    ow::Poll poll;
    poll.header = header_of(stats, 9101);
    poll.nonce.fill(0x36);
    poll.root = stats.working_root;
    poll.set_size = 1;
    poll.mode = 0;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>{s.host.id_of(s.node, a)}, 0, 1);
    auto mode_2 = ow::encode(ow::Message{poll});
    // The mode byte follows the 82-byte header, the nonce, the root and set_size.
    BOOST_REQUIRE_EQUAL(mode_2.at(138), 0U);
    BOOST_REQUIRE(parse(mode_2).error == ParseError::ok);
    mode_2[138] = 2;
    // The same from a valid probe-mode poll, so neither mode's rules can make mode 2 parse.
    poll.mode = 1;
    poll.n = 0;
    auto probe_2 = ow::encode(ow::Message{poll});
    BOOST_REQUIRE_EQUAL(probe_2.at(138), 1U);
    BOOST_REQUIRE(parse(probe_2).error == ParseError::ok);
    probe_2[138] = 2;
    ow::RepairReq request;
    request.header = header_of(stats, 9102);
    request.nonce.fill(0x37);
    request.root = stats.working_root;
    request.scope = 0;
    request.ranges = {{1, ~std::uint64_t{0}}};
    auto scope_1 = ow::encode(ow::Message{request});
    // The scope byte follows the header, the nonce and the root.
    BOOST_REQUIRE_EQUAL(scope_1.at(130), 0U);
    BOOST_REQUIRE(parse(scope_1).error == ParseError::ok);
    scope_1[130] = 1;
    std::size_t peer = 0;
    for (const auto *bytes : {&mode_2, &probe_2, &scope_1}) {
        BOOST_TEST_CONTEXT((bytes == &mode_2 ? "POLL mode 2" : bytes == &probe_2 ? "probe POLL as mode 2" : "REPAIR_REQ scope 1")) {
            BOOST_CHECK(parse(*bytes).error != ParseError::ok);
            BOOST_CHECK(ow::parse(*bytes).verdict == ow::Verdict::malformed);
            const auto target = s.peers[peer++];
            const auto before = reports_against(s.host, s.node, target);
            s.host.inject(s.node, target, *bytes);
            for (const auto &send : sends_in(s.host.last_actions(s.node))) BOOST_CHECK(send.peer != target);
            BOOST_CHECK_EQUAL(reports_against(s.host, s.node, target), before + 1);
        }
    }
}

// Mutation: letting kind 6 or an unknown kind satisfy a round slot closes it, or penalizing either
// fails the report count. A frame of kind 7 must not be parsed.
BOOST_AUTO_TEST_CASE(T23_unknown_kind_and_repair_reply_leave_the_round_slot_open) {
    const auto c = make_body(23900);
    Scripted s(23900, K37, 512, {c}, no_min_time, long_first_round());
    Driver d(s.host, s.node);
    d.await();
    const auto polls = d.polls();
    for (const auto kind : {Byte{6}, Byte{7}, Byte{200}}) {
        BOOST_TEST_CONTEXT("kind " << static_cast<unsigned>(kind)) {
            auto frame = match_reply(polls[0].poll, {s.host.id_of(s.node, c)});
            frame[1] = kind;
            frame.resize(90, 0xee);
            const auto before = s.host.stats(s.node);
            s.host.inject(s.node, polls[0].peer, frame);
            const auto after = s.host.stats(s.node);
            BOOST_CHECK(slot_of(after, polls[0].peer)->state == SlotState::unanswered);
            BOOST_CHECK(s.host.ledger(s.node).reports.empty());
            BOOST_CHECK_EQUAL(after.counters.stale_replies, before.counters.stale_replies + 1);
            BOOST_CHECK(after.last_call.decodes.empty());
        }
    }
}

// Mutation: any repair state or frame on a run with no collision fails the zero counters and frames.
// A trigger below max(2,ceil(K/8)) fires on three reporters, and fails the second arm.
BOOST_AUTO_TEST_CASE(T47_no_repair_frames_or_state_on_ordinary_runs_or_below_the_trigger) {
    {
        std::vector<std::vector<TxHandle>> held(MIN_NODES);
        for (std::uint64_t i = 0; i < 8; ++i) {
            const auto body = make_body(47000 + i);
            for (NodeId n = 0; n < MIN_NODES; ++n) {
                if (n != i % MIN_NODES) held[n].push_back(body);
            }
        }
        Held mesh(47000, held, 256, light());
        std::uint64_t frames = 0;
        mesh.host.observe_actions([&](NodeId, Time, std::string_view, std::span<const Action> actions) {
            for (const auto &action : actions) {
                if (const auto *send = std::get_if<Send>(&action); send && send->bytes.size() > 1 && send->bytes[1] >= ow::REPAIR_REQ) ++frames;
            }
        });
        BOOST_REQUIRE(mesh.host.run_until([](const Host &h) { return h.equal_truth() && converged_frozen(h); }, 60000000));
        BOOST_CHECK_EQUAL(frames, 0U);
        for (NodeId n = 0; n < MIN_NODES; ++n) {
            const auto counters = mesh.host.stats(n).counters;
            BOOST_CHECK_EQUAL(counters.repairs_started + counters.repair_polls + counters.repair_bodies + counters.repair_aborted, 0U);
        }
    }
    const auto [b0, b1] = collision_bodies();
    Rig rig(47100, {b0});
    Driver d(rig.host, rig.node);
    for (unsigned round = 0; round < 3; ++round) {
        d.await();
        rig.report_same_ids(d, {COLLISION_ID}, trigger_of(K37) - 1);
        d.end_round();
    }
    const auto after = rig.host.stats(rig.node);
    BOOST_CHECK_GE(after.counters.same_ids_different_root, trigger_of(K37) - 1);
    BOOST_CHECK_EQUAL(after.counters.repairs_started, 0U);
    BOOST_CHECK(rig.repair->asked.empty());
}

// Mutation: a slot inside K, or a repair voting, moves the round's slots or the counters. Ranges not
// narrowing by subdivision need many more requests. A missed fetch of the twin, or one without its
// expected hash, fails the last checks. Each pass runs at a small and a large set.
BOOST_AUTO_TEST_CASE(T48_narrowing_finds_one_differing_bucket_at_small_and_large_sets) {
    const auto [b0, b1] = collision_bodies();
    for (const std::uint64_t others : {std::uint64_t{0}, std::uint64_t{30}, std::uint64_t{3000}}) {
        BOOST_TEST_CONTEXT("others=" << others) {
            std::vector<TxHandle> surviving{b0};
            for (std::uint64_t i = 0; i < others; ++i) surviving.push_back(make_body(48000 + i));
            Rig rig(48000 + others, surviving, 8192);
            Driver d(rig.host, rig.node);
            IdSet ids;
            // §8.5: one body per bucket contributes, so the peers' candidate under this ID is b1 alone.
            for (const auto &body : surviving) {
                ids.insert(rig.host.id_of(rig.node, body));
                if (body != b0) rig.repair->truth.emplace_back(rig.host.id_of(rig.node, body), body->tx_hash());
            }
            rig.repair->truth.emplace_back(COLLISION_ID, b1->tx_hash());
            std::sort(rig.repair->truth.begin(), rig.repair->truth.end());
            BodyRule rule;
            rule.body = b1;
            for (const auto peer : rig.peers) rig.host.body_rule(rig.node, peer, COLLISION_ID, rule);
            d.await();
            rig.report_same_ids(d, ids, K37);
            BOOST_REQUIRE(rig.host.run_until([&](const Host &h) { return find_body(h.stats(rig.node), key_of(b1)) != nullptr; }, rig.host.now() + 120000000));
            const auto after = rig.host.stats(rig.node);
            BOOST_CHECK_EQUAL(after.counters.repairs_started, 1U);
            BOOST_CHECK_EQUAL(after.counters.repair_bodies, 1U);
            BOOST_CHECK_EQUAL(after.counters.repair_aborted, 0U);
            BOOST_CHECK(observed(after, b1).body_class == BodyClass::active);
            // One item for the ID, and b1 reached it by exact hash.
            BOOST_CHECK_EQUAL(std::count_if(after.items.begin(), after.items.end(), [](const auto &i) { return i.item == COLLISION_ID; }), 1);
            const auto &fetches = rig.host.ledger(rig.node).fetches;
            BOOST_REQUIRE_EQUAL(fetches.size(), 1U);
            BOOST_REQUIRE(fetches.front().expected_tx_hash.has_value());
            BOOST_CHECK(*fetches.front().expected_tx_hash == b1->tx_hash());
            // About log_16 of the set's size requests, each within the frame's own bounds.
            BOOST_CHECK_LE(rig.repair->asked.size(), 6U);
            for (const auto &request : rig.repair->asked) {
                BOOST_CHECK_LE(request.ranges.size(), 16U);
                for (std::size_t i = 1; i < request.ranges.size(); ++i) BOOST_CHECK_LT(request.ranges[i - 1].hi, request.ranges[i].lo);
            }
        }
    }
}

// v5.39 §6.12: "A repair-bound record is separate from the ID's discovery record and from §7.2's one record per ID, holds
// no item, and ends on any outcome but admission: it never waits or becomes `refused`." T48's narrowing fetches b1 by
// its hash; here every donor refuses it by policy, or has none. The record ends at that outcome: no record or refused
// ID under the ID, no fetch from the next donor, b1 untracked and b0's item as it was.
// Mutation: the discovery record's rows make the refusal a refused ID in N, or retry the next donor after not_found.
BOOST_AUTO_TEST_CASE(T48_a_failed_repair_fetch_ends_its_record_which_never_waits_or_is_refused) {
    v539::require_body_txid();
    const auto [b0, b1] = collision_bodies();
    for (const auto status : {BodyStatus::refused, BodyStatus::not_found}) {
        BOOST_TEST_CONTEXT("status " << static_cast<int>(status)) {
            Rig rig(48100 + static_cast<std::uint64_t>(status), {b0});
            Driver d(rig.host, rig.node);
            rig.repair->truth.emplace_back(COLLISION_ID, b1->tx_hash());
            BodyRule rule;
            rule.status = status;
            rule.deliver_admission = false;
            rule.result_delay = 500;
            if (status == BodyStatus::refused) {
                rule.binding = BodyBinding::matched;
                rule.body_tx_hash = b1->tx_hash();
                rule.refusal = RefusalReason::policy;
            } else {
                rule.binding = BodyBinding::unbound;
            }
            for (const auto peer : rig.peers) rig.host.body_rule(rig.node, peer, COLLISION_ID, rule);
            const auto item = *find_item(rig.host.stats(rig.node), COLLISION_ID);
            d.await();
            rig.report_same_ids(d, {COLLISION_ID}, K37);
            BOOST_REQUIRE(rig.host.run_until([&](const Host &h) { return fetches_of(h, rig.node, COLLISION_ID) != 0; }, rig.host.now() + 120000000));
            const auto &fetch = rig.host.ledger(rig.node).fetches.back();
            BOOST_REQUIRE(fetch.expected_tx_hash == b1->tx_hash());
            rig.host.run_for(2000);
            const auto after = rig.host.stats(rig.node);
            BOOST_CHECK_EQUAL(fetches_of(rig.host, rig.node, COLLISION_ID), 1U);
            BOOST_CHECK(find_record(after, COLLISION_ID) == nullptr);
            if (const auto ids = v537::refused_ids(after)) BOOST_CHECK(!holds(*ids, COLLISION_ID));
            BOOST_CHECK(find_body(after, key_of(b1)) == nullptr);
            BOOST_REQUIRE(find_body(after, key_of(b0)) != nullptr);
            const auto *kept = find_item(after, COLLISION_ID);
            BOOST_REQUIRE(kept != nullptr);
            BOOST_CHECK(kept->preference == item.preference);
            BOOST_CHECK(kept->finality == item.finality);
        }
    }
}

// §6.12 step 4 keys a repair fetch's failure mark by hash, as §7.3 keys a discovery fetch's by ID: only an outcome that
// holds for the tip marks it, a body bound and invalid, or a refusal other than hold_limit and hold_budget. A donor
// without the body or with another one (not_found, invalid unbound) is that donor's fault, and a hold_budget refusal is
// transient: the record ends, the donor is charged as before, and the hash stays fetchable, so a later repair gets the
// body from an honest donor. A permanent outcome still keeps the hash from being fetched again within the tip.
// Mutation: marking the hash on every failed outcome leaves the later repair without a fetch, and marking none
// fetches a body the host has already found invalid or refused.
BOOST_AUTO_TEST_CASE(T50_only_an_outcome_that_holds_for_the_tip_marks_a_repair_hash) {
    const auto [b0, b1] = collision_bodies();
    struct Failure {
        const char *name;
        BodyStatus status;
        BodyBinding binding;
        RefusalReason refusal;
        bool for_the_tip;
    };
    const Failure failures[] = {
        {"not_found", BodyStatus::not_found, BodyBinding::unbound, RefusalReason::resource, false},
        {"invalid unbound", BodyStatus::invalid, BodyBinding::unbound, RefusalReason::resource, false},
        {"hold_budget", BodyStatus::refused, BodyBinding::matched, RefusalReason::hold_budget, false},
        {"invalid matched", BodyStatus::invalid, BodyBinding::matched, RefusalReason::resource, true},
        {"refused by policy", BodyStatus::refused, BodyBinding::matched, RefusalReason::policy, true},
    };
    std::uint64_t seed = 50500;
    for (const auto &failure : failures) {
        BOOST_TEST_CONTEXT(failure.name) {
            Rig rig(seed++, {b0});
            Driver d(rig.host, rig.node);
            rig.repair->truth.emplace_back(COLLISION_ID, b1->tx_hash());
            BodyRule failing;
            failing.status = failure.status;
            failing.binding = failure.binding;
            failing.deliver_admission = false;
            if (failure.binding == BodyBinding::matched) failing.body_tx_hash = b1->tx_hash();
            if (failure.status == BodyStatus::refused) {
                failing.refusal = failure.refusal;
                if (failure.refusal == RefusalReason::hold_budget) failing.hold_scope = HoldScope::donor;
            }
            for (const auto peer : rig.peers) rig.host.body_rule(rig.node, peer, COLLISION_ID, failing);
            d.await();
            rig.report_same_ids(d, {COLLISION_ID}, K37);
            d.end_round();
            BOOST_REQUIRE(rig.host.run_until([&](const Host &h) { return fetches_of(h, rig.node, COLLISION_ID) != 0; }, rig.host.now() + 120000000));
            rig.host.run_for(2000);
            BOOST_CHECK(find_body(rig.host.stats(rig.node), key_of(b1)) == nullptr);
            // Every donor now has the body. A later repair, once the reporters may be asked again.
            BodyRule honest;
            honest.body = b1;
            for (const auto peer : rig.peers) rig.host.body_rule(rig.node, peer, COLLISION_ID, honest);
            rig.host.run_for(Config{}.repair_peer_interval);
            d.await();
            rig.report_same_ids(d, {COLLISION_ID}, K37);
            d.end_round();
            if (failure.for_the_tip) {
                rig.host.run_for(30000000);
                BOOST_CHECK_GE(rig.host.stats(rig.node).counters.repairs_started, 2U);
                BOOST_CHECK_EQUAL(fetches_of(rig.host, rig.node, COLLISION_ID), 1U);
                BOOST_CHECK(find_body(rig.host.stats(rig.node), key_of(b1)) == nullptr);
            } else {
                BOOST_CHECK(rig.host.run_until([&](const Host &h) { return find_body(h.stats(rig.node), key_of(b1)) != nullptr; }, rig.host.now() + 120000000));
                BOOST_CHECK_EQUAL(fetches_of(rig.host, rig.node, COLLISION_ID), 2U);
                const auto &fetch = rig.host.ledger(rig.node).fetches.back();
                BOOST_REQUIRE(fetch.expected_tx_hash.has_value());
                BOOST_CHECK(*fetch.expected_tx_hash == b1->tx_hash());
            }
        }
    }
}

// Mutation: taking the higher key fails the first check. Adopting below `a` fails the 19-report arm, and
// not adopting at `a` fails the root. Two bodies in W fail the root in both arms, compatible or not. An
// ID in X while a body contributes fails the exclusions.
BOOST_AUTO_TEST_CASE(T49_one_body_per_bucket_lower_key_then_adoption_at_a_reports) {
    const auto [plain0, plain1] = collision_bodies();
    for (const bool compatible : {true, false}) {
        BOOST_TEST_CONTEXT("compatible " << compatible) {
            const TxHandle b0 = plain0;
            const TxHandle b1 = compatible ? plain1 : std::make_shared<TestBody>(plain1->txid(), plain1->tx_hash(), std::vector<OutPointKey>(plain0->spent_inputs().begin(), plain0->spent_inputs().end()));
            const auto c = make_body(49000);
            Rig rig(49000 + compatible, {c, b0, b1});
            Driver d(rig.host, rig.node);
            const auto idc = rig.host.id_of(rig.node, c);
            const auto &lower = key_of(b0) < key_of(b1) ? b0 : b1;
            const auto &higher = key_of(b0) < key_of(b1) ? b1 : b0;
            auto after = rig.host.stats(rig.node);
            BOOST_CHECK(after.working_root == oracle_root({key_of(c), key_of(lower)}));
            BOOST_CHECK(observed(after, higher).body_class == BodyClass::active);
            BOOST_CHECK(!observed(after, higher).effective_in);
            BOOST_CHECK(!holds(after.exclusions, COLLISION_ID));
            const auto twin_root = oracle_root({key_of(c), key_of(higher)});
            // One short of `a` reports of the substituted root, with the ID still YES.
            d.await();
            rig.report_with_all_voting_yes(d, {idc, COLLISION_ID}, threshold(K37) - 1, twin_root);
            d.end_round();
            BOOST_CHECK(rig.host.stats(rig.node).working_root == oracle_root({key_of(c), key_of(lower)}));
            // Exactly `a` reports: the minority follows, with no new vote type.
            d.await();
            rig.report_with_all_voting_yes(d, {idc, COLLISION_ID}, threshold(K37), twin_root);
            d.end_round();
            after = rig.host.stats(rig.node);
            BOOST_CHECK(after.working_root == twin_root);
            BOOST_CHECK(!holds(after.exclusions, COLLISION_ID));
            BOOST_CHECK(observed(after, lower).body_class == BodyClass::active);
        }
    }
}

// Mutation: a forged XOR, an unmapped hash or an oversized bucket trusted fails its arm. A repair that
// goes on after a differing count fails the abort. No per-peer interval or a global slot fails the
// capacity. An invalid twin's mark on the ID blocks the real body, and fails the last arm.
BOOST_AUTO_TEST_CASE(T50_hostile_repair_replies) {
    const auto [b0, b1] = collision_bodies();
    const auto start = [&](std::uint64_t seed, const std::function<void(ow::RepairReply &)> &tamper) {
        auto rig = std::make_unique<Rig>(seed, std::vector<TxHandle>{b0});
        rig->repair->truth = {{COLLISION_ID, b1->tx_hash()}};
        rig->repair->tamper = tamper;
        return rig;
    };
    { // A hash not mapping to its ID is terminal and attributable, and fetches nothing.
        auto rig = start(50000, [](ow::RepairReply &reply) {
            for (auto &row : reply.ranges) {
                for (auto &hash : row.hashes) hash[0] ^= 0xff;
            }
        });
        Driver d(rig->host, rig->node);
        d.await();
        rig->report_same_ids(d, {COLLISION_ID}, K37);
        d.end_round();
        BOOST_REQUIRE(rig->host.run_until([&](const Host &h) { return !h.ledger(rig->node).reports.empty(); }, rig->host.now() + 120000000));
        BOOST_CHECK(rig->host.ledger(rig->node).fetches.empty());
    }
    { // A differing count ends the repair, and nothing is fetched.
        auto rig = start(50100, [](ow::RepairReply &reply) {
            for (auto &row : reply.ranges) row.count += 1;
        });
        Driver d(rig->host, rig->node);
        d.await();
        rig->report_same_ids(d, {COLLISION_ID}, K37);
        d.end_round();
        BOOST_REQUIRE(rig->host.run_until([&](const Host &h) { return h.stats(rig->node).counters.repair_aborted == 1; }, rig->host.now() + 120000000));
        BOOST_CHECK(rig->host.ledger(rig->node).fetches.empty());
        BOOST_CHECK_EQUAL(rig->repair->asked.size(), 1U);
    }
    { // A forged XOR over equal counts can only drive narrowing, down to hashes it can't fake.
        auto rig = start(50200, [](ow::RepairReply &reply) {
            for (auto &row : reply.ranges) {
                row.xor_value[0] ^= 0x5a;
                row.hashes.clear();
            }
        });
        Driver d(rig->host, rig->node);
        d.await();
        rig->report_same_ids(d, {COLLISION_ID}, K37);
        d.end_round();
        rig->host.run_for(30000000);
        BOOST_CHECK(rig->host.ledger(rig->node).fetches.empty());
        BOOST_CHECK(find_body(rig->host.stats(rig->node), key_of(b1)) == nullptr);
        BOOST_CHECK_LE(rig->repair->asked.size(), 40U);
    }
    { // A fake trigger, every round from every peer, with nobody answering: bounded by concurrency and rate.
        auto rig = start(50300, {});
        rig->repair->silent_from = 0;
        const auto config = Config{};
        Driver d(rig->host, rig->node);
        for (unsigned round = 0; round < 12; ++round) {
            d.await();
            rig->report_same_ids(d, {COLLISION_ID}, K37);
            d.end_round();
            BOOST_CHECK_LE(rig->repair->asked.size(), config.repair_concurrency);
        }
        const auto after = rig->host.stats(rig->node);
        BOOST_CHECK_LE(after.counters.repairs_started, config.repair_concurrency);
        // One at a time per peer: no peer holds two.
        BOOST_CHECK(rig->host.ledger(rig->node).reports.empty());
    }
    { // A peer's invalid twin keys its mark by hash: the ID stays usable, and its row in §7.1 is untouched.
        auto rig = start(50400, {});
        BodyRule invalid;
        invalid.status = BodyStatus::invalid;
        invalid.binding = BodyBinding::matched;
        invalid.body_tx_hash = b1->tx_hash();
        invalid.deliver_admission = false;
        for (const auto peer : rig->peers) rig->host.body_rule(rig->node, peer, COLLISION_ID, invalid);
        Driver d(rig->host, rig->node);
        d.await();
        rig->report_same_ids(d, {COLLISION_ID}, K37);
        d.end_round();
        BOOST_REQUIRE(rig->host.run_until([&](const Host &h) { return !h.ledger(rig->node).fetches.empty(); }, rig->host.now() + 120000000));
        rig->host.run_for(1000000);
        const auto after = rig->host.stats(rig->node);
        BOOST_CHECK(!holds(after.rejected, COLLISION_ID));
        BOOST_CHECK(observed(after, b0).body_class == BodyClass::active);
    }
}

// Mutation: a responder keeping state, or charging nothing, fails the state or budget checks. Hashes
// listed where lo<hi, or a wrong XOR domain, fail the literal comparison. A second reply inside the
// interval fails the last check.
BOOST_AUTO_TEST_CASE(T51_responder_answers_the_selected_state_and_the_frozen_batch_stays) {
    const auto a = make_body(51000), b = make_body(51001);
    Host host(51000);
    host.add_node(default_config(64, 51000), tip_with({a}));
    auto claim = std::make_shared<PeerClaim>();
    const auto ida = host.id_of(0, a), idb = host.id_of(0, b);
    claim->raw = {ida};
    claim->candidates = {ida};
    claim->root = oracle_root({key_of(a)});
    std::vector<PeerId> peers;
    for (unsigned i = 0; i < MIN_PEERS; ++i) peers.push_back(host.connect_wire(0, honest_peer(claim, 500)));
    BOOST_REQUIRE(host.run_until([](const Host &h) { return !h.ledger(0).frozen.empty(); }, 60000000));
    host.admit(0, b);
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return find_body(h.stats(0), key_of(b)) && find_body(h.stats(0), key_of(b))->body_class == BodyClass::active; }, host.now() + 60000000));
    const auto batch_before = host.stats(0).batches;
    const auto ask = [&](std::uint8_t scope, std::uint64_t poll_id, PeerId peer) -> std::optional<ow::RepairReply> {
        const auto stats = host.stats(0);
        ow::RepairReq request;
        request.header = header_of(stats, poll_id);
        for (unsigned i = 0; i < 16; ++i) request.nonce[i] = static_cast<Byte>(i * 3 + scope);
        request.root = stats.working_root;
        request.scope = scope;
        request.ranges = {{1, ~std::uint64_t{0}}};
        host.inject(0, peer, ow::encode(ow::Message{request}));
        for (const auto &send : sends_in(host.last_actions(0))) {
            const auto parsed = ow::parse(send.bytes);
            if (parsed.verdict != ow::Verdict::ok) continue;
            if (const auto *reply = std::get_if<ow::RepairReply>(&*parsed.message)) {
                BOOST_CHECK(reply->header.poll_id == poll_id);
                BOOST_REQUIRE_EQUAL(reply->ranges.size(), 1U);
                const auto &row = reply->ranges.front();
                BOOST_CHECK(row.hashes.empty());
                const std::vector<std::pair<ShortId, TxHash>> expected{{idb, b->tx_hash()}};
                BOOST_CHECK_EQUAL(row.count, expected.size());
                BOOST_CHECK(row.xor_value == bucket_xor(request.nonce, expected));
                return *reply;
            }
        }
        return std::nullopt;
    };
    const auto budget = peer_of(host.stats(0), peers[0])->responder_budget;
    const auto state = peer_of(host.stats(0), peers[0])->state_bytes;
    BOOST_CHECK(ask(0, 9001, peers[0]).has_value());
    auto stats = host.stats(0);
    BOOST_CHECK_LT(peer_of(stats, peers[0])->responder_budget, budget);
    BOOST_CHECK_EQUAL(peer_of(stats, peers[0])->state_bytes, state);
    // The per-connection interval: a second request at once draws no repair reply.
    BOOST_CHECK(!ask(0, 9003, peers[0]).has_value());
    host.run_for(serve_interval() + 1);
    // After the interval the same connection is served again.
    BOOST_CHECK(ask(0, 9005, peers[0]).has_value());
    // Unchanged on every path: a frozen batch is never rewritten, and serving keeps no record.
    stats = host.stats(0);
    BOOST_REQUIRE_EQUAL(stats.batches.size(), batch_before.size());
    BOOST_CHECK(stats.batches.front().overlay_root == batch_before.front().overlay_root);
    BOOST_CHECK(stats.records.empty());
    BOOST_CHECK(host.ledger(0).reports.empty());
}

// §6.12 v5.36: the responder serves "with a per-connection interval of repair_serve_interval, starting value 500 ms, on its
// own timer" (v5's catchup_serve_interval, renamed). Mutation: a 1 s interval fails the request served at 500 ms; one
// shared between connections fails the second peer; a refusal that restarts the interval fails the request after it.
BOOST_AUTO_TEST_CASE(T51_the_repair_responder_interval_is_500ms_per_connection) {
    BOOST_REQUIRE_EQUAL(serve_interval(), 500000);
    const auto a = make_body(51100);
    Host host(51100);
    host.add_node(default_config(64, 51100), tip_with({a}));
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = {host.id_of(0, a)};
    claim->candidates = claim->raw;
    claim->root = oracle_root({key_of(a)});
    std::vector<PeerId> peers;
    for (unsigned i = 0; i < MIN_PEERS; ++i) peers.push_back(host.connect_wire(0, honest_peer(claim, 500)));
    BOOST_REQUIRE(host.run_until([](const Host &h) { return !h.ledger(0).frozen.empty(); }, 60000000));
    std::uint64_t next_id = 51100;
    const auto served = [&](PeerId peer) {
        const auto stats = host.stats(0);
        ow::RepairReq request;
        request.header = header_of(stats, ++next_id);
        request.nonce.fill(static_cast<Byte>(next_id));
        request.root = stats.working_root;
        request.scope = 0;
        request.ranges = {{1, ~std::uint64_t{0}}};
        host.inject(0, peer, ow::encode(ow::Message{request}));
        for (const auto &send : sends_in(host.last_actions(0))) {
            const auto parsed = ow::parse(send.bytes);
            if (send.peer == peer && parsed.verdict == ow::Verdict::ok && std::holds_alternative<ow::RepairReply>(*parsed.message)) return true;
        }
        return false;
    };
    const auto interval = serve_interval();
    BOOST_CHECK(served(peers[0]));
    host.run_for(100000);
    BOOST_CHECK(!served(peers[0]));
    BOOST_CHECK(served(peers[1]));
    host.run_for(interval - 100000 - 1000);
    BOOST_CHECK(!served(peers[0]));
    host.run_for(2000);
    BOOST_CHECK(served(peers[0]));
    host.run_for(100000);
    BOOST_CHECK(!served(peers[0]));
    BOOST_CHECK(host.ledger(0).reports.empty());
}

// Mutation: a parser or poller taking a list of five hashes acts on a bucket beyond the bound, and fails
// the report and the empty fetch list. Starting values here are §12's row.
BOOST_AUTO_TEST_CASE(T12_repair_bounds_and_a_hash_list_over_four_is_malformed) {
    BOOST_CHECK_EQUAL(Config{}.repair_concurrency, 4U);
    BOOST_CHECK_EQUAL(Config{}.repair_bucket_max, 4U);
    const auto [b0, b1] = collision_bodies();
    Rig rig(12900, {b0});
    Driver d(rig.host, rig.node);
    rig.repair->silent_from = 0;
    d.await();
    rig.report_same_ids(d, {COLLISION_ID}, K37);
    d.end_round();
    BOOST_REQUIRE(rig.host.run_until([&](const Host &) { return !rig.repair->asked.empty(); }, rig.host.now() + 120000000));
    const auto &request = rig.repair->asked.front();
    BOOST_CHECK_LE(request.ranges.size(), 16U);
    // The request's own header, then a hand-written body: one range, five hashes.
    auto bytes = ow::encode(ow::Message{ow::Abstain{request.header, 0}});
    bytes.resize(82);
    bytes[1] = 6;
    literal::repeat(bytes, 0xdd, 32);
    literal::compact(bytes, 1);
    literal::le64(bytes, 5);
    literal::repeat(bytes, 0xee, 16);
    literal::compact(bytes, 5);
    literal::repeat(bytes, 0x11, 160);
    rig.host.inject(rig.node, rig.repair->asked_by.front(), bytes);
    BOOST_CHECK_GE(rig.host.ledger(rig.node).reports.size(), 1U);
    BOOST_CHECK(rig.host.ledger(rig.node).fetches.empty());
}

BOOST_AUTO_TEST_SUITE_END()
