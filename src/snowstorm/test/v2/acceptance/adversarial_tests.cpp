// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T11 and T12: wire grammar, and resource bounds under hostile peers. Scripted frames come from
// the hand-written builders in wire_literals.h or from the oracle encoder.
#include "fixture_v2.h"
#include "../harness/stats_v537.h"
#include "peer_script.h"
#include "wire_literals.h"
#include "../../oracle/schedule.h"
#include <snowstorm/peeler.h>
#include <algorithm>
#include <limits>

namespace snowstorm::v2::test {
namespace {
using namespace literal;
namespace capture_model = snowstorm_v2_oracle::capture;

/** §12, as observable: live within capacity within maximum, and the per-record byte bound. */
void allocation_bounds(const Stats &s) {
    BOOST_CHECK_EQUAL(s.limits.peer_floor_bytes, 1024U);
    BOOST_CHECK_EQUAL(s.limits.node_floor_bytes, 4096U);
    std::uint64_t accounted = 0;
    for (const auto &a : s.allocations) {
        BOOST_CHECK_LE(a.live_records, a.capacity_records);
        if (a.maximum_records) BOOST_CHECK_LE(a.capacity_records, a.maximum_records);
        BOOST_CHECK_LE(a.record_bytes, 128U);
        accounted += a.capacity_records * a.record_bytes + a.variable_bytes;
    }
    BOOST_CHECK_LE(accounted, s.total_requested_bytes);
}
std::size_t table_size(const Stats &s, BodyStatus outcome) {
    return outcome == BodyStatus::not_found ? s.probation.size() : outcome == BodyStatus::invalid ? s.rejected.size() : s.local_rejected.size();
}
const std::vector<ShortId> &table_of(const Stats &s, BodyStatus outcome) {
    return outcome == BodyStatus::not_found ? s.probation : outcome == BodyStatus::invalid ? s.rejected : s.local_rejected;
}
std::size_t quota_reports(const Host &host, NodeId node, PeerId peer) {
    const auto &reports = host.ledger(node).reports;
    return static_cast<std::size_t>(std::count_if(reports.begin(), reports.end(), [&](const PeerMisbehaved &m) {
        return m.peer == peer && m.reason == Misbehavior::failure_quota;
    }));
}
/** The state a refused admission must not touch. */
struct Fingerprint {
    std::vector<std::tuple<TxKey, Incarnation, BodyClass, bool>> bodies;
    std::vector<ShortId> advertised, exclusions, reference;
    std::vector<std::tuple<ShortId, std::uint64_t, std::uint64_t>> items;
    std::vector<ShortId> records;
    Root working{}, prefix{};
    bool operator==(const Fingerprint &) const = default;
};
Fingerprint fingerprint(const Stats &s) {
    Fingerprint f;
    for (const auto &b : s.bodies) f.bodies.emplace_back(b.key, b.incarnation, b.body_class, b.live);
    f.advertised = s.advertised_ids;
    f.exclusions = s.exclusions;
    f.reference = s.reference;
    for (const auto &i : s.items) f.items.emplace_back(i.item, i.count_in, i.count_out);
    for (const auto &r : s.records) f.records.push_back(r.item);
    f.working = s.working_root;
    f.prefix = s.prefix_root;
    return f;
}
bool same_item(const ItemObservation &a, const ItemObservation &b) {
    return a.item == b.item && a.preference == b.preference && a.count_in == b.count_in && a.count_out == b.count_out &&
           a.run_side == b.run_side && a.run_length == b.run_length && a.run_score == b.run_score && a.finality == b.finality;
}
/** One valid frame of each §6.1 kind, including all three exclusion encodings. The set behind
 * the DIFF frames is {1,2,3} with 2 excluded, rank 1 in bitmap form 0b010. */
std::vector<Bytes> goldens() {
    std::vector<Bytes> out;
    out.push_back(from_hex("0300" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "0200000000000000"
                           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "0700000000000000"
                           "000102030405060708090a0b0c0d0e0f" "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                           "0000000000000000" "00" "0100000000000000" "01" "00000000"
                           "000000000000000000000000000000000000000000000000"));
    out.push_back(match_frame());
    out.push_back(reply_frame(1, {}, {RawCell{1, 1, 1, 1}}));
    out.push_back(diff_frame(3, {7}, {9}, 0, 1, ids_payload({2})));
    out.push_back(diff_frame(3, {7}, {9}, 1, 1, Bytes{0x02}));
    out.push_back(diff_frame(3, {7}, {9}, 2, 1, Bytes{0x01}));
    out.push_back(from_hex("0304" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "0200000000000000"
                           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "0700000000000000" "00"));
    return out;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a serializer dropping the sender's noncanonical check, or a parser accepting a short
// final field, fails the round trip or a truncation.
BOOST_AUTO_TEST_CASE(T11_wire_goldens_and_every_truncation) {
    const auto frames = goldens();
    BOOST_REQUIRE_EQUAL(frames.size(), 7U);
    BOOST_CHECK_EQUAL(frames.front().size(), 82U + 16 + 32 + 8 + 1 + 8 + 1 + 28);
    BOOST_CHECK_EQUAL(frames.back().size(), ABSTAIN_BYTES);
    BOOST_CHECK_EQUAL(frames[1].size(), MATCH_BYTES);
    for (const auto &bytes : frames) {
        const auto parsed = parse(bytes);
        BOOST_REQUIRE(parsed.error == ParseError::ok);
        BOOST_REQUIRE(parsed.message.has_value());
        const auto model = oracle_wire::parse(bytes);
        BOOST_REQUIRE(model.verdict == oracle_wire::Verdict::ok);
        BOOST_CHECK(same_message(*parsed.message, *model.message));
        Bytes actual;
        BOOST_REQUIRE(reserialize(*parsed.message, actual));
        BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.end(), bytes.begin(), bytes.end());
        for (std::size_t n = 0; n < bytes.size(); ++n) {
            const auto cut = parse(ByteSpan(bytes.data(), n));
            BOOST_CHECK(cut.error != ParseError::ok);
            BOOST_CHECK(!cut.message.has_value());
        }
    }
    // §6.5: peek reads only the fixed bytes: a known non-POLL kind, at least 82 bytes, version 3.
    const auto reply = frames[2];
    const auto peeked = peek_correlation(reply);
    BOOST_REQUIRE(peeked.has_value());
    BOOST_CHECK(peeked->kind == Kind::reply);
    BOOST_CHECK_EQUAL(peeked->poll_id, 7U);
    BOOST_CHECK(!peek_correlation(frames.front()).has_value());
    BOOST_CHECK(!peek_correlation(ByteSpan(reply.data(), 81)).has_value());
    auto wrong = reply;
    wrong[0] = 2;
    BOOST_CHECK(!peek_correlation(wrong).has_value());
    // The peek does not depend on the rest of the frame.
    BOOST_CHECK(peek_correlation(ByteSpan(reply.data(), 82)).has_value());
}

// Mutation: a node penalizing wrong-version or uncorrelated frames, or parsing an uncorrelated
// reply, fails the penalty count; one that does not penalize a bad POLL fails it the other way.
BOOST_AUTO_TEST_CASE(T11_100000_malformed_messages_per_wire_type) {
    Host host(0x711cafe, light());
    host.observe([](const Observation &o) { allocation_bounds(o.after); });
    const auto c = make_body(711001), x = make_body(711002);
    add_live(host, 128, 0x711, {c});
    const auto attacker = host.connect_wire(0, silent_peer());
    const auto id_c = host.id_of(0, c), id_x = host.id_of(0, x);
    auto claim = std::make_shared<PeerClaim>();
    claim->raw = {id_c, id_x};
    claim->candidates = {id_c, id_x};
    const std::array<TxHandle, 2> held{c, x};
    claim->root = claim_root(held);
    claim->root[0] ^= 0x01; // No root success, since a freeze would leave these static claims stale.
    std::array<PeerId, MIN_PEERS - 1> honest{};
    for (auto &peer : honest) {
        peer = host.connect_wire(0, honest_peer(claim, 100));
        BodyRule rule;
        rule.body = x;
        host.body_rule(0, peer, id_x, rule);
    }
    // A poll_id above any real slot here, so that a non-POLL frame cannot correlate.
    constexpr std::uint64_t FAR = 0xffffffffffff0000ULL;
    const std::array<Bytes, 5> frames{poll_frame(), match_frame(FAR), reply_frame(1, {}, {RawCell{1, 1, 1, 1}}, FAR),
                                      diff_frame(3, {7}, {9}, 0, 1, ids_payload({2}), FAR), abstain_frame(0, FAR)};
    snowstorm_v2_oracle::SplitMix64 rng(0x71100000);
    std::array<std::uint64_t, 5> attempted{};
    for (std::size_t kind = 0; kind < frames.size(); ++kind) {
        Bytes oversized(MAX_MESSAGE_BYTES + 1, 0);
        oversized[0] = 3;
        oversized[1] = static_cast<Byte>(kind);
        for (unsigned i = 0; i < 8; ++i) oversized[74 + i] = static_cast<Byte>(FAR >> (8 * i));
        for (std::uint64_t trial = 0; trial < 100000; ++trial) {
            Bytes malformed = frames[kind];
            ByteSpan input;
            bool wrong_version = false;
            switch (trial % 4) {
            case 0:
                malformed.resize(rng.bounded(malformed.size()));
                input = malformed;
                break;
            case 1:
                malformed.push_back(static_cast<Byte>(rng.next()));
                input = malformed;
                break;
            case 2: {
                auto version = rng.bounded(254);
                if (version >= 3) version += 2;  // 3 and 4 are spoken.
                malformed[0] = static_cast<Byte>(version);
                input = malformed;
                wrong_version = true;
                break;
            }
            default:
                input = oversized;
                break;
            }
            const auto parsed = parse(input);
            BOOST_REQUIRE(parsed.error != ParseError::ok);
            BOOST_REQUIRE(!parsed.message.has_value());
            // §6.5, §6.4: what a node owes this frame. A wrong version byte is ignored; a short or
            // empty version-3 frame and a malformed POLL are reported; any other non-POLL frame
            // satisfies no slot, is counted and is not parsed.
            const bool reported = !wrong_version && (input.size() < COMMON_HEADER_BYTES || kind == 0);
            const auto reports_before = reports_against(host, 0, attacker);
            const auto before = host.stats(0).counters;
            host.inject(0, attacker, input);
            BOOST_REQUIRE_EQUAL(reports_against(host, 0, attacker), reports_before + (reported ? 1U : 0U));
            if (!wrong_version && !reported) {
                const auto after = host.stats(0).counters;
                BOOST_CHECK_GT(after.stale_replies + after.duplicate_replies, before.stale_replies + before.duplicate_replies);
            }
            if (trial % 1000 == 0) host.run_for(1000);
            ++attempted[kind];
        }
    }
    for (const auto n : attempted) BOOST_CHECK_EQUAL(n, 100000U);
    // A correlated frame of each reply kind that fails to parse resolves its slot as malformed,
    // once, and is reported.
    for (std::size_t kind = 1; kind < frames.size(); ++kind) {
        const auto poll = fresh_slot(host, 0, attacker);
        auto cut = with_poll_id(frames[kind], poll.poll.header.poll_id);
        cut.pop_back();
        const auto reports_before = reports_against(host, 0, attacker);
        host.inject(0, attacker, cut);
        BOOST_CHECK_EQUAL(reports_against(host, 0, attacker), reports_before + 1);
        const auto resolved = host.stats(0);
        const auto *slot = slot_of(resolved, attacker);
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state == SlotState::terminal);
        BOOST_CHECK(slot->cause == TerminalCause::malformed);
    }
    // The honest peers' disclosure still lands, and they were never blamed.
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.truth(0).contains(id_x); }, host.now() + 60000000));
    for (const auto peer : honest) BOOST_CHECK_EQUAL(reports_against(host, 0, peer), 0U);
    BOOST_CHECK_EQUAL(host.truth(0).count(id_x), 1U);
    host.audit();
}

// Mutation: a node counting only open bodies as M, or forgetting archived ones after their removal,
// admits a body it should refuse. One that adds the refused body to U before checking fails the
// fingerprint.
BOOST_AUTO_TEST_CASE(T12_admission_capacity_is_atomic_and_removal_releases_space) {
    {
        Host host(0x712, light());
        add_live(host, 4, 0x7120);
        std::vector<TxHandle> bodies;
        for (unsigned i = 0; i != 4; ++i) {
            bodies.push_back(make_body(i + 1));
            host.admit(0, bodies.back());
            BOOST_REQUIRE(host.last_error(0) == ApiError::ok);
            allocation_bounds(host.stats(0));
        }
        const auto before = host.stats(0);
        BOOST_REQUIRE_EQUAL(before.bodies.size(), 4U);
        const auto fifth = make_body(5);
        host.admit(0, fifth);
        const auto full = host.stats(0);
        BOOST_CHECK(host.last_error(0) == ApiError::capacity);
        BOOST_CHECK(fingerprint(full) == fingerprint(before));
        BOOST_CHECK_GT(full.counters.over_capacity_admissions, before.counters.over_capacity_admissions);
        allocation_bounds(full);
        host.remove(0, key_of(bodies.front()), RemovalReason::trim);
        BOOST_CHECK(host.last_error(0) == ApiError::ok);
        host.admit(0, fifth);
        BOOST_CHECK(host.last_error(0) == ApiError::ok);
        BOOST_CHECK_EQUAL(host.stats(0).bodies.size(), 4U);
        allocation_bounds(host.stats(0));
    }
    {
        // §12: tracked bodies count U, active, retired and archive. A removed frozen body stays
        // archived, so its space is not released; readmitting it takes no new space.
        Host host(0x7121, light());
        const auto c = make_body(100);
        add_live(host, 4, 0x7121, {c});
        const auto id_c = host.id_of(0, c);
        auto claim = std::make_shared<PeerClaim>();
        claim->raw = {id_c};
        claim->candidates = {id_c};
        const std::array<TxHandle, 1> held{c};
        claim->root = claim_root(held);
        std::vector<PeerId> peers;
        for (unsigned i = 0; i < MIN_PEERS; ++i) peers.push_back(host.connect_wire(0, honest_peer(claim, 10)));
        BOOST_REQUIRE(host.run_until([](const Host &h) { return !h.ledger(0).frozen.empty(); }, 600000000));
        for (const auto peer : peers) host.disconnect_peer(0, peer);
        host.remove(0, key_of(c), RemovalReason::other);
        const auto archived = host.stats(0);
        const auto *entry = find_body(archived, key_of(c));
        BOOST_REQUIRE(entry != nullptr);
        BOOST_CHECK(entry->body_class == BodyClass::frozen);
        BOOST_CHECK(!entry->live);
        for (unsigned i = 0; i != 3; ++i) {
            host.admit(0, make_body(200 + i));
            BOOST_REQUIRE(host.last_error(0) == ApiError::ok);
        }
        const auto before = host.stats(0);
        BOOST_REQUIRE_EQUAL(before.bodies.size(), 4U);
        host.admit(0, make_body(300));
        BOOST_CHECK(host.last_error(0) == ApiError::capacity);
        BOOST_CHECK(fingerprint(host.stats(0)) == fingerprint(before));
        host.admit(0, c);
        BOOST_CHECK(host.last_error(0) == ApiError::ok);
        const auto readmitted = host.stats(0);
        const auto *back = find_body(readmitted, key_of(c));
        BOOST_REQUIRE(back != nullptr);
        BOOST_CHECK(back->body_class == BodyClass::frozen);
        BOOST_CHECK(back->live);
        BOOST_CHECK_EQUAL(readmitted.bodies.size(), 4U);
    }
}

// Mutation: a peer table that grows without the 1024 limit, or keeps a dynamic per-peer allocation
// across an idle period, fails the capacity error or the floor.
BOOST_AUTO_TEST_CASE(T12_connection_capacity_and_fixed_floor) {
    Host host(0x712100, light());
    add_live(host, 128, 0x712100);
    std::vector<PeerId> peers;
    for (unsigned i = 0; i < 1024; ++i) {
        peers.push_back(host.connect_wire(0, silent_peer()));
        BOOST_REQUIRE(host.last_error(0) == ApiError::ok);
        allocation_bounds(host.stats(0));
    }
    const auto before = host.stats(0);
    BOOST_REQUIRE_EQUAL(before.peers.size(), 1024U);
    host.connect_wire(0, silent_peer());
    BOOST_CHECK(host.last_error(0) == ApiError::capacity);
    BOOST_CHECK_EQUAL(host.stats(0).peers.size(), before.peers.size());
    allocation_bounds(host.stats(0));
    // §11.6: a repeated connect is a contract error, and a nonpositive rtt connects nothing.
    host.apply(0, PeerConnected{peers.front(), PeerCaps{WIRE_VERSION, 1000, true}});
    BOOST_CHECK(host.last_error(0) == ApiError::host_contract_error);
    for (std::size_t i = 100; i < 1024; ++i) host.disconnect_peer(0, peers[i]);
    BOOST_REQUIRE_EQUAL(host.stats(0).peers.size(), 100U);
    const auto unused = peers.back() + 1000;
    host.apply(0, PeerConnected{unused, PeerCaps{WIRE_VERSION, 0, true}});
    BOOST_CHECK(host.last_error(0) == ApiError::invalid_argument);
    BOOST_CHECK_EQUAL(host.stats(0).peers.size(), 100U);
    // A tip reset keeps connections and holds per-peer state to the floor, apart from a round's K.
    host.change_tip(0, default_tip(1));
    const auto reset = host.stats(0);
    BOOST_REQUIRE_EQUAL(reset.peers.size(), 100U);
    std::size_t idle = 0;
    for (const auto &p : reset.peers) {
        if (slot_of(reset, p.peer) == nullptr) {
            ++idle;
            BOOST_CHECK_LE(p.state_bytes, 1024U);
        }
    }
    BOOST_CHECK_GE(idle, 100U - reset.round.slots.size());
    allocation_bounds(reset);
}

// Mutation: a peeler looping until a fixed iteration cap never terminates on +x/-x without one, or
// a node that keeps a contradicted +x starts a fetch or reports the peer.
BOOST_AUTO_TEST_CASE(T11_inconsistent_raw_cells_terminate_without_iteration_cap) {
    constexpr ShortId x = 0x711abad1;
    const auto positions = snowstorm_oracle::schedule(x, 1024);
    BOOST_REQUIRE_GE(positions.size(), 2U);
    snowstorm_oracle::Cell positive;
    BOOST_REQUIRE(snowstorm_oracle::add(positive, x, 1));
    // Peeler level, as in v1: claim +x at zero and contradict it at another included index.
    const std::array<IndexedCell, 2> cells{{{0, Cell{positive.count, positive.s1, positive.s3, positive.s5}}, {positions[1], Cell{}}}};
    Peeler peeler(PeelerCapacity{16, 2, 16, 1024});
    BOOST_REQUIRE(peeler.reset({}) == Error::ok);
    BOOST_REQUIRE(peeler.append(cells) == Error::ok);
    std::array<SignedItem, 16> decoded;
    std::array<DecodeAudit, 16> audit;
    const auto result = peeler.run(decoded, audit);
    BOOST_CHECK(result.error == Error::inconsistent_symbols);
    BOOST_CHECK(!result.done);
    BOOST_CHECK_LE(result.item_count, decoded.size());
    BOOST_CHECK_LE(result.audit_count, audit.size());

    // Node level. The same contradiction on top of the common body, so counts stay in range.
    Host host(0x711bad1, light());
    const auto c = make_body(711100);
    add_live(host, 128, 0x711b, {c});
    const auto peers = silent_peers(host, 0);
    const auto id_c = host.id_of(0, c);
    const auto poll = fresh_slot(host, 0, peers[0]);
    oracle_wire::Reply reply;
    reply.header = poll.poll.header;
    reply.root_vote = hash_from_seed(0x711);
    reply.set_size = 2;
    const auto length = positions[1] + 1;
    reply.cells = snowstorm_oracle::encode({id_c, x}, 0, length);
    reply.cells[positions[1]] = snowstorm_oracle::encode({id_c}, positions[1], positions[1] + 1).front();
    const auto before = host.stats(0);
    const auto fetches = host.ledger(0).fetches.size();
    host.inject(0, peers[0], oracle_wire::encode(reply));
    const auto after = host.stats(0);
    BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), fetches);
    BOOST_CHECK_EQUAL(reports_against(host, 0, peers[0]), 0U);
    BOOST_CHECK_GT(after.counters.peel_contradictions, before.counters.peel_contradictions);
    const auto *slot = slot_of(after, peers[0]);
    BOOST_REQUIRE(slot != nullptr);
    BOOST_CHECK(slot->state != SlotState::unanswered);
    BOOST_CHECK(after.last_call.round_votes_applied.empty());
    // The other two stay silent, so at round end the common item holds no vote at all.
    host.run_until([&](const Host &h) { return h.stats(0).round.start != before.round.start; }, host.now() + 300000000);
    const auto ended = host.stats(0);
    const auto *item = find_item(ended, id_c);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK_EQUAL(item->count_in, 0U);
    BOOST_CHECK_EQUAL(item->count_out, 0U);
    BOOST_CHECK(find_record(ended, x) == nullptr);
}

// Mutation: a churn log, or any per-admission state not released on removal, grows here. This keeps
// the one obligation of the retired own-churn case: no reference exists to expire, and state stays
// bounded through 256 admit and remove cycles.
BOOST_AUTO_TEST_CASE(T12_state_stays_bounded_through_256_admit_and_remove_cycles) {
    Host host(0x712c, light());
    add_live(host, 1, 0x712c);
    for (unsigned i = 0; i < MIN_PEERS; ++i) host.connect_wire(0, silent_peer());
    std::uint64_t after_first = 0;
    for (std::uint64_t i = 0; i < 256; ++i) {
        const auto body = make_body(700000 + i);
        host.admit(0, body);
        BOOST_REQUIRE(host.last_error(0) == ApiError::ok);
        BOOST_REQUIRE_EQUAL(host.stats(0).bodies.size(), 1U);
        host.remove(0, key_of(body), RemovalReason::trim);
        BOOST_REQUIRE(host.last_error(0) == ApiError::ok);
        const auto s = host.stats(0);
        BOOST_CHECK(s.bodies.empty());
        BOOST_CHECK(s.advertised_ids.empty());
        BOOST_CHECK(s.reference.empty());
        BOOST_CHECK(s.records.empty());
        BOOST_CHECK(s.items.empty());
        allocation_bounds(s);
        if (i == 0) after_first = s.total_requested_bytes;
        BOOST_CHECK_LE(s.total_requested_bytes, after_first);
    }
}

// Mutation: state that grows per height (a per-tip table not released at reset) fails the 1.1
// ratio, and a resource near its cap under honest load fails the half-capacity check.
BOOST_AUTO_TEST_CASE(T12_fifty_heights_twenty_nodes_allocated_byte_soak, SNOWSTORM_SIM) {
    // Changed from v1: every body has twelve holders, not one. Single-holder bodies depend on the
    // idle rules under simulation; the byte ratio is the case's obligation, and it stands.
    // v5.37: 38 nodes in place of 20, so each has the 37 peers §8.1 needs to be on.
    constexpr std::size_t NODES = MIN_NODES;
    constexpr std::size_t HOLDERS = 12;
    constexpr std::uint64_t WAVES = 3;
    Host host(0x7125020, light());
    for (std::size_t i = 0; i < NODES; ++i) add_live(host, 256, 0x71250200 + i);
    host.observe([](const Observation &o) {
        allocation_bounds(o.after);
        for (const auto &a : o.after.allocations) {
            if (a.maximum_records) BOOST_CHECK_LT(2 * a.live_records, a.maximum_records);
        }
        BOOST_CHECK_EQUAL(o.after.counters.over_capacity_admissions, 0U);
        BOOST_CHECK_EQUAL(o.after.counters.recovery_records_refused, 0U);
    });
    for (std::size_t i = 0; i < NODES; ++i) {
        for (std::size_t j = i + 1; j < NODES; ++j) host.connect(i, j);
    }
    std::array<long double, 50> mean{};
    for (std::uint64_t height = 0; height < 50; ++height) {
        const auto common = make_body(1000000 * (height + 1));
        for (std::size_t i = 0; i < NODES; ++i) host.change_tip(i, tip_with({common}, height + 1));
        for (std::uint64_t wave = 0; wave < WAVES; ++wave) {
            for (std::size_t i = 0; i < NODES; ++i) {
                const auto body = make_body(1000000 * (height + 1) + 1000 * (wave + 1) + i + 1);
                for (std::size_t h = 0; h < HOLDERS; ++h) host.admit((i + h) % NODES, body);
            }
            BOOST_REQUIRE(host.run_until(
                [&](const Host &h) {
                    for (std::size_t i = 0; i < NODES; ++i) {
                        if (h.stats(i).batches.size() < wave + 1) return false;
                    }
                    return true;
                },
                host.now() + 600000000, 20000000));
        }
        host.run_for(100000, 1000000);
        host.audit();
        for (std::size_t i = 0; i < NODES; ++i) {
            const auto s = host.stats(i);
            BOOST_CHECK_GE(s.batches.size(), WAVES);
            mean[height] += s.total_requested_bytes / static_cast<long double>(NODES);
        }
        BOOST_CHECK_GT(mean[height], 0.0L);
    }
    long double first = 0, last = 0;
    for (std::size_t i = 0; i < 10; ++i) {
        first += mean[i];
        last += mean[40 + i];
    }
    BOOST_CHECK_LE(last, 1.1L * first);
}

// Mutation: charging no donor lets one peer fill a table; evicting at the ceiling fails the
// monotone tables; refetching a marked (peer, ID) fails the once-only fetch; reporting on a
// refusal-only quota fails the zero-report check; marks cleared by a freeze fail the superset.
BOOST_AUTO_TEST_CASE(T12_height_failure_tables_exhaust_without_eviction_or_refetch) {
    for (const auto outcome : {BodyStatus::not_found, BodyStatus::invalid, BodyStatus::refused}) {
        // Hand count at M=1: P=34, F=136, Q=max(16,2)=16. An invalid or refused failure makes one
        // mark, so a donor stops after 16 IDs and F needs ceil(136/16)=9 donors. A not_found makes
        // two, so a donor stops after 8 and F needs 136/8=17; 18 leaves one spare.
        const std::size_t donors = outcome == BodyStatus::not_found ? 18 : 9;
        const std::size_t ids_per_donor = 40;
        const std::uint64_t marks_per_failure = outcome == BodyStatus::not_found ? 2 : 1;
        Host host(0x712fa11 + static_cast<unsigned>(outcome), light());
        const auto c = make_body(120000);
        add_live(host, 1, 0x712fa1 + static_cast<unsigned>(outcome), {c});
        const auto id_c = host.id_of(0, c);
        enum class Phase { silent_abstain, disclose, match };
        Phase phase = Phase::silent_abstain;
        std::size_t active_donors = 0;
        // v5.37: 37 peers, so §8.1 has the node on and phase B's MATCHes reach `a`. Only the first `donors` disclose.
        std::vector<PeerId> peers(MIN_PEERS);
        std::vector<std::vector<ShortId>> ids(MIN_PEERS);
        std::vector<std::size_t> next(MIN_PEERS, 0);
        for (std::size_t d = 0; d < MIN_PEERS; ++d) {
            peers[d] = host.connect_wire(0, [&, d](const WireInput &input) -> std::vector<WireReply> {
                if (input.poll == nullptr) return {};
                const auto &poll = *input.poll;
                if (phase == Phase::match) return {{match_reply(poll.poll, poll.candidates), 100}};
                if (phase == Phase::silent_abstain || d >= active_donors) {
                    return {{abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED), 100}};
                }
                // One new ID per reply, so at most one failure is outstanding for this donor,
                // and every earlier ID is repeated as a hostile second claim.
                if (next[d] < ids[d].size()) ++next[d];
                const IdSet named(ids[d].begin(), ids[d].begin() + static_cast<std::ptrdiff_t>(next[d]));
                return {{diff_reply(poll, claim_on(poll, named, {}, 0x7120 + d)), 100}};
            });
        }
        for (std::size_t d = 0; d < donors; ++d) {
            for (std::size_t i = 0; i < ids_per_donor; ++i) {
                const auto hash = hash_from_seed(0x7130000 + 1000 * d + i);
                const auto id = host.id_of(0, hash);
                ids[d].push_back(id);
                host.body_rule(0, peers[d], id, failing_rule(outcome, hash));
            }
        }
        const auto limits = host.stats(0).limits;
        BOOST_REQUIRE_EQUAL(limits.max_pending, 34U);
        BOOST_REQUIRE_EQUAL(limits.max_failure_marks, 136U);
        BOOST_REQUIRE_EQUAL(limits.max_donor_failure_marks, 16U);
        std::set<ShortId> fetched;
        std::set<ShortId> seen_marks;
        std::uint64_t largest = 0;
        host.observe([&](const Observation &o) {
            allocation_bounds(o.after);
            for (const auto &a : o.actions) {
                if (const auto *f = std::get_if<FetchBody>(&a)) BOOST_CHECK(fetched.insert(f->short_id).second);
            }
            const auto &table = table_of(o.after, outcome);
            largest = std::max<std::uint64_t>(largest, table.size());
            BOOST_CHECK_LE(table.size(), 136U);
            // No eviction: a mark, once made, stays for the whole tip.
            for (const auto id : seen_marks) BOOST_CHECK(holds(table, id));
            seen_marks.insert(table.begin(), table.end());
        });
        // Phase A: one donor at full rate stops at Q. Nobody else is affected.
        phase = Phase::disclose;
        active_donors = 1;
        BOOST_REQUIRE(host.run_until(
            [&](const Host &h) {
                const auto s = h.stats(0);
                const auto *p = peer_of(s, peers[0]);
                return p != nullptr && p->over_quota && s.records.empty();
            },
            300000000));
        {
            const auto s = host.stats(0);
            const auto *p = peer_of(s, peers[0]);
            BOOST_REQUIRE(p != nullptr);
            const auto charged = outcome == BodyStatus::refused ? p->refusal_marks_charged : p->fault_marks_charged;
            BOOST_CHECK_EQUAL(charged, 16U);
            BOOST_CHECK_EQUAL(fetched.size(), 16U / marks_per_failure);
            BOOST_CHECK_EQUAL(table_size(s, outcome), 16U / marks_per_failure);
            BOOST_CHECK(!s.suspended_unadmitted);
            BOOST_CHECK_EQUAL(quota_reports(host, 0, peers[0]), outcome == BodyStatus::refused ? 0U : 1U);
        }
        const auto after_quota = host.stats(0).counters.donor_quota_refusals;
        host.run_for(1000000);
        BOOST_CHECK_GT(host.stats(0).counters.donor_quota_refusals, after_quota);
        BOOST_CHECK_EQUAL(fetched.size(), 16U / marks_per_failure);
        BOOST_CHECK_LE(quota_reports(host, 0, peers[0]), 1U);
        // A second donor's claim is still served.
        active_donors = 2;
        BOOST_REQUIRE(host.run_until(
            [&](const Host &h) {
                const auto s = h.stats(0);
                const auto *p = peer_of(s, peers[1]);
                return p != nullptr && p->fault_marks_charged + p->refusal_marks_charged > 0;
            },
            host.now() + 60000000));
        BOOST_CHECK(!host.stats(0).suspended_unadmitted);
        // Phase B: the marks survive a freeze.
        phase = Phase::match;
        const auto before_freeze = table_of(host.stats(0), outcome);
        BOOST_REQUIRE(host.run_until([](const Host &h) { return !h.ledger(0).frozen.empty(); }, host.now() + 600000000));
        BOOST_CHECK_EQUAL(host.ledger(0).frozen.front().batch.size(), 1U);
        BOOST_CHECK_EQUAL(host.id_of(0, host.ledger(0).frozen.front().batch.front().key.tx_hash), id_c);
        const auto after_freeze = host.stats(0);
        for (const auto id : before_freeze) BOOST_CHECK(holds(table_of(after_freeze, outcome), id));
        BOOST_CHECK(!after_freeze.suspended_unadmitted);
        // Phase C: enough distinct connections fill the table, with no eviction, then suspension.
        phase = Phase::disclose;
        active_donors = donors;
        BOOST_REQUIRE(host.run_until([](const Host &h) { return h.stats(0).suspended_unadmitted; }, host.now() + 3000000000LL, 5000000));
        BOOST_CHECK_EQUAL(largest, 136U);
        host.run_for(100000);
        const auto suspended = host.stats(0);
        BOOST_CHECK(suspended.records.empty());
        BOOST_CHECK(suspended.advertised_ids.empty());
        const auto fetch_count = fetched.size();
        host.run_for(100000000, 2000000);
        BOOST_CHECK(host.stats(0).suspended_unadmitted);
        BOOST_CHECK_EQUAL(fetched.size(), fetch_count);
        // A tip reset is the only release.
        // The observer's no-eviction check covers one tip, and it sees the reset inside this call.
        seen_marks.clear();
        host.change_tip(0, tip_with({}, 1));
        const auto reset = host.stats(0);
        BOOST_CHECK(!reset.suspended_unadmitted);
        BOOST_CHECK(reset.probation.empty());
        BOOST_CHECK(reset.rejected.empty());
        BOOST_CHECK(reset.local_rejected.empty());
        for (const auto &p : reset.peers) {
            BOOST_CHECK(!p.over_quota);
            BOOST_CHECK_EQUAL(p.fault_marks_charged, 0U);
            BOOST_CHECK_EQUAL(p.refusal_marks_charged, 0U);
        }
    }
}

// Mutation: an off-by-one in any structural cap, a cap read from Config, or counting bitmap bits
// outside the ID limit, fails one side of a boundary.
BOOST_AUTO_TEST_CASE(T12_wire_vector_limit_boundaries) {
    const auto serializes = [](const Message &m) {
        std::size_t size = 0;
        return serialized_size(m, size);
    };
    // POLL cells: 74892 in, 74893 out. Empty-set cells are all zero.
    Poll poll;
    poll.header.epoch = 1;
    poll.header.poll_id = 1;
    poll.n = WIRE_MAX_CELLS;
    poll.cells.assign(WIRE_MAX_CELLS, Cell{});
    BOOST_CHECK_EQUAL(WIRE_MAX_CELLS, 74892U);
    BOOST_CHECK_EQUAL(WIRE_MAX_IDS, 262123U);
    BOOST_CHECK(serializes(poll));
    Bytes bytes;
    BOOST_REQUIRE(reserialize(poll, bytes));
    BOOST_CHECK(parse(bytes).error == ParseError::ok);
    poll.n = WIRE_MAX_CELLS + 1;
    poll.cells.emplace_back();
    BOOST_CHECK(!serializes(poll));
    // REPLY cells at the same cap, and at its ID cap: 262123 raw exclusions fit B, 262124 fit B
    // too (2097148 bytes) and are malformed only by the cap.
    Reply reply;
    reply.header.epoch = 1;
    reply.header.poll_id = 1;
    reply.cells.assign(WIRE_MAX_CELLS, Cell{});
    BOOST_CHECK(serializes(reply));
    reply.cells.emplace_back();
    BOOST_CHECK(!serializes(reply));
    std::vector<std::uint64_t> ids;
    for (std::uint64_t i = 1; i <= WIRE_MAX_IDS + 1; ++i) ids.push_back(i);
    const std::vector<std::uint64_t> at_cap(ids.begin(), ids.end() - 1);
    expect_valid(reply_frame(WIRE_MAX_IDS, at_cap, {RawCell{static_cast<std::int32_t>(WIRE_MAX_IDS), 0, 0, 0}}));
    const auto over = reply_frame(WIRE_MAX_IDS + 1, ids, {RawCell{static_cast<std::int32_t>(WIRE_MAX_IDS + 1), 0, 0, 0}});
    BOOST_CHECK_LE(over.size(), MAX_MESSAGE_BYTES);
    expect_malformed(over);
    // REPLY_DIFF: the ID cap is across all its lists.
    expect_valid(diff_frame(WIRE_MAX_IDS, at_cap, {}, 0, 0, {}));
    const auto over_missing = diff_frame(WIRE_MAX_IDS + 1, ids, {}, 0, 0, {});
    BOOST_CHECK_LE(over_missing.size(), MAX_MESSAGE_BYTES);
    expect_malformed(over_missing);
    const std::vector<std::uint64_t> part_a(ids.begin(), ids.begin() + 200000), part_b(ids.begin() + 200000, ids.end() - 1);
    expect_valid(diff_frame(200000, part_a, part_b, 0, 0, {}));
    const std::vector<std::uint64_t> part_c(ids.begin() + 200000, ids.end());
    expect_malformed(diff_frame(200000, part_a, part_c, 0, 0, {}));
    // Whole-message size.
    Bytes huge(MAX_MESSAGE_BYTES + 1, 0);
    huge[0] = 3;
    expect_malformed(huge);
    // §12: reply_cell_room(X) = min(max_cells, floor((B-140-8|X|)/28)), at least 4.
    Limits small{};
    BOOST_REQUIRE(v537::derive_at_k37(128, 1024, 0, 0, small) == ApiError::ok);
    BOOST_CHECK_EQUAL(small.max_cells, 12289U);
    BOOST_CHECK_EQUAL(reply_cell_room(small, 0), 12289U);
    BOOST_CHECK_EQUAL(reply_cell_room(small, 128), 12289U);
    Limits largest{};
    constexpr std::uint64_t MAX_M = 262112; // floor((2^21-256)/8): the most IDs a full raw list leaves cells for.
    BOOST_REQUIRE(v537::derive_at_k37(MAX_M, 1024, 0, 0, largest) == ApiError::ok);
    Limits refused{};
    BOOST_CHECK(v537::derive_at_k37((std::uint64_t{1} << 30) + 1, 1024, 0, 0, refused) == ApiError::invalid_argument);
    BOOST_CHECK_EQUAL(largest.max_cells, 74892U);
    BOOST_CHECK_EQUAL(reply_cell_room(largest, 0), 74892U);
    BOOST_CHECK_EQUAL(reply_cell_room(largest, MAX_M), 4U); // (2097012-2096896)/28 = 116/28
    BOOST_CHECK_EQUAL(reply_cell_room(largest, 1000), (2097152U - 140U - 8000U) / 28U);
    // Both sides of the room at |X|=M: 4 cells fit B, and a fifth does not.
    Reply full;
    full.header.epoch = 1;
    full.header.poll_id = 1;
    full.set_size = MAX_M;
    for (std::uint64_t i = 1; i <= MAX_M; ++i) full.exclusions.push_back(i);
    full.cells.assign(4, Cell{});
    full.cells.front().count = static_cast<std::int32_t>(MAX_M);
    BOOST_CHECK(serializes(full));
    full.cells.emplace_back();
    BOOST_CHECK(!serializes(full));
}

// Mutation: a derived limit that drifts from §12's formula, or an allocation outside it, fails.
BOOST_AUTO_TEST_CASE(T12_derived_capacity_envelopes_follow_live_components) {
    // §§8.1, 12 (v5.37): K is 37, so derive_limits takes no sample size and retains K=37 reply sets.
    constexpr std::uint64_t K = 37;
    struct Inputs {
        std::uint64_t m;
        std::uint32_t d;
    };
    for (const auto &in : {Inputs{1, 7}, Inputs{1, 1024}, Inputs{128, 1024}, Inputs{112, 9}, Inputs{262112, 1024}}) {
        Limits l{};
        BOOST_REQUIRE(v537::derive_at_k37(in.m, in.d, 0, 0, l) == ApiError::ok);
        const auto p = 2 * in.m + 32, f = 8 * in.m + 128;
        const auto symbol = std::min<std::uint64_t>((std::uint64_t{1} << 39) - 1, 64 * in.m + 4096);
        const auto cells = std::min<std::uint64_t>(symbol + 1, 74892);
        const auto donors = std::min<std::uint64_t>(in.d, 8);
        BOOST_CHECK_EQUAL(l.max_set_size, in.m);
        BOOST_CHECK_EQUAL(l.max_peers, in.d);
        BOOST_CHECK_EQUAL(l.max_pending, p);
        BOOST_CHECK_EQUAL(l.max_failure_marks, f);
        BOOST_CHECK_EQUAL(l.max_donor_failure_marks, std::max<std::uint64_t>(16, f / 64));
        BOOST_CHECK_EQUAL(l.max_donor_claims, std::max<std::uint64_t>(16, p / 8));
        BOOST_CHECK_EQUAL(l.max_item_records, in.m + p);
        BOOST_CHECK_EQUAL(l.max_capture_records, in.m + p);
        BOOST_CHECK_EQUAL(l.max_batches, in.m);
        BOOST_CHECK_EQUAL(l.max_indexed_inputs, 16 * in.m);
        BOOST_CHECK_EQUAL(l.max_inputs_per_body, 16 * in.m / 16);
        BOOST_CHECK_EQUAL(l.max_symbol_index, symbol);
        BOOST_CHECK_EQUAL(l.max_cells, cells);
        BOOST_CHECK_EQUAL(l.max_retained_cells, K * cells);
        BOOST_CHECK_EQUAL(l.max_inbound_claims, 2 * in.m);
        BOOST_CHECK_EQUAL(l.max_outbound_claims, 2 * in.m + p);
        BOOST_CHECK_EQUAL(l.max_donors_per_id, donors);
        BOOST_CHECK_EQUAL(l.max_donor_records, 8 * (in.m + p + f));
        BOOST_CHECK_EQUAL(l.max_actions, 16 * (std::uint64_t{in.d} + 1) + 4 * cells + 4 * p);
        BOOST_CHECK_EQUAL(l.peer_floor_bytes, 1024U);
        BOOST_CHECK_EQUAL(l.node_floor_bytes, 4096U);
    }
    // §12 max_cached_cells: max_cells, plus each probe index 2^j-1<=M at or above it. Below
    // M=131071 no probe lies above the prefix. At and above it, probe 131071 does, while the next
    // one, 262143, is above the largest M.
    for (const auto &[m, cached] : std::array<std::pair<std::uint64_t, std::uint64_t>, 6>{
             {{128, 12289}, {1106, 74881}, {1107, 74892}, {131070, 74892}, {131071, 74893}, {262112, 74893}}}) {
        Limits cached_limits{};
        BOOST_REQUIRE(v537::derive_at_k37(m, 1024, 0, 0, cached_limits) == ApiError::ok);
        BOOST_CHECK_EQUAL(cached_limits.max_cached_cells, cached);
        BOOST_CHECK_EQUAL(cached_limits.max_cached_cells, cached_limits.max_cells + (m >= 131071 ? 1U : 0U));
    }
    // Literals at M=128, K=37, 1024 peers, worked by hand from §12.
    Limits l{};
    BOOST_REQUIRE(v537::derive_at_k37(128, 1024, 0, 0, l) == ApiError::ok);
    BOOST_CHECK_EQUAL(l.max_pending, 288U);
    BOOST_CHECK_EQUAL(l.max_failure_marks, 1152U);
    BOOST_CHECK_EQUAL(l.max_donor_failure_marks, 18U);
    BOOST_CHECK_EQUAL(l.max_donor_claims, 36U);
    BOOST_CHECK_EQUAL(l.max_item_records, 416U);
    BOOST_CHECK_EQUAL(l.max_cells, 12289U);
    BOOST_CHECK_EQUAL(l.max_retained_cells, 454693U); // 37*12289
    BOOST_CHECK_EQUAL(l.max_donor_records, 12544U);
    BOOST_CHECK_EQUAL(l.max_actions, 16400U + 49156U + 1152U);
    // Invalid inputs leave the output alone.
    Limits untouched{};
    untouched.max_set_size = 77;
    BOOST_CHECK(v537::derive_at_k37(0, 1024, 0, 0, untouched) == ApiError::invalid_argument);
    BOOST_CHECK(v537::derive_at_k37(128, 1025, 0, 0, untouched) == ApiError::invalid_argument);
    BOOST_CHECK_EQUAL(untouched.max_set_size, 77U);

    // Actual allocation against those values, in a five-node mesh recovering across nodes.
    Host h(0x712de, light());
    const auto c = make_body(800000);
    std::vector<TxHandle> xs;
    for (unsigned i = 0; i < MIN_NODES; ++i) xs.push_back(make_body(800001 + i));
    for (std::size_t i = 0; i < MIN_NODES; ++i) add_live(h, 128, 0x712de0 + i, {c, xs[i], xs[(i + 1) % MIN_NODES]});
    h.observe([](const Observation &o) {
        const auto &s = o.after;
        BOOST_CHECK_LE(s.records.size(), 2 * 128 + 32U);
        BOOST_CHECK_LE(s.items.size(), 128 + 2 * 128 + 32U);
        BOOST_CHECK_LE(s.bodies.size(), 128U);
        BOOST_CHECK_LE(s.batches.size(), 128U);
        BOOST_CHECK_LE(s.round.captured_records, 128 + 2 * 128 + 32U);
        BOOST_CHECK_LE(s.round.slots.size(), 37U); // K=37 (§8.1).
        BOOST_CHECK_LE(s.probation.size(), 8 * 128 + 128U);
        BOOST_CHECK_LE(s.rejected.size(), 8 * 128 + 128U);
        BOOST_CHECK_LE(s.local_rejected.size(), 8 * 128 + 128U);
        std::uint64_t donors = 0;
        for (const auto &r : s.records) {
            BOOST_CHECK_LE(r.donors.size(), 8U);
            donors += r.donors.size();
        }
        BOOST_CHECK_LE(donors, 8 * (128 + 288 + 1152U));
        for (const auto &p : s.peers) {
            BOOST_CHECK_LE(p.fault_marks_charged + p.refusal_marks_charged, 18U);
            BOOST_CHECK_LE(p.claims_charged, 36U);
        }
        std::uint64_t retained = s.round.retained_reply_cells;
        BOOST_CHECK_LE(retained, 37U * 12289U);
        for (const auto &decode : s.last_call.decodes) BOOST_CHECK_LE(decode.decode.decoded.size, 2U);
        allocation_bounds(s);
    });
    for (std::size_t i = 0; i < MIN_NODES; ++i) {
        for (std::size_t j = i + 1; j < MIN_NODES; ++j) h.connect(i, j);
    }
    BOOST_REQUIRE(h.run_until([](const Host &host) { return host.equal_truth() && host.truth(0).size() == MIN_NODES + 1; }, 30000000));
    h.audit();
}

// Mutation: a table that counts in-flight records apart from dormant ones, an evicting table, or a
// dormant record counted as Pending, fails the literal 34 or the idle section.
BOOST_AUTO_TEST_CASE(T12_pending_and_fetch_union_capacity) {
    // A DIFF naming one ID is how each peer here claims it: its raw set includes c, as the map
    // states, and a DIFF needs no peel against the growing Ref.
    for (const bool idle : {false, true}) {
        Host h(idle ? 0x712fed : 0x712feed, light());
        const auto c = make_body(1000000);
        std::vector<TxHandle> surviving;
        if (!idle) surviving.push_back(c);
        add_live(h, 1, 0x712fee, surviving);
        std::size_t peak = 0;
        h.observe([&](const Observation &o) {
            allocation_bounds(o.after);
            peak = std::max(peak, o.after.records.size());
            BOOST_CHECK_LE(o.after.records.size(), 34U); // 2*M+32, literal M=1
            if (idle) {
                BOOST_CHECK(o.after.reference.empty());
                for (const auto &r : o.after.records) {
                    BOOST_CHECK_EQUAL(r.recovery_epoch, 0U);
                    BOOST_CHECK(!r.in_reference);
                }
            }
        });
        for (unsigned i = 0; i < 48; ++i) {
            const auto body = make_body(1000001 + i);
            const auto item = h.id_of(0, body);
            const auto peer = h.connect_wire(0, [item](const WireInput &input) -> std::vector<WireReply> {
                if (input.poll == nullptr) return {};
                return {{diff_reply(*input.poll, claim_on(*input.poll, {item}, {}, item)), 100}};
            });
            h.body_rule(0, peer, item, held_forever(body));
        }
        // Read after the 48 peers connect, since a read delivers the tip and §8.1 decides on/off there.
        const auto limits = h.stats(0).limits;
        BOOST_REQUIRE_EQUAL(limits.max_pending, 34U);
        BOOST_REQUIRE_EQUAL(limits.max_donor_claims, 16U);
        BOOST_REQUIRE(h.run_until([&](const Host &) { return peak == 34; }, 500000000));
        h.run_for(5000000);
        BOOST_CHECK_EQUAL(peak, 34U);
        const auto s = h.stats(0);
        BOOST_CHECK_GT(s.counters.recovery_records_refused, 0U);
        if (idle) {
            BOOST_CHECK(s.advertised_ids.empty());
        } else {
            BOOST_REQUIRE_EQUAL(s.advertised_ids.size(), 1U);
            BOOST_CHECK_EQUAL(s.advertised_ids.front(), h.id_of(0, c));
        }
        h.change_tip(0, tip_with(surviving, 1));
        BOOST_CHECK(h.stats(0).records.empty());
    }
}

// Mutation: a ninth donor evicting a usable one fails the unchanged donor list; a donor registered
// through row 1 being charged fails claims_charged; a second fetch from row 1 fails the count.
BOOST_AUTO_TEST_CASE(T12_eight_simultaneous_donors_and_ninth_replacement) {
    for (const bool by_failure : {false, true}) {
        Host h(by_failure ? 0x712d091 : 0x712d090, light());
        const auto c = make_body(121211), body = make_body(121212);
        add_live(h, 1, 0x712d09, {c});
        const auto item = h.id_of(0, body);
        std::set<PeerId> answered;
        std::uint64_t fetches = 0;
        std::uint64_t violations = 0;
        h.observe([&](const Observation &o) {
            allocation_bounds(o.after);
            if (const auto *r = find_record(o.after, item)) {
                if (r->donors.size() > 8) ++violations;
            }
            for (const auto &a : o.actions) {
                if (std::holds_alternative<FetchBody>(a)) ++fetches;
            }
        });
        std::vector<PeerId> peers;
        for (unsigned i = 0; i < 9; ++i) {
            const auto peer = h.connect_wire(0, [&answered, item](const WireInput &input) -> std::vector<WireReply> {
                if (input.poll == nullptr) return {};
                answered.insert(input.peer);
                return {{diff_reply(*input.poll, claim_on(*input.poll, {item}, {}, 0x71209)), 100}};
            });
            peers.push_back(peer);
            auto rule = held_forever(body);
            if (by_failure) rule = failing_rule(BodyStatus::not_found, body->tx_hash()), rule.result_delay = 5000000;
            h.body_rule(0, peer, item, rule);
        }
        // §8.1: on for the tip. One peer above 37 keeps rounds going after the disconnect below, so each round samples
        // 37 of 38 and the nine are in most of them. The fillers abstain, since silent slots would double each round's
        // duration (§6.9) and the ninth donor would register after the window.
        top_up_abstaining(h, 0);
        h.connect_wire(0, silent_peer());
        BOOST_REQUIRE(h.run_until(
            [&](const Host &host) {
                const auto s = host.stats(0);
                const auto *record = find_record(s, item);
                return answered.size() == 9 && record != nullptr && record->donors.size() == 8;
            },
            4000000));
        BOOST_CHECK_EQUAL(fetches, 1U);
        BOOST_CHECK_EQUAL(violations, 0U);
        auto s = h.stats(0);
        const auto *record = find_record(s, item);
        BOOST_REQUIRE(record != nullptr);
        const auto retained = record->donors;
        PeerId ninth = 0;
        for (const auto peer : peers) {
            if (!std::count(retained.begin(), retained.end(), peer)) ninth = peer;
        }
        BOOST_REQUIRE_NE(ninth, 0U);
        // §7.1 row 1 is uncharged: only the first donor carries the record.
        std::uint64_t charged = 0;
        for (const auto &p : s.peers) charged += p.claims_charged;
        BOOST_CHECK_EQUAL(charged, 1U);
        // The ninth's repeated disclosure replaces nobody while all eight stay usable.
        h.run_for(1000000);
        s = h.stats(0);
        record = find_record(s, item);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->donors == retained);
        BOOST_CHECK_EQUAL(fetches, 1U);
        if (by_failure) {
            // A not_found removes the first donor, and the alternate is fetched immediately.
            BOOST_REQUIRE(h.run_until([&](const Host &) { return fetches == 2; }, h.now() + 6000000));
        } else {
            const auto removed = retained.back();
            BOOST_REQUIRE(removed != h.ledger(0).fetches.front().peer);
            h.disconnect_peer(0, removed);
            const auto after = h.stats(0);
            const auto *shrunk = find_record(after, item);
            BOOST_REQUIRE(shrunk != nullptr);
            BOOST_CHECK_EQUAL(shrunk->donors.size(), 7U);
        }
        BOOST_REQUIRE(h.run_until(
            [&](const Host &host) {
                const auto current = host.stats(0);
                const auto *r = find_record(current, item);
                return r != nullptr && r->donors.size() == 8 && std::count(r->donors.begin(), r->donors.end(), ninth) == 1;
            },
            h.now() + 3000000));
        BOOST_CHECK_EQUAL(fetches, by_failure ? 2U : 1U);
        BOOST_CHECK_EQUAL(violations, 0U);
    }
}

// Mutation: skipping any one §6.1 field rule at the node accepts a frame both independent parsers
// refuse, or misses the report; penalizing a wrong version fails the zero count.
BOOST_AUTO_TEST_CASE(T11_literal_valid_version_malformed_fields) {
    std::vector<Bytes> polls, replies;
    const auto first_poll = poll_frame();
    const auto mutate = [](Bytes frame, std::size_t offset, Byte value) {
        frame.at(offset) = value;
        return frame;
    };
    const std::vector<Bytes> nonminimal{Bytes{253, 1, 0}, Bytes{254, 1, 0, 0, 0}, Bytes{255, 1, 0, 0, 0, 0, 0, 0, 0}};
    // POLL: enum domain, modes, header minimums.
    polls.push_back(mutate(first_poll, POLL_MODE_OFFSET, 3)); // Modes 0 to 2 are the domain (§6.1).
    polls.push_back(poll_frame(0, 1, 1)); // probe with n!=0
    polls.push_back(poll_frame(0, 1, 0, {RawCell{}, RawCell{}})); // probe m above its list
    polls.push_back(poll_frame(0, 0, 0)); // prefix with n=0
    polls.push_back(poll_frame(0, 0, 2)); // prefix with m!=n
    polls.push_back([] { auto f = poll_frame(); std::fill_n(f.begin() + 34, 8, Byte{0}); return f; }()); // epoch 0
    polls.push_back(with_poll_id(poll_frame(), 0));
    polls.push_back(poll_frame(1)); // cell 0 count != set_size
    polls.push_back(poll_frame(1, 0, 2, {RawCell{1, 0, 0, 0}, RawCell{2, 0, 0, 0}})); // count above set_size
    polls.push_back(poll_frame(1, 0, 2, {RawCell{1, 0, 0, 0}, RawCell{-1, 0, 0, 0}}));
    polls.push_back(poll_frame(1, 0, 2, {RawCell{1, 0, 0, 0}, RawCell{std::numeric_limits<std::int32_t>::min(), 0, 0, 0}}));
    for (const auto &bad : nonminimal) polls.push_back(splice(first_poll, POLL_M_OFFSET, 1, bad));
    for (const Byte marker : {Byte{253}, Byte{254}, Byte{255}}) {
        auto frame = first_poll;
        frame.resize(POLL_M_OFFSET);
        frame.push_back(marker);
        polls.push_back(std::move(frame));
    }
    {
        auto enormous = first_poll;
        enormous.resize(POLL_M_OFFSET);
        enormous.push_back(255);
        le64(enormous, UINT64_MAX);
        polls.push_back(std::move(enormous));
    }
    {
        auto extra = first_poll;
        extra.push_back(0);
        polls.push_back(std::move(extra));
    }
    // REPLY_MATCH and REPLY_ABSTAIN are exact lengths, and the reason is an enum.
    {
        auto long_match = match_frame();
        long_match.push_back(0);
        replies.push_back(std::move(long_match));
        auto short_match = match_frame();
        short_match.pop_back();
        replies.push_back(std::move(short_match));
        replies.push_back(abstain_frame(4));
        auto long_abstain = abstain_frame();
        long_abstain.push_back(0);
        replies.push_back(std::move(long_abstain));
    }
    // REPLY.
    const auto first_reply = reply_frame();
    replies.push_back(reply_frame(1, {}, {}));         // m=0
    replies.push_back(reply_frame(1, {}, {RawCell{0, 0, 0, 0}})); // cell 0 != set_size
    replies.push_back(reply_frame(1, {}, {RawCell{1, 0, 0, 0}, RawCell{2, 0, 0, 0}}));
    replies.push_back(reply_frame(1, {}, {RawCell{1, 0, 0, 0}, RawCell{-1, 0, 0, 0}}));
    replies.push_back(reply_frame(1, {}, {RawCell{1, 0, 0, 0}, RawCell{std::numeric_limits<std::int32_t>::min(), 0, 0, 0}}));
    replies.push_back(reply_frame(1, {0}));
    replies.push_back(reply_frame(2, {1, 1}, {RawCell{2, 0, 0, 0}}));
    replies.push_back(reply_frame(2, {2, 1}, {RawCell{2, 0, 0, 0}}));
    replies.push_back(reply_frame(1, {1, 2}));          // exclusion_count above set_size
    for (const auto &bad : nonminimal) replies.push_back(splice(reply_frame(1, {5}), REPLY_EXCLUSION_COUNT_OFFSET, 1, bad));
    {
        auto enormous = first_reply;
        enormous.resize(REPLY_EXCLUSION_COUNT_OFFSET);
        enormous.push_back(255);
        le64(enormous, UINT64_MAX);
        replies.push_back(std::move(enormous));
    }
    // REPLY_DIFF: lists.
    replies.push_back(diff_frame(3, {0}, {}, 0, 0, {}));
    replies.push_back(diff_frame(3, {2, 1}, {}, 0, 0, {}));
    replies.push_back(diff_frame(3, {1, 1}, {}, 0, 0, {}));
    replies.push_back(diff_frame(3, {}, {2, 1}, 0, 0, {}));
    replies.push_back(diff_frame(3, {5}, {5}, 0, 0, {}));
    for (const auto &bad : nonminimal) replies.push_back(splice(diff_frame(3, {5}, {}, 0, 0, {}), DIFF_MISSING_COUNT_OFFSET, 1, bad));
    // REPLY_DIFF: exclusion encodings.
    replies.push_back(diff_frame(3, {}, {}, 3, 0, {}));                       // unknown encoding
    replies.push_back(diff_frame(1, {}, {}, 0, 2, ids_payload({1, 2})));      // exclusion_count above set_size
    replies.push_back(diff_frame(3, {}, {}, 0, 1, Bytes(7, 0x01)));           // raw length short
    replies.push_back(diff_frame(3, {}, {}, 0, 1, ids_payload({1, 2})));      // raw length long
    replies.push_back(diff_frame(3, {}, {}, 0, 2, ids_payload({2, 1})));      // raw not ascending
    replies.push_back(diff_frame(3, {}, {}, 0, 1, ids_payload({0})));         // raw zero ID
    replies.push_back(diff_frame(9, {}, {}, 1, 1, Bytes{0x01}));              // bitmap bytes != ceil(9/8)=2
    replies.push_back(diff_frame(3, {}, {}, 1, 1, Bytes{0x09}));              // bitmap unused high bit
    replies.push_back(diff_frame(3, {}, {}, 1, 1, Bytes{0x03}));              // bitmap population != count
    replies.push_back(diff_frame(3, {}, {}, 2, 1, Bytes{0x03}));              // rank not below set_size
    replies.push_back(diff_frame(3, {}, {}, 2, 1, Bytes{0x00, 0x00}));        // rank trailing payload
    replies.push_back(diff_frame(3, {}, {}, 2, 2, Bytes{0x00}));              // count above bytes
    replies.push_back(diff_frame(1000, {}, {}, 2, 1, Bytes{253, 1, 0}));      // rank noncanonical
    for (const auto &frame : polls) expect_malformed(frame);
    for (const auto &frame : replies) expect_malformed(frame);

    Host h(0x711f1e1d, light());
    const auto c = make_body(711);
    add_live(h, 128, 0x711f, {c});
    const auto bad = h.connect_wire(0, silent_peer());
    const auto other = h.connect_wire(0, abstaining_peer(oracle_wire::RESOURCE_LIMITED, 10));
    for (unsigned i = 0; i < MIN_PEERS - 2; ++i) h.connect_wire(0, abstaining_peer(oracle_wire::RESOURCE_LIMITED, 10));
    // A malformed POLL always draws a report and no reply.
    for (const auto &frame : polls) {
        const auto before = reports_against(h, 0, bad);
        const auto sends = h.ledger(0).sends;
        h.inject(0, bad, frame);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), before + 1);
        BOOST_CHECK_EQUAL(h.ledger(0).sends, sends);
        allocation_bounds(h.stats(0));
    }
    // A malformed reply is parsed only if it correlates: then it is terminal and reported.
    for (const auto &frame : replies) {
        const auto poll = fresh_slot(h, 0, bad);
        const auto before = reports_against(h, 0, bad);
        h.inject(0, bad, with_poll_id(frame, poll.poll.header.poll_id));
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), before + 1);
        const auto s = h.stats(0);
        const auto *slot = slot_of(s, bad);
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state == SlotState::terminal);
        BOOST_CHECK(slot->cause == TerminalCause::malformed);
        allocation_bounds(s);
    }
    // §6.1: a wrong version is ignored without penalty, for any kind and however it continues.
    for (const auto &frame : {poll_frame(), match_frame(), abstain_frame()}) {
        for (const Byte version : {Byte{0}, Byte{1}, Byte{2}, Byte{5}, Byte{255}}) {
            auto wrong = frame;
            wrong[0] = version;
            const auto before = reports_against(h, 0, bad);
            const auto sends = h.ledger(0).sends;
            h.inject(0, bad, wrong);
            BOOST_CHECK_EQUAL(reports_against(h, 0, bad), before);
            BOOST_CHECK_EQUAL(h.ledger(0).sends, sends);
            const auto parsed = parse(wrong);
            BOOST_CHECK(parsed.error == ParseError::unsupported_version);
        }
    }
    BOOST_CHECK_EQUAL(reports_against(h, 0, other), 0U);
    h.audit();
}

// Mutation: last-arrival-wins fails the first-correlated order; matching on poll_id without the peer
// fails the crossed reply; not comparing the echoed header fails each mismatch; reading the live set
// instead of the capture fails the proof after a live change; accepting a reply to a past round
// fails the stale check.
BOOST_AUTO_TEST_CASE(T11_normal_response_order_identity_and_snapshot_binding) {
    Host h(0x711b1ad, light());
    const auto c = make_body(711991);
    add_live(h, 128, 0x711b1, {c});
    const auto peers = silent_peers(h, 0);
    const auto bad = peers[0];
    // First correlated arrival wins: an abstention, and then a valid proof.
    {
        const auto poll = fresh_slot(h, 0, bad);
        h.inject(0, bad, abstain_reply(poll.poll, oracle_wire::RESOURCE_LIMITED));
        auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::terminal);
        BOOST_CHECK(slot_of(s, bad)->cause == TerminalCause::abstain_resource_limited);
        const auto duplicates = s.counters.duplicate_replies + s.counters.stale_replies;
        const auto before = reports_against(h, 0, bad);
        h.inject(0, bad, match_reply(poll.poll, poll.candidates));
        s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::terminal);
        BOOST_CHECK(slot_of(s, bad)->cause == TerminalCause::abstain_resource_limited);
        BOOST_CHECK_GT(s.counters.duplicate_replies + s.counters.stale_replies, duplicates);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), before);
    }
    // And in the other order: a verified MATCH stands, and a later bad frame changes nothing.
    {
        const auto poll = fresh_slot(h, 0, bad);
        h.inject(0, bad, match_reply(poll.poll, poll.candidates));
        auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::voted);
        BOOST_CHECK(slot_of(s, bad)->root_match);
        const auto before = reports_against(h, 0, bad);
        h.inject(0, bad, wrong_match_reply(poll.poll));
        h.inject(0, bad, with_poll_id(match_frame(), poll.poll.header.poll_id)); // Wrong header too.
        s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::voted);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), before);
    }
    // No correlation: a future poll_id, and another peer's live poll_id from this peer.
    {
        const auto poll = fresh_slot(h, 0, bad);
        const auto opened = h.stats(0);
        const auto *other_slot = slot_of(opened, peers[1]);
        BOOST_REQUIRE(other_slot != nullptr);
        const auto other_id = other_slot->poll_id;
        for (const auto id : {poll.poll.header.poll_id + 100000, other_id}) {
            auto forged = poll.poll;
            forged.header.poll_id = id;
            const auto before = h.stats(0);
            const auto reports = reports_against(h, 0, bad);
            h.inject(0, bad, match_reply(forged, poll.candidates));
            const auto after = h.stats(0);
            BOOST_CHECK(fingerprint(after) == fingerprint(before));
            BOOST_CHECK(slot_of(after, bad)->state == SlotState::unanswered);
            BOOST_CHECK(slot_of(after, peers[1])->state == slot_of(before, peers[1])->state);
            BOOST_CHECK_EQUAL(reports_against(h, 0, bad), reports);
            BOOST_CHECK_GT(after.counters.stale_replies, before.counters.stale_replies);
        }
    }
    // A reply echoing the poll_id but not the rest of the header is terminal and reported.
    for (unsigned field = 0; field < 3; ++field) {
        const auto poll = fresh_slot(h, 0, bad);
        auto forged = poll.poll;
        if (field == 0) forged.header.tip[0] ^= 1;
        if (field == 1) ++forged.header.epoch;
        if (field == 2) forged.header.prefix[0] ^= 1;
        const auto reports = reports_against(h, 0, bad);
        h.inject(0, bad, match_reply(forged, poll.candidates));
        const auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::terminal);
        BOOST_CHECK(slot_of(s, bad)->cause == TerminalCause::header_mismatch);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), reports + 1);
    }
    // §6.6: a wrong proof is terminal and reported. So is a root_vote equal to the captured root.
    {
        const auto poll = fresh_slot(h, 0, bad);
        const auto reports = reports_against(h, 0, bad);
        h.inject(0, bad, wrong_match_reply(poll.poll));
        const auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->cause == TerminalCause::invalid_proof);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), reports + 1);
    }
    {
        const auto poll = fresh_slot(h, 0, bad);
        const auto reports = reports_against(h, 0, bad);
        DiffOptions options;
        options.root_vote = poll.poll.root;
        h.inject(0, bad, diff_reply(poll, claim_on(poll, {}, {}), options));
        const auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->cause == TerminalCause::inconsistent_reply);
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), reports + 1);
    }
    // The capture binds: a live change between poll and reply does not alter what the proof means.
    {
        const auto poll = fresh_slot(h, 0, bad);
        h.admit(0, make_body(711992));
        h.remove(0, key_of(c), RemovalReason::other);
        h.inject(0, bad, match_reply(poll.poll, poll.candidates));
        const auto s = h.stats(0);
        BOOST_CHECK(slot_of(s, bad)->state == SlotState::voted);
        const auto reports = reports_against(h, 0, bad);
        // A reply to an earlier round is discarded entirely, even with a correct proof.
        const auto next = fresh_slot(h, 0, bad);
        BOOST_REQUIRE_NE(next.poll.header.poll_id, poll.poll.header.poll_id);
        const auto before = h.stats(0);
        h.inject(0, bad, match_reply(poll.poll, poll.candidates));
        const auto after = h.stats(0);
        BOOST_CHECK(slot_of(after, bad)->state == SlotState::unanswered);
        BOOST_CHECK_GT(after.counters.stale_replies, before.counters.stale_replies);
        BOOST_CHECK(after.last_call.round_votes_applied.empty());
        BOOST_CHECK_EQUAL(reports_against(h, 0, bad), reports);
    }
    h.audit();
}

// Mutation: dropping the awaiting record at suspension, zeroing its item, fetching after the
// ceiling, or refusing a host admission during suspension each fails its own check below.
BOOST_AUTO_TEST_CASE(T12_suspension_preserves_awaiting_admission_and_existing_confidence) {
    enum class Ending { tip, admission, resync };
    unsigned subcase = 0;
    for (const auto outcome : {BodyStatus::not_found, BodyStatus::invalid, BodyStatus::refused}) {
        for (const auto ending : {Ending::tip, Ending::admission, Ending::resync}) {
            ++subcase;
            // Hand count at M=2: P=36, F=144, Q=16. Through not_found that takes 18 donors at two
            // marks each. A has a real admitted result with no TxAdmitted yet; B is in flight. v5.37: 37
            // donors, all of §8.1's sample, so A's item gets 37 YES and counts IN, where 18 would be under `a`.
            Host h(0x712a000 + subcase, light());
            const auto c = make_body(3000000), body_a = make_body(3000001), body_b = make_body(3000002);
            add_live(h, 2, 0x712a00 + subcase, {c});
            const auto a = h.id_of(0, body_a), b = h.id_of(0, body_b);
            const auto new_claim = h.id_of(0, make_body(3200000));
            bool replies_enabled = true, failures_enabled = false, new_claim_phase = false;
            unsigned new_claim_responses = 0;
            std::vector<PeerId> peers(MIN_PEERS);
            std::vector<std::vector<ShortId>> failure_ids(MIN_PEERS);
            std::vector<std::size_t> next(MIN_PEERS, 0);
            for (std::size_t d = 0; d < MIN_PEERS; ++d) {
                peers[d] = h.connect_wire(0, [&, d](const WireInput &input) -> std::vector<WireReply> {
                    if (!replies_enabled || input.poll == nullptr) return {};
                    IdSet excluded;
                    if (failures_enabled && next[d] < failure_ids[d].size()) excluded.insert(failure_ids[d][next[d]++]);
                    if (new_claim_phase) {
                        excluded.insert(new_claim);
                        ++new_claim_responses;
                    }
                    return {{diff_reply(*input.poll, claim_on(*input.poll, {a, b}, excluded, 0x712a)), 1}};
                });
            }
            for (std::size_t d = 0; d < MIN_PEERS; ++d) {
                BodyRule a_rule;
                a_rule.body = body_a;
                a_rule.result_delay = 1;
                a_rule.deliver_admission = false;
                h.body_rule(0, peers[d], a, a_rule);
                BodyRule b_rule;
                b_rule.status = BodyStatus::not_found;
                b_rule.binding = BodyBinding::unbound;
                b_rule.result_delay = 20000000;
                h.body_rule(0, peers[d], b, b_rule);
                for (unsigned i = 0; i < 20; ++i) {
                    const auto hash = hash_from_seed(0x7310000 + 1000 * d + i);
                    const auto id = h.id_of(0, hash);
                    failure_ids[d].push_back(id);
                    h.body_rule(0, peers[d], id, failing_rule(outcome, hash));
                }
            }
            // Read once the peers are connected: a read delivers the tip, and §8.1 decides on/off there.
            const auto limits = h.stats(0).limits;
            BOOST_REQUIRE_EQUAL(limits.max_failure_marks, 144U);
            BOOST_REQUIRE_EQUAL(limits.max_donor_failure_marks, 16U);
            BOOST_REQUIRE_EQUAL(limits.max_pending, 36U);
            // Establish A's evidence and its admitted-result gap, and B's in-flight fetch.
            BOOST_REQUIRE(h.run_until(
                [&](const Host &host) {
                    const auto s = host.stats(0);
                    const auto *ra = find_record(s, a);
                    const auto *rb = find_record(s, b);
                    const auto *ia = find_item(s, a);
                    return ra != nullptr && ra->state == RecordState::awaiting_admission && rb != nullptr &&
                           rb->state == RecordState::in_flight && ia != nullptr && ia->count_in != 0;
                },
                10000000));
            const auto established = h.stats(0);
            const auto saved_a = *find_record(established, a);
            BOOST_REQUIRE(saved_a.expected_tx_hash.has_value());
            BOOST_CHECK(*saved_a.expected_tx_hash == body_a->tx_hash());
            BOOST_CHECK_EQUAL(h.truth(0).count(a), 1U);
            BOOST_CHECK(find_body(established, key_of(body_a)) == nullptr);
            const auto saved_b_token = find_record(established, b)->fetch_id;
            std::optional<Stats> before_suspension, after_suspension;
            unsigned fetch_actions = 0, a_notifications = 0, late_b_results = 0;
            h.observe([&](const Observation &o) {
                allocation_bounds(o.after);
                for (const auto &action : o.actions) {
                    if (std::holds_alternative<FetchBody>(action)) ++fetch_actions;
                }
                if (!o.before.suspended_unadmitted && o.after.suspended_unadmitted) {
                    BOOST_CHECK(!before_suspension.has_value());
                    before_suspension = o.before;
                    after_suspension = o.after;
                }
            });
            h.observe_delivery([&](const DeliveryObservation &o) {
                if (o.stage == DeliveryStage::admission_callback && o.item == a) ++a_notifications;
                if (o.stage == DeliveryStage::result_callback && o.fetch_id == saved_b_token) ++late_b_results;
            });
            failures_enabled = true;
            BOOST_REQUIRE(h.run_until([](const Host &host) { return host.stats(0).suspended_unadmitted; }, h.now() + 15000000, 5000000));
            BOOST_REQUIRE(before_suspension.has_value());
            BOOST_REQUIRE(after_suspension.has_value());
            const auto &before = *before_suspension;
            const auto &after = *after_suspension;
            BOOST_CHECK_LE(table_size(before, outcome), 144U);
            BOOST_CHECK_EQUAL(table_size(after, outcome), 144U);
            // The awaiting obligation and its evidence are preserved, exactly, across the call.
            const auto *ra = find_record(after, a);
            BOOST_REQUIRE(ra != nullptr);
            BOOST_CHECK(ra->state == RecordState::awaiting_admission);
            BOOST_CHECK(ra->fetch_id == saved_a.fetch_id);
            BOOST_CHECK(ra->expected_tx_hash == saved_a.expected_tx_hash);
            BOOST_CHECK(ra->recovery_epoch == saved_a.recovery_epoch);
            BOOST_CHECK(holds(after.reference, a));
            const auto *ib = find_item(before, a);
            const auto *ia = find_item(after, a);
            BOOST_REQUIRE(ib != nullptr);
            BOOST_REQUIRE(ia != nullptr);
            BOOST_CHECK_NE(ib->count_in, 0U);
            BOOST_CHECK(same_item(*ib, *ia));
            BOOST_CHECK_LE(after.records.size(), before.records.size());
            BOOST_CHECK_LE(after.records.size(), 36U);
            BOOST_CHECK_EQUAL(h.truth(0).count(a), 1U);
            BOOST_CHECK(find_body(after, key_of(body_a)) == nullptr);
            // No new claim, and no fetch, for the rest of this tip.
            const auto fetches_at_suspension = fetch_actions;
            new_claim_phase = true;
            BOOST_REQUIRE(h.run_until([&](const Host &) { return new_claim_responses > 0; }, h.now() + 5000000));
            h.run_for(1000);
            BOOST_CHECK_EQUAL(fetch_actions, fetches_at_suspension);
            const auto claimed = h.stats(0);
            BOOST_CHECK(find_record(claimed, new_claim) == nullptr);
            // Quiesce: no peer, no round. The awaiting record and its evidence stand.
            replies_enabled = false;
            for (const auto peer : peers) h.disconnect_peer(0, peer);
            h.timer(0);
            h.run_for(5000);
            const auto quiet = h.stats(0);
            const auto *quiet_record = find_record(quiet, a);
            const auto *quiet_item = find_item(quiet, a);
            BOOST_REQUIRE(quiet_record != nullptr);
            BOOST_REQUIRE(quiet_item != nullptr);
            BOOST_CHECK(quiet_record->fetch_id == saved_a.fetch_id);
            BOOST_CHECK(quiet_record->expected_tx_hash == saved_a.expected_tx_hash);
            BOOST_CHECK(quiet.suspended_unadmitted);
            BOOST_CHECK_EQUAL(fetch_actions, fetches_at_suspension);
            const auto held_item = *quiet_item;
            const auto other_body = make_body(3300000);
            if (ending == Ending::tip) {
                // §7.3: ordinary admissions continue during suspension.
                h.admit(0, other_body);
                BOOST_CHECK(h.last_error(0) == ApiError::ok);
                const auto admitted = h.stats(0);
                const auto *open = find_body(admitted, key_of(other_body));
                BOOST_REQUIRE(open != nullptr);
                BOOST_CHECK(open->body_class == BodyClass::open);
                BOOST_CHECK(admitted.suspended_unadmitted);
                h.change_tip(0, tip_with({}, 1));
                const auto reset = h.stats(0);
                BOOST_CHECK(!reset.suspended_unadmitted);
                BOOST_CHECK(reset.records.empty());
                BOOST_CHECK(reset.items.empty());
                BOOST_CHECK(reset.probation.empty());
                BOOST_CHECK(reset.rejected.empty());
                BOOST_CHECK(reset.local_rejected.empty());
                BOOST_CHECK(h.truth(0).empty());
            } else if (ending == Ending::admission) {
                h.admit(0, body_a);
                const auto admitted = h.stats(0);
                const auto *body = find_body(admitted, key_of(body_a));
                BOOST_REQUIRE(body != nullptr);
                BOOST_CHECK(body->body_class == BodyClass::active);
                const auto *item = find_item(admitted, a);
                BOOST_REQUIRE(item != nullptr);
                BOOST_CHECK(same_item(*item, held_item));
                BOOST_CHECK(find_record(admitted, a) == nullptr);
                BOOST_CHECK(admitted.suspended_unadmitted);
                BOOST_CHECK_EQUAL(a_notifications, 1U);
            } else {
                // §11.2: a resync that shows the body absent ends the record and its item.
                h.remove_unnotified(0, key_of(body_a));
                h.overflow_journal(0);
                h.resync(0);
                BOOST_CHECK(h.last_error(0) == ApiError::ok);
                const auto resynced = h.stats(0);
                BOOST_CHECK(!resynced.resync_pending);
                BOOST_CHECK(find_record(resynced, a) == nullptr);
                BOOST_CHECK(find_item(resynced, a) == nullptr);
                BOOST_CHECK(resynced.suspended_unadmitted);
                h.admit(0, other_body);
                BOOST_CHECK(h.last_error(0) == ApiError::ok);
                const auto admitted = h.stats(0);
                const auto *open = find_body(admitted, key_of(other_body));
                BOOST_REQUIRE(open != nullptr);
                BOOST_CHECK(open->body_class == BodyClass::open);
            }
            // B's outcome arrives once. An awaiting body's admission is never repeated.
            h.run_for(25000000, 1000000);
            BOOST_CHECK_EQUAL(late_b_results, 1U);
            BOOST_CHECK_EQUAL(a_notifications, ending == Ending::admission ? 1U : 0U);
            BOOST_CHECK_EQUAL(fetch_actions, fetches_at_suspension);
            const auto final_stats = h.stats(0);
            allocation_bounds(final_stats);
            if (ending == Ending::tip) {
                BOOST_CHECK(final_stats.advertised_ids.empty());
                BOOST_CHECK(final_stats.records.empty());
                BOOST_CHECK(final_stats.items.empty());
            } else {
                BOOST_CHECK(final_stats.suspended_unadmitted);
                BOOST_CHECK(find_record(final_stats, a) == nullptr);
            }
            if (ending == Ending::admission) {
                const auto *item = find_item(final_stats, a);
                BOOST_REQUIRE(item != nullptr);
                BOOST_CHECK(same_item(*item, held_item));
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2::test
