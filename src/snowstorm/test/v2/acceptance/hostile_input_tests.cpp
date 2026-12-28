// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T23: hostile input. Frames are written by hand or derived from a valid frame by a stated edit.
// Expected verdicts come from §6.1 and the independent parser, compared frame by frame.
#include "fixture_v2.h"
#include "peer_script.h"
#include "wire_literals.h"
#include "../oracle/capture_model.h"
#include "../oracle/common.h"
#include <algorithm>
#include <limits>

namespace snowstorm::v2::test {
namespace {
using namespace literal;
namespace capture_model = snowstorm_v2_oracle::capture;
namespace oracle = snowstorm_v2_oracle;

/** One live node holding c, cut first, and three silent scripted peers. */
struct Hostile {
    Host host;
    TxHandle c;
    ShortId id_c{};
    std::array<PeerId, MIN_PEERS> peers{};
    explicit Hostile(std::uint64_t seed, std::uint64_t m = 128) : host(seed, light()), c(make_body(seed ^ 0x2300)) {
        add_live(host, m, seed, {c});
        for (auto &peer : peers) peer = host.connect_wire(0, silent_peer());
        id_c = host.id_of(0, c);
    }
    PeerId bad() const { return peers[0]; }
};
/** §6.5: a correlated frame that fails to parse is terminal as `malformed`, and reported. */
void expect_correlated_malformed(Hostile &f, const Bytes &frame) {
    const auto poll = fresh_slot(f.host, 0, f.bad());
    const auto reports = reports_against(f.host, 0, f.bad());
    const auto fetches = f.host.ledger(0).fetches.size();
    f.host.inject(0, f.bad(), with_poll_id(frame, poll.poll.header.poll_id));
    const auto after = f.host.stats(0);
    const auto *slot = slot_of(after, f.bad());
    BOOST_REQUIRE(slot != nullptr);
    BOOST_CHECK(slot->state == SlotState::terminal);
    BOOST_CHECK(slot->cause == TerminalCause::malformed);
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports + 1);
    BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), fetches);
    BOOST_CHECK(after.last_call.round_votes_applied.empty());
}
/** §6.6: terminal with no penalty, no effect and no vote. */
void expect_nonpunitive_terminal(Hostile &f, const Bytes &frame) {
    const auto reports = reports_against(f.host, 0, f.bad());
    const auto fetches = f.host.ledger(0).fetches.size();
    const auto records = f.host.stats(0).records.size();
    f.host.inject(0, f.bad(), frame);
    const auto after = f.host.stats(0);
    const auto *slot = slot_of(after, f.bad());
    BOOST_REQUIRE(slot != nullptr);
    BOOST_CHECK(slot->state == SlotState::terminal);
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports);
    BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), fetches);
    BOOST_CHECK_EQUAL(after.records.size(), records);
}
/** A valid DIFF as the oracle's struct, ready for one hostile edit. */
oracle_wire::Diff valid_diff(const PollRecord &poll, const PeerClaim &claim, const DiffOptions &options = {}) {
    const auto parsed = oracle_wire::parse(diff_reply(poll, claim, options));
    return std::get<oracle_wire::Diff>(*parsed.message);
}
/** What a live node's own context requires of a poll sent to it. */
oracle_wire::Poll poll_to(const Stats &s, std::uint64_t poll_id, std::uint64_t set_size, std::vector<oracle_wire::Cell> cells) {
    oracle_wire::Poll poll;
    poll.header.tip = s.tip_context;
    poll.header.epoch = s.epoch;
    poll.header.prefix = s.prefix_root;
    poll.header.poll_id = poll_id;
    poll.nonce[0] = 0x23;
    poll.root = hash_from_seed(0x2323);
    poll.set_size = set_size;
    poll.mode = 0;
    poll.n = cells.size();
    poll.cells = std::move(cells);
    return poll;
}
/** The reply the node returned from its most recent call to `peer`, parsed. */
std::optional<oracle_wire::Message> reply_of(const Host &host, NodeId node, PeerId peer) {
    for (const auto &action : host.last_actions(node)) {
        if (const auto *send = std::get_if<Send>(&action); send != nullptr && send->peer == peer) {
            auto parsed = oracle_wire::parse(send->bytes);
            if (parsed.verdict == oracle_wire::Verdict::ok && !std::holds_alternative<oracle_wire::Poll>(*parsed.message)) return parsed.message;
        }
    }
    return std::nullopt;
}
std::uint64_t committed_claims(const Stats &s, PeerId peer) {
    std::uint64_t total = 0;
    for (const auto &entry : s.last_call.decodes) {
        if (entry.peer == peer) total += entry.decode.decoded.size;
    }
    return total;
}
std::vector<oracle_wire::Cell> residual_of(const std::vector<oracle_wire::Cell> &cells, const std::set<std::uint64_t> &ref) {
    std::vector<oracle_wire::Cell> out;
    const auto own = snowstorm_oracle::encode(ref, 0, cells.size());
    for (std::size_t i = 0; i < cells.size(); ++i) out.push_back(snowstorm_oracle::subtract(cells[i], own[i]));
    return out;
}
std::vector<std::uint64_t> iota(std::uint64_t n) {
    std::vector<std::uint64_t> out(n);
    for (std::uint64_t i = 0; i < n; ++i) out[i] = i;
    return out;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: reading a cell count without its §6.1 range check, or storing INT32_MIN and negating it
// later, accepts one of these frames.
BOOST_AUTO_TEST_CASE(T23_malformed_cells) {
    const auto minimum = std::numeric_limits<std::int32_t>::min();
    const std::vector<std::vector<RawCell>> bad_cells{
        {RawCell{4, 0, 0, 0}},                         // cell 0 differs from set_size 3
        {RawCell{2, 0, 0, 0}},                         // cell 0 differs from set_size 3
        {RawCell{minimum, 0, 0, 0}},                   // forbidden at cell 0
        {RawCell{3, 0, 0, 0}, RawCell{4, 0, 0, 0}},    // above set_size
        {RawCell{3, 0, 0, 0}, RawCell{-1, 0, 0, 0}},   // negative
        {RawCell{3, 0, 0, 0}, RawCell{minimum, 0, 0, 0}},
    };
    Hostile f(0x2301);
    for (const auto &cells : bad_cells) {
        const auto poll = poll_frame(3, 0, cells.size(), cells);
        expect_malformed(poll);
        const auto reports = reports_against(f.host, 0, f.bad());
        const auto sends = f.host.ledger(0).sends;
        f.host.inject(0, f.bad(), poll);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports + 1);
        BOOST_CHECK_EQUAL(f.host.ledger(0).sends, sends);
        const auto reply = reply_frame(3, {}, cells);
        expect_malformed(reply);
        expect_correlated_malformed(f, reply);
    }
    // Probe-mode cells obey the same rule.
    expect_malformed(poll_frame(3, 1, 0, {RawCell{2, 0, 0, 0}}));
    expect_valid(poll_frame(3, 1, 0, {RawCell{3, 0, 0, 0}, RawCell{3, 0, 0, 0}}));
    // Arbitrary syndromes are not malformed: only a peel can judge them.
    expect_valid(reply_frame(3, {}, {RawCell{3, ~0ULL, ~0ULL, ~0ULL}, RawCell{0, ~0ULL, 1, 2}}));
}

// Mutation: keying item or record state by hash or body, not ID, splits the bucket; associating a
// colliding body with a record bound to another hash admits a body nobody fetched; accepting a
// matched outcome by ID alone takes a hash that does not map to it.
// Design pending: a later design may repair short-ID collisions, which would change this area.
BOOST_AUTO_TEST_CASE(T23_grinding_collisions_on_short_ids) {
    // A pair found by search under this key, worked offline and rechecked here independently.
    constexpr ShortIdKey key{0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
    constexpr ShortId collision = 0xf59bc9a6ce828e7bULL;
    const TxHash hash_a{0xa9, 0xd6, 0xe4, 0x25, 0xdf, 0x72, 0xfd, 0xca};
    const TxHash hash_b{0x11, 0x57, 0x00, 0xdb, 0xc1, 0xc8, 0x97, 0xc7};
    BOOST_REQUIRE_EQUAL(oracle::short_id(key.k0, key.k1, hash_a), collision);
    BOOST_REQUIRE_EQUAL(oracle::short_id(key.k0, key.k1, hash_b), collision);
    const TxHandle body_a = std::make_shared<TestBody>(hash_from_seed(0x23a), hash_a, std::vector<OutPointKey>{{hash_from_seed(0x23c), 0}});
    const TxHandle body_b = std::make_shared<TestBody>(hash_from_seed(0x23b), hash_b, std::vector<OutPointKey>{{hash_from_seed(0x23d), 0}});
    auto tip = default_tip();
    tip.key = key;
    const auto c = make_body(0x2302);
    {
        // Both bodies are one ID on the wire, with one item, and leave A only with the last one.
        Host host(0x2302, light());
        auto config = default_config(128, 0x2302);
        tip.surviving = std::vector<TxHandle>{c, body_a, body_b};
        host.add_node(std::move(config), tip);
        top_up(host, 0); // §8.1: on for the tip, so its first cut runs.
        const auto s = host.stats(0);
        BOOST_CHECK_EQUAL(s.advertised_ids.size(), 2U);
        BOOST_CHECK(holds(s.advertised_ids, collision));
        BOOST_CHECK_EQUAL(std::count_if(s.items.begin(), s.items.end(), [&](const auto &i) { return i.item == collision; }), 1);
        host.remove(0, key_of(body_a), RemovalReason::other);
        BOOST_CHECK(holds(host.stats(0).advertised_ids, collision));
        host.remove(0, key_of(body_b), RemovalReason::other);
        BOOST_CHECK(!holds(host.stats(0).advertised_ids, collision));
    }
    {
        // A record bound to A's hash is not consumed by colliding B. B enters U, and A then lands.
        Host host(0x2303, light());
        auto config = default_config(128, 0x2303);
        tip.surviving = std::vector<TxHandle>{c};
        host.add_node(std::move(config), tip);
        const auto peers = silent_peers(host, 0);
        const auto poll = fresh_slot(host, 0, peers[0]);
        BodyRule rule;
        rule.body = body_a;
        rule.result_delay = 1;
        rule.deliver_admission = false;
        host.body_rule(0, peers[0], collision, rule);
        host.inject(0, peers[0], diff_reply(poll, claim_on(poll, {collision}, {})));
        BOOST_REQUIRE(host.run_until(
            [&](const Host &h) {
                const auto s = h.stats(0);
                const auto *r = find_record(s, collision);
                return r != nullptr && r->state == RecordState::awaiting_admission;
            },
            host.now() + 1000000));
        host.admit(0, body_b);
        const auto after_b = host.stats(0);
        const auto *entry_b = find_body(after_b, key_of(body_b));
        BOOST_REQUIRE(entry_b != nullptr);
        BOOST_CHECK(entry_b->body_class == BodyClass::open);
        const auto *record = find_record(after_b, collision);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->expected_tx_hash == hash_a);
        host.admit(0, body_a);
        const auto after_a = host.stats(0);
        const auto *entry_a = find_body(after_a, key_of(body_a));
        BOOST_REQUIRE(entry_a != nullptr);
        BOOST_CHECK(entry_a->body_class == BodyClass::active);
        BOOST_CHECK(find_record(after_a, collision) == nullptr);
    }
    {
        // §7.3: a matched outcome's hash must map to the ID. Otherwise this is a host contract
        // error, with no mutation and no peer penalty, however the ID was ground.
        Hostile f(0x2304);
        const auto hash = hash_from_seed(0x2304);
        const auto id = f.host.id_of(0, hash);
        const auto poll = fresh_slot(f.host, 0, f.bad());
        BodyRule hold;
        hold.status = BodyStatus::not_found;
        hold.binding = BodyBinding::unbound;
        hold.result_delay = 1000000000;
        f.host.body_rule(0, f.bad(), id, hold);
        f.host.inject(0, f.bad(), diff_reply(poll, claim_on(poll, {id}, {})));
        BOOST_REQUIRE_EQUAL(f.host.ledger(0).fetches.size(), 1U);
        const auto token = f.host.ledger(0).fetches.front().fetch_id;
        const auto reports = reports_against(f.host, 0, f.bad());
        const auto before = f.host.stats(0);
        BodyOutcome wrong;
        wrong.fetch_id = token;
        wrong.status = BodyStatus::admitted;
        wrong.binding = BodyBinding::matched;
        wrong.body_tx_hash = hash_from_seed(0x2305);
        f.host.apply(0, wrong);
        BOOST_CHECK(f.host.last_error(0) == ApiError::host_contract_error);
        const auto after = f.host.stats(0);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports);
        const auto *record = find_record(after, id);
        BOOST_REQUIRE(record != nullptr);
        BOOST_CHECK(record->state == find_record(before, id)->state);
        BOOST_CHECK(record->fetch_id == token);
    }
}

// Mutation: a responder peel without the 2M claim limit commits more than it may; one that lowers
// it refuses the exact boundary.
BOOST_AUTO_TEST_CASE(T23_overcapacity_inbound_peel_at_two_m) {
    // M=1, so a poll's peel may hold 2M=2 signed claims. The model confirms each set is peelable
    // with these cells, so the node's only reason to stop is the limit.
    constexpr std::uint64_t CELLS = 64;
    for (const std::uint64_t extra : {std::uint64_t{2}, std::uint64_t{3}}) {
        Hostile f(0x2310 + extra, 1);
        const auto stats = f.host.stats(0);
        BOOST_REQUIRE_EQUAL(stats.limits.max_inbound_claims, 2U);
        std::set<std::uint64_t> raw{f.id_c};
        for (std::uint64_t i = 0; i < extra; ++i) raw.insert(0x2310000 + i);
        const auto cells = snowstorm_oracle::encode(raw, 0, CELLS);
        const auto residual = residual_of(cells, {f.id_c});
        const auto indices = iota(CELLS);
        const auto model = capture_model::peel(residual, indices, {f.id_c});
        BOOST_REQUIRE(model.complete.has_value());
        BOOST_REQUIRE_EQUAL(model.complete->positive.size(), extra);
        const auto frame = oracle_wire::encode(poll_to(stats, 1, raw.size(), cells));
        f.host.inject(0, f.bad(), frame);
        const auto reply = reply_of(f.host, 0, f.bad());
        BOOST_REQUIRE(reply.has_value());
        const auto after = f.host.stats(0);
        BOOST_CHECK_LE(committed_claims(after, f.bad()), 2U);
        BOOST_CHECK_LE(f.host.ledger(0).fetches.size(), 2U);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), 0U);
        if (extra == 2) {
            const auto *diff = std::get_if<oracle_wire::Diff>(&*reply);
            BOOST_REQUIRE(diff != nullptr);
            BOOST_CHECK_EQUAL(diff->wanted.size(), 2U);
            BOOST_CHECK(diff->missing.empty());
            BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), 2U);
        } else {
            // §12: a peel over its claim limit commits nothing, and the poll gets the fallback.
            BOOST_CHECK(std::holds_alternative<oracle_wire::Reply>(*reply));
            BOOST_CHECK_EQUAL(committed_claims(after, f.bad()), 0U);
            BOOST_CHECK(f.host.ledger(0).fetches.empty());
        }
    }
}

// Mutation: a reply peel without the 2M+P limit, or one committing a part above it, commits claims at 37; a first donor without the claim
// limit starts more than 16 fetches from one reply.
BOOST_AUTO_TEST_CASE(T23_overcapacity_reply_peel_at_two_m_plus_p) {
    // M=1: 2M+P=36 signed claims per reply peel. A first donor carries at most 16 live records.
    constexpr std::uint64_t CELLS = 512;
    for (const std::uint64_t extra : {std::uint64_t{36}, std::uint64_t{37}}) {
        Hostile f(0x2320 + extra, 1);
        BOOST_REQUIRE_EQUAL(f.host.stats(0).limits.max_outbound_claims, 36U);
        const auto poll = fresh_slot(f.host, 0, f.bad());
        IdSet named;
        for (std::uint64_t i = 0; i < extra; ++i) named.insert(0x2320000 + i);
        // Named as candidates, so no exclusions: this case tests the claim limit alone.
        const auto claim = claim_on(poll, named, {});
        const auto cells = snowstorm_oracle::encode(std::set<std::uint64_t>(claim.raw.begin(), claim.raw.end()), 0, CELLS);
        const auto model = capture_model::peel(residual_of(cells, {f.id_c}), iota(CELLS), {f.id_c});
        BOOST_REQUIRE(model.complete.has_value());
        BOOST_REQUIRE_EQUAL(model.complete->positive.size(), extra);
        const auto before = f.host.stats(0);
        f.host.inject(0, f.bad(), fallback_reply(poll.poll, claim, CELLS));
        const auto after = f.host.stats(0);
        BOOST_CHECK_LE(committed_claims(after, f.bad()), 36U);
        BOOST_CHECK_LE(f.host.ledger(0).fetches.size(), 16U);
        BOOST_CHECK_LE(after.records.size(), 34U);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), 0U);
        const auto *slot = slot_of(after, f.bad());
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->state != SlotState::unanswered);
        if (extra == 36) {
            // A complete decode at the limit: claims are refused by the donor's quota, no eviction.
            BOOST_CHECK_EQUAL(committed_claims(after, f.bad()), 36U);
            BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), 16U);
            BOOST_CHECK_GT(after.counters.donor_quota_refusals + after.counters.recovery_records_refused,
                           before.counters.donor_quota_refusals + before.counters.recovery_records_refused);
            BOOST_CHECK(slot->state == SlotState::voted);
        } else {
            // §12: over the limit commits nothing, since a partial list would let the sender choose.
            BOOST_CHECK_EQUAL(committed_claims(after, f.bad()), 0U);
            BOOST_CHECK(f.host.ledger(0).fetches.empty());
            BOOST_CHECK(after.records.empty());
        }
    }
    // A reply beyond this node's cell limit is terminal with no fault (§6.1, "as a reply").
    Hostile f(0x2329, 1);
    const auto limit = f.host.stats(0).limits.max_cells;
    BOOST_REQUIRE_EQUAL(limit, 4161U);
    const auto poll = fresh_slot(f.host, 0, f.bad());
    const auto claim = claim_on(poll, {}, {});
    expect_nonpunitive_terminal(f, fallback_reply(poll.poll, claim, limit + 1));
    const auto after = f.host.stats(0);
    BOOST_CHECK(slot_of(after, f.bad())->cause == TerminalCause::over_limit);
    BOOST_CHECK_EQUAL(after.round.retained_reply_cells, 0U);
}

// Mutation: skipping one encoding's length or population check, or decoding a raw ID without the
// basis, applies a hostile exclusion; penalizing a basis-level failure fails the zero report.
BOOST_AUTO_TEST_CASE(T23_hostile_exclusions_in_each_encoding) {
    // Basis {10,20,30} with 20 excluded: structural failures, frame by frame, per encoding.
    const std::vector<Bytes> structural{
        diff_frame(3, {}, {}, 0, 1, Bytes(9, 1)),                 // raw oversize
        diff_frame(3, {}, {}, 0, 2, ids_payload({20})),           // raw wrong population
        diff_frame(3, {}, {}, 0, 1, [] { auto p = ids_payload({20}); p.push_back(0); return p; }()), // raw trailing
        diff_frame(3, {}, {}, 1, 1, Bytes{0x02, 0x00}),           // bitmap oversize
        diff_frame(3, {}, {}, 1, 2, Bytes{0x02}),                 // bitmap wrong population
        diff_frame(3, {}, {}, 1, 0, Bytes{0x02}),                 // bitmap wrong population
        diff_frame(3, {}, {}, 1, 1, Bytes{0x0a}),                 // bitmap bit past set_size
        diff_frame(3, {}, {}, 2, 1, Bytes{0x01, 0x00}),           // rank trailing
        diff_frame(3, {}, {}, 2, 1, Bytes{0x03}),                 // rank outside set_size
        diff_frame(3, {}, {}, 2, 2, Bytes{0x01, 0x01}),           // rank second past set_size
    };
    Hostile f(0x2330);
    for (const auto &frame : structural) {
        expect_malformed(frame);
        expect_correlated_malformed(f, frame);
    }
    // Direct decoding against a basis agrees with the independent decoder.
    const std::vector<ShortId> basis{10, 20, 30};
    const auto decode = [&](const Bytes &frame) {
        const auto parsed = parse(frame);
        BOOST_REQUIRE(parsed.error == ParseError::ok);
        std::vector<ShortId> out;
        const auto ok = decode_exclusions(std::get<ReplyDiff>(*parsed.message), basis, out);
        const auto model = oracle_wire::parse(frame);
        const auto &diff = std::get<oracle_wire::Diff>(*model.message);
        const auto expected = capture_model::decode_exclusions(diff.encoding, diff.exclusion_count, diff.payload, basis);
        BOOST_CHECK_EQUAL(ok, expected.has_value());
        if (ok && expected) BOOST_CHECK(out == *expected);
        return ok ? std::optional(out) : std::nullopt;
    };
    BOOST_CHECK((decode(diff_frame(3, {}, {}, 0, 1, ids_payload({20}))) == std::vector<ShortId>{20}));
    BOOST_CHECK((decode(diff_frame(3, {}, {}, 1, 1, Bytes{0x02})) == std::vector<ShortId>{20}));
    BOOST_CHECK((decode(diff_frame(3, {}, {}, 2, 1, Bytes{0x01})) == std::vector<ShortId>{20}));
    BOOST_CHECK((decode(diff_frame(3, {}, {}, 2, 2, Bytes{0x00, 0x01})) == std::vector<ShortId>{10, 30}));
    BOOST_CHECK(!decode(diff_frame(3, {}, {}, 0, 1, ids_payload({21})))); // unknown raw ID
    BOOST_CHECK(!decode(diff_frame(4, {}, {}, 2, 1, Bytes{0x03})));       // rank past this basis
    BOOST_CHECK(!decode(diff_frame(9, {}, {}, 1, 1, Bytes{0x08, 0x00}))); // bitmap for another size
    // At a node: parseable, and failing only against the basis, is terminal with no penalty, and
    // cannot apply the disclosure beside it.
    const auto edit_and_send = [&](const std::function<void(oracle_wire::Diff &)> &edit) {
        const auto poll = fresh_slot(f.host, 0, f.bad());
        auto diff = valid_diff(poll, claim_on(poll, {}, {}));
        edit(diff);
        const auto frame = oracle_wire::encode(diff);
        BOOST_REQUIRE(oracle_wire::parse(frame).verdict == oracle_wire::Verdict::ok);
        BOOST_REQUIRE(parse(frame).error == ParseError::ok);
        expect_nonpunitive_terminal(f, frame);
    };
    // Raw: an unknown ID that is not in B_j, and one that names a real but not listed value.
    for (const std::uint64_t unknown : {std::uint64_t{1}, ~std::uint64_t{0}}) {
        edit_and_send([&](oracle_wire::Diff &diff) {
            diff.encoding = oracle_wire::RAW;
            diff.exclusion_count = 1;
            diff.payload = ids_payload({unknown});
        });
    }
    // Bitmap and rank name positions, so the node's only check is against a wrong population of B_j:
    // a set_size above |A_cap|+|missing|-|wanted| fails the list check first.
    edit_and_send([](oracle_wire::Diff &diff) {
        diff.set_size += 8;
        diff.encoding = oracle_wire::BITMAP;
        diff.exclusion_count = 1;
        diff.payload.assign((diff.set_size + 7) / 8, 0);
        diff.payload[0] = 1;
    });
    edit_and_send([](oracle_wire::Diff &diff) {
        diff.set_size += 8;
        diff.encoding = oracle_wire::RANK;
        diff.exclusion_count = 1;
        diff.payload = Bytes{static_cast<Byte>(diff.set_size - 1)};
    });
}

// Mutation: computing ceil(set_size/8) as (set_size+7)/8 in u64 wraps to zero and accepts this frame.
BOOST_AUTO_TEST_CASE(T23_literal_bitmap_set_size_near_two_to_the_64) {
    constexpr std::uint64_t HUGE_SIZE = ~std::uint64_t{0};
    const auto frame = diff_frame(HUGE_SIZE, {}, {}, 1, 0, {});
    expect_malformed(frame);
    Hostile f(0x2331);
    expect_correlated_malformed(f, frame);
    // Also just below the wrap, and at the largest value whose bitmap would fit.
    expect_malformed(diff_frame(HUGE_SIZE - 6, {}, {}, 1, 0, {}));
    expect_malformed(diff_frame(HUGE_SIZE - 7, {}, {}, 1, 0, {}));
}

// Mutation: an unchecked rank addition wraps 5 + (2^64-1) + 1 to 5, and reuses a valid rank.
BOOST_AUTO_TEST_CASE(T23_literal_rank_addition_wraps) {
    Bytes payload{0x05, 0xff};
    le64(payload, ~std::uint64_t{0});
    const auto frame = diff_frame(~std::uint64_t{0}, {}, {}, 2, 2, payload);
    expect_malformed(frame);
    Hostile f(0x2332);
    expect_correlated_malformed(f, frame);
}

// Mutation: a rank reader that accepts any CompactSize width takes this noncanonical gap of 1.
BOOST_AUTO_TEST_CASE(T23_literal_rank_gap_noncanonical) {
    const auto frame = diff_frame(1000, {}, {}, 2, 2, Bytes{0x00, 0xfd, 0x01, 0x00});
    expect_malformed(frame);
    Hostile f(0x2333);
    expect_correlated_malformed(f, frame);
    expect_valid(diff_frame(1000, {}, {}, 2, 2, Bytes{0x00, 0xfd, 0xfd, 0x00})); // canonical 253
    expect_malformed(diff_frame(100000, {}, {}, 2, 2, Bytes{0x00, 0xfe, 0x01, 0x00, 0x00, 0x00}));
}

// Mutation: reserving exclusion_count before comparing it with exclusion_bytes allocates for a
// count the payload cannot carry.
BOOST_AUTO_TEST_CASE(T23_literal_rank_count_above_payload) {
    Hostile f(0x2334);
    const auto below = f.host.stats(0).total_requested_bytes;
    for (const auto &frame : {diff_frame(10, {}, {}, 2, 5, Bytes(4, 0)), diff_frame(WIRE_MAX_IDS, {}, {}, 2, WIRE_MAX_IDS, Bytes{0x00})}) {
        expect_malformed(frame);
        expect_correlated_malformed(f, frame);
    }
    BOOST_CHECK_LE(f.host.stats(0).total_requested_bytes, below + 1024 * 1024);
}

// Mutation: an off-by-one in the ID cap, or counting only list IDs and not ranks or bitmap bits.
BOOST_AUTO_TEST_CASE(T23_literal_more_than_the_id_cap_of_ranks) {
    const std::uint64_t at_cap = WIRE_MAX_IDS;
    expect_valid(diff_frame(at_cap, {}, {}, 2, at_cap, Bytes(at_cap, 0)));
    const auto over = diff_frame(at_cap + 1, {}, {}, 2, at_cap + 1, Bytes(at_cap + 1, 0));
    BOOST_CHECK_LE(over.size(), MAX_MESSAGE_BYTES);
    expect_malformed(over);
    Hostile f(0x2335);
    expect_correlated_malformed(f, over);
    // The same cap for set bitmap bits. The count rule alone refuses this one, so a bitmap of more
    // bits than the cap, all set, must draw malformed however it is checked.
    Bytes bits((at_cap + 1 + 7) / 8, 0xff);
    bits.back() = static_cast<Byte>(0xff >> (8 * bits.size() - (at_cap + 1)));
    expect_malformed(diff_frame(at_cap + 1, {}, {}, 1, at_cap + 1, bits));
    // Across lists, with an ID's cost in each.
    std::vector<std::uint64_t> ids;
    for (std::uint64_t i = 1; i <= 200000; ++i) ids.push_back(i);
    expect_malformed(diff_frame(at_cap + 1, ids, {}, 2, at_cap + 1 - 200000, Bytes(at_cap + 1 - 200000, 0)));
}

// Mutation: treating a poll beyond local limits as malformed penalizes an honest larger peer;
// allocating for it before the local check fails the bounds; answering with cells fails the kind.
BOOST_AUTO_TEST_CASE(T23_poll_at_int32_max_set_size_draws_resource_limited) {
    Hostile f(0x2340, 1);
    const auto stats = f.host.stats(0);
    const auto limited = [&](oracle_wire::Poll poll) {
        const auto reports = reports_against(f.host, 0, f.bad());
        const auto frame = oracle_wire::encode(poll);
        expect_valid(frame);
        const auto allocated = f.host.stats(0).total_requested_bytes;
        f.host.inject(0, f.bad(), frame);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports);
        BOOST_CHECK_LE(f.host.stats(0).total_requested_bytes, allocated);
        const auto reply = reply_of(f.host, 0, f.bad());
        BOOST_REQUIRE(reply.has_value());
        const auto *abstain = std::get_if<oracle_wire::Abstain>(&*reply);
        BOOST_REQUIRE(abstain != nullptr);
        BOOST_CHECK_EQUAL(abstain->reason, oracle_wire::RESOURCE_LIMITED);
        BOOST_CHECK(abstain->header == poll.header);
        BOOST_CHECK(f.host.stats(0).last_call.decodes.empty());
    };
    const std::uint64_t maximum = 0x7fffffffULL;
    limited(poll_to(stats, 1, maximum, {oracle_wire::Cell{static_cast<std::int32_t>(maximum), 0, 0, 0}}));
    // A cell list above this node's max_cells (4161 at M=1), inside the network cap.
    std::vector<oracle_wire::Cell> many(stats.limits.max_cells + 1);
    limited(poll_to(stats, 2, 0, many));
    // set_size above any int32 count cannot have a valid cell 0: this is grammar, not a local limit.
    const auto beyond = poll_frame(0x80000000ULL, 0, 1, {RawCell{std::numeric_limits<std::int32_t>::max(), 0, 0, 0}});
    expect_malformed(beyond);
    const auto reports = reports_against(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), beyond);
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports + 1);
    // §6.4: a different tip or prefix draws its own abstention, and is no fault either.
    const auto expect_reason = [&](oracle_wire::Poll poll, std::uint8_t reason) {
        const auto before = reports_against(f.host, 0, f.bad());
        f.host.inject(0, f.bad(), oracle_wire::encode(poll));
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), before);
        const auto reply = reply_of(f.host, 0, f.bad());
        BOOST_REQUIRE(reply.has_value());
        const auto *abstain = std::get_if<oracle_wire::Abstain>(&*reply);
        BOOST_REQUIRE(abstain != nullptr);
        BOOST_CHECK_EQUAL(abstain->reason, reason);
    };
    auto other = poll_to(stats, 3, 0, {oracle_wire::Cell{}});
    other.header.tip[0] ^= 1;
    expect_reason(other, oracle_wire::TIP_MISMATCH);
    other = poll_to(stats, 4, 0, {oracle_wire::Cell{}});
    other.header.prefix[0] ^= 1;
    expect_reason(other, oracle_wire::PREFIX_MISMATCH);
    ++other.header.epoch;
    expect_reason(other, oracle_wire::BEHIND_EPOCH);
}

// Mutation: taking n as the probe's length, or clipping m silently to the list, accepts these.
BOOST_AUTO_TEST_CASE(T23_probe_mode_field_rules) {
    // set_size=3: list {0,1,3}, by §6.1 as {0} ∪ {2^j-1 <= set_size}. set_size=0: list {0}.
    BOOST_CHECK((oracle_wire::probe_list(3) == std::vector<std::uint64_t>{0, 1, 3}));
    BOOST_CHECK((oracle_wire::probe_list(0) == std::vector<std::uint64_t>{0}));
    std::vector<SymbolIndex> indices;
    BOOST_REQUIRE(probe_indices(3, 16, indices));
    BOOST_CHECK((std::vector<std::uint64_t>(indices.begin(), indices.end()) == std::vector<std::uint64_t>{0, 1, 3}));
    const RawCell cell0{3, 0, 0, 0};
    for (const auto &frame : {poll_frame(3, 1, 1, {cell0}), poll_frame(3, 1, 3, {cell0, RawCell{}, RawCell{}}),
                              poll_frame(3, 1, 0, {cell0, RawCell{}, RawCell{}, RawCell{}}), poll_frame(0, 1, 0, {RawCell{}, RawCell{}}),
                              poll_frame(3, 1, 0, {})}) {
        expect_malformed(frame);
    }
    for (const auto &frame : {poll_frame(3, 1, 0, {cell0}), poll_frame(3, 1, 0, {cell0, RawCell{}, RawCell{}}), poll_frame(0, 1, 0, {RawCell{}})}) {
        expect_valid(frame);
    }
    // A live node reports the malformed ones, and answers a valid probe without blame.
    Hostile f(0x2341);
    const auto stats = f.host.stats(0);
    auto probe = poll_to(stats, 1, 0, {oracle_wire::Cell{}});
    probe.mode = 1;
    probe.n = 1;
    auto reports = reports_against(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), oracle_wire::encode(probe));
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports + 1);
    probe.n = 0;
    probe.header.poll_id = 2;
    probe.cells.push_back(oracle_wire::Cell{});
    reports = reports_against(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), oracle_wire::encode(probe));
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports + 1);
    probe.cells.pop_back();
    probe.header.poll_id = 3;
    reports = reports_against(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), oracle_wire::encode(probe));
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), reports);
    BOOST_CHECK(reply_of(f.host, 0, f.bad()).has_value());
}

// Mutation: penalizing a list that fails against A_cap, or a basis_check mismatch, punishes a
// finite-syndrome alias from an honest responder; applying `missing` before the check starts a fetch.
BOOST_AUTO_TEST_CASE(T23_aliased_lists_are_nonpunitive) {
    Hostile f(0x2350);
    const auto x = hash_from_seed(0x2350);
    const auto id_x = f.host.id_of(0, x);
    const auto hostile = [&](const std::function<void(oracle_wire::Diff &)> &edit, TerminalCause cause) {
        const auto poll = fresh_slot(f.host, 0, f.bad());
        // No exclusions, so that an edit to set_size leaves the payload well formed.
        auto diff = valid_diff(poll, claim_on(poll, {id_x}, {}));
        edit(diff);
        const auto frame = oracle_wire::encode(diff);
        BOOST_REQUIRE(oracle_wire::parse(frame).verdict == oracle_wire::Verdict::ok);
        expect_nonpunitive_terminal(f, frame);
        const auto after = f.host.stats(0);
        const auto *slot = slot_of(after, f.bad());
        BOOST_REQUIRE(slot != nullptr);
        BOOST_CHECK(slot->cause == cause);
        BOOST_CHECK(find_record(after, id_x) == nullptr);
    };
    // `wanted` naming an ID the capture does not hold: an alias, not a request.
    hostile([&](oracle_wire::Diff &d) { d.wanted = {f.id_c ^ 1}; d.set_size = d.set_size - 1; }, TerminalCause::diff_mismatch);
    // `missing` naming an ID the capture does hold.
    hostile([&](oracle_wire::Diff &d) { d.missing.insert(std::lower_bound(d.missing.begin(), d.missing.end(), f.id_c), f.id_c); ++d.set_size; }, TerminalCause::diff_mismatch);
    // set_size disagreeing with |A_cap|+|missing|-|wanted|.
    hostile([](oracle_wire::Diff &d) { ++d.set_size; }, TerminalCause::diff_mismatch);
    // The largest set_size, for an unchecked sum.
    hostile([](oracle_wire::Diff &d) { d.set_size = ~std::uint64_t{0}; }, TerminalCause::diff_mismatch);
    // A wrong basis_check, over a list that is otherwise consistent.
    hostile([](oracle_wire::Diff &d) { d.basis_check ^= 1; }, TerminalCause::basis_check_mismatch);
    // A correct `wanted`, naming the common body, is evidence of absence and asks for nothing.
    const auto poll = fresh_slot(f.host, 0, f.bad());
    PeerClaim without;
    without.root = hash_from_seed(0x2351);
    f.host.inject(0, f.bad(), diff_reply(poll, without));
    const auto after = f.host.stats(0);
    const auto *slot = slot_of(after, f.bad());
    BOOST_REQUIRE(slot != nullptr);
    BOOST_CHECK(slot->state == SlotState::voted);
    BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), 0U);
    BOOST_CHECK(f.host.ledger(0).fetches.empty());
}

// Mutation: parsing before correlating penalizes an uncorrelated frame; ignoring short frames misses
// the report; a late reply reaching the decoder fails the counter.
BOOST_AUTO_TEST_CASE(T23_short_and_uncorrelated_frames) {
    Hostile f(0x2360);
    const auto reported = [&](const Bytes &frame, std::size_t expected) {
        const auto before = reports_against(f.host, 0, f.bad());
        const auto sends = f.host.ledger(0).sends;
        f.host.inject(0, f.bad(), frame);
        BOOST_CHECK_EQUAL(reports_against(f.host, 0, f.bad()), before + expected);
        BOOST_CHECK_EQUAL(f.host.ledger(0).sends, sends);
    };
    // §6.5: an empty frame, or one of version 3 below 82 bytes, is reported.
    reported(Bytes{}, 1);
    reported(Bytes{3}, 1);
    reported(Bytes{3, 1}, 1);
    reported(Bytes(81, 3), 1);
    auto short_reply = match_frame();
    short_reply.resize(81);
    reported(short_reply, 1);
    // A wrong version byte never is, whatever its length.
    reported(Bytes{2}, 0);
    reported(Bytes(81, 2), 0);
    reported(Bytes(MAX_MESSAGE_BYTES + 1, 2), 0);
    // Non-POLL frames of 82 bytes or more that correlate to nothing are not even parsed.
    for (const auto kind : {Byte{1}, Byte{2}, Byte{3}, Byte{4}}) {
        auto garbage = header(kind, 0xfffffffffffffff0ULL);
        const auto before = f.host.stats(0).counters;
        reported(garbage, 0);
        garbage.resize(5000, 0xee);
        reported(garbage, 0);
        const auto after = f.host.stats(0).counters;
        BOOST_CHECK_EQUAL(after.stale_replies + after.duplicate_replies, before.stale_replies + before.duplicate_replies + 2);
    }
    // poll_id 0 can never correlate.
    reported(with_poll_id(match_frame(), 0), 0);
    // A message on an unknown connection is ignored and counted, with no report.
    const auto before = f.host.stats(0);
    const auto stranger = f.peers[2] + 1000;
    const auto unknown = match_frame();
    f.host.apply(0, WireMessage{stranger, unknown});
    const auto after = f.host.stats(0);
    BOOST_CHECK_EQUAL(after.counters.unknown_peer_messages, before.counters.unknown_peer_messages + 1);
    BOOST_CHECK(f.host.ledger(0).reports.size() == reports_against(f.host, 0, f.bad()));
}

// Mutation: letting a rejection suppress admission loses a real body the host holds; fetching again
// for a rejected ID fails the fetch count.
BOOST_AUTO_TEST_CASE(T23_rejected_id_with_host_admission) {
    Hostile f(0x2370);
    const auto body = make_body(0x2371);
    const auto id = f.host.id_of(0, body);
    auto rule = failing_rule(BodyStatus::invalid, body->tx_hash());
    f.host.body_rule(0, f.bad(), id, rule);
    auto poll = fresh_slot(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), diff_reply(poll, claim_on(poll, {id}, {})));
    BOOST_REQUIRE(f.host.run_until([&](const Host &h) { return holds(h.stats(0).rejected, id); }, f.host.now() + 1000000));
    BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), 1U);
    // A later claim cannot fetch (row 4).
    poll = fresh_slot(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), diff_reply(poll, claim_on(poll, {id}, {})));
    BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), 1U);
    BOOST_CHECK(find_record(f.host.stats(0), id) == nullptr);
    // §5.2: the host's own admission enters U, and is counted.
    const auto before = f.host.stats(0);
    f.host.admit(0, body);
    BOOST_CHECK(f.host.last_error(0) == ApiError::ok);
    const auto admitted = f.host.stats(0);
    const auto *entry = find_body(admitted, key_of(body));
    BOOST_REQUIRE(entry != nullptr);
    BOOST_CHECK(entry->body_class == BodyClass::open);
    BOOST_CHECK(holds(admitted.rejected, id));
    BOOST_CHECK_EQUAL(admitted.counters.rejected_id_admissions, before.counters.rejected_id_admissions + 1);
    BOOST_CHECK(admitted.working_root == before.working_root);
    BOOST_CHECK(!holds(admitted.advertised_ids, id));
    // §7.1 precedence: row 2 comes first, so a rejected ID with an open body becomes active, OUT.
    poll = fresh_slot(f.host, 0, f.bad());
    f.host.inject(0, f.bad(), diff_reply(poll, claim_on(poll, {id}, {})));
    const auto classified = f.host.stats(0);
    const auto *active = find_body(classified, key_of(body));
    BOOST_REQUIRE(active != nullptr);
    BOOST_CHECK(active->body_class == BodyClass::active);
    BOOST_CHECK(!active->effective_in);
    const auto *item = find_item(classified, id);
    BOOST_REQUIRE(item != nullptr);
    BOOST_CHECK(item->preference == Preference::out);
    BOOST_CHECK_EQUAL(f.host.ledger(0).fetches.size(), 1U);
    BOOST_CHECK(classified.working_root == before.working_root);
}

// Mutation: testing the quota, suspension or rejection before row 2 strands an open body; testing
// probation before rejection fetches a rejected ID.
BOOST_AUTO_TEST_CASE(T23_discovery_row_precedence) {
    const auto disclose = [](Host &host, PeerId peer, const IdSet &ids) {
        const auto poll = fresh_slot(host, 0, peer);
        host.inject(0, peer, diff_reply(poll, claim_on(poll, {}, ids)));
    };
    // Hand-worked at M=2: Q=16. One peer gets 16 invalid IDs, one at a time, and is over quota.
    {
        Host host(0x2380, light());
        const auto c = make_body(0x2381), y = make_body(0x2382);
        add_live(host, 2, 0x2380, {c});
        const auto peers = silent_peers(host, 0);
        for (unsigned i = 0; i < 16; ++i) {
            const auto hash = hash_from_seed(0x238000 + i);
            const auto id = host.id_of(0, hash);
            host.body_rule(0, peers[0], id, failing_rule(BodyStatus::invalid, hash));
            disclose(host, peers[0], {id});
            BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).rejected, id); }, host.now() + 1000000));
        }
        {
            const auto s = host.stats(0);
            BOOST_REQUIRE(peer_of(s, peers[0])->over_quota);
        }
        const auto fetches = host.ledger(0).fetches.size();
        // Row 3 refuses a new claim from this donor.
        const auto refused_before = host.stats(0).counters.donor_quota_refusals;
        const auto fresh = host.id_of(0, hash_from_seed(0x238100));
        disclose(host, peers[0], {fresh});
        BOOST_CHECK_GT(host.stats(0).counters.donor_quota_refusals, refused_before);
        BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), fetches);
        // Row 2 still classifies an open body for the same donor, since it makes no unadmitted claim.
        host.admit(0, y);
        disclose(host, peers[0], {host.id_of(0, y)});
        const auto s = host.stats(0);
        const auto *entry = find_body(s, key_of(y));
        BOOST_REQUIRE(entry != nullptr);
        BOOST_CHECK(entry->body_class == BodyClass::active);
        BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), fetches);
    }
    // Suspended with an open body: nine donors reach F=144 at M=2. Row 2 still classifies, and row
    // 6 refuses a new claim from a peer under quota.
    {
        Host host(0x2390, light());
        const auto c = make_body(0x2391), y = make_body(0x2392);
        add_live(host, 2, 0x2390, {c});
        constexpr std::size_t DONORS = 10;
        std::vector<PeerId> peers(DONORS);
        std::vector<std::vector<ShortId>> ids(DONORS);
        std::vector<std::size_t> next(DONORS, 0);
        bool enabled = true;
        for (std::size_t d = 0; d < DONORS; ++d) {
            peers[d] = host.connect_wire(0, [&, d](const WireInput &input) -> std::vector<WireReply> {
                if (!enabled || input.poll == nullptr) return {};
                IdSet named;
                if (d + 1 < DONORS && next[d] < ids[d].size()) named.insert(ids[d][next[d]++]);
                return {{diff_reply(*input.poll, claim_on(*input.poll, {}, named)), 1}};
            });
        }
        // §8.1: on for the tip, with the ten donors in every round's sample. Abstaining fillers keep the rounds short
        // through the 16 rounds each donor needs (§6.9).
        top_up_abstaining(host, 0);
        for (std::size_t d = 0; d + 1 < DONORS; ++d) {
            for (unsigned i = 0; i < 16; ++i) {
                const auto hash = hash_from_seed(0x239000 + 1000 * d + i);
                const auto id = host.id_of(0, hash);
                ids[d].push_back(id);
                host.body_rule(0, peers[d], id, failing_rule(BodyStatus::invalid, hash));
            }
        }
        BOOST_REQUIRE(host.run_until([](const Host &h) { return h.stats(0).suspended_unadmitted; }, 60000000, 3000000));
        enabled = false;
        host.run_for(100000);
        BOOST_CHECK_EQUAL(host.stats(0).rejected.size(), 144U);
        const auto fetches = host.ledger(0).fetches.size();
        const auto under_quota = peers.back();
        const auto fresh = host.id_of(0, hash_from_seed(0x239999));
        disclose(host, under_quota, {fresh});
        {
            const auto s = host.stats(0);
            BOOST_CHECK(find_record(s, fresh) == nullptr);
            BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), fetches);
        }
        host.admit(0, y);
        disclose(host, under_quota, {host.id_of(0, y)});
        const auto s = host.stats(0);
        const auto *entry = find_body(s, key_of(y));
        BOOST_REQUIRE(entry != nullptr);
        BOOST_CHECK(entry->body_class == BodyClass::active);
        BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), fetches);
    }
    // Rejected and in probation: row 4 is tested first, so nothing fetches.
    {
        Host host(0x23a0, light());
        const auto c = make_body(0x23a1);
        add_live(host, 128, 0x23a0, {c});
        const auto peers = silent_peers(host, 0);
        const auto hash = hash_from_seed(0x23a2);
        const auto id = host.id_of(0, hash);
        host.body_rule(0, peers[0], id, failing_rule(BodyStatus::not_found, hash));
        host.body_rule(0, peers[1], id, failing_rule(BodyStatus::invalid, hash));
        disclose(host, peers[0], {id});
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).probation, id) && h.stats(0).records.empty(); }, host.now() + 1000000));
        disclose(host, peers[1], {id}); // Row 7: registers and fetches from a new donor.
        BOOST_REQUIRE(host.run_until([&](const Host &h) { return holds(h.stats(0).rejected, id); }, host.now() + 1000000));
        const auto s = host.stats(0);
        BOOST_CHECK(holds(s.probation, id));
        BOOST_REQUIRE_EQUAL(host.ledger(0).fetches.size(), 2U);
        disclose(host, peers[2], {id});
        BOOST_CHECK_EQUAL(host.ledger(0).fetches.size(), 2U);
        const auto after = host.stats(0);
        BOOST_CHECK(find_record(after, id) == nullptr);
        BOOST_CHECK(!holds(after.reference, id));
    }
}

// Mutation: allocating or iterating by a declared count fails the size bound or never returns;
// an unchecked exception from remote bytes escapes and fails the case.
BOOST_AUTO_TEST_CASE(T23_no_assertion_unchecked_allocation_or_overflow) {
    constexpr std::uint64_t BIG = ~std::uint64_t{0};
    std::vector<Bytes> declared;
    const auto huge = [](Bytes frame, std::size_t offset) {
        frame.resize(offset);
        frame.push_back(255);
        le64(frame, BIG);
        return frame;
    };
    // Every count field in turn claims 2^64-1, with nothing behind it.
    declared.push_back(huge(poll_frame(), POLL_M_OFFSET));
    declared.push_back(huge(reply_frame(), REPLY_EXCLUSION_COUNT_OFFSET));
    declared.push_back(huge(diff_frame(3, {}, {}, 0, 0, {}), DIFF_MISSING_COUNT_OFFSET));
    {
        auto frame = reply_frame();
        frame.resize(REPLY_EXCLUSION_COUNT_OFFSET);
        frame.push_back(0);
        declared.push_back(huge(frame, frame.size()));
    }
    {
        auto frame = diff_frame(3, {}, {}, 0, 0, {});
        frame.resize(DIFF_MISSING_COUNT_OFFSET);
        frame.push_back(0);
        declared.push_back(huge(frame, frame.size()));
        frame.push_back(0);
        frame.push_back(0);
        declared.push_back(huge(frame, frame.size()));
        frame.push_back(0);
        declared.push_back(huge(frame, frame.size()));
    }
    // Largest values in each integer field.
    declared.push_back(poll_frame(BIG, 0, BIG));
    declared.push_back(poll_frame(BIG, 1, 0));
    declared.push_back(reply_frame(BIG));
    declared.push_back(diff_frame(BIG, {}, {}, 0, BIG, {}));
    declared.push_back(diff_frame(BIG, {}, {}, 2, BIG, {}));
    Hostile f(0x23b0);
    for (const auto &frame : declared) {
        const auto parsed = parse(frame);
        BOOST_CHECK(parsed.error != ParseError::ok);
        BOOST_CHECK(!parsed.message.has_value());
        BOOST_CHECK(oracle_wire::parse(frame).verdict == oracle_wire::Verdict::malformed);
        const auto allocated = f.host.stats(0).total_requested_bytes;
        f.host.inject(0, f.bad(), frame);
        BOOST_CHECK_LE(f.host.stats(0).total_requested_bytes, allocated);
        if (frame[1] != 0) expect_correlated_malformed(f, frame);
    }
    // A seeded flood of edited frames, correlated when a slot is open. Every call stays audited by
    // the harness. Nothing throws, and the honest state is what it was.
    oracle::SplitMix64 rng(0x23b1);
    const std::array<Bytes, 7> frames{poll_frame(), match_frame(), reply_frame(), diff_frame(3, {7}, {9}, 0, 1, ids_payload({2})),
                                      diff_frame(3, {7}, {9}, 1, 1, Bytes{0x02}), diff_frame(3, {7}, {9}, 2, 1, Bytes{0x01}), abstain_frame()};
    for (std::uint64_t trial = 0; trial < 100000; ++trial) {
        auto frame = frames[rng.bounded(frames.size())];
        const auto edits = 1 + rng.bounded(4);
        for (std::uint64_t e = 0; e < edits; ++e) frame.at(rng.bounded(frame.size())) = static_cast<Byte>(rng.next());
        const auto now_stats = f.host.stats(0);
        if (now_stats.round.open && frame.size() >= 82) {
            const auto *slot = slot_of(now_stats, f.bad());
            if (slot != nullptr && rng.bounded(2) == 0) frame = with_poll_id(std::move(frame), slot->poll_id);
        }
        f.host.inject(0, f.bad(), frame);
        if (trial % 64 == 0) f.host.run_for(100000);
    }
    const auto final_stats = f.host.stats(0);
    BOOST_CHECK(holds(final_stats.advertised_ids, f.id_c));
    BOOST_CHECK_EQUAL(f.host.truth(0).count(f.id_c), 1U);
    f.host.audit();
}

// Mutation: any parser rule the oracle has and production lacks, or the reverse, shows up as a
// disagreement on one of these frames.
BOOST_AUTO_TEST_CASE(T23_production_parse_agrees_with_the_independent_parser) {
    oracle_wire::RepairReq repair_request;
    repair_request.ranges = {{1, 9}, {10, 10}};
    oracle_wire::RepairReply repair_reply;
    repair_reply.ranges.push_back({2, {}, {}});
    repair_reply.ranges.push_back({1, {}, {snowstorm_v2_oracle::Hash32{}}});
    // Version 4 [v5.46]: a poll with candidates of its own, and a reply in each form of each section.
    const auto cell = [](std::int32_t count) { oracle_wire::Cell c; c.count = count; c.s1 = 1; c.s3 = 2; c.s5 = 3; return c; };
    oracle_wire::Poll second_poll;
    second_poll.header.version = 4;
    second_poll.set_size = 3;
    second_poll.cells = {cell(3)};
    second_poll.candidate_count = 2;
    second_poll.candidate_cells = {cell(2), cell(1)};
    oracle_wire::SetReply differences;
    differences.header.version = 4;
    differences.set.size = 3;
    differences.set.added = {7};
    differences.set.removed = {9};
    differences.candidates.size = 2;
    differences.candidates.added = {7, 8};
    auto sketches = differences;
    sketches.set = {3, oracle_wire::SKETCH, 0, {}, {}, {cell(3)}};
    sketches.candidates = {2, oracle_wire::LIST, 0, {5, 6}, {}, {}};
    auto whole = differences;
    whole.candidates = {3, oracle_wire::SAME, 0, {}, {}, {}};
    auto both = sketches;
    both.candidates = {2, oracle_wire::SKETCH, 0, {}, {}, {cell(2)}};
    auto one_part = differences;
    one_part.split = 62;
    one_part.part = 1;
    one_part.set.added = {5, 6};
    one_part.set.removed = {7};
    one_part.candidates = {2, oracle_wire::LIST, 0, {4, 6}, {}, {}};
    auto listed = whole;
    listed.set = {3, oracle_wire::LIST, 0, {1, 2, 3}, {}, {}};
    const std::array<Bytes, 18> frames{
        oracle_wire::encode(oracle_wire::Message{one_part}),
        oracle_wire::encode(oracle_wire::Message{listed}),
        oracle_wire::encode(oracle_wire::Message{second_poll}),
        oracle_wire::encode(oracle_wire::Message{differences}),
        oracle_wire::encode(oracle_wire::Message{sketches}),
        oracle_wire::encode(oracle_wire::Message{whole}),
        oracle_wire::encode(oracle_wire::Message{both}),
        oracle_wire::encode(oracle_wire::Message{repair_request}),
        oracle_wire::encode(oracle_wire::Message{repair_reply}),
        poll_frame(),
        poll_frame(3, 1, 0, {RawCell{3, 1, 2, 3}, RawCell{1, 4, 5, 6}}),
        match_frame(),
        reply_frame(3, {5, 6}, {RawCell{3, 1, 2, 3}, RawCell{1, 4, 5, 6}}),
        diff_frame(3, {7}, {9}, 0, 1, ids_payload({2})),
        diff_frame(9, {7, 8}, {9}, 1, 2, Bytes{0x05, 0x00}),
        diff_frame(300, {7}, {}, 2, 3, Bytes{0x00, 0xfd, 0x00, 0x01, 0x00}),
        abstain_frame(3),
        header(5),
    };
    oracle::SplitMix64 rng(0x23c0);
    std::uint64_t ok = 0, compared = 0;
    const auto compare = [&](const Bytes &frame) {
        ++compared;
        const auto actual = parse(frame);
        const auto model = oracle_wire::parse(frame);
        BOOST_REQUIRE(actual.error != ParseError::resource_limit);
        if (actual.error == ParseError::ok) {
            BOOST_REQUIRE_MESSAGE(model.verdict == oracle_wire::Verdict::ok, "production accepted a frame the oracle refuses");
            BOOST_REQUIRE(actual.message.has_value());
            BOOST_REQUIRE(same_message(*actual.message, *model.message));
            Bytes again;
            BOOST_REQUIRE(reserialize(*actual.message, again));
            BOOST_REQUIRE(again == frame);
            ++ok;
        } else {
            BOOST_REQUIRE(!actual.message.has_value());
            BOOST_REQUIRE_MESSAGE(model.verdict != oracle_wire::Verdict::ok, "production refused a frame the oracle accepts");
            BOOST_REQUIRE_EQUAL(actual.error == ParseError::unsupported_version, model.verdict == oracle_wire::Verdict::wrong_version);
        }
    };
    for (const auto &frame : frames) {
        compare(frame);
        for (std::size_t n = 0; n < frame.size(); ++n) compare(Bytes(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(n)));
        // Every single-byte value at every offset of the short frames.
        if (frame.size() <= 256) {
            for (std::size_t i = 0; i < frame.size(); ++i) {
                for (unsigned v = 0; v < 256; ++v) {
                    auto edited = frame;
                    edited[i] = static_cast<Byte>(v);
                    compare(edited);
                }
            }
        }
        for (std::uint64_t trial = 0; trial < 200000; ++trial) {
            auto edited = frame;
            const auto edits = 1 + rng.bounded(3);
            for (std::uint64_t e = 0; e < edits; ++e) {
                switch (rng.bounded(3)) {
                case 0:
                    if (!edited.empty()) edited[rng.bounded(edited.size())] = static_cast<Byte>(rng.next());
                    break;
                case 1:
                    if (!edited.empty()) edited.erase(edited.begin() + static_cast<std::ptrdiff_t>(rng.bounded(edited.size())));
                    break;
                default:
                    edited.insert(edited.begin() + static_cast<std::ptrdiff_t>(rng.bounded(edited.size() + 1)), static_cast<Byte>(rng.next()));
                    break;
                }
            }
            compare(edited);
        }
    }
    BOOST_CHECK_GT(ok, 8U);
    BOOST_CHECK_GT(compared, 1800000U);
    // §6.3 vectors and the helpers beside the parser, against the oracle.
    Nonce nonce;
    for (unsigned i = 0; i < 16; ++i) nonce[i] = static_cast<Byte>(i);
    const std::vector<ShortId> three{1, 2, 3};
    const auto proof = candidate_proof(nonce, three);
    const auto expected_proof = from_hex("eaedab5597f7fe77ebe808c0694d2469");
    BOOST_CHECK(std::equal(proof.begin(), proof.end(), expected_proof.begin()));
    const auto expected_check = from_hex("0b50b5d3b656b416");
    const auto check = basis_check(nonce, three);
    for (unsigned i = 0; i < 8; ++i) BOOST_CHECK_EQUAL(static_cast<unsigned>(static_cast<Byte>(check >> (8 * i))), static_cast<unsigned>(expected_check[i]));
    const std::vector<ShortId> one{1};
    const auto expected_one = from_hex("5f474d7e4bb14a7549d5902a5f42bb00");
    const auto proof_one = candidate_proof(nonce, one);
    BOOST_CHECK(std::equal(proof_one.begin(), proof_one.end(), expected_one.begin()));
    const auto empty_proof = candidate_proof(nonce, {});
    BOOST_CHECK(std::all_of(empty_proof.begin(), empty_proof.end(), [](Byte b) { return b == 0; }));
    // Exclusion decoding and the sender's choice, over random bases.
    for (std::uint64_t trial = 0; trial < 20000; ++trial) {
        std::set<std::uint64_t> basis_ids;
        const auto size = 1 + rng.bounded(300);
        while (basis_ids.size() < size) basis_ids.insert(1 + rng.next() % (~std::uint64_t{0} - 1));
        const std::vector<std::uint64_t> basis(basis_ids.begin(), basis_ids.end());
        std::vector<std::uint64_t> exclusions;
        const auto density = rng.bounded(5);
        for (const auto id : basis) {
            if (rng.bounded(5) < density) exclusions.push_back(id);
        }
        const auto chosen = capture_model::choose_encoding(basis, exclusions);
        BOOST_REQUIRE_EQUAL(static_cast<unsigned>(choose_encoding(std::span<const ShortId>(basis), std::span<const ShortId>(exclusions))), static_cast<unsigned>(chosen));
        for (const std::uint8_t encoding : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{2}}) {
            const auto frame = diff_frame(basis.size(), {}, {}, encoding, exclusions.size(), capture_model::encode_exclusions(encoding, basis, exclusions));
            const auto parsed = parse(frame);
            BOOST_REQUIRE(parsed.error == ParseError::ok);
            std::vector<ShortId> out;
            BOOST_REQUIRE(decode_exclusions(std::get<ReplyDiff>(*parsed.message), std::span<const ShortId>(basis), out));
            BOOST_REQUIRE((std::vector<std::uint64_t>(out.begin(), out.end()) == exclusions));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2::test
