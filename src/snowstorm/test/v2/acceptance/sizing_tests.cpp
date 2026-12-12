// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// T26: §6.8. The policy is open, so these assert the rules and bounds, not numeric defaults. A
// spying policy observes the interface, and the built-in, reached with a null policy, is held
// to the same bounds through its effects on the wire.
#include "fixture_v2.h"
#include "../../oracle/model.h"
#include "../oracle/common.h"
#include <algorithm>
#include <functional>
#include <limits>

namespace {
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Bytes;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::Time;
namespace ow = snowstorm_v2_oracle::wire;
using Ids = std::set<std::uint64_t>;
using OracleCell = snowstorm_oracle::Cell;

constexpr std::uint64_t B = 2097152;
constexpr std::uint64_t ROOM_AT_128 = 12289; // min(64*128+4096+1, floor((B-140)/28)), with no exclusions.

class SpyPolicy final : public SizingPolicy {
public:
    void record(const SizingSample &sample) noexcept override { samples.push_back(sample); }
    PollShape next_poll(const RoundSizingSummary &, std::uint64_t, std::uint64_t cap) noexcept override {
        ++next_poll_calls;
        if (shape) return shape(cap);
        return {PollMode::prefix, std::min<std::uint64_t>(cap, 1)};
    }
    std::uint64_t fallback_cells(const FallbackInput &input, std::uint64_t) const noexcept override {
        Seen seen;
        seen.input = input;
        seen.residual.assign(input.residual_cells.begin(), input.residual_cells.end());
        seen.workspace_data = input.workspace.data();
        seen.workspace_size = input.workspace.size();
        fallbacks.push_back(std::move(seen));
        // Scribble over the lent workspace: a core that read it back would change its output.
        for (auto &term : input.workspace) term = {-1e308, -1e308};
        return fallback;
    }
    void on_epoch_rollover() noexcept override { ++rollovers; }
    void on_tip_reset(std::uint64_t previous, std::uint64_t now) noexcept override { tip_resets.emplace_back(previous, now); }

    struct Seen {
        FallbackInput input;
        std::vector<ResidualCell> residual;
        const ResidualTerm *workspace_data{};
        std::size_t workspace_size{};
    };
    std::vector<SizingSample> samples;
    std::function<PollShape(std::uint64_t)> shape;
    std::uint64_t fallback{1};
    mutable std::vector<Seen> fallbacks;
    std::uint64_t next_poll_calls{};
    std::uint64_t rollovers{};
    std::vector<std::pair<std::uint64_t, std::uint64_t>> tip_resets;
};
std::function<void(Config &)> with_policy(const std::shared_ptr<SpyPolicy> &spy) {
    return [spy](Config &config) { config.sizing_policy = spy; };
}
Root other_root(std::uint8_t tag) {
    Root root{};
    root[0] = tag;
    root[1] = 0xee;
    return root;
}
PeerClaim claim_of(const Host &h, NodeId n, const std::vector<TxHandle> &bodies, const IdSet &extra = {}, std::uint8_t tag = 1) {
    PeerClaim claim;
    for (const auto &body : bodies) claim.raw.insert(h.id_of(n, body));
    claim.raw.insert(extra.begin(), extra.end());
    claim.candidates = claim.raw;
    claim.root = other_root(tag);
    return claim;
}
/** Waits for the next round's polls, newer than `after`, and returns them by peer. */
std::vector<PollRecord> await_polls(Scripted &s, PollId after, Time span = 240000000) {
    BOOST_REQUIRE(s.host.run_until([&](const Host &h) {
        for (const auto peer : s.peers) {
            const auto poll = last_poll_of(h, s.node, peer);
            if (!poll || poll->poll.header.poll_id <= after) return false;
        }
        return true;
    }, s.host.now() + span));
    std::vector<PollRecord> out;
    for (const auto peer : s.peers) out.push_back(*s.last_poll(peer));
    return out;
}
PollId newest(const std::vector<PollRecord> &polls) {
    PollId out = 0;
    for (const auto &record : polls) out = std::max(out, record.poll.header.poll_id);
    return out;
}
void inject_censored(Scripted &s, const PollRecord &record, const std::vector<TxHandle> &bodies) {
    s.host.inject(s.node, record.peer, fallback_reply(record.poll, claim_of(s.host, s.node, bodies, {0x1101, 0x1102, 0x1103}), 1));
}
/** A poll this node's responder cannot decode: 3 unknown IDs in the first cell. */
ow::Poll undecodable_poll(const Stats &stats, const Ids &own, PollId id) {
    Ids ids = own;
    ids.insert({0x2201, 0x2202, 0x2203});
    ow::Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, id};
    poll.nonce[0] = static_cast<std::uint8_t>(id);
    poll.root = other_root(9);
    poll.set_size = ids.size();
    poll.mode = 0;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode(ids, 0, 1);
    return poll;
}
/** Eight-cell polls on a node holding only `id`. `forged` chooses which residuals are nonzero. */
ow::Poll residual_poll(const Stats &stats, std::uint64_t id, bool all_nonempty, PollId poll_id) {
    ow::Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, poll_id};
    poll.nonce[0] = static_cast<std::uint8_t>(poll_id);
    poll.root = other_root(10);
    poll.set_size = 5;
    poll.mode = 0;
    poll.n = 8;
    poll.cells = snowstorm_oracle::encode({id}, 0, 8);
    // Cell 0 must count set_size (§6.1). Its syndromes match no items, so it stalls.
    poll.cells[0].count = 5;
    poll.cells[0].s1 ^= 0x0123456789abcdefULL;
    poll.cells[0].s3 ^= 0xfedcba9876543210ULL;
    poll.cells[0].s5 ^= 0x0f1e2d3c4b5a6978ULL;
    if (all_nonempty) {
        for (std::size_t i = 1; i < poll.cells.size(); ++i) {
            poll.cells[i].count = 1;
            poll.cells[i].s1 ^= 0x1111111111111111ULL * (i + 1);
            poll.cells[i].s3 ^= 0x2222222222222222ULL * (i + 1);
            poll.cells[i].s5 ^= 0x3333333333333333ULL * (i + 1);
        }
    }
    return poll;
}
ow::Message reply_from(const Host &h, NodeId n, PeerId peer) {
    const auto sends = sends_in(h.last_actions(n));
    const auto it = std::find_if(sends.begin(), sends.end(), [&](const Send &send) { return send.peer == peer; });
    BOOST_REQUIRE(it != sends.end());
    const auto parsed = ow::parse(it->bytes);
    BOOST_REQUIRE(parsed.verdict == ow::Verdict::ok);
    return *parsed.message;
}
struct ItemFacts {
    ShortId item;
    std::uint64_t in, out;
    Preference preference;
    Finality finality;
    bool operator==(const ItemFacts &) const = default;
};
std::vector<ItemFacts> facts_of(const Stats &stats) {
    std::vector<ItemFacts> out;
    for (const auto &item : stats.items) out.push_back({item.item, item.count_in, item.count_out, item.preference, item.finality});
    std::sort(out.begin(), out.end(), [](const ItemFacts &a, const ItemFacts &b) { return a.item < b.item; });
    return out;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: sampling abstentions, late replies or inbound polls lets a peer steer sizing without being selected.
BOOST_AUTO_TEST_CASE(T26_decoded_and_censored_samples_and_what_yields_none) {
    const auto c = make_body(726001), a = make_body(726002);
    auto spy = std::make_shared<SpyPolicy>();
    Scripted s(0x7260, MIN_PEERS, 128, {c, a}, with_policy(spy));
    const std::vector<TxHandle> held{c, a};
    auto polls = await_polls(s, 0);
    // One peer each: MATCH, a DIFF with one asserted extra, and an undecodable three-item REPLY.
    s.host.inject(s.node, polls[0].peer, match_reply(polls[0].poll, polls[0].candidates));
    s.host.inject(s.node, polls[1].peer, diff_reply(polls[1], claim_of(s.host, s.node, held, {0x3301})));
    BOOST_CHECK(spy->samples.size() <= 2);
    inject_censored(s, polls[2], held);
    BOOST_REQUIRE_EQUAL(spy->samples.size(), 3U);
    unsigned zero = 0, one = 0, censored = 0;
    for (const auto &sample : spy->samples) {
        if (const auto *decoded = std::get_if<DecodedObservation>(&sample)) {
            if (decoded->current_difference == 0) ++zero;
            if (decoded->current_difference == 1) ++one;
        } else {
            const auto &failure = std::get<CensoredFailure>(sample);
            BOOST_CHECK_EQUAL(failure.cells_received, 1U);
            BOOST_CHECK_EQUAL(failure.lower_bound, 3U);
            ++censored;
        }
    }
    BOOST_CHECK_EQUAL(zero, 1U);
    BOOST_CHECK_EQUAL(one, 1U);
    BOOST_CHECK_EQUAL(censored, 1U);

    // A round of abstentions yields nothing.
    polls = await_polls(s, newest(polls));
    for (const auto &record : polls) s.host.inject(s.node, record.peer, abstain_reply(record.poll, ow::RESOURCE_LIMITED));
    BOOST_CHECK_EQUAL(spy->samples.size(), 3U);
    // A fully decoded REPLY gives its decoded count, and the silent slots give nothing.
    polls = await_polls(s, newest(polls));
    s.host.inject(s.node, polls[0].peer, fallback_reply(polls[0].poll, claim_of(s.host, s.node, held, {0x3302}), 1));
    const auto late_record = polls[1];
    polls = await_polls(s, newest(polls));
    BOOST_REQUIRE_EQUAL(spy->samples.size(), 4U);
    const auto *decoded = std::get_if<DecodedObservation>(&spy->samples.back());
    BOOST_REQUIRE(decoded != nullptr);
    BOOST_CHECK_EQUAL(decoded->current_difference, 1U);
    // A late reply to an ended round, and an inbound poll, yield nothing.
    s.host.inject(s.node, late_record.peer, match_reply(late_record.poll, late_record.candidates));
    BOOST_CHECK_EQUAL(spy->samples.size(), 4U);
    s.host.inject(s.node, s.peers[0], ow::encode(undecodable_poll(s.host.stats(s.node), {s.host.id_of(s.node, c), s.host.id_of(s.node, a)}, 0x7000)));
    BOOST_CHECK_EQUAL(spy->samples.size(), 4U);
}
// Mutation: treating peeled+3 as the exact difference, or as evidence, lets a forged cell change more than a local request.
BOOST_AUTO_TEST_CASE(T26_forged_cells_give_the_same_peeled_plus_three_with_no_effect_beyond_sizing) {
    struct Outcome {
        CensoredFailure failure;
        std::vector<ItemFacts> facts;
        Root working_root;
        std::size_t fetches, reports;
    };
    const auto c = make_body(726003), a = make_body(726004);
    const auto run = [&](bool forged) {
        auto spy = std::make_shared<SpyPolicy>();
        Scripted s(0x7261, MIN_PEERS, 128, {c, a}, with_policy(spy));
        const auto polls = await_polls(s, 0);
        const auto &record = polls[0];
        if (forged) {
            ow::Reply reply;
            reply.header = record.poll.header;
            reply.root_vote = other_root(2);
            reply.set_size = 5;
            reply.cells = {OracleCell{5, 0x1234567890abcdefULL, 0xfedcba0987654321ULL, 0x0badc0de0badc0deULL}};
            s.host.inject(s.node, record.peer, ow::encode(reply));
        } else {
            inject_censored(s, record, {c, a});
        }
        await_polls(s, newest(polls));
        BOOST_REQUIRE_EQUAL(spy->samples.size(), 1U);
        const auto stats = s.host.stats(s.node);
        return Outcome{std::get<CensoredFailure>(spy->samples[0]), facts_of(stats), stats.working_root, s.host.ledger(s.node).fetches.size(), s.host.ledger(s.node).reports.size()};
    };
    const auto honest = run(false), forged = run(true);
    BOOST_CHECK_EQUAL(honest.failure.lower_bound, 3U);
    BOOST_CHECK_EQUAL(forged.failure.lower_bound, 3U);
    BOOST_CHECK_EQUAL(honest.failure.cells_received, forged.failure.cells_received);
    BOOST_CHECK(honest.facts == forged.facts);
    BOOST_CHECK(honest.working_root == forged.working_root);
    BOOST_CHECK_EQUAL(forged.fetches, 0U);
    BOOST_CHECK_EQUAL(forged.reports, 0U);
    for (const auto &item : forged.facts) {
        BOOST_CHECK_EQUAL(item.in, 0U);
        BOOST_CHECK_EQUAL(item.out, 0U);
    }
}
// Mutation: a built-in that shrinks on censored rounds, or re-probes, never decodes a large difference.
BOOST_AUTO_TEST_CASE(T26_builtin_grows_on_censoring_retains_on_nothing_and_stops_probing) {
    const auto c = make_body(726005), a = make_body(726006);
    Scripted s(0x7262, MIN_PEERS, 128, {c, a});
    const std::vector<TxHandle> held{c, a};
    const auto cap = s.host.stats(s.node).limits.max_cells;
    auto polls = await_polls(s, 0);
    bool prefix_seen = polls[0].poll.mode == 0;
    std::uint64_t grown_steps = 0;
    for (unsigned round = 0; round < 8; ++round) {
        const auto previous = polls[0].poll;
        for (const auto &record : polls) inject_censored(s, record, held);
        polls = await_polls(s, newest(polls));
        const auto &next = polls[0].poll;
        for (const auto &record : polls) {
            BOOST_CHECK(record.poll.mode == next.mode);
            BOOST_CHECK_EQUAL(record.poll.n, next.n);
        }
        if (prefix_seen) BOOST_CHECK_EQUAL(next.mode, 0U); // Once a prefix exists, never probe.
        if (next.mode == 0) {
            if (previous.mode == 0) {
                BOOST_CHECK_GE(next.n, std::min(cap, 2 * previous.n));
                ++grown_steps;
            }
            prefix_seen = true;
        }
    }
    BOOST_REQUIRE(prefix_seen);
    BOOST_CHECK_GT(grown_steps, 0U);
    // A round with no usable sample retains the prefix.
    const auto retained = polls[0].poll.n;
    for (const auto &record : polls) s.host.inject(s.node, record.peer, abstain_reply(record.poll, ow::RESOURCE_LIMITED));
    polls = await_polls(s, newest(polls));
    BOOST_CHECK_EQUAL(polls[0].poll.mode, 0U);
    BOOST_CHECK_EQUAL(polls[0].poll.n, retained);
    // Usable samples may shrink it, never below the floor, and still never to probing.
    for (unsigned round = 0; round < 16; ++round) {
        for (const auto &record : polls) s.host.inject(s.node, record.peer, match_reply(record.poll, record.candidates));
        polls = await_polls(s, newest(polls));
        if (!s.host.stats(s.node).batches.empty()) break;
        BOOST_CHECK_EQUAL(polls[0].poll.mode, 0U);
        BOOST_CHECK_GE(polls[0].poll.n, SizingConfig{}.poll_floor_cells);
    }
}
// Mutation: a probe list that repeats index 0 or 1, or a hostile policy length passed unclamped, sends a frame peers call malformed.
BOOST_AUTO_TEST_CASE(T26_no_repeated_cell_index_and_policy_lengths_are_clamped) {
    // The list by hand: set_size 1 gives {0,1}, 8 gives {0,1,3,7}.
    BOOST_CHECK((ow::probe_list(1) == std::vector<std::uint64_t>{0, 1}));
    BOOST_CHECK((ow::probe_list(8) == std::vector<std::uint64_t>{0, 1, 3, 7}));
    for (const std::size_t size : {1U, 2U, 3U, 7U, 8U, 100U}) {
        std::vector<TxHandle> bodies;
        for (std::size_t i = 0; i < size; ++i) bodies.push_back(make_body(726100 + 1000 * size + i));
        Scripted s(0x7263 + size, MIN_PEERS, 128, bodies);
        const auto polls = await_polls(s, 0);
        const auto &poll = polls[0].poll;
        BOOST_CHECK_EQUAL(poll.set_size, size);
        if (poll.mode == 1) {
            const auto list = ow::probe_list(size);
            BOOST_CHECK(std::adjacent_find(list.begin(), list.end(), std::greater_equal<>{}) == list.end());
            BOOST_CHECK_LE(poll.cells.size(), list.size());
        } else {
            BOOST_CHECK_EQUAL(poll.cells.size(), poll.n);
        }
    }
    const std::vector<PollShape> hostile{{PollMode::prefix, 0}, {PollMode::prefix, std::numeric_limits<std::uint64_t>::max()}, {PollMode::probe, 0}, {PollMode::probe, 1000}};
    for (const auto &shape : hostile) {
        auto spy = std::make_shared<SpyPolicy>();
        spy->shape = [shape](std::uint64_t) { return shape; };
        Scripted s(0x7270, MIN_PEERS, 128, {make_body(726200), make_body(726201)}, with_policy(spy));
        auto polls = await_polls(s, 0);
        for (unsigned round = 0; round < 4; ++round) {
            // The host's audit parses every frame with the strict parser, and checks each cell.
            for (const auto &record : polls) {
                BOOST_CHECK_LE(record.poll.cells.size(), s.host.stats(s.node).limits.max_cells);
                BOOST_CHECK_GE(record.poll.cells.size(), 1U);
                s.host.inject(s.node, record.peer, match_reply(record.poll, record.candidates));
            }
            polls = await_polls(s, newest(polls));
        }
    }
}
// Mutation: sending the policy's number unclamped exceeds B, and ignoring the floor starves a decode the floor would allow.
// v5.27: the expectations take the floor from Config instead of assuming 16.
BOOST_AUTO_TEST_CASE(T26_bounded_fallback_with_floor) {
    const auto c = make_body(726007);
    struct Row {
        std::uint64_t policy, expected;
    };
    // v5.27: the floor is a profile value, so it comes from Config and isn't written here.
    const auto floor = Config{}.sizing.fallback_floor_cells;
    for (const auto row : {Row{1, floor}, Row{floor, floor}, Row{floor + 1, floor + 1}, Row{500, std::max<std::uint64_t>(floor, 500)},
                           Row{std::numeric_limits<std::uint64_t>::max(), ROOM_AT_128}}) {
        auto spy = std::make_shared<SpyPolicy>();
        spy->fallback = row.policy;
        Scripted s(0x7271, MIN_PEERS, 128, {c}, with_policy(spy));
        const auto peer = s.peers[0];
        const auto id = s.host.id_of(s.node, c);
        // A large fallback's extension can outrun one connection's balance. §12 then abstains and
        // resumes, so refill and repeat.
        bool replied = false;
        for (PollId attempt = 1; attempt <= 64 && !replied; ++attempt) {
            s.host.inject(s.node, peer, ow::encode(undecodable_poll(s.host.stats(s.node), {id}, attempt)));
            const auto reply = reply_from(s.host, s.node, peer);
            if (const auto *abstain = std::get_if<ow::Abstain>(&reply)) {
                BOOST_CHECK_EQUAL(abstain->reason, ow::RESOURCE_LIMITED);
                s.host.run_for(1000000);
                continue;
            }
            const auto *fallback = std::get_if<ow::Reply>(&reply);
            BOOST_REQUIRE(fallback != nullptr);
            BOOST_CHECK_EQUAL(fallback->cells.size(), row.expected);
            BOOST_CHECK_LE(ow::encode(*fallback).size(), B);
            replied = true;
        }
        BOOST_CHECK(replied);
        BOOST_REQUIRE(!spy->fallbacks.empty());
        const auto &seen = spy->fallbacks.back().input;
        BOOST_CHECK(seen.mode == PollMode::prefix);
        BOOST_CHECK_EQUAL(seen.poll_cells, 1U);
        BOOST_CHECK_EQUAL(seen.local_set_size, 1U);
        BOOST_CHECK_EQUAL(seen.remote_set_size, 4U);
        BOOST_CHECK_EQUAL(seen.decoded_before_stall, 0U);
    }
}
// Mutation: a retained borrowed span dangles; a core reading the workspace back after the call changes its reply.
BOOST_AUTO_TEST_CASE(T26_residual_list_and_workspace_are_borrowed) {
    const auto c = make_body(726008);
    auto spy = std::make_shared<SpyPolicy>();
    spy->fallback = 16;
    Scripted s(0x7272, MIN_PEERS, 128, {c}, with_policy(spy));
    const auto peer = s.peers[0];
    const auto id = s.host.id_of(s.node, c);
    const auto frame = ow::encode(residual_poll(s.host.stats(s.node), id, false, 1));
    s.host.inject(s.node, peer, frame);
    const auto first = sends_in(s.host.last_actions(s.node));
    // The same poll again, with the workspace scribbled: byte-identical, on the same storage.
    s.host.inject(s.node, peer, frame);
    const auto second = sends_in(s.host.last_actions(s.node));
    BOOST_REQUIRE_EQUAL(first.size(), 1U);
    BOOST_REQUIRE_EQUAL(second.size(), 1U);
    BOOST_CHECK(first[0].bytes == second[0].bytes);
    BOOST_REQUIRE_EQUAL(spy->fallbacks.size(), 2U);
    for (const auto &seen : spy->fallbacks) {
        // Index 0 may or may not be listed: the counts are defined at nonzero indices.
        BOOST_CHECK_GE(seen.residual.size(), 7U);
        BOOST_CHECK_LE(seen.residual.size(), 8U);
        BOOST_CHECK_GE(seen.workspace_size, seen.residual.size());
        BOOST_CHECK(seen.workspace_data == spy->fallbacks.front().workspace_data); // Reserved once.
        for (std::size_t i = 1; i < seen.residual.size(); ++i) BOOST_CHECK_LT(seen.residual[i - 1].index, seen.residual[i].index);
    }
}
// Mutation: log(0) or log(1) reaching an unchecked float-to-integer conversion crashes or wraps on remote input.
BOOST_AUTO_TEST_CASE(T26_all_empty_and_all_nonempty_residuals_are_safe) {
    const auto c = make_body(726009);
    // §12: remote input cannot cause an unchecked conversion. The reachable extremes come from
    // the wire: indices 1..7 all zero, and indices 1..7 all nonzero. Cell 0 stalls in both.
    for (const bool all_nonempty : {false, true}) {
        {
            auto spy = std::make_shared<SpyPolicy>();
            spy->fallback = 16;
            Scripted s(0x7273, MIN_PEERS, 128, {c}, with_policy(spy));
            const auto id = s.host.id_of(s.node, c);
            s.host.inject(s.node, s.peers[0], ow::encode(residual_poll(s.host.stats(s.node), id, all_nonempty, 1)));
            BOOST_REQUIRE_EQUAL(spy->fallbacks.size(), 1U);
            const auto &seen = spy->fallbacks[0];
            BOOST_CHECK_EQUAL(seen.input.zero_residuals, all_nonempty ? 0U : 7U);
            BOOST_CHECK_EQUAL(seen.input.nonzero_residuals, all_nonempty ? 7U : 0U);
            std::uint64_t empties = 0;
            for (const auto &cell : seen.residual) {
                if (cell.index != 0 && cell.empty) ++empties;
            }
            BOOST_CHECK_EQUAL(empties, seen.input.zero_residuals);
        }
        // The built-in sees the same frames, at the largest poll a peer can send as well.
        Scripted s(0x7274, MIN_PEERS, 128, {c});
        const auto peer = s.peers[0];
        const auto id = s.host.id_of(s.node, c);
        s.host.inject(s.node, peer, ow::encode(residual_poll(s.host.stats(s.node), id, all_nonempty, 1)));
        BOOST_CHECK(s.host.last_error(s.node) == ApiError::ok);
        const auto reply = reply_from(s.host, s.node, peer);
        const auto *fallback = std::get_if<ow::Reply>(&reply);
        BOOST_REQUIRE(fallback != nullptr);
        BOOST_CHECK_GE(fallback->cells.size(), SizingConfig{}.fallback_floor_cells);
        BOOST_CHECK_LE(fallback->cells.size(), ROOM_AT_128);
        BOOST_CHECK(s.host.ledger(s.node).reports.empty()); // A stalled peel is no fault (§6.10).
    }
}
// Mutation: letting a sample or a policy length feed a vote, or a shape reach a REPLY_MATCH, fails the comparison.
BOOST_AUTO_TEST_CASE(T26_hostile_policy_cannot_change_decoded_votes_or_any_match) {
    const auto c = make_body(726010), a = make_body(726011);
    const std::vector<TxHandle> held{c, a};
    const auto run = [&](const std::shared_ptr<SpyPolicy> &policy) {
        Scripted s(0x7275, MIN_PEERS, 128, held, policy ? with_policy(policy) : std::function<void(Config &)>{});
        auto polls = await_polls(s, 0);
        for (unsigned round = 0; round < 5; ++round) {
            s.host.inject(s.node, polls[0].peer, match_reply(polls[0].poll, polls[0].candidates));
            s.host.inject(s.node, polls[1].peer, diff_reply(polls[1], claim_of(s.host, s.node, {c})));
            inject_censored(s, polls[2], held);
            polls = await_polls(s, newest(polls));
        }
        return s.host.stats(s.node);
    };
    auto hostile = std::make_shared<SpyPolicy>();
    hostile->shape = [](std::uint64_t cap) { return PollShape{PollMode::prefix, cap}; };
    auto tiny = std::make_shared<SpyPolicy>();
    tiny->shape = [](std::uint64_t) { return PollShape{PollMode::prefix, 1}; };
    const auto builtin = run(nullptr), large = run(hostile), small = run(tiny);
    BOOST_CHECK(facts_of(builtin) == facts_of(large));
    BOOST_CHECK(facts_of(builtin) == facts_of(small));
    BOOST_CHECK(builtin.working_root == large.working_root);
    BOOST_CHECK(builtin.working_root == small.working_root);
    BOOST_CHECK_EQUAL(builtin.root_run_length, large.root_run_length);
    BOOST_CHECK_EQUAL(builtin.root_run_length, small.root_run_length);
}
// Mutation: a short fallback read as a vote flips a decoded answer; it may only leave the reply undecoded.
BOOST_AUTO_TEST_CASE(T26_short_fallback_can_only_leave_a_reply_undecoded) {
    const auto c = make_body(726012), a = make_body(726013);
    const std::vector<TxHandle> held{c, a};
    // The peer holds {c,e1,e2} against A_cap {c,a}: three differences. One cell stalls, and 64
    // decode everything.
    const auto run = [&](std::uint64_t cells) {
        Scripted s(0x7276, MIN_PEERS, 128, held);
        const auto a_id = s.host.id_of(s.node, a);
        const auto c_id = s.host.id_of(s.node, c);
        const auto polls = await_polls(s, 0);
        // §8.2: under a=23 votes are ignored at K=37, so all 37 peers answer alike.
        for (std::size_t peer = 0; peer < MIN_PEERS; ++peer) {
            s.host.inject(s.node, polls[peer].peer, fallback_reply(polls[peer].poll, claim_of(s.host, s.node, {c}, {0x4401, 0x4402}), cells));
        }
        await_polls(s, newest(polls));
        const auto stats = s.host.stats(s.node);
        const auto *item_a = find_item(stats, a_id);
        const auto *item_c = find_item(stats, c_id);
        BOOST_REQUIRE(item_a != nullptr);
        BOOST_REQUIRE(item_c != nullptr);
        return std::array<std::uint64_t, 4>{item_a->count_in, item_a->count_out, item_c->count_in, item_c->count_out};
    };
    const auto undecoded = run(1), decoded = run(64);
    BOOST_CHECK((undecoded == std::array<std::uint64_t, 4>{0, 0, 0, 0}));
    BOOST_CHECK((decoded == std::array<std::uint64_t, 4>{0, 1, 1, 0}));
}
// Mutation: carrying a prefix across a same-tip rollover keeps probing history the contract clears.
BOOST_AUTO_TEST_CASE(T26_rollover_and_tip_reset_reach_the_policy) {
    const auto c = make_body(726014), d = make_body(726015);
    auto spy = std::make_shared<SpyPolicy>();
    Scripted s(0x7277, MIN_PEERS, 128, {c}, with_policy(spy));
    auto polls = await_polls(s, 0);
    while (s.host.stats(s.node).batches.empty()) {
        for (const auto &record : polls) s.host.inject(s.node, record.peer, match_reply(record.poll, record.candidates));
        if (!s.host.stats(s.node).batches.empty()) break;
        polls = await_polls(s, newest(polls));
    }
    BOOST_CHECK_EQUAL(spy->rollovers, s.host.stats(s.node).batches.size());
    const auto resets_before = spy->tip_resets.size();
    s.host.change_tip(s.node, tip_with({c, d}, 1));
    BOOST_REQUIRE_EQUAL(spy->tip_resets.size(), resets_before + 1);
    BOOST_CHECK_LE(spy->tip_resets.back().second, 2U);
}
// Mutation: an unbounded sample history grows without limit under a long-lived peer set.
BOOST_AUTO_TEST_CASE(T26_bounded_banks_stop_growing) {
    const auto c = make_body(726016), a = make_body(726017);
    const std::vector<TxHandle> held{c, a};
    Scripted s(0x7278, MIN_PEERS, 128, held, [](Config &config) { config.sizing.max_samples_per_bank = 4; });
    auto polls = await_polls(s, 0);
    std::uint64_t settled = 0;
    for (unsigned round = 0; round < 200; ++round) {
        for (const auto &record : polls) inject_censored(s, record, held);
        polls = await_polls(s, newest(polls));
        if (round == 63) settled = s.host.stats(s.node).total_requested_bytes;
    }
    BOOST_CHECK_LE(s.host.stats(s.node).total_requested_bytes, settled);
    // At most one sample per slot reaches a policy each round.
    auto spy = std::make_shared<SpyPolicy>();
    Scripted counted(0x7279, MIN_PEERS, 128, held, with_policy(spy));
    polls = await_polls(counted, 0);
    for (unsigned round = 0; round < 8; ++round) {
        for (const auto &record : polls) inject_censored(counted, record, held);
        polls = await_polls(counted, newest(polls));
        BOOST_CHECK_LE(spy->samples.size(), MIN_PEERS * (round + 1));
    }
}
// v5.27 §6.8 profile table, and the retirement map's "Fallback floor" row: with the default Config a responder's fallback
// is at least 128 cells, capped by room. Mutation: keeping v5.26's floor of 16 sends fewer cells than 128 here.
BOOST_AUTO_TEST_CASE(T26_default_fallback_floor_is_the_profile_value) {
    BOOST_CHECK_EQUAL(Config{}.sizing.fallback_floor_cells, 128U);
    const auto c = make_body(726018);
    Scripted s(0x727a, MIN_PEERS, 128, {c});
    const auto id = s.host.id_of(s.node, c);
    s.host.inject(s.node, s.peers[0], ow::encode(undecodable_poll(s.host.stats(s.node), {id}, 1)));
    const auto reply = reply_from(s.host, s.node, s.peers[0]);
    const auto *fallback = std::get_if<ow::Reply>(&reply);
    BOOST_REQUIRE(fallback != nullptr);
    BOOST_CHECK_GE(fallback->cells.size(), std::min<std::uint64_t>(128, ROOM_AT_128));
    BOOST_CHECK_LE(fallback->cells.size(), ROOM_AT_128);
}

namespace {
/** An eight-cell poll whose residual is empty at every nonzero index, from a peer claiming `set_size` IDs, on a node
 * holding only `id`. Cell 0 must count set_size (§6.1), and its syndromes equal the node's, so the only lower bound in
 * the residual is the set-size difference. */
ow::Poll empty_residual_poll(const Stats &stats, std::uint64_t id, std::uint64_t set_size, PollId poll_id) {
    ow::Poll poll;
    poll.header = {stats.tip_context, stats.epoch, stats.prefix_root, poll_id};
    poll.nonce[0] = static_cast<std::uint8_t>(poll_id);
    poll.root = other_root(11);
    poll.set_size = set_size;
    poll.mode = 0;
    poll.n = 8;
    poll.cells = snowstorm_oracle::encode({id}, 0, 8);
    poll.cells[0].count = static_cast<std::int32_t>(set_size);
    return poll;
}
} // namespace

namespace {
/** A coding model with a known requirement, so the built-in policy's lower-bound handling can be checked without
 * pinning the built-in model's provisional formula. */
class PlusFiveModel final : public SizingModel {
public:
    std::uint64_t required_symbols(std::uint64_t difference) const noexcept override { return difference == 0 ? 1 : difference + 5; }
    Rational decode_probability(std::uint64_t difference, std::uint64_t prefix) const noexcept override {
        return {prefix >= required_symbols(difference) ? 1U : 0U, 1};
    }
    std::array<snowstorm::Byte, 32> digest() const noexcept override { return {}; }
};
} // namespace

// v5.27 §6.8, "An empty cell is not an upper bound", with the built-in policy over a known model: a residual empty at
// every lent nonzero index, from a peer whose set is 299 larger, gets at least max(floor, S(299)) cells, capped by
// room, since the set-size difference is a lower bound on d that the empty cells can't lower. Mutation: reading the
// empty cells as d=0 sends the floor, or 2*poll_cells, below S(299).
BOOST_AUTO_TEST_CASE(T26_an_empty_residual_never_takes_the_builtin_below_the_floor_and_lower_bounds) {
    const auto c = make_body(726019);
    const auto model = std::make_shared<PlusFiveModel>();
    Scripted s(0x727b, MIN_PEERS, 128, {c}, [model](Config &config) { config.sizing_model = model; });
    const auto id = s.host.id_of(s.node, c);
    constexpr std::uint64_t remote = 300;
    s.host.inject(s.node, s.peers[0], ow::encode(empty_residual_poll(s.host.stats(s.node), id, remote, 1)));
    BOOST_CHECK(s.host.last_error(s.node) == ApiError::ok);
    const auto reply = reply_from(s.host, s.node, s.peers[0]);
    const auto *fallback = std::get_if<ow::Reply>(&reply);
    BOOST_REQUIRE(fallback != nullptr);
    const auto bound = std::max<std::uint64_t>(Config{}.sizing.fallback_floor_cells, model->required_symbols(remote - 1));
    BOOST_CHECK_GE(fallback->cells.size(), std::min(bound, ROOM_AT_128));
    BOOST_CHECK_LE(fallback->cells.size(), ROOM_AT_128);
    BOOST_CHECK(s.host.ledger(s.node).reports.empty());
}

// v5.27 retirement map, "Empty cell", for a host-supplied policy: one that reads the all-empty lent residual as no
// difference and asks for 1 cell is still sent at least the floor from Config, capped by room. The policy saw the
// residual empty at every nonzero index. The lower bounds bind the policy itself (§6.8): the core can't apply them to
// a host policy's model, so only the floor is the core's here. Mutation: sending the policy's length unfloored.
BOOST_AUTO_TEST_CASE(T26_a_host_policy_reading_an_empty_residual_still_gets_the_floor) {
    const auto c = make_body(726020);
    auto spy = std::make_shared<SpyPolicy>();
    spy->fallback = 1;
    Scripted s(0x727c, MIN_PEERS, 128, {c}, with_policy(spy));
    const auto id = s.host.id_of(s.node, c);
    constexpr std::uint64_t remote = 300;
    s.host.inject(s.node, s.peers[0], ow::encode(empty_residual_poll(s.host.stats(s.node), id, remote, 1)));
    BOOST_REQUIRE_EQUAL(spy->fallbacks.size(), 1U);
    const auto &seen = spy->fallbacks[0];
    BOOST_CHECK_EQUAL(seen.input.nonzero_residuals, 0U);
    BOOST_CHECK_EQUAL(seen.input.zero_residuals, 7U);
    BOOST_CHECK_EQUAL(seen.input.remote_set_size, remote);
    const auto reply = reply_from(s.host, s.node, s.peers[0]);
    const auto *fallback = std::get_if<ow::Reply>(&reply);
    BOOST_REQUIRE(fallback != nullptr);
    BOOST_CHECK_GE(fallback->cells.size(), std::min(Config{}.sizing.fallback_floor_cells, ROOM_AT_128));
    BOOST_CHECK_LE(fallback->cells.size(), ROOM_AT_128);
}
BOOST_AUTO_TEST_SUITE_END()
