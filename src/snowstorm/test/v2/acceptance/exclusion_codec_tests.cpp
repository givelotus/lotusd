// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§6.1,6.2 exclusion codec over a broad table of shapes (oracle/exclusion_shapes.h), with every
// expected result from the contract.
//
// §6.2 separates two things that "non-minimal" can mean. A noncanonical CompactSize, in any count
// or rank value, is malformed (§6.1), and these cases reject it. A longer encoding than the shortest
// is what a sender must not produce, but "A receiver does not reject a longer valid one", so these
// cases require it to be accepted and to vote identically. See CONTRACT-QUESTIONS.md.
#include "../oracle/capture_model.h"
#include "../oracle/exclusion_shapes.h"
#include "fixture_v2.h"
#include <algorithm>

using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using snowstorm::Bytes;
using snowstorm::ShortId;
namespace sh = snowstorm_v2_oracle::exclusion_shapes;
namespace w = snowstorm_v2_oracle::wire;

namespace {
constexpr std::array<std::size_t, 5> NODE_SIZES{1, 14, 63, 200, 935};
constexpr std::array<unsigned, 7> DENSITIES{0, 10, 50, 250, 500, 900, 1000};

/** A node with `size` active bodies, whose round is open against three scripted peers. */
struct Round {
    Scripted scripted;
    PollRecord polls[MIN_PEERS];
    explicit Round(std::uint64_t seed, std::size_t size) : scripted(seed, MIN_PEERS, 4096, bodies(seed, size)) {
        scripted.open_round();
        for (std::size_t i = 0; i < MIN_PEERS; ++i) {
            const auto record = scripted.last_poll(scripted.peers[i]);
            BOOST_TEST_REQUIRE(record.has_value());
            polls[i] = *record;
        }
    }
    static std::vector<TxHandle> bodies(std::uint64_t seed, std::size_t size) {
        std::vector<TxHandle> out;
        for (std::size_t i = 0; i < size; ++i) out.push_back(make_body(seed * 100000 + i));
        return out;
    }
};
/** The peer's raw set is the capture less `wanted`; `permille` of it is excluded. */
sh::Shape shape_from_capture(const PollRecord &poll, unsigned permille, bool drop_one, std::uint64_t seed) {
    sh::Shape shape;
    shape.basis.assign(poll.a_cap.begin(), poll.a_cap.end());
    if (drop_one) shape.basis.erase(shape.basis.begin());
    snowstorm_v2_oracle::SplitMix64 rng{seed};
    for (const auto id : shape.basis) {
        if (permille >= 1000 || (permille != 0 && rng.bounded(1000) < permille)) shape.exclusions.push_back(id);
    }
    return shape;
}
w::Diff diff_for(const PollRecord &poll, const sh::Shape &shape, std::uint8_t encoding, bool drop_one) {
    auto diff = sh::valid_diff(shape, encoding, poll.poll.header, poll.poll.nonce);
    if (drop_one) diff.wanted = {*poll.a_cap.begin()};
    return diff;
}
bool same_items(const std::vector<ItemObservation> &a, const std::vector<ItemObservation> &b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](const ItemObservation &x, const ItemObservation &y) {
        return x.item == y.item && x.preference == y.preference && x.count_in == y.count_in && x.count_out == y.count_out &&
               x.run_side == y.run_side && x.run_length == y.run_length && x.run_score == y.run_score && x.finality == y.finality;
    });
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// Mutation: a size formula off by one at a bitmap byte edge or CompactSize width, a tie broken to
// the higher value, or a decoder bound by 16-bit ranks, fails at a basis-size or gap boundary.
BOOST_AUTO_TEST_CASE(T22_exclusion_shapes_round_trip_in_every_encoding_and_sender_picks_shortest) {
    std::uint64_t shapes = 0;
    sh::for_each_shape([&](const sh::Shape &shape) {
        ++shapes;
        const auto expected = sh::expected_encoding(shape);
        BOOST_TEST_REQUIRE(static_cast<unsigned>(choose_encoding(shape.basis, shape.exclusions)) == static_cast<unsigned>(expected), shape.name);
        for (const std::uint8_t encoding : {std::uint8_t{w::RAW}, std::uint8_t{w::BITMAP}, std::uint8_t{w::RANK}}) {
            const auto frame = w::encode(sh::valid_diff(shape, encoding));
            const auto parsed = parse(frame);
            BOOST_TEST_REQUIRE((parsed.error == ParseError::ok), shape.name);
            const auto *diff = std::get_if<ReplyDiff>(&*parsed.message);
            BOOST_TEST_REQUIRE(diff != nullptr, shape.name);
            BOOST_TEST_REQUIRE(static_cast<unsigned>(diff->encoding) == unsigned{encoding}, shape.name);
            BOOST_TEST_REQUIRE(diff->exclusion_count == shape.exclusions.size(), shape.name);
            std::vector<ShortId> decoded;
            // §6.2: the longer forms decode like the shortest.
            BOOST_TEST_REQUIRE(decode_exclusions(*diff, shape.basis, decoded), shape.name);
            BOOST_TEST_REQUIRE((decoded == shape.exclusions), shape.name);
            // §6.1: exactly one canonical encoding of the message.
            Bytes again(frame.size());
            std::size_t written = 0;
            BOOST_TEST_REQUIRE(serialize(*parsed.message, again, written), shape.name);
            BOOST_TEST_REQUIRE(written == frame.size(), shape.name);
            BOOST_TEST_REQUIRE(std::equal(frame.begin(), frame.end(), again.begin()), shape.name);
        }
    });
    BOOST_TEST(shapes >= 1311u);
}

// Mutation: a parser accepting a wider CompactSize, set padding bits, a fourth encoding such as
// Elias-Fano, trailing rank bytes or a wrapping gap fails on the frame it lets through.
BOOST_AUTO_TEST_CASE(T23_exclusion_shapes_every_structural_violation_is_malformed) {
    std::uint64_t frames = 0;
    sh::for_each_shape([&](const sh::Shape &shape) {
        const auto base = sh::valid_diff(shape, sh::expected_encoding(shape));
        auto hostile = sh::hostile_frames(shape, base);
        const auto replies = sh::hostile_reply_frames(shape);
        hostile.insert(hostile.end(), replies.begin(), replies.end());
        for (const auto &frame : hostile) {
            ++frames;
            BOOST_TEST_REQUIRE((w::parse(frame.frame).verdict == w::Verdict::malformed), frame.name << " on " << shape.name);
            const auto parsed = parse(frame.frame);
            BOOST_TEST_REQUIRE((parsed.error != ParseError::ok), frame.name << " on " << shape.name);
            BOOST_TEST_REQUIRE(!parsed.message.has_value(), frame.name << " on " << shape.name);
        }
        // Stateful, not structural: it parses, and it fails against B_j.
        if (const auto outside = sh::outside_basis_frame(shape, base)) {
            const auto parsed = parse(*outside);
            BOOST_TEST_REQUIRE((parsed.error == ParseError::ok), shape.name);
            std::vector<ShortId> decoded;
            BOOST_TEST_REQUIRE(!decode_exclusions(std::get<ReplyDiff>(*parsed.message), shape.basis, decoded), shape.name);
        }
    });
    BOOST_TEST(frames > 100000u);
}

// Mutation: a receiver rejecting a longer valid encoding, or reading a position against the live
// set instead of B_j, changes the votes against one of the other two runs.
BOOST_AUTO_TEST_CASE(T22_exclusion_shapes_every_valid_encoding_votes_alike_at_a_node) {
    for (const auto size : NODE_SIZES) {
        for (const auto permille : DENSITIES) {
            for (const bool drop_one : {false, true}) {
                if (drop_one && size == 1) continue;
                const std::uint64_t seed = 7000 + size * 10 + permille / 10 + (drop_one ? 1 : 0);
                std::optional<std::vector<ItemObservation>> first;
                for (const std::uint8_t encoding : {std::uint8_t{w::RAW}, std::uint8_t{w::BITMAP}, std::uint8_t{w::RANK}}) {
                    Round round(seed, size);
                    auto &host = round.scripted.host;
                    const auto node = round.scripted.node;
                    const auto shape = shape_from_capture(round.polls[0], permille, drop_one, seed);
                    const std::set<ShortId> excluded(shape.exclusions.begin(), shape.exclusions.end());
                    for (std::size_t i = 0; i < MIN_PEERS; ++i) {
                        host.inject(node, round.scripted.peers[i], w::encode(diff_for(round.polls[i], shape, encoding, drop_one)));
                        BOOST_TEST_REQUIRE((host.last_error(node) == ApiError::ok));
                        if (i < 2) {
                            const auto stats = host.stats(node);
                            const auto slot = std::find_if(stats.round.slots.begin(), stats.round.slots.end(), [&](const auto &s) { return s.peer == round.scripted.peers[i]; });
                            BOOST_TEST_REQUIRE((slot != stats.round.slots.end()));
                            BOOST_TEST_REQUIRE((slot->state == SlotState::voted));
                        }
                    }
                    BOOST_TEST(host.ledger(node).reports.empty());
                    const auto stats = host.stats(node);
                    // K=7 and success_threshold(7,1/5)=5, by hand: Pr[Bin(7,3/5)>=4]=0.710 and
                    // Pr[..>=5]=0.420. Seven alike votes are a success for that side.
                    for (const auto id : round.polls[0].a_cap) {
                        const auto *item = find_item(stats, id);
                        BOOST_TEST_REQUIRE(item != nullptr);
                        const bool yes = std::find(shape.basis.begin(), shape.basis.end(), id) != shape.basis.end() && !excluded.contains(id);
                        BOOST_TEST_REQUIRE(item->run_side.has_value());
                        BOOST_TEST_REQUIRE((*item->run_side == (yes ? Preference::in : Preference::out)));
                    }
                    if (!first) first = stats.items;
                    else BOOST_TEST_REQUIRE(same_items(*first, stats.items));
                }
            }
        }
    }
}

// Mutation: a node voting from a frame whose only fault is a wider CompactSize, a padding bit or an
// unknown encoding byte fails the terminal slot, or the report the contract requires.
BOOST_AUTO_TEST_CASE(T23_exclusion_shapes_hostile_frames_resolve_one_slot_terminal_at_a_node) {
    for (const std::size_t size : {14u, 63u, 935u}) {
        for (const unsigned permille : {250u, 500u}) {
            const std::uint64_t seed = 8000 + size + permille;
            std::size_t variants = 0;
            {
                Round probe(seed, size);
                const auto shape = shape_from_capture(probe.polls[0], permille, false, seed);
                variants = sh::hostile_frames(shape, sh::valid_diff(shape, w::RANK, probe.polls[0].poll.header, probe.polls[0].poll.nonce)).size();
            }
            for (std::size_t v = 0; v < variants; ++v) {
                Round round(seed, size);
                auto &host = round.scripted.host;
                const auto node = round.scripted.node;
                const auto peer = round.scripted.peers[0];
                const auto shape = shape_from_capture(round.polls[0], permille, false, seed);
                const auto hostile = sh::hostile_frames(shape, sh::valid_diff(shape, w::RANK, round.polls[0].poll.header, round.polls[0].poll.nonce));
                host.inject(node, peer, hostile.at(v).frame);
                BOOST_TEST_INFO(hostile.at(v).name);
                const auto stats = host.stats(node);
                const auto slot = std::find_if(stats.round.slots.begin(), stats.round.slots.end(), [&](const auto &s) { return s.peer == peer; });
                BOOST_TEST_REQUIRE((slot != stats.round.slots.end()));
                BOOST_TEST_REQUIRE((slot->state == SlotState::terminal));
                BOOST_TEST_REQUIRE((slot->cause == TerminalCause::malformed));
                BOOST_TEST_REQUIRE(host.ledger(node).reports.size() == 1u);
                BOOST_TEST((host.ledger(node).reports[0].peer == peer));
                // A slot that cast no vote leaves K at the latched value (§6.5).
                BOOST_TEST(stats.round.k == MIN_PEERS);
                BOOST_TEST((host.last_error(node) == ApiError::ok));
                for (const auto &item : stats.items) BOOST_TEST_REQUIRE(item.run_length == 0u);
            }
        }
    }
}

// Mutation: a sender that always writes raw, as the simulator's non-minimal case did, or that
// breaks a tie to the higher value, fails the encoding comparison and the harness audit.
BOOST_AUTO_TEST_CASE(T22_exclusion_shapes_responder_sends_shortest_encoding) {
    for (const std::size_t size : {14u, 63u, 200u, 935u}) {
        for (const unsigned permille : {250u, 500u, 900u}) {
            const std::uint64_t seed = 9000 + size + permille;
            Round round(seed, size);
            auto &host = round.scripted.host;
            const auto node = round.scripted.node;
            auto polls = std::vector<PollRecord>(round.polls, round.polls + MIN_PEERS);
            const auto shape = shape_from_capture(polls[0], permille, false, seed);
            // Three alike votes per round drive the shape's IDs OUT at the node, giving it a real X.
            for (int rounds = 0; rounds < 64 && host.stats(node).exclusions.empty(); ++rounds) {
                for (std::size_t i = 0; i < MIN_PEERS; ++i) {
                    host.inject(node, round.scripted.peers[i], w::encode(diff_for(polls[i], shape, sh::expected_encoding(shape), false)));
                }
                if (!host.stats(node).exclusions.empty()) break;
                round.scripted.open_round();
                for (std::size_t i = 0; i < MIN_PEERS; ++i) polls[i] = *round.scripted.last_poll(round.scripted.peers[i]);
            }
            const auto before = host.stats(node);
            BOOST_TEST_REQUIRE(!before.exclusions.empty());
            // A poll whose cells encode exactly the node's A, under a different root.
            std::set<std::uint64_t> a_set(before.advertised_ids.begin(), before.advertised_ids.end());
            w::Poll poll;
            poll.header.tip = before.tip_context;
            poll.header.epoch = before.epoch;
            poll.header.prefix = before.prefix_root;
            poll.header.poll_id = 1;
            poll.nonce.fill(0x11);
            poll.root.fill(0x5a);
            poll.set_size = a_set.size();
            poll.n = 16;
            poll.cells = snowstorm_oracle::encode(a_set, 0, 16);
            host.inject(node, round.scripted.peers[0], w::encode(poll));
            const auto sent = sends_in(host.last_actions(node));
            const auto reply = std::find_if(sent.begin(), sent.end(), [&](const Send &s) {
                const auto parsed = w::parse(s.bytes);
                return s.peer == round.scripted.peers[0] && parsed.verdict == w::Verdict::ok && std::holds_alternative<w::Diff>(*parsed.message);
            });
            BOOST_TEST_REQUIRE((reply != sent.end()));
            const auto diff = std::get<w::Diff>(*w::parse(reply->bytes).message);
            sh::Shape expected;
            expected.basis.assign(a_set.begin(), a_set.end());
            expected.exclusions = before.exclusions;
            std::sort(expected.exclusions.begin(), expected.exclusions.end());
            BOOST_TEST(unsigned{diff.encoding} == unsigned{sh::expected_encoding(expected)});
            BOOST_TEST(diff.payload.size() == sh::payload_sizes(expected)[sh::expected_encoding(expected)]);
        }
    }
}
BOOST_AUTO_TEST_SUITE_END()
