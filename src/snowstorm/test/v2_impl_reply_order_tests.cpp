// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Which replies a host reads first (§12), without a node.
#include <boost/test/unit_test.hpp>
#include <snowstorm/v2/reply_order.h>
#include <algorithm>
#include <map>
#include <random>
#include <vector>
namespace snowstorm::v2 {
namespace {
constexpr Time SECOND = 1000000;
constexpr std::uint64_t FULL = ReplyOrder::Config{}.full_bytes, FLOOR = ReplyOrder::Config{}.floor_bytes;
/** A frame of `size` bytes that answers `poll` as one of 2^split messages. Only its header is ever read. */
Bytes reply(PollId poll, std::size_t size, std::uint8_t split = 0) {
    Bytes frame(size);
    frame[0] = WIRE_VERSION_DIFFERENCES;
    frame[1] = static_cast<Byte>(Kind::reply);
    for (int i = 0; i < 8; ++i) frame[COMMON_HEADER_BYTES - 8 + i] = static_cast<Byte>(poll >> (8 * i));
    if (size > COMMON_HEADER_BYTES + 32) frame[COMMON_HEADER_BYTES + 32] = split;
    return frame;
}
struct Round {
    explicit Round(PeerId count = 37) : peers(count) { open(); }
    void open() {
        std::vector<std::pair<PeerId, PollId>> polls;
        for (PeerId peer = 1; peer <= peers; ++peer) polls.emplace_back(peer, next++);
        first = polls.front().second;
        order.round_opened(polls);
    }
    PollId poll(PeerId peer) const { return first + peer - 1; }
    /** As the host does: whether it is read at once. */
    bool come(PeerId peer, Bytes frame, Time now) {
        order.arrived(peer, frame);
        if (order.expected(peer, frame, now)) return true;
        const auto size = frame.size();
        order.wait({peer, std::move(frame), size});
        return false;
    }
    PeerId peers;
    PollId next{100}, first{};
    ReplyOrder order;
};
} // namespace
BOOST_AUTO_TEST_SUITE(snowstorm_impl_reply_order)

/** What this node admitted lately sets what it expects, up to the full size, and is forgotten after. */
BOOST_AUTO_TEST_CASE(own_transactions_set_the_expected_size) {
    ReplyOrder order;
    BOOST_CHECK_EQUAL(order.allowance(0), FLOOR);
    for (int i = 0; i < 40000; ++i) order.admitted(10 * SECOND + i * 100);
    BOOST_CHECK_EQUAL(order.allowance(14 * SECOND), FLOOR + 976000);
    BOOST_CHECK_EQUAL(order.allowance(19 * SECOND), FLOOR);
    order.admitted(19 * SECOND);
    BOOST_CHECK_EQUAL(order.allowance(19 * SECOND), FLOOR + 24);
    for (int i = 0; i < 400000; ++i) order.admitted(20 * SECOND);
    BOOST_CHECK_EQUAL(order.allowance(20 * SECOND), FULL);
}
/** Less than half of the peers polled can't raise it, in one round or many. More than half can. */
BOOST_AUTO_TEST_CASE(only_most_peers_raise_the_expected_size) {
    Round round;
    for (int again = 0; again < 3; ++again) {
        for (PeerId peer = 1; peer <= 18; ++peer) BOOST_CHECK(!round.come(peer, reply(round.poll(peer), 1500000, 2), SECOND));
        BOOST_CHECK_EQUAL(round.order.allowance(SECOND), FLOOR);
        round.open();
    }
    for (PeerId peer = 1; peer <= 18; ++peer) BOOST_CHECK(!round.come(peer, reply(round.poll(peer), 1500000, 2), SECOND));
    // The nineteenth settles it, for itself and for all that waited.
    BOOST_CHECK(round.come(19, reply(round.poll(19), 1000000, 2), SECOND));
    BOOST_CHECK_EQUAL(round.order.allowance(SECOND), 4000000);
    // It holds for the next round, in which the first to answer needn't wait, and no longer.
    round.open();
    BOOST_CHECK(round.come(1, reply(round.poll(1), 900000, 2), SECOND));
    round.open();
    BOOST_CHECK_EQUAL(round.order.allowance(SECOND), FLOOR);
}
/** In a network split in halves, the far half's replies wait and are read. */
BOOST_AUTO_TEST_CASE(a_far_half_is_read_when_idle) {
    Round round;
    std::size_t waited = 0;
    for (PeerId peer = 1; peer <= 37; ++peer) waited += !round.come(peer, reply(round.poll(peer), peer % 2 == 0 ? 2000000 : 200), SECOND);
    BOOST_CHECK_EQUAL(waited, 18U);
    for (std::size_t i = 0; i < waited; ++i) BOOST_CHECK(round.order.next(SECOND, true, false));
    BOOST_CHECK(!round.order.next(SECOND, true, false));
    BOOST_CHECK_EQUAL(round.order.waiting_bytes(), 0U);
}
/** A reply in many small messages is as large as all of them. */
BOOST_AUTO_TEST_CASE(small_messages_of_a_large_reply_wait) {
    Round round;
    BOOST_CHECK(round.come(1, reply(round.poll(1), 200, 3), SECOND));
    BOOST_CHECK(!round.come(2, reply(round.poll(2), 200, 14), SECOND));
    BOOST_CHECK(!round.come(3, reply(round.poll(3), 200, 63), SECOND));
    // Messages that say little and come again and again add up.
    bool at_once = true;
    for (int i = 0; i < 400; ++i) at_once = round.come(4, reply(round.poll(4), 200), SECOND);
    BOOST_CHECK(!at_once);
}
/** While the thread is busy, waiting replies get one part in ten of it, or more once they are pressed. */
BOOST_AUTO_TEST_CASE(a_busy_thread_gives_waiting_replies_a_tenth) {
    Round round;
    for (PeerId peer = 1; peer <= 4; ++peer) round.come(peer, reply(round.poll(peer), 2000000), SECOND);
    BOOST_CHECK(round.order.next(SECOND, false, false));
    round.order.took(SECOND, SECOND + 100000);
    BOOST_CHECK(!round.order.next(SECOND + 100001, false, false));
    BOOST_CHECK(!round.order.next(2 * SECOND - 1, false, false));
    BOOST_CHECK(round.order.next(2 * SECOND, false, false));
    round.order.took(2 * SECOND, 2 * SECOND + 100000);
    BOOST_CHECK(round.order.next(2 * SECOND + 100001, false, true));
    BOOST_CHECK(round.order.next(2 * SECOND + 100002, true, false));
}
/** The peer read least comes first, and one whose claims came to nothing comes last, and expects no more. */
BOOST_AUTO_TEST_CASE(the_peer_read_least_comes_first_and_the_unproven_last) {
    Round round;
    for (int i = 0; i < 70000; ++i) round.order.fetched(1, false);
    // Asked for as many at once, an honest peer serves a third.
    for (int i = 0; i < 65000; ++i) round.order.fetched(2, i % 3 == 0);
    BOOST_CHECK(round.order.unproven(1) && !round.order.unproven(2) && !round.order.unproven(3));
    for (const PeerId peer : {1, 2, 3}) for (int i = 0; i < 2; ++i) round.come(peer, reply(round.poll(peer), 1000000 + 1000 * peer, 1), SECOND);
    std::vector<PeerId> read;
    while (const auto next = round.order.next(SECOND, true, false)) read.push_back(next->peer);
    BOOST_CHECK((read == std::vector<PeerId>{2, 3, 2, 3, 1, 1}));
    // Were most peers far away, it alone would wait.
    round.open();
    for (PeerId peer = 1; peer <= 37; ++peer) round.come(peer, reply(round.poll(peer), 1000000), SECOND);
    BOOST_CHECK_EQUAL(round.order.allowance(SECOND), 1000000);
    while (round.order.next(SECOND, false, false)) round.order.took(SECOND, 2 * SECOND);
    BOOST_CHECK(!round.come(1, reply(round.poll(1), 1000), SECOND));
    BOOST_CHECK(round.come(2, reply(round.poll(2), 1000), SECOND) == false);
    // It recovers by delivering.
    for (int i = 0; i < 20000; ++i) round.order.fetched(1, true);
    BOOST_CHECK(!round.order.unproven(1));
}
/** Replies to a round that is over cost nothing to read, so they never wait. */
BOOST_AUTO_TEST_CASE(replies_to_a_past_round_are_handed_over) {
    for (const int how : {0, 1}) {
        Round round;
        const auto old = reply(round.poll(1), 2000000);
        BOOST_CHECK(!round.come(1, old, SECOND));
        BOOST_CHECK(round.order.next(SECOND, false, false));
        round.order.took(SECOND, 2 * SECOND);
        BOOST_CHECK(!round.come(1, old, SECOND));
        BOOST_CHECK(!round.order.next(3 * SECOND, false, false));
        if (how == 0) round.open(); else round.order.round_dropped();
        BOOST_CHECK(round.order.next(3 * SECOND, false, false));
        BOOST_CHECK(round.come(1, old, SECOND));
    }
    Round round;
    BOOST_CHECK(!round.come(1, reply(round.poll(1), 2000000), SECOND));
    round.order.peer_gone(1);
    BOOST_CHECK_EQUAL(round.order.waiting_frames() + round.order.waiting_bytes(), 0U);
    BOOST_CHECK(!round.order.next(SECOND, true, false));
}
/** Whatever comes, each frame is read once, and a peer's in the order they came. */
BOOST_AUTO_TEST_CASE(no_reply_is_lost_or_read_twice) {
    std::mt19937_64 random(3);
    for (int trial = 0; trial < 200; ++trial) {
        Round round(1 + random() % 40);
        std::map<PeerId, std::vector<std::uint64_t>> came, read;
        std::uint64_t serial = 0;
        Time now = SECOND;
        const auto mark = [](Bytes &frame, std::uint64_t value) { for (int i = 0; i < 8; ++i) frame[frame.size() - 1 - i] = static_cast<Byte>(value >> (8 * i)); };
        const auto marked = [](const Bytes &frame) { std::uint64_t value = 0; for (int i = 7; i >= 0; --i) value = value << 8 | frame[frame.size() - 1 - i]; return value; };
        const auto take = [&](bool idle) {
            const auto next = round.order.next(now, idle, false);
            if (next) { read[next->peer].push_back(marked(next->frame)); round.order.took(now, now + 1000); }
            return next.has_value();
        };
        for (int step = 0; step < 300; ++step) {
            now += random() % 20000;
            const PeerId peer = 1 + random() % round.peers;
            switch (random() % 8) {
            case 0: round.open(); break;
            case 1: round.order.admitted(now); break;
            case 2: round.order.fetched(peer, random() % 2 == 0); break;
            case 3: case 4: take(random() % 2 == 0); break;
            default: {
                auto frame = reply(round.poll(peer) - (random() % 4 == 0 ? round.peers : 0), 200 + random() % 100000, random() % 4);
                mark(frame, ++serial);
                came[peer].push_back(serial);
                if (round.come(peer, std::move(frame), now)) came[peer].pop_back();
            }
            }
        }
        while (take(true)) {}
        for (auto at = came.begin(); at != came.end();) at = at->second.empty() ? came.erase(at) : std::next(at);
        BOOST_CHECK(came == read);
    }
}
BOOST_AUTO_TEST_SUITE_END()
} // namespace snowstorm::v2
