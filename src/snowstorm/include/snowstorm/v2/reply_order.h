// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/types.h>
#include <snowstorm/v2/wire.h>
#include <algorithm>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>
namespace snowstorm::v2 {
/** §12: which replies a host gives the core first. A reply costs its reader time in proportion to its size,
 * and any peer polled may send a very large one. Honest nodes differ by what reached one and not yet the
 * other, so a node knows from its own transactions how large replies should be. A larger one waits until the
 * thread has nothing else to do.
 *
 * It only orders. Nothing is refused, no vote is changed, and no peer is penalized or left out of a sample. A
 * reply still waiting when its round ends counts as one that came late, as it would have in a plain queue. */
class ReplyOrder {
public:
    struct Config {
        /** What a reply takes for each transaction the two nodes differ by. */
        double bytes_per_difference{24.4};
        /** Two honest nodes differ by about what was admitted in this time. */
        Time lag{4000000};
        /** Always expected: small replies are cheap, and conflicts and policy differ by a few. */
        std::uint64_t floor_bytes{65536};
        /** The most that is ever expected. */
        std::uint64_t full_bytes{6400000};
        /** The least part of the thread's time that waiting replies get, however busy it is: one part in this many. */
        Time busy_share{10};
    };
    struct Waiting {
        PeerId peer{};
        Bytes frame;
        std::size_t charged{};  ///< For the caller.
    };

    ReplyOrder() : ReplyOrder(Config{}) {}
    explicit ReplyOrder(const Config &config) : config_(config) {}

    /** This node validated and admitted a transaction. An ID that a peer only names doesn't count. */
    void admitted(Time now) noexcept;
    /** The polls of a round went out. Replies to earlier ones are no longer awaited. */
    void round_opened(std::span<const std::pair<PeerId, PollId>> polls);
    /** No reply is awaited until the next round. */
    void round_dropped();
    void peer_gone(PeerId peer);
    /** A body asked of a peer that named it came and was real, or didn't. */
    void fetched(PeerId peer, bool real) noexcept;

    /** A frame came. Every frame goes through here before `expected` or `wait`, for the size it shows. */
    void arrived(PeerId peer, ByteSpan frame);
    /** Whether to read this peer's frame at once: its whole reply is of a size to expect, or it isn't a reply
     * of the open round, and so costs nothing. */
    bool expected(PeerId peer, ByteSpan frame, Time now) const;
    void wait(Waiting frame);
    /** The waiting frame to read next. `idle` is whether the thread has nothing else to do. One that needn't
     * wait any more always comes. Another comes when idle, when `pressed`, or for the busy share. Among those
     * the peer read least for this round comes first, and one that names what nobody has comes last. */
    std::optional<Waiting> next(Time now, bool idle, bool pressed);
    /** What reading the last frame from `next` took. */
    void took(Time from, Time to) noexcept { resume_ = std::max(resume_, to + (config_.busy_share - 1) * (to - from)); }

    /** The largest reply expected now, in bytes. */
    std::uint64_t allowance(Time now) const noexcept;
    /** The part of it that this node's own transactions give. */
    std::uint64_t own_allowance(Time now) const noexcept;
    /** Most of what this peer named and was asked for never came. */
    bool unproven(PeerId peer) const noexcept;
    std::size_t waiting_frames() const noexcept { return waiting_frames_; }
    std::size_t waiting_bytes() const noexcept { return waiting_bytes_; }

private:
    struct Slot {
        PollId poll{};
        std::uint64_t size{};  ///< Of the whole reply: what came, or what one of its messages implies.
        std::uint64_t came{};
        std::uint64_t read{};
    };
    struct Fetches { std::uint32_t real{}, missing{}; };
    static constexpr Time TICK{100000};
    const Slot *awaited(PeerId peer, ByteSpan frame) const;
    std::uint64_t reached_by_most() const;

    Config config_;
    std::map<PeerId, Slot> round_;
    std::uint64_t most_now_{}, most_before_{};  ///< The size that most of the peers polled reach.
    std::map<PeerId, Fetches> fetches_;
    std::map<PeerId, std::deque<Waiting>> waiting_;
    std::size_t waiting_frames_{}, waiting_bytes_{};
    std::deque<std::pair<Time, std::uint64_t>> admitted_;  ///< Counts by tick, oldest first.
    std::uint64_t admitted_total_{};
    Time resume_{};
};
} // namespace snowstorm::v2
