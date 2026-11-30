// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// The deterministic core of the multi-node harness: a virtual clock, a total event
// order and seeded link draws. It knows nothing about a node, so its behaviour can be
// self-tested with no node code linked.
#pragma once
#include <cstdint>
#include <functional>
#include <limits>
#include <queue>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace snowstorm::v2::test {
using SimTime = std::int64_t;

inline SimTime checked_later(SimTime a, SimTime b) {
    if (b < 0 || a > std::numeric_limits<SimTime>::max() - b) throw std::runtime_error("host time overflow");
    return a + b;
}

/** Events run in (time, class, serial) order. §1.5 item 8: at equal Time replies come
 * before timers, so `timer` events have the larger class. */
class Scheduler {
public:
    enum class Order : std::uint8_t { normal = 0, timer = 1 };
    SimTime now() const noexcept { return now_; }
    bool empty() const noexcept { return events_.empty(); }
    SimTime next_time() const { return events_.top().at; }
    void enqueue(SimTime at, std::function<void()> fn, Order order = Order::normal) {
        if (at < now_) throw std::runtime_error("event in past");
        events_.push({at, static_cast<std::uint8_t>(order), ++serial_, std::move(fn)});
    }
    /** Runs one event and returns false when none is left. */
    bool step() {
        if (events_.empty()) return false;
        auto event = events_.top();
        events_.pop();
        now_ = event.at;
        event.fn();
        return true;
    }
    void advance_to(SimTime t, std::uint64_t max_events = 1000000) {
        if (t < now_) throw std::runtime_error("host time went backwards");
        std::uint64_t n = 0;
        while (!events_.empty() && events_.top().at <= t) {
            if (n++ >= max_events) throw std::runtime_error("host event budget exhausted");
            step();
        }
        now_ = t;
    }
    template <typename Predicate> bool run_until(Predicate &&predicate, SimTime deadline, std::uint64_t max_events = 1000000) {
        if (deadline < now_) throw std::runtime_error("past deadline");
        for (std::uint64_t i = 0; !predicate(); ++i) {
            if (events_.empty() || events_.top().at > deadline) {
                now_ = deadline;
                return predicate();
            }
            if (i >= max_events) throw std::runtime_error("host event budget exhausted");
            step();
        }
        return true;
    }

private:
    struct Event {
        SimTime at;
        std::uint8_t order;
        std::uint64_t serial;
        std::function<void()> fn;
    };
    struct Later {
        bool operator()(const Event &a, const Event &b) const {
            return std::tie(a.at, a.order, a.serial) > std::tie(b.at, b.order, b.serial);
        }
    };
    std::priority_queue<Event, std::vector<Event>, Later> events_;
    SimTime now_{};
    std::uint64_t serial_{};
};

/** The harness's own seeded link randomness, apart from any node's stream. */
class LinkRng {
public:
    explicit LinkRng(std::uint64_t seed) : state_(seed) {}
    std::uint64_t next() {
        state_ += 0x9e3779b97f4a7c15ULL;
        auto z = state_;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
private:
    std::uint64_t state_;
};
struct LinkDecision {
    SimTime delay{};
    bool drop{};
};
/** One send's draws, in a fixed order: loss first, and then jitter only for a kept message
 * with nonzero jitter. Tests recompute this sequence from the seed. */
inline LinkDecision draw_link(LinkRng &rng, SimTime delay, SimTime jitter, std::uint32_t loss_per_million) {
    if (loss_per_million > 1000000 || delay < 0 || jitter < 0) throw std::runtime_error("invalid link");
    LinkDecision decision;
    decision.drop = rng.next() % 1000000 < loss_per_million;
    if (decision.drop) return decision;
    const SimTime extra = jitter ? static_cast<SimTime>(rng.next() % (static_cast<std::uint64_t>(jitter) + 1)) : 0;
    decision.delay = checked_later(delay, extra);
    return decision;
}
} // namespace snowstorm::v2::test
