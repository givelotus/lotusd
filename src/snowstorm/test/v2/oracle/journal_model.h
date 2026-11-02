// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §§1.5,11: two independent halves. `HostJournal` is the host fixture: mempool mutation points
// write journal entries, a bounded buffer can overflow, tip settlement marks occupy a fixed slot
// that coalesces. `LiveSet` is what a correct core's live membership must be after consuming
// the event stream, including stale and error classification per §11.5.
#pragma once
#include "body_model.h"
#include <deque>
#include <map>
#include <optional>
#include <variant>

namespace snowstorm_v2_oracle::journal {
struct Admitted { Body body; u64 seq{}; };
struct Removed { Key key; u64 incarnation{}; u64 seq{}; };
struct TipSettled {
    Hash32 context{};
    u64 seq{};
    bool disconnected{};
    std::vector<Body> surviving;
};
struct Overflowed { Hash32 context{}; };
struct Resync { Hash32 context{}; u64 seq{}; std::vector<Body> entries; };
using Event = std::variant<Admitted, Removed, TipSettled, Overflowed, Resync>;

/** §§1.5 items 1,6,7, 11.1-11.3. Mutation points run inside a host critical section. */
class HostJournal {
public:
    HostJournal(std::size_t capacity, Hash32 context);
    /** Host mempool mutation points. */
    void admit(const Body &body);
    void remove(const Key &key);
    /** §1.5 item 7: start a critical section that may change the tip. */
    void begin_section();
    /** §1.5 item 7: end it. `tip_changed` true writes one settlement mark, on every exit,
     * including one that re-admits nothing or fails. */
    void end_section(bool tip_changed, const Hash32 &new_context, bool disconnected);
    /** §1.5 item 7: a mempool clear outside a tip transition expands into removals. */
    void clear_outside_tip();
    /** The owner reads: returns the events to deliver now, holding per §1.5 item 6 and coalescing
     * tip marks to the newest. Stops after a TipSettled, which covers the section. */
    std::vector<Event> drain();
    /** §11.2 step 2: a capture at the current position, delivered at `deliver_resync`. */
    void capture();
    bool capture_pending() const { return captured_.has_value(); }
    u64 position() const { return seq_; }
    const std::map<Key, Body> &live() const { return live_; }
    bool overflowed() const { return overflowed_; }

private:
    std::size_t capacity_;
    Hash32 context_;
    u64 seq_{};
    u64 next_incarnation_{1};
    std::deque<std::variant<Admitted, Removed>> entries_;
    std::optional<TipSettled> tip_slot_;
    std::map<Key, Body> live_;
    bool overflowed_{}, overflow_announced_{};
    std::optional<Resync> captured_;
    bool in_section_{};
    /** Entries of an open section, applied to the host's copy but not forwarded (§11.3). */
    std::size_t section_mark_{};
};

enum class Result : u8 { applied, stale, ghost, duplicate, contract_error, capacity, no_tip };
/** The expected live membership of a core from the stream it is given. */
class LiveSet {
public:
    explicit LiveSet(u64 max_set_size) : max_set_size_(max_set_size) {}
    Result apply(const Event &event);
    const std::map<Key, Body> &live() const { return live_; }
    std::size_t archived_not_live() const { return archived_not_live_; }
    /** Bodies a freeze retained. A test tells the model, as freezing is not a journal event. */
    void note_frozen(const Key &key) { frozen_.insert(key); }
    u64 last_seq() const { return last_; }
    bool resync_pending() const { return resync_pending_; }
    bool has_tip() const { return has_tip_; }
    u64 tip_generation() const { return generation_; }
    const Hash32 &context() const { return context_; }
    u64 stale_count() const { return stale_; }
    u64 ghost_count() const { return ghost_; }
private:
    u64 max_set_size_;
    std::map<Key, Body> live_;
    std::set<Key> frozen_;
    std::size_t archived_not_live_{};
    u64 last_{}, stale_{}, ghost_{}, generation_{};
    bool resync_pending_{}, has_tip_{};
    Hash32 context_{};
};
} // namespace snowstorm_v2_oracle::journal
