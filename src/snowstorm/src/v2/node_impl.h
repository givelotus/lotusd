// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// The state of one Snowstorm node (contract v4.1). Member functions are defined by subsystem:
//   node.cpp          apply, configuration, peers, timers, stats (§§1, 10, 11.6, 12)
//   node_sets.cpp     bodies, admission, removal, effective preference, cut, freeze (§§5, 8.5)
//   node_idle.cpp     the idle rules and the return step ([D9], [D10]): one replaceable seam
//   node_recovery.cpp discovery, records, outcomes, waiting (§7)
//   node_responder.cpp inbound polls, budget, range refusal, cell generation (§§5.6, 6.4, 12)
//   node_poller.cpp   reply validation, votes and rescue (§§6.5-6.7)
//   node_round.cpp    round start and end, timing, scoring, freeze test (§§6.8, 6.9, 8)
//   node_journal.cpp  stale events, overflow, resync, tip reset (§11)
#pragma once
#include <snowstorm/v2/node.h>
#include <snowstorm/cell.h>
#include <snowstorm/peeler.h>
#include <snowstorm/schedule.h>
#include "../peeler_engine.h"
#include "../sketch_engine.h"
#include "reference_check.h"
#include <algorithm>
#include <map>
#include <set>
namespace snowstorm::v2 {
namespace rules { enum class ItemVote : std::uint8_t; }
namespace detail {
/** §12: exact byte attribution of one node-based container. */

struct ResourceCounter {
    std::uint64_t bytes{};
    std::uint64_t records{};
};
template <typename T> class TrackedAlloc {
public:
    using value_type = T;
    ResourceCounter *counter;
    explicit TrackedAlloc(ResourceCounter &c) noexcept : counter(&c) {}
    template <typename U> TrackedAlloc(const TrackedAlloc<U> &other) noexcept : counter(other.counter) {}
    T *allocate(std::size_t n) {
        auto *p = std::allocator<T>{}.allocate(n);
        counter->bytes += n * sizeof(T);
        counter->records += n;
        return p;
    }
    void deallocate(T *p, std::size_t n) noexcept {
        counter->bytes -= n * sizeof(T);
        counter->records -= n;
        std::allocator<T>{}.deallocate(p, n);
    }
    template <typename U> bool operator==(const TrackedAlloc<U> &other) const noexcept { return counter == other.counter; }
};
template <typename K, typename V> using TMap = std::map<K, V, std::less<K>, TrackedAlloc<std::pair<const K, V>>>;
template <typename K, typename V> using TMultimap = std::multimap<K, V, std::less<K>, TrackedAlloc<std::pair<const K, V>>>;
template <typename K> using TSet = std::set<K, std::less<K>, TrackedAlloc<K>>;

/** §§5.5, 7.3: a key the core holds with no body, a refused ID or a frozen absent member. A TxId
 * fixes its inputs, so it spends those of the first tracked body of its TxId, set when it is made. */
class KeyOnlyBody final : public TxBody {
public:
    KeyOnlyBody(TxKey key, std::span<const OutPointKey> inputs) : key_(key), inputs_(inputs.begin(), inputs.end()) {}
    TxId txid() const noexcept override { return key_.txid; }
    TxHash tx_hash() const noexcept override { return key_.tx_hash; }
    std::span<const OutPointKey> spent_inputs() const noexcept override { return inputs_; }
    /** A bare member takes its TxId's inputs once a body of that TxId is tracked. */
    void adopt(std::span<const OutPointKey> inputs) const { inputs_.assign(inputs.begin(), inputs.end()); }
    /** §3.1: a frozen absent member has none. */
    void drop() const { std::vector<OutPointKey>{}.swap(inputs_); }
private:
    TxKey key_;
    mutable std::vector<OutPointKey> inputs_;
};
/** §5.1: one tracked body. Ordered through its handle; only these fields ever change. A key-only
 * member has incarnation 0, which no admitted body has, until its body is admitted. */
struct BodyRec {
    mutable TxHandle tx;
    ShortId id{};
    mutable Incarnation incarnation{};
    mutable BodyClass cls{BodyClass::open};
    mutable bool live{true};
    mutable bool in_w{};
    mutable bool blocked_conflict{};
    mutable bool blocked_dependency{};
    /** §10: the admitting event's time: its TxAdmitted, the resync or the tip that tracked it. */
    mutable Time admitted{};
    mutable bool kept{};           // Working flag of the §8.5 computation.
    /** §8.5 [v5.41]: the simulator's held body. At most one of any two bodies that conflict directly holds
     * it. It moves only at a body's arrival and at a round end's replacement, never in a recomputation of `W`,
     * which reads it, and ends with the body, a freeze making it frozen, a cut's return step or tip reset. */
    mutable bool incumbent{};
    mutable std::uint32_t waiting_parents{}; // Working field of the §5.4 selection.
    // §8.5: working fields of the conflict rule. Clocks and marks live per outpoint, in marks_.
    static constexpr std::uint64_t NO_CLOCK{UINT64_MAX};
    mutable std::uint64_t conflict_clock{NO_CLOCK};  // Refreshed: its set's earliest shared outpoint clock.
    mutable Time conflict_clock_started{};           // Refreshed: the earliest time any of those clocks first started.
    mutable bool contested{};          // Refreshed: it spends a marked outpoint, or its set has no record.
    mutable bool no_record_counted{};  // §8.5: its set has been counted as contested with no record.
    mutable bool in_conflict_set{};    // Refreshed: a component of two or more unfrozen bodies.
    mutable bool set_has_retired{};    // Refreshed: stored-OUT members stop being candidates.
    mutable bool contributes{};        // Working flag: this body stands for its bucket.
    mutable bool selected{};           // Working flag: kept by §8.5's conflict step, before closure.
    mutable const BodyRec *set_parent{}; // Working field of the conflict component search.
    mutable bool named_evictable{};    // §8.7: returned as HeldEvictable and not since withdrawn.
    // §5.5: the epoch of the batch that froze it on this tip. A tip has far fewer than 2^32 epochs.
    mutable std::uint32_t frozen_in{};
    BodyRec(TxHandle handle, ShortId short_id, Incarnation inc) : tx(std::move(handle)), id(short_id), incarnation(inc) {}
    TxKey key() const noexcept { return {tx->txid(), tx->tx_hash()}; }
    bool key_only() const noexcept { return incarnation == 0; }
};
struct BodyLess {
    using is_transparent = void;
    static TxKey of(const BodyRec &b) noexcept { return b.key(); }
    static const TxKey &of(const TxKey &k) noexcept { return k; }
    template <typename A, typename B> bool operator()(const A &a, const B &b) const noexcept { return of(a) < of(b); }
};
enum class RunSide : std::uint8_t { none, out, in };
/** §8: one item lifetime. An item exists for an active ID, a Pending ID with a current
 * target, or an ID whose bodies FINAL-out retired. */
struct Item {
    std::uint64_t lifetime{};
    std::uint64_t count_in{};
    std::uint64_t count_out{};
    std::uint64_t run_score{};
    std::uint32_t run_length{};
    std::uint32_t active_bodies{};
    std::uint32_t retired_bodies{};
    std::uint32_t w_bodies{};
    Preference preference{Preference::out};
    Finality finality{Finality::none};
    RunSide run_side{RunSide::none};
    bool pending{};
    bool blocked{};
    bool in_conflict{};  // §8.2: an active body of this item is in a conflict set.
    const BodyRec *adopted{};  // §8.5: the body a majority's root showed for this bucket.
};
/** §7.2: one recovery record. The expected hash lives in its own small table. */
struct RecoveryRecord {
    static constexpr Time NO_DEADLINE{-1};
    FetchId token{};
    EpochNumber recovery_epoch{};
    PeerId first_donor{};
    PeerId in_flight{};
    Time deadline{NO_DEADLINE};
    std::uint32_t retries{};
    RecordState state{RecordState::in_flight};
    bool has_token{};
    bool waited{};  // Has entered final_in_waiting, so the deadline counts from that entry.
    bool refused{};  // §7.3: the ID is in N, in `refused` or refetching.
    std::vector<PeerId> donors;
};
/** §12: a token bucket in micro-units, so slow refill loses nothing to rounding. */
struct Bucket {
    unsigned __int128 micro{};
    Time updated{};
};
/** §11.6: one connection. */
struct PeerState {
    Bucket budget;
    std::optional<Time> estimate;
    Time rtt{};
    std::uint32_t fault_marks{};
    std::uint32_t refusal_marks{};
    std::uint32_t claims{};
    std::uint8_t version{};  // §11.6: what it is polled in, 0 when this node speaks none of its versions.
    bool pollable{};
    bool quota_reported{};
    bool over_mark_quota{};
    std::uint32_t budget_backoffs{};  // §7.3: this donor's entries in the (donor, ID) hold backoff.
    bool budget_backoff_full{};       // At its share, so every ID of this donor's backs off.
};
/** §8.5: one outpoint's clock and marks. They last until the tip. */
struct OutpointMark {
    std::uint64_t clock{BodyRec::NO_CLOCK};
    Time clock_started{};  // §8.5: when the clock first started. Set once, so a restart doesn't move it.
    bool bound{};
    bool denial{};
    bool restarted{};  // §8.5: a lift has used this outpoint's one clock restart for the tip.
};
/** One connection's rarely used timing. Apart from PeerState so that record stays within §12's 128 bytes. */
struct PeerTiming {
    PollId late_poll_id{};  // §6.9: the late record. Poll IDs start at 1, so 0 means empty.
    Time late_sent{};
    std::optional<Time> repair_started;  // §6.12: limits a poller to one repair per interval.
    std::optional<Time> repair_served;   // §6.12: limits a responder per connection.
};
/** §6.12: one running repair, in a slot outside K. It exists only after the trigger fires. */
struct RepairSession {
    PeerId peer{};
    PollId poll_id{};
    Nonce nonce{};
    Header header{};
    Time deadline{};
    std::vector<RepairRange> ranges;
};
/** §6.12: a repair-bound record for one (ID, hash), kept apart from the ID's rows of §7.1. */
struct RepairFetch {
    FetchId token{};
    ShortId id{};
    TxHash hash{};
    PeerId donor{};
    Time deadline{};
    bool awaiting_admission{};
};
/** §6.5: one captured record. Vote totals accumulate here as replies arrive. */
struct CaptureRecord {
    ShortId id{};
    std::uint64_t lifetime{};
    std::uint16_t yes{};
    std::uint16_t no{};
    bool advertised{};
    bool candidate{};
};
struct Slot {
    PeerId peer{};
    PollId poll_id{};
    Nonce nonce{};
    Time sent{};
    SlotState state{SlotState::unanswered};
    TerminalCause cause{TerminalCause::none};
    bool root_match{};
    bool observed{};
    bool same_ids{};  // §6.6: this reply showed equal IDs under a different root.
    Root root_vote{}; // §8.5: the reported root, read when the slot ends as voted.
    /** §8.3 [v5.44]: the reply decoded fully, excluded nothing and reported another root, as a peer
     * answering from its frozen batch does (§5.6, historical service excludes nothing). The set it
     * reported is not kept here: only the run's S is (`record_reported`). */
    bool reported_set{};
};
/** §6.7: an incomplete fallback reply: its cells and one invariant residual per index. */
struct RetainedReply {
    std::size_t slot{};
    PeerId peer{};
    std::vector<IndexedCell> residual;
    bool dirty{};
    IdRange range{};  // [v5.47] The IDs it is about.
};
/** §6.6 [v5.47]: what a version 4 reply has said so far. A slot has one from its first message to the one
 * that completes it. Each message is read when it comes, so nothing waits here to be put together. */
struct ReplyProgress {
    std::size_t slot{};
    Root root_vote{};
    std::map<ShortId, ShortId> ranges;  // The ranges read, first to last. No two meet.
    unsigned __int128 covered{};        // How many IDs they hold.
    bool sketched{}, candidates_sketched{};
    std::uint64_t agreeing{}, candidate_size{};
    bool candidates_known{true};  // Every candidate section was read whole.
    /** §8.3: the reported set is known whole and has no exclusions. Its difference from A_cap is kept only
     * for the root of the adoption run, which alone reads it. */
    bool reports{true};
    std::vector<ShortId> absent, extra;
    /** §6.8: each section's observation, added up over the messages. */
    struct Observed { bool same{true}, complete{true}; std::uint64_t cells{}, floor{}, difference{}; } set, own;
};
/** §12 [v5.47]: Encode over ranges of one ID list. What was encoded is kept, and moved by what changed in
 * the list. A range of few IDs isn't kept: a peer may name very many, and the ranges of one reply are
 * disjoint, so encoding them anew costs no more than one encoding of the list. `expire` drops the ranges
 * not read since it last ran. */
class RangeCells {
public:
    static constexpr std::size_t KEEP_FROM = 1024;
    /** One change of the list, for an owner that doesn't use `move_to`. */
    void apply(ShortId id, Sign sign) noexcept;
    /** Makes the ascending `ids` the list. Returns the items added or removed in kept encodings. A list that comes again
     * with the same nonzero `version` isn't read, so a small message about a large set costs little. */
    std::uint64_t move_to(std::span<const ShortId> ids, std::uint64_t version = 0);
    /** The first `length` cells of `ids`, the list's part in `range`. They are encoded from nothing only when
     * longer than any before for it. The length doubles then, to at most `most`, so a peer can't ask step
     * by step. `work` grows by the items encoded. Good until the next call. */
    std::span<const Cell> cells(std::span<const ShortId> ids, const IdRange &range, std::size_t length, std::size_t most, std::uint64_t &work);
    void expire();
    std::uint64_t bytes() const noexcept;

private:
    struct Kept { std::vector<Cell> cells; bool read{}; };
    std::vector<ShortId> ids_;
    std::vector<Cell> small_;
    std::uint64_t version_{};
    std::map<std::pair<ShortId, ShortId>, Kept> kept_;
};
/** The IDs of an ascending list that are in `range`. */
inline std::span<const ShortId> ids_in(std::span<const ShortId> ids, const IdRange &range) {
    const auto first = std::lower_bound(ids.begin(), ids.end(), range.first);
    return {first, std::upper_bound(first, ids.end(), range.last)};
}
struct Round {
    bool open{};
    std::size_t rescue_cursor{};  // §6.7: the slot after the last one retried.
    std::uint32_t population{};
    std::uint32_t k{};
    std::uint32_t threshold{};
    Time start{};
    Time deadline{};
    Time duration{};
    EpochNumber epoch{};
    Root prefix_root{};
    Root root{};
    std::uint64_t set_size{};
    std::uint32_t matches{};
    std::uint32_t prefix_mismatches{};
    std::vector<CaptureRecord> capture;
    std::vector<ShortId> advertised;  // A_cap, ascending.
    std::vector<ShortId> candidates;  // IDs(W) at capture, ascending.
    std::vector<Slot> slots;
    std::vector<RetainedReply> retained;
    std::vector<ReplyProgress> progress;  // [v5.47] Of the slots whose reply has begun and not ended.
    RoundSizingSummary sizing;
    RoundSizingSummary candidate_sizing;
};
/** §6.7 [v5.46]: what one section of a version 4 reply says of its sender's set: a reference the poller
 * holds, and the IDs known to be in it beyond or missing from it. */
struct SectionView {
    bool complete{};  // The whole set is known.
    std::uint64_t cells{};  // Received, for a sketch.
    std::uint64_t floor{};  // §6.8: the least the difference can be, for a sketch not decoded whole.
    std::span<const ShortId> reference;
    std::vector<ShortId> plus, minus;  // Ascending.
};
/** Reads a SectionView for IDs asked in ascending order, in one pass over its lists. */
class SectionWalk {
public:
    enum class Known { member, absent, unknown };
    explicit SectionWalk(const SectionView &view) : view_(view) {}
    Known at(ShortId id) {
        const bool plus = step(view_.plus, plus_, id), minus = step(view_.minus, minus_, id), held = step(view_.reference, held_, id);
        if (plus) return Known::member;
        if (minus) return Known::absent;
        return !view_.complete ? Known::unknown : held ? Known::member : Known::absent;
    }

private:
    static bool step(std::span<const ShortId> list, std::size_t &at, ShortId id) {
        while (at < list.size() && list[at] < id) ++at;
        return at < list.size() && list[at] == id;
    }
    const SectionView &view_;
    std::size_t plus_{}, minus_{}, held_{};
};
/** §6.4 step 6 [v5.46]: how a responder can give one of its sets to a poller. */
struct SectionPlan {
    std::span<const ShortId> ids;         // The set, ascending.
    bool known{};                         // The difference from the set the poll encoded:
    std::vector<ShortId> added, removed;  // ascending.
    std::uint64_t cells{};                // Otherwise, the cells expected to decode all of it. Not limited.
};
/** §6.4 step 6: what a responder has worked out when it builds its reply. */
struct BatchRecord;
struct PollAnswer {
    const Poll &poll;
    PeerState &state;
    const BatchRecord *history;  // Null for the active state.
    const Root &root;
    std::span<const ShortId> raw;         // The selected raw set, ascending.
    std::span<const ShortId> exclusions;  // Its members outside W, ascending.
    std::span<const SignedItem> decoded;  // The poll's cells minus raw.
    bool complete;                        // `decoded` is the whole difference.
    FallbackInput fallback;               // §6.8, for when it isn't.
    std::uint64_t room;                   // Cells charged for.
};
/** §5.6: one frozen batch. Bodies stay in the tracked table; this holds distinct IDs. */
struct BatchRecord {
    EpochNumber epoch{};
    Root overlay_root{};
    Root prefix_root{};
    std::uint64_t size{};
    /** §10: the time of the cut that selected the batch, and of its freeze. */
    Time cut{};
    Time frozen{};
    std::vector<ShortId> ids;
};
/** What the ended round leaves for the next duration and open time (§6.9). */
struct RoundMemory {
    bool has_previous{};      // A round was opened since the last tip.
    Time start{};
    Time duration{};
    Time end{};
    bool no_observation{};
    bool duration_valid{};    // Cleared at rollover and tip: use the normal duration.
    bool root_success{};
    std::uint32_t matches{};
    std::uint32_t unanswered{};
};
enum Resource : std::size_t {
    R_BODIES, R_BY_ID, R_SPENT, R_ITEMS, R_RECORDS, R_HASHES, R_TOKENS, R_DEADLINES,
    R_PROBATION, R_REJECTED, R_LOCAL_REJECTED, R_UNAVAILABLE, R_PREFIX_INDEX, R_PEERS, R_PEER_TIMING, R_MARKS, R_COUNT
};
} // namespace detail

class SnowstormNode::Impl {
    using BodyPtr = const detail::BodyRec *;
    using Record = detail::RecoveryRecord;
public:
    explicit Impl(Config config);
    Actions apply(const Event &event, Time now);
    ApiError last_error() const noexcept { return error_; }
    Stats stats() const;
    const Counters &counters() const noexcept { return counters_; }

private:
    // --- node.cpp.
    void handle(const TxAdmitted &event);
    void handle(const TxRemoved &event);
    void handle(const BodyOutcome &event);
    void handle(const PeerConnected &event);
    void handle(const PeerDisconnected &event);
    void handle(const WireMessage &event);
    void handle(const TimerFired &event);
    void handle(const EpochCutRequest &event);
    void handle(const TipChanged &event);
    void handle(const JournalOverflowed &event);
    void handle(const MempoolResync &event);
    void handle(const HoldSpaceAvailable &event);
    void schedule_timer();
    std::optional<Time> next_wakeup() const;
    std::uint32_t pollable_peers() const noexcept;
    /** §8.1 [v5.44]: the peers a round opened now polls, `polled_peers(D, K)`. */
    std::uint32_t polled() const noexcept;
    /** §8.1 [v5.44]: whether a round may open now, `rounds_may_open(polled(), min_polled)`. */
    bool gate_open() const noexcept;
    void misbehaved(PeerId peer, Misbehavior reason) { out_.emplace_back(PeerMisbehaved{peer, reason}); }
    void anomaly(Anomaly kind, ShortId item, std::optional<TxKey> key = std::nullopt) { out_.emplace_back(ProtocolAnomaly{kind, item, key}); }
    bool idle_cut_ready() const noexcept;
    Time idle_cut_interval() const noexcept;
    bool cut_rate_allows() const noexcept;
    void open_set_changed();
    void perform_automatic_cut();
    void clear_cut_window() noexcept;
    void note_automatic_cut();
    void end_cut_pacing() noexcept;

    // --- node_sets.cpp.
    static bool valid_entry(const AdmittedEntry &entry) noexcept;
    ApiError admit(const AdmittedEntry &entry);
    BodyPtr insert_body(const AdmittedEntry &entry, ShortId id, bool arrives = true);
    void arrive_in_order(std::vector<BodyPtr> bodies);
    bool contests_role(BodyPtr body) const;
    void gain_outpoints(BodyPtr body);
    /** §8.5 [v5.41]: while a disclosure frame runs, the keys of the bodies it activates, which arrive
     * together at its end in admission order. */
    std::vector<TxKey> *frame_arrivals_{};
    /** §7.1 row 2 [v5.41]: the open bodies a frame selects, by ID, to be made active at its end. */
    std::vector<std::pair<ShortId, std::vector<TxKey>>> *frame_activations_{};
    void finish_activation(ShortId id, const std::vector<BodyPtr> &opened, bool alone);
    void erase_body(BodyPtr body);
    void make_active(BodyPtr body, Preference fresh_preference);
    void report_double_final(BodyPtr body, bool reached);
    void remove_tracked(BodyPtr body);
    detail::Item &fresh_item(ShortId id, Preference preference);
    bool conflicts_frozen(const TxId &txid, std::span<const OutPointKey> inputs, BodyPtr self) const;
    template <typename F> bool txid_rival(BodyPtr body, F &&rival) const;
    void adopt_inputs(BodyPtr body);
    void drop_adopted_inputs(BodyPtr body);
    std::uint64_t lent_inputs(const TxId &txid, std::size_t count, BodyPtr self) const;
    bool conflicts_active(BodyPtr body) const;
    bool conflicts_tracked(BodyPtr body) const;
    bool has_tracked_parent(BodyPtr body) const;
    bool touches_active(BodyPtr body) const;
    bool has_active_child(BodyPtr body) const;
    bool has_body_class(ShortId id, BodyClass cls) const;
    bool in_ref(ShortId id) const;
    bool in_id_a(ShortId id) const;
    void sync_ref(ShortId id, bool before);
    void ref_delta(ShortId id, Sign sign);
    const std::vector<ShortId> &current_reference();
    void ensure_reference_cells(std::size_t length);
    void invalidate_reference() noexcept;
    template <typename F> void with_ref(ShortId id, F &&mutate) {
        const bool before = in_ref(id);
        mutate();
        sync_ref(id, before);
    }
    static BodyPtr conflict_root(BodyPtr body);
    void refresh_conflict_sets();
    void refresh_sets_in(const std::vector<BodyPtr> *region);
    void advance_conflict_clocks(Time logical_end, std::vector<TxKey> &seeds);
    void clear_conflict_marks();
    void lift_marks_on_final_in(std::vector<TxKey> &seeds);
    void lift_denial_marks(BodyPtr admitted);
    bool outpoint_marked(const OutPointKey &outpoint) const;
    bool spent_by_final_in(const OutPointKey &outpoint) const;
    detail::OutpointMark *mark_record(const OutPointKey &outpoint);
    void apply_hold_limit_marks(std::span<const OutPointKey> outpoints);
    bool valid_conflict_outpoints(const BodyOutcome &event) const;
    static bool valid_body_txid(const BodyOutcome &event);
    void update_bucket_adoption(std::vector<TxKey> &seeds);
    bool body_eligible(BodyPtr body) const;
    void choose_bucket_contributors();
    bool choose_bucket_contributor(const detail::BodyRec &body) const;
    void recompute_candidate(bool already_changed = false);
    void keep_candidates(std::vector<BodyPtr> &stored_in);
    void close_dependencies(std::vector<BodyPtr> work);
    std::vector<BodyPtr> event_region(std::vector<BodyPtr> seeds) const;
    std::vector<BodyPtr> region_neighbours(BodyPtr body) const;
    void note_pending(BodyPtr body);
    std::vector<BodyPtr> take_pending();
    std::vector<BodyPtr> live_bodies(const std::vector<TxKey> &keys) const;
    void refresh_sets_around(std::vector<TxKey> seeds);
    bool walk_check() const;
    /** Everything a walk or a refresh can write, so a reference check can start from it and put it back. */
    struct WalkSnapshot;
    std::shared_ptr<const WalkSnapshot> snapshot_walk() const;
    void restore_walk(const WalkSnapshot &snapshot);
    std::vector<std::uint64_t> full_walk_state(const WalkSnapshot &start, bool already_changed = false);
    std::vector<std::uint64_t> full_refresh_state(const WalkSnapshot &start);
    void check_fixed_point();
    bool checking_walk_{};  // A reference check's own walk is running, which checks nothing itself.
    std::vector<OutPointKey> due_by_scan(Time logical_end, std::uint64_t bound);
    std::vector<BodyPtr> spenders_of(std::span<const OutPointKey> outpoints) const;
    void recompute_around(std::vector<BodyPtr> seeds, bool stale, bool already_changed = false);
    std::vector<std::uint64_t> walk_state() const;
    std::pair<bool, __int128> conflict_rank(BodyPtr body) const;
    bool ranks_before(BodyPtr a, BodyPtr b) const;
    bool held_off(BodyPtr body) const;
    std::vector<BodyPtr> direct_rivals(BodyPtr body) const;
    bool holds_in(BodyPtr body) const;
    bool final_in_of(BodyPtr body) const;
    void displace(BodyPtr body, const std::vector<BodyPtr> &held);
    void arrive(BodyPtr body);
    bool takes_role(BodyPtr body, std::vector<BodyPtr> &held) const;
    bool takes_before(BodyPtr a, BodyPtr b) const;
    std::vector<BodyPtr> replace_incumbents(std::vector<BodyPtr> candidates);
    bool holds_contested_role(ShortId id) const;
    void set_in_w(BodyPtr body, bool value, bool &changed);
    void candidate_changed();
    void clear_root_run();
    void clear_sketch();
    const Root &working_root() const;
    void ensure_working_view() const;
    void collect_advertised(std::vector<ShortId> &out) const;
    void collect_candidates(std::vector<ShortId> &out) const;
    void collect_exclusions(std::vector<ShortId> &out) const;
    void collect_reference(std::vector<ShortId> &out, const IdRange &range = {}) const;
    void perform_cut();
    void select_open_bodies(std::uint64_t &selected, std::uint64_t &deferred);
    void freeze();

    // --- node_idle.cpp: every idle rule that simulation may change ([D9], [D10]).
    bool is_idle() const noexcept { return w_bodies_ == 0; }
    void idle_disclosure();
    void return_step();
    void withdraw_evictable(BodyPtr body);
    void withdraw_discarded_names();

    // --- node_recovery.cpp.
    bool violates_closure(BodyPtr body) const;
    bool spends_alone(BodyPtr body) const;
    bool can_update_alone(BodyPtr body) const;
    void update_alone(BodyPtr body);
    void update_alone_flags(BodyPtr body);
    void discover(ShortId id, PeerId donor);
    /** Every ID a frame disclosed, with one refresh and one recompute for the frame. */
    void discover_all(std::vector<ShortId> ids, PeerId donor);
    void discover_positives(std::span<const SignedItem> items, PeerId donor);
    bool over_quota(PeerId donor) const;
    bool usable_donor(ShortId id, PeerId peer) const;
    void register_donor(ShortId id, Record &record, PeerId donor);
    void create_record(ShortId id, PeerId donor, bool targeted);
    void start_fetch(ShortId id, Record &record, PeerId donor);
    void end_record(ShortId id, bool end_item);
    void abandon_record(ShortId id);
    void lost_fetch(ShortId id, Record &record, PeerId failed);
    void enter_final_wait(ShortId id, Record &record);
    bool live_record(ShortId id, const Record &record) const;
    void make_refused(ShortId id, Record &record, const TxKey &key);
    void return_to_refused(Record &record);
    BodyPtr refused_member(ShortId id) const;
    void drop_refused_member(ShortId id, bool &changed);
    void outcome_refused(ShortId id, Record &record, PeerId donor, const TxKey &key);
    void outcome_hold_limit(ShortId id, Record &record, const TxKey &key, std::span<const OutPointKey> outpoints);
    void outcome_hold_budget(ShortId id, Record &record, const TxKey &key, PeerId donor, HoldScope scope);
    void enter_hold_backoff(ShortId id);
    void enter_budget_backoff(PeerId donor, ShortId id);
    bool backed_off(PeerId donor, ShortId id) const;
    std::uint64_t backoff_entries() const noexcept { return hold_backoff_.size() + budget_backoff_.size(); }
    void clear_budget_backoff();
    void outcome_frozen_conflict(ShortId id);
    bool add_mark(detail::TSet<ShortId> &table, ShortId id, PeerId donor, bool fault);
    void charge_mark(PeerId donor, bool fault);
    void set_deadline(ShortId id, Record &record, Time at);
    void clear_deadline(ShortId id, Record &record);
    void expire_records();
    void retry_waiting_records();
    void end_refused_records(bool keep_in_w);
    bool final_in_pending() const;
    void forget_donor(PeerId peer);
    void make_records_dormant();

    // --- node_responder.cpp.
    void handle_poll(PeerId peer, detail::PeerState &state, ByteSpan bytes);
    bool select_state(const Header &header, const detail::BatchRecord *&history) const;
    /** End of the one staged extension, or 0 when none is staged. */
    std::uint64_t staged_end() const noexcept {
        const auto range = sketch_.extension_range();
        return range ? range->end : 0;
    }
    void send_abstain(PeerId peer, const Header &header, AbstainReason reason);
    void send_message(PeerId peer, const Message &message);
    void scale_budgets() noexcept;
    void refill(detail::PeerState &state);
    /** The balance as of the last event, without changing the bucket. */
    unsigned __int128 topped_up(const detail::Bucket &bucket, std::uint64_t rate, std::uint64_t burst) const noexcept;
    bool run_extension(detail::PeerState &state);
    bool can_pay(const detail::PeerState &state, std::uint64_t units) const noexcept;
    void charge(detail::PeerState &state, std::uint64_t units) noexcept;
    void refund(detail::PeerState &state, std::uint64_t units) noexcept;
    bool prepare_prefix(detail::PeerState &state, std::uint64_t end);
    bool encode_probe(detail::PeerState &state, std::span<const SymbolIndex> indices, std::vector<Cell> &out);
    bool reserve_sketch(std::uint64_t cells);
    std::span<const Cell> candidate_cells(std::span<const ShortId> ids, const IdRange &range, std::size_t length, std::uint64_t *work, std::uint64_t version = 0);
    bool answer_differences(PeerId peer, const detail::PollAnswer &answer, std::span<const IndexedCell> residual, const detail::SectionPlan &candidates);
    detail::SectionPlan candidate_plan(const Poll &poll, detail::PeerState &state, std::span<const ShortId> candidates);
    std::uint64_t cells_wanted(const SizingPolicy &policy, const FallbackInput &input, std::span<const IndexedCell> residual) const;
    std::uint64_t fallback_length(const detail::PollAnswer &answer) const;
    bool encode_raw(const detail::PollAnswer &answer, std::uint64_t length, std::vector<Cell> &out);
    bool encode_own_prefix(std::uint64_t cells, std::vector<Cell> &out);
    static void encode_ids(std::span<const ShortId> ids, std::span<const SymbolIndex> indices, std::span<Cell> out) noexcept;

    // --- node_poller.cpp.
    void handle_reply(PeerId peer, detail::PeerState &state, const Correlation &correlation, ByteSpan bytes);
    void resolve_terminal(detail::Slot &slot, TerminalCause cause);
    void note_late_record(const detail::Slot &slot);
    // --- node_repair.cpp: §6.12.
    void start_repair();
    void send_repair_request(detail::RepairSession &session);
    void handle_repair_request(PeerId peer, detail::PeerState &state, ByteSpan bytes);
    void handle_repair_reply(PeerId peer, ByteSpan bytes);
    bool abort_repair_on_abstain(PeerId peer, PollId poll_id);
    void end_repair(std::size_t index);
    void clear_repairs();
    void expire_repairs();
    void forget_repair_peer(PeerId peer);
    bool repair_outcome(const BodyOutcome &event);
    bool repair_admission(const AdmittedEntry &entry, ShortId id);
    void repair_summary(const Nonce &nonce, std::span<const BodyPtr> bodies, RepairRange range, RepairRangeReply &out, bool list_hashes) const;
    void collect_candidate_bodies(const detail::BatchRecord *history, std::vector<BodyPtr> &out) const;
    void handle_match(detail::Slot &slot, const ReplyMatch &reply);
    void handle_set_reply(std::size_t slot_index, const SetReply &reply);
    void finish_set_reply(detail::Slot &slot, const detail::ReplyProgress &progress);
    bool read_section(const SetSection &section, const Nonce &nonce, std::span<const ShortId> polled, std::span<const ShortId> reference,
                      std::span<const Cell> mine, detail::Slot &slot, detail::SectionView &view, std::vector<IndexedCell> &residual, bool commit);
    // --- node_v3.cpp: wire version 3's replies.
    void handle_diff(detail::Slot &slot, const ReplyDiff &reply);
    void handle_fallback(std::size_t slot_index, const Reply &reply);
    void vote_all(detail::Slot &slot, std::span<const ShortId> asserted_candidates);
    bool answer_v3(PeerId peer, const detail::PollAnswer &answer);
    void vote(detail::CaptureRecord &record, detail::Slot &slot, rules::ItemVote vote);
    PeelResult run_peeler(std::span<const ShortId> reference, std::span<const IndexedCell> residual, std::uint64_t claim_limit);
    void commit_decodes(const PeelResult &result, PeerId peer, bool inbound);
    void run_rescue();
    void drop_retained(std::size_t slot);

    // --- node_round.cpp.
    Time earliest_round_open() const;
    bool can_open_round() const noexcept;
    void open_round();
    void add_candidates(Poll &poll);
    void end_round(Time logical_end);
    void score_items(std::vector<TxKey> &seeds);
    void apply_final_out(ShortId id);
    void evaluate_freeze();
    void tally_adoption();
    void record_reported(detail::Slot &slot, const std::vector<ShortId> &absent, const std::vector<ShortId> &extra);
    bool adoption_members(const std::vector<ShortId> &absent, const std::vector<ShortId> &extra, std::vector<BodyPtr> &members);
    bool adoptable(std::vector<BodyPtr> &members, const Root &root);
    void retry_adoption();
    void send_adoption_proofs();
    bool handle_adoption_proof(PeerId peer, const Correlation &correlation, ByteSpan bytes);
    bool adopt_batch();
    void release_round();

    // --- node_journal.cpp.
    bool journal_stale(JournalSeq seq);
    void reset_for_tip(const TipChanged &event, bool track);
    /** §11.3 [2026-12-13]: the member keys of up to `kept` frozen batches after the first `consumed`, in
     * order, stopping before any whose bodies are not all tracked. */
    std::vector<std::vector<TxKey>> kept_batches(std::uint32_t consumed, std::uint32_t kept) const;
    /** §11.3 [2026-12-13]: refreezes kept batches on the new tip, from its empty prefix, stopping at the
     * first with a member not live here or two members of one short ID. */
    void carry_batches(const std::vector<std::vector<TxKey>> &kept);
    /** §5.5: records the batch frozen at `epoch_` on `prefix_root_`, for a freeze by votes and a batch kept
     * across a block alike: its IDs, each once, and its count of members. */
    void record_batch(std::vector<ShortId> ids, std::uint64_t size, const Root &overlay_root, Time cut);

    // Configuration, fixed at construction. config_ comes first: it validates.
    Config config_;
    Limits limits_{};
    std::shared_ptr<const RunTable> table_;
    std::shared_ptr<const CommitmentFunction> commitment_;
    std::shared_ptr<const SizingModel> sizing_model_;
    std::shared_ptr<SizingPolicy> sizing_policy_;
    /** §6.8 [v5.46]: the built-in policy for the candidates a poll and its replies encode. */
    std::shared_ptr<SizingPolicy> candidate_policy_;
    std::uint64_t peer_rate_{}, peer_burst_{}, peer_start_{}, poll_base_{}, node_rate_{}, node_burst_{};

    // One-call state.
    Actions out_;
    Time now_{};
    /** §10: the cut that started the working epoch, none before this tip's first cut, and the
     * rounds opened since. */
    std::optional<Time> epoch_started_;
    std::uint64_t epoch_rounds_{};
    ApiError error_{ApiError::ok};
    CallObservation last_call_;
    std::uint64_t call_sequence_{};

    // Generators, preserved across tips.
    std::uint64_t rng_state_{};
    FetchId next_token_{1};
    PollId next_poll_id_{1};
    std::uint64_t next_lifetime_{1};

    // Tip state (§5.1).
    bool has_tip_{};
    /** §8.1: on for this tip, decided at its TipChanged. Off from construction. */
    bool on_{};
    TipContext tip_{};
    ShortIdKey key_{};
    TipGeneration generation_{};
    EpochNumber epoch_{1};
    JournalSeq last_seq_{};
    bool resync_pending_{};
    bool cut_due_{};
    bool due_from_open_set_{};       // §5.4: U changed since the last performed cut.
    bool round_window_cut_{};        // §5.4: an automatic idle cut ran since the last round end.
    bool round_window_cut_empty_{};  // That cut selected nothing.
    std::uint64_t last_cut_selected_{};
    std::optional<Root> repeated_cut_root_;  // §5.4: W's root after the previous automatic idle cut.
    Time repeated_cut_start_{};              // §5.4: when the first cut of that run of repeats was.
    bool pace_next_round_{};                 // §5.4: that cut repeated it, after the hold.
    std::optional<Time> last_cut_;
    bool suspended_{};
    bool defer_recompute_{};
    bool recompute_requested_{};
    /** A change a walk hasn't seen could move W or the conflict sets anywhere, so the next walk is a full one. */
    bool walk_stale_{true};
    /** Bodies whose regions a change touched with no walk since, so the next walk takes their regions in.
     * Held by key: a body erased since resolves to nothing, and its own change left its neighbours here. */
    std::set<TxKey> pending_seeds_;
    /** §8.5 [v5.41]: the direct rivals of erased bodies, for the next round end's replacement. An erased
     * incumbent, or a FINAL-in body that held a rival off, can leave a rival free to take the role. */
    std::vector<TxKey> role_orphans_;
    /** §8.5: sets whose clock reaches the bound at a round, by a body of the set, as refreshes left them.
     * A round end reads these instead of every mark. A set changes only through a walk, which refreshes it. */
    std::set<std::pair<std::uint64_t, TxKey>> due_sets_;
    /** §8.5: bodies a refresh found active, contested and FINAL-in, whose marks the next round end lifts. */
    std::set<TxKey> lift_candidates_;
    /** Inside a deferred stretch, a walk that has to be full, as against regions already in pending_seeds_. */
    bool deferred_full_{};
    /** Inside discover_all: the conflict sets are current and an idle discover needn't walk them. */
    bool discovering_{}, conflict_sets_fresh_{};
    CommitmentViewRef prefix_view_;
    mutable CommitmentViewRef working_view_;
    Root prefix_root_{};
    mutable Root working_root_{};
    mutable bool working_dirty_{};
    std::uint32_t root_run_length_{};
    std::uint64_t root_run_score_{};
    /** §8.3 [v5.44]: the run of rounds in which `a` replies that voted reported one root R other than
     * this node's, at one tip, epoch, cut and number polled, and the proof that R is a batch its peers
     * froze: once the run qualifies, one poll at prefix R to each peer that reported R that round. A
     * peer that froze R answers it; one that didn't abstains. Cleared with the run. */
    struct AdoptionProof {
        PeerId peer{};
        PollId poll_id{};
        Nonce nonce{};
        /** The poll's set: the node's A_cap without S. Its size and basis check (an XOR over IDs). */
        std::uint64_t set_size{};
        std::uint64_t set_check{};
        bool answered{};
    };
    struct AdoptionRun {
        Root root{};
        TipGeneration generation{};
        EpochNumber epoch{};
        std::uint32_t k{};
        std::uint32_t threshold{};
        std::uint32_t length{};
        std::uint64_t score{};
        std::vector<TxKey> members;  // S, ascending: kept in the round that can qualify the run, before its proof polls.
        std::vector<AdoptionProof> proofs;
        std::uint32_t confirmed{};
    } adoption_run_;
    /** §8.6 [v5.44]: the number polled that the root and item runs were scored at. A round that
     * polls another number clears them: a run's scores and thresholds are one row's. */
    std::uint32_t runs_k_{};
    std::uint64_t open_bodies_{}, active_bodies_{}, retired_bodies_{}, frozen_bodies_{}, w_bodies_{}, indexed_inputs_{};
    std::uint64_t candidate_ids_{};
    /** §§3.1, 8.5: key-only members with no inputs, as no body of their TxId was tracked. Each
     * conflicts with every other key of its TxId directly, so only then is a TxId searched. */
    std::uint64_t bare_members_{};

    std::array<detail::ResourceCounter, detail::R_COUNT> resources_{};
    std::set<detail::BodyRec, detail::BodyLess, detail::TrackedAlloc<detail::BodyRec>> bodies_;
    detail::TMultimap<ShortId, BodyPtr> by_id_;
    detail::TMultimap<OutPointKey, BodyPtr> spent_;
    detail::TMap<ShortId, detail::Item> items_;
    detail::TMap<ShortId, Record> records_;
    detail::TMap<ShortId, TxHash> hashes_;
    detail::TMap<FetchId, ShortId> tokens_;
    detail::TSet<std::pair<Time, ShortId>> deadlines_;
    detail::TSet<ShortId> probation_, rejected_, local_rejected_;
    detail::TSet<ShortId> hold_backoff_;  // §7.3: per ID: hold_limit, and hold_budget in node scope. Stored within the locally rejected limit.
    detail::TSet<std::pair<PeerId, ShortId>> budget_backoff_;  // §7.3: hold_budget in donor scope, per (donor, ID). The same.
    std::uint64_t rounds_ended_{};        // §8.5: the contested clock's unit.
    std::vector<HeldEvictable> evictable_;  // §8.7: staged at step 2, returned at step 3.
    detail::TMap<OutPointKey, detail::OutpointMark> marks_;  // §8.5, within max_indexed_inputs.
    std::uint64_t marked_outpoints_{};   // Records with a bit set, so an unmarked node pays nothing.
    std::optional<Time> last_rescue_;    // §6.7.
    detail::TSet<std::pair<PeerId, ShortId>> unavailable_;
    detail::TMap<Root, EpochNumber> prefix_index_;
    detail::TMap<PeerId, detail::PeerState> peers_;
    detail::TMap<PeerId, detail::PeerTiming> peer_timing_;
    std::vector<detail::RepairSession> repairs_;
    std::vector<detail::RepairFetch> repair_fetches_;
    std::vector<TxHash> repair_failed_;  // §6.12: ascending, within the failure-mark limit.
    std::vector<detail::BatchRecord> batches_;
    mutable std::vector<TxKey> view_members_;
    detail::Bucket node_budget_;

    detail::Round round_;
    detail::RoundMemory memory_;
    std::optional<PollShape> next_shape_;
    std::optional<PollShape> next_candidate_shape_;
    // §6.7: Ref's IDs and Encode(Ref) over a dense prefix, kept by ref_delta, so that replies of one
    // round don't each encode the whole reference. Peer-chosen IDs reach these only through Ref.
    std::vector<ShortId> reference_ids_;
    bool reference_ids_valid_{};
    std::vector<ShortId> reference_part_;  // The last range of it that was read.
    std::uint64_t rounds_opened_{};      // The version of a round's candidates.
    std::vector<Cell> reference_cells_;
    /** §12 [v5.47]: encodings kept by range: of W as captured or served, of the advertised IDs as served,
     * and of Ref for the messages of a reply that comes in several. */
    detail::RangeCells candidate_ranges_, advertised_ranges_, reference_ranges_;
    std::uint64_t prefix_cells_{};  // §6.8: once nonzero, this epoch never returns to probing.
    std::optional<Time> scheduled_at_;

    // Engines and reusable workspace, all counted in stats().
    snowstorm::detail::SketchEngine sketch_;
    /** The engine publishes exactly [0,cached_cells_): only prefixes are ever cached. */
    std::uint64_t cached_cells_{};
    /** §12: the one probe index above max_cells, cached once a poll has paid for it. */
    bool sparse_probe_cached_{};
    PeelerCapacity peeler_limits_;
    PeelerCapacity peeler_start_;
    snowstorm::detail::PeelerEngine peeler_;
    std::vector<SignedItem> peel_items_;
    std::vector<DecodeAudit> peel_audits_;
    std::vector<ResidualCell> sizing_cells_;
    std::vector<ResidualTerm> sizing_terms_;
    std::uint64_t peel_count_{};
    std::uint64_t peel_limit_{};
    bool peel_limit_hit_{};

    Counters counters_;
};
static_assert(sizeof(detail::BodyRec) + 32 <= 128 && sizeof(detail::Item) + 48 <= 128 &&
              sizeof(detail::RecoveryRecord) + 48 <= 128 && sizeof(detail::BatchRecord) <= 128 &&
              sizeof(detail::CaptureRecord) <= 128 && sizeof(detail::Slot) <= 128);
} // namespace snowstorm::v2
