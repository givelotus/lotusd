// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// New groups T25 (transitions, §11) and T36 (reorg and journal order). The expected live set comes
// from the independent journal model, which the harness also consults at every call.
#include "../oracle/journal_model.h"
#include "fixture_v2.h"
#include "recovery_support.h"

namespace {
using snowstorm::Bytes;
using snowstorm::FetchId;
using snowstorm::PeerId;
using snowstorm::PollId;
using snowstorm::RemovalReason;
using snowstorm::Root;
using snowstorm::ShortId;
using snowstorm::ShortIdKey;
using snowstorm::Time;
using snowstorm::TipContext;
using snowstorm::TxHash;
using namespace snowstorm::v2;
using namespace snowstorm::v2::test;
using namespace snowstorm::v2::test::recovery;
namespace journal = snowstorm_v2_oracle::journal;
namespace wire = snowstorm_v2_oracle::wire;

IdSet with(const Rig &r, std::initializer_list<TxHandle> bodies) {
    IdSet out;
    for (const auto &body : bodies) out.insert(r.id(body));
    return out;
}
bool has_class(const Stats &stats, const TxHandle &body, BodyClass cls) {
    const auto *found = find_body(stats, key_of(body));
    return found && found->body_class == cls;
}
TipContext other_context() {
    TipContext context{};
    context.fill(0x5c);
    return context;
}
MempoolResync resync_of(Rig &r, std::vector<AdmittedEntry> entries, std::optional<JournalSeq> seq = {}, std::optional<TipContext> context = {}) {
    MempoolResync event;
    event.context = context.value_or(r.st().tip_context);
    event.seq = seq.value_or(r.host.next_seq(r.node));
    event.entries = std::move(entries);
    return event;
}
AdmittedEntry entry_of(const Rig &r, const TxHandle &body) { return {body, *r.host.incarnation_of(r.node, key_of(body))}; }

/** §§1.5,11: the journal fixture feeding one node directly, with the live-set model alongside. */
class JournalRig {
public:
    explicit JournalRig(std::size_t capacity, std::uint64_t max_set_size = 64, std::uint64_t seed = 1)
        : journal_(capacity, default_tip(0).context), model_(max_set_size), node_(default_config(max_set_size, seed)) {
        keys_[default_tip(0).context] = default_tip(0).key;
        tip(0);
        deliver();
        tips = 0;
    }
    void admit(const TxHandle &body) {
        handles_[to_key(body)] = body;
        journal_.admit(to_body(body));
    }
    void remove(const TxHandle &body) { journal_.remove(to_key(body)); }
    void begin() { journal_.begin_section(); }
    /** Ends a section that changed the tip: one settlement mark, whatever the section did. */
    void end_tip(std::uint64_t height, bool disconnected = false) {
        const auto spec = default_tip(height);
        keys_[spec.context] = spec.key;
        journal_.end_section(true, spec.context, disconnected);
    }
    void end_no_tip() { journal_.end_section(false, {}, false); }
    void tip(std::uint64_t height) {
        begin();
        end_tip(height);
    }
    void capture() { journal_.capture(); }
    void clear_outside_tip() { journal_.clear_outside_tip(); }
    /** The owner reads the journal: delivers what the fixture releases, and audits each event. */
    void deliver() {
        for (const auto &event : journal_.drain()) apply(event);
    }
    Stats st() const { return node_.stats(); }
    ApiError last_error() const { return node_.last_error(); }
    SnowstormNode &node() { return node_; }
    const journal::HostJournal &fixture() const { return journal_; }
    unsigned tips{}, admissions{}, removals{}, overflows{}, resyncs{};
    /** Kinds in delivery order: 'T', 'A', 'R', 'O', 'S'. */
    std::string order;
    std::optional<TipChanged> last_tip;

private:
    static snowstorm_v2_oracle::Key to_key(const TxHandle &body) { return {body->txid(), body->tx_hash()}; }
    static snowstorm_v2_oracle::Body to_body(const TxHandle &body) {
        snowstorm_v2_oracle::Body out;
        out.key = to_key(body);
        for (const auto &input : body->spent_inputs()) out.inputs.push_back({input.txid, input.index});
        return out;
    }
    AdmittedEntry entry(const snowstorm_v2_oracle::Body &body) const { return {handles_.at(body.key), body.incarnation}; }
    void apply(const journal::Event &event) {
        (void)model_.apply(event);
        ++now_;
        std::visit(
            [&](const auto &e) {
                using T = std::decay_t<decltype(e)>;
                if constexpr (std::is_same_v<T, journal::Admitted>) {
                    ++admissions;
                    order += 'A';
                    (void)node_.apply(Event{TxAdmitted{entry(e.body), e.seq}}, now_);
                } else if constexpr (std::is_same_v<T, journal::Removed>) {
                    ++removals;
                    order += 'R';
                    (void)node_.apply(Event{TxRemoved{{e.key.txid, e.key.hash}, e.incarnation, RemovalReason::other, e.seq}}, now_);
                } else if constexpr (std::is_same_v<T, journal::TipSettled>) {
                    ++tips;
                    order += 'T';
                    TipChanged tip_event;
                    tip_event.context = e.context;
                    tip_event.key = keys_.at(e.context);
                    tip_event.seq = e.seq;
                    tip_event.kind = e.disconnected ? TipChangeKind::disconnected : TipChangeKind::connected;
                    for (const auto &body : e.surviving) tip_event.surviving.push_back(entry(body));
                    last_tip = tip_event;
                    (void)node_.apply(Event{tip_event}, now_);
                } else if constexpr (std::is_same_v<T, journal::Overflowed>) {
                    ++overflows;
                    order += 'O';
                    (void)node_.apply(Event{JournalOverflowed{e.context}}, now_);
                } else {
                    ++resyncs;
                    order += 'S';
                    MempoolResync resync;
                    resync.context = e.context;
                    resync.seq = e.seq;
                    for (const auto &body : e.entries) resync.entries.push_back(entry(body));
                    (void)node_.apply(Event{resync}, now_);
                }
            },
            event);
        // After each event the core's live set is the model's.
        std::map<snowstorm_v2_oracle::Key, std::uint64_t> expected, actual;
        for (const auto &[key, body] : model_.live()) expected[key] = body.incarnation;
        const auto stats = node_.stats();
        for (const auto &body : stats.bodies) {
            if (body.live) actual[{body.key.txid, body.key.tx_hash}] = body.incarnation;
        }
        BOOST_CHECK(expected == actual);
        BOOST_CHECK_EQUAL(stats.resync_pending, model_.resync_pending());
    }
    journal::HostJournal journal_;
    journal::LiveSet model_;
    SnowstormNode node_;
    std::map<snowstorm_v2_oracle::Key, TxHandle> handles_;
    std::map<TipContext, ShortIdKey> keys_;
    Time now_{};
};
std::set<TxKey> live_keys(const Stats &stats) {
    std::set<TxKey> out;
    for (const auto &body : stats.bodies) {
        if (body.live) out.insert(body.key);
    }
    return out;
}
std::set<TxKey> keys_of(std::initializer_list<TxHandle> bodies) {
    std::set<TxKey> out;
    for (const auto &body : bodies) out.insert(key_of(body));
    return out;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_v2_acceptance)

// --- T25. ----------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T25_overflow_withholds_freeze_until_resync) {
    // Mutation: freezing while resync is pending can seal a stale membership; clearing the run at the
    // overflow costs confidence that a repair with no change to W does not justify.
    Rig r(0x7432350001ULL);
    r.host.overflow_journal(r.node);
    BOOST_REQUIRE(r.st().resync_pending);
    for (unsigned round = 0; round < 32; ++round) r.round_matching(); // Rounds continue.
    BOOST_CHECK(r.host.ledger(r.node).frozen.empty());
    const auto run = r.st().root_run_length;
    BOOST_CHECK_GE(run, 24U);
    r.host.resync(r.node);
    BOOST_CHECK(!r.st().resync_pending);
    BOOST_CHECK_EQUAL(r.st().root_run_length, run);
    r.round_matching();
    BOOST_CHECK_EQUAL(r.host.ledger(r.node).frozen.size(), 1U);
}

BOOST_AUTO_TEST_CASE(T25_overflow_withholds_cut_which_stays_due) {
    // Mutation: dropping a declined cut strands the bodies in U until another change.
    Rig r(0x7432350002ULL, MIN_PEERS, 64, {}, /*idle=*/true);
    r.ensure_open();
    r.host.overflow_journal(r.node);
    const auto y = make_body(0x9001);
    r.host.admit(r.node, y);
    const auto declined_before = r.st().counters.cuts_declined;
    r.host.cut_request(r.node);
    const auto reports = r.host.ledger(r.node).cuts;
    BOOST_REQUIRE(!reports.empty());
    BOOST_CHECK(!reports.back().performed);
    BOOST_CHECK_GT(r.st().counters.cuts_declined, declined_before);
    BOOST_CHECK(has_class(r.st(), y, BodyClass::open));
    r.host.run_for(100000);
    BOOST_CHECK(has_class(r.st(), y, BodyClass::open));
    r.host.resync(r.node);
    BOOST_CHECK(!actions_of<ScheduleTimer>(r.host.last_actions(r.node)).empty()); // The cut is due.
    r.wait_active(y);
    BOOST_CHECK(r.host.ledger(r.node).cuts.back().performed);
}

BOOST_AUTO_TEST_CASE(T25_overflow_wrong_context_and_repeat) {
    // Mutation: filtering overflow by sequence number could ignore a real one, which §11.2 forbids.
    Rig r(0x7432350003ULL);
    auto before = r.st();
    r.host.apply(r.node, Event{JournalOverflowed{other_context()}});
    BOOST_CHECK(!r.st().resync_pending);
    BOOST_CHECK_EQUAL(r.st().counters.stale_journal_events, before.counters.stale_journal_events + 1);
    r.host.overflow_journal(r.node);
    BOOST_CHECK(r.st().resync_pending);
    before = r.st();
    BOOST_CHECK_EQUAL(before.counters.journal_overflows, 1U);
    r.host.overflow_journal(r.node);
    check_state_unchanged(before, r.st());
    BOOST_CHECK_EQUAL(r.st().counters.journal_overflows, 1U);
}

BOOST_AUTO_TEST_CASE(T25_resync_applies_a_diff_and_keeps_unchanged_state) {
    // Mutation: rebuilding from the entries discards item state of unchanged bodies; comparing keys
    // alone keeps a body whose incarnation changed.
    Rig r(0x7432350004ULL);
    const auto gone = make_body(0x9002), changed = make_body(0x9003), fresh = make_body(0x9004);
    r.round_matching();
    r.round_matching();
    const auto incarnation_of_gone = r.host.admit(r.node, gone);
    const auto old_incarnation = r.host.admit(r.node, changed);
    (void)incarnation_of_gone;
    r.host.overflow_journal(r.node);
    const auto before = r.st();
    constexpr Incarnation repaired = 900000;
    r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c), {changed, repaired}, {fresh, repaired + 1}})});
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::ok);
    const auto after = r.st();
    BOOST_CHECK(!after.resync_pending);
    BOOST_CHECK(find_body(after, key_of(gone)) == nullptr);
    BOOST_CHECK(has_class(after, changed, BodyClass::open));
    BOOST_CHECK_EQUAL(find_body(after, key_of(changed))->incarnation, repaired);
    BOOST_CHECK_NE(find_body(after, key_of(changed))->incarnation, old_incarnation);
    BOOST_CHECK(has_class(after, fresh, BodyClass::open));
    BOOST_CHECK(has_class(after, r.c, BodyClass::active));
    const auto *item_before = find_item(before, r.cid());
    const auto *item_after = find_item(after, r.cid());
    BOOST_REQUIRE(item_before != nullptr && item_after != nullptr);
    BOOST_CHECK_EQUAL(item_before->count_in, item_after->count_in);
    BOOST_CHECK_EQUAL(item_before->run_length, item_after->run_length);
    BOOST_CHECK_EQUAL(after.root_run_length, before.root_run_length); // W did not change.
    BOOST_CHECK_GE(after.counters.resyncs, 1U);
    // Journal events at or below S are now stale.
    const auto stale = after.counters.stale_journal_events;
    r.host.apply(r.node, Event{TxRemoved{key_of(fresh), repaired + 1, RemovalReason::other, after.last_journal_seq}});
    BOOST_CHECK(has_class(r.st(), fresh, BodyClass::open));
    BOOST_CHECK_EQUAL(r.st().counters.stale_journal_events, stale + 1);
}

BOOST_AUTO_TEST_CASE(T25_resync_removing_an_active_body_clears_the_root_run) {
    // Mutation: a run surviving a W change would qualify a root it never scored.
    Rig r(0x7432350005ULL);
    const auto e = make_body(0x9005);
    r.host.change_tip(r.node, tip_with({r.c, e}, 1));
    r.round_matching();
    r.round_matching();
    BOOST_REQUIRE_GT(r.st().root_run_length, 0U);
    r.host.overflow_journal(r.node);
    r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c)})});
    const auto stats = r.st();
    BOOST_CHECK_EQUAL(stats.root_run_length, 0U);
    BOOST_CHECK(find_body(stats, key_of(e)) == nullptr);
    BOOST_CHECK(!stats.resync_pending);
}

BOOST_AUTO_TEST_CASE(T25_resync_wrong_context_below_last_and_over_capacity_stay_pending) {
    // Mutation: clearing resync_pending on a refused resync loses the repair for good.
    Rig r(0x7432350006ULL, MIN_PEERS, 3);
    const auto a = make_body(0x9006), b = make_body(0x9007), d = make_body(0x9008);
    r.host.admit(r.node, a);
    r.host.overflow_journal(r.node);
    {
        const auto before = r.st();
        r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c)}, {}, other_context())});
        check_state_unchanged(before, r.st());
        BOOST_CHECK(r.st().resync_pending);
        BOOST_CHECK_EQUAL(r.st().counters.stale_journal_events, before.counters.stale_journal_events + 1);
    }
    {
        const auto before = r.st();
        BOOST_REQUIRE_GT(before.last_journal_seq, 1U);
        r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c)}, before.last_journal_seq - 1)});
        check_state_unchanged(before, r.st());
        BOOST_CHECK(r.st().resync_pending);
        BOOST_CHECK_EQUAL(r.st().counters.stale_journal_events, before.counters.stale_journal_events + 1);
    }
    {
        // Over M=3 after the diff: no mutation, capacity, and still pending.
        const auto before = r.st();
        r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c), entry_of(r, a), {b, 800001}, {d, 800002}})});
        BOOST_CHECK(r.host.last_error(r.node) == ApiError::capacity);
        check_state_unchanged(before, r.st());
        BOOST_CHECK(r.st().resync_pending);
    }
    r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c), entry_of(r, a), {b, 800001}})});
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::ok);
    BOOST_CHECK(!r.st().resync_pending);

    // Archived bodies that are not live count too.
    Rig archive(0x7432350007ULL, MIN_PEERS, 2);
    archive.drive_freeze();
    archive.host.remove(archive.node, key_of(archive.c));
    archive.host.overflow_journal(archive.node);
    const auto before = archive.st();
    archive.host.apply(archive.node, Event{resync_of(archive, {{a, 800003}, {b, 800004}})});
    BOOST_CHECK(archive.host.last_error(archive.node) == ApiError::capacity);
    check_state_unchanged(before, archive.st());
    BOOST_CHECK(archive.st().resync_pending);
}

BOOST_AUTO_TEST_CASE(T25_resync_is_idempotent) {
    // Mutation: treating a retained entry as a new admission moves an active body back to U.
    Rig r(0x7432350008ULL);
    const auto y = make_body(0x9009);
    r.host.admit(r.node, y);
    r.round_matching();
    r.host.overflow_journal(r.node);
    const auto event = resync_of(r, {entry_of(r, r.c), entry_of(r, y)});
    r.host.apply(r.node, Event{event});
    const auto once = r.st();
    r.host.apply(r.node, Event{event}); // S equal to the last applied is not stale.
    check_state_unchanged(once, r.st());
}

BOOST_AUTO_TEST_CASE(T25_stale_sequence_numbers_are_ignored_and_counted) {
    // Mutation: applying an event at or below the last sequence reorders the mempool's history.
    Rig r(0x7432350009ULL);
    const auto a = make_body(0x900a), b = make_body(0x900b);
    const auto incarnation = r.host.admit(r.node, a);
    const auto last = r.host.last_seq(r.node);
    auto before = r.st();
    const auto check_one_stale = [&](const Event &event) {
        before = r.st();
        r.host.apply(r.node, event);
        check_state_unchanged(before, r.st());
        BOOST_CHECK_EQUAL(r.st().counters.stale_journal_events, before.counters.stale_journal_events + 1);
    };
    check_one_stale(Event{TxAdmitted{AdmittedEntry{b, 700001}, last}});
    check_one_stale(Event{TxAdmitted{AdmittedEntry{b, 700001}, last - 1}});
    check_one_stale(Event{TxRemoved{key_of(a), incarnation, RemovalReason::other, last}});
    TipChanged stale_tip;
    stale_tip.context = other_context();
    stale_tip.key = default_tip(9).key;
    stale_tip.seq = last;
    check_one_stale(Event{stale_tip});
    // Sequence numbers need not be contiguous.
    r.host.next_seq(r.node);
    r.host.next_seq(r.node);
    r.host.apply(r.node, Event{TxAdmitted{AdmittedEntry{b, 700002}, r.host.next_seq(r.node)}});
    BOOST_CHECK(has_class(r.st(), b, BodyClass::open));
}

BOOST_AUTO_TEST_CASE(T25_connect_and_disconnect_tips_reset_identically) {
    // Mutation: a reorg branch that keeps marks, or a new tip reusing tokens or poll IDs, fails here.
    const auto play = [](TipChangeKind kind) {
        auto r = std::make_unique<Rig>(0x743235000aULL);
        const auto bad = make_body(0x900b + 1), good = make_body(0x900b + 2), x = make_body(0x900b + 3);
        const auto refused = r->disclose(r->peer(0), bad);
        r->refused(refused, bad);
        const auto flying = r->disclose(r->peer(1), good);
        r->drive_freeze();
        {
            const auto before = r->st();
            BOOST_REQUIRE(!before.batches.empty());
            BOOST_REQUIRE(!before.local_rejected.empty());
            BOOST_REQUIRE_GT(peer_of(before, r->peer(0))->refusal_marks_charged, 0U);
        }
        const auto before = r->st();
        const auto estimate = peer_of(before, r->peer(0))->reply_estimate;
        const auto largest_poll = r->largest_poll_id();
        auto tip = tip_with({r->c, x}, 1);
        tip.kind = kind;
        r->host.change_tip(r->node, tip);
        const auto stats = r->st();
        BOOST_CHECK_EQUAL(stats.tip_generation, before.tip_generation + 1);
        BOOST_CHECK(stats.tip_context == tip.context);
        BOOST_CHECK_EQUAL(stats.epoch, 1U);
        BOOST_CHECK(stats.batches.empty());
        BOOST_CHECK(stats.records.empty());
        BOOST_CHECK(stats.local_rejected.empty());
        BOOST_CHECK(stats.probation.empty());
        BOOST_CHECK(stats.rejected.empty());
        BOOST_CHECK_EQUAL(stats.bodies.size(), 2U);
        // Selected at once: the frozen body starts over, and the first cut runs at the tip.
        BOOST_CHECK(has_class(stats, r->c, BodyClass::active));
        BOOST_CHECK(has_class(stats, x, BodyClass::active));
        BOOST_CHECK_EQUAL(stats.peers.size(), before.peers.size());
        const auto *peer = peer_of(stats, r->peer(0));
        BOOST_REQUIRE(peer != nullptr);
        BOOST_CHECK_EQUAL(peer->refusal_marks_charged, 0U);
        BOOST_CHECK_EQUAL(peer->fault_marks_charged, 0U);
        BOOST_CHECK_EQUAL(peer->claims_charged, 0U);
        BOOST_CHECK(!peer->over_quota);
        BOOST_CHECK_EQUAL(peer->reply_estimate, estimate); // Preserved.
        r->ensure_open();
        BOOST_CHECK_GT(r->st().round.slots.front().poll_id, largest_poll);
        const auto again = r->disclose(r->peer(0), bad);
        BOOST_CHECK_GT(again.fetch_id, flying.fetch_id);
        return r->st();
    };
    const auto connected = play(TipChangeKind::connected);
    const auto disconnected = play(TipChangeKind::disconnected);
    check_same_sets(connected, disconnected);
}

BOOST_AUTO_TEST_CASE(T25_repeated_context_still_increments_generation) {
    // Mutation: skipping a reset for a repeated context keeps old tokens live, as on a reorg back.
    Rig r(0x743235000bULL);
    const auto x = make_body(0x9020);
    const auto fetch = r.disclose(r.peer(0), x);
    const auto generation = r.st().tip_generation;
    r.host.change_tip(r.node, tip_with({r.c}));
    const auto stats = r.st();
    BOOST_CHECK_EQUAL(stats.tip_generation, generation + 1);
    BOOST_CHECK(stats.records.empty());
    const auto stale = stats.counters.stale_body_outcomes;
    r.admitted(fetch, x);
    BOOST_CHECK_EQUAL(r.st().counters.stale_body_outcomes, stale + 1);
}

BOOST_AUTO_TEST_CASE(T25_surviving_above_capacity_moves_the_tip_and_tracks_none) {
    // Mutation: refusing the tip leaves the node on a dead chain; tracking some survivors commits to
    // an arbitrary subset.
    Rig r(0x743235000cULL, MIN_PEERS, 2);
    const auto a = make_body(0x9021), b = make_body(0x9022);
    const auto generation = r.st().tip_generation;
    const auto tip = tip_with({r.c, a, b}, 1);
    r.host.change_tip(r.node, tip);
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::capacity);
    const auto stats = r.st();
    BOOST_CHECK(stats.tip_context == tip.context);
    BOOST_CHECK_EQUAL(stats.tip_generation, generation + 1);
    BOOST_CHECK(stats.bodies.empty());
    BOOST_CHECK(stats.resync_pending);
    r.host.remove_unnotified(r.node, key_of(b));
    r.host.resync(r.node);
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::ok);
    const auto repaired = r.st();
    BOOST_CHECK(!repaired.resync_pending);
    BOOST_CHECK((live_keys(repaired) == keys_of({r.c, a})));
}

BOOST_AUTO_TEST_CASE(T25_restart_is_a_fresh_participant_and_converges) {
    // Mutation: a design that needs saved state to rejoin cannot converge from an empty history.
    std::vector<TxHandle> commons;
    for (std::uint64_t i = 0; i < 8; ++i) commons.push_back(make_body(0x9030 + i));
    Held mesh(0x743235000dULL, std::vector<std::vector<TxHandle>>(MIN_NODES, commons), 64);
    auto &host = mesh.host;
    BOOST_REQUIRE(host.run_until([](const Host &h) { return converged_frozen(h, 1); }, 20000000));
    const auto settled_prefix = host.stats(1).prefix_root;
    // Node 0 restarts: a new node with a new seed, new PeerIds, no pins and empty history.
    for (NodeId other = 1; other < MIN_NODES; ++other) {
        host.disconnect_peer(0, mesh.peer_at(0, other));
        host.disconnect_peer(other, mesh.peer_at(other, 0));
    }
    // §8.1: its peers connect before its first tip, which stats() delivers. The others drop to 36 within their tip,
    // which pauses their rounds, and the new links bring them back to 37.
    const auto restarted = host.add_node(default_config(64, 0x7265737461ULL), tip_with(commons));
    for (NodeId other = 1; other < MIN_NODES; ++other) host.connect(restarted, other);
    BOOST_CHECK(host.stats(restarted).batches.empty());
    BOOST_REQUIRE(host.run_until([&](const Host &h) { return h.stats(restarted).prefix_root == settled_prefix; }, host.now() + 20000000));
    host.audit();
}

BOOST_AUTO_TEST_CASE(T25_before_the_first_tip) {
    // Mutation: opening a round with no tip polls on an undefined context.
    Host host(0x743235000eULL);
    const auto node = host.add_node(default_config(32), std::nullopt);
    const auto x = make_body(0x9040);
    host.apply(node, Event{TxAdmitted{AdmittedEntry{x, 1}, 1}});
    BOOST_CHECK(host.last_error(node) == ApiError::no_tip);
    host.apply(node, Event{TxRemoved{key_of(x), 1, RemovalReason::other, 2}});
    BOOST_CHECK(host.last_error(node) == ApiError::no_tip);
    host.apply(node, Event{EpochCutRequest{}});
    BOOST_CHECK(host.last_error(node) == ApiError::no_tip);
    MempoolResync resync;
    resync.seq = 3;
    host.apply(node, Event{resync});
    BOOST_CHECK(host.last_error(node) == ApiError::no_tip);
    // Peers may connect, no round opens, and a poll draws tip_mismatch.
    std::vector<PeerId> peers;
    for (unsigned i = 0; i < MIN_PEERS; ++i) peers.push_back(host.connect_wire(node, silent_peer()));
    BOOST_CHECK(host.last_error(node) == ApiError::ok);
    host.run_for(5000000);
    BOOST_CHECK(!host.stats(node).round.open);
    BOOST_CHECK_EQUAL(host.ledger(node).sends, 0U);
    wire::Poll poll;
    poll.header.tip.fill(0x11);
    poll.root.fill(0x22);
    poll.set_size = 0;
    poll.mode = 0;
    poll.n = 1;
    poll.cells = snowstorm_oracle::encode({}, 0, 1);
    host.inject(node, peers.front(), wire::encode(poll));
    const auto replies = actions_of<Send>(host.last_actions(node));
    BOOST_REQUIRE_EQUAL(replies.size(), 1U);
    const auto parsed = wire::parse(replies.front().bytes);
    BOOST_REQUIRE(parsed.verdict == wire::Verdict::ok);
    const auto *abstain = std::get_if<wire::Abstain>(&*parsed.message);
    BOOST_REQUIRE(abstain != nullptr);
    BOOST_CHECK_EQUAL(abstain->reason, wire::TIP_MISMATCH);
    BOOST_CHECK(abstain->header == poll.header);
    // The first tip starts everything.
    host.change_tip(node, tip_with({x}));
    BOOST_CHECK(host.run_until([&](const Host &h) { return h.stats(node).round.open; }, host.now() + 1000000));
}

BOOST_AUTO_TEST_CASE(T25_stale_event_table_for_replies_and_messages) {
    // Mutation: parsing an uncorrelated frame lets anyone draw a penalty on a peer, or cost work.
    Rig r(0x743235000fULL);
    r.ensure_open();
    r.tick();
    const auto p0 = r.poll_of(r.peer(0));
    const auto no_reports = [&](std::size_t before) { BOOST_CHECK_EQUAL(r.host.ledger(r.node).reports.size(), before); };
    auto reports = r.host.ledger(r.node).reports.size();
    // No current slot with this peer and poll_id: discarded, counted, unparsed.
    {
        auto header = p0.poll.header;
        header.poll_id += 1000;
        const auto before = r.st();
        r.host.inject(r.node, r.peer(0), wire::encode(wire::Abstain{header, wire::BEHIND_EPOCH}));
        BOOST_CHECK_EQUAL(r.st().counters.stale_replies, before.counters.stale_replies + 1);
        auto garbage = wire::encode(wire::Abstain{header, wire::BEHIND_EPOCH});
        garbage.resize(82);
        r.host.inject(r.node, r.peer(0), garbage);
        BOOST_CHECK_EQUAL(r.st().counters.stale_replies, before.counters.stale_replies + 2);
        BOOST_CHECK(slot_of(r.st(), r.peer(0))->state == SlotState::unanswered);
        no_reports(reports);
    }
    // Another peer's poll_id does not correlate either.
    {
        const auto before = r.st();
        r.host.inject(r.node, r.peer(1), abstain_reply(p0.poll, wire::BEHIND_EPOCH));
        BOOST_CHECK_EQUAL(r.st().counters.stale_replies, before.counters.stale_replies + 1);
        BOOST_CHECK(slot_of(r.st(), r.peer(1))->state == SlotState::unanswered);
        no_reports(reports);
    }
    // Correlates but fails to parse: terminal as malformed, reported.
    {
        auto truncated = match_reply(p0.poll, p0.candidates);
        truncated.resize(90);
        r.host.inject(r.node, r.peer(0), truncated);
        const auto stats = r.st();
        BOOST_CHECK(slot_of(stats, r.peer(0))->state == SlotState::terminal);
        BOOST_CHECK(slot_of(stats, r.peer(0))->cause == TerminalCause::malformed);
        BOOST_CHECK_EQUAL(r.host.ledger(r.node).reports.size(), reports + 1);
        reports = r.host.ledger(r.node).reports.size();
    }
    // Slot already resolved: counted, ignored.
    {
        const auto before = r.st();
        r.host.inject(r.node, r.peer(0), match_reply(p0.poll, p0.candidates));
        BOOST_CHECK_EQUAL(r.st().counters.duplicate_replies, before.counters.duplicate_replies + 1);
        BOOST_CHECK_EQUAL(r.st().counters.correlated_poll_replies,
                          before.counters.correlated_poll_replies);
        BOOST_CHECK(slot_of(r.st(), r.peer(0))->cause == TerminalCause::malformed);
        no_reports(reports);
    }
    // Correlates and parses, but the header context differs: terminal as header_mismatch, reported.
    {
        const auto p1 = r.poll_of(r.peer(1));
        auto bad = p1.poll;
        bad.header.epoch += 1;
        r.host.inject(r.node, r.peer(1), abstain_reply(bad, wire::BEHIND_EPOCH));
        const auto stats = r.st();
        BOOST_CHECK(slot_of(stats, r.peer(1))->state == SlotState::terminal);
        BOOST_CHECK(slot_of(stats, r.peer(1))->cause == TerminalCause::header_mismatch);
        BOOST_CHECK_EQUAL(r.host.ledger(r.node).reports.size(), reports + 1);
        reports = r.host.ledger(r.node).reports.size();
    }
    // A short version-3 frame and an empty frame are malformed; a wrong version is ignored.
    {
        const auto slots_before = r.st().round.slots;
        const Bytes short_frame{3, 1, 0, 0};
        r.host.inject(r.node, r.peer(2), short_frame);
        BOOST_CHECK_EQUAL(r.host.ledger(r.node).reports.size(), reports + 1);
        r.host.inject(r.node, r.peer(2), Bytes{});
        BOOST_CHECK_EQUAL(r.host.ledger(r.node).reports.size(), reports + 2);
        reports = r.host.ledger(r.node).reports.size();
        auto wrong_version = abstain_reply(r.poll_of(r.peer(2)).poll, wire::BEHIND_EPOCH);
        wrong_version[0] = 4;
        r.host.inject(r.node, r.peer(2), wrong_version);
        no_reports(reports);
        BOOST_CHECK(slot_of(r.st(), r.peer(2))->state == SlotState::unanswered);
    }
    // A reply from an ended round is discarded entirely.
    {
        const auto late = r.poll_of(r.peer(2));
        r.next_round();
        const auto before = r.st();
        r.host.inject(r.node, r.peer(2), wrong_match_reply(late.poll));
        BOOST_CHECK_EQUAL(r.st().counters.stale_replies, before.counters.stale_replies + 1);
        check_state_unchanged(before, r.st());
        reports = r.host.ledger(r.node).reports.size();
    }
    // Unknown and incompatible peers.
    {
        const auto before = r.st();
        const auto frame = abstain_reply(p0.poll, wire::BEHIND_EPOCH);
        r.host.apply(r.node, Event{WireMessage{0x7fffffff, frame}});
        BOOST_CHECK_EQUAL(r.st().counters.unknown_peer_messages, before.counters.unknown_peer_messages + 1);
        LinkOptions old;
        old.protocol_version = 2;
        const auto incompatible = r.host.connect_wire(r.node, silent_peer(), old);
        BOOST_CHECK(actions_of<Send>(r.host.last_actions(r.node)).empty());
        r.host.inject(r.node, incompatible, frame);
        BOOST_CHECK_EQUAL(r.st().counters.unknown_peer_messages, before.counters.unknown_peer_messages + 2);
        BOOST_CHECK(actions_of<PeerMisbehaved>(r.host.last_actions(r.node)).empty());
    }
}

BOOST_AUTO_TEST_CASE(T25_only_live_poll_counts_as_correlated) {
    Rig r(0x7432350021ULL);
    r.ensure_open();
    r.tick();
    const auto poll = r.poll_of(r.peer(0));
    const auto frame = abstain_reply(poll.poll, wire::BEHIND_EPOCH);
    const auto before = r.st().counters.correlated_poll_replies;
    r.host.inject(r.node, r.peer(0), frame);
    BOOST_CHECK_EQUAL(r.st().counters.correlated_poll_replies, before + 1);
    r.host.inject(r.node, r.peer(0), frame);
    BOOST_CHECK_EQUAL(r.st().counters.correlated_poll_replies, before + 1);
}

BOOST_AUTO_TEST_CASE(T25_timer_with_nothing_due_has_no_effect) {
    // Mutation: a timer that always opens work defeats §8.1's D<37 rule.
    Rig r(0x7432350010ULL, 2);
    const auto before = r.st();
    BOOST_REQUIRE(!before.round.open);
    r.host.timer(r.node);
    BOOST_CHECK(r.host.last_actions(r.node).empty());
    check_state_unchanged(before, r.st());
    BOOST_CHECK(!r.st().round.open);
}

BOOST_AUTO_TEST_CASE(T25_last_error_after_every_local_failure) {
    // Mutation: last_error() that sticks, or that is set only by some paths, fails its reset check
    // here. A host relies on it to learn of a refusal without scanning stats().
    static_assert(noexcept(std::declval<const SnowstormNode &>().last_error()));
    SnowstormNode node(default_config(2));
    Time now = 10;
    const auto tip = default_tip();
    TipChanged first;
    first.context = tip.context;
    first.key = tip.key;
    first.seq = 1;
    (void)node.apply(Event{first}, now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    const auto ok_again = [&] {
        (void)node.apply(Event{TimerFired{}}, ++now);
        BOOST_CHECK(node.last_error() == ApiError::ok);
    };
    JournalSeq seq = 1;
    // §11.6: a nonpositive rtt connects nothing.
    for (const Time rtt : {Time{0}, Time{-1}}) {
        (void)node.apply(Event{PeerConnected{1, PeerCaps{WIRE_VERSION, rtt, true}}}, ++now);
        BOOST_CHECK(node.last_error() == ApiError::invalid_argument);
        BOOST_CHECK(node.stats().peers.empty());
        ok_again();
    }
    // A repeated connect.
    (void)node.apply(Event{PeerConnected{1, PeerCaps{WIRE_VERSION, 1000, true}}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    (void)node.apply(Event{PeerConnected{1, PeerCaps{WIRE_VERSION, 1000, true}}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    ok_again();
    // §3.1: a body with empty or unsorted inputs.
    const OutPointKey low{hash_from_seed(0x41), 0}, high{hash_from_seed(0x41), 1};
    for (const auto &inputs : {std::vector<OutPointKey>{}, std::vector<OutPointKey>{high, low}, std::vector<OutPointKey>{low, low}}) {
        const auto before = node.stats().bodies.size();
        (void)node.apply(Event{TxAdmitted{AdmittedEntry{make_malformed_body(0x42, inputs), 90}, ++seq}}, ++now);
        BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
        BOOST_CHECK_EQUAL(node.stats().bodies.size(), before);
        ok_again();
    }
    // A live key at another incarnation, and capacity at M=2.
    const auto a = make_body(0x43), b = make_body(0x44), d = make_body(0x45);
    (void)node.apply(Event{TxAdmitted{AdmittedEntry{a, 1}, ++seq}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    (void)node.apply(Event{TxAdmitted{AdmittedEntry{a, 2}, ++seq}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::host_contract_error);
    ok_again();
    (void)node.apply(Event{TxAdmitted{AdmittedEntry{b, 3}, ++seq}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::ok);
    (void)node.apply(Event{TxAdmitted{AdmittedEntry{d, 4}, ++seq}}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::capacity);
    BOOST_CHECK_EQUAL(node.stats().bodies.size(), 2U);
    ok_again();
    // A resync over M.
    (void)node.apply(Event{JournalOverflowed{tip.context}}, ++now);
    MempoolResync resync;
    resync.context = tip.context;
    resync.seq = ++seq;
    resync.entries = {{a, 1}, {b, 3}, {d, 4}};
    (void)node.apply(Event{resync}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::capacity);
    BOOST_CHECK(node.stats().resync_pending);
    ok_again();
    // Backward time: no actions, and no change.
    const auto before = node.stats();
    BOOST_CHECK(node.apply(Event{EpochCutRequest{}}, now - 1).empty());
    BOOST_CHECK(node.last_error() == ApiError::nonmonotonic_time);
    check_state_unchanged(before, node.stats());
    BOOST_CHECK(node.apply(Event{EpochCutRequest{}}, Time{-1}).empty());
    BOOST_CHECK(node.last_error() != ApiError::ok);
    check_state_unchanged(before, node.stats());
    ok_again();
    // Surviving above M.
    auto next = default_tip(1);
    TipChanged over;
    over.context = next.context;
    over.key = next.key;
    over.seq = ++seq;
    over.surviving = {{a, 1}, {b, 3}, {d, 4}};
    (void)node.apply(Event{over}, ++now);
    BOOST_CHECK(node.last_error() == ApiError::capacity);
    ok_again();
}

BOOST_AUTO_TEST_CASE(T25_admitted_outcome_after_an_omitting_resync_expires_with_its_veto) {
    // Mutation: an awaiting record with no expiry holds a FINAL-in veto for the rest of the tip, since
    // the admission it waits for was covered by a resync that omitted it.
    constexpr Time limit = 1000000;
    Rig r(0x7432350011ULL, MIN_PEERS, 64, [](Config &c) { c.awaiting_admission_limit = limit; });
    const auto x = make_body(0x9050);
    const auto fetch = r.disclose(r.peer(0), x);
    r.drive_final_in(fetch.short_id, with(r, {r.c, x}));
    r.host.overflow_journal(r.node);
    r.host.resync(r.node); // Omits x. An in-flight record is not awaiting, so it stays.
    BOOST_REQUIRE(find_record(r.st(), fetch.short_id) != nullptr);
    BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::in_flight);
    r.admitted(fetch, x);
    const auto entered = r.host.now();
    BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::awaiting_admission);
    for (unsigned round = 0; round < 32; ++round) r.round_matching();
    BOOST_CHECK(r.host.ledger(r.node).frozen.empty()); // The veto holds.
    BOOST_CHECK_GE(r.st().root_run_length, 24U);
    BOOST_REQUIRE(r.host.run_until([&](const Host &h) { return find_record(h.stats(r.node), fetch.short_id) == nullptr; }, entered + limit + 1000000));
    BOOST_CHECK_GE(r.host.now(), entered + limit);
    const auto &anomalies = r.host.ledger(r.node).anomalies;
    BOOST_CHECK(std::any_of(anomalies.begin(), anomalies.end(), [](const auto &a) { return a.kind == Anomaly::final_in_wait_abandoned; }));
    r.drive_freeze(); // The veto is gone.
}

// --- T36. ----------------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(T36_reorg_with_staggered_readmission_and_trim_yields_one_complete_tip) {
    // Mutation: forwarding a section's entries before its mark puts survivors into U as staggered
    // ordinary admissions, after the epoch-1 cut, and they miss it.
    JournalRig rig(64);
    // §§8.1, 11.3: the epoch-1 cut runs only on a tip that's on, so D=37 before the reorg's TipChanged.
    for (snowstorm::PeerId p = 1; p <= 37; ++p) (void)rig.node().apply(PeerConnected{p, PeerCaps{WIRE_VERSION, 1000, true}}, 1);
    const auto a = make_body(0x9101), b = make_body(0x9102), c = make_body(0x9103), d = make_body(0x9104);
    rig.admit(a);
    rig.admit(b);
    rig.admit(c);
    rig.deliver();
    rig.tips = rig.admissions = rig.removals = 0;
    rig.begin();
    rig.remove(a); // Bulk clear.
    rig.remove(b);
    rig.remove(c);
    rig.deliver(); // The owner reads mid-section and sees nothing.
    BOOST_CHECK_EQUAL(rig.admissions + rig.removals + rig.tips, 0U);
    rig.admit(a); // Staggered re-admissions.
    rig.deliver();
    rig.admit(b);
    rig.admit(d);
    rig.deliver();
    rig.remove(b); // Post-reorg trim.
    BOOST_CHECK_EQUAL(rig.admissions + rig.removals + rig.tips, 0U);
    rig.end_tip(1, /*disconnected=*/true);
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.tips, 1U);
    BOOST_CHECK_EQUAL(rig.admissions, 0U);
    BOOST_CHECK_EQUAL(rig.removals, 0U);
    BOOST_REQUIRE(rig.last_tip.has_value());
    std::set<TxKey> surviving;
    for (const auto &entry : rig.last_tip->surviving) surviving.insert(key_of(entry.tx));
    BOOST_CHECK((surviving == keys_of({a, d})));
    const auto stats = rig.st();
    BOOST_CHECK((live_keys(stats) == keys_of({a, d})));
    // Complete when the epoch-1 cut runs: both are selected at once, none left in U.
    BOOST_CHECK(has_class(stats, a, BodyClass::active));
    BOOST_CHECK(has_class(stats, d, BodyClass::active));
}

BOOST_AUTO_TEST_CASE(T36_deep_reorg_coalesces_or_runs_one_reset_per_section) {
    // Mutation: queuing every mark makes a deep reorg cost one reset per block with the owner behind.
    const auto a = make_body(0x9105), b = make_body(0x9106);
    {
        JournalRig rig(64);
        rig.tips = 0;
        for (std::uint64_t height = 1; height <= 5; ++height) {
            rig.begin();
            rig.admit(height % 2 ? a : b);
            rig.end_tip(height);
        }
        rig.deliver();
        BOOST_CHECK_EQUAL(rig.tips, 1U); // Behind: the slot coalesced to the newest.
        BOOST_CHECK(rig.st().tip_context == default_tip(5).context);
        BOOST_CHECK((live_keys(rig.st()) == keys_of({a, b})));
    }
    {
        JournalRig rig(64);
        rig.tips = 0;
        for (std::uint64_t height = 1; height <= 5; ++height) {
            rig.begin();
            rig.admit(height % 2 ? a : b);
            rig.end_tip(height);
            rig.deliver();
        }
        BOOST_CHECK_EQUAL(rig.tips, 5U); // Caught up: one per section.
        BOOST_CHECK_EQUAL(rig.st().tip_generation, 6U);
    }
}

BOOST_AUTO_TEST_CASE(T36_overflow_across_a_tip_is_repaired_by_the_tip) {
    // Mutation: keeping resync_pending past a tip waits for a capture that a tip already superseded.
    const auto a = make_body(0x9107), b = make_body(0x9108), c = make_body(0x9109);
    { // The overflow is unread when the tip arrives.
        JournalRig rig(1);
        rig.tips = 0;
        rig.admit(a);
        rig.admit(b);
        rig.admit(c);
        BOOST_REQUIRE(rig.fixture().overflowed());
        rig.tip(1);
        rig.deliver();
        BOOST_CHECK_EQUAL(rig.tips, 1U);
        BOOST_CHECK_EQUAL(rig.overflows, 0U);
        BOOST_CHECK(!rig.st().resync_pending);
        BOOST_CHECK((live_keys(rig.st()) == keys_of({a, b, c})));
    }
    { // The overflow was read first.
        JournalRig rig(1);
        rig.tips = 0;
        rig.admit(a);
        rig.admit(b);
        rig.admit(c);
        rig.deliver();
        BOOST_REQUIRE_EQUAL(rig.overflows, 1U);
        BOOST_CHECK(rig.st().resync_pending);
        rig.tip(1);
        rig.deliver();
        BOOST_CHECK_EQUAL(rig.tips, 1U);
        BOOST_CHECK(!rig.st().resync_pending);
        BOOST_CHECK((live_keys(rig.st()) == keys_of({a, b, c})));
    }
}

BOOST_AUTO_TEST_CASE(T36_tip_mark_is_not_lost_to_a_full_journal) {
    // Mutation: keeping marks in the bounded buffer loses a tip, the one thing a resync cannot fix.
    JournalRig rig(1);
    rig.tips = 0;
    for (std::uint64_t i = 0; i < 16; ++i) rig.admit(make_body(0x9200 + i));
    BOOST_REQUIRE(rig.fixture().overflowed());
    rig.tip(1);
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.tips, 1U);
    BOOST_CHECK(rig.st().tip_context == default_tip(1).context);
    BOOST_CHECK_EQUAL(rig.st().bodies.size(), 16U);
}

BOOST_AUTO_TEST_CASE(T36_marks_on_an_empty_or_failed_unwind_and_none_with_no_tip_change) {
    // Mutation: a host writing marks only after re-admitting something leaves a tip change unseen, and
    // one that writes marks without a tip change resets the epoch for nothing.
    const auto a = make_body(0x910a), b = make_body(0x910b);
    JournalRig rig(64);
    rig.tips = 0;
    rig.admit(a);
    rig.deliver();
    // The section changed the tip and re-admitted nothing, or failed part way.
    rig.begin();
    rig.remove(a);
    rig.end_tip(1);
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.tips, 1U);
    BOOST_CHECK(rig.st().bodies.empty());
    // A section that changed nothing writes no mark, and its entries are ordinary.
    const auto generation = rig.st().tip_generation;
    rig.begin();
    rig.admit(b);
    rig.end_no_tip();
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.tips, 1U);
    BOOST_CHECK_EQUAL(rig.st().tip_generation, generation);
    BOOST_CHECK((live_keys(rig.st()) == keys_of({b})));
    BOOST_CHECK_EQUAL(rig.admissions, 2U);
    // A clear with no tip change expands into a removal per body.
    rig.removals = 0;
    rig.clear_outside_tip();
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.removals, 1U);
    BOOST_CHECK_EQUAL(rig.tips, 1U);
    BOOST_CHECK(rig.st().bodies.empty());
}

BOOST_AUTO_TEST_CASE(T36_removals_before_the_first_mark_are_not_forwarded) {
    // Mutation: forwarding them lets the core act on bodies under an old tip, after the block that
    // confirmed them has already been processed by the host.
    const auto a = make_body(0x910c), b = make_body(0x910d);
    JournalRig rig(64);
    rig.tips = 0;
    rig.admit(a);
    rig.admit(b);
    rig.deliver();
    rig.removals = 0;
    rig.begin();
    rig.remove(a);
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.removals, 0U);
    rig.end_tip(1);
    rig.deliver();
    BOOST_CHECK_EQUAL(rig.removals, 0U);
    BOOST_CHECK_EQUAL(rig.st().counters.ghost_removals, 0U);
    BOOST_CHECK((live_keys(rig.st()) == keys_of({b})));
}

BOOST_AUTO_TEST_CASE(T36_resync_entries_in_any_order) {
    // Mutation: an order-dependent diff, for instance assigning by first seen, breaks the comparison.
    const auto a = make_body(0x910e), b = make_body(0x910f), d = make_body(0x9110), e = make_body(0x9111);
    std::vector<AdmittedEntry> entries{{a, 11}, {d, 13}, {e, 14}};
    std::sort(entries.begin(), entries.end(), [](const auto &x, const auto &y) { return key_of(x.tx) < key_of(y.tx); });
    std::vector<Stats> results;
    do {
        SnowstormNode node(default_config(64, 0x6f72646572ULL));
        const auto tip = default_tip();
        TipChanged first;
        first.context = tip.context;
        first.key = tip.key;
        first.seq = 1;
        first.surviving = {{a, 11}, {b, 12}};
        (void)node.apply(Event{first}, 1);
        (void)node.apply(Event{JournalOverflowed{tip.context}}, 2);
        MempoolResync resync;
        resync.context = tip.context;
        resync.seq = 5;
        resync.entries = entries;
        (void)node.apply(Event{resync}, 3);
        BOOST_CHECK(node.last_error() == ApiError::ok);
        const auto stats = node.stats();
        BOOST_CHECK(!stats.resync_pending);
        BOOST_CHECK((live_keys(stats) == keys_of({a, d, e})));
        results.push_back(stats);
    } while (std::next_permutation(entries.begin(), entries.end(), [](const auto &x, const auto &y) { return key_of(x.tx) < key_of(y.tx); }));
    BOOST_REQUIRE_EQUAL(results.size(), 6U);
    for (const auto &result : results) check_same_sets(results.front(), result);
}

BOOST_AUTO_TEST_CASE(T36_resync_at_the_last_applied_sequence_is_accepted) {
    // Mutation: staleness at or below the last sequence, as for other events, never repairs a host
    // with nothing newer to report, since §11.2 makes only a lower S stale.
    Rig r(0x7433360001ULL);
    const auto a = make_body(0x9112);
    r.host.admit(r.node, a);
    r.host.overflow_journal(r.node);
    const auto last = r.st().last_journal_seq;
    BOOST_REQUIRE_EQUAL(last, r.host.last_seq(r.node));
    r.host.apply(r.node, Event{resync_of(r, {entry_of(r, r.c), entry_of(r, a)}, last)});
    BOOST_CHECK(r.host.last_error(r.node) == ApiError::ok);
    BOOST_CHECK(!r.st().resync_pending);
}

BOOST_AUTO_TEST_CASE(T36_later_entries_are_held_and_applied_after_the_resync) {
    // Mutation: delivering a later entry before the capture applies it twice or loses it in the diff.
    const auto a = make_body(0x9113), b = make_body(0x9114), later = make_body(0x9115);
    JournalRig rig(1);
    rig.order.clear();
    rig.admit(a);
    rig.admit(b);
    rig.deliver();
    BOOST_REQUIRE(rig.st().resync_pending);
    rig.capture();
    rig.admit(later);
    rig.deliver();
    BOOST_CHECK_NE(rig.order.find("SA"), std::string::npos);
    BOOST_CHECK_EQUAL(rig.resyncs, 1U);
    BOOST_CHECK(!rig.st().resync_pending);
    BOOST_CHECK((live_keys(rig.st()) == keys_of({a, b, later})));
}

BOOST_AUTO_TEST_CASE(T36_awaiting_record_absent_from_entries_ends) {
    // Mutation: an awaiting record surviving a resync that shows its body absent holds a reservation
    // for a TxAdmitted that may never come. Ending one whose body is present loses its votes.
    { // Absent: the record and item end, and the later admission is ordinary.
        Rig r(0x7433360002ULL);
        const auto x = make_body(0x9117);
        const auto fetch = r.disclose(r.peer(0), x);
        r.admitted(fetch, x);
        BOOST_REQUIRE(find_record(r.st(), fetch.short_id)->state == RecordState::awaiting_admission);
        r.host.overflow_journal(r.node);
        r.host.resync(r.node);
        const auto stats = r.st();
        BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
        BOOST_CHECK(find_item(stats, fetch.short_id) == nullptr);
        BOOST_CHECK(!holds(stats.reference, fetch.short_id));
        r.host.admit(r.node, x);
        BOOST_CHECK(has_class(r.st(), x, BodyClass::open));
    }
    { // Present: §7.4 associates it, with its item.
        Rig r(0x7433360003ULL);
        const auto x = make_body(0x9118);
        const auto fetch = r.disclose(r.peer(0), x);
        r.admitted(fetch, x);
        r.host.admit_unnotified(r.node, x);
        r.host.overflow_journal(r.node);
        r.host.resync(r.node);
        const auto stats = r.st();
        BOOST_CHECK(find_record(stats, fetch.short_id) == nullptr);
        BOOST_CHECK(has_class(stats, x, BodyClass::active));
        BOOST_CHECK(find_item(stats, fetch.short_id) != nullptr);
    }
}

BOOST_AUTO_TEST_SUITE_END()
