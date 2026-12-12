// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// One live node driven reply by reply, for the session, recovery and transition cases. A scripted
// peer's reply says what it holds, so each vote and each disclosure in a case is written out.
// Nothing here reads a node's internal state beyond Stats, and no expected value comes from here.
#pragma once
#include "../oracle/common.h"
#include "fixture_v2.h"
#include "../harness/v539.h"
#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>

namespace snowstorm::v2::test::recovery {
namespace o = snowstorm_v2_oracle;
/** Farther away than any case runs: a token answered with this rule stays in flight. */
inline constexpr Time FAR_AWAY = 3600000000;

/** The two bodies whose hashes collide under `collision_key`, computed independently (§3.2). */
inline constexpr ShortIdKey COLLISION_KEY{0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
inline constexpr ShortId COLLISION_ID = 0xf59bc9a6ce828e7bULL;
inline std::array<TxHandle, 2> collision_bodies() {
    const TxHash a{0xa9, 0xd6, 0xe4, 0x25, 0xdf, 0x72, 0xfd, 0xca};
    const TxHash b{0x11, 0x57, 0x00, 0xdb, 0xc1, 0xc8, 0x97, 0xc7};
    return {std::make_shared<TestBody>(hash_from_seed(1001), a, std::vector<OutPointKey>{{hash_from_seed(1101), 0}}),
            std::make_shared<TestBody>(hash_from_seed(1002), b, std::vector<OutPointKey>{{hash_from_seed(1102), 0}})};
}
/** More hash pairs that collide under COLLISION_KEY, for cases that need two or three colliding IDs at once. Each hash is
 * LE64(prefix) || tag || 24 zero bytes. They were found by Pollard rho on the 64-bit SipHash-2-4 short ID (§3.2), and a
 * case checks each ID with the harness before it relies on it. Only the hashes collide, so a case gives each body its
 * own TxId and inputs. */
struct GroundPair {
    std::uint64_t first, second;
    std::uint8_t tag;
    ShortId id;
};
inline constexpr std::array<GroundPair, 2> GROUND_PAIRS{{
    {0x7cdeac2be20507d4ULL, 0xe6bade24d27157ddULL, 2, 0x0e71cf5e33db0ce4ULL},
    {0x84339551e8832254ULL, 0x7907556b29779519ULL, 1, 0x50b362b72bcd5ed7ULL},
}};
inline TxHash ground_hash(std::uint64_t prefix, std::uint8_t tag) {
    TxHash hash{};
    for (int b = 0; b < 8; ++b) hash[b] = static_cast<std::uint8_t>(prefix >> (8 * b));
    hash[8] = tag;
    return hash;
}

template <typename T> std::vector<T> actions_of(const Actions &actions) {
    std::vector<T> out;
    for (const auto &action : actions) {
        if (const auto *value = std::get_if<T>(&action)) out.push_back(*value);
    }
    return out;
}
inline const PeerObservation *peer_of(const Stats &stats, PeerId peer) {
    const auto it = std::find_if(stats.peers.begin(), stats.peers.end(), [&](const auto &p) { return p.peer == peer; });
    return it == stats.peers.end() ? nullptr : &*it;
}
inline const SlotObservation *slot_of(const Stats &stats, PeerId peer) {
    const auto it = std::find_if(stats.round.slots.begin(), stats.round.slots.end(), [&](const auto &s) { return s.peer == peer; });
    return it == stats.round.slots.end() ? nullptr : &*it;
}
inline std::size_t count_id(const std::vector<ShortId> &list, ShortId id) { return static_cast<std::size_t>(std::count(list.begin(), list.end(), id)); }
inline bool donor_known(const RecordObservation &record, PeerId peer) {
    return std::find(record.donors.begin(), record.donors.end(), peer) != record.donors.end();
}
/** Protocol state a rejected or stale input may not change. Counters and diagnostics may. */
inline void check_state_unchanged(const Stats &a, const Stats &b) {
    BOOST_CHECK(a.tip_context == b.tip_context);
    BOOST_CHECK_EQUAL(a.tip_generation, b.tip_generation);
    BOOST_CHECK_EQUAL(a.epoch, b.epoch);
    BOOST_CHECK(a.prefix_root == b.prefix_root);
    BOOST_CHECK_EQUAL(a.idle, b.idle);
    BOOST_CHECK_EQUAL(a.resync_pending, b.resync_pending);
    BOOST_CHECK_EQUAL(a.suspended_unadmitted, b.suspended_unadmitted);
    BOOST_CHECK_EQUAL(a.root_run_length, b.root_run_length);
    BOOST_CHECK_EQUAL(a.root_run_score, b.root_run_score);
    BOOST_CHECK(a.advertised_ids == b.advertised_ids);
    BOOST_CHECK(a.exclusions == b.exclusions);
    BOOST_CHECK(a.reference == b.reference);
    BOOST_CHECK(a.probation == b.probation);
    BOOST_CHECK(a.rejected == b.rejected);
    BOOST_CHECK(a.local_rejected == b.local_rejected);
    BOOST_REQUIRE_EQUAL(a.bodies.size(), b.bodies.size());
    for (std::size_t i = 0; i < a.bodies.size(); ++i) {
        BOOST_CHECK(a.bodies[i].key == b.bodies[i].key);
        BOOST_CHECK_EQUAL(a.bodies[i].incarnation, b.bodies[i].incarnation);
        BOOST_CHECK(a.bodies[i].body_class == b.bodies[i].body_class);
        BOOST_CHECK_EQUAL(a.bodies[i].live, b.bodies[i].live);
        BOOST_CHECK_EQUAL(a.bodies[i].effective_in, b.bodies[i].effective_in);
    }
    BOOST_REQUIRE_EQUAL(a.items.size(), b.items.size());
    for (std::size_t i = 0; i < a.items.size(); ++i) {
        BOOST_CHECK_EQUAL(a.items[i].item, b.items[i].item);
        BOOST_CHECK(a.items[i].preference == b.items[i].preference);
        BOOST_CHECK_EQUAL(a.items[i].count_in, b.items[i].count_in);
        BOOST_CHECK_EQUAL(a.items[i].count_out, b.items[i].count_out);
        BOOST_CHECK_EQUAL(a.items[i].run_length, b.items[i].run_length);
        BOOST_CHECK_EQUAL(a.items[i].run_score, b.items[i].run_score);
        BOOST_CHECK(a.items[i].finality == b.items[i].finality);
    }
    BOOST_REQUIRE_EQUAL(a.records.size(), b.records.size());
    for (std::size_t i = 0; i < a.records.size(); ++i) {
        BOOST_CHECK_EQUAL(a.records[i].item, b.records[i].item);
        BOOST_CHECK(a.records[i].state == b.records[i].state);
        BOOST_CHECK_EQUAL(a.records[i].recovery_epoch, b.records[i].recovery_epoch);
        BOOST_CHECK_EQUAL(a.records[i].in_reference, b.records[i].in_reference);
        BOOST_CHECK(a.records[i].fetch_id == b.records[i].fetch_id);
        BOOST_CHECK(a.records[i].expected_tx_hash == b.records[i].expected_tx_hash);
        BOOST_CHECK(a.records[i].donors == b.records[i].donors);
        BOOST_CHECK_EQUAL(a.records[i].retries, b.records[i].retries);
    }
    BOOST_CHECK_EQUAL(a.batches.size(), b.batches.size());
}
/** The class-and-set outcome two paths must share, ignoring tokens, time, counters and order. */
inline void check_same_sets(const Stats &a, const Stats &b) {
    const auto ids = [](const std::vector<ShortId> &list) { return std::set<ShortId>(list.begin(), list.end()); };
    const auto classes = [](const Stats &stats) {
        std::map<TxKey, std::pair<BodyClass, bool>> out;
        for (const auto &body : stats.bodies) out[body.key] = {body.body_class, body.effective_in};
        return out;
    };
    BOOST_CHECK_EQUAL(a.epoch, b.epoch);
    BOOST_CHECK(ids(a.advertised_ids) == ids(b.advertised_ids));
    BOOST_CHECK(ids(a.exclusions) == ids(b.exclusions));
    BOOST_CHECK(ids(a.reference) == ids(b.reference));
    BOOST_CHECK(classes(a) == classes(b));
    BOOST_CHECK_EQUAL(a.records.size(), b.records.size());
    BOOST_CHECK_EQUAL(a.items.size(), b.items.size());
}

/** Live nodes in a full mesh on one tip, where each node's tip gives it its own bodies. A body held
 * by only some nodes is active at them from the first cut, and so can be disclosed to the rest. */
struct Held {
    Host host;
    std::vector<Connection> links;
    Held(std::uint64_t seed, const std::vector<std::vector<TxHandle>> &held, std::uint64_t max_set_size = 64, HostOptions options = {},
         const std::function<void(Config &)> &configure = {})
        : host(seed, options) {
        for (std::size_t n = 0; n < held.size(); ++n) {
            auto config = default_config(max_set_size, seed * 1000003 + n);
            if (configure) configure(config);
            host.add_node(std::move(config), tip_with(held[n]));
        }
        for (std::size_t a = 0; a < held.size(); ++a) {
            for (std::size_t b = a + 1; b < held.size(); ++b) links.push_back(host.connect(a, b));
        }
    }
    /** The PeerId that node `a` knows node `b` by. */
    PeerId peer_at(NodeId a, NodeId b) const {
        for (const auto &link : links) {
            if (link.left == a && link.right == b) return link.left_peer;
            if (link.left == b && link.right == a) return link.right_peer;
        }
        throw std::logic_error("no such link");
    }
    Connection link(NodeId a, NodeId b) const {
        for (const auto &link : links) {
            if ((link.left == a && link.right == b) || (link.left == b && link.right == a)) return link;
        }
        throw std::logic_error("no such link");
    }
    /** Node 0 waits for its record of `item` to reach `state`. */
    bool wait_record(NodeId n, ShortId item, RecordState state, Time wait = 2000000) {
        return host.run_until(
            [&](const Host &h) {
                const auto stats = h.stats(n);
                const auto *record = find_record(stats, item);
                return record && record->state == state;
            },
            host.now() + wait);
    }
};

/** One live node and N scripted peers. With `idle` set, the tip gives it no bodies, so W is empty
 * and §7.1's idle column applies. Otherwise the common body `c` is cut first, so W is {c}. */
class Rig {
public:
    std::uint64_t seed;
    TxHandle c;
    Scripted s;
    Host &host;
    NodeId node;
    explicit Rig(std::uint64_t seed_, std::size_t peers = MIN_PEERS, std::uint64_t max_set_size = 64,
                 const std::function<void(Config &)> &configure = {}, bool idle = false)
        : seed(seed_), c(make_body(seed_ ^ 0x6363636363ULL)),
          s(seed_, peers, max_set_size, idle ? std::vector<TxHandle>{} : std::vector<TxHandle>{c}, configure),
          host(s.host), node(s.node), next_fake_(seed_ ^ 0x66616b6500000000ULL) {}
    Stats st() const { return host.stats(node); }
    ShortId id(const TxHandle &body) const { return host.id_of(node, body); }
    ShortId cid() const { return id(c); }
    PeerId peer(std::size_t i) const { return s.peers.at(i); }
    /** A root no captured root equals: a reply carrying it scores no root. */
    static Root other_root() {
        Root root{};
        root.fill(0xa7);
        return root;
    }
    TxHandle fresh_body() { return make_body(next_fake_++); }
    void ensure_open(Time wait = 120000000) {
        if (st().round.open) return;
        if (!host.run_until([&](const Host &h) { return h.stats(node).round.open; }, host.now() + wait)) {
            throw std::runtime_error("no round opened");
        }
    }
    PollRecord poll_of(PeerId p) const {
        const auto stats = st();
        const auto *slot = slot_of(stats, p);
        if (!slot) throw std::runtime_error("peer has no slot in this round");
        auto record = host.poll_record(node, p, slot->poll_id);
        if (!record) throw std::runtime_error("no poll recorded for this slot");
        return *record;
    }
    bool unanswered(PeerId p) const {
        const auto stats = st();
        const auto *slot = slot_of(stats, p);
        return stats.round.open && slot && slot->state == SlotState::unanswered;
    }
    std::vector<PeerId> unanswered_slots() const {
        std::vector<PeerId> out;
        const auto stats = st();
        if (!stats.round.open) return out;
        for (const auto &slot : stats.round.slots) {
            if (slot.state == SlotState::unanswered) out.push_back(slot.peer);
        }
        return out;
    }
    /** A positive time for the reply, well inside any round's duration. */
    void tick() { host.run_for(100); }
    /** The reply a peer holding exactly `raw` sends, excluding `excluded`, under a root of its own. */
    Bytes diff_from(PeerId p, const IdSet &raw, const IdSet &excluded = {}) const {
        PeerClaim claim;
        claim.raw = raw;
        for (const auto id_value : raw) {
            if (!excluded.contains(id_value)) claim.candidates.insert(id_value);
        }
        claim.root = other_root();
        return diff_reply(poll_of(p), claim);
    }
    /** REPLY_DIFF from this peer: its votes are `raw`, and any ID it holds beyond A is disclosed. */
    const Actions &say(PeerId p, const IdSet &raw, const IdSet &excluded = {}) {
        ensure_open();
        if (!unanswered(p)) next_round();
        host.inject(node, p, diff_from(p, raw, excluded));
        return host.last_actions(node);
    }
    /** §6.4 step 7: an inbound POLL discloses `raw` without touching this node's round. */
    const Actions &poll_from(PeerId p, const IdSet &raw) {
        const auto stats = st();
        oracle_wire::Poll poll;
        poll.header.tip = stats.tip_context;
        poll.header.epoch = stats.epoch;
        poll.header.prefix = stats.prefix_root;
        poll.header.poll_id = ++inbound_poll_id_;
        poll.nonce[0] = static_cast<std::uint8_t>(inbound_poll_id_);
        poll.root = other_root();
        poll.set_size = raw.size();
        poll.mode = 0;
        poll.n = 64;
        poll.cells = snowstorm_oracle::encode(std::set<std::uint64_t>(raw.begin(), raw.end()), 0, poll.n);
        host.inject(node, p, oracle_wire::encode(poll));
        return host.last_actions(node);
    }
    void abstain_rest() {
        for (const auto p : unanswered_slots()) {
            host.inject(node, p, abstain_reply(poll_of(p).poll, oracle_wire::BEHIND_EPOCH));
        }
    }
    /** Ends this round with abstentions for whoever has not answered, and opens the next. */
    void next_round() {
        abstain_rest();
        wait_next_round();
    }
    void wait_next_round() {
        const auto last = largest_poll_id();
        if (!host.run_until(
                [&](const Host &h) {
                    const auto stats = h.stats(node);
                    return stats.round.open && !stats.round.slots.empty() && stats.round.slots.front().poll_id > last;
                },
                host.now() + 120000000)) {
            throw std::runtime_error("no later round opened");
        }
    }
    PollId largest_poll_id() const {
        PollId largest{};
        for (const auto &slot : st().round.slots) largest = std::max(largest, slot.poll_id);
        return largest;
    }
    /** One whole round: every sampled peer says it holds exactly `raw`. */
    void round_saying(const IdSet &raw, const IdSet &excluded = {}) {
        ensure_open();
        tick();
        for (const auto p : unanswered_slots()) host.inject(node, p, diff_from(p, raw, excluded));
        wait_next_round();
    }
    /** One whole round: every sampled peer sends a true REPLY_MATCH. A root success. */
    void round_matching() {
        ensure_open();
        tick();
        for (const auto p : unanswered_slots()) {
            const auto poll = poll_of(p);
            host.inject(node, p, match_reply(poll.poll, poll.candidates));
        }
        wait_next_round();
    }
    /** Repeats `round` until `done`, within a bound well above a K=37 root run. */
    bool rounds_until(const std::function<bool()> &done, const std::function<void()> &round, unsigned bound = 96) {
        for (unsigned i = 0; i < bound && !done(); ++i) round();
        return done();
    }
    /** Rounds of unanimous agreement that this Pending or active item is present. */
    void drive_final_in(ShortId item, const IdSet &raw) {
        const bool done = rounds_until(
            [&] {
                const auto stats = st();
                const auto *found = find_item(stats, item);
                return found && found->finality == Finality::final_in;
            },
            [&] { round_saying(raw); });
        if (!done) throw std::runtime_error("the item did not reach FINAL-in");
    }
    /** Rounds of unanimous root success, until a batch freezes. */
    void drive_freeze() {
        const auto before = host.ledger(node).frozen.size();
        const bool done = rounds_until([&] { return host.ledger(node).frozen.size() > before; }, [&] { round_matching(); });
        if (!done) throw std::runtime_error("no batch froze");
    }
    /** A rule that never answers within the case; the case answers the token itself. */
    BodyRule stalled(const TxHandle &body) const {
        BodyRule rule;
        rule.body = body;
        rule.result_delay = FAR_AWAY;
        rule.deliver_admission = false;
        return rule;
    }
    void stall_everywhere(const TxHandle &body) {
        for (const auto p : s.peers) host.body_rule(node, p, id(body), stalled(body));
    }
    /** §7.1 row 8: this peer discloses `x` and its fetch is left in flight. Returns the token. */
    FetchBody disclose(PeerId p, const TxHandle &x, IdSet raw = {}) {
        stall_everywhere(x);
        raw.insert(id(x));
        if (st().advertised_ids.size() && !raw.contains(cid())) raw.insert(cid());
        ensure_open();
        const auto fetches = actions_of<FetchBody>(say(p, raw));
        if (fetches.empty()) throw std::runtime_error("disclosure started no fetch");
        return fetches.back();
    }
    Actions outcome(FetchId token, BodyStatus status, BodyBinding binding, std::optional<TxHash> hash = std::nullopt,
                    RefusalReason refusal = RefusalReason::resource) {
        BodyOutcome result;
        result.fetch_id = token;
        result.status = status;
        result.binding = binding;
        result.body_tx_hash = hash;
        result.refusal = refusal;
        // §7.3 (v5.39): a refused row carries its body's txid, as the daemon fills it from the parsed body.
        if (status == BodyStatus::refused && hash) v539::set_body_txid(result, refusal_txid(*hash));
        return host.apply(node, Event{result});
    }
    Actions admitted(const FetchBody &fetch, const TxHandle &x) {
        return outcome(fetch.fetch_id, BodyStatus::admitted, BodyBinding::matched, x->tx_hash());
    }
    Actions not_found(const FetchBody &fetch) { return outcome(fetch.fetch_id, BodyStatus::not_found, BodyBinding::unbound); }
    Actions refused(const FetchBody &fetch, const TxHandle &x, RefusalReason reason = RefusalReason::policy) {
        return outcome(fetch.fetch_id, BodyStatus::refused, BodyBinding::matched, x->tx_hash(), reason);
    }
    Actions invalid(const FetchBody &fetch, const TxHandle &x) {
        return outcome(fetch.fetch_id, BodyStatus::invalid, BodyBinding::matched, x->tx_hash());
    }
    /** Lets every open body be cut, from an idle state. */
    void wait_active(const TxHandle &body, Time wait = 10000000) {
        const auto key = key_of(body);
        if (!host.run_until(
                [&](const Host &h) {
                    const auto stats = h.stats(node);
                    const auto *found = find_body(stats, key);
                    return found && found->body_class == BodyClass::active;
                },
                host.now() + wait)) {
            throw std::runtime_error("the body did not become active");
        }
    }
    /** Fills one peer's quota with fresh refused claims: §12's refusal marks. */
    void fill_quota(PeerId p) {
        for (unsigned round = 0; round < 8; ++round) {
            const auto stats = st();
            if (peer_of(stats, p)->over_quota) return;
            ensure_open();
            tick();
            disclose_refused(p, stats.limits.max_donor_failure_marks);
            finish_outcomes();
        }
        throw std::runtime_error("the peer did not reach its quota");
    }
    /** §12: charges refusal marks across connections until the global ceiling suspends the node. */
    void suspend() {
        for (unsigned round = 0; round < 64 && !st().suspended_unadmitted; ++round) {
            ensure_open();
            tick();
            unsigned used = 0;
            for (const auto p : unanswered_slots()) {
                if (used == 2) break;
                const auto stats = st();
                if (peer_of(stats, p)->over_quota) continue;
                disclose_refused(p, 12);
                ++used;
            }
            finish_outcomes();
        }
        if (!st().suspended_unadmitted) throw std::runtime_error("the node did not suspend");
    }

private:
    void disclose_refused(PeerId p, std::uint64_t count) {
        IdSet raw;
        const auto stats = st();
        for (const auto id_value : stats.advertised_ids) raw.insert(id_value);
        for (std::uint64_t i = 0; i < std::min<std::uint64_t>(count, 16); ++i) {
            const auto body = fresh_body();
            BodyRule rule;
            rule.status = BodyStatus::refused;
            rule.binding = BodyBinding::matched;
            rule.body = body;
            rule.refusal = RefusalReason::policy;
            rule.result_delay = 100;
            rule.deliver_admission = false;
            host.body_rule(node, p, id(body), rule);
            raw.insert(id(body));
        }
        host.inject(node, p, diff_from(p, raw));
    }
    void finish_outcomes() {
        abstain_rest();
        host.run_for(200);
        wait_next_round();
    }
    std::uint64_t next_fake_;
    std::uint64_t inbound_poll_id_{};
};
} // namespace snowstorm::v2::test::recovery
