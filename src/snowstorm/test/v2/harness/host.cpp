// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "host.h"
#include "stats_v527.h"
#include "stats_v537.h"
#include "v539.h"
#include <cstdio>
#include <cstdlib>
#include "../oracle/capture_model.h"
#include "../oracle/common.h"
#include "../oracle/constraint_model.h"
#include "../oracle/cut_model.h"
#include <algorithm>
#include <deque>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace snowstorm::v2::test {
namespace o = snowstorm_v2_oracle;
namespace {
/** §7.3: `held` has `admitted`'s effect, since the core can't tell residency. */
bool admits(BodyStatus status) { return status == BodyStatus::admitted || status == BodyStatus::held; }
void require(bool ok, const std::string &what) {
    if (!ok) throw std::runtime_error(what);
}
template <typename Element> std::set<Element> as_set(const std::vector<Element> &values) { return {values.begin(), values.end()}; }
o::Key to_oracle(const TxKey &key) { return {key.txid, key.tx_hash}; }
std::vector<o::Outpoint> inputs_of(const TxHandle &body) {
    std::vector<o::Outpoint> out;
    for (const auto &input : body->spent_inputs()) out.push_back({input.txid, input.index});
    return out;
}
o::Body to_oracle(const TxHandle &body, Incarnation incarnation, ShortIdKey key) {
    o::Body out;
    out.key = {body->txid(), body->tx_hash()};
    out.incarnation = incarnation;
    out.id = o::short_id(key.k0, key.k1, body->tx_hash());
    out.inputs = inputs_of(body);
    return out;
}
} // namespace
TipSpec default_tip(std::uint64_t height) {
    TipSpec tip;
    for (unsigned i = 0; i < 8; ++i) tip.context[i] = static_cast<Byte>(height >> (8 * i));
    tip.context[31] = 0x77;
    tip.key = {0x0706050403020100ULL ^ height, 0x0f0e0d0c0b0a0908ULL};
    tip.surviving = std::vector<TxHandle>{};
    return tip;
}
Config default_config(std::uint64_t m, std::uint64_t seed) {
    Config config;
    config.max_set_size = m;
    config.rng_seed = seed;
    config.commitment = std::make_shared<TestCommitment>();
    return config;
}
void NodeLedger::clear() { *this = NodeLedger{}; }

class Host::Impl {
public:
    struct Endpoint {
        bool active{true};
        bool wire{};
        NodeId remote{};
        PeerId counterpart{};
        LinkOptions link;
        WireHandler handler;
        /** §8.1: counts toward D, by the caps this connection announced: pollable and WIRE_VERSION. */
        bool counts_toward_d{};
    };
    struct LiveBody {
        TxHandle body;
        Incarnation incarnation{};
        bool notified{true};
        /** The response whose admission this notification owes, for a body-service admission. */
        std::optional<DeliveryObservation> admission_packet;
    };
    struct FetchExpectation {
        PeerId peer{};
        ShortId item{};
        ShortIdKey key{};
        std::uint64_t generation{};
        bool awaiting{};
    };
    /** Everything from one tracked body that the §8.5 model reads. The body is fixed by its key. */
    using EvaluationInput = std::tuple<TxKey, Incarnation, BodyClass, Preference, Finality, std::uint64_t, std::uint64_t>;
    /** The oracle encoding, pure in its arguments, is kept for the sets a large mesh keeps resending. */
    struct EncodedCells {
        std::map<std::uint64_t, snowstorm_oracle::Cell> single;
        std::vector<snowstorm_oracle::Cell> prefix;
    };
    static constexpr std::uint64_t ENCODED_CELL_LIMIT{1U << 22};
    std::map<snowstorm_oracle::IdSet, EncodedCells> encoded;
    std::uint64_t encoded_cells{};
    EncodedCells &encoded_for(const snowstorm_oracle::IdSet &ids, std::uint64_t adding) {
        if (encoded_cells + adding > ENCODED_CELL_LIMIT) {
            encoded.clear();
            encoded_cells = 0;
        }
        return encoded[ids];
    }
    snowstorm_oracle::Cell encoded_cell(const snowstorm_oracle::IdSet &ids, std::uint64_t index) {
        auto &entry = encoded_for(ids, 1);
        const auto found = entry.single.find(index);
        if (found != entry.single.end()) return found->second;
        ++encoded_cells;
        return entry.single.emplace(index, snowstorm_oracle::encode(ids, index, index + 1).front()).first->second;
    }
    const std::vector<snowstorm_oracle::Cell> &encoded_prefix(const snowstorm_oracle::IdSet &ids, std::uint64_t count) {
        auto &entry = encoded_for(ids, count);
        if (entry.prefix.size() < count) {
            encoded_cells += count - entry.prefix.size();
            entry.prefix = snowstorm_oracle::encode(ids, 0, count);
        }
        return entry.prefix;
    }
    struct Node {
        std::unique_ptr<SnowstormNode> core;
        std::shared_ptr<const TestCommitment> commitment;
        TipSpec tip;
        bool has_tip{};
        /** §8.1 (v5.44): on for the current tip, from D>=1 at its TipChanged. Off until the first tip. */
        bool snowstorm_on{};
        /** §5.5 (v5.37): frozen absent members of this tip, keys a Frozen named with no body. Each stays in O_k. */
        std::set<TxKey> absent;
        /** §7.3 (v5.39): the body_txid each refused hash was sent with, so a refused ID's key is (that, hash). */
        std::map<TxHash, TxId> refused_txid;
        /** Whether this node was ever sent a `refused` outcome. A refused ID can outlive its tip's records only as
         * §7.3 ends it, so this never resets: with it false the node has no refused ID, and no M count to add. */
        bool refused_sent{};
        std::map<TxKey, LiveBody> live;
        std::map<TxKey, TxHandle> known;   // Every handle seen in this generation, frozen or not.
        std::map<TxKey, Time> admitted_at; // When the host last delivered each body's TxAdmitted.
        std::map<PeerId, Endpoint> peers;
        std::uint64_t generation{};
        std::uint64_t max_set_size{};
        /** §12's input limits as configured, 0 for a derived default, which no case's bodies come near. */
        std::uint64_t max_indexed_inputs{}, max_inputs_per_body{};
        Incarnation next_incarnation{1};
        JournalSeq seq{};
        std::map<FetchId, FetchExpectation> fetches;
        std::optional<FetchId> largest_fetch_token;
        std::optional<PollId> largest_poll_id;
        /** §6.11 step 3 [v5.44]: the root R of this node's latest adoption proof polls, on this tip. */
        std::optional<Root> proof_root;
        std::deque<PollRecord> polls;
        std::unique_ptr<o::journal::LiveSet> model;
        std::vector<Root> overlay_roots;
        NodeLedger ledger;
        Actions last_actions;
        Time last_call_at{};
        bool relaxed{};
        // §8.5 evaluated once per distinct input. Each call still compares its output to the result.
        mutable std::vector<EvaluationInput> evaluation_input;
        mutable std::uint64_t evaluation_generation{};
        bool marks_possible{};
        mutable std::optional<o::constraint::Result> evaluation;
        /** v5.41 §8.5: incumbency, moved at the events each audited call shows: arrivals and a round end. Where
         * the audit checks invariants only, it loses track, and from then until the tip W and the cut aren't
         * predicted. */
        mutable o::constraint::Incumbents incumbents;
        mutable bool incumbents_known{true};
        /** The next audited call delivers a tip, so every body it shows arrives. */
        bool tip_arrivals{false};
        mutable std::set<o::Key> evaluation_incumbents;
        /** §6.7: each peer's last REPLY cells, raw as received, for an independent peel of a rescue. */
        std::map<PeerId, std::vector<oracle_wire::Cell>> reply_cells;
    };
    struct BodyJob {
        std::shared_ptr<std::size_t> activity;
        explicit BodyJob(std::shared_ptr<std::size_t> count) : activity(std::move(count)) { ++*activity; }
        ~BodyJob() { --*activity; }
        BodyFetchContext fetch;
        std::uint64_t requester_generation{};
        std::optional<PeerId> donor_local_peer;
        bool terminal{};
        DeliveryObservation request_packet, response_packet;
    };
    std::vector<std::unique_ptr<Node>> nodes;
    Scheduler scheduler;
    LinkRng rng;
    std::map<std::tuple<NodeId, PeerId, ShortId>, BodyRule> rules;
    /** add_node's first tips, delivered by settle(). */
    std::vector<std::pair<NodeId, TipSpec>> pending_tips;
    std::vector<Observation> observations;
    std::size_t observation_bytes{};
    Transcript transcript;
    Traffic traffic;
    HostOptions options;
    std::function<void(const Observation &)> observer;
    std::function<void(NodeId, Time, std::string_view, std::span<const Action>)> action_observer;
    TransportPolicy transport_policy;
    std::optional<BodyServicePolicy> body_service_policy;
    std::function<void(const DeliveryObservation &)> delivery_observer;
    std::shared_ptr<std::size_t> active_body_jobs{std::make_shared<std::size_t>(0)};
    unsigned callback_depth{};
    std::uint64_t packet_sequence{};
    PeerId next_peer{1};

    Impl(std::uint64_t seed, HostOptions o_) : rng(seed), options(o_) {
        if (o_.observation_mode != ObservationMode::full_every_call && o_.observation_mode != ObservationMode::simulation_observation) {
            throw std::invalid_argument("invalid host observation mode");
        }
        if (!full_observation() && o_.retain_observations) throw std::invalid_argument("simulation observation cannot retain omitted Stats");
    }
    Time now() const { return scheduler.now(); }
    bool full_observation() const { return options.observation_mode == ObservationMode::full_every_call; }
    void ensure_mutable() const {
        if (callback_depth) throw std::logic_error("Host mutation or reentry from an observer or policy callback");
    }
    template <typename F> decltype(auto) callback(F &&function) {
        struct Guard {
            unsigned &depth;
            explicit Guard(unsigned &d) : depth(d) { ++depth; }
            ~Guard() { --depth; }
        } guard(callback_depth);
        return function();
    }
    Node &node(NodeId n) { return *nodes.at(n); }
    const Node &node(NodeId n) const { return *nodes.at(n); }
    ShortId id_under(const Node &owner, const TxHash &hash) const { return o::short_id(owner.tip.key.k0, owner.tip.key.k1, hash); }
    /** The key node n's IDs are under once its deferred first tip lands, so naming an ID doesn't deliver it. */
    ShortIdKey key_ahead(NodeId n) const {
        for (auto it = pending_tips.rbegin(); it != pending_tips.rend(); ++it) {
            if (it->first == n) return it->second.key;
        }
        return nodes.at(n)->tip.key;
    }

    // Delivery observations, as in the v1 host.
    DeliveryObservation packet(NodeId n, PeerId peer, bool reverse, TrafficClass traffic_class = TrafficClass::reconciliation,
                               std::optional<FetchId> token = {}, std::optional<ShortId> item = {},
                               std::optional<TipContext> tip = {}) {
        DeliveryObservation out;
        out.packet_id = ++packet_sequence;
        out.local_node = n;
        out.local_peer = peer;
        out.connection_generation = peer;
        out.traffic_class = traffic_class;
        out.fetch_id = token;
        out.item = item;
        out.tip = tip.value_or(node(n).tip.context);
        const auto endpoint = node(n).peers.find(peer);
        if (reverse) {
            out.receiver = n;
            if (endpoint != node(n).peers.end() && !endpoint->second.wire) out.sender = endpoint->second.remote;
        } else {
            out.sender = n;
            if (endpoint != node(n).peers.end() && !endpoint->second.wire) out.receiver = endpoint->second.remote;
        }
        return out;
    }
    void delivery(const DeliveryObservation &base, DeliveryStage stage, ApplicationDisposition disposition, ByteSpan bytes = {},
                  std::optional<Time> arrival = {}, std::optional<BodyStatus> result = {}) {
        if (!delivery_observer) return;
        auto observation = base;
        observation.stage = stage;
        observation.disposition = disposition;
        observation.time = now();
        observation.scheduled_arrival = arrival;
        observation.bytes = bytes;
        observation.byte_count = bytes.size();
        observation.result = result;
        callback([&] { delivery_observer(observation); });
    }
    TransportDecision transport(const TransportInput &input) { return callback([&] { return transport_policy(input); }); }

    // --- Independent audit. ---------------------------------------------------------------
    TxHandle handle_of(const Node &owner, const TxKey &key) const {
        const auto it = owner.known.find(key);
        require(it != owner.known.end(), "core reports a body this host never gave it");
        return it->second;
    }
    std::set<TxKey> keys_of_class(const Stats &s, BodyClass cls) const {
        std::set<TxKey> out;
        for (const auto &b : s.bodies) {
            if (b.body_class == cls) out.insert(b.key);
        }
        return out;
    }
    /** O_k's keys: frozen bodies, and frozen absent members (§5.5, v5.37), which have no body. */
    std::set<TxKey> frozen_keys(const Node &owner, const Stats &s) const {
        auto out = keys_of_class(s, BodyClass::frozen);
        out.insert(owner.absent.begin(), owner.absent.end());
        return out;
    }
    /** §§5.1, 7.3 (v5.37): the keys of `refused` records whose item is IN, which may be in W. */
    std::set<TxKey> refused_in_keys(const Node &owner, const Stats &s) const {
        std::set<TxKey> out;
        // A refused ID's refetch is `in_flight` and the ID stays in N (§7.3), so N comes from refused_ids when reported.
        std::set<ShortId> in_n;
        if (const auto ids = v537::refused_ids(s)) in_n.insert(ids->begin(), ids->end());
        for (const auto &r : s.records) {
            if (!(v537::is_refused(r).value_or(false) || in_n.contains(r.item)) || !r.expected_tx_hash) continue;
            const auto *item = [&]() -> const ItemObservation * {
                for (const auto &i : s.items) if (i.item == r.item) return &i;
                return nullptr;
            }();
            if (!item || item->preference != Preference::in) continue;
            // v5.39 §7.3: the key is the body_txid the refusal carried. Without the field, any known key with the hash.
            if (const auto sent = owner.refused_txid.find(*r.expected_tx_hash); sent != owner.refused_txid.end()) {
                out.insert({sent->second, *r.expected_tx_hash});
                continue;
            }
            for (const auto &[key, handle] : owner.known) {
                if (key.tx_hash == *r.expected_tx_hash) out.insert(key);
            }
        }
        return out;
    }
    std::set<TxKey> working_of(const Stats &s) const {
        std::set<TxKey> out;
        for (const auto &b : s.bodies) {
            if (b.body_class == BodyClass::active && b.effective_in) out.insert(b.key);
        }
        return out;
    }
    std::vector<o::Body> frozen_bodies(const Node &owner, const Stats &s) const {
        std::vector<o::Body> out;
        for (const auto &b : s.bodies) {
            if (b.body_class == BodyClass::frozen) out.push_back(to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key));
        }
        return out;
    }
    /** v5.41 §8.5: what an incumbency event reads, from a call's Stats. Marks aren't reported, so no body is
     * contested here; with marks possible the audit doesn't predict incumbency. */
    o::constraint::Standing standing_of(const Node &owner, const Stats &s) const {
        std::map<ShortId, const ItemObservation *> items;
        for (const auto &item : s.items) items[item.item] = &item;
        o::constraint::Standing standing;
        for (const auto &b : s.bodies) {
            const auto body = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
            if (b.body_class == BodyClass::active) {
                const auto item = items.find(b.item);
                if (item == items.end()) continue;
                o::constraint::Active entry{body, item->second->preference == Preference::in, o::constraint::Final::none, item->second->count_in, item->second->count_out};
                if (item->second->finality == Finality::final_in) entry.finality = o::constraint::Final::in;
                standing.active.push_back(std::move(entry));
            } else if (b.body_class == BodyClass::frozen) {
                standing.prefix.push_back(body);
            } else {
                standing.outside.push_back(body);
            }
        }
        return standing;
    }
    /** v5.41 §7.1, "Two frames in one apply": "A reply's frame and then a rescue's (§6.7) are separate frames." Splits
     * the call's decodes into the event's own and a rescue's, and returns the rescue's committed positives, empty when
     * the call retried nothing. §6.7: the retry comes "at the end of an apply", and "each call makes at most one
     * retry", so it is the trailing run of reply decodes, from one peer. A REPLY's own attempt is the leading run of its
     * sender's decodes, up to where they equal an independent peel of its cells minus the encoding of `Ref` before the
     * call. The rescue's decodes must equal an independent peel of that peer's retained cells against `Ref` as the first
     * frame left it, which is `Ref` after the call less the rescue's positives, since a positive is outside `Ref` and its
     * frame changes `Ref` only at its positives (§7.1). Any disagreement fails the call: the two frames are never merged.
     * With a cut the return step changes `Ref` and the cut's own arrivals supersede the frames', so no split is made. */
    std::set<ShortId> rescue_frame(const Node &owner, const std::optional<PeerId> &sender, const oracle_wire::Parsed *message,
                                   const Stats &before, const Stats &after, bool cut) const {
        std::vector<const DecodeObservation *> decodes;
        for (const auto &d : after.last_call.decodes) {
            if (!d.inbound) decodes.push_back(&d);
        }
        if (decodes.empty() || cut) return {};
        using Peeled = o::capture::Peeled;
        const auto add = [](Peeled &into, const DecodeObservation &d) {
            for (unsigned i = 0; i < d.decode.decoded.size; ++i) {
                const auto &item = d.decode.decoded.items[i];
                (item.sign == Sign::positive ? into.positive : into.negative).insert(item.item);
            }
        };
        const auto equal = [](const Peeled &a, const Peeled &b) { return a.positive == b.positive && a.negative == b.negative; };
        const auto independent = [](const std::vector<oracle_wire::Cell> &raw, const std::set<std::uint64_t> &ref, bool &contradiction) {
            const auto encoded = snowstorm_oracle::encode(ref, 0, raw.size());
            std::vector<oracle_wire::Cell> residual;
            std::vector<std::uint64_t> indices;
            for (std::size_t i = 0; i < raw.size(); ++i) {
                residual.push_back(snowstorm_oracle::subtract(raw[i], encoded[i]));
                indices.push_back(i);
            }
            const auto outcome = o::capture::peel(residual, indices, ref);
            contradiction = outcome.contradiction;
            return outcome.complete ? *outcome.complete : outcome.partial;
        };
        const auto *reply = message && message->message ? std::get_if<oracle_wire::Reply>(&*message->message) : nullptr;
        std::size_t first = 0;
        if (reply && sender) {
            std::size_t lead = 0;
            while (lead < decodes.size() && decodes[lead]->peer == *sender) ++lead;
            if (lead != 0) {
                bool contradiction = false;
                const auto expected = independent(reply->cells, std::set<std::uint64_t>(before.reference.begin(), before.reference.end()), contradiction);
                Peeled seen;
                std::optional<std::size_t> match;
                for (std::size_t i = 0; i < lead && !match; ++i) {
                    add(seen, *decodes[i]);
                    if (equal(seen, expected)) match = i + 1;
                }
                if (!match) {
                    // No second frame shows past the sender's decodes, so there is nothing to split.
                    require(lead == decodes.size(),
                            "v5.41 §7.1 two frames: the reply's decodes disagree with an independent peel, so the rescue's frame can't be split from it");
                    return {};
                }
                (void)contradiction;
                first = *match;
            }
        }
        if (first == decodes.size()) return {};
        const PeerId rescued = decodes[first]->peer;
        Peeled seen;
        for (std::size_t i = first; i < decodes.size(); ++i) {
            require(decodes[i]->peer == rescued, "v5.41 §7.1 two frames: a call's decodes come from more than one retry (§6.7: at most one per call)");
            add(seen, *decodes[i]);
        }
        const auto cells = owner.reply_cells.find(rescued);
        require(cells != owner.reply_cells.end(), "v5.41 §7.1 two frames: a rescue decoded a reply this host never delivered");
        std::set<std::uint64_t> ref(after.reference.begin(), after.reference.end());
        for (const auto id : seen.positive) ref.erase(id);
        bool contradiction = false;
        const auto expected = independent(cells->second, ref, contradiction);
        require(!contradiction && equal(seen, expected),
                "v5.41 §7.1 two frames: a rescue's decodes disagree with an independent peel of the retained reply");
        return std::set<ShortId>(seen.positive.begin(), seen.positive.end());
    }
    /** v5.41 §8.5's events in one call, read from its Stats before and after: arrivals (events 1 and 2) and a round
     * end (event 3). A round ends inside a call before any cut that call performs, and after the disclosures its
     * replies make. A freeze clears every item, so a round end that freezes moves no role the model can follow,
     * and every role it could move is a W member's, which the freeze ends. With a cut, the bodies newly tracked
     * arrive before it (event 1), and it selects by the incumbents then held, which this returns, and then the
     * bodies it makes active arrive. v5.41 §7.1, "Two frames in one apply": with no cut, the bodies a rescue's frame
     * makes active (`rescued`, its IDs) arrive after the rest of the call's, which see them still open. */
    std::set<o::Key> advance_incumbents(Node &owner, const Stats &before, const Stats &after, bool froze, bool cut, const std::string &call = {},
                                        const std::set<ShortId> &rescued = {}) const {
        std::set<o::Key> live;
        for (const auto &b : after.bodies) {
            if (b.body_class != BodyClass::frozen) live.insert(to_oracle(b.key));
        }
        // "It ends with its body ..., when its body becomes frozen".
        std::set<o::Key> ended;
        for (const auto &key : owner.incumbents.keys()) {
            if (!live.contains(key)) ended.insert(key);
        }
        owner.incumbents.forget(ended);
        std::map<o::Key, BodyClass> was;
        if (!owner.tip_arrivals) {
            for (const auto &b : before.bodies) was[to_oracle(b.key)] = b.body_class;
        }
        owner.tip_arrivals = false;
        std::vector<o::Key> arrived, tracked, later;
        std::set<o::Key> made_active, later_active;
        for (const auto &b : after.bodies) {
            if (b.body_class == BodyClass::frozen) continue;
            const auto key = to_oracle(b.key);
            const bool active = b.body_class == BodyClass::active;
            const auto previous = was.find(key);
            if (previous == was.end()) tracked.push_back(key);
            // A performed cut returns every active body to U and selects again, so each it leaves active arrives.
            if (previous == was.end() || (active && (previous->second != BodyClass::active || cut))) {
                // §7.1: a rescue's frame is "made active at the frame's end", after the call's first frame.
                if (!cut && active && previous != was.end() && rescued.contains(b.item)) {
                    later.push_back(key);
                    later_active.insert(key);
                    continue;
                }
                arrived.push_back(key);
                if (active) made_active.insert(key);
            }
        }
        const bool round_ended = before.round.open && (!after.round.open || after.round.start != before.round.start);
        const auto standing = standing_of(owner, after);
        std::vector<o::Key> displaced;
        const auto take = [&](std::vector<o::Key> more) { displaced.insert(displaced.end(), more.begin(), more.end()); };
        std::set<o::Key> at_cut;
        if (cut) {
            if (round_ended && !froze) take(owner.incumbents.round_end(standing));
            take(owner.incumbents.arrive(standing, tracked, {}, std::set<o::Key>(tracked.begin(), tracked.end())));
            at_cut = owner.incumbents.keys();
            take(owner.incumbents.arrive(standing, std::vector<o::Key>(made_active.begin(), made_active.end()), made_active));
        } else if (later.empty()) {
            take(owner.incumbents.arrive(standing, arrived, made_active, std::set<o::Key>(tracked.begin(), tracked.end())));
            if (round_ended && !froze) take(owner.incumbents.round_end(standing));
        } else {
            // The first frame's arrivals read the rescue's bodies as still open: "a body the frame activates later is
            // still open at an earlier one's arrival and holds nothing off then" (§8.5).
            auto first = standing;
            first.active.clear();
            for (const auto &a : standing.active) {
                if (later_active.contains(a.body.key)) first.outside.push_back(a.body);
                else first.active.push_back(a);
            }
            take(owner.incumbents.arrive(first, arrived, made_active, std::set<o::Key>(tracked.begin(), tracked.end())));
            take(owner.incumbents.arrive(standing, later, later_active));
            if (round_ended && !froze) take(owner.incumbents.round_end(standing));
        }
        if (!owner.incumbents_known || owner.relaxed) return at_cut;
        // "A displaced body is stored OUT": the model displaced it from a stored IN the node still reports.
        for (const auto &key : displaced) {
            std::string detail = "a displaced incumbent isn't stored OUT (v5.41 §8.5):";
            const auto describe = [&](const o::Key &k) {
                for (const auto &b : after.bodies) {
                    if (to_oracle(b.key) == k) return " inc " + std::to_string(b.incarnation) + " id " + std::to_string(b.item % 1000) + " class " + std::to_string(static_cast<int>(b.body_class));
                }
                return std::string(" gone");
            };
            detail += describe(key) + "; in " + call + " with arrivals";
            for (const auto &k : arrived) detail += " [" + describe(k) + (made_active.contains(k) ? " made active" : "") + (std::find(tracked.begin(), tracked.end(), k) != tracked.end() ? " new" : "") + "]";
            for (const auto &k : later) detail += " [" + describe(k) + " made active by a rescue]";
            detail += std::string(round_ended ? ", a round end" : "") + (cut ? ", a cut" : "") + (froze ? ", a freeze" : "");
            require(false, detail.c_str());
        }
        return at_cut;
    }
    void check(NodeId n, const Stats &s) const {
        const auto &owner = node(n);
        require(s.last_error == owner.core->last_error(), "stats and last_error() disagree");
        // Classes are mutually exclusive by construction of the vector; each key appears once.
        std::set<TxKey> seen;
        for (const auto &b : s.bodies) {
            require(seen.insert(b.key).second, "a body has two classes");
            require(b.item == id_under(owner, b.key.tx_hash), "body's short ID is not under the current tip key");
            require(b.live || b.body_class == BodyClass::frozen, "only a frozen body can be not live");
            require(!b.effective_in || b.body_class == BodyClass::active, "effective IN outside active");
        }
        // §11: the expected live set from the journal stream the node was given.
        std::map<TxKey, Incarnation> reported;
        for (const auto &b : s.bodies) {
            if (b.live) reported[b.key] = b.incarnation;
        }
        std::map<TxKey, Incarnation> expected;
        for (const auto &[key, body] : owner.model->live()) expected[{key.txid, key.hash}] = body.incarnation;
        require(reported == expected, "tracked live bodies differ from the independent journal model");
        require(s.resync_pending == owner.model->resync_pending(), "resync_pending differs from the journal model");
        // §5.1: A, X and Ref from classes and records, not from the reported lists.
        std::set<ShortId> advertised, working;
        for (const auto &b : s.bodies) {
            if (b.body_class == BodyClass::active) {
                advertised.insert(b.item);
                if (b.effective_in) working.insert(b.item);
            }
        }
        // §5.1 (v5.37): A is the active bodies' IDs and the refused IDs N. A refused ID has no body, so whether it is in
        // W, and so outside X, isn't observed: X lies between A's active part minus IDs(W) and that plus N.
        std::set<ShortId> refused;
        if (const auto ids = v537::refused_ids(s)) refused.insert(ids->begin(), ids->end());
        std::set<ShortId> x = advertised;
        for (const auto id : working) x.erase(id);
        advertised.insert(refused.begin(), refused.end());
        require(as_set(s.advertised_ids) == advertised, "A differs from the active bodies' IDs and N");
        {
            const auto reported_x = as_set(s.exclusions);
            for (const auto id : x) require(reported_x.contains(id), "X lacks an active ID outside W");
            for (const auto id : reported_x) require(x.contains(id) || refused.contains(id), "X holds an ID that is neither an active ID outside W nor in N");
        }
        const auto probation = as_set(s.probation);
        std::set<ShortId> reference = advertised;
        for (const auto &r : s.records) {
            const bool current = r.recovery_epoch == s.epoch;
            const bool in_p = current && !advertised.contains(r.item);
            if (in_p && !probation.contains(r.item)) reference.insert(r.item);
            require(!in_p || r.in_reference == !probation.contains(r.item), "record's reference bit is wrong");
            // §5.1: Ref = A ∪ (P \ probation). A dormant record leaves P (§5.4), but its ID stays in Ref while A holds it,
            // as after a cut that returns and reselects a body joined to the record's item under §7.1 row 2.
            require(current || !r.in_reference || advertised.contains(r.item), "a dormant record is in Ref");
            require(r.donors.size() <= s.limits.max_donors_per_id, "too many donors on a record");
            require(!r.fetch_id || r.state != RecordState::final_in_waiting, "a FINAL-in wait has an operation in flight");
        }
        require(as_set(s.reference) == reference, "Ref differs from A plus Pending less probation");
        // §5.1: idle is W empty, and a refused ID IN is in W unobserved, so with refused IDs only "not idle" is checked.
        require(refused.empty() ? s.idle == working.empty() : (working.empty() || !s.idle), "idle differs from W being empty");
        // §8.5, against the brute-force model.
        if (owner.relaxed) owner.incumbents_known = false;
        if (!owner.relaxed) {
            std::map<ShortId, const ItemObservation *> items;
            for (const auto &item : s.items) items[item.item] = &item;
            std::vector<EvaluationInput> input;
            input.reserve(s.bodies.size());
            for (const auto &b : s.bodies) {
                if (b.body_class != BodyClass::active) {
                    input.emplace_back(b.key, b.incarnation, b.body_class, Preference::out, Finality::none, 0, 0);
                    continue;
                }
                const auto item = items.find(b.item);
                require(item != items.end(), "active body has no item");
                require(item->second->finality != Finality::final_out, "a FINAL-out body is still active");
                input.emplace_back(b.key, b.incarnation, b.body_class, item->second->preference, item->second->finality, item->second->count_in, item->second->count_out);
            }
            if (!owner.evaluation || owner.evaluation_generation != owner.generation || owner.evaluation_input != input || owner.evaluation_incumbents != owner.incumbents.keys()) {
                std::vector<o::constraint::Active> active;
                std::vector<o::Body> prefix, outside;
                for (const auto &b : s.bodies) {
                    const auto body = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
                    if (b.body_class == BodyClass::active) {
                        const auto *item = items.find(b.item)->second;
                        o::constraint::Active entry{body, item->preference == Preference::in, o::constraint::Final::none, item->count_in, item->count_out};
                        if (item->finality == Finality::final_in) entry.finality = o::constraint::Final::in;
                        active.push_back(std::move(entry));
                    } else if (b.body_class == BodyClass::frozen) {
                        prefix.push_back(body);
                    } else {
                        outside.push_back(body);
                    }
                }
                // v5.41 §8.5: candidates go by FINAL-in, margin, the incumbent, then the lower incarnation. A computation
                // of W reads incumbency and changes none of it.
                o::constraint::Context context;
                context.incumbents = owner.incumbents.keys();
                owner.evaluation_incumbents = context.incumbents;
                owner.evaluation = o::constraint::evaluate(active, prefix, outside, 16, context);
                owner.evaluation_generation = owner.generation;
                owner.evaluation_input = std::move(input);
            }
            const auto &evaluated = *owner.evaluation;
            // §8.5: contested marks and adopted bodies aren't reported, so where either can apply only
            // the invariants are checked here. T38 and T49 pin those rules by script.
            std::map<ShortId, unsigned> bucket_sizes;
            for (const auto &b : s.bodies) {
                if (b.body_class == BodyClass::active) ++bucket_sizes[b.item];
            }
            const bool buckets = std::any_of(bucket_sizes.begin(), bucket_sizes.end(), [](const auto &entry) { return entry.second > 1; });
            // v5.39 §8.5: a refused ID is a spender with its TxId's outpoints, and an absent member conflicts with every
            // other key of its TxId, and neither is a body the model sees, so with either only the invariants are checked.
            const bool keys_only = !refused.empty() || !owner.absent.empty();
            if (s.counters.contested_sets != 0 || owner.marks_possible || buckets || keys_only) owner.incumbents_known = false;
            if (!owner.incumbents_known) {
                std::vector<o::Body> w;
                std::map<ShortId, unsigned> contributing;
                for (const auto &b : s.bodies) {
                    if (b.body_class != BodyClass::active || !b.effective_in) continue;
                    require(++contributing[b.item] == 1, "two bodies of one bucket in W");
                    w.push_back(to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key));
                }
                for (std::size_t i = 0; i < w.size(); ++i) {
                    for (std::size_t j = i + 1; j < w.size(); ++j) require(!o::directly_conflict(w[i], w[j]), "W holds a conflict");
                    for (const auto &f : frozen_bodies(owner, s)) require(!o::directly_conflict(w[i], f), "W conflicts with the prefix");
                }
            } else {
                std::set<TxKey> model_w;
                for (const auto &key : evaluated.working) model_w.insert({key.txid, key.hash});
                if (model_w != working_of(s)) {
                    std::string detail = "W differs from the §8.5 fixed point:";
                    for (const auto &b : s.bodies) {
                        const auto *item = b.body_class == BodyClass::active ? items.at(b.item) : nullptr;
                        detail += " [class " + std::to_string(static_cast<int>(b.body_class)) + " id " + std::to_string(b.item % 1000) + " node " + (b.effective_in ? "in" : "out") +
                                  " model " + (model_w.contains(b.key) ? "in" : "out");
                        if (item) detail += " stored " + std::string(item->preference == Preference::in ? "in" : "out") + " final " + std::to_string(static_cast<int>(item->finality)) + " " + std::to_string(item->count_in) + ":" + std::to_string(item->count_out);
                        detail += "]";
                    }
                    require(false, detail.c_str());
                }
                for (const auto &b : s.bodies) {
                    if (b.body_class != BodyClass::active) continue;
                    // §10: why a body, stored IN or OUT, is blocked.
                    const bool conflict_same = b.blocked_by_conflict == evaluated.blocked_by_conflict.contains(to_oracle(b.key));
                    const bool dependency_same = b.blocked_by_dependency == evaluated.blocked_by_dependency.contains(to_oracle(b.key));
                    if (conflict_same && dependency_same) continue;
                    std::string detail = std::string(conflict_same ? "dependency" : "conflict") + " flag differs from §8.5:";
                    for (const auto &o : s.bodies) {
                        const auto *item = o.body_class == BodyClass::active ? items.at(o.item) : nullptr;
                        const auto key = to_oracle(o.key);
                        detail += " [class " + std::to_string(static_cast<int>(o.body_class)) + " id " + std::to_string(o.item % 1000) + " inc " + std::to_string(o.incarnation) +
                                  " node " + (o.blocked_by_conflict ? "C" : "-") + (o.blocked_by_dependency ? "D" : "-") + " model " + (evaluated.blocked_by_conflict.contains(key) ? "C" : "-") +
                                  (evaluated.blocked_by_dependency.contains(key) ? "D" : "-") + (owner.incumbents.keys().contains(key) ? " I" : "") + (o.effective_in ? " in" : " out");
                        if (item) detail += " stored " + std::string(item->preference == Preference::in ? "in" : "out") + " final " + std::to_string(static_cast<int>(item->finality)) + " " + std::to_string(item->count_in) + ":" + std::to_string(item->count_out);
                        detail += "]";
                    }
                    require(false, detail.c_str());
                }
                // v5.41 §10: stats() exposes, for every body, "whether it holds the role against a body it conflicts
                // with directly".
                const auto standing = standing_of(owner, s);
                const auto reported = owner.incumbents.reported(standing);
                const auto model_reports = [&](const TxKey &key) { return reported.contains(to_oracle(key)); };
                const auto check_incumbency = [&](const auto &bodies) {
                    if constexpr (requires { bodies.front().incumbent; }) {
                        bool same = true;
                        for (const auto &b : bodies) {
                            if (b.body_class == BodyClass::frozen) continue;
                            same = same && static_cast<bool>(b.incumbent) == model_reports(b.key);
                        }
                        if (!same) {
                            std::string detail = "incumbency differs from §8.5:";
                            for (const auto &b : bodies) {
                                if (b.body_class == BodyClass::frozen) continue;
                                const auto *item = b.body_class == BodyClass::active ? items.at(b.item) : nullptr;
                                detail += " [class " + std::to_string(static_cast<int>(b.body_class)) + " id " + std::to_string(b.item % 1000) + " inc " + std::to_string(b.incarnation) +
                                          " node " + (b.incumbent ? "I" : "-") + " model " + (model_reports(b.key) ? "I" : "-") + (b.effective_in ? " in" : " out");
                                if (item) detail += " stored " + std::string(item->preference == Preference::in ? "in" : "out") + " final " + std::to_string(static_cast<int>(item->finality)) + " " + std::to_string(item->count_in) + ":" + std::to_string(item->count_out);
                                const auto mine = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
                                std::string rivals;
                                for (const auto &other : bodies) {
                                    if (o::constraint::Incumbents::rivals(mine, to_oracle(handle_of(owner, other.key), other.incarnation, owner.tip.key))) rivals += " " + std::to_string(other.item % 1000);
                                }
                                if (!rivals.empty()) detail += " rivals" + rivals;
                                detail += "]";
                            }
                            require(false, detail.c_str());
                        }
                    }
                };
                check_incumbency(s.bodies);
            }
        }
        // §5.5: batches chain, with the prefix root from frozen membership.
        require(s.tip_context == owner.tip.context || !owner.has_tip, "tip context differs");
        for (std::size_t i = 0; i < s.batches.size(); ++i) {
            require(s.batches[i].epoch == i + 1, "batch epochs are not consecutive");
            require(s.batches[i].size != 0, "an empty batch");
            const Root previous = i == 0 ? oracle_root({}) : s.batches[i - 1].overlay_root;
            require(s.batches[i].prefix_root == previous, "a batch's prefix root is not the previous overlay root");
        }
        // §11.4: before the first tip there is no epoch or prefix to check.
        if (owner.has_tip) {
            require(s.epoch == s.batches.size() + 1, "epoch differs from batches plus one");
            require(s.prefix_root == oracle_root(frozen_keys(owner, s)), "prefix root differs from frozen membership");
        }
        // §8.1 (v5.44): a round polls min(D, K) of its D peers, K=37, and a tip that's off opens no round.
        if (s.round.open) {
            require(owner.snowstorm_on, "a round open on a tip that is off (§8.1)");
            const auto k = s.round.population < SNOWSTORM_K ? s.round.population : SNOWSTORM_K;
            require(k != 0 && s.round.k == k && s.round.slots.size() == k, "a round that doesn't poll min(D, 37) (§8.1)");
        }
        // §12: limits.
        const auto &l = s.limits;
        require(s.records.size() <= l.max_pending, "P exceeded");
        require(s.items.size() <= l.max_item_records, "item records exceeded");
        require(s.bodies.size() <= l.max_set_size, "tracked bodies exceed M");
        require(s.probation.size() <= l.max_failure_marks && s.rejected.size() <= l.max_failure_marks &&
                    s.local_rejected.size() <= l.max_failure_marks, "a mark table exceeded F");
        require(s.batches.size() <= l.max_batches, "batches exceeded");
        for (const auto &a : s.allocations) {
            require(a.live_records <= a.maximum_records, "resource cap exceeded: " + std::string(a.resource));
        }
        require(s.round.captured_records <= l.max_capture_records, "capture exceeded");
        require(s.round.retained_reply_cells <= l.max_retained_cells, "retained cells exceeded");
    }
    void check_decodes(NodeId, const Stats &after) {
        for (const auto &entry : after.last_call.decodes) {
            const auto &d = entry.decode;
            require((d.decoded.kind == DecodeKind::one && d.decoded.size == 1) || (d.decoded.kind == DecodeKind::two && d.decoded.size == 2),
                    "a noncommitted decode in the audit");
            std::set<std::uint64_t> reference;
            std::vector<snowstorm_oracle::SignedItem> items;
            for (unsigned i = 0; i < d.decoded.size; ++i) {
                const auto &item = d.decoded.items[i];
                items.push_back({item.item, static_cast<int>(item.sign)});
                if (d.in_reference_before[i]) reference.insert(item.item);
            }
            const snowstorm_oracle::Cell source{d.source_before.count, d.source_before.s1, d.source_before.s3, d.source_before.s5};
            require(snowstorm_oracle::verifies_decode(source, d.index, items, reference), "decode fails the independent postcondition");
            ++traffic.decode_checks;
        }
    }
    /** §5.4: the outcome of any performed cut, against the selection model. */
    void check_cut(NodeId n, const CutReport &report, const Stats &after, const std::set<o::Key> &incumbents) const {
        const auto &owner = node(n);
        require(report.epoch == after.epoch, "CutReport epoch differs");
        if (!report.performed) {
            require(report.selected == 0 && report.deferred == 0, "a declined cut selected something");
            return;
        }
        std::vector<o::Body> open, prefix;
        std::set<TxKey> active;
        for (const auto &b : after.bodies) {
            const auto body = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
            if (b.body_class == BodyClass::open) open.push_back(body);
            else if (b.body_class == BodyClass::frozen) prefix.push_back(body);
            else if (b.body_class == BodyClass::active) {
                open.push_back(body);
                active.insert(b.key);
            } else require(false, "a retired body survived a performed cut's return step");
        }
        // §8.5: contested members are unreported, so a cut after a mark can't be predicted here.
        if (after.counters.contested_sets != 0 || owner.marks_possible) return;
        // v5.41 §5.4: ties go to an incumbent first, so where the audit lost track of them the order isn't predicted.
        if (!owner.incumbents_known) return;
        // v5.39 §3.1: a variant of a frozen absent member conflicts with O_{k-1}, but the absent member has no body for
        // the selection model's prefix, so a cut beside one isn't predicted here.
        for (const auto &b : after.bodies) {
            for (const auto &k : owner.absent) {
                if (b.key.txid == k.txid && b.key != k) return;
            }
        }
        const auto expected = o::cut::select(open, prefix, {}, {}, incumbents);
        std::set<TxKey> selected;
        for (const auto &key : expected.selected) selected.insert({key.txid, key.hash});
        for (const auto &key : expected.active_out) selected.insert({key.txid, key.hash});
        require(selected == active, "cut selection differs from the §5.4 model");
        require(report.selected == expected.selected.size(), "CutReport selected count differs");
        // §5.4 calls the rest "other deferred bodies", so an active-OUT body may count as deferred.
        require(report.deferred == expected.deferred.size() || report.deferred == expected.deferred.size() + expected.active_out.size(), "CutReport deferred count differs");
    }
    void check_frozen(NodeId n, const Frozen &f, const Stats &before, const Stats &after) {
        auto &owner = node(n);
        require(f.tip == owner.tip.context && f.tip_generation == owner.generation, "Frozen names the wrong tip");
        require(f.epoch == owner.overlay_roots.size() + 1, "Frozen epochs are not consecutive");
        const Root previous = owner.overlay_roots.empty() ? oracle_root({}) : owner.overlay_roots.back();
        require(f.prefix_root == previous, "Frozen prefix root does not chain");
        std::set<TxKey> batch;
        for (std::size_t i = 0; i < f.batch.size(); ++i) {
            require(i == 0 || f.batch[i - 1].key < f.batch[i].key, "Frozen batch is not ascending");
            batch.insert(f.batch[i].key);
            // §5.5 (v5.37): a refused ID in E_k freezes as a key with no body.
            // §5.5: O_k is O_{k-1} plus E_k, so a key once frozen this tip is never in a later batch. v5.39: an absent
            // member's later admission emits no second Frozen.
            require(!owner.absent.contains(f.batch[i].key), "a frozen absent member appeared in a second Frozen");
            if (!f.batch[i].tx) {
                require(refused_in_keys(owner, before).contains(f.batch[i].key), "a Frozen member with no body that wasn't a refused ID IN");
                // §5.5 (v5.39): incarnation 0, since incarnations are nonzero, and overlay_view covers its key.
                if (v539::outcome_has_txid) {
                    require(f.batch[i].incarnation == 0, "a frozen absent member's incarnation isn't 0");
                    require(f.overlay_view && view_contains(f.overlay_view, f.batch[i].key), "overlay_view doesn't hold a frozen absent member's key");
                }
                owner.absent.insert(f.batch[i].key);
                continue;
            }
            require(f.batch[i].tx->txid() == f.batch[i].key.txid && f.batch[i].tx->tx_hash() == f.batch[i].key.tx_hash, "Frozen handle differs");
        }
        require(!batch.empty(), "an empty batch was emitted");
        if (after.counters.batches_adopted > before.counters.batches_adopted) {
            // §6.11 steps 2 and 5 [v5.44]: a freeze by adoption freezes S in place of W: its root is the R its proof
            // polls named, its members are the node's own active or retired bodies, no two spend one outpoint, and every
            // tracked parent is frozen or a member. Its other guards and the root are checked below as at any freeze.
            require(after.counters.batches_adopted == before.counters.batches_adopted + 1, "two adoptions in one call");
            require(owner.proof_root.has_value(), "a freeze by adoption with no proof poll sent on this tip");
            require(!before.idle, "a freeze by adoption while idle");
            const auto own = [&](BodyClass cls) { return keys_of_class(before, cls); };
            const auto active = own(BodyClass::active), retired = own(BodyClass::retired), frozen = own(BodyClass::frozen);
            std::set<TxId> txids, tracked;
            for (const auto &key : batch) txids.insert(key.txid);
            for (const auto &b : before.bodies) tracked.insert(b.key.txid);
            std::set<TxId> frozen_txids;
            for (const auto &key : frozen) frozen_txids.insert(key.txid);
            std::set<OutPointKey> spent;
            for (const auto &entry : f.batch) {
                require(active.contains(entry.key) || retired.contains(entry.key), "an adopted member that wasn't this node's active or retired body");
                require(entry.tx != nullptr, "an adopted member with no body");
                for (const auto &input : entry.tx->spent_inputs()) {
                    require(spent.insert(input).second, "two adopted members spend one outpoint");
                    if (!txids.contains(input.txid) && tracked.contains(input.txid)) {
                        require(frozen_txids.contains(input.txid), "an adopted member's tracked parent is neither frozen nor adopted");
                    }
                }
            }
        } else {
            auto bodies_frozen = batch;
            for (const auto &key : owner.absent) bodies_frozen.erase(key);
            require(bodies_frozen == working_of(before), "a batch differs from W before the freezing call");
        }
        require(!before.resync_pending, "froze while a resync was pending");
        auto overlay = keys_of_class(before, BodyClass::frozen);
        overlay.insert(batch.begin(), batch.end());
        overlay.insert(owner.absent.begin(), owner.absent.end());
        const auto expected = oracle_root(overlay);
        require(f.overlay_root == expected, "Frozen overlay root differs from an independent recomputation");
        require(f.overlay_view && f.overlay_view->root() == expected && f.overlay_view->size() == overlay.size(), "overlay view differs");
        if (after.counters.batches_adopted > before.counters.batches_adopted) {
            require(expected == *owner.proof_root, "an adopted batch's root isn't the R its proof polls named");
        }
        owner.overlay_roots.push_back(expected);
        for (const auto &key : batch) owner.model->note_frozen(to_oracle(key));
        (void)after;
    }
    /** §6.11 steps 3 and 6 [v5.44]: a freeze by adoption's proof poll. The node's S isn't reported, so B is found as
     * the subset of the ending round's A_cap of the poll's set_size whose one cell is the poll's, where that is few
     * enough sets to try; otherwise only the cell's count is checked. The adopted batch itself is audited as any freeze. */
    void check_proof_poll(NodeId n, const Send &send, const oracle_wire::Poll &poll, const Stats &after, const Stats &before) {
        auto &owner = node(n);
        require(after.counters.adoption_proof_polls > before.counters.adoption_proof_polls, "a POLL at the next epoch that isn't a counted proof poll");
        require(poll.header.prefix == poll.root, "a proof poll's root isn't its prefix root R");
        require(poll.header.prefix != oracle_root(frozen_keys(owner, after)), "a proof poll at this node's own prefix");
        require(poll.root != after.working_root, "a proof poll for this node's own working root");
        require(!owner.largest_poll_id || poll.header.poll_id > *owner.largest_poll_id, "poll_id not strictly increasing");
        owner.largest_poll_id = poll.header.poll_id;
        require(poll.n == 1 && poll.cells.size() == 1, "a proof poll without exactly one cell");
        owner.proof_root = poll.root;
        const std::vector<ShortId> a_cap(before.advertised_ids.begin(), before.advertised_ids.end());
        require(poll.set_size <= a_cap.size(), "a proof poll's set is larger than A_cap");
        require(poll.cells[0].count == static_cast<std::int32_t>(poll.set_size), "a proof poll's cell doesn't count set_size IDs");
        // C(|A_cap|, set_size), stopping once past the enumeration bound.
        constexpr std::uint64_t ENUMERATED = 4096;
        std::uint64_t subsets = 1;
        for (std::uint64_t i = 0; i < poll.set_size && subsets <= ENUMERATED; ++i) subsets = subsets * (a_cap.size() - i) / (i + 1);
        std::optional<std::set<ShortId>> b;
        if (subsets <= ENUMERATED) {
            std::vector<bool> chosen(a_cap.size(), false);
            std::fill(chosen.begin(), chosen.begin() + static_cast<std::ptrdiff_t>(poll.set_size), true);
            do {
                snowstorm_oracle::IdSet ids;
                for (std::size_t i = 0; i < a_cap.size(); ++i) {
                    if (chosen[i]) ids.insert(a_cap[i]);
                }
                if (poll.cells[0] == encoded_cell(ids, 0)) b = std::set<ShortId>(ids.begin(), ids.end());
            } while (!b && std::prev_permutation(chosen.begin(), chosen.end()));
            require(b.has_value(), "a proof poll's cell encodes no subset of A_cap of its set_size");
        }
        PollRecord record;
        record.node = n;
        record.peer = send.peer;
        record.poll = poll;
        if (b) record.a_cap = *b;
        record.sent = now();
        owner.polls.push_back(std::move(record));
        while (owner.polls.size() > 4096) owner.polls.pop_front();
    }
    /** §§6.1,6.3,6.4: every frame a node emits, against the independent encoder's rules. */
    void check_send(NodeId n, const Send &send, const Stats &after, const Stats &before, const oracle_wire::Parsed *inbound_poll) {
        auto &owner = node(n);
        const auto parsed = oracle_wire::parse(send.bytes);
        require(parsed.verdict == oracle_wire::Verdict::ok, "node emitted a frame the independent parser rejects");
        // §8.1 (v5.37, clarified by v5.38): a node that's off for its tip sends no poll. §6.4 steps 1 and 2 come first, so
        // a poll while the node has no tip, or one with another tip_context, draws REPLY_ABSTAIN(tip_mismatch), and only
        // then does an off node answer REPLY_ABSTAIN(resource_limited). A REPAIR_REQ runs the same two steps and then
        // gets no reply. The abstention echoes the request's header, so its tip is the request's.
        if (!owner.snowstorm_on) {
            require(!std::holds_alternative<oracle_wire::RepairReply>(*parsed.message), "a node off for its tip sent REPAIR_REPLY (v5.38 §8.1)");
            if (std::holds_alternative<oracle_wire::RepairReq>(*parsed.message)) return;
            const auto *abstain = std::get_if<oracle_wire::Abstain>(&*parsed.message);
            require(abstain != nullptr, "a node off for its tip sent something other than REPLY_ABSTAIN (§8.1)");
            const bool other_tip = !owner.has_tip || abstain->header.tip != owner.tip.context;
            const bool to_repair = inbound_poll != nullptr && inbound_poll->message && std::holds_alternative<oracle_wire::RepairReq>(*inbound_poll->message);
            if (to_repair) {
                require(other_tip && abstain->reason == oracle_wire::TIP_MISMATCH,
                        "a node off for its tip answered a REPAIR_REQ for its tip (v5.38 §8.1: no reply)");
            } else if (other_tip) {
                require(abstain->reason == oracle_wire::TIP_MISMATCH, "an off node's poll with no tip or another tip didn't draw tip_mismatch (v5.38 §§6.4, 8.1)");
            } else {
                require(abstain->reason == oracle_wire::RESOURCE_LIMITED, "an off node didn't answer a poll for its tip REPLY_ABSTAIN(resource_limited) (§8.1)");
            }
            return;
        }
        // §6.12: REPAIR_REQ and REPAIR_REPLY sit outside the round and its vote. Their rules are in T47-T51.
        if (std::holds_alternative<oracle_wire::RepairReq>(*parsed.message) || std::holds_alternative<oracle_wire::RepairReply>(*parsed.message)) return;
        if (const auto *poll = std::get_if<oracle_wire::Poll>(&*parsed.message)) {
            require(poll->header.tip == owner.tip.context, "POLL for a stale tip");
            // §6.11 step 3 [v5.44]: a freeze by adoption's proof poll is the one POLL at another epoch than the node's:
            // epoch k+1, prefix root and root both R, not this node's prefix or working root, one cell encoding B, the
            // round's A_cap without S. It goes out at a round end that froze nothing, so k is still the node's epoch.
            if (poll->header.epoch == after.epoch + 1) {
                check_proof_poll(n, send, *poll, after, before);
                return;
            }
            require(poll->header.epoch == after.epoch, "POLL epoch differs");
            require(poll->header.prefix == oracle_root(frozen_keys(owner, after)), "POLL prefix differs");
            require(!owner.largest_poll_id || poll->header.poll_id > *owner.largest_poll_id, "poll_id not strictly increasing");
            owner.largest_poll_id = poll->header.poll_id;
            std::set<std::uint64_t> a_cap(after.advertised_ids.begin(), after.advertised_ids.end());
            require(poll->set_size == a_cap.size(), "POLL set_size differs from |A|");
            auto root_set = frozen_keys(owner, after);
            for (const auto &key : working_of(after)) root_set.insert(key);
            // §8.5 (v5.37): a refused ID IN is in W unless one body per bucket keeps it out, so any subset of them may be.
            const auto refused = refused_in_keys(owner, after);
            const std::vector<TxKey> optional_keys(refused.begin(), refused.end());
            require(optional_keys.size() <= 8, "more refused IDs IN than the audit enumerates");
            bool root_ok = false;
            std::set<TxKey> in_root; // The refused keys the matching subset holds, so the IDs a MATCH proof covers.
            for (std::uint32_t mask = 0; !root_ok && mask < (1U << optional_keys.size()); ++mask) {
                auto with = root_set;
                for (std::size_t i = 0; i < optional_keys.size(); ++i) {
                    if (mask >> i & 1U) with.insert(optional_keys[i]);
                }
                // v5.39 §§3.1, 8.5: a refused ID conflicts with every other key of its TxId, so ρ never has two.
                bool twin = false;
                for (auto it = with.begin(); !twin && it != with.end() && std::next(it) != with.end(); ++it) twin = it->txid == std::next(it)->txid;
                if (twin && v539::outcome_has_txid) continue;
                root_ok = poll->root == oracle_root(with);
                if (root_ok) {
                    for (std::size_t i = 0; i < optional_keys.size(); ++i) {
                        if (mask >> i & 1U) in_root.insert(optional_keys[i]);
                    }
                }
            }
            require(root_ok, "POLL root differs from an independent recomputation of the working root");
            std::vector<std::uint64_t> indices;
            if (poll->mode != 1) {
                for (std::uint64_t i = 0; i < poll->cells.size(); ++i) indices.push_back(i);
            } else {
                indices = oracle_wire::probe_list(poll->set_size);
                indices.resize(poll->cells.size());
            }
            for (std::size_t i = 0; i < indices.size(); ++i) {
                require(poll->cells[i] == encoded_cell(a_cap, indices[i]), "POLL cell differs from the encoding of A");
            }
            PollRecord record;
            record.node = n;
            record.peer = send.peer;
            record.poll = *poll;
            record.a_cap = {a_cap.begin(), a_cap.end()};
            for (const auto &b : after.bodies) {
                if (b.body_class == BodyClass::active && b.effective_in) record.candidates.insert(b.item);
            }
            // §§5.1, 7.3: a refused ID IN is in W by key, so a peer agreeing with the root names its ID too.
            for (const auto &key : in_root) record.candidates.insert(id_under(owner, key.tx_hash));
            for (const auto &r : after.records) {
                if (r.recovery_epoch == after.epoch && !record.a_cap.contains(r.item)) record.pending.insert(r.item);
            }
            record.sent = now();
            owner.polls.push_back(std::move(record));
            while (owner.polls.size() > 4096) owner.polls.pop_front();
            return;
        }
        // A reply: it must answer the POLL being applied, with its header echoed.
        require(inbound_poll != nullptr && inbound_poll->message, "node emitted a reply outside a POLL");
        // §6.12: a refused repair request may draw an abstention, which echoes the request's header.
        if (const auto *request = std::get_if<oracle_wire::RepairReq>(&*inbound_poll->message)) {
            const auto *abstain = std::get_if<oracle_wire::Abstain>(&*parsed.message);
            require(abstain != nullptr && abstain->header == request->header, "a repair request drew a reply other than an echoing abstention");
            return;
        }
        const auto &asked = std::get<oracle_wire::Poll>(*inbound_poll->message);
        const auto header = std::visit(
            [](const auto &m) -> oracle_wire::Header {
                using T = std::decay_t<decltype(m)>;
                if constexpr (std::is_same_v<T, oracle_wire::Poll>) return {};
                else return m.header;
            },
            *parsed.message);
        require(header == asked.header, "a reply did not echo its POLL's header");
        if (std::holds_alternative<oracle_wire::Abstain>(*parsed.message)) return;
        // The selected state: active if the prefix is its own; else a retained record's E_e.
        std::set<std::uint64_t> raw;
        std::set<std::uint64_t> candidates;
        std::set<std::uint64_t> exclusions;
        const Root own_prefix = oracle_root(frozen_keys(owner, before));
        if (asked.header.prefix == own_prefix) {
            // A: the active bodies' IDs, and from v5.37 the refused IDs N (§5.1).
            raw.insert(before.advertised_ids.begin(), before.advertised_ids.end());
            candidates.insert(before.advertised_ids.begin(), before.advertised_ids.end());
            exclusions.insert(before.exclusions.begin(), before.exclusions.end());
            for (const auto id : exclusions) candidates.erase(id);
        } else {
            // Historical: membership comes from this host's ledger of Frozen output.
            const auto &frozen = owner.ledger.frozen;
            const auto batch = std::find_if(frozen.begin(), frozen.end(), [&](const Frozen &f) {
                return f.tip_generation == owner.generation && f.prefix_root == asked.header.prefix;
            });
            require(batch != frozen.end(), "a reply from a state with no retained record");
            for (const auto &member : batch->batch) raw.insert(id_under(owner, member.key.tx_hash));
            candidates = raw;
        }
        if (const auto *match = std::get_if<oracle_wire::Match>(&*parsed.message)) {
            const std::vector<std::uint64_t> ids(candidates.begin(), candidates.end());
            require(match->proof == o::candidate_proof(asked.nonce, ids), "REPLY_MATCH proof differs from the independent proof");
        } else if (const auto *diff = std::get_if<oracle_wire::Diff>(&*parsed.message)) {
            const std::vector<std::uint64_t> ids(raw.begin(), raw.end());
            require(diff->set_size == raw.size(), "REPLY_DIFF set_size differs");
            require(diff->basis_check == o::basis_check(asked.nonce, ids), "REPLY_DIFF basis_check differs");
            for (const auto id : diff->missing) require(raw.contains(id), "missing lists an ID the responder lacks");
            for (const auto id : diff->wanted) require(!raw.contains(id), "wanted lists an ID the responder holds");
            // §6.2: the sender's rule. A receiver accepts a longer valid form, so this is checked here.
            const std::vector<std::uint64_t> excluded(exclusions.begin(), exclusions.end());
            require(diff->encoding == o::capture::choose_encoding(ids, excluded), "REPLY_DIFF does not use the shortest encoding, ties to the lowest");
            const auto decoded = o::capture::decode_exclusions(diff->encoding, diff->exclusion_count, diff->payload, ids);
            require(decoded && *decoded == excluded, "REPLY_DIFF exclusions differ from X");
        } else if (const auto *reply = std::get_if<oracle_wire::Reply>(&*parsed.message)) {
            require(reply->set_size == raw.size(), "REPLY set_size differs");
            require(as_set(reply->exclusions) == exclusions, "REPLY exclusions differ from X");
            const auto &expected = encoded_prefix(raw, reply->cells.size());
            for (std::size_t i = 0; i < reply->cells.size(); ++i) require(reply->cells[i] == expected[i], "REPLY cells differ from the encoding of the raw set");
        }
    }
    void check_fetch(NodeId n, const FetchBody &f, const Stats &before, const Stats &after, const std::optional<FetchId> &answered) {
        auto &owner = node(n);
        require(!owner.largest_fetch_token || f.fetch_id > *owner.largest_fetch_token, "fetch token not monotonic across tips and connections");
        owner.largest_fetch_token = f.fetch_id;
        require(!as_set(after.rejected).contains(f.short_id), "fetch for a rejected ID");
        require(!as_set(after.local_rejected).contains(f.short_id), "fetch for a locally rejected ID");
        // §7.2: one operation per ID's record. §8.4: FINAL-out ends the record while its token is still
        // owed an outcome, and a later claim starts afresh, so only a record that was live before this
        // call, with its own token still in flight, makes a new fetch a second operation. An outcome
        // delivered by this very call has just ended that token, which is how a retry starts (§7.3).
        const auto previous = std::find_if(before.records.begin(), before.records.end(), [&](const RecordObservation &r) { return r.item == f.short_id; });
        if (previous != before.records.end() && previous->fetch_id && previous->fetch_id != answered) {
            const auto running = owner.fetches.find(*previous->fetch_id);
            require(running == owner.fetches.end() || running->second.awaiting, "a second in-flight fetch of one ID");
        }
        owner.fetches.emplace(f.fetch_id, FetchExpectation{f.peer, f.short_id, owner.tip.key, owner.generation, false});
    }

    // --- The one path into a node. --------------------------------------------------------
    Actions call_inner(NodeId n, const std::string &name, const Event &event) {
        auto &owner = node(n);
        const Time time = now();
        if (options.retain_transcript) transcript.input(n, time, event);
        std::optional<oracle_wire::Parsed> inbound, inbound_reply;
        std::optional<PeerId> sender;
        if (const auto *wire_message = std::get_if<WireMessage>(&event)) {
            auto parsed = oracle_wire::parse(wire_message->bytes);
            sender = wire_message->peer;
            if (parsed.verdict == oracle_wire::Verdict::ok && (std::holds_alternative<oracle_wire::Poll>(*parsed.message) || std::holds_alternative<oracle_wire::RepairReq>(*parsed.message))) inbound = std::move(parsed);
            else if (parsed.verdict == oracle_wire::Verdict::ok && std::holds_alternative<oracle_wire::Reply>(*parsed.message)) inbound_reply = std::move(parsed);
        }
        std::optional<Stats> before;
        if (full_observation()) before = owner.core->stats();
        // Keep the journal model in step, before the call, as a separate reading of the stream.
        feed_model(owner, event);
        Actions actions = owner.core->apply(event, time);
        // §6.7: a reply the node may retain, kept raw for the independent peel of a later rescue.
        if (inbound_reply) owner.reply_cells[*sender] = std::get<oracle_wire::Reply>(*inbound_reply->message).cells;
        owner.ledger.errors.push_back(owner.core->last_error());
        ++traffic.calls;
        if (full_observation()) {
            auto after = owner.core->stats();
            ++traffic.audits;
            // Frozen changes the journal model's archive view, so it comes before the set audit.
            bool froze = false, cut = false;
            for (const auto &action : actions) {
                if (const auto *f = std::get_if<Frozen>(&action)) {
                    check_frozen(n, *f, *before, after);
                    froze = true;
                }
                if (const auto *report = std::get_if<CutReport>(&action)) cut = cut || report->performed;
            }
            // v5.41 §5.4: "This draft's return step discards incumbency with item state for every body it returns",
            // the active and retired ones. A freeze keeps each incumbent (§5.5 step 2), and the rollover's cut then
            // returns nothing.
            if (cut && !froze) {
                std::set<o::Key> returned;
                for (const auto &b : before->bodies) {
                    if (b.body_class == BodyClass::active || b.body_class == BodyClass::retired) returned.insert(to_oracle(b.key));
                }
                owner.incumbents.forget(returned);
            }
            // v5.41 §7.1: a rescue in this call is a second frame, split from the first by independent peels.
            const auto rescued = rescue_frame(owner, sender, inbound_reply ? &*inbound_reply : nullptr, *before, after, cut);
            // The cut chose by the incumbents it saw, before its own selection's arrivals moved any.
            const auto incumbents_at_cut = advance_incumbents(owner, *before, after, froze, cut, name, rescued);
            check(n, after);
            check_decodes(n, after);
            // §8.1 (v5.37): a node off for its tip "performs no cut".
            if (!owner.snowstorm_on) require(after.counters.cuts_performed == before->counters.cuts_performed, "a cut on a tip that is off (§8.1)");
            require(actions.size() <= after.limits.max_actions, "too many actions in one call");
            for (const auto &action : actions) {
                if (const auto *send = std::get_if<Send>(&action)) {
                    require(send->bytes.size() <= MAX_MESSAGE_BYTES, "oversize Send");
                    check_send(n, *send, after, *before, inbound ? &*inbound : nullptr);
                } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                    const auto *outcome = std::get_if<BodyOutcome>(&event);
                    check_fetch(n, *fetch, *before, after, outcome ? std::optional<FetchId>{outcome->fetch_id} : std::nullopt);
                } else if (const auto *cut = std::get_if<CutReport>(&action)) {
                    check_cut(n, *cut, after, incumbents_at_cut);
                } else if (const auto *timer_at = std::get_if<ScheduleTimer>(&action)) {
                    require(timer_at->at >= time, "a timer scheduled in the past");
                }
            }
            Observation observation{n, time, name, std::move(*before), std::move(after), actions};
            if (observer) callback([&] { observer(observation); });
            if (options.retain_observations) {
                // An estimate from the Stats' row counts, enough to stop a runaway case.
                constexpr std::size_t row_bytes = 128;
                const auto rows = [](const Stats &s) { return s.bodies.size() + s.items.size() + s.records.size() + s.peers.size(); };
                observation_bytes += sizeof(Observation) + 2 * sizeof(Stats) + row_bytes * (rows(observation.before) + rows(observation.after));
                require(observation_bytes <= options.max_retained_observation_bytes,
                        "retained observations reached max_retained_observation_bytes: this case should use observe(), or keep fewer");
                observations.push_back(std::move(observation));
            }
        } else {
            for (const auto &action : actions) {
                if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                    // §7.7: no case here turns the gate on, so displace stays false everywhere.
                    require(!fetch->displace, "FetchBody.displace with evidence_gate off (§7.7)");
                    owner.fetches.emplace(fetch->fetch_id, FetchExpectation{fetch->peer, fetch->short_id, owner.tip.key, owner.generation, false});
                }
            }
        }
        if (action_observer) callback([&] { action_observer(n, time, name, actions); });
        return actions;
    }
    /** §7.3 Bounds (v5.38): "The core counts a refused ID as a tracked body toward M, and a frozen absent member until
     * it's admitted or the tip", and an admission past that count is beyond M: untracked, `capacity`. "Admitting a
     * refused ID's or an absent member's own body replaces its count." The journal model counts bodies only, so the
     * host adds this part, which it alone can't see, and an admission it makes beyond M stays out of the model. */
    bool beyond_m_by_n(const Node &owner, const TxKey &admitted) const {
        // No refused outcome ever sent and no absent member means no refused ID and nothing to add, so no snapshot.
        if (!owner.refused_sent && owner.absent.empty()) return false;
        const auto s = owner.core->stats();
        const auto ids = v537::refused_ids(s);
        if ((!ids || ids->empty()) && owner.absent.empty()) return false;
        std::size_t extra = 0;
        if (ids) {
            for (const auto id : *ids) {
                const auto *r = [&]() -> const RecordObservation * {
                    for (const auto &record : s.records) if (record.item == id) return &record;
                    return nullptr;
                }();
                if (r && r->expected_tx_hash && *r->expected_tx_hash == admitted.tx_hash && id == id_under(owner, admitted.tx_hash)) return false;
                ++extra;
            }
        }
        for (const auto &k : owner.absent) {
            if (k == admitted) return false;
            if (!owner.model->live().contains(to_oracle(k))) ++extra;
        }
        if (extra == 0) return false;
        const auto archived = std::any_of(s.bodies.begin(), s.bodies.end(), [&](const BodyObservation &b) { return b.key == admitted && b.body_class == BodyClass::frozen; });
        if (archived || owner.model->live().contains(to_oracle(admitted))) return false;
        return owner.model->live().size() + owner.model->archived_not_live() + extra >= owner.max_set_size;
    }
    /** §12: "An admission above a limit is a typed `capacity` error with no partial mutation", and its limits include
     * indexed spent inputs and inputs per body. The journal model counts M only, so the host keeps an admission past a
     * configured input limit out of it. Tracked bodies are the model's live ones and the archived ones that aren't live;
     * refused IDs and absent members have no inputs at the core (§3.1). A body already tracked is a readmission. */
    bool beyond_input_limits(const Node &owner, const TxHandle &tx) const {
        if (owner.max_indexed_inputs == 0 && owner.max_inputs_per_body == 0) return false;
        const auto key = key_of(tx);
        if (owner.model->live().contains(to_oracle(key))) return false;
        const auto inputs = tx->spent_inputs().size();
        if (owner.max_inputs_per_body != 0 && inputs > owner.max_inputs_per_body) return true;
        if (owner.max_indexed_inputs == 0) return false;
        std::size_t indexed = inputs;
        for (const auto &[k, body] : owner.model->live()) indexed += body.inputs.size();
        if (owner.model->archived_not_live() != 0) {
            for (const auto &b : owner.core->stats().bodies) {
                if (b.body_class != BodyClass::frozen || b.live) continue;
                if (b.key == key) return false;
                if (const auto found = owner.known.find(b.key); found != owner.known.end()) indexed += found->second->spent_inputs().size();
            }
        }
        return indexed > owner.max_indexed_inputs;
    }
    void feed_model(Node &owner, const Event &event) {
        const auto key = owner.tip.key;
        std::visit(
            [&](const auto &e) {
                using T = std::decay_t<decltype(e)>;
                if constexpr (std::is_same_v<T, TxAdmitted>) {
                    if (e.entry.tx) {
                        owner.known[key_of(e.entry.tx)] = e.entry.tx;
                        if (!beyond_input_limits(owner, e.entry.tx) && !beyond_m_by_n(owner, key_of(e.entry.tx))) owner.model->apply(o::journal::Admitted{to_oracle(e.entry.tx, e.entry.incarnation, key), e.seq});
                    }
                } else if constexpr (std::is_same_v<T, TxRemoved>) {
                    owner.model->apply(o::journal::Removed{to_oracle(e.key), e.incarnation, e.seq});
                } else if constexpr (std::is_same_v<T, TipChanged>) {
                    o::journal::TipSettled mark;
                    mark.context = e.context;
                    mark.seq = e.seq;
                    mark.disconnected = e.kind == TipChangeKind::disconnected;
                    for (const auto &survivor : e.surviving) {
                        owner.known[key_of(survivor.tx)] = survivor.tx;
                        mark.surviving.push_back(to_oracle(survivor.tx, survivor.incarnation, e.key));
                    }
                    owner.model->apply(mark);
                } else if constexpr (std::is_same_v<T, JournalOverflowed>) {
                    owner.model->apply(o::journal::Overflowed{e.context});
                } else if constexpr (std::is_same_v<T, MempoolResync>) {
                    o::journal::Resync resync;
                    resync.context = e.context;
                    resync.seq = e.seq;
                    for (const auto &member : e.entries) {
                        owner.known[key_of(member.tx)] = member.tx;
                        resync.entries.push_back(to_oracle(member.tx, member.incarnation, key));
                    }
                    owner.model->apply(resync);
                }
            },
            event);
    }
    void call(NodeId n, const std::string &name, const Event &event) {
        if (const auto *admitted = std::get_if<TxAdmitted>(&event)) node(n).admitted_at[key_of(admitted->entry.tx)] = now();
        // v5.39 §7.3: the audit keys a refused ID by the txid its refusal carried, whoever sent the outcome.
        if (const auto *outcome = std::get_if<BodyOutcome>(&event)) {
            if (outcome->status == BodyStatus::refused) node(n).refused_sent = true;
            const auto txid = v539::body_txid(*outcome);
            if (outcome->status == BodyStatus::refused && txid && outcome->body_tx_hash) node(n).refused_txid[*outcome->body_tx_hash] = *txid;
        }
        if (const auto *tip = std::get_if<TipChanged>(&event)) {
            for (const auto &entry : tip->surviving) node(n).admitted_at.try_emplace(key_of(entry.tx), now());
        }
        if (std::holds_alternative<TipChanged>(event)) {
            std::size_t d = 0;
            for (const auto &[peer, endpoint] : node(n).peers) d += endpoint.active && endpoint.counts_toward_d;
            // §8.1 (v5.44): on with any peer to poll.
            node(n).snowstorm_on = d != 0;
        }
        auto actions = call_inner(n, name, event);
        node(n).last_actions = actions;
        // §8.1 (v5.37): a tip that's off opens no round and freezes nothing.
        if (!node(n).snowstorm_on) {
            for (const auto &action : actions) {
                require(!std::holds_alternative<Frozen>(action), "a Frozen on a tip that is off (§8.1)");
                const auto *cut = std::get_if<CutReport>(&action);
                require(cut == nullptr || !cut->performed, "a cut on a tip that is off (§8.1)");
            }
        }
        node(n).last_call_at = now();
        for (const auto &action : actions) {
            if (options.retain_transcript) {
                transcript.action(n, now(), action);
                require(transcript.bytes().size() <= options.max_retained_transcript_bytes,
                        "the retained transcript reached max_retained_transcript_bytes");
            }
            position_ = static_cast<std::size_t>(&action - actions.data());
            std::visit([&](const auto &value) { dispatch(n, value); }, action);
        }
    }
    std::size_t position_{};
    void dispatch(NodeId n, const ScheduleTimer &t) {
        node(n).ledger.timers.push_back(t.at);
        const auto generation_time = checked_later(std::max(t.at, now()), 0);
        scheduler.enqueue(generation_time, [this, n] { call(n, "timer", TimerFired{}); }, Scheduler::Order::timer);
    }
    void dispatch(NodeId n, const Frozen &f) {
        node(n).ledger.frozen.push_back(f);
        node(n).ledger.frozen_at.push_back(now());
    }
    void dispatch(NodeId n, const PeerMisbehaved &m) { node(n).ledger.reports.push_back(m); }
    void dispatch(NodeId n, const ProtocolAnomaly &a) { node(n).ledger.anomalies.push_back(a); }
    void dispatch(NodeId n, const CutReport &r) {
        node(n).ledger.cuts.push_back(r);
        node(n).ledger.cut_at.push_back(now());
    }
    void dispatch(NodeId n, const HeldEvictable &e) { node(n).ledger.evictable.push_back(e); }
    /** §§1.3,6.11 v5.29: the host treats a withdrawn body as un-named. A template, so it compiles only where the
     * Action variant holds the type. */
    template <class W>
        requires std::is_same_v<W, HeldEvictableWithdrawn>
    void dispatch(NodeId n, const W &w) {
        node(n).ledger.withdrawn.push_back({w.key, w.incarnation, now(), position_});
    }

    // --- Wire transport, as in the v1 host. -----------------------------------------------
    void deliver(NodeId n, PeerId p, Bytes bytes, std::optional<DeliveryObservation> supplied = {}) {
        auto observed = supplied.value_or(DeliveryObservation{});
        if (!supplied) {
            observed = packet(n, p, true);
            delivery(observed, DeliveryStage::offered, ApplicationDisposition::not_applicable, bytes);
        }
        const auto it = node(n).peers.find(p);
        if (it == node(n).peers.end() || !it->second.active) {
            delivery(observed, DeliveryStage::arrived, ApplicationDisposition::canceled, bytes);
            ++traffic.dropped;
            if (options.retain_transcript) transcript.event(4, n, now(), bytes);
            return;
        }
        ++traffic.delivered;
        delivery(observed, DeliveryStage::arrived, ApplicationDisposition::delivered_to_core, bytes);
        call(n, "message", WireMessage{p, bytes});
    }
    const PollRecord *find_poll(const Node &owner, PeerId peer, ByteSpan bytes) const {
        const auto id = oracle_wire::poll_id_of(bytes);
        if (!id) return nullptr;
        for (auto it = owner.polls.rbegin(); it != owner.polls.rend(); ++it) {
            if (it->peer == peer && it->poll.header.poll_id == *id) return &*it;
        }
        return nullptr;
    }
    void dispatch(NodeId n, const Send &s) {
        ++node(n).ledger.sends;
        ++traffic.sent;
        traffic.bytes += s.bytes.size();
        auto observed = packet(n, s.peer, false);
        delivery(observed, DeliveryStage::offered, ApplicationDisposition::not_applicable, s.bytes);
        const auto it = node(n).peers.find(s.peer);
        if (it == node(n).peers.end() || !it->second.active) {
            delivery(observed, DeliveryStage::disconnected, ApplicationDisposition::canceled, s.bytes);
            ++traffic.dropped;
            return;
        }
        const auto ep = it->second;
        TransportDecision decision;
        if (transport_policy) {
            decision = transport({n, s.peer, false, n, ep.wire ? std::optional<NodeId>{} : std::optional<NodeId>{ep.remote},
                                  ep.wire ? std::optional<PeerId>{} : std::optional<PeerId>{ep.counterpart}, now(), s.bytes});
        } else {
            const auto drawn = draw_link(rng, ep.link.delay, ep.link.jitter, ep.link.loss_per_million);
            decision.delay = drawn.delay;
            decision.drop = drawn.drop;
        }
        const auto at = checked_later(now(), decision.delay);
        if (decision.drop) {
            delivery(observed, DeliveryStage::policy_drop, ApplicationDisposition::not_applicable, s.bytes);
            ++traffic.dropped;
            if (options.retain_transcript) transcript.event(4, n, now(), s.bytes);
            return;
        }
        delivery(observed, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, s.bytes, at);
        if (ep.wire) {
            scheduler.enqueue(at, [this, n, p = s.peer, bytes = s.bytes, observed] { arrive_at_wire_peer(n, p, bytes, observed); });
        } else {
            scheduler.enqueue(at, [this, remote = ep.remote, p = ep.counterpart, b = s.bytes, observed] { deliver(remote, p, b, observed); });
        }
    }
    void arrive_at_wire_peer(NodeId n, PeerId p, const Bytes &bytes, const DeliveryObservation &observed) {
        const auto it = node(n).peers.find(p);
        if (it == node(n).peers.end() || !it->second.active) {
            delivery(observed, DeliveryStage::arrived, ApplicationDisposition::canceled, bytes);
            ++traffic.dropped;
            return;
        }
        ++traffic.delivered;
        delivery(observed, DeliveryStage::arrived, it->second.handler ? ApplicationDisposition::served : ApplicationDisposition::not_applicable, bytes);
        if (!it->second.handler) return;
        const auto handler = it->second.handler; // A handler may not outlive a disconnect mid-call.
        const auto replies = handler({n, p, now(), bytes, find_poll(node(n), p, bytes)});
        for (auto reply : replies) {
            const auto ready = checked_later(now(), reply.delay);
            if (!transport_policy) {
                auto reverse = packet(n, p, true);
                reverse.parent_packet_id = observed.packet_id;
                delivery(reverse, DeliveryStage::offered, ApplicationDisposition::not_applicable, reply.bytes);
                delivery(reverse, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, reply.bytes, ready);
                scheduler.enqueue(ready, [this, n, p, b = std::move(reply.bytes), reverse] { deliver(n, p, b, reverse); });
                continue;
            }
            scheduler.enqueue(ready, [this, n, p, b = std::move(reply.bytes), parent = observed.packet_id] {
                auto reverse = packet(n, p, true);
                reverse.parent_packet_id = parent;
                delivery(reverse, DeliveryStage::offered, ApplicationDisposition::not_applicable, b);
                TransportDecision decision;
                if (transport_policy) decision = transport({n, p, true, std::nullopt, n, p, now(), b});
                const auto arrival = checked_later(now(), decision.delay);
                if (decision.drop) {
                    delivery(reverse, DeliveryStage::policy_drop, ApplicationDisposition::not_applicable, b);
                    ++traffic.dropped;
                    if (options.retain_transcript) transcript.event(4, n, now(), b);
                    return;
                }
                delivery(reverse, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, b, arrival);
                scheduler.enqueue(arrival, [this, n, p, b, reverse] { deliver(n, p, b, reverse); });
            });
        }
    }

    // --- Body service. --------------------------------------------------------------------
    ApplicationDisposition body_ownership(const BodyJob &job) const {
        const auto &fetch = job.fetch;
        if (now() >= fetch.deadline) return ApplicationDisposition::expired;
        const auto &requester = node(fetch.requester);
        if (job.terminal || requester.generation != job.requester_generation || requester.tip.context != fetch.tip) return ApplicationDisposition::stale;
        const auto endpoint = requester.peers.find(fetch.donor_peer);
        if (endpoint == requester.peers.end() || !endpoint->second.active) return ApplicationDisposition::canceled;
        if (fetch.donor) {
            const auto remote = node(*fetch.donor).peers.find(*job.donor_local_peer);
            if (remote == node(*fetch.donor).peers.end() || !remote->second.active || remote->second.remote != fetch.requester) return ApplicationDisposition::canceled;
        }
        const auto token = requester.fetches.find(fetch.token);
        if (token == requester.fetches.end() || token->second.awaiting) return ApplicationDisposition::stale;
        return ApplicationDisposition::not_applicable;
    }
    void validate_body_plan(const BodyJob &job, BodyResponsePlan &plan) {
        require(body_service_policy.has_value(), "body service policy disappeared during an operation");
        if (plan.bytes.size() > body_service_policy->max_payload_bytes || plan.result.result_delay != 0 || plan.service_delay < 0 || plan.result.admission_delay < 0) {
            throw std::invalid_argument("invalid bounded body service plan");
        }
        (void)checked_later(now(), plan.service_delay);
        (void)checked_later(now(), plan.result.admission_delay);
        auto &rule = plan.result;
        if (static_cast<unsigned>(rule.status) > static_cast<unsigned>(BodyStatus::held) || static_cast<unsigned>(rule.binding) > static_cast<unsigned>(BodyBinding::unbound)) {
            throw std::invalid_argument("invalid body service outcome enum");
        }
        if (!rule.body_tx_hash && rule.body) rule.body_tx_hash = rule.body->tx_hash();
        if (admits(rule.status)) {
            if (!rule.body) throw std::invalid_argument("admitted body service outcome lacks an actual body");
            if (o::short_id(job.fetch.key.k0, job.fetch.key.k1, rule.body->tx_hash()) != job.fetch.item) {
                rule.status = BodyStatus::invalid;
                rule.binding = BodyBinding::unbound;
                rule.deliver_admission = false;
            } else if (rule.body_tx_hash != rule.body->tx_hash()) {
                throw std::invalid_argument("body service expected hash differs from the actual admitted body");
            }
        }
        const bool requires_bound = admits(rule.status) || rule.status == BodyStatus::refused ||
                                    (rule.status == BodyStatus::invalid && rule.binding == BodyBinding::matched);
        if (requires_bound && (rule.binding != BodyBinding::matched || !rule.body_tx_hash ||
                               o::short_id(job.fetch.key.k0, job.fetch.key.k1, *rule.body_tx_hash) != job.fetch.item)) {
            throw std::invalid_argument("body service outcome is not bound to its request");
        }
    }
    void body_response_ready(const std::shared_ptr<BodyJob> &job, BodyResponsePlan plan) {
        if (body_ownership(*job) != ApplicationDisposition::not_applicable) return;
        const auto &fetch = job->fetch;
        TransportInput input;
        if (fetch.donor) {
            input.local_node = *fetch.donor;
            input.local_peer = *job->donor_local_peer;
            input.sender = *fetch.donor;
            input.receiver = fetch.requester;
            input.receiver_peer = fetch.donor_peer;
            job->response_packet = packet(input.local_node, input.local_peer, false, TrafficClass::body_response, fetch.token, fetch.item, fetch.tip);
        } else {
            input.local_node = fetch.requester;
            input.local_peer = fetch.donor_peer;
            input.from_wire_peer = true;
            input.receiver = fetch.requester;
            input.receiver_peer = fetch.donor_peer;
            job->response_packet = packet(fetch.requester, fetch.donor_peer, true, TrafficClass::body_response, fetch.token, fetch.item, fetch.tip);
        }
        job->response_packet.parent_packet_id = job->request_packet.packet_id;
        input.now = now();
        input.bytes = plan.bytes;
        input.traffic_class = TrafficClass::body_response;
        input.fetch_id = fetch.token;
        input.tip_context = fetch.tip;
        delivery(job->response_packet, DeliveryStage::offered, ApplicationDisposition::not_applicable, plan.bytes);
        const auto decision = transport(input);
        const auto arrival = checked_later(now(), decision.delay);
        if (!decision.drop && arrival < fetch.deadline && admits(plan.result.status) && plan.result.deliver_admission) {
            (void)checked_later(arrival, plan.result.admission_delay);
        }
        if (decision.drop) {
            delivery(job->response_packet, DeliveryStage::policy_drop, ApplicationDisposition::not_applicable, plan.bytes);
            return;
        }
        delivery(job->response_packet, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, plan.bytes, arrival);
        scheduler.enqueue(arrival, [this, job, plan = std::move(plan)] {
            const auto disposition = body_ownership(*job);
            delivery(job->response_packet, DeliveryStage::arrived, disposition == ApplicationDisposition::not_applicable ? ApplicationDisposition::served : disposition, plan.bytes);
            if (disposition != ApplicationDisposition::not_applicable) return;
            job->terminal = true;
            complete_body_result(job->fetch.requester, {job->fetch.donor_peer, job->fetch.item, job->fetch.token, {}}, plan.result, job->requester_generation, job->response_packet, false);
        });
    }
    void dispatch_body_service(NodeId n, const FetchBody &fetch) {
        const auto deadline = checked_later(now(), body_service_policy->timeout);
        auto job = std::make_shared<BodyJob>(active_body_jobs);
        job->fetch = {n, fetch.peer, {}, fetch.short_id, fetch.fetch_id, node(n).tip.context, node(n).tip.key, now(), deadline};
        job->requester_generation = node(n).generation;
        const auto endpoint = node(n).peers.find(fetch.peer);
        if (endpoint != node(n).peers.end() && !endpoint->second.wire) {
            job->fetch.donor = endpoint->second.remote;
            job->donor_local_peer = endpoint->second.counterpart;
        }
        // This deadline alone owns the terminal fallback, including canceled tokens.
        scheduler.enqueue(deadline, [this, job] {
            if (job->terminal) return;
            job->terminal = true;
            auto outcome = job->response_packet;
            if (!outcome.packet_id) {
                outcome.local_node = job->fetch.requester;
                outcome.local_peer = job->fetch.donor_peer;
                outcome.connection_generation = job->fetch.donor_peer;
                outcome.receiver = job->fetch.requester;
                outcome.sender = job->fetch.donor;
                outcome.parent_packet_id = job->request_packet.packet_id;
                outcome.fetch_id = job->fetch.token;
                outcome.item = job->fetch.item;
                outcome.tip = job->fetch.tip;
            }
            outcome.traffic_class = TrafficClass::body_result;
            delivery(outcome, DeliveryStage::terminal_timeout, ApplicationDisposition::expired, {}, {}, BodyStatus::not_found);
            BodyRule result;
            result.status = BodyStatus::not_found;
            result.binding = BodyBinding::unbound;
            result.result_delay = 0;
            result.deliver_admission = false;
            complete_body_result(job->fetch.requester, {job->fetch.donor_peer, job->fetch.item, job->fetch.token, {}}, result, job->requester_generation, outcome, true);
        });
        auto bytes = callback([&] { return body_service_policy->request_bytes(job->fetch); });
        if (bytes.size() > body_service_policy->max_payload_bytes) throw std::invalid_argument("body request payload exceeds the configured cap");
        job->request_packet = packet(n, fetch.peer, false, TrafficClass::body_request, fetch.fetch_id, fetch.short_id, job->fetch.tip);
        delivery(job->request_packet, DeliveryStage::offered, ApplicationDisposition::not_applicable, bytes);
        const auto ownership = body_ownership(*job);
        if (ownership != ApplicationDisposition::not_applicable) {
            delivery(job->request_packet, DeliveryStage::disconnected, ownership, bytes);
            return;
        }
        const TransportInput input{n, fetch.peer, false, n, job->fetch.donor, job->donor_local_peer, now(), bytes, TrafficClass::body_request, fetch.fetch_id, job->fetch.tip};
        const auto decision = transport(input);
        const auto arrival = checked_later(now(), decision.delay);
        if (decision.drop) {
            delivery(job->request_packet, DeliveryStage::policy_drop, ApplicationDisposition::not_applicable, bytes);
            return;
        }
        delivery(job->request_packet, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, bytes, arrival);
        scheduler.enqueue(arrival, [this, job, bytes = std::move(bytes)] {
            const auto disposition = body_ownership(*job);
            delivery(job->request_packet, DeliveryStage::arrived, disposition == ApplicationDisposition::not_applicable ? ApplicationDisposition::served : disposition, bytes);
            if (disposition != ApplicationDisposition::not_applicable) return;
            TxHandle available;
            if (job->fetch.donor) {
                for (const auto &[key, live] : node(*job->fetch.donor).live) {
                    if (o::short_id(job->fetch.key.k0, job->fetch.key.k1, key.tx_hash) == job->fetch.item) {
                        available = live.body;
                        break;
                    }
                }
            }
            auto response = callback([&] { return body_service_policy->serve({job->fetch, now(), available}); });
            validate_body_plan(*job, response);
            const auto ready = checked_later(now(), response.service_delay);
            scheduler.enqueue(ready, [this, job, response = std::move(response)]() mutable { body_response_ready(job, std::move(response)); });
        });
    }
    void dispatch(NodeId n, const FetchBody &f) {
        node(n).ledger.fetches.push_back(f);
        if (body_service_policy) {
            dispatch_body_service(n, f);
            return;
        }
        BodyRule rule;
        const auto found = rules.find({n, f.peer, f.short_id});
        if (found != rules.end()) {
            rule = found->second;
        } else {
            const auto endpoint = node(n).peers.find(f.peer);
            if (endpoint != node(n).peers.end() && endpoint->second.active && !endpoint->second.wire) {
                for (const auto &[key, live] : node(endpoint->second.remote).live) {
                    if (id_under(node(n), key.tx_hash) == f.short_id) {
                        rule.body = live.body;
                        break;
                    }
                }
            }
            if (!rule.body) {
                rule.status = BodyStatus::not_found;
                rule.binding = BodyBinding::unbound;
            }
        }
        // §1.5 item 2: the host checks the requested identity before any matched outcome.
        if (admits(rule.status)) {
            require(bool(rule.body), "an admitted body rule lacks a body");
            if (id_under(node(n), rule.body->tx_hash()) != f.short_id) {
                rule.status = BodyStatus::invalid;
                rule.binding = BodyBinding::unbound;
                rule.deliver_admission = false;
            }
        }
        const auto generation = node(n).generation;
        DeliveryObservation outcome;
        outcome.local_node = n;
        outcome.local_peer = f.peer;
        outcome.connection_generation = f.peer;
        outcome.receiver = n;
        const auto donor = node(n).peers.find(f.peer);
        if (donor != node(n).peers.end() && !donor->second.wire) outcome.sender = donor->second.remote;
        outcome.fetch_id = f.fetch_id;
        outcome.item = f.short_id;
        outcome.tip = node(n).tip.context;
        scheduler.enqueue(checked_later(now(), rule.result_delay), [this, n, f, rule, generation, outcome] { complete_body_result(n, f, rule, generation, outcome); });
    }
    /** §§1.5,7.3: exactly one outcome per token, even after a cancel, tip change or disconnect. */
    void complete_body_result(NodeId n, const FetchBody &f, const BodyRule &rule, std::uint64_t generation, DeliveryObservation outcome, bool timeout = false) {
        auto &owner = node(n);
        BodyOutcome result;
        result.fetch_id = f.fetch_id;
        result.status = rule.status;
        result.binding = rule.binding;
        result.body_tx_hash = rule.body_tx_hash;
        if (!result.body_tx_hash && rule.body) result.body_tx_hash = rule.body->tx_hash();
        {
            // §7.3 (v5.39): body_txid is required on refused rows and illegal on admitted, held and invalid ones.
            auto txid = rule.body_txid;
            if (!txid && rule.status == BodyStatus::refused) {
                if (rule.body) txid = rule.body->txid();
                else if (result.body_tx_hash) txid = refusal_txid(*result.body_tx_hash);
            }
            if (rule.omit_txid) txid.reset();
            v539::set_body_txid(result, txid);
            if (v539::outcome_has_txid && txid && rule.status == BodyStatus::refused && result.body_tx_hash) owner.refused_txid[*result.body_tx_hash] = *txid;
        }
        result.refusal = rule.refusal;
        result.conflict_outpoints = rule.conflict_outpoints;
        result.hold_scope = rule.hold_scope;
        // §8.5: a list can mark a body the audit can't see marked.
        if (rule.status == BodyStatus::refused && rule.refusal == RefusalReason::hold_limit) owner.marks_possible = true;
        const auto live = owner.fetches.find(f.fetch_id);
        const bool accepted = live != owner.fetches.end() && live->second.generation == owner.generation && !live->second.awaiting;
        // The host's admission is its own fact: a stale token does not unadmit a body (§7.4).
        const bool same_tip = generation == owner.generation;
        const bool actually_admits = same_tip && admits(rule.status) && rule.body;
        std::optional<TxKey> admitted_key;
        if (actually_admits) {
            admitted_key = key_of(rule.body);
            if (!owner.live.contains(*admitted_key)) {
                owner.live[*admitted_key] = {rule.body, owner.next_incarnation++, false, outcome};
                owner.known[*admitted_key] = rule.body;
            }
        }
        const auto notify = [this, n, rule, generation, admitted_key] {
            auto &target = node(n);
            if (!admitted_key || target.generation != generation) return;
            const auto found = target.live.find(*admitted_key);
            if (found == target.live.end() || found->second.notified) return;
            notify_admission(n, *admitted_key);
        };
        if (rule.admission_first && actually_admits && rule.deliver_admission) notify();
        if (accepted) {
            if (admits(rule.status)) live->second.awaiting = true;
            else owner.fetches.erase(live);
        }
        call(n, "body_result", result);
        outcome.traffic_class = TrafficClass::body_result;
        delivery(outcome, DeliveryStage::result_callback, accepted ? (timeout ? ApplicationDisposition::expired : ApplicationDisposition::delivered_to_core) : ApplicationDisposition::stale, {}, {}, result.status);
        if (actually_admits && rule.deliver_admission && !rule.admission_first) {
            scheduler.enqueue(checked_later(now(), rule.admission_delay), notify);
        }
    }
    void notify_admission(NodeId n, const TxKey &key) {
        auto &owner = node(n);
        auto &entry = owner.live.at(key);
        entry.notified = true;
        const auto pending_packet = entry.admission_packet;
        for (auto it = owner.fetches.begin(); it != owner.fetches.end();) {
            if (it->second.item == id_under(owner, key.tx_hash) && it->second.awaiting) it = owner.fetches.erase(it);
            else ++it;
        }
        call(n, "admit", TxAdmitted{AdmittedEntry{entry.body, entry.incarnation}, ++owner.seq});
        if (delivery_observer) {
            DeliveryObservation notification = pending_packet.value_or(DeliveryObservation{});
            notification.local_node = n;
            notification.traffic_class = TrafficClass::body_admission;
            notification.tip = owner.tip.context;
            notification.item = id_under(owner, key.tx_hash);
            delivery(notification, DeliveryStage::admission_callback, ApplicationDisposition::delivered_to_core, {}, {}, BodyStatus::admitted);
        }
    }
};

Host::Host(std::uint64_t seed, HostOptions options) : impl_(std::make_unique<Impl>(seed, options)) {}
Host::Host(std::uint64_t seed, std::size_t n, std::uint64_t m, HostOptions options) : Host(seed, options) {
    for (std::size_t i = 0; i < n; ++i) add_node(default_config(m, seed + i));
}
Host::~Host() = default;
void Host::settle() const {
    impl_->ensure_mutable();
    if (impl_->pending_tips.empty()) return;
    auto pending = std::move(impl_->pending_tips);
    impl_->pending_tips.clear();
    for (auto &[n, tip] : pending) const_cast<Host *>(this)->change_tip(n, std::move(tip));
}
NodeId Host::add_node(Config config, std::optional<TipSpec> tip) {
    impl_->ensure_mutable();
    const auto n = impl_->nodes.size();
    auto p = std::make_unique<Impl::Node>();
    if (!config.commitment) config.commitment = std::make_shared<TestCommitment>();
    p->commitment = std::dynamic_pointer_cast<const TestCommitment>(config.commitment);
    p->max_set_size = config.max_set_size;
    p->max_indexed_inputs = config.max_indexed_inputs;
    p->max_inputs_per_body = config.max_inputs_per_body;
    p->core = std::make_unique<SnowstormNode>(std::move(config));
    p->model = std::make_unique<o::journal::LiveSet>(p->max_set_size);
    impl_->nodes.push_back(std::move(p));
    if (tip) impl_->pending_tips.emplace_back(n, std::move(*tip));
    return n;
}
Connection Host::connect(NodeId a, NodeId b, LinkOptions l) {
    impl_->ensure_mutable();
    Connection c{a, b, impl_->next_peer, impl_->next_peer + 1};
    impl_->next_peer += 2;
    const bool counts = l.pollable && l.protocol_version == WIRE_VERSION;
    impl_->node(a).peers.emplace(c.left_peer, Impl::Endpoint{true, false, b, c.right_peer, l, {}, counts});
    impl_->node(b).peers.emplace(c.right_peer, Impl::Endpoint{true, false, a, c.left_peer, l, {}, counts});
    const PeerCaps caps{l.protocol_version, l.initial_rtt, l.pollable};
    impl_->call(a, "connect", PeerConnected{c.left_peer, caps});
    impl_->call(b, "connect", PeerConnected{c.right_peer, caps});
    return c;
}
PeerId Host::connect_wire(NodeId n, WireHandler h, LinkOptions l) {
    impl_->ensure_mutable();
    const auto p = impl_->next_peer++;
    impl_->node(n).peers.emplace(p, Impl::Endpoint{true, true, 0, 0, l, std::move(h), l.pollable && l.protocol_version == WIRE_VERSION});
    impl_->call(n, "connect_wire", PeerConnected{p, PeerCaps{l.protocol_version, l.initial_rtt, l.pollable}});
    return p;
}
void Host::disconnect(Connection c) {
    settle();
    disconnect_peer(c.left, c.left_peer);
    disconnect_peer(c.right, c.right_peer);
}
void Host::disconnect_peer(NodeId n, PeerId p) {
    settle();
    impl_->node(n).peers.at(p).active = false;
    auto &fetches = impl_->node(n).fetches;
    for (auto it = fetches.begin(); it != fetches.end();) {
        if (it->second.peer == p && !it->second.awaiting) it = fetches.erase(it);
        else ++it;
    }
    impl_->call(n, "disconnect", PeerDisconnected{p});
}
void Host::set_link(NodeId n, PeerId p, LinkOptions l) {
    impl_->ensure_mutable();
    require(l.delay >= 0 && l.jitter >= 0 && l.loss_per_million <= 1000000, "invalid link");
    impl_->node(n).peers.at(p).link = l;
}
void Host::set_link(Connection c, LinkOptions l) {
    impl_->ensure_mutable();
    set_link(c.left, c.left_peer, l);
    set_link(c.right, c.right_peer, l);
}
void Host::set_transport_policy(TransportPolicy policy) {
    impl_->ensure_mutable();
    if (*impl_->active_body_jobs) throw std::logic_error("transport policy replacement while body phases remain");
    if (impl_->body_service_policy && !policy) throw std::invalid_argument("body service requires a transport policy");
    impl_->transport_policy = std::move(policy);
}
void Host::set_body_service_policy(std::optional<BodyServicePolicy> policy) {
    impl_->ensure_mutable();
    if (*impl_->active_body_jobs) throw std::logic_error("body policy replacement while operation phases remain");
    if (policy && (!impl_->transport_policy || policy->timeout <= 0 || !policy->max_payload_bytes || policy->max_payload_bytes > 16 * 1024 * 1024 || !policy->request_bytes || !policy->serve)) {
        throw std::invalid_argument("invalid bounded body service policy");
    }
    impl_->body_service_policy = std::move(policy);
}
void Host::observe_delivery(std::function<void(const DeliveryObservation &)> observer) {
    impl_->ensure_mutable();
    impl_->delivery_observer = std::move(observer);
}
Incarnation Host::admit(NodeId n, TxHandle body) {
    settle();
    require(bool(body), "null body");
    auto &owner = impl_->node(n);
    const auto key = key_of(body);
    owner.known[key] = body;
    const auto existing = owner.live.find(key);
    if (existing != owner.live.end() && !existing->second.notified) {
        const auto incarnation = existing->second.incarnation;
        impl_->notify_admission(n, key);
        return incarnation;
    }
    const auto incarnation = owner.next_incarnation++;
    owner.live[key] = {body, incarnation, true};
    impl_->call(n, "admit", TxAdmitted{AdmittedEntry{body, incarnation}, ++owner.seq});
    return incarnation;
}
LatencyReport Host::latency_report(NodeId n) const {
    if (!impl_->callback_depth) settle();
    const auto &owner = impl_->node(n);
    LatencyReport report;
    std::set<TxKey> frozen;
    for (std::size_t i = 0; i < owner.ledger.frozen.size(); ++i) {
        for (const auto &entry : owner.ledger.frozen[i].batch) {
            frozen.insert(entry.key);
            const auto admitted = owner.admitted_at.find(entry.key);
            if (admitted != owner.admitted_at.end()) report.completed.push_back(owner.ledger.frozen_at[i] - admitted->second);
        }
    }
    const auto stats = owner.core->stats();
    for (const auto &body : stats.bodies) {
        if (!body.live || frozen.contains(body.key)) continue;
        if (body.body_class != BodyClass::open && body.body_class != BodyClass::active) continue;
        const auto admitted = owner.admitted_at.find(body.key);
        const auto age = admitted == owner.admitted_at.end() ? 0 : now() - admitted->second;
        (body.body_class == BodyClass::open ? report.open_ages : report.active_ages).push_back(age);
    }
    std::optional<Time> last_cut;
    for (std::size_t i = 0; i < owner.ledger.cuts.size(); ++i) {
        if (owner.ledger.cuts[i].performed) last_cut = owner.ledger.cut_at[i];
    }
    const bool frozen_since = last_cut && !owner.ledger.frozen_at.empty() && owner.ledger.frozen_at.back() >= *last_cut &&
                              owner.ledger.frozen.back().epoch == stats.epoch;
    if (last_cut && !frozen_since) report.unfinished_epoch_elapsed = now() - *last_cut;
    return report;
}
void Host::remove(NodeId n, const TxKey &key, RemovalReason reason) {
    settle();
    auto &owner = impl_->node(n);
    const auto it = owner.live.find(key);
    require(it != owner.live.end(), "removal of a body the host does not hold");
    // Preserve host callback order if a removal overtakes a delayed admission.
    if (!it->second.notified) impl_->notify_admission(n, key);
    const auto incarnation = owner.live.at(key).incarnation;
    owner.live.erase(key);
    impl_->call(n, "remove", TxRemoved{key, incarnation, reason, ++owner.seq});
}
void Host::remove_id(NodeId n, ShortId id, RemovalReason reason) {
    settle();
    std::vector<TxKey> keys;
    for (const auto &[key, live] : impl_->node(n).live) {
        if (impl_->id_under(impl_->node(n), key.tx_hash) == id) keys.push_back(key);
    }
    for (const auto &key : keys) remove(n, key, reason);
}
void Host::change_tip(NodeId n, TipSpec tip) {
    settle();
    auto &owner = impl_->node(n);
    ++owner.generation;
    owner.fetches.clear();
    owner.polls.clear();
    owner.overlay_roots.clear();
    owner.proof_root.reset();
    owner.known.clear();
    owner.has_tip = true;
    owner.absent.clear(); // §11.3: a tip clears O.
    owner.marks_possible = false; // §11.3: a tip clears marks and clocks.
    owner.incumbents.clear();     // v5.41 §8.5: an incumbent ends at tip reset.
    owner.incumbents_known = true;
    owner.tip_arrivals = true;    // v5.41 §8.5: the tip's bodies arrive in one event.
    std::map<TxKey, Impl::LiveBody> next;
    if (tip.surviving) {
        for (const auto &body : *tip.surviving) {
            const auto key = key_of(body);
            const auto old = owner.live.find(key);
            next[key] = {body, old != owner.live.end() ? old->second.incarnation : owner.next_incarnation++, true};
        }
    } else {
        for (auto &[key, live] : owner.live) next[key] = {live.body, live.incarnation, true};
    }
    owner.live = std::move(next);
    owner.tip = tip;
    TipChanged event;
    event.context = tip.context;
    event.key = tip.key;
    event.kind = tip.kind;
    event.seq = ++owner.seq;
    for (const auto &[key, live] : owner.live) {
        event.surviving.push_back({live.body, live.incarnation});
        owner.known[key] = live.body;
    }
    impl_->call(n, "tip", event);
}
void Host::overflow_journal(NodeId n) {
    settle();
    impl_->call(n, "overflow", JournalOverflowed{impl_->node(n).tip.context});
}
void Host::resync(NodeId n) {
    settle();
    auto &owner = impl_->node(n);
    MempoolResync event;
    event.context = owner.tip.context;
    // S is the current position; a body admitted but unnotified is in the capture.
    event.seq = ++owner.seq;
    for (auto &[key, live] : owner.live) {
        event.entries.push_back({live.body, live.incarnation});
        live.notified = true;
    }
    impl_->call(n, "resync", event);
}
Incarnation Host::admit_unnotified(NodeId n, TxHandle body) {
    settle();
    auto &owner = impl_->node(n);
    const auto key = key_of(body);
    owner.known[key] = body;
    const auto incarnation = owner.next_incarnation++;
    owner.live[key] = {std::move(body), incarnation, false};
    return incarnation;
}
void Host::remove_unnotified(NodeId n, const TxKey &key) {
    settle();
    impl_->node(n).live.erase(key);
}
JournalSeq Host::next_seq(NodeId n) { return ++impl_->node(n).seq; }
JournalSeq Host::last_seq(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).seq;
}
std::optional<Incarnation> Host::incarnation_of(NodeId n, const TxKey &key) const {
    if (!impl_->callback_depth) settle();
    const auto &live = impl_->node(n).live;
    const auto it = live.find(key);
    if (it == live.end()) return std::nullopt;
    return it->second.incarnation;
}
Actions Host::apply(NodeId n, const Event &event) {
    settle();
    impl_->call(n, "apply", event);
    // A test answering a token by hand completes it here too, so a later refetch is not mistaken
    // for a second operation. A rejected outcome leaves the token live, as it does in the core.
    if (const auto *outcome = std::get_if<BodyOutcome>(&event)) {
        auto &fetches = impl_->node(n).fetches;
        const auto live = fetches.find(outcome->fetch_id);
        if (live != fetches.end() && !live->second.awaiting && impl_->node(n).core->last_error() != ApiError::host_contract_error) {
            if (admits(outcome->status)) live->second.awaiting = true;
            else fetches.erase(live);
        }
    }
    return impl_->node(n).last_actions;
}
const Actions &Host::last_actions(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).last_actions;
}
Time Host::last_call_time(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).last_call_at;
}
void Host::cut_request(NodeId n) {
    settle();
    impl_->call(n, "cut_request", EpochCutRequest{});
}
void Host::body_rule(NodeId n, PeerId p, ShortId id, BodyRule rule) {
    impl_->ensure_mutable();
    impl_->rules[{n, p, id}] = std::move(rule);
}
void Host::clear_body_rule(NodeId n, PeerId p, ShortId id) {
    impl_->ensure_mutable();
    impl_->rules.erase({n, p, id});
}
void Host::send_wire(NodeId n, PeerId p, Bytes bytes, Time delay) {
    settle();
    const auto arrival = checked_later(now(), delay);
    auto packet = impl_->packet(n, p, true);
    impl_->delivery(packet, DeliveryStage::offered, ApplicationDisposition::not_applicable, bytes);
    impl_->delivery(packet, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, bytes, arrival);
    impl_->scheduler.enqueue(arrival, [this, n, p, b = std::move(bytes), packet] { impl_->deliver(n, p, b, packet); });
}
void Host::inject(NodeId n, PeerId p, ByteSpan bytes) {
    settle();
    impl_->deliver(n, p, Bytes(bytes.begin(), bytes.end()));
}
void Host::timer(NodeId n) {
    settle();
    impl_->call(n, "timer", TimerFired{});
}
bool Host::step() {
    settle();
    return impl_->scheduler.step();
}
void Host::advance_to(Time t, std::uint64_t max) {
    settle();
    impl_->scheduler.advance_to(t, max);
}
void Host::run_for(Time duration, std::uint64_t max) {
    settle();
    advance_to(checked_later(now(), duration), max);
}
bool Host::run_until(const std::function<bool(const Host &)> &predicate, Time deadline, std::uint64_t max) {
    settle();
    return impl_->scheduler.run_until([&] { return predicate(*this); }, deadline, max);
}
Time Host::now() const { return impl_->now(); }
std::size_t Host::size() const { return impl_->nodes.size(); }
std::size_t Host::pollable_peers(NodeId n) const {
    std::size_t d = 0;
    for (const auto &[peer, endpoint] : impl_->node(n).peers) d += endpoint.active && endpoint.counts_toward_d;
    return d;
}
Stats Host::stats(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).core->stats();
}
ApiError Host::last_error(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).core->last_error();
}
std::set<ShortId> Host::truth(NodeId n) const {
    if (!impl_->callback_depth) settle();
    std::set<ShortId> out;
    for (const auto &[key, live] : impl_->node(n).live) out.insert(impl_->id_under(impl_->node(n), key.tx_hash));
    return out;
}
std::vector<TxHandle> Host::bodies(NodeId n) const {
    if (!impl_->callback_depth) settle();
    std::vector<TxHandle> out;
    for (const auto &[key, live] : impl_->node(n).live) out.push_back(live.body);
    return out;
}
ShortId Host::id_of(NodeId n, const TxHandle &body) const {
    const auto key = impl_->key_ahead(n);
    return o::short_id(key.k0, key.k1, body->tx_hash());
}
ShortId Host::id_of(NodeId n, const TxHash &hash) const {
    const auto key = impl_->key_ahead(n);
    return o::short_id(key.k0, key.k1, hash);
}
ShortIdKey Host::key_of_tip(NodeId n) const {
    return impl_->key_ahead(n);
}
const NodeLedger &Host::ledger(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return impl_->node(n).ledger;
}
NodeLedger &Host::mutable_ledger(NodeId n) {
    settle();
    return impl_->node(n).ledger;
}
const std::vector<Observation> &Host::observations() const {
    if (!impl_->callback_depth) settle();
    require(impl_->options.retain_observations, "observations() read without retain_observations");
    return impl_->observations;
}
std::size_t Host::observation_count() const {
    if (!impl_->callback_depth) settle();
    return impl_->observations.size();
}
const Transcript &Host::transcript() const {
    if (!impl_->callback_depth) settle();
    require(impl_->options.retain_transcript, "transcript() read without retain_transcript");
    return impl_->transcript;
}
const Traffic &Host::traffic() const {
    if (!impl_->callback_depth) settle();
    return impl_->traffic;
}
const TestCommitment &Host::commitment(NodeId n) const {
    if (!impl_->callback_depth) settle();
    const auto &commitment = impl_->node(n).commitment;
    require(bool(commitment), "this node was not given a TestCommitment");
    return *commitment;
}
const o::journal::LiveSet &Host::journal_model(NodeId n) const {
    if (!impl_->callback_depth) settle();
    return *impl_->node(n).model;
}
void Host::observe(std::function<void(const Observation &)> f) {
    impl_->ensure_mutable();
    if (!impl_->full_observation()) throw std::logic_error("Stats observation is disabled in simulation observation mode");
    impl_->observer = std::move(f);
}
void Host::observe_actions(std::function<void(NodeId, Time, std::string_view, std::span<const Action>)> f) {
    impl_->ensure_mutable();
    impl_->action_observer = std::move(f);
}
void Host::audit() const {
    if (!impl_->callback_depth) settle();
    if (!impl_->full_observation()) throw std::logic_error("simulation observation cannot be audited retroactively");
    for (NodeId n = 0; n < size(); ++n) impl_->check(n, stats(n));
}
bool Host::equal_truth() const {
    if (!impl_->callback_depth) settle();
    if (size() == 0) return true;
    const auto first = truth(0);
    for (NodeId n = 1; n < size(); ++n) {
        if (truth(n) != first) return false;
    }
    return true;
}
void Host::relax_constraint_audit(NodeId n) { impl_->node(n).relaxed = true; }
std::optional<PollRecord> Host::last_poll(NodeId n, PeerId p) const {
    if (!impl_->callback_depth) settle();
    const auto &polls = impl_->node(n).polls;
    for (auto it = polls.rbegin(); it != polls.rend(); ++it) {
        if (it->peer == p) return *it;
    }
    return std::nullopt;
}
std::optional<PollRecord> Host::poll_record(NodeId n, PeerId p, PollId id) const {
    if (!impl_->callback_depth) settle();
    const auto &polls = impl_->node(n).polls;
    for (auto it = polls.rbegin(); it != polls.rend(); ++it) {
        if (it->peer == p && it->poll.header.poll_id == id) return *it;
    }
    return std::nullopt;
}
} // namespace snowstorm::v2::test
