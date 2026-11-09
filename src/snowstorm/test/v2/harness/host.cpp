// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "host.h"
#include "stats_v527.h"
#include <cstdio>
#include <cstdlib>
#include "../oracle/capture_model.h"
#include "../oracle/common.h"
#include "../oracle/constraint_model.h"
#include "../oracle/cut_model.h"
#include "../oracle/set_class_model.h"
#include "../oracle/vote_model.h"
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
        std::map<TxKey, LiveBody> live;
        std::map<TxKey, TxHandle> known;   // Every handle seen in this generation, frozen or not.
        std::map<TxKey, Time> admitted_at; // When the host last delivered each body's TxAdmitted.
        std::map<PeerId, Endpoint> peers;
        std::uint64_t generation{};
        std::uint64_t max_set_size{};
        Incarnation next_incarnation{1};
        JournalSeq seq{};
        std::map<FetchId, FetchExpectation> fetches;
        std::optional<FetchId> largest_fetch_token;
        std::optional<PollId> largest_poll_id;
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
        /** §6.11: the yield root of the trial round whose polls were sent last, if the last round was a trial. */
        std::optional<Root> trial_root;
        /** §6.11 (v5.29, v5.30): the harness's own reading of catch-up rounds, to recompute W_y each round. */
        struct YieldWatch {
            bool round_open{}, catchup{}, trial{};
            Time round_start{};
            std::uint32_t threshold{};
            std::set<PollId> polls;
            /** One entry per decoded mode=2 reply of an ordinary round: its committed positives. */
            std::vector<std::set<std::uint64_t>> listings;
            std::set<PollId> counted;
            /** A reply this round that the harness couldn't read, so the round's support is unknown. */
            bool listings_unknown{};
            /** Verified yield matches of a trial round, and whether a match couldn't be verified. */
            unsigned matches{};
            bool matches_unknown{};
            /** The plan and expected proof of the open trial round; empty when not recomputed. */
            std::optional<o::set_class::YieldPlan> plan;
            std::vector<std::uint64_t> proof_ids;
            /** The last trial round's plan, for the yield that follows it. */
            std::optional<o::set_class::YieldPlan> last_trial_plan;
            /** What the rounds so far leave: nullopt where unknown. */
            std::optional<bool> previous_failed_trial{false};
            std::optional<std::set<std::uint64_t>> supported{std::set<std::uint64_t>{}};
            /** S1: earlier yields of this tip. */
            std::map<std::uint64_t, o::vote::yield::Direction> directions;
            bool directions_unknown{};
            std::uint64_t yields{};
            /** The root a mode=2 POLL of the open round must carry; empty where the harness can't say. */
            std::optional<Root> expected_root;
            /** What the expectation came from, for a failure message. */
            std::string basis;
        };
        YieldWatch yield;
        mutable std::optional<o::constraint::Result> evaluation;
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
    /** Lowest K any audited call saw. SNOWSTORM_TEST_REPORT_K prints it, to list which cases run at small K. */
    std::uint32_t lowest_k{};
    ~Impl() {
        if (lowest_k != 0 && std::getenv("SNOWSTORM_TEST_REPORT_K")) std::fprintf(stderr, "LOWEST_K %u\n", lowest_k);
    }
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
    std::set<TxKey> working_of(const Stats &s) const {
        std::set<TxKey> out;
        for (const auto &b : s.bodies) {
            if (b.body_class == BodyClass::active && b.effective_in) out.insert(b.key);
        }
        return out;
    }
    /** §6.11: the oracle's yield inputs, read from an observed state. Marks aren't reported, so a
     * caller asks only where none can apply. */
    o::set_class::YieldState yield_state_of(const Node &owner, const Stats &s) const {
        namespace sc = o::set_class;
        sc::YieldState state;
        for (const auto &b : s.bodies) {
            sc::Tracked t;
            t.body = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
            t.cls = b.body_class == BodyClass::open ? sc::Class::open
                    : b.body_class == BodyClass::active ? sc::Class::active
                    : b.body_class == BodyClass::retired ? sc::Class::retired
                                                        : sc::Class::frozen;
            t.live = b.live;
            state.bodies[t.body.key] = t;
        }
        for (const auto &item : s.items) {
            sc::Item i;
            i.stored_in = item.preference == Preference::in;
            i.count_in = item.count_in;
            i.count_out = item.count_out;
            i.finality = item.finality == Finality::final_in ? o::constraint::Final::in
                         : item.finality == Finality::final_out ? o::constraint::Final::out
                                                                : o::constraint::Final::none;
            state.items[item.item] = i;
        }
        if (const auto markers = v527::final_out_markers(s)) state.markers.insert(markers->begin(), markers->end());
        state.directions = owner.yield.directions;
        return state;
    }
    /** §6.11: a mode=2 reply to a poll of the open round, and the IDs it lists as committed positives: the
     * responder's decoded set, less the IDs its exclusion list names (v5.31, B5). A REPLY_DIFF is decoded when
     * its lists, basis check and exclusions agree with the poll's capture, and its set is (A_cap \ wanted) ∪
     * missing. A fallback REPLY is decoded when an independent peel against the capture's reference completes,
     * and its set is the reference less the peel's negatives, with its positives. A partly decoded reply lists
     * nothing. An ID the poller already holds counts when the responder's set holds it: an active in-rival is
     * never a peel positive, and §6.11 names active in-rivals as candidates. */
    std::optional<std::set<std::uint64_t>> decoded_listing(const PollRecord &record, const oracle_wire::Message &message, bool &unreadable) const {
        std::set<std::uint64_t> a_cap(record.a_cap.begin(), record.a_cap.end());
        if (std::holds_alternative<oracle_wire::Match>(message)) return std::set<std::uint64_t>{};
        if (const auto *diff = std::get_if<oracle_wire::Diff>(&message)) {
            if (!o::capture::diff_lists_consistent(a_cap, diff->wanted, diff->missing, diff->set_size)) return std::nullopt;
            std::set<std::uint64_t> raw = a_cap;
            for (const auto id : diff->wanted) raw.erase(id);
            raw.insert(diff->missing.begin(), diff->missing.end());
            const std::vector<std::uint64_t> ids(raw.begin(), raw.end());
            if (diff->basis_check != o::basis_check(record.poll.nonce, ids)) return std::nullopt;
            const auto excluded = o::capture::decode_exclusions(diff->encoding, diff->exclusion_count, diff->payload, o::capture::basis(a_cap, diff->wanted, diff->missing));
            if (!excluded) return std::nullopt;
            for (const auto id : *excluded) raw.erase(id);
            return raw;
        }
        if (const auto *reply = std::get_if<oracle_wire::Reply>(&message)) {
            std::set<std::uint64_t> ref = a_cap;
            ref.insert(record.pending.begin(), record.pending.end());
            std::vector<std::uint64_t> indices;
            for (std::uint64_t i = 0; i < reply->cells.size(); ++i) indices.push_back(i);
            const auto peeled = o::capture::peel(reply->cells, indices, ref);
            if (peeled.complete) {
                auto listed = ref;
                for (const auto id : peeled.complete->negative) listed.erase(id);
                listed.insert(peeled.complete->positive.begin(), peeled.complete->positive.end());
                for (const auto id : reply->exclusions) listed.erase(id);
                return listed;
            }
            unreadable = true;
            return std::nullopt;
        }
        return std::nullopt;
    }
    /** §6.11 (v5.29, v5.30): follows catch-up rounds, recomputing W_y from the latest ordinary round's decoded
     * listings with set_class_model's plan, so the root a round's mode=2 polls must carry is known before
     * they're checked. Runs after the call, before its Sends are checked. */
    void watch_rounds(NodeId n, const Event &event, const Stats &after, const Actions &actions) {
        auto &owner = node(n);
        auto &w = owner.yield;
        if (std::holds_alternative<TipChanged>(event)) {
            w = Node::YieldWatch{};
        }
        const bool same_round = after.round.open && w.round_open && after.round.start == w.round_start;
        // A reply to a poll of the open round.
        if (const auto *message = std::get_if<WireMessage>(&event); message && w.round_open) {
            const auto parsed = oracle_wire::parse(message->bytes);
            const auto *record = find_poll(owner, message->peer, message->bytes);
            if (parsed.verdict == oracle_wire::Verdict::ok && record && record->poll.mode == 2 && w.polls.contains(record->poll.header.poll_id) &&
                !w.counted.contains(record->poll.header.poll_id) && !std::holds_alternative<oracle_wire::Abstain>(*parsed.message) &&
                !std::holds_alternative<oracle_wire::Poll>(*parsed.message)) {
                const auto poll_id = record->poll.header.poll_id;
                std::optional<SlotObservation> slot;
                if (same_round) {
                    for (const auto &entry : after.round.slots) {
                        if (entry.poll_id == poll_id) slot = entry;
                    }
                }
                const bool node_voted = slot && slot->state == SlotState::voted;
                if (w.trial) {
                    if (const auto *match = std::get_if<oracle_wire::Match>(&*parsed.message)) {
                        if (w.plan) {
                            const bool verified = match->proof == o::candidate_proof(record->poll.nonce, w.proof_ids);
                            if (slot) require(slot->root_match == verified, "a trial's yield match differs from the proof over IDs(O ∪ W_y)");
                            if (verified) ++w.matches;
                        } else if (slot) {
                            if (slot->root_match) ++w.matches;
                        } else {
                            w.matches_unknown = true;
                        }
                        w.counted.insert(poll_id);
                    }
                } else if (w.catchup) {
                    bool unreadable = false;
                    const auto listing = decoded_listing(*record, *parsed.message, unreadable);
                    if (listing && (!slot || node_voted)) {
                        w.listings.push_back(*listing);
                        w.counted.insert(poll_id);
                    } else if (!listing && (unreadable ? (!slot || node_voted) : node_voted)) {
                        w.listings_unknown = true;
                    }
                }
            }
        }
        // A yield at a trial's round end: its directions, for S1.
        if (const auto counters = v527::yield_counters(after); counters && counters->yields != w.yields) {
            if (w.last_trial_plan && counters->yields == w.yields + 1) {
                for (const auto id : w.last_trial_plan->ready) w.directions[id] = o::vote::yield::Direction::in;
                for (const auto id : w.last_trial_plan->followers) w.directions[id] = o::vote::yield::Direction::in;
                for (const auto &key : w.last_trial_plan->rivals) {
                    for (const auto &b : after.bodies) {
                        if (to_oracle(b.key) == key) w.directions[b.item] = o::vote::yield::Direction::out;
                    }
                }
            } else {
                w.directions_unknown = true;
            }
            w.yields = counters->yields;
        }
        if (same_round || (!after.round.open && !w.round_open)) return;
        // The open round ended: what it leaves.
        if (w.round_open) {
            if (w.trial) {
                w.previous_failed_trial = w.matches_unknown ? std::nullopt : std::optional<bool>(w.matches < w.threshold);
                w.last_trial_plan = w.plan;
            } else if (w.catchup) {
                w.previous_failed_trial = false;
                if (w.listings_unknown) {
                    w.supported = std::nullopt;
                } else {
                    std::map<std::uint64_t, std::uint32_t> listed;
                    for (const auto &listing : w.listings) {
                        for (const auto id : listing) ++listed[id];
                    }
                    std::set<std::uint64_t> supported;
                    for (const auto &[id, count] : listed) {
                        if (count >= w.threshold) supported.insert(id);
                    }
                    w.supported = std::move(supported);
                }
            } else {
                w.previous_failed_trial = false;
                w.supported = std::set<std::uint64_t>{};
            }
        }
        w.round_open = false;
        w.trial = false;
        w.plan.reset();
        w.expected_root.reset();
        w.basis.clear();
        owner.trial_root.reset();
        if (!after.round.open) return;
        // A round opened in this call.
        w.round_open = true;
        w.round_start = after.round.start;
        w.threshold = after.round.threshold;
        w.polls.clear();
        w.counted.clear();
        w.listings.clear();
        w.listings_unknown = false;
        w.matches = 0;
        w.matches_unknown = false;
        for (const auto &slot : after.round.slots) w.polls.insert(slot.poll_id);
        w.catchup = std::any_of(actions.begin(), actions.end(), [](const Action &action) {
            const auto *send = std::get_if<Send>(&action);
            if (!send) return false;
            const auto parsed = oracle_wire::parse(send->bytes);
            const auto *poll = parsed.verdict == oracle_wire::Verdict::ok ? std::get_if<oracle_wire::Poll>(&*parsed.message) : nullptr;
            return poll && poll->mode == 2;
        });
        if (!w.catchup) return;
        auto root_set = keys_of_class(after, BodyClass::frozen);
        const auto prefix = root_set;
        for (const auto &key : working_of(after)) root_set.insert(key);
        const Root working = oracle_root(root_set);
        // §6.11: a trial needs catch-up, no live root run, a ready candidate (v5.31), a yield root other than the
        // working root, and a previous round that wasn't a trial without success.
        const bool may_trial = after.root_run_length == 0 && w.previous_failed_trial == std::optional<bool>(false);
        // §8.5's adoption of a bucket's other body isn't modelled here, as in the set audit.
        std::map<ShortId, unsigned> bucket_sizes;
        for (const auto &b : after.bodies) {
            if (b.body_class == BodyClass::active) ++bucket_sizes[b.item];
        }
        const bool buckets = std::any_of(bucket_sizes.begin(), bucket_sizes.end(), [](const auto &entry) { return entry.second > 1; });
        if (w.supported && w.supported->empty()) {
            // No candidates: W_y is W, and no trial is due.
            w.expected_root = working;
            w.basis = "nothing supported in the latest ordinary round";
        } else if (w.supported && !owner.marks_possible && !owner.relaxed && !buckets && after.counters.contested_sets == 0 && !w.directions_unknown &&
                   w.previous_failed_trial) {
            const auto plan = o::set_class::plan_yield(yield_state_of(owner, after), *w.supported);
            std::set<TxKey> yield_set;
            for (const auto &key : prefix) yield_set.insert(key);
            for (const auto &key : plan.yield_working) yield_set.insert({key.txid, key.hash});
            const Root yield_root = oracle_root(yield_set);
            // v5.31 (C1): a trial also needs a ready candidate.
            w.trial = may_trial && !plan.ready.empty() && yield_root != working;
            w.basis = "supported " + std::to_string(w.supported->size()) + " candidates " + std::to_string(plan.candidates.size()) + " ready " +
                      std::to_string(plan.ready.size()) + " followers " + std::to_string(plan.followers.size()) + " rivals " + std::to_string(plan.rivals.size()) +
                      " W_y " + std::to_string(plan.yield_working.size()) + (yield_root == working ? " (the working root)" : "") + " live run " +
                      std::to_string(after.root_run_length) + " after failed trial " + std::to_string(!may_trial);
            w.expected_root = w.trial ? yield_root : working;
            if (w.trial) {
                std::set<std::uint64_t> prefix_ids, yield_ids;
                for (const auto &b : after.bodies) {
                    if (b.body_class == BodyClass::frozen) prefix_ids.insert(b.item);
                    if (plan.yield_working.contains(to_oracle(b.key))) yield_ids.insert(b.item);
                }
                w.proof_ids = o::capture::trial_proof_ids(prefix_ids, yield_ids);
                w.plan = plan;
            }
        } else {
            // Unknown support: the poll check only requires a trial to be possible.
            w.basis = std::string("not recomputed:") + (!w.supported ? " support unknown" : "") + (owner.marks_possible ? " marks" : "") +
                      (owner.relaxed ? " relaxed" : "") + (buckets ? " buckets" : "") + (after.counters.contested_sets != 0 ? " contested" : "") +
                      (w.directions_unknown ? " directions unknown" : "") + (!w.previous_failed_trial ? " previous round unknown" : "");
            bool other = false;
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (!send) continue;
                const auto parsed = oracle_wire::parse(send->bytes);
                const auto *poll = parsed.verdict == oracle_wire::Verdict::ok ? std::get_if<oracle_wire::Poll>(&*parsed.message) : nullptr;
                if (poll && poll->mode == 2 && poll->root != working) other = true;
            }
            w.trial = other;
            if (other) require(after.root_run_length == 0 && w.previous_failed_trial != std::optional<bool>(true), "a trial round with a live root run, or right after a trial without success");
            if (!other) w.expected_root = working;
        }
        if (std::getenv("SNOWSTORM_TEST_REPORT_YIELD")) std::fprintf(stderr, "YIELD_ROUND %s trial=%d %s\n", w.expected_root ? "recomputed" : "unknown", static_cast<int>(w.trial), w.basis.c_str());
        if (w.trial) {
            for (const auto &action : actions) {
                const auto *send = std::get_if<Send>(&action);
                if (!send) continue;
                const auto parsed = oracle_wire::parse(send->bytes);
                const auto *poll = parsed.verdict == oracle_wire::Verdict::ok ? std::get_if<oracle_wire::Poll>(&*parsed.message) : nullptr;
                if (poll && poll->mode == 2) owner.trial_root = poll->root;
            }
        }
    }
    std::vector<o::Body> frozen_bodies(const Node &owner, const Stats &s) const {
        std::vector<o::Body> out;
        for (const auto &b : s.bodies) {
            if (b.body_class == BodyClass::frozen) out.push_back(to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key));
        }
        return out;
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
        require(as_set(s.advertised_ids) == advertised, "A differs from active bodies");
        std::set<ShortId> x = advertised;
        for (const auto id : working) x.erase(id);
        require(as_set(s.exclusions) == x, "X differs from A minus IDs(W)");
        const auto probation = as_set(s.probation);
        std::set<ShortId> reference = advertised;
        for (const auto &r : s.records) {
            const bool current = r.recovery_epoch == s.epoch;
            const bool in_p = current && !advertised.contains(r.item);
            if (in_p && !probation.contains(r.item)) reference.insert(r.item);
            require(!in_p || r.in_reference == !probation.contains(r.item), "record's reference bit is wrong");
            require(current || !r.in_reference, "a dormant record is in Ref");
            require(r.donors.size() <= s.limits.max_donors_per_id, "too many donors on a record");
            require(!r.fetch_id || r.state != RecordState::final_in_waiting, "a FINAL-in wait has an operation in flight");
        }
        require(as_set(s.reference) == reference, "Ref differs from A plus Pending less probation");
        require(s.idle == working.empty(), "idle differs from W being empty");
        // §8.5, against the brute-force model.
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
            if (!owner.evaluation || owner.evaluation_generation != owner.generation || owner.evaluation_input != input) {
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
                // §8.5: a retired member removes its set's stored-OUT candidates.
                o::constraint::Context context;
                for (const auto &b : s.bodies) {
                    if (b.body_class == BodyClass::retired) context.retired.insert(to_oracle(b.key));
                }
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
            if (s.counters.contested_sets != 0 || owner.marks_possible || buckets) {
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
                    require(b.blocked_by_conflict == evaluated.blocked_by_conflict.contains(to_oracle(b.key)), "conflict flag differs from §8.5");
                    require(b.blocked_by_dependency == evaluated.blocked_by_dependency.contains(to_oracle(b.key)), "dependency flag differs from §8.5");
                }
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
            require(s.prefix_root == oracle_root(keys_of_class(s, BodyClass::frozen)), "prefix root differs from frozen membership");
        }
        // §12: limits.
        const auto &l = s.limits;
        require(s.records.size() <= l.max_pending, "P exceeded");
        require(s.items.size() <= l.max_item_records, "item records exceeded");
        require(s.bodies.size() <= l.max_set_size, "tracked bodies exceed M");
        require(s.probation.size() <= l.max_failure_marks && s.rejected.size() <= l.max_failure_marks &&
                    s.local_rejected.size() <= l.max_failure_marks, "a mark table exceeded F");
        require(s.batches.size() <= l.max_batches, "batches exceeded");
        require(s.round.slots.size() <= s.latched_k, "more slots than K");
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
    /** §5.4: the outcome of any performed cut, against the selection model. `reset` is set when
     * the call also rolled over or reset the tip, which leave no kept bodies. */
    void check_cut(NodeId n, const CutReport &report, const Stats &before, const Stats &after, bool reset) const {
        const auto &owner = node(n);
        require(report.epoch == after.epoch, "CutReport epoch differs");
        if (!report.performed) {
            require(report.selected == 0 && report.deferred == 0, "a declined cut selected something");
            return;
        }
        // §5.4 v5.28 (the owner's decision on Q1): an idle cut keeps every active and retired
        // body. A body active both before and after an idle cut was kept; the rest of the active
        // bodies after it are what the cut made active. Retired bodies are parents only, and
        // their IDs and FINAL-out items' IDs fail condition 4.
        std::set<TxKey> kept;
        std::set<std::uint64_t> final_out_ids;
        if (!reset) {
            for (const auto &b : before.bodies) {
                if (b.body_class == BodyClass::active) kept.insert(b.key);
            }
            for (const auto &item : before.items) {
                if (item.finality == Finality::final_out) final_out_ids.insert(item.item);
            }
        }
        for (const auto &item : after.items) {
            if (item.finality == Finality::final_out) final_out_ids.insert(item.item);
        }
        // §8.4 v5.28: a FINAL-out marker's ID fails condition 4 too. A rollover or tip ends markers.
        if (!reset) {
            for (const auto *s : {&before, &after}) {
                if (const auto markers = v527::final_out_markers(*s)) final_out_ids.insert(markers->begin(), markers->end());
            }
        }
        std::vector<o::Body> open, prefix, retired, kept_active;
        std::set<TxKey> active;
        for (const auto &b : after.bodies) {
            const auto body = to_oracle(handle_of(owner, b.key), b.incarnation, owner.tip.key);
            if (b.body_class == BodyClass::open) open.push_back(body);
            else if (b.body_class == BodyClass::frozen) prefix.push_back(body);
            else if (b.body_class == BodyClass::active && kept.contains(b.key)) kept_active.push_back(body);
            else if (b.body_class == BodyClass::active) {
                open.push_back(body);
                active.insert(b.key);
            } else {
                require(!reset, "a retired body survived a rollover or a tip reset");
                retired.push_back(body);
                final_out_ids.insert(body.id);
            }
        }
        for (const auto &key : kept) {
            const auto it = std::find_if(after.bodies.begin(), after.bodies.end(), [&](const auto &b) { return b.key == key; });
            require(it == after.bodies.end() || it->body_class != BodyClass::open, "an idle cut returned a kept active body to U");
        }
        // §8.5: contested members are unreported, so a cut after a mark can't be predicted here.
        if (after.counters.contested_sets != 0 || owner.marks_possible) return;
        const auto expected = o::cut::select(open, prefix, retired, {}, kept_active, final_out_ids);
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
            require(f.batch[i].tx && f.batch[i].tx->txid() == f.batch[i].key.txid && f.batch[i].tx->tx_hash() == f.batch[i].key.tx_hash, "Frozen handle differs");
        }
        require(!batch.empty(), "an empty batch was emitted");
        if (owner.trial_root) {
            // §6.11: a yield at a trial's round end puts W_y in W and carries the yield run, so step 6 freezes exactly
            // the root the trial polled and the peers matched.
            auto all = keys_of_class(before, BodyClass::frozen);
            all.insert(batch.begin(), batch.end());
            require(oracle_root(all) == *owner.trial_root || batch == working_of(before), "a batch differs from W before the freezing call and from the trial's yield root");
        } else {
            require(batch == working_of(before), "a batch differs from W before the freezing call");
        }
        require(!before.resync_pending, "froze while a resync was pending");
        auto overlay = keys_of_class(before, BodyClass::frozen);
        overlay.insert(batch.begin(), batch.end());
        const auto expected = oracle_root(overlay);
        require(f.overlay_root == expected, "Frozen overlay root differs from an independent recomputation");
        require(f.overlay_view && f.overlay_view->root() == expected && f.overlay_view->size() == overlay.size(), "overlay view differs");
        owner.overlay_roots.push_back(expected);
        for (const auto &key : batch) owner.model->note_frozen(to_oracle(key));
        (void)after;
    }
    /** §§6.1,6.3,6.4: every frame a node emits, against the independent encoder's rules. */
    void check_send(NodeId n, const Send &send, const Stats &after, const Stats &before, const oracle_wire::Parsed *inbound_poll) {
        auto &owner = node(n);
        const auto parsed = oracle_wire::parse(send.bytes);
        require(parsed.verdict == oracle_wire::Verdict::ok, "node emitted a frame the independent parser rejects");
        // §6.12: REPAIR_REQ and REPAIR_REPLY sit outside the round and its vote. Their rules are in T47-T51.
        if (std::holds_alternative<oracle_wire::RepairReq>(*parsed.message) || std::holds_alternative<oracle_wire::RepairReply>(*parsed.message)) return;
        if (const auto *poll = std::get_if<oracle_wire::Poll>(&*parsed.message)) {
            require(poll->header.tip == owner.tip.context, "POLL for a stale tip");
            require(poll->header.epoch == after.epoch, "POLL epoch differs");
            require(poll->header.prefix == oracle_root(keys_of_class(after, BodyClass::frozen)), "POLL prefix differs");
            require(!owner.largest_poll_id || poll->header.poll_id > *owner.largest_poll_id, "poll_id not strictly increasing");
            owner.largest_poll_id = poll->header.poll_id;
            std::set<std::uint64_t> a_cap(after.advertised_ids.begin(), after.advertised_ids.end());
            // §6.11: a cumulative poll's set is IDs(O_{k-1}) ∪ A.
            if (poll->mode == 2) {
                for (const auto &b : after.bodies) {
                    if (b.body_class == BodyClass::frozen) a_cap.insert(b.item);
                }
            }
            require(poll->set_size == a_cap.size(), "POLL set_size differs from |A|");
            auto root_set = keys_of_class(after, BodyClass::frozen);
            for (const auto &key : working_of(after)) root_set.insert(key);
            // §6.11 v5.29: a trial round's mode=2 polls carry the yield root rho(O ∪ W_y), which watch_rounds
            // recomputed for this round from the latest ordinary round's listings. Where it couldn't, it checked that
            // a trial was possible.
            if (poll->mode == 2 && owner.yield.round_open) {
                if (owner.yield.expected_root) {
                    require(poll->root == *owner.yield.expected_root, std::string(owner.yield.trial ? "a trial POLL's root differs from rho(O ∪ W_y) recomputed by set_class_model"
                                                                                                     : "POLL root differs from the working root where no trial is due") +
                                                                          ": " + owner.yield.basis);
                } else {
                    require(owner.yield.trial || poll->root == oracle_root(root_set), "POLL root differs from an independent recomputation of the working root");
                }
            } else {
                require(poll->root == oracle_root(root_set), "POLL root differs from an independent recomputation of the working root");
            }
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
                if (poll->mode == 2 && b.body_class == BodyClass::frozen) record.candidates.insert(b.item);
            }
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
        // Mode 2 selects the cumulative state, whatever the prefix (§6.11). Its cases pin that by script.
        if (asked.mode == 2) return;
        // The selected state: active if the prefix is its own; else a retained record's E_e.
        std::set<std::uint64_t> raw;
        std::set<std::uint64_t> candidates;
        std::set<std::uint64_t> exclusions;
        const Root own_prefix = oracle_root(keys_of_class(before, BodyClass::frozen));
        if (asked.header.prefix == own_prefix) {
            for (const auto &b : before.bodies) {
                if (b.body_class == BodyClass::active) raw.insert(b.item);
            }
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
        std::optional<oracle_wire::Parsed> inbound;
        if (const auto *wire_message = std::get_if<WireMessage>(&event)) {
            auto parsed = oracle_wire::parse(wire_message->bytes);
            if (parsed.verdict == oracle_wire::Verdict::ok && (std::holds_alternative<oracle_wire::Poll>(*parsed.message) || std::holds_alternative<oracle_wire::RepairReq>(*parsed.message))) inbound = std::move(parsed);
        }
        std::optional<Stats> before;
        if (full_observation()) before = owner.core->stats();
        // Keep the journal model in step, before the call, as a separate reading of the stream.
        feed_model(owner, event);
        Actions actions = owner.core->apply(event, time);
        owner.ledger.errors.push_back(owner.core->last_error());
        ++traffic.calls;
        if (full_observation()) {
            auto after = owner.core->stats();
            ++traffic.audits;
            // Frozen changes the journal model's archive view, so it comes before the set audit.
            for (const auto &action : actions) {
                if (const auto *f = std::get_if<Frozen>(&action)) check_frozen(n, *f, *before, after);
            }
            check(n, after);
            check_decodes(n, after);
            watch_rounds(n, event, after, actions);
            require(actions.size() <= after.limits.max_actions, "too many actions in one call");
            for (const auto &action : actions) {
                if (const auto *send = std::get_if<Send>(&action)) {
                    require(send->bytes.size() <= MAX_MESSAGE_BYTES, "oversize Send");
                    check_send(n, *send, after, *before, inbound ? &*inbound : nullptr);
                } else if (const auto *fetch = std::get_if<FetchBody>(&action)) {
                    const auto *outcome = std::get_if<BodyOutcome>(&event);
                    check_fetch(n, *fetch, *before, after, outcome ? std::optional<FetchId>{outcome->fetch_id} : std::nullopt);
                } else if (const auto *cut = std::get_if<CutReport>(&action)) {
                    const bool reset = std::holds_alternative<TipChanged>(event) ||
                                       std::any_of(actions.begin(), actions.end(), [](const Action &a) { return std::holds_alternative<Frozen>(a); });
                    check_cut(n, *cut, *before, after, reset);
                } else if (const auto *timer_at = std::get_if<ScheduleTimer>(&action)) {
                    require(timer_at->at >= time, "a timer scheduled in the past");
                }
            }
            if (after.latched_k != 0 && (lowest_k == 0 || after.latched_k < lowest_k)) lowest_k = after.latched_k;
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
    void feed_model(Node &owner, const Event &event) {
        const auto key = owner.tip.key;
        std::visit(
            [&](const auto &e) {
                using T = std::decay_t<decltype(e)>;
                if constexpr (std::is_same_v<T, TxAdmitted>) {
                    if (e.entry.tx) {
                        owner.known[key_of(e.entry.tx)] = e.entry.tx;
                        owner.model->apply(o::journal::Admitted{to_oracle(e.entry.tx, e.entry.incarnation, key), e.seq});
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
        if (const auto *tip = std::get_if<TipChanged>(&event)) {
            for (const auto &entry : tip->surviving) node(n).admitted_at.try_emplace(key_of(entry.tx), now());
        }
        auto actions = call_inner(n, name, event);
        node(n).last_actions = actions;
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
        node(n).ledger.frozen_position.push_back(position_);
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
NodeId Host::add_node(Config config, std::optional<TipSpec> tip) {
    impl_->ensure_mutable();
    const auto n = impl_->nodes.size();
    auto p = std::make_unique<Impl::Node>();
    if (!config.commitment) config.commitment = std::make_shared<TestCommitment>();
    p->commitment = std::dynamic_pointer_cast<const TestCommitment>(config.commitment);
    p->max_set_size = config.max_set_size;
    p->core = std::make_unique<SnowstormNode>(std::move(config));
    p->model = std::make_unique<o::journal::LiveSet>(p->max_set_size);
    impl_->nodes.push_back(std::move(p));
    if (tip) change_tip(n, std::move(*tip));
    return n;
}
Connection Host::connect(NodeId a, NodeId b, LinkOptions l) {
    impl_->ensure_mutable();
    Connection c{a, b, impl_->next_peer, impl_->next_peer + 1};
    impl_->next_peer += 2;
    impl_->node(a).peers.emplace(c.left_peer, Impl::Endpoint{true, false, b, c.right_peer, l, {}});
    impl_->node(b).peers.emplace(c.right_peer, Impl::Endpoint{true, false, a, c.left_peer, l, {}});
    const PeerCaps caps{l.protocol_version, l.initial_rtt, l.pollable};
    impl_->call(a, "connect", PeerConnected{c.left_peer, caps});
    impl_->call(b, "connect", PeerConnected{c.right_peer, caps});
    return c;
}
PeerId Host::connect_wire(NodeId n, WireHandler h, LinkOptions l) {
    impl_->ensure_mutable();
    const auto p = impl_->next_peer++;
    impl_->node(n).peers.emplace(p, Impl::Endpoint{true, true, 0, 0, l, std::move(h)});
    impl_->call(n, "connect_wire", PeerConnected{p, PeerCaps{l.protocol_version, l.initial_rtt, l.pollable}});
    return p;
}
void Host::disconnect(Connection c) {
    impl_->ensure_mutable();
    disconnect_peer(c.left, c.left_peer);
    disconnect_peer(c.right, c.right_peer);
}
void Host::disconnect_peer(NodeId n, PeerId p) {
    impl_->ensure_mutable();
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
    impl_->ensure_mutable();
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
    impl_->ensure_mutable();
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
    impl_->ensure_mutable();
    std::vector<TxKey> keys;
    for (const auto &[key, live] : impl_->node(n).live) {
        if (impl_->id_under(impl_->node(n), key.tx_hash) == id) keys.push_back(key);
    }
    for (const auto &key : keys) remove(n, key, reason);
}
void Host::change_tip(NodeId n, TipSpec tip) {
    impl_->ensure_mutable();
    auto &owner = impl_->node(n);
    ++owner.generation;
    owner.fetches.clear();
    owner.polls.clear();
    owner.overlay_roots.clear();
    owner.known.clear();
    owner.has_tip = true;
    owner.marks_possible = false; // §11.3: a tip clears marks and clocks.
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
    impl_->ensure_mutable();
    impl_->call(n, "overflow", JournalOverflowed{impl_->node(n).tip.context});
}
void Host::resync(NodeId n) {
    impl_->ensure_mutable();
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
    impl_->ensure_mutable();
    auto &owner = impl_->node(n);
    const auto key = key_of(body);
    owner.known[key] = body;
    const auto incarnation = owner.next_incarnation++;
    owner.live[key] = {std::move(body), incarnation, false};
    return incarnation;
}
void Host::remove_unnotified(NodeId n, const TxKey &key) {
    impl_->ensure_mutable();
    impl_->node(n).live.erase(key);
}
JournalSeq Host::next_seq(NodeId n) { return ++impl_->node(n).seq; }
JournalSeq Host::last_seq(NodeId n) const { return impl_->node(n).seq; }
std::optional<Incarnation> Host::incarnation_of(NodeId n, const TxKey &key) const {
    const auto &live = impl_->node(n).live;
    const auto it = live.find(key);
    if (it == live.end()) return std::nullopt;
    return it->second.incarnation;
}
Actions Host::apply(NodeId n, const Event &event) {
    impl_->ensure_mutable();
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
const Actions &Host::last_actions(NodeId n) const { return impl_->node(n).last_actions; }
Time Host::last_call_time(NodeId n) const { return impl_->node(n).last_call_at; }
void Host::cut_request(NodeId n) {
    impl_->ensure_mutable();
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
    impl_->ensure_mutable();
    const auto arrival = checked_later(now(), delay);
    auto packet = impl_->packet(n, p, true);
    impl_->delivery(packet, DeliveryStage::offered, ApplicationDisposition::not_applicable, bytes);
    impl_->delivery(packet, DeliveryStage::scheduled, ApplicationDisposition::not_applicable, bytes, arrival);
    impl_->scheduler.enqueue(arrival, [this, n, p, b = std::move(bytes), packet] { impl_->deliver(n, p, b, packet); });
}
void Host::inject(NodeId n, PeerId p, ByteSpan bytes) {
    impl_->ensure_mutable();
    impl_->deliver(n, p, Bytes(bytes.begin(), bytes.end()));
}
void Host::timer(NodeId n) {
    impl_->ensure_mutable();
    impl_->call(n, "timer", TimerFired{});
}
bool Host::step() {
    impl_->ensure_mutable();
    return impl_->scheduler.step();
}
void Host::advance_to(Time t, std::uint64_t max) {
    impl_->ensure_mutable();
    impl_->scheduler.advance_to(t, max);
}
void Host::run_for(Time duration, std::uint64_t max) {
    impl_->ensure_mutable();
    advance_to(checked_later(now(), duration), max);
}
bool Host::run_until(const std::function<bool(const Host &)> &predicate, Time deadline, std::uint64_t max) {
    impl_->ensure_mutable();
    return impl_->scheduler.run_until([&] { return predicate(*this); }, deadline, max);
}
Time Host::now() const { return impl_->now(); }
std::size_t Host::size() const { return impl_->nodes.size(); }
Stats Host::stats(NodeId n) const { return impl_->node(n).core->stats(); }
ApiError Host::last_error(NodeId n) const { return impl_->node(n).core->last_error(); }
std::set<ShortId> Host::truth(NodeId n) const {
    std::set<ShortId> out;
    for (const auto &[key, live] : impl_->node(n).live) out.insert(impl_->id_under(impl_->node(n), key.tx_hash));
    return out;
}
std::vector<TxHandle> Host::bodies(NodeId n) const {
    std::vector<TxHandle> out;
    for (const auto &[key, live] : impl_->node(n).live) out.push_back(live.body);
    return out;
}
ShortId Host::id_of(NodeId n, const TxHandle &body) const { return impl_->id_under(impl_->node(n), body->tx_hash()); }
ShortId Host::id_of(NodeId n, const TxHash &hash) const { return impl_->id_under(impl_->node(n), hash); }
ShortIdKey Host::key_of_tip(NodeId n) const { return impl_->node(n).tip.key; }
const NodeLedger &Host::ledger(NodeId n) const { return impl_->node(n).ledger; }
NodeLedger &Host::mutable_ledger(NodeId n) { return impl_->node(n).ledger; }
const std::vector<Observation> &Host::observations() const {
    require(impl_->options.retain_observations, "observations() read without retain_observations");
    return impl_->observations;
}
std::size_t Host::observation_count() const { return impl_->observations.size(); }
const Transcript &Host::transcript() const {
    require(impl_->options.retain_transcript, "transcript() read without retain_transcript");
    return impl_->transcript;
}
const Traffic &Host::traffic() const { return impl_->traffic; }
const TestCommitment &Host::commitment(NodeId n) const {
    const auto &commitment = impl_->node(n).commitment;
    require(bool(commitment), "this node was not given a TestCommitment");
    return *commitment;
}
const o::journal::LiveSet &Host::journal_model(NodeId n) const { return *impl_->node(n).model; }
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
    if (!impl_->full_observation()) throw std::logic_error("simulation observation cannot be audited retroactively");
    for (NodeId n = 0; n < size(); ++n) impl_->check(n, stats(n));
}
bool Host::equal_truth() const {
    if (size() == 0) return true;
    const auto first = truth(0);
    for (NodeId n = 1; n < size(); ++n) {
        if (truth(n) != first) return false;
    }
    return true;
}
void Host::relax_constraint_audit(NodeId n) { impl_->node(n).relaxed = true; }
std::optional<PollRecord> Host::last_poll(NodeId n, PeerId p) const {
    const auto &polls = impl_->node(n).polls;
    for (auto it = polls.rbegin(); it != polls.rend(); ++it) {
        if (it->peer == p) return *it;
    }
    return std::nullopt;
}
std::optional<PollRecord> Host::poll_record(NodeId n, PeerId p, PollId id) const {
    const auto &polls = impl_->node(n).polls;
    for (auto it = polls.rbegin(); it != polls.rend(); ++it) {
        if (it->peer == p && it->poll.header.poll_id == id) return *it;
    }
    return std::nullopt;
}
} // namespace snowstorm::v2::test
