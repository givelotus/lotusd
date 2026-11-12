// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Deterministic multi-node host for v2::SnowstormNode, driven only through typed apply().
// Ground truth, journals and independent audits stay here. A node receives bytes, validated host
// outcomes and explicit time. Port of the v1 host's transport and body-service behaviour.
#pragma once
#include "../oracle/journal_model.h"
#include "../oracle/wire_model.h"
#include "body.h"
#include "scheduler.h"
#include "transcript.h"
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <snowstorm/v2/node.h>
#include <string_view>

namespace snowstorm::v2::test {
/** §8.1 (v5.37): K is 37, and a node is on for a tip exactly when D>=37 at its TipChanged. */
inline constexpr std::uint32_t SNOWSTORM_K = 37;
namespace oracle_wire = snowstorm_v2_oracle::wire;
using NodeId = std::size_t;
struct LinkOptions {
    Time delay{500};
    Time jitter{};
    std::uint32_t loss_per_million{};
    Time initial_rtt{1000};
    bool pollable{true};
    std::uint8_t protocol_version{WIRE_VERSION};
};
struct Connection {
    NodeId left{}, right{};
    PeerId left_peer{}, right_peer{};
};
/** §1.5: what the core's epoch-1 cut sees, and the new tip's identity. */
struct TipSpec {
    TipContext context{};
    ShortIdKey key{};
    TipChangeKind kind{TipChangeKind::connected};
    /** Complete live set under the new tip. Nullopt keeps the host's current live bodies. */
    std::optional<std::vector<TxHandle>> surviving;
};
TipSpec default_tip(std::uint64_t height = 0);
/** The shared TestCommitment, the given M, and everything else at its contract default. */
Config default_config(std::uint64_t max_set_size, std::uint64_t seed = 1);

/** A snapshot of the capture of one poll, taken from the state of the round-opening call. */
struct PollRecord {
    NodeId node{};
    PeerId peer{};
    oracle_wire::Poll poll;
    std::set<ShortId> a_cap, candidates, pending;
    Time sent{};
};
struct WireInput {
    NodeId node{};
    PeerId peer{};
    Time time{};
    Bytes bytes;
    /** Set when the frame parses as a POLL this host saw leave `node`. */
    const PollRecord *poll{};
};
struct WireReply {
    Bytes bytes;
    Time delay{};
};
using WireHandler = std::function<std::vector<WireReply>(const WireInput &)>;
struct BodyRule {
    BodyStatus status{BodyStatus::admitted};
    BodyBinding binding{BodyBinding::matched};
    TxHandle body;
    /** Overrides the outcome's hash; a missing one defaults to the body's. */
    std::optional<TxHash> body_tx_hash;
    /** §7.3 (v5.39): overrides the outcome's body_txid. A missing one defaults, on `refused` rows only, to the TxId
     * of the body with that hash (txid_of_hash), as the daemon fills it from the parsed body. */
    std::optional<TxId> body_txid;
    /** True sends no body_txid, even on a `refused` row: a host_contract_error from v5.39. */
    bool omit_txid{};
    RefusalReason refusal{RefusalReason::resource};
    /** §7.3: required with hold_limit and illegal otherwise, as the case wants to send it. */
    std::vector<OutPointKey> conflict_outpoints;
    /** §7.3 v5.13: required with hold_budget and illegal otherwise, as the case wants to send it. */
    std::optional<HoldScope> hold_scope;
    Time result_delay{500};
    Time admission_delay{};
    /** False models a TxAdmitted lost to journal overflow: the host holds the body, unnotified. */
    bool deliver_admission{true};
    /** True delivers the TxAdmitted first, so the outcome finds a completed token (§7.4). */
    bool admission_first{};
};
struct BodyFetchContext {
    NodeId requester{};
    PeerId donor_peer{};
    std::optional<NodeId> donor;
    ShortId item{};
    FetchId token{};
    TipContext tip{};
    ShortIdKey key{};
    Time sent{}, deadline{};
};
struct BodyRequestDelivery {
    BodyFetchContext fetch;
    Time now{};
    TxHandle available_body;
};
struct BodyResponsePlan {
    Bytes bytes;
    BodyRule result;
    Time service_delay{};
};
struct BodyServicePolicy {
    Time timeout{};
    std::size_t max_payload_bytes{};
    std::function<Bytes(const BodyFetchContext &)> request_bytes;
    std::function<BodyResponsePlan(const BodyRequestDelivery &)> serve;
};
enum class TrafficClass { reconciliation, body_request, body_response, body_result, body_admission };
enum class DeliveryStage { offered, scheduled, arrived, policy_drop, disconnected, terminal_timeout, result_callback, admission_callback };
enum class ApplicationDisposition { not_applicable, delivered_to_core, served, stale, expired, canceled };
struct DeliveryObservation {
    std::uint64_t packet_id{};
    std::optional<std::uint64_t> parent_packet_id;
    TrafficClass traffic_class{TrafficClass::reconciliation};
    DeliveryStage stage{DeliveryStage::offered};
    ApplicationDisposition disposition{ApplicationDisposition::not_applicable};
    std::optional<NodeId> sender, receiver;
    NodeId local_node{};
    PeerId local_peer{};
    std::uint64_t connection_generation{};
    std::optional<FetchId> fetch_id{};
    std::optional<ShortId> item;
    TipContext tip{};
    Time time{};
    std::optional<Time> scheduled_arrival;
    std::size_t byte_count{};
    ByteSpan bytes;
    std::optional<BodyStatus> result;
};
struct Observation {
    NodeId node{};
    Time time{};
    std::string call;
    Stats before, after;
    Actions actions;
};
struct Traffic {
    std::uint64_t sent{}, delivered{}, dropped{}, bytes{}, calls{}, audits{}, decode_checks{};
};
enum class ObservationMode { full_every_call, simulation_observation };
struct TransportInput {
    NodeId local_node{};
    PeerId local_peer{};
    bool from_wire_peer{};
    std::optional<NodeId> sender, receiver;
    std::optional<PeerId> receiver_peer;
    Time now{};
    ByteSpan bytes;
    TrafficClass traffic_class{TrafficClass::reconciliation};
    std::optional<FetchId> fetch_id{};
    std::optional<TipContext> tip_context{};
};
struct TransportDecision {
    Time delay{};
    bool drop{};
};
using TransportPolicy = std::function<TransportDecision(const TransportInput &)>;
struct HostOptions {
    /** Opt in only where a case reads them: each observation holds two full Stats, and a long run
     * reaches tens of GiB. Reading a list that isn't retained throws. */
    bool retain_observations{false};
    bool retain_transcript{false};
    /** Reaching either limit throws, naming it, so a case never runs on with part of a record. */
    std::size_t max_retained_observation_bytes{std::size_t{256} << 20};
    std::size_t max_retained_transcript_bytes{std::size_t{256} << 20};
    /** Simulation mode omits automatic Stats and audits and requires retain_observations off.
     * Everything else, including the calls made, is the same. */
    ObservationMode observation_mode{ObservationMode::full_every_call};
};
/** §§1.3,6.11 (v5.29): a HeldEvictableWithdrawn the core returned, with when and where in its call. */
struct Withdrawal {
    TxKey key;
    Incarnation incarnation{};
    Time at{};
    /** Position of the action in its call's actions, for the round end's action order. */
    std::size_t position{};
};
/** What a node actually returned, kept per node for assertions. Reset by a tip only on request. */
struct NodeLedger {
    std::vector<FetchBody> fetches;
    std::vector<Frozen> frozen;
    std::vector<PeerMisbehaved> reports;
    std::vector<ProtocolAnomaly> anomalies;
    std::vector<HeldEvictable> evictable;
    /** v5.29: withdrawals of HeldEvictable, in order. The host treats the body as un-named from then on. */
    std::vector<Withdrawal> withdrawn;
    std::vector<CutReport> cuts;
    /** Host time of each entry of `frozen` and `cuts`, in the same order. */
    std::vector<Time> frozen_at;
    std::vector<Time> cut_at;
    std::vector<Time> timers;
    std::uint64_t sends{};
    std::vector<ApiError> errors;
    void clear();
};
/** §10: latencies from the host's own times, with censored data beside the completed ones. A body's latency runs from
 * the TxAdmitted the host delivered to the Frozen that carried it. Still-open bodies and the unfinished epoch are
 * reported with their ages so far, and never dropped. */
struct LatencyReport {
    std::vector<Time> completed;
    /** Censored ages at the report, by the node's class: open bodies, which are §10's "still-open bodies", and active
     * ones, selected and not yet frozen. */
    std::vector<Time> open_ages;
    std::vector<Time> active_ages;
    std::size_t unfinished_bodies() const { return open_ages.size() + active_ages.size(); }
    /** Time since the last performed cut, while no Frozen has followed it. Censored. */
    std::optional<Time> unfinished_epoch_elapsed;
};
/** Deterministic event host. All truth checks are outside the actual node. */
class Host {
public:
    explicit Host(std::uint64_t seed, HostOptions options = {});
    Host(std::uint64_t seed, std::size_t nodes, std::uint64_t max_set_size, HostOptions options = {});
    ~Host();
    Host(const Host &) = delete;
    Host &operator=(const Host &) = delete;

    /** Adds a node with `tip` as its first tip, unless `tip` is null. §8.1 (v5.37): a node is on for a tip only with
     * D>=37 at that tip's TipChanged, so the tip is delivered once the case has connected its peers: at the first
     * Host call, outside a callback, that delivers an event, advances time or reads a node's state. add_node,
     * connect, connect_wire, set_link, body rules, policies, observers, id_of and key_of_tip don't; the last two
     * answer under the pending tip's key. Pending tips go in node order. A
     * case that needs the tip before any peer connects calls change_tip itself. */
    NodeId add_node(Config config, std::optional<TipSpec> tip = default_tip());
    Connection connect(NodeId, NodeId, LinkOptions = {});
    PeerId connect_wire(NodeId, WireHandler, LinkOptions = {});
    void disconnect(Connection);
    void disconnect_peer(NodeId, PeerId);
    void set_link(NodeId, PeerId, LinkOptions);
    void set_link(Connection, LinkOptions);
    void set_transport_policy(TransportPolicy);
    void set_body_service_policy(std::optional<BodyServicePolicy>);
    void observe_delivery(std::function<void(const DeliveryObservation &)>);

    // Journal-order host mutation points (§1.5, §11.1).
    /** A logical admission: the host's next incarnation and journal position. */
    Incarnation admit(NodeId, TxHandle);
    /** Removal of the exact live incarnation. */
    void remove(NodeId, const TxKey &, RemovalReason = RemovalReason::other);
    /** Removal of every live body under one ID, one TxRemoved each. */
    void remove_id(NodeId, ShortId, RemovalReason = RemovalReason::other);
    /** A settled tip transition. Generation and journal position advance. */
    void change_tip(NodeId, TipSpec);
    /** §11.2. Drops `withheld` from the notifications without touching the host's copy. */
    void overflow_journal(NodeId);
    /** §11.2. A resync at the current journal position, from the host's live set. */
    void resync(NodeId);
    /** Host-side-only admission or removal: the core hears nothing, modeling a lost entry. */
    Incarnation admit_unnotified(NodeId, TxHandle);
    void remove_unnotified(NodeId, const TxKey &);
    /** The next journal position, for a test assembling its own event. */
    JournalSeq next_seq(NodeId);
    /** The last position this host used. */
    JournalSeq last_seq(NodeId) const;
    /** The live incarnation of a body at the host. */
    std::optional<Incarnation> incarnation_of(NodeId, const TxKey &) const;

    /** Any event, verbatim. The audit's journal model sees it too, so hostile streams stay checked. */
    Actions apply(NodeId, const Event &);
    /** The actions of the most recent apply on this node. */
    const Actions &last_actions(NodeId) const;
    /** The Time of the latest call the host made to a node. A sans-IO core's notion of now. */
    Time last_call_time(NodeId) const;

    void cut_request(NodeId);
    void body_rule(NodeId, PeerId, ShortId, BodyRule);
    void clear_body_rule(NodeId, PeerId, ShortId);
    void send_wire(NodeId, PeerId, Bytes, Time delay = 0);
    void inject(NodeId, PeerId, ByteSpan);
    void timer(NodeId);
    bool step();
    void advance_to(Time, std::uint64_t max_events = 1000000);
    void run_for(Time duration, std::uint64_t max_events = 1000000);
    bool run_until(const std::function<bool(const Host &)> &, Time deadline, std::uint64_t max_events = 1000000);
    Time now() const;
    /** §10: completed latencies and censored ones for one node, from the host's own records. */
    LatencyReport latency_report(NodeId) const;
    std::size_t size() const;
    /** §8.1's D: node n's connected peers that are pollable at this wire version. Reads no node state. */
    std::size_t pollable_peers(NodeId) const;
    Stats stats(NodeId) const;
    ApiError last_error(NodeId) const;
    /** IDs of the host's live bodies under the node's tip key. */
    std::set<ShortId> truth(NodeId) const;
    std::vector<TxHandle> bodies(NodeId) const;
    ShortId id_of(NodeId, const TxHandle &) const;
    ShortId id_of(NodeId, const TxHash &) const;
    ShortIdKey key_of_tip(NodeId) const;
    const NodeLedger &ledger(NodeId) const;
    NodeLedger &mutable_ledger(NodeId);
    /** Throws unless retain_observations is on. */
    const std::vector<Observation> &observations() const;
    std::size_t observation_count() const;
    const Transcript &transcript() const;
    const Traffic &traffic() const;
    const TestCommitment &commitment(NodeId) const;
    /** The journal model's expected live set. */
    const snowstorm_v2_oracle::journal::LiveSet &journal_model(NodeId) const;
    void observe(std::function<void(const Observation &)>);
    void observe_actions(std::function<void(NodeId, Time, std::string_view, std::span<const Action>)>);
    /** Rechecks every independent audit on current state. Every call already does. */
    void audit() const;
    bool equal_truth() const;
    /** The audit skips the §8.5 check of stats when a test injects inconsistent handles. */
    void relax_constraint_audit(NodeId);
    /** The poll this host saw leave `node` for `peer`, newest first; bounded per node. */
    std::optional<PollRecord> last_poll(NodeId, PeerId) const;
    std::optional<PollRecord> poll_record(NodeId, PeerId, PollId) const;

private:
    /** Delivers pending first tips (add_node), then checks that the Host may be mutated. */
    void settle() const;
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace snowstorm::v2::test
