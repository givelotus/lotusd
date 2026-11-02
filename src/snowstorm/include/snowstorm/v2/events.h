// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/types.h>
#include <variant>
/** @defgroup snowstorm_v2_events Snowstorm typed host events and returned actions
 * CONTRACT ONLY. §§1.2,1.3,11. Everything entering the core is an Event and everything
 * leaving it is an Action, both with explicit time and owned or call-scoped data.
 * @{
 */
namespace snowstorm::v2 {
/** §§1.5,11.6: negotiated out of band by the host before the peer is announced. */
struct PeerCaps {
    /** §11.6: must equal WIRE_VERSION to enter protocol handling. */
    std::uint8_t protocol_version{};
    /** §6.9: positive host-measured round-trip fallback, in microseconds. */
    Time rtt{};
    /** §8.1: whether this peer may be sampled. A nonpollable peer is still served. */
    bool pollable{true};
};
/** §7.3: the mode a body must be validated and admitted under. */
enum class AdmissionMode : std::uint8_t { standard_policy, consensus_only };
/** §7.3: exact status domain. */
enum class BodyStatus : std::uint8_t { admitted, not_found, invalid, refused };
/** §7.3: whether the returned bytes hash to the requested short ID under the
 * requesting tip's key. A short ID alone never substitutes for this check. */
enum class BodyBinding : std::uint8_t { matched, unbound };
/** §§7.3,7.5: why a matched valid body was not admitted. None establishes invalidity. */
enum class RefusalReason : std::uint8_t { policy, resource, context, override_declined };

/** §§5.2,11.1: the host admitted this exact incarnation. */
struct TxAdmitted {
    AdmittedEntry entry;
    JournalSeq seq{};
};
/** §§5.3,11.1: the host removed this exact incarnation. There is no bucket removal. */
struct TxRemoved {
    TxKey key;
    Incarnation incarnation{};
    RemovalReason reason{RemovalReason::other};
    JournalSeq seq{};
};
/** §7.3: exactly one per FetchBody token, even after cancellation. */
struct BodyOutcome {
    FetchId fetch_id{};
    BodyStatus status{BodyStatus::not_found};
    BodyBinding binding{BodyBinding::unbound};
    std::optional<TxHash> expected_tx_hash;
    RefusalReason refusal{RefusalReason::resource};
    /** §7.5: the validated body, required for a policy refusal when override is on. */
    TxHandle descriptor;
};
/** §11.6: a fresh, nonzero, never-reused connection identity. */
struct PeerConnected {
    PeerId peer{};
    PeerCaps caps;
};
/** §11.6: terminal for this PeerId. */
struct PeerDisconnected {
    PeerId peer{};
};
/** §6: one whole frame. The span is valid only for the call. */
struct WireMessage {
    PeerId peer{};
    ByteSpan bytes;
};
/** §6.9: the host's clock reached a scheduled time, or later. */
struct TimerFired {};
/** §5.4: explicit cut. A no-op with a report unless the epoch is idle. */
struct EpochCutRequest {};
/** §11.3: what changed the tip. The reset is identical for both. */
enum class TipChangeKind : std::uint8_t { connected, disconnected };
/** §11.3: atomically reset to a new tip; `surviving` is the complete live set. */
struct TipChanged {
    TipContext context{};
    ShortIdKey key{};
    JournalSeq seq{};
    TipChangeKind kind{TipChangeKind::connected};
    std::vector<AdmittedEntry> surviving;
};
/** §11.2: the host lost journal entries after `last_good_seq` for this tip. */
struct JournalOverflowed {
    TipContext context{};
    JournalSeq last_good_seq{};
};
/** §11.2: authoritative live set at journal position `seq`, on the same tip. */
struct MempoolResync {
    TipContext context{};
    JournalSeq seq{};
    std::vector<AdmittedEntry> entries;
};
/** §1.2: the complete input alphabet. */
using Event = std::variant<TxAdmitted, TxRemoved, BodyOutcome, PeerConnected, PeerDisconnected,
                           WireMessage, TimerFired, EpochCutRequest, TipChanged,
                           JournalOverflowed, MempoolResync>;

/** §1.3: owned wire payload for one peer. The core keeps no outbound queue. */
struct Send {
    PeerId peer{};
    Bytes bytes;
};
/** §§7.2,7.3: ask the host to fetch, validate and admit under `mode`. */
struct FetchBody {
    PeerId peer{};
    ShortId short_id{};
    FetchId fetch_id{};
    AdmissionMode mode{AdmissionMode::standard_policy};
    /** §7.5: present for a retry of an already validated body. */
    std::optional<TxHash> expected_tx_hash;
};
/** §5.5: one member of a frozen batch. */
struct FrozenEntry {
    TxKey key;
    Incarnation incarnation{};
    TxHandle tx;
};
/** §5.5: an immutable sealed batch. Emitted exactly once per nonempty batch. */
struct Frozen {
    TipContext tip{};
    TipGeneration tip_generation{};
    EpochNumber epoch{};
    /** §5.5: root of O_k; the same value a matching block's set commitment reproduces. */
    Root overlay_root{};
    /** §5.5: root of O_{k-1}; equals the previous batch's overlay_root on this tip. */
    Root prefix_root{};
    /** §5.5: E_k only, ascending by TxKey; the host accumulates batches. */
    std::vector<FrozenEntry> batch;
    /** §5.5: the host may pin this for block lookup and template construction. */
    CommitmentViewRef overlay_view;
};
/** §1.3: the host picks any penalty; the core disconnects nothing. */
struct PeerMisbehaved {
    PeerId peer{};
    Misbehavior reason{Misbehavior::malformed_message};
};
/** §1.3: a diagnostic; it never authorizes admission or changes a decision. */
struct ProtocolAnomaly {
    Anomaly kind{Anomaly::conflict_double_final_in};
    ShortId item{};
    std::optional<TxKey> key;
};
/** §5.4: the result of a cut attempt, returned for both automatic and requested cuts. */
struct CutReport {
    EpochNumber epoch{};
    bool performed{};
    std::uint64_t selected{};
    std::uint64_t deferred{};
};
/** §6.9: earliest future time the host should fire TimerFired. Obsolete timers are harmless. */
struct ScheduleTimer {
    Time at{};
};
/** §1.3: every core effect, in deterministic order. */
using Action = std::variant<Send, FetchBody, Frozen, PeerMisbehaved, ProtocolAnomaly, CutReport, ScheduleTimer>;
using Actions = std::vector<Action>;

/** §7.5: answer to the host's pre-commit query. */
enum class AdmissionAuthorization : std::uint8_t { deny, allow };
} // namespace snowstorm::v2
/** @} */
