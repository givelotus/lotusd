// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/types.h>
#include <variant>
#include <vector>
/** @defgroup snowstorm_v2_events Snowstorm typed host events and returned actions
 * CONTRACT ONLY. §§1.2,1.3,11. Everything entering the core is an Event and everything
 * leaving it is an Action, both with explicit time and owned or call-scoped data.
 * @{
 */
namespace snowstorm::v2 {
/** §§1.5,11.6: negotiated out of band by the host before the peer is announced. */
struct PeerCaps {
    /** §11.6: the highest version both ends speak. Any other than WIRE_VERSION and
     * WIRE_VERSION_DIFFERENCES keeps the peer out of protocol handling. */
    std::uint8_t protocol_version{};
    /** §6.9: positive host-measured round-trip fallback, in microseconds. */
    Time rtt{};
    /** §8.1: whether this peer may be sampled. A nonpollable peer is still served. */
    bool pollable{true};
};
/** §7.3: exact status domain. */
enum class BodyStatus : std::uint8_t { admitted, not_found, invalid, refused, held };
/** §7.3: whether the returned bytes hash to the requested short ID under the
 * requesting tip's key. A short ID alone never substitutes for this check. */
enum class BodyBinding : std::uint8_t { matched, unbound };
/** §7.3: why a matched valid body was not admitted. None establishes invalidity. hold_limit,
 * hold_budget and frozen_conflict have their own rows and charge no donor; the rest are handled
 * alike. hold_budget is a transient limit and sets no mark. From v5.37 every reason but
 * frozen_conflict makes a live record `refused`, keeping the ID as a refused ID that votes. */
enum class RefusalReason : std::uint8_t { policy, resource, context, hold_limit, frozen_conflict, hold_budget };
/** §§1.5 item 11, 7.3: which limit refused a hold_budget. donor: a per-donor count or bucket, a
 * waiting share or a waiting deadline, backed off per (donor, ID). node: the node-wide bucket, a full
 * waiting set, or full holding room for a body sharing no outpoint in the pool, backed off per ID. */
enum class HoldScope : std::uint8_t { donor, node };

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
    /** §7.3: hash of the returned body. Required on the admitted, held, invalid/matched and
     * refused rows. not_found with any binding is legal, and this field is then ignored. */
    std::optional<TxHash> body_tx_hash;
    /** §7.3: txid of the refused body, so a refused ID is held as its TxKey. Required on the
     * refused rows, ignored on not_found and illegal on every other row. Trusted like the binding. */
    std::optional<TxId> body_txid;
    RefusalReason refusal{RefusalReason::resource};
    /** §7.3: required with hold_limit and illegal otherwise: for a full H, the outpoints the
     * refused body shares with bodies the host tracks; for the outpoint limit, only those at that
     * limit. Ascending, unique, nonempty, at most max_inputs_per_body. The core needn't track
     * those bodies yet, and marks only outpoints with fewer than two tracked spenders. */
    std::vector<OutPointKey> conflict_outpoints;
    /** §7.3: required with hold_budget and illegal otherwise, as conflict_outpoints is with
     * hold_limit. */
    std::optional<HoldScope> hold_scope;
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
/** §5.4: explicit cut. A no-op with a report unless the epoch is idle. Ignores
 * min_cut_interval. */
struct EpochCutRequest {};
/** §§1.5,7.3: holding capacity or budget may be available again. Clears hold backoff. Carries
 * no tip context, so it can clear a new tip's backoff, at a cost of one refetch per ID at most. */
struct HoldSpaceAvailable {};
/** §11.3: what changed the tip. The reset is identical for both. */
enum class TipChangeKind : std::uint8_t { connected, disconnected };
/** §§1.5,11.3: atomically reset to a new tip, delivered only after the transition has
 * settled. `surviving` is the complete live set and `seq` the settlement position. */
struct TipChanged {
    TipContext context{};
    ShortIdKey key{};
    JournalSeq seq{};
    TipChangeKind kind{TipChangeKind::connected};
    std::vector<AdmittedEntry> surviving;
    /** §11.3 [2026-12-13]: how many of the old tip's frozen batches, from the first, the connected
     * block holds exactly; 0 for any other block, a disconnect or a reorg. Later batches stay frozen. */
    std::uint32_t consumed_epochs{};
    /** §11.3 [2026-12-13]: how many of the batches after those stay frozen, from the first: those the host can
     * still mine on the new tip together. The core keeps fewer when a member is gone from `surviving`. */
    std::uint32_t kept_epochs{};
};
/** §11.2: the host lost journal entries on this tip. Stale only for a wrong context. */
struct JournalOverflowed {
    TipContext context{};
};
/** §11.2: authoritative live set at journal position `seq`, on the same tip, in any
 * order. Stale for a wrong context or a `seq` below the last applied. */
struct MempoolResync {
    TipContext context{};
    JournalSeq seq{};
    std::vector<AdmittedEntry> entries;
};
/** §1.2: the complete input alphabet. */
using Event = std::variant<TxAdmitted, TxRemoved, BodyOutcome, PeerConnected, PeerDisconnected,
                           WireMessage, TimerFired, EpochCutRequest, TipChanged,
                           JournalOverflowed, MempoolResync, HoldSpaceAvailable>;

/** §1.3: owned wire payload for one peer. The core keeps no outbound queue. */
struct Send {
    PeerId peer{};
    Bytes bytes;
};
/** §§7.2,7.3: ask the host to fetch, validate and admit under its ordinary rules. */
struct FetchBody {
    PeerId peer{};
    ShortId short_id{};
    FetchId fetch_id{};
    /** §§6.12,7.3,7.7: present for a refused ID's refetch, a repair fetch and a gate fetch. From
     * v5.39 a §7.5 retry sends none with §7.7 off, since a waiting record then has no expected hash. */
    std::optional<TxHash> expected_tx_hash;
    /** §7.7: optional gate, off by default. May exceed the count by one and displace a held body. */
    bool displace{false};
};
/** §5.5: one member of a frozen batch. From v5.39 a frozen absent member has incarnation 0 and a
 * null tx; the node lane makes that the representation. */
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
    /** §10, observation only: rounds opened in the epoch that froze, the time of the cut
     * that started it and of the freeze, and the number polled by the round that froze. */
    std::uint64_t rounds{};
    Time cut{};
    Time frozen{};
    std::uint32_t polled{};
    /** §11.3 [2026-12-13]: a batch the old tip froze, kept frozen on this tip without a vote. */
    bool carried{};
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
/** §5.4: the result of a cut attempt, returned for both automatic and requested cuts.
 * `performed` is true whenever the epoch was idle with no resync pending, even with an empty
 * selection. A declined cut leaves an idle cut due. */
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
/** §§1.3,8.7: this body's item reached FINAL-out, so the host may evict it under pressure. */
struct HeldEvictable {
    TxKey key;
    Incarnation incarnation{};
};
/** §1.3: a body this core named HeldEvictable is no longer named, so the host returns its moved room
 * as at a drop. */
struct HeldEvictableWithdrawn {
    TxKey key;
    Incarnation incarnation{};
};
/** §1.3: every core effect, in deterministic order. */
using Action = std::variant<Send, FetchBody, Frozen, PeerMisbehaved, ProtocolAnomaly, CutReport, ScheduleTimer, HeldEvictable, HeldEvictableWithdrawn>;
using Actions = std::vector<Action>;
} // namespace snowstorm::v2
/** @} */
