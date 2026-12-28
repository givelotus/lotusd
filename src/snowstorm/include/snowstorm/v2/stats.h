// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/peeler.h>
#include <snowstorm/v2/events.h>
#include <snowstorm/v2/limits.h>
#include <snowstorm/v2/wire.h>

#include <array>
#include <cstddef>
/** @defgroup snowstorm_v2_stats Snowstorm contract v4 observation
 * CONTRACT ONLY. §10. Values are caller-owned copies from a const call. They let an
 * independent harness recompute the core's sets and votes. They are never core inputs.
 * @{
 */
namespace snowstorm::v2 {
/** §10: one tracked body. */
struct BodyObservation {
    TxKey key;
    ShortId item{};
    Incarnation incarnation{};
    BodyClass body_class{BodyClass::open};
    bool live{true};
    bool effective_in{};
    /** §8.5: why a body, stored IN or OUT, is blocked. A contested body isn't. */
    bool blocked_by_conflict{};
    bool blocked_by_dependency{};
    /** §8.5 [v5.41]: it holds the role, the simulator's held body, against a body it conflicts with directly. */
    bool incumbent{};
};
/** §10: one item lifetime. */
struct ItemObservation {
    ShortId item{};
    Preference preference{Preference::out};
    std::uint64_t count_in{};
    std::uint64_t count_out{};
    std::optional<Preference> run_side;
    std::uint64_t run_length{};
    /** §8.3: integer sum of e'_K(y) over the current run. */
    std::uint64_t run_score{};
    Finality finality{Finality::none};
};
/** §7.2: state of a per-ID recovery record. `refused` holds a refused ID in N with no fetch in
 * flight; a refetch of it is `in_flight`. */
enum class RecordState : std::uint8_t { in_flight, awaiting_admission, final_in_waiting, refused };
/** §7.2: one recovery record; `recovery_epoch` is the target it can still associate with, or
 * 0 for a record created while idle. */
struct RecordObservation {
    ShortId item{};
    RecordState state{RecordState::in_flight};
    EpochNumber recovery_epoch{};
    bool in_reference{};
    std::optional<FetchId> fetch_id;
    std::optional<TxHash> expected_tx_hash;
    std::vector<PeerId> donors;
    std::uint32_t retries{};
};
/** §5.5: one sealed batch. */
struct BatchObservation {
    EpochNumber epoch{};
    Root overlay_root{};
    Root prefix_root{};
    std::uint64_t size{};
    /** §10: the time of the cut that selected this batch, the time of its freeze, and the
     * epoch duration between them. */
    Time cut_time{};
    Time freeze_time{};
    Time duration{};
};
/** §6.5: resolution of one sampled slot. These only classify slots: K is not affected. */
enum class SlotState : std::uint8_t { unanswered, voted, terminal };
/** §6.5: why a slot resolved without a vote. */
enum class TerminalCause : std::uint8_t {
    none, abstain_behind_epoch, abstain_prefix_mismatch, abstain_resource_limited,
    abstain_tip_mismatch, malformed, header_mismatch, invalid_proof, inconsistent_reply,
    over_limit, basis_check_mismatch, reconstruction_mismatch, diff_mismatch, disconnected,
};
/** §6.5: one sampled slot of the current round. */
struct SlotObservation {
    PeerId peer{};
    PollId poll_id{};
    SlotState state{SlotState::unanswered};
    TerminalCause cause{TerminalCause::none};
    bool root_match{};
};
/** §§6.5,6.9: the current round. */
struct RoundObservation {
    bool open{};
    std::uint32_t population{};
    std::uint32_t k{};
    std::uint32_t threshold{};
    Time start{};
    Time deadline{};
    Time duration{};
    Root captured_root{};
    std::uint64_t captured_records{};
    std::vector<SlotObservation> slots;
    std::uint64_t retained_reply_cells{};
};
/** §10: one connected peer. */
struct PeerObservation {
    PeerId peer{};
    bool compatible{};
    bool pollable{};
    Time reply_estimate{};
    std::uint64_t responder_budget{};
    /** §12: marks charged to this connection on this tip, live records charged to it, and
     * whether it is over quota. Marks and the flag reset at tip reset. */
    std::uint64_t fault_marks_charged{};
    std::uint64_t refusal_marks_charged{};
    std::uint64_t claims_charged{};
    bool over_quota{};
    std::uint64_t state_bytes{};
};
/** §12: exact byte attribution for one resource class. A node-based container reports
 * live_records equal to capacity_records in allocated nodes, with record_bytes the node size. A
 * vector reports size and capacity. A payload with no record count uses variable_bytes. */
struct AllocationObservation {
    std::string_view resource;
    std::uint64_t live_records{};
    std::uint64_t capacity_records{};
    std::uint64_t record_bytes{};
    std::uint64_t variable_bytes{};
    std::uint64_t maximum_records{};
};
/** §10: one committed decode, with the original source cell, for independent replay. */
struct DecodeObservation {
    PeerId peer{};
    bool inbound{};
    DecodeAudit decode;
};
/** §10: what the previous public call did. Reset at each call. */
struct CallObservation {
    std::uint64_t call_sequence{};
    std::vector<DecodeObservation> decodes;
    std::vector<ShortId> reclassified_open_to_active;
    std::vector<ShortId> associated_on_admission;
    std::vector<ShortId> round_votes_applied;
    bool candidate_changed{};
    bool root_run_cleared{};
};
/** Round counts by number polled are kept up to this many; more count here. */
inline constexpr std::size_t MAX_POLLED_COUNTED{63};
/** §§10,11.5: monotone counters. Each discarded input is counted, not penalized. */
struct Counters {
    std::uint64_t stale_journal_events{};
    std::uint64_t ghost_removals{};
    std::uint64_t stale_body_outcomes{};
    std::uint64_t stale_replies{};
    std::uint64_t duplicate_replies{};
    std::uint64_t unknown_peer_messages{};
    std::uint64_t over_capacity_admissions{};
    std::uint64_t journal_overflows{};
    std::uint64_t resyncs{};
    std::uint64_t cuts_performed{};
    std::uint64_t cuts_declined{};
    std::uint64_t root_changes{};
    std::uint64_t peel_contradictions{};
    std::uint64_t reconstruction_mismatches{};
    std::uint64_t same_ids_different_root{};
    /** §8.3 [v5.44]: batches frozen by adoption, a quorum's other root that this node's own bodies
     * hash to. */
    std::uint64_t batches_adopted{};
    /** §8.3 [v5.44]: polls at another root's prefix sent as a freeze by adoption's proof, and the
     * answers that confirmed (a vote there, not an abstention). */
    std::uint64_t adoption_proof_polls{};
    std::uint64_t adoption_proofs{};
    /** §8.3 [v5.44]: proof attempts that adopted nothing by the next round end, each ending the run's
     * attempt so a whole qualifying run comes before the next. */
    std::uint64_t adoption_retries{};
    std::uint64_t responder_budget_abstentions{};
    std::uint64_t replies_cut_by_budget{};  ///< §6.4 [v5.47]: sent in several messages, but not all of them.
    std::uint64_t reply_parts_received{};   ///< §6.6 [v5.47]: messages that each held one range of a reply.
    std::uint64_t replies_left_partial{};   ///< §6.6 [v5.47]: some of its messages came by the round's end, and not all.
    std::uint64_t recovery_records_refused{};
    std::uint64_t prefix_isolated_rounds{};
    std::uint64_t rejected_id_admissions{};
    std::uint64_t idle_disclosures{};
    std::uint64_t donor_quota_refusals{};
    std::uint64_t node_budget_abstentions{};
    std::uint64_t awaiting_admission_expired{};
    std::uint64_t late_replies{};
    std::uint64_t held_bodies{};
    std::uint64_t hold_backoffs{};
    std::uint64_t hold_budget_refusals{};
    std::uint64_t contested_sets{};
    std::uint64_t contested_marks_dropped{};
    std::uint64_t rescues_deferred{};
    std::uint64_t gate_fetches{};
    std::uint64_t repairs_started{};
    std::uint64_t repair_polls{};
    std::uint64_t repair_bodies{};
    std::uint64_t repair_aborted{};
    /** §10: timely fallback REPLYs of a round, by how their first peel ended:
     * fully decoded, partly decoded, or with nothing decoded (an over-limit peel commits nothing).
     * A reply refused before the peel, or whose peel contradicted its cells, isn't counted. */
    std::uint64_t fallback_decoded_full{};
    std::uint64_t fallback_decoded_partial{};
    std::uint64_t fallback_undecoded{};
    /** §§6.7,10: retained replies a rescue peel finished decoding. */
    std::uint64_t rescue_completions{};
    /** §10: round ends, indexed by the number polled (63 at most), by result: a root success,
     * or a failure in which some polled peer was silent at the deadline, else one in which
     * some polled peer abstained, else any other failure (disagreement, W moving). */
    std::array<std::uint64_t, MAX_POLLED_COUNTED + 1> rounds_succeeded{};
    std::array<std::uint64_t, MAX_POLLED_COUNTED + 1> rounds_failed_silent{};
    std::array<std::uint64_t, MAX_POLLED_COUNTED + 1> rounds_failed_abstained{};
    std::array<std::uint64_t, MAX_POLLED_COUNTED + 1> rounds_failed_other{};
    /** §8.6: rounds that cleared a nonempty root or item run because they polled a different
     * number of peers than the runs were scored at. */
    std::uint64_t run_resets_polled_change{};
    /** §8.5: conflict sets that reached the contested bound (a subset of contested_sets, which
     * also counts hold-limit marks). */
    std::uint64_t contested_bounds_reached{};
    /** §6.12: repair sessions that ended with no range left differing, and failed rounds whose
     * same-ID reporters were at least one but fewer than the trigger requires. */
    std::uint64_t repairs_completed{};
    std::uint64_t repairs_short_of_reporters{};
};
/** §10: complete read-only observation. */
struct Stats {
    Limits limits;
    ApiError last_error{ApiError::ok};
    TipContext tip_context{};
    TipGeneration tip_generation{};
    EpochNumber epoch{};
    Root prefix_root{};
    Root working_root{};
    bool idle{true};
    /** §8.1: whether Snowstorm is on for this tip: D>=37 at its TipChanged. False before a tip. */
    bool snowstorm_on{};
    /** §§5.1, 7.3: N, the refused IDs, ascending, a refetch included. */
    std::vector<ShortId> refused_ids;
    /** §5.5: the keys of this tip's frozen absent members whose bodies aren't admitted yet, ascending. */
    std::vector<TxKey> frozen_absent_members;
    bool resync_pending{};
    bool suspended_unadmitted{};
    JournalSeq last_journal_seq{};
    std::uint64_t root_run_length{};
    std::uint64_t root_run_score{};
    /** §8.3 [v5.44]: the run on another root that a freeze by adoption needs. */
    std::uint64_t adoption_run_length{};
    /** §8.3: identity of the run table in use. */
    std::array<Byte, 32> run_table_digest{};
    /** §§6.8,10: the SizingModel's digest; all zero for a model with no table. */
    std::array<Byte, 32> sizing_digest{};
    /** §10: open bodies, and the admitting event's time of the oldest of them; none when there
     * are no open bodies. A host reports a still-open body as censored. */
    std::uint64_t open_backlog{};
    std::optional<Time> oldest_open_admitted;
    /** §10: the working epoch: the time of the cut that started it; the time from then to the
     * latest apply call; and rounds opened since. `epoch_has_started` is false, and the three are
     * zero, before this tip's first cut. A host reports an unfinished epoch as censored. */
    bool epoch_has_started{};
    Time epoch_started{};
    Time epoch_elapsed{};
    std::uint64_t epoch_rounds{};
    /** §12: node-wide responder bucket balance. */
    std::uint64_t node_responder_budget{};
    /** The tracked bodies. A refused ID's key, which has no body, isn't one. */
    std::vector<BodyObservation> bodies;
    std::vector<ShortId> advertised_ids;
    std::vector<ShortId> exclusions;
    std::vector<ShortId> reference;
    std::vector<ItemObservation> items;
    std::vector<RecordObservation> records;
    std::vector<ShortId> probation;
    std::vector<ShortId> rejected;
    std::vector<ShortId> local_rejected;
    std::vector<BatchObservation> batches;
    RoundObservation round;
    std::vector<PeerObservation> peers;
    std::vector<AllocationObservation> allocations;
    std::uint64_t total_requested_bytes{};
    Counters counters;
    CallObservation last_call;
};
} // namespace snowstorm::v2
/** @} */
