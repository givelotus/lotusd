// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/types.h>
#include <compare>
/** @defgroup snowstorm_v2_types Snowstorm contract v4 identity and scalar types
 * CONTRACT ONLY: these are declarations, not an implementation. Section numbers
 * refer to the contract v4 normative span in the parent repository's
 * docs/lotus-v2/snowstorm.md. Primitive aliases (Byte, ShortId, PeerId, Time,
 * TxId, TxHash, Root, TipContext, ShortIdKey, RemovalReason) are reused from
 * <snowstorm/types.h>, whose semantics for them are unchanged.
 * @{
 */
namespace snowstorm::v2 {
/** §1.4: exact nonnegative rational; protocol decisions never read a float. */
struct Rational {
    std::uint64_t num{};
    std::uint64_t den{1};
};
/** §3.1: exact body identity. Ordered lexicographically by (txid, tx_hash). */
struct TxKey {
    TxId txid{};
    TxHash tx_hash{};
    auto operator<=>(const TxKey &) const = default;
};
/** §3.1: host admission incarnation; nonzero, strictly increasing, never reused. */
using Incarnation = std::uint64_t;
/** §11.1: position in the host's mempool journal; nonzero, strictly increasing. */
using JournalSeq = std::uint64_t;
/** §5.1: core-local count of tip resets since construction; 0 before any tip. */
using TipGeneration = std::uint64_t;
/** §5.1: epoch number within one tip; 1 is the first epoch and 0 is never valid. */
using EpochNumber = std::uint64_t;
/** §6.3: per-slot poll nonce, drawn from the seeded generator. */
using Nonce = std::array<Byte, 16>;
/** §6.3: 16-byte candidate proof. Consistency evidence, not authentication. */
using Proof = std::array<Byte, 16>;
/** §3.1: one spent output. Two bodies conflict when these sets intersect. */
struct OutPointKey {
    TxId txid{};
    std::uint32_t index{};
    auto operator<=>(const OutPointKey &) const = default;
};
/** §3.1: immutable validated body supplied by the host. Payload is host-owned. */
class TxBody {
public:
    virtual ~TxBody();
    virtual TxId txid() const noexcept = 0;
    virtual TxHash tx_hash() const noexcept = 0;
    /** §3.1: sorted, unique and nonempty for the exact life of this object. */
    virtual std::span<const OutPointKey> spent_inputs() const noexcept = 0;
};
/** §3.1: shared immutable handle. */
using TxHandle = std::shared_ptr<const TxBody>;
/** §11: one admitted body at one incarnation. */
struct AdmittedEntry {
    TxHandle tx;
    Incarnation incarnation{};
};
/** §5.1: mutually exclusive classification of a tracked admitted body. */
enum class BodyClass : std::uint8_t { open, active, retired, frozen };
/** §8.2: a stored preference. Effective preference also applies §8.5. */
enum class Preference : std::uint8_t { out = 0, in = 1 };
/** §8.4: terminal item decision within one item lifetime. */
enum class Finality : std::uint8_t { none, final_in, final_out };
/** §1.4: outcome of the most recent apply, read through last_error(). Every nonok
 * value leaves protocol state unchanged except where §11 states otherwise. */
enum class ApiError : std::uint8_t {
    ok,
    invalid_argument,
    overflow,
    capacity,
    nonmonotonic_time,
    host_contract_error,
    stale_event,
    no_tip,
    unknown_peer,
    exhausted,
    /** §8.3: no run table can be built within the stated bounds. */
    infeasible,
};
/** §6.10: conditions attributable to one peer's message, body or quota use. Nonanswers,
 * stalled peels, peel contradictions and received abstentions are never in this list.
 * Each is a diagnostic: the host chooses any penalty. */
enum class Misbehavior : std::uint8_t {
    malformed_message,
    oversize_or_limit,
    count_overflow,
    inconsistent_reply,
    invalid_body,
    body_not_found,
    wrong_body_binding,
    /** §12: this connection's fault marks alone reached its quota, within one tip. A quota
     * reached with refusal marks is never reported, since those can be aimed at honest peers. */
    failure_quota,
};
/** §§7.3,7.5,8.5: conditions the host should log; none authorizes admission. */
enum class Anomaly : std::uint8_t {
    final_in_consensus_invalid,
    conflict_double_final_in,
    final_in_frozen_conflict,
    final_in_wait_abandoned,
    /** §6.11: a body fetched in catch-up conflicts with this node's own frozen batch. */
    frozen_conflict_with_network,
};
} // namespace snowstorm::v2
/** @} */
