// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/types.h>
#include <snowstorm/v2/wire.h>
#include <memory>
#include <variant>
/** @defgroup snowstorm_v2_sizing Snowstorm request and fallback sizing policy
 * CONTRACT ONLY. §6.8. Sizing can change bytes, rounds and whether a reply decodes, and so
 * abstentions, runs and FINAL timing. It can never change a root, what a decoded reply votes
 * or a REPLY_MATCH. The interface and its hostile-input bounds are
 * normative. The policy itself is open: defaults are configurable starting points, not
 * measured recommendations, and sizing evidence is under separate review.
 * @{
 */
namespace snowstorm::v2 {
/** §6.8: a decode-derived or list-derived difference. These count asserted lists
 * and recovered items. They do not authenticate what a peer holds. */
struct DecodedObservation {
    std::uint64_t start_difference{};
    std::uint64_t current_difference{};
};
/** §6.8: a reply that did not fully decode. A failed peel is never treated as the exact
 * size of the difference. */
struct CensoredFailure {
    std::uint64_t cells_received{};
    /** §6.8: peeled+3 after a stuck cell, which is a lower bound only if the cells were
     * honest. A forged cell gives the same value with no difference. It may size a local
     * request and is never relied on against a peer. */
    std::uint64_t lower_bound{};
};
/** §6.8: one cell of a residual: whether it is empty at this schedule index. */
struct ResidualCell {
    SymbolIndex index{};
    bool empty{};
};
/** §6.8: caller-owned scratch for one estimate from residual cells. Floating point here has
 * only the effects sizing can have: it never changes a root or what a decoded reply votes. */
struct ResidualTerm {
    double log_q{};
    double p{};
};
/** §6.8: one poller-side sample from a timely correlated reply of the current round.
 * Inbound polls, late replies, rescue and abstentions produce no sample. */
using SizingSample = std::variant<DecodedObservation, CensoredFailure>;
/** §6.8: facts a responder computes within one call and retains none of afterwards. */
struct FallbackInput {
    PollMode mode{PollMode::prefix};
    std::uint64_t poll_cells{};
    std::uint64_t poll_n{};
    std::uint64_t local_set_size{};
    std::uint64_t remote_set_size{};
    /** §6.8: distinct items recovered by the failed attempt. The difference is at least this
     * plus 3 only if the cells were honest; see CensoredFailure. */
    std::uint64_t decoded_before_stall{};
    /** §6.8: pre-peel residual cells that were zero and nonzero at nonzero indices. */
    std::uint64_t zero_residuals{};
    std::uint64_t nonzero_residuals{};
    /** §6.8: smallest sent probe index whose residual is zero, else the largest sent. */
    SymbolIndex probe_bracket{};
    /** §6.8: this attempt's pre-peel residual, strictly ascending by index, with `workspace` at least
     * as long. Both are borrowed for the call and retained by nothing. */
    std::span<const ResidualCell> residual_cells;
    std::span<ResidualTerm> workspace;
};
/** §6.8: what a poller asks for next. */
struct PollShape {
    PollMode mode{PollMode::prefix};
    std::uint64_t n{};
};
/** §6.8: the outcome class of a round, for the growth rule. */
struct RoundSizingSummary {
    std::uint64_t fallback_replies{};
    std::uint64_t decoded_replies{};
    std::uint64_t match_or_diff_replies{};
};
/** §6.8: configurable defaults. Validated at construction. */
struct SizingConfig {
    /** §6.8: smallest fallback a responder sends, capped by the message limit. 128 is the owner's
     * provisional profile value (v5.27), until calibration and daemon burst and pause runs exist. */
    std::uint64_t fallback_floor_cells{128};
    /** §6.8: the policy's quantile q of a calibrated model: one of 1/2, 3/4, 9/10, 19/20 and 99/100,
     * validated at construction. Provisional profile value. S_q at an estimated difference isn't an
     * end-to-end decode probability. The built-in uncalibrated model has no q: a host that wants the
     * calibration passes calibrated_sizing_model(fallback_quantile) as the sizing model. */
    Rational fallback_quantile{9, 10};
    /** §6.8: smallest ordinary prefix request. */
    std::uint64_t poll_floor_cells{1};
    /** §6.8: samples per bank; never above the peer limit of §12. */
    std::uint32_t max_samples_per_bank{1024};
};
/** §6.8: pure coding model: expected prefix length for a difference. Implementations
 * are immutable, deterministic and pinned by digest when they carry a table. */
class SizingModel {
public:
    virtual ~SizingModel();
    /** §6.8: required_symbols(0) must be 1; monotone nondecreasing in difference. */
    virtual std::uint64_t required_symbols(std::uint64_t difference) const noexcept = 0;
    /** §6.8: conservative decode probability for a prefix, as an exact rational. */
    virtual Rational decode_probability(std::uint64_t difference, std::uint64_t prefix) const noexcept = 0;
    /** §6.8: 32-byte identity of any table used; all zero if the model has none. */
    virtual std::array<Byte, 32> digest() const noexcept = 0;
};
/** §6.8: this core's embedded calibration of its own peeler, read at quantile q, which must be one of
 * 1/2, 3/4, 9/10, 19/20 and 99/100. Its digest is the table's. Null if q is another value, or if
 * the table's identity doesn't name this core's decoder, schedule and table version. */
std::shared_ptr<const SizingModel> calibrated_sizing_model(Rational q);
/** §6.8: the owner-held sizing state, one per node. Deterministic: its results depend
 * only on its configuration and the calls made to it. State is bounded by two sample
 * banks. Every length it returns is clamped to `cap` by the caller's §6.8 rule. */
class SizingPolicy {
public:
    virtual ~SizingPolicy();
    /** §6.8: record one sample for the current round. */
    virtual void record(const SizingSample &sample) noexcept = 0;
    /** §6.8: close the round and choose the next poll shape. */
    virtual PollShape next_poll(const RoundSizingSummary &summary, std::uint64_t local_set_size,
                                std::uint64_t cap) noexcept = 0;
    /** §6.8: bounded responder-local fallback length. Pure, retains nothing, >=1. */
    virtual std::uint64_t fallback_cells(const FallbackInput &input, std::uint64_t cap) const noexcept = 0;
    /** §6.8: same-tip rollover clears all active sizing and any prior prefix. */
    virtual void on_epoch_rollover() noexcept = 0;
    /** §6.8: a new tip may reuse only the designated first-round history, rescaled. */
    virtual void on_tip_reset(std::uint64_t previous_set_size, std::uint64_t new_set_size) noexcept = 0;
};
} // namespace snowstorm::v2
/** @} */
