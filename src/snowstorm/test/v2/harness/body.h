// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Synthetic validated bodies and a counting commitment function for the v2 harness.
#pragma once
#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/types.h>
#include <atomic>
#include <optional>
#include <set>
#include <vector>

namespace snowstorm::v2::test {
class TestBody final : public TxBody {
public:
    TestBody(TxId txid, TxHash hash, std::vector<OutPointKey> inputs);
    TxId txid() const noexcept override { return txid_; }
    TxHash tx_hash() const noexcept override { return hash_; }
    std::span<const OutPointKey> spent_inputs() const noexcept override { return inputs_; }
private:
    TxId txid_;
    TxHash hash_;
    std::vector<OutPointKey> inputs_;
};
TxKey key_of(const TxHandle &body);
/** A body spending one confirmed output unique to `seed`. */
TxHandle make_body(std::uint64_t seed);
/** A body spending exactly these outputs. */
TxHandle make_spender(std::uint64_t seed, std::vector<OutPointKey> inputs);
/** A body spending output 0 of each parent, by TxId, plus one unique confirmed output. */
TxHandle make_child(std::uint64_t seed, const std::vector<TxHandle> &parents);
/** A different TxId spending the same inputs as `other`: a direct conflict (§3.1). */
TxHandle make_conflict(std::uint64_t seed, const TxHandle &other);
/** The same TxId with a different hash and the same inputs: a variant (§3.1). */
TxHandle make_variant(std::uint64_t seed, const TxHandle &other);
/** Empty or unsorted inputs, for §3.1's host_contract_error. */
TxHandle make_malformed_body(std::uint64_t seed, std::vector<OutPointKey> inputs);
/** A hash for a synthetic ID that no body is required to have. */
TxHash hash_from_seed(std::uint64_t seed);

/** Sum of per-body digests mod 2^256 plus a count, finalized with SHA-256: every path to one set
 * reaches one value, and the cost of a step is its delta. It stands in for the host's commitment,
 * which §1.6 keeps out of the core. Counts every hash, and audits the §1.6 call discipline. */
class TestCommitment final : public CommitmentFunction {
public:
    TestCommitment();
    CommitmentViewRef empty() const noexcept override;
    /** §1.6 from v5.39: ρ over keys. Neither overload says `override`, so this compiles against either
     * declaration of CommitmentFunction::apply (v539.h). */
    CommitmentViewRef apply(const CommitmentViewRef &base, std::span<const TxKey> inserted,
                            std::span<const TxKey> erased) const noexcept;
    /** §1.6 before v5.39: the handles' keys, through the overload above. */
    CommitmentViewRef apply(const CommitmentViewRef &base, std::span<const TxHandle> inserted,
                            std::span<const TxHandle> erased) const noexcept;
    /** Body hashes performed across all calls. */
    std::uint64_t hash_operations() const noexcept { return hashes_.load(); }
    std::uint64_t apply_calls() const noexcept { return calls_.load(); }
    /** Largest |inserted|+|erased| seen in one call. */
    std::uint64_t largest_delta() const noexcept { return largest_.load(); }
    /** Set when a call broke §1.6's ordering, disjointness or membership preconditions, or left one TxId
     * with two keys in the result (§1.6; v5.39 §§3.1, 8.5 keep one key per TxId in ρ). */
    bool discipline_broken() const noexcept { return broken_.load(); }
private:
    CommitmentViewRef empty_;
    mutable std::atomic<std::uint64_t> hashes_{}, calls_{}, largest_{};
    mutable std::atomic<bool> broken_{};
};
/** Whether `view`, one of TestCommitment's, holds `key`: an absent member's key in an overlay view (§5.5, v5.39). */
bool view_contains(const CommitmentViewRef &view, const TxKey &key);
/** v5.39 §7.3: the TxId of a body built here with this hash. The daemon fills a refused row's body_txid from the
 * parsed body; the harness fills it from this. */
std::optional<TxId> txid_of_hash(const TxHash &hash);
/** The txid a refused row carries for `hash`: the built body's, or, for a synthetic hash no body was built with, the hash's
 * own bytes, standing in for the TxId the daemon would parse from the refused body. */
TxId refusal_txid(const TxHash &hash);
/** §1.6: from-scratch evaluation with separate code. */
Root oracle_root(const std::set<TxKey> &bodies);
} // namespace snowstorm::v2::test
