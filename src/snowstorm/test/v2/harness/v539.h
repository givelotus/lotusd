// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Contract v5.39's two interface changes, read through one adapter, as stats_v537.h does for v5.37's reports. The
// contract's headers trail its span (V2-FREEZE-PROCEDURE), and the node lane makes both changes:
//
//   BodyOutcome::body_txid   std::optional<TxId>: required on `refused`, ignored on `not_found`, illegal on the
//                            other rows (§7.3)
//   CommitmentFunction::apply(base, std::span<const TxKey>, std::span<const TxKey>)   ρ over keys (§1.6)
//
// Each is detected. The harness fills body_txid where it's declared, and a case that needs it fails with "not
// declared" rather than failing to compile. Commitment calls go through apply_through, which uses the key spans
// where CommitmentFunction declares them and the handle spans otherwise.
#pragma once
#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/events.h>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace snowstorm::v2::test::v539 {
template <class O> constexpr bool has_body_txid = requires(O o) { o.body_txid; };
/** Whether BodyOutcome declares v5.39's body_txid. */
inline constexpr bool outcome_has_txid = has_body_txid<BodyOutcome>;
/** Throws "not declared" while BodyOutcome has no body_txid, so a case that needs it can't pass without it. */
inline void require_body_txid() {
    if (!outcome_has_txid) throw std::runtime_error("§7.3 (v5.39): BodyOutcome::body_txid isn't declared");
}
template <class O> void set_body_txid(O &outcome, const std::optional<TxId> &txid) {
    if constexpr (has_body_txid<O>) outcome.body_txid = txid;
    else (void)txid;
}
template <class O> std::optional<TxId> body_txid(const O &outcome) {
    if constexpr (has_body_txid<O>) return outcome.body_txid;
    else return std::nullopt;
}
template <class F> constexpr bool takes_keys = requires(const F &f, const CommitmentViewRef &base, std::span<const TxKey> keys) {
    f.apply(base, keys, keys);
};
/** Whether CommitmentFunction declares v5.39's key spans. */
inline constexpr bool commitment_takes_keys = takes_keys<CommitmentFunction>;
template <class F> constexpr bool apply_is_noexcept() {
    if constexpr (takes_keys<F>) {
        return noexcept(std::declval<const F &>().apply(std::declval<const CommitmentViewRef &>(), std::declval<std::span<const TxKey>>(),
                                                        std::declval<std::span<const TxKey>>()));
    } else {
        return noexcept(std::declval<const F &>().apply(std::declval<const CommitmentViewRef &>(), std::declval<std::span<const TxHandle>>(),
                                                        std::declval<std::span<const TxHandle>>()));
    }
}
/** §1.6: `f.apply` through whichever spans `F` declares: the keys of these handles from v5.39, or the handles. */
template <class F>
CommitmentViewRef apply_through(const F &f, const CommitmentViewRef &base, std::span<const TxHandle> inserted, std::span<const TxHandle> erased) {
    if constexpr (takes_keys<F>) {
        std::vector<TxKey> in, out;
        for (const auto &body : inserted) in.push_back({body->txid(), body->tx_hash()});
        for (const auto &body : erased) out.push_back({body->txid(), body->tx_hash()});
        return f.apply(base, std::span<const TxKey>(in), std::span<const TxKey>(out));
    } else {
        return f.apply(base, inserted, erased);
    }
}
} // namespace snowstorm::v2::test::v539
