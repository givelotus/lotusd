// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/types.h>
/** @defgroup snowstorm_v2_commitment Snowstorm contract v4 root function
 * CONTRACT ONLY. §1.6: replaces v1's RootFn(tip, all candidate bodies). The tip
 * is not an input, and each change costs its delta rather than the whole set.
 * @{
 */
namespace snowstorm::v2 {
/** §1.6: immutable commitment to one transaction set. Holding a reference pins
 * whatever persistent structure the host's implementation shares between views. A view
 * may be read from any thread and outlives the call that produced it. */
class CommitmentView {
public:
    virtual ~CommitmentView();
    /** §1.6: the 32-byte non-coinbase set commitment; depends on the set only. */
    virtual Root root() const noexcept = 0;
    /** §1.6: number of bodies in this set. */
    virtual std::uint64_t size() const noexcept = 0;
};
using CommitmentViewRef = std::shared_ptr<const CommitmentView>;
/** §1.6: pure, synchronous and path independent. Called only from within a
 * Node::apply call on the owner's thread. It performs no IO, holds no host lock,
 * has no hidden randomness and cannot re-enter the node. For every sequence of
 * applications reaching the same final set, root() must be identical, and must
 * equal the root of apply(empty(), that whole set, {}). */
class CommitmentFunction {
public:
    virtual ~CommitmentFunction();
    /** §1.6: the view of the empty set. Never null. Trusted host code has no failure
     * path: an allocation failure terminates the process. */
    virtual CommitmentViewRef empty() const noexcept = 0;
    /** §1.6: `base` minus `erased` plus `inserted`. From v5.39 ρ depends only on TxKeys and the
     * spans are TxKeys, not handles; the node lane changes this signature. Both spans are ascending by
     * TxKey and disjoint; each erased body is in base and no inserted TxId is in
     * the result twice. Required cost: O((|inserted|+|erased|) log |base|)
     * hashing, with no scan of base. Never null, with no failure path. */
    virtual CommitmentViewRef apply(const CommitmentViewRef &base,
                                    std::span<const TxHandle> inserted,
                                    std::span<const TxHandle> erased) const noexcept = 0;
};
} // namespace snowstorm::v2
/** @} */
