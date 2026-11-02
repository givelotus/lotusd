// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_SNOWSTORM_ROOT_H
#define LOTUS_V2_SNOWSTORM_ROOT_H

#include <primitives/transaction.h>

#include <snowstorm/v2/commitment.h>
#include <snowstorm/v2/types.h>

#include <memory>
#include <vector>

namespace lotus::v2 {

/**
 * The transaction handle the Snowstorm core tracks. It wraps a validated
 * mempool transaction and derives its spent-input identity once, at
 * construction.
 *
 * The core requires a sorted, unique, nonempty input set and treats two bodies
 * as conflicting when their sets intersect. Native authority inputs (nFlags 3)
 * mint instead of spending and carry a positional placeholder outpoint, so
 * they are left out. A transaction with nothing else gets one synthetic key
 * derived from its own TxId, which nothing else can conflict with and which
 * can't match a tracked parent.
 */
class SnowstormTxBody final : public snowstorm::v2::TxBody {
public:
    explicit SnowstormTxBody(CTransactionRef tx);

    snowstorm::TxId txid() const noexcept override { return m_txid; }
    snowstorm::TxHash tx_hash() const noexcept override { return m_tx_hash; }
    std::span<const snowstorm::v2::OutPointKey>
    spent_inputs() const noexcept override {
        return m_inputs;
    }
    const CTransactionRef &tx() const noexcept { return m_tx; }

private:
    CTransactionRef m_tx;
    snowstorm::TxId m_txid;
    snowstorm::TxHash m_tx_hash;
    std::vector<snowstorm::v2::OutPointKey> m_inputs;
};

/** The transaction a handle made by this daemon wraps. */
const CTransactionRef &SnowstormHandleTx(const snowstorm::v2::TxHandle &handle);

/**
 * The commitment function the Snowstorm core uses: the consensus Transaction
 * Subtree A root, so a frozen overlay's root is the value a block over the same
 * transaction set reproduces (combined with its coinbase in O(1) by
 * ComputeV2TxRootFromSubtreeA).
 *
 * Views share nodes through one persistent Merklix store owned by this
 * function, which isn't the mempool's, so computing a root never touches
 * mempool.cs. Each view's root and size are computed when it is made, so any
 * thread can read them and can drop a view. Only the Snowstorm owner thread may
 * call apply().
 */
std::shared_ptr<const snowstorm::v2::CommitmentFunction>
MakeSnowstormCommitment();

} // namespace lotus::v2

#endif // LOTUS_V2_SNOWSTORM_ROOT_H
