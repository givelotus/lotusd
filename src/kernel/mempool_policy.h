// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_MEMPOOL_POLICY_H
#define BITCOIN_KERNEL_MEMPOOL_POLICY_H

#include <primitives/blockhash.h>
#include <primitives/transaction.h>

#include <cstddef>
#include <cstdint>
#include <functional>

enum class MemPoolRemovalReason;

/**
 * What a mempool asks beyond its own rules. One is chosen when the mempool is
 * constructed, and the mempool calls it at fixed points.
 *
 * Every call is made under the mempool lock, often with cs_main held as well,
 * so an implementation must not wait or take any lock but its own leaf mutex.
 *
 * The default, OrdinaryPolicy, answers every call as a mempool without a
 * policy behaves.
 */
class MempoolPolicy {
public:
    virtual ~MempoolPolicy() = default;

    /**
     * Membership changes, in commit order. Validation signals can't give that
     * order: staged admission can queue a removal before the addition of the
     * same batch, block removals aren't signalled and a clear signals nothing.
     */
    //! One exact admission. entry_id is never reused.
    virtual void OnTxAdded(const CTransactionRef &tx, uint64_t entry_id) {}
    //! One exact removal, including removals for a connected block.
    virtual void OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                             MemPoolRemovalReason why) {}
    //! The whole mempool was dropped without per-entry removals.
    virtual void OnCleared() {}

    //! A critical section that may change the tip has started.
    virtual void BeginTipSection() {}
    /**
     * The section has ended, after its block removals, re-admissions and
     * post-reorg trim. `changed` says whether the tip differs from the start
     * of the section.
     */
    virtual void EndTipSection(bool changed, const BlockHash &tip,
                               int height) {}

    /**
     * The mempool's own size limit, given its memory use, when it limits its
     * size. A policy keeping bodies beside the mempool in the same budget may
     * first give back room it borrowed of the mempool's share.
     */
    virtual size_t SizeLimit(size_t max_size, size_t usage) {
        return max_size;
    }
    //! The same limit, giving nothing back.
    virtual size_t SizeLimitNow(size_t max_size) const { return max_size; }
    /**
     * What trimming and expiry must spare in one pass, or nothing when empty.
     * A kept transaction's ancestors must be kept too, since removing one
     * takes its descendants.
     */
    virtual std::function<bool(const TxId &)> TrimKeep() { return {}; }
    /**
     * Memory the policy keeps for its held bodies beyond the held set's own
     * (CTxMemPool::HeldUsage), under the mempool lock. The coins cache counts
     * it with them against the slack the mempool leaves.
     */
    virtual size_t HeldRecordUsage() const { return 0; }
};

/** Ordinary mempool tracking: no call changes anything. */
class OrdinaryPolicy final : public MempoolPolicy {};

#endif // BITCOIN_KERNEL_MEMPOOL_POLICY_H
