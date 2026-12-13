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
#include <memory>
#include <vector>

enum class MemPoolRemovalReason;

/**
 * One batch of a policy's template overlay, after the batches before it. An
 * older layer is a prefix of a newer one. Immutable once given out.
 */
struct TemplateLayer {
    TemplateLayer() = default;
    TemplateLayer(const TemplateLayer &) = delete;
    TemplateLayer &operator=(const TemplateLayer &) = delete;
    /**
     * Frees the layers only this one kept alive, in a loop. Releasing them by
     * recursion overflows a thread's stack on a long chain, and a chain can be
     * as long as the pool: each batch may hold a single transaction.
     */
    virtual ~TemplateLayer() {
        // While this thread unwinds a chain, the layer it is releasing passes
        // its link back here instead of releasing it.
        thread_local std::shared_ptr<const TemplateLayer> *t_next{nullptr};
        if (t_next) {
            *t_next = std::move(prev);
            return;
        }
        std::shared_ptr<const TemplateLayer> next{std::move(prev)};
        t_next = &next;
        while (next) {
            // Releasing the last reference runs the branch above, which fills
            // `next` again. Another holder keeps the rest alive and ends this.
            [[maybe_unused]] const auto released{std::move(next)};
        }
        t_next = nullptr;
    }

    std::shared_ptr<const TemplateLayer> prev;
    //! This batch only, in block order
    std::vector<CTransactionRef> batch;
    //! Bodies in this layer and the ones before it
    uint64_t cumulative_size{0};
};

/** What became of a block template the policy could have filled. */
enum class TemplateOutcome {
    //! Its overlay filled the template.
    USED,
    //! It had none for the tip.
    NO_OVERLAY,
    //! No overlay it had was usable.
    UNUSABLE,
    //! The overlay's template failed block validation.
    INVALID,
};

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
     * of the section. `connected_on` is the start's tip when the section did
     * nothing but connect `tip` on it, else null; `block_txs` is the
     * transaction count of `tip`, its coinbase included.
     */
    virtual void EndTipSection(bool changed, const BlockHash &tip, int height,
                               const BlockHash &connected_on,
                               uint64_t block_txs) {}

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

    /**
     * Block templates. The miner fills a template from the newest usable
     * layer of this overlay instead of selecting ordinarily, taking members
     * from the live pool or the held set. The template then holds the
     * overlay and nothing else, so a peer holding the same overlay can
     * rebuild the block from it. Null, the default, leaves selection
     * ordinary.
     */
    virtual std::shared_ptr<const TemplateLayer>
    TemplateOverlay(const BlockHash &tip) const {
        return nullptr;
    }
    /**
     * Block reconstruction (SnapBlock / SEALEDHEADER). Returns the newest
     * complete frozen overlay on `tip` without template lag so a receiver can
     * search its frozen prefix history (walking `prev`) for a matching root.
     * Chronik reads the same layers for a transaction's frozen status.
     */
    virtual std::shared_ptr<const TemplateLayer>
    LatestFrozenOverlay(const BlockHash &tip) const {
        return TemplateOverlay(tip);
    }
    //! Told what became of each template it could have filled. May be called
    //! without the mempool lock.
    virtual void CountTemplate(TemplateOutcome outcome) {}
    //! Whether ordinary selection on `tip` must ask AvoidsInputsOf.
    virtual bool RestrictsOrdinarySelection(const BlockHash &tip) const {
        return false;
    }
    //! Whether ordinary selection must leave this transaction out.
    virtual bool AvoidsInputsOf(const CTransaction &tx) const { return false; }
};

/** Ordinary mempool tracking: no call changes anything. */
class OrdinaryPolicy final : public MempoolPolicy {};

#endif // BITCOIN_KERNEL_MEMPOOL_POLICY_H
