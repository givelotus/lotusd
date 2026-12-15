// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SNOWSTORM_JOURNAL_H
#define BITCOIN_NODE_SNOWSTORM_JOURNAL_H

#include <nodeid.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <txmempool.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace node {

/**
 * A bounded record of mempool membership changes in commit order.
 *
 * Validation signals can't supply this stream: staged admission can queue a
 * Removed before the Added of the same batch, block removals aren't signalled
 * and a clear signals nothing. Every writer here holds mempool.cs, so sequence
 * order is commit order, and every membership change has exactly one hook.
 *
 * m_mutex is a strict leaf: nothing is acquired while it is held and it never
 * waits, so writing a record under mempool.cs can't form a lock cycle.
 *
 * A transition that changes the tip is bracketed by a tip section. Records
 * written inside an open section aren't handed out until it ends, and if it
 * changed the tip the section leaves one settlement mark in a fixed slot. A
 * reader therefore sees block removals, the reorg's bulk clear, its
 * re-admissions and its post-reorg trim all at once, covered by that mark, and
 * never sees a survivor as a staggered ordinary admission. Marks not yet read
 * coalesce to the newest and survive overflow: an overflowed journal keeps its
 * mark for the capture that ends the overflow.
 */
class SnowstormJournal final {
public:
    enum class Kind : uint8_t { ADD, REMOVE, CLEAR };
    struct Record {
        uint64_t seq{0};
        Kind kind{Kind::ADD};
        CTransactionRef tx;
        uint64_t entry_id{0};
        MemPoolRemovalReason why{MemPoolRemovalReason::MANUAL};
        //! An ADD of a body held beside the mempool, not in it
        bool held{false};
        //! On a held ADD: the body's first donor, whose held count it uses
        NodeId donor{-1};
    };
    struct TipMark {
        uint64_t seq{0};
        BlockHash hash;
        int height{0};
        //! The block `hash`, when its section did nothing but connect it;
        //! null otherwise, and when marks coalesced
        std::shared_ptr<const CBlock> connected;
    };
    struct Drained {
        std::vector<Record> records;
        std::optional<TipMark> mark;
        bool overflowed{false};
    };

    /**
     * @param capacity Most records held; an overflow drops them all, and the
     *                 reader must recapture the mempool.
     * @param wake     Called after a write, outside m_mutex. Must not block.
     */
    SnowstormJournal(size_t capacity, std::function<void()> wake);

    void OnTxAdded(const CTransactionRef &tx, uint64_t entry_id)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void OnTxRemoved(const CTransactionRef &tx, uint64_t entry_id,
                     MemPoolRemovalReason why)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void OnCleared() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void BeginTipSection() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void EndTipSection(bool changed, const BlockHash &tip, int height,
                       std::shared_ptr<const CBlock> connected = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Record a body entering the holding set, under the same lock as the
     * mempool's own records.
     */
    void OnTxHeld(const CTransactionRef &tx, uint64_t entry_id, NodeId donor)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Record a held body leaving holding. Unlike OnTxRemoved, not a live one's.
    void OnHeldRemoved(const CTransactionRef &tx, uint64_t entry_id,
                       MemPoolRemovalReason why) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** What the holding set has to do in step with the mempool's records. */
    struct HoldHooks {
        //! `tx` has just entered the live pool: end any held copy of it.
        std::function<void(const CTransactionRef &tx)> after_mempool_add;
        //! The tip changed: the section's settlement mark is about to be written.
        std::function<void()> before_tip_mark;
        //! A live body is leaving: its links are cut, and it is erased next.
        std::function<void(const CTransactionRef &tx, MemPoolRemovalReason why)>
            before_mempool_erase;
        //! The live pool was emptied without a removal for each body.
        std::function<void()> after_mempool_clear;
    };
    /** Install before the host binds to the mempool's policy, and keep for its life. */
    void SetHoldHooks(HoldHooks hooks) { m_hooks = std::move(hooks); }

    /**
     * Take what can be read: every record outside an open section, and any
     * settlement mark. Records at or below the mark are covered by it. Once
     * overflowed, the mark stays for BeginCapture.
     */
    Drained Drain() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Mark the position of a mempool capture. The caller holds mempool.cs,
     * across this call and the capture, so no write can fall between them.
     * Everything recorded so far is dropped, because the capture contains it,
     * and an overflow is cleared. Later records are read as usual. Returns
     * the settlement mark not yet read: the capture is at its tip.
     */
    std::optional<TipMark> BeginCapture() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    uint64_t Sequence() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    uint64_t OverflowCount() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    size_t Size() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    void Append(Kind kind, const CTransactionRef &tx, uint64_t entry_id,
                MemPoolRemovalReason why, bool held = false, NodeId donor = -1)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    const size_t m_capacity;
    const std::function<void()> m_wake;
    HoldHooks m_hooks;

    mutable Mutex m_mutex;
    std::deque<Record> m_records GUARDED_BY(m_mutex);
    std::optional<TipMark> m_mark GUARDED_BY(m_mutex);
    uint64_t m_seq GUARDED_BY(m_mutex){0};
    uint64_t m_overflows GUARDED_BY(m_mutex){0};
    bool m_overflowed GUARDED_BY(m_mutex){false};
    //! Number of records in m_records written before the open section
    std::optional<size_t> m_section_start GUARDED_BY(m_mutex);
};

} // namespace node

#endif // BITCOIN_NODE_SNOWSTORM_JOURNAL_H
