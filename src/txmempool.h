// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXMEMPOOL_H
#define BITCOIN_TXMEMPOOL_H

#include <coins.h>
#include <consensus/amount.h>
#include <core_memusage.h>
#include <indirectmap.h>
#include <kernel/cs_main.h>
#include <kernel/mempool_entry.h>
#include <kernel/mempool_options.h>
#include <kernel/mempool_policy.h>
#include <lotus_v2/mempool_overlay.h>
#include <node/blockfitter.h>
#include <policy/packages.h>
#include <primitives/transaction.h>
#include <radix.h>
#include <radix_map.h>
#include <support/allocators/chunked_slab.h>
#include <sync.h>
#include <lotus_v2/utxo_fast_filter.h>
#include <txconflicting.h>
#include <txorphanage.h>
#include <uint256radixkey.h>
#include <util/hasher.h>

#include <boost/multi_index/hashed_index.hpp>
#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index/sequenced_index.hpp>
#include <boost/multi_index_container.hpp>

namespace memusage {
template <typename X, typename Y, typename T, std::size_t SlotsPerChunk>
static inline size_t DynamicUsage(
    const indirectmap<X, Y, ChunkedSlabAllocator<T, SlotsPerChunk>> &m) {
    return m.get_allocator().resource()->TotalAllocatedBytes();
}

template <typename X, typename Y, typename T, std::size_t SlotsPerChunk>
static inline size_t IncrementalDynamicUsage(
    const indirectmap<X, Y, ChunkedSlabAllocator<T, SlotsPerChunk>> &m) {
    return MallocUsage(sizeof(stl_tree_node<std::pair<const X *, Y>>));
}
} // namespace memusage

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

class CBlockIndex;
class CChain;
class Chainstate;
class ChainstateManager;
class ValidationSignals;
class Config;
namespace Consensus {
struct Params;
} // namespace Consensus

/**
 * Fake height value used in Coins to signify they are only in the memory
 * pool(since 0.8)
 */
static const uint32_t MEMPOOL_HEIGHT = 0x7FFFFFFF;

// extracts a transaction id from CTxMemPoolEntry or CTransactionRef
struct mempoolentry_txid {
    typedef TxId result_type;

    result_type operator()(const CTxMemPoolEntryRef &entry) const {
        return entry->GetTx().GetId();
    }

    result_type operator()(const CTransactionRef &tx) const {
        return tx->GetId();
    }
};

/**
 * Radix tree adapter for storing a CTxMemPoolEntry as a tree element.
 */
struct MemPoolEntryRadixTreeAdapter {
    Uint256RadixKey getId(const CTxMemPoolEntry &entry) const {
        return entry.GetSharedTx()->GetId();
    }
};

// used by the entry_time index
struct CompareTxMemPoolEntryByEntryTime {
    bool operator()(const CTxMemPoolEntryRef &a,
                    const CTxMemPoolEntryRef &b) const {
        return a->GetTime() < b->GetTime();
    }
};

// used by the entry_id index
struct CompareTxMemPoolEntryByEntryId {
    bool operator()(const CTxMemPoolEntryRef &a,
                    const CTxMemPoolEntryRef &b) const {
        return a->GetEntryId() < b->GetEntryId();
    }
};

/**
 * \class CompareTxMemPoolEntryByModifiedFeeRate
 *
 *  Sort by feerate of entry (modfee/vsize) in descending order.
 *  This is used by the block assembler (mining).
 */
struct CompareTxMemPoolEntryByModifiedFeeRate {
    // Used in tests
    bool operator()(const CTxMemPoolEntry &a, const CTxMemPoolEntry &b) const {
        const CFeeRate frA = a.GetModifiedFeeRate();
        const CFeeRate frB = b.GetModifiedFeeRate();

        // Sort by modified fee rate first
        if (frA != frB) {
            return frA > frB;
        }

        // Ties are broken by whichever is topologically earlier
        // (this helps mining code avoid some backtracking).
        if (a.GetEntryId() != b.GetEntryId()) {
            return a.GetEntryId() < b.GetEntryId();
        }

        // If nothing else, sort by txid (this should never happen as entryID is
        // expected to be unique).
        return a.GetSharedTx()->GetId() < b.GetSharedTx()->GetId();
    }

    bool operator()(const CTxMemPoolEntryRef &a,
                    const CTxMemPoolEntryRef &b) const {
        return operator()(*a, *b);
    }
};

// Multi_index tag names
struct entry_time {};
struct modified_feerate {};
struct entry_id {};

/**
 * Information about a mempool transaction.
 */
struct TxMempoolInfo {
    /** The transaction itself */
    CTransactionRef tx;

    /** Time the transaction entered the mempool. */
    std::chrono::seconds m_time;

    /** Fee of the transaction. */
    Amount fee;

    /** Virtual size of the transaction. */
    size_t vsize;

    /** The fee delta. */
    Amount nFeeDelta;
};

/**
 * Reason why a transaction was removed from the mempool, this is passed to the
 * notification signal.
 */
enum class MemPoolRemovalReason {
    //! Expired from mempool
    EXPIRY,
    //! Removed in size limiting
    SIZELIMIT,
    //! Removed for reorganization
    REORG,
    //! Removed for block
    BLOCK,
    //! Removed for conflict with in-block transaction
    CONFLICT,
    //! Removed by avalanche vote
    AVALANCHE,
    //! Manual removal via RPC
    MANUAL,
};

std::string RemovalReasonToString(const MemPoolRemovalReason &r) noexcept;

/**
 * A body in the mempool's held set, or the parent it links to, by TxId and
 * hash. Variants share a TxId, so the TxId alone doesn't name a body.
 */
struct PoolKey {
    TxId txid{};
    TxHash hash{};
    static PoolKey Of(const CTransaction &tx) {
        return PoolKey{tx.GetId(), tx.GetHash()};
    }
    bool operator==(const PoolKey &o) const {
        return txid == o.txid && hash == o.hash;
    }
    bool operator<(const PoolKey &o) const {
        return txid != o.txid ? txid < o.txid : hash < o.hash;
    }
};

/**
 * A body the mempool keeps beside its live entries for its policy: verified,
 * but not relayed, mined or seen by the live pool's indexes, since it may
 * share a TxId with a live entry and spend an outpoint a live entry spends.
 */
struct HeldEntry {
    CTransactionRef tx;
    Amount fee{Amount::zero()};
    int sig_checks{0};
    //! From the live entries' sequence, so held and live ids share one order
    uint64_t entry_id{0};
    //! Its parents in the pool when it was held, live or held. A parent can
    //! leave and the link stays: the policy decides what follows.
    std::vector<PoolKey> parents;
};

/**
 * CTxMemPool stores valid-according-to-the-current-best-chain transactions that
 * may be included in the next block.
 *
 * Transactions are added when they are seen on the network (or created by the
 * local node), but not all transactions seen are added to the pool. For
 * example, the following new transactions will not be added to the mempool:
 * - a transaction which doesn't meet the minimum fee requirements.
 * - a new transaction that double-spends an input of a transaction already in
 * the pool.
 * - a non-standard transaction.
 *
 * CTxMemPool::mapTx, and CTxMemPoolEntry bookkeeping:
 *
 * mapTx is a boost::multi_index that sorts the mempool on 3 criteria:
 * - transaction hash
 * - time in mempool
 * - entry id (this is a topological index)
 *
 * Note: the term "descendant" refers to in-mempool transactions that depend on
 * this one, while "ancestor" refers to in-mempool transactions that a given
 * transaction depends on.
 *
 * When a new transaction is added to the mempool, it has no in-mempool children
 * (because any such children would be an orphan). So in addUnchecked(), we:
 * - update a new entry's setMemPoolParents to include all in-mempool parents
 * - update the new entry's direct parents to include the new tx as a child
 *
 * When a transaction is removed from the mempool, we must:
 * - update all in-mempool parents to not track the tx in setMemPoolChildren
 * - update all in-mempool children to not include it as a parent
 *
 * These happen in UpdateForRemoveFromMempool(). (Note that when removing a
 * transaction along with its descendants, we must calculate that set of
 * transactions to be removed before doing the removal, or else the mempool can
 * be in an inconsistent state where it's impossible to walk the ancestors of a
 * transaction.)
 *
 * In the event of a reorg, the invariant that all newly-added tx's have no
 * in-mempool children must be maintained.  On top of this, we use a topological
 * index (GetEntryId).  As such, we always dump mempool tx's into a disconnect
 * pool on reorg, and simply add them one by one, along with tx's from
 * disconnected blocks, when the reorg is complete.
 */
class CTxMemPool {
private:
    //! Used by getblocktemplate to trigger CreateNewBlock() invocation
    std::atomic<uint32_t> nTransactionsUpdated{0};

    //! sum of all mempool tx's sizes.
    uint64_t totalTxSize GUARDED_BY(cs);
    //! Check whether the finalized txs would fit a block
    node::BlockFitter m_finalizedTxsFitter GUARDED_BY(cs);
    //! sum of all mempool tx's fees (NOT modified fee)
    Amount m_total_fee GUARDED_BY(cs);
    //! sum of dynamic memory usage of all the map elements (NOT the maps
    //! themselves)
    uint64_t cachedInnerUsage GUARDED_BY(cs);

    mutable int64_t lastRollingFeeUpdate GUARDED_BY(cs);
    // The next three change only under cs and may be read without it. They are
    // updated by separate load and store, so a writer without cs would lose updates.
    mutable std::atomic<bool> blockSinceLastRollingFeeBump{false};
    //! minimum fee to get into the pool, decreases exponentially
    mutable std::atomic<double> rollingMinimumFeeRate{0};

    // In-memory counter for external mempool tracking purposes.
    // This number is incremented once every time a transaction
    // is added or removed from the mempool for any reason.
    mutable uint64_t m_sequence_number GUARDED_BY(cs){1};

    void trackPackageRemoved(const CFeeRate &rate) EXCLUSIVE_LOCKS_REQUIRED(cs);

    bool m_load_tried GUARDED_BY(cs){false};

    //! Used by addUnchecked to generate ever-increasing
    //! CTxMemPoolEntry::entryId's
    std::atomic<uint64_t> nextEntryId{1};
    std::atomic<uint64_t> m_removal_sequence{0};
    //! m_opts.policy, or an OrdinaryPolicy. Never null.
    MempoolPolicy *m_policy{nullptr};

    //! The held set, by key, by outpoint spent, and its links as (parent,
    //! child): see Hold.
    std::map<PoolKey, HeldEntry> m_held GUARDED_BY(cs);
    std::unordered_map<COutPoint, std::vector<PoolKey>, SaltedOutpointHasher>
        m_held_next GUARDED_BY(cs);
    std::set<std::pair<PoolKey, PoolKey>> m_held_links GUARDED_BY(cs);
    size_t m_held_usage GUARDED_BY(cs){0};
    //! Whether the held set's indexes agree, for check().
    bool HeldConsistent() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Held children linked to `from` link to `to` instead.
    void RelinkHeldChildren(const PoolKey &from, const PoolKey &to)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! These held bodies, each after the parents among them it links to.
    std::vector<PoolKey> HeldParentsFirst(const std::set<PoolKey> &members) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    mutable Mutex cs_orphanage;
    /** Storage for orphan information */
    std::unique_ptr<TxOrphanage> m_orphanage GUARDED_BY(cs_orphanage);

    mutable Mutex cs_conflicting;
    /** Storage for conflicting txs information */
    std::unique_ptr<TxConflicting> m_conflicting GUARDED_BY(cs_conflicting);

public:

    // public only for testing
    static const int ROLLING_FEE_HALFLIFE = 60 * 60 * 12;

    typedef boost::multi_index_container<
        CTxMemPoolEntryRef,
        boost::multi_index::indexed_by<
            // indexed by txid
            boost::multi_index::hashed_unique<mempoolentry_txid,
                                              SaltedTxIdHasher>,
            // sorted by fee rate
            boost::multi_index::ordered_non_unique<
                boost::multi_index::tag<modified_feerate>,
                boost::multi_index::identity<CTxMemPoolEntryRef>,
                CompareTxMemPoolEntryByModifiedFeeRate>,
            // sorted by entry time
            boost::multi_index::ordered_non_unique<
                boost::multi_index::tag<entry_time>,
                boost::multi_index::identity<CTxMemPoolEntryRef>,
                CompareTxMemPoolEntryByEntryTime>,
            // sorted topologically (insertion order)
            boost::multi_index::ordered_unique<
                boost::multi_index::tag<entry_id>,
                boost::multi_index::identity<CTxMemPoolEntryRef>,
                CompareTxMemPoolEntryByEntryId>>,
        ChunkedSlabAllocator<CTxMemPoolEntryRef>>
        indexed_transaction_set;

    /**
     * This mutex needs to be locked when accessing `mapTx` or other members
     * that are guarded by it.
     *
     * @par Consistency guarantees
     * By design, it is guaranteed that:
     *
     * 1. Locking both `cs_main` and `mempool.cs` will give a view of mempool
     *    that is consistent with current chain tip (`ActiveChain()` and
     *    `CoinsTip()`) and is fully populated. Fully populated means that if
     *    the current active chain is missing transactions that were present in
     *    a previously active chain, all the missing transactions will have been
     *    re-added to the mempool and should be present if they meet size and
     *    consistency constraints.
     *
     * 2. Locking `mempool.cs` without `cs_main` will give a view of a mempool
     *    consistent with some chain that was active since `cs_main` was last
     *    locked, and that is fully populated as described above. It is ok for
     *    code that only needs to query or remove transactions from the mempool
     *    to lock just `mempool.cs` without `cs_main`.
     *
     * To provide these guarantees, it is necessary to lock both `cs_main` and
     * `mempool.cs` whenever adding transactions to the mempool and whenever
     * changing the chain tip. It's necessary to keep both mutexes locked until
     * the mempool is consistent with the new chain tip and fully populated.
     */
    mutable RecursiveMutex cs;
    indexed_transaction_set mapTx GUARDED_BY(cs);

    using txiter = indexed_transaction_set::nth_index<0>::type::const_iterator;
    typedef std::set<txiter, CompareIteratorById> setEntries;
    typedef std::set<txiter, CompareIteratorByRevEntryId> setRevTopoEntries;

    using LiveTxTree =
        RadixTree<CTxMemPoolEntry, MemPoolEntryRadixTreeAdapter,
                  GlobalConcurrentSlabAllocator<std::byte, 1024>>;
    LiveTxTree m_tx_tree;
    //! mapTx.size(), written with cs held so that size() needn't take it.
    std::atomic<size_t> m_size{0};
    RadixTree<CTxMemPoolEntry, MemPoolEntryRadixTreeAdapter> finalizedTxs;

private:
    void UpdateParent(txiter entry, txiter parent, bool add)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void UpdateChild(txiter entry, txiter child, bool add)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Track locally submitted transactions to periodically retry initial
     * broadcast. The flag on each entry is authoritative. The count mirrors the
     * flags and the log is a superset of the flagged entries, for enumeration.
     * All three change under cs; reads of the flag and the count are lock-free.
     */
    std::atomic<size_t> m_unbroadcast_count{0};
    mutable StdMutex m_unbroadcast_log_mutex;
    mutable std::vector<TxId> m_unbroadcast_log
        GUARDED_BY(m_unbroadcast_log_mutex);
    /** Drop log entries no longer flagged, and return the remaining set. */
    std::set<TxId> CompactUnbroadcastLog() const
        EXCLUSIVE_LOCKS_REQUIRED(m_unbroadcast_log_mutex);

    /**
     * Helper function to calculate all in-mempool ancestors of staged_ancestors
     * @param[in]   staged_ancestors    Should contain entries in the mempool.
     * @param[out]  setAncestors        Will be populated with all mempool
     *                                  ancestors.
     * @param[in]   unfinalizedOnly     When true, stop at already
     *                                  avalanche-finalized ancestors.
     */
    void CalculateAncestors(setEntries &setAncestors,
                            CTxMemPoolEntry::Parents &staged_ancestors,
                            bool unfinalizedOnly = false) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

public:
    using NextTxMap =
        RadixTreeMap<COutPoint, CTransactionRef, SaltedOutpointEncoder>;

private:
    /**
     * Which pool transaction spends each outpoint. Writers hold cs; readers may
     * be lock-free through mapNextTx below and see each key atomically, with no
     * ordering across keys or against the rest of the pool's state.
     */
    NextTxMap m_next_tx GUARDED_BY(cs);

    /**
     * Which pool transactions read each outpoint (read inputs, flags 05):
     * (outpoint, reader txid). A read is not a claim: a reader and a spender
     * of one coin do not conflict, and both may be mined in one block. A
     * block that spends the coin evicts its readers (removeReadersOfSpent).
     */
    std::set<std::pair<COutPoint, TxId>> m_readers GUARDED_BY(cs);

public:
    const NextTxMap &mapNextTx{m_next_tx};
    std::map<TxId, Amount> mapDeltas GUARDED_BY(cs);

    using Options = kernel::MemPoolOptions;

    const Options m_opts;

    //! The policy chosen at construction. Call it only under cs.
    MempoolPolicy &Policy() const { return *m_policy; }

    /**
     * Create a new CTxMemPool.
     * Sanity checks will be off by default for performance, because otherwise
     * accepting transactions becomes O(N^2) where N is the number of
     * transactions in the pool.
     */
    CTxMemPool(const Config &config, Options opts);
    ~CTxMemPool();

    /**
     * If sanity-checking is turned on, check makes sure the pool is consistent
     * (does not contain two transactions that spend the same inputs, all inputs
     * are in the mapNextTx array). If sanity-checking is turned off, check does
     * nothing.
     */
    void check(const CCoinsViewCache &active_coins_tip,
               int64_t spendheight) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    // addUnchecked must update state for all parents of a given transaction,
    // updating child links as necessary.
    txiter addUnchecked(CTxMemPoolEntryRef entry,
                        bool has_mempool_parents = true,
                        const std::vector<int32_t> *batch_parent_indices = nullptr,
                        const std::vector<txiter> *batch_iters = nullptr,
                        std::span<const txiter> known_parent_iters = {},
                        std::optional<uint64_t> reuse_entry_id = std::nullopt)
        EXCLUSIVE_LOCKS_REQUIRED(cs, cs_main);
    /**
     * Replace an entry with a variant of it: a transaction with the same TxId,
     * so the same inputs and outputs, and another hash. The variant takes the
     * entry's place in the topological order, by its entry id, and its fee,
     * which the same inputs and outputs make the same. Its children stay,
     * linked to it, and it keeps the entry's time, so it expires when the
     * entry would have, and whether it awaits a first broadcast or was
     * finalized. Held children linked to the entry link to the variant.
     *
     * The body changed, so the policy and subscribers hear of a removal for a
     * conflict and then an addition, in that order, as of any other change of
     * body; subscribers with `spent_coins`, the coins its inputs spend, which
     * are the entry's.
     *
     * @return the variant's entry, or nothing if no other variant of its
     *         TxId is here
     */
    std::optional<txiter> ReplaceVariant(const CTransactionRef &variant, int64_t sigchecks,
                                         unsigned int height,
                                         std::shared_ptr<const std::vector<Coin>> spent_coins)
        EXCLUSIVE_LOCKS_REQUIRED(cs, cs_main);
    txiter addUnchecked(CTxMemPoolEntryRef entry, bool search_mempool_parents,
                        std::span<const txiter> known_parent_iters)
        EXCLUSIVE_LOCKS_REQUIRED(cs, cs_main) {
        return addUnchecked(std::move(entry), search_mempool_parents, nullptr,
                            nullptr, known_parent_iters);
    }

    void removeRecursive(const CTransaction &tx, MemPoolRemovalReason reason)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void removeConflicts(const CTransaction &tx) EXCLUSIVE_LOCKS_REQUIRED(cs);
    /**
     * Remove, with their descendants, the pool transactions that read a coin
     * one of `vtx` spends: in the next block their read coin is gone.
     */
    void removeReadersOfSpent(const std::vector<CTransactionRef> &vtx)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    /** The number of waiting transactions that read outpoint. */
    size_t CountReaders(const COutPoint &outpoint) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool HasReaders() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return !m_readers.empty();
    }
    //! The pool transactions that read `outpoint`.
    std::vector<TxId> GetReaders(const COutPoint &outpoint) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void updateFeeForBlock() EXCLUSIVE_LOCKS_REQUIRED(cs);
    void
    removeForFinalizedBlock(const std::unordered_set<TxId, SaltedTxIdHasher>
                                &confirmedTxIdsInNonFinalizedBlocks)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    void clear(bool include_finalized_txs = false);
    // lock free
    void _clear() EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool CompareTopologically(const TxId &txida, const TxId &txidb) const;
    void getAllTxIds(std::vector<TxId> &vtxid) const;
    bool isSpent(const COutPoint &outpoint) const;
    unsigned int GetTransactionsUpdated() const;
    void AddTransactionsUpdated(unsigned int n);
    /**
     * Check that none of this transactions inputs are in the mempool, and thus
     * the tx is not dependent on other mempool transactions to be included in a
     * block.
     */
    bool HasNoInputsOf(const CTransaction &tx) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /** Affect CreateNewBlock prioritisation of transactions */
    void PrioritiseTransaction(const TxId &txid, const Amount nFeeDelta);
    void ApplyDelta(const TxId &txid, Amount &nFeeDelta) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void ClearPrioritisation(const TxId &txid) EXCLUSIVE_LOCKS_REQUIRED(cs);

    /** Get the transaction in the pool that spends the same prevout */
    CTransactionRef GetConflictTx(const COutPoint &prevout) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /** Returns an iterator to the given txid, if found */
    std::optional<txiter> GetIter(const TxId &txid) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Translate a set of txids into a set of pool iterators to avoid repeated
     * lookups.
     */
    setEntries GetIterSet(const std::set<TxId> &txids) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Remove a set of transactions from the mempool. If a transaction is in
     * this set, then all in-mempool descendants must also be in the set, unless
     * this transaction is being removed for being in a block.
     */
    void RemoveStaged(const setEntries &stage, MemPoolRemovalReason reason)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Calculate all in-mempool ancestors of entry.
     * The entry must already be in the mempool: direct parents are read from
     * its m_parents, which addUnchecked populates.
     *
     * unfinalizedOnly = when true, stop at already avalanche-finalized
     * ancestors. Defaults to false, which includes them.
     */
    void CalculateMemPoolAncestors(const CTxMemPoolEntryRef &entry,
                                   setEntries &setAncestors,
                                   bool unfinalizedOnly = false) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Populate setDescendants with all in-mempool descendants of hash.
     * Assumes that setDescendants includes all in-mempool descendants of
     * anything already in it.
     */
    void CalculateDescendants(txiter it, setEntries &setDescendants) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * The minimum fee to get into the mempool, which may itself not be enough
     * for larger-sized transactions.
     */
    CFeeRate GetMinFee() const { return GetMinFee(std::nullopt); }

private:
    /**
     * The policy's size limit as last read under cs, so that the minimum fee
     * can be read without the lock.
     */
    mutable std::atomic<size_t> m_size_limit_now{0};

public:
    //! The rolling minimum fee against `sizelimit`, or by default against the
    //! policy's size limit as last read.
    CFeeRate GetMinFee(std::optional<size_t> sizelimit) const;

    /**
     * Remove transactions from the mempool until its dynamic size is <=
     * sizelimit. pvNoSpendsRemaining, if set, will be populated with the list
     * of outpoints which are not in mempool which no longer have any spends in
     * this mempool.
     */
    void TrimToSize(size_t sizelimit,
                    std::vector<COutPoint> *pvNoSpendsRemaining = nullptr,
                    const std::function<bool(const TxId &)> &keep = {})
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * The mempool's own size limit now, as the policy sets it, giving nothing
     * back. Also what the minimum fee decays against until the next read.
     */
    size_t SizeLimitNow() const EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Expire all transaction (and their dependencies) in the mempool older than
     * time. Return the number of removed transactions.
     */
    int Expire(std::chrono::seconds time, const std::function<bool(const TxId &)> &keep = {})
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Reduce the size of the mempool by expiring and then trimming the mempool.
     */
    void LimitSize(CCoinsViewCache &coins_cache)
        EXCLUSIVE_LOCKS_REQUIRED(cs, ::cs_main);

    /**
     * @returns true if an initial attempt to load the persisted mempool was
     *     made, regardless of whether the attempt was successful or not
     */
    bool GetLoadTried() const;

    /**
     * Set whether or not an initial attempt to load the persisted mempool was
     * made (regardless of whether the attempt was successful or not)
     */
    void SetLoadTried(bool load_tried);

    /**
     * Number of transactions, without cs. Taken with other mempool state it
     * may be out of step unless cs is held.
     */
    unsigned long size() const noexcept {
        return m_size.load(std::memory_order_acquire);
    }

    uint64_t GetTotalTxSize() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return totalTxSize;
    }

    /**
     * The block size limit of the next block (the block size rule): the
     * finalized transactions are kept to what one such block can hold.
     * Validation sets it when the tip changes.
     */
    void SetBlockSizeLimit(uint64_t block_size_limit) {
        LOCK(cs);
        m_finalizedTxsFitter.setBlockSizeLimit(block_size_limit);
    }

    uint64_t GetFinalizedTxCount() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return m_finalizedTxsFitter.nBlockTx;
    }

    uint64_t GetTotalFinalizedTxSize() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return m_finalizedTxsFitter.nBlockSize -
               node::BlockFitter::CoinbaseAndHeaderSize();
    }

    uint64_t GetTotalFinalizedTxSigchecks() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return m_finalizedTxsFitter.nBlockSigChecks -
               node::BlockFitter::COINBASE_RESERVED_SIGCHECKS;
    }

    bool isWorthPolling(const CTransactionRef &tx) const
        EXCLUSIVE_LOCKS_REQUIRED(cs, !cs_conflicting);

    Amount GetTotalFee() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return m_total_fee;
    }

    bool exists(const TxId &txid) const { return m_tx_tree.contains(txid); }

    /**
     * Lock-free lookup, as are exists(), get() and info(). Each answer is correct
     * for that one index at some moment, with no atomicity against the other
     * indices: an entry appears here before mapNextTx and its links are updated,
     * and leaves after. Only immutable fields and the modified fee may be read
     * from the result without cs; its parent and child links can dangle.
     */
    RCUPtr<const CTxMemPoolEntry> getEntry(const TxId &txid) const {
        return m_tx_tree.get(txid);
    }

    /**
     * Call fn(const CTxMemPoolEntry &) if txid is in the pool, and return
     * whether it was. Same contract as getEntry(), with no reference count
     * change: fn must not keep a reference to the entry past its return. Hold
     * an RCULock around a batch of these to share one read section.
     */
    template <typename Callable>
    bool withEntry(const TxId &txid, Callable &&fn) const {
        return m_tx_tree.withLeaf(txid, std::forward<Callable>(fn));
    }

    bool setAvalancheFinalized(const CTxMemPoolEntryRef &tx,
                               const Consensus::Params &params,
                               const CBlockIndex &active_chain_tip,
                               Chainstate &active_chainstate,
                               std::vector<TxId> &finalizedTxIds)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, cs);

    bool isAvalancheFinalizedPreConsensus(const TxId &txid) const
        EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        return finalizedTxs.get(txid) != nullptr;
    }

    CTransactionRef get(const TxId &txid) const;
    TxMempoolInfo info(const TxId &txid) const;

    /**
     * Returns info for a transaction if its entry_sequence < last_sequence
     */
    TxMempoolInfo info_for_relay(const TxId &txid,
                                 uint64_t last_sequence) const;

    std::vector<TxMempoolInfo> infoAll() const;

    /** Copied relay facts for one current admission, without body ownership. */
    struct RelayAdmission {
        TxId txid;
        uint64_t entry_id;
        Amount fee;
        size_t vsize;
    };
    struct RelayAdmissions {
        uint64_t watermark;
        std::vector<RelayAdmission> entries;
    };

    /** Read currently-live admissions with entry_id > cursor, in ID order.
     * The captured watermark includes IDs whose entries were since removed;
     * clear() does not rewind it. Returned values own no iterators/body refs.
     * Work is O(log(mempool size) + returned entries), not a full-pool scan.
     *
     * The cursor belongs to this pool's lifetime, starts at zero, and must not
     * exceed its current watermark (otherwise throws std::invalid_argument).
     * Hold cs continuously through this read. This relies on the current
     * serialized ID assignment AND insertion: an allocated ID cannot publish
     * later after a reader has advanced past it. Concurrent reservation before
     * insertion would require a committed contiguous frontier or publication
     * journal instead; an atomic allocation counter is not such a frontier.
     * This is an admission suffix, not a removal/fee-update journal or proof
     * of continued membership after cs is released.
     */
    RelayAdmissions ReadRelayAdmissionsAfter(uint64_t cursor) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    uint64_t GetRelayAdmissionWatermark() const noexcept {
        return nextEntryId.load(std::memory_order_acquire) - 1;
    }
    uint64_t GetRemovalSequence() const noexcept {
        return m_removal_sequence.load(std::memory_order_acquire);
    }

    CFeeRate estimateFee() const;

    size_t DynamicMemoryUsage() const;
    size_t DynamicMemoryUsageLocked() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! The entries' own use and their links', without the indexes' overhead.
    size_t InnerUsage() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return cachedInnerUsage; }

    /**
     * The held set: bodies the policy keeps beside the live entries. It is
     * storage only. Nothing the mempool does to its live entries holds,
     * releases or evicts a held body, so a held body whose live parent leaves
     * stays, with its link to that parent, and the policy, told of the removal
     * by OnTxRemoved, decides what follows. A clear leaves it too. Nothing
     * that reads the live pool (relay, mining, RPC, fee estimation,
     * validation signals) sees a held body.
     *
     * Hold a body with its parents in the pool. Returns nullptr, holding
     * nothing, if that body is held already.
     */
    const HeldEntry *Hold(CTransactionRef tx, Amount fee, int sig_checks,
                          std::vector<PoolKey> parents)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Stop holding one body, leaving any held child with its link.
    std::optional<HeldEntry> EvictHeld(const PoolKey &key)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    const HeldEntry *FindHeld(const PoolKey &key) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Held bodies with this TxId.
    std::vector<const HeldEntry *> FindHeldByTxId(const TxId &txid) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! The held bodies spending this outpoint, in the order they were held.
    std::span<const PoolKey> HeldSpendersOf(const COutPoint &outpoint) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! The held bodies linked to `parent` as a parent, live or held, by key.
    std::vector<PoolKey> HeldChildrenOf(const PoolKey &parent) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! `key`'s held descendants through the links, parents before children.
    std::vector<PoolKey> HeldDescendantsOf(const PoolKey &key) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    //! Every held body, parents before children.
    std::vector<const HeldEntry *> HeldOrdered() const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    size_t HeldCount() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_held.size();
    }
    //! The held set's memory, apart from DynamicMemoryUsage, which is the
    //! live pool's.
    size_t HeldUsage() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_held_usage;
    }
    static size_t HeldUsageOf(const CTransaction &tx, size_t parents);
    /** Check the entire staged batch before publishing any mutation. Unlike
     * ordinary single admission, an atomic batch does not evict existing txs. */
    bool CanFitRawTxBatch(const std::vector<const CTxMemPoolEntry *> &entries) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /** Adds a transaction to the unbroadcast set */
    void AddUnbroadcastTx(const TxId &txid);

    /** Removes a transaction from the unbroadcast set */
    void RemoveUnbroadcastTx(const TxId &txid, const bool unchecked = false);

    /** Returns transactions in unbroadcast set */
    std::set<TxId> GetUnbroadcastTxs() const;

    /** Returns the unbroadcast count without copying the transaction IDs. */
    size_t GetUnbroadcastTxCount() const noexcept {
        return m_unbroadcast_count.load(std::memory_order_relaxed);
    }

    /** Returns whether a txid is in the unbroadcast set */
    bool IsUnbroadcastTx(const TxId &txid) const {
        if (m_unbroadcast_count.load(std::memory_order_relaxed) == 0) {
            return false;
        }
        bool unbroadcast{false};
        m_tx_tree.withLeaf(txid, [&](const CTxMemPoolEntry &entry) {
            unbroadcast = entry.IsUnbroadcast();
        });
        return unbroadcast;
    }

    /** Guards this internal counter for external reporting */
    uint64_t GetAndIncrementSequence() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_sequence_number++;
    }

    uint64_t GetSequence() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_sequence_number;
    }

    bool HasOrphans() const noexcept NO_THREAD_SAFETY_ANALYSIS {
        return m_orphanage && !m_orphanage->Empty();
    }

    bool HasConflicting() const noexcept NO_THREAD_SAFETY_ANALYSIS {
        return m_conflicting && !m_conflicting->Empty();
    }

    template <typename Callable>
    auto withOrphanage(Callable &&func) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_orphanage) {
        LOCK(cs_orphanage);
        assert(m_orphanage);
        return func(*m_orphanage);
    }

    template <typename Callable>
    auto withConflicting(Callable &&func) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_conflicting) {
        LOCK(cs_conflicting);
        assert(m_conflicting);
        return func(*m_conflicting);
    }

    void FlushPendingOverlayAdds() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    void WarmMerklixOverlayIfNeeded(const BlockHash &tip_hash,
                                   uint64_t next_height, uint64_t next_mtp) const;


    /** Shared speculative transaction overlay; not proof of script validity. */
    lotus::v2::MerklixOverlayManager &GetMerklixOverlay() const
        EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        FlushPendingOverlayAdds();
        return m_merklix_overlay;
    }

    lotus::v2::MerklixOverlayManager &GetOverlayManager() const
        EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return GetMerklixOverlay();
    }

    const lotus::v2::MempoolOverlayLayer &FreezeEpochBatch()
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * O(1) immutable Subtree A view of the complete current mempool: the
     * speculative overlay's slab Merklix tree after deferred overlay updates
     * are applied, pinned together with its membership version and bottom-k
     * MinHash. Digests are completed lazily by the holder, outside cs. Returns
     * nullptr (caller falls back) if overlay membership does not equal mapTx.
     */
    std::shared_ptr<const lotus::v2::txmerklix::Snapshot>
    PinTxMerklixSnapshot() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    void SyncMerklixOverlayToTip(const BlockHash &tip_hash,
                                uint64_t next_height, uint64_t parent_mtp) const
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    void ConnectBlockReset(const BlockHash &tip_hash,
                           uint64_t next_height, uint64_t parent_mtp)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    /**
     * Tell the pool the dust limit of the next block (V2DustLimitAfter the
     * tip). A transaction's outputs are judged against the limit of the
     * block that includes it, and so is what it burns for its token
     * outputs, so when the limit rises, every transaction with a native
     * output below the new limit or a fee below its token burn at the new
     * limit is removed, with its descendants. ConnectBlockReset calls this at every change of tip.
     */
    void RemoveBelowDustLimit(uint64_t dust_limit)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    double GetRollingMinimumFeeRate() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return rollingMinimumFeeRate; }
    int64_t GetLastRollingFeeUpdate() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return lastRollingFeeUpdate; }
    bool GetBlockSinceLastRollingFeeBump() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return blockSinceLastRollingFeeBump; }

    void MarkSnapshotEntryChanged(const TxId &id) const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        m_snapshot_changed_entries.insert(id);
    }
    const std::set<TxId> &SnapshotChangedEntries() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_snapshot_changed_entries;
    }
    uint64_t GetSnapshotResetSequence() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        return m_snapshot_reset_seq;
    }
    bool HasSnapshotState() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return m_snapshot_initialized; }
    bool SnapshotNeedsReset() const EXCLUSIVE_LOCKS_REQUIRED(cs) { return m_snapshot_needs_reset; }
    void ClearSnapshotChanges() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        m_snapshot_changed_entries.clear();
        m_snapshot_needs_reset = false;
        m_snapshot_initialized = true;
    }
    bool DeferSnapshotIfActive() const EXCLUSIVE_LOCKS_REQUIRED(cs) {
        if (m_snapshot_defer_depth == 0) return false;
        m_snapshot_dirty = true;
        return true;
    }
    void ClearSnapshotDirty() const EXCLUSIVE_LOCKS_REQUIRED(cs) { m_snapshot_dirty = false; }
    class ScopedSnapshotDefer {
        const CTxMemPool &m_pool;
        bool m_flush_on_exit{true};
    public:
        explicit ScopedSnapshotDefer(const CTxMemPool &pool) EXCLUSIVE_LOCKS_REQUIRED(pool.cs)
            : m_pool(pool) { ++m_pool.m_snapshot_defer_depth; }
        void CancelFlush() noexcept { m_flush_on_exit = false; }
        ~ScopedSnapshotDefer();
        ScopedSnapshotDefer(const ScopedSnapshotDefer &) = delete;
        ScopedSnapshotDefer &operator=(const ScopedSnapshotDefer &) = delete;
    };

    bool TryClearAllForConnectedBlock(const std::vector<CTransactionRef> &vtx)
        EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Project Hamilton (opencbdc-tx) style 64-shard compact in-memory UHS
     * and mempool-spent outpoint fast-filter (<50 ns double-spend rejection).
     */
    lotus::v2::UtxoFastFilter &GetUtxoFastFilter() const noexcept {
        return m_utxo_fast_filter;
    }

    bool IsSpentFast(const COutPoint &outpoint) const noexcept {
        return m_utxo_fast_filter.IsSpentInMempool(
            outpoint.GetTxId().begin(), outpoint.GetN());
    }

    bool MayExistInChainOrMempoolFast(const COutPoint &outpoint) const noexcept {
        return m_utxo_fast_filter.MayExistInChainOrMempool(
            outpoint.GetTxId().begin(), outpoint.GetN());
    }

private:
    mutable lotus::v2::UtxoFastFilter m_utxo_fast_filter;
    mutable std::set<TxId> m_snapshot_changed_entries GUARDED_BY(cs);
    mutable uint64_t m_snapshot_reset_seq GUARDED_BY(cs){1};
    mutable bool m_snapshot_initialized GUARDED_BY(cs){false};
    mutable bool m_snapshot_needs_reset GUARDED_BY(cs){true};
    mutable unsigned int m_snapshot_defer_depth GUARDED_BY(cs){0};
    mutable bool m_snapshot_dirty GUARDED_BY(cs){false};
    mutable lotus::v2::MerklixOverlayManager m_merklix_overlay GUARDED_BY(cs);
    mutable std::vector<std::tuple<CTransactionRef, int64_t, int64_t>>
        m_pending_overlay_adds GUARDED_BY(cs);
    mutable std::vector<TxId> m_pending_overlay_removes GUARDED_BY(cs);
    mutable std::atomic<bool> m_overlay_warm{false};
    //! The dust limit last given to RemoveBelowDustLimit.
    uint64_t m_dust_limit GUARDED_BY(cs){0};
    /** Set ancestor state for an entry */
    void UpdateEntryForAncestors(txiter it, const setEntries *setAncestors)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    /**
     * Update parents of `it` to add/remove it as a child transaction.
     */
    void UpdateParentsOf(bool add, txiter it) EXCLUSIVE_LOCKS_REQUIRED(cs);
    /**
     * For each transaction being removed, update ancestors and any direct
     * children.
     */
    void UpdateForRemoveFromMempool(const setEntries &entriesToRemove)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
    /** Sever link between specified transaction and direct children. */
    void UpdateChildrenForRemoval(txiter entry) EXCLUSIVE_LOCKS_REQUIRED(cs);

    /**
     * Before calling removeUnchecked for a given transaction,
     * UpdateForRemoveFromMempool must be called on the entire (dependent) set
     * of transactions being removed at the same time. We use each
     * CTxMemPoolEntry's setMemPoolParents in order to walk ancestors of a given
     * transaction that is removed, so we can't remove intermediate transactions
     * in a chain before we've updated all the state for the removal.
     */
    void removeUnchecked(txiter entry, MemPoolRemovalReason reason)
        EXCLUSIVE_LOCKS_REQUIRED(cs);
};

/**
 * CCoinsView that brings transactions from a mempool into view.
 * It does not check for spendings by memory pool transactions.
 * Instead, it provides access to all Coins which are either unspent in the
 * base CCoinsView, are outputs from any mempool transaction, or are
 * tracked temporarily to allow transaction dependencies in package validation.
 * This allows transaction replacement to work as expected, as you want to
 * have all inputs "available" to check signatures, and any cycles in the
 * dependency graph are checked directly in AcceptToMemoryPool.
 * It also allows you to sign a double-spend directly in
 * signrawtransactionwithkey and signrawtransactionwithwallet,
 * as long as the conflicting transaction is not yet confirmed.
 */
class CCoinsViewMemPool : public CCoinsViewBacked {
    /**
     * Coins made available by transactions being validated. Tracking these
     * allows for package validation, since we can access transaction outputs
     * without submitting them to mempool.
     */
    std::unordered_map<COutPoint, Coin, SaltedOutpointHasher> m_temp_added;

    /**
     * Set of all coins that have been fetched from mempool or created using
     * PackageAddTransaction (not base). Used to track the origin of a coin, see
     * GetNonBaseCoins().
     */
    mutable std::unordered_set<COutPoint, SaltedOutpointHasher>
        m_non_base_coins;

protected:
    const CTxMemPool &mempool;

public:
    CCoinsViewMemPool(CCoinsView *baseIn, const CTxMemPool &mempoolIn);
    /**
     * GetCoin, returning whether it exists and is not spent. Also updates
     * m_non_base_coins if the coin is not fetched from base.
     */
    std::optional<Coin> GetCoin(const COutPoint &outpoint) const override;
    /**
     * Add the coins created by this transaction. These coins are only
     * temporarily stored in m_temp_added and cannot be flushed to the back end.
     * Only used for package validation.
     */
    void PackageAddTransaction(const CTransactionRef &tx);
    /** Get all coins in m_non_base_coins. */
    std::unordered_set<COutPoint, SaltedOutpointHasher>
    GetNonBaseCoins() const {
        return m_non_base_coins;
    }
    /** Clear m_temp_added and m_non_base_coins. */
    void Reset();
};

#endif // BITCOIN_TXMEMPOOL_H
