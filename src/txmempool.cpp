// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txmempool.h>

#include <blockindex.h>
#include <clientversion.h>
#include <coins.h>
#include <common/system.h>
#include <config.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <logging.h>
#include <logging/values.h>
#include <lotus_v2/fee_hysteresis.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/node_profile.h>
#include <node/metrics.h>
#include <node/snapshot.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <reverse_iterator.h>
#include <undo.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/time.h>
#include <validation.h> // For Chainstate
#include <validationinterface.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <vector>

void CTxMemPool::CalculateAncestors(setEntries &setAncestors,
                                    CTxMemPoolEntry::Parents &staged_ancestors,
                                    bool fSearchFinalized /* = true */) const {
    while (!staged_ancestors.empty()) {
        const auto stage = staged_ancestors.begin()->get();

        txiter stageit = mapTx.find(stage->GetTx().GetId());
        assert(stageit != mapTx.end());
        setAncestors.insert(stageit);
        staged_ancestors.erase(staged_ancestors.begin());

        const CTxMemPoolEntry::Parents &parents =
            (*stageit)->GetMemPoolParentsConst();
        for (const auto &parent : parents) {
            if (!fSearchFinalized && isAvalancheFinalizedPreConsensus(
                                         parent.get()->GetTx().GetId())) {
                continue;
            }
            txiter parent_it = mapTx.find(parent.get()->GetTx().GetId());
            assert(parent_it != mapTx.end());

            // If this is a new ancestor, add it.
            if (setAncestors.count(parent_it) == 0) {
                staged_ancestors.insert(parent);
            }
        }
    }
}

void CTxMemPool::CalculateMemPoolAncestors(
    const CTxMemPoolEntryRef &entry, setEntries &setAncestors,
    bool fSearchForParents /* = true */,
    bool fSearchFinalized /* = true */) const {
    CTxMemPoolEntry::Parents staged_ancestors;
    const CTransaction &tx = entry->GetTx();

    if (fSearchForParents) {
        // Get parents of this transaction that are in the mempool
        // GetMemPoolParents() is only valid for entries in the mempool, so we
        // iterate mapTx to find parents.
        for (const CTxIn &in : tx.vin) {
            if (in.nFlags == 3) {
                continue;
            }
            if (!fSearchFinalized &&
                isAvalancheFinalizedPreConsensus(in.prevout.GetTxId())) {
                continue;
            }
            std::optional<txiter> piter = GetIter(in.prevout.GetTxId());
            if (!piter) {
                continue;
            }
            staged_ancestors.insert(**piter);
        }
    } else {
        // If we're not searching for parents, we require this to be an entry in
        // the mempool already.
        if (fSearchFinalized) {
            staged_ancestors = entry->GetMemPoolParentsConst();
        } else {
            for (const auto &parent : entry->GetMemPoolParentsConst()) {
                if (!isAvalancheFinalizedPreConsensus(
                        parent.get()->GetTx().GetId())) {
                    staged_ancestors.insert(parent);
                }
            }
        }
    }

    CalculateAncestors(setAncestors, staged_ancestors, fSearchFinalized);
}

void CTxMemPool::UpdateParentsOf(bool add, txiter it) {
    // add or remove this tx as a child of each parent
    for (const auto &parent : (*it)->GetMemPoolParentsConst()) {
        auto parent_it = mapTx.find(parent.get()->GetTx().GetId());
        assert(parent_it != mapTx.end());
        UpdateChild(parent_it, it, add);
    }
}

void CTxMemPool::UpdateChildrenForRemoval(txiter it) {
    const CTxMemPoolEntry::Children &children =
        (*it)->GetMemPoolChildrenConst();
    for (const auto &child : children) {
        auto updateIt = mapTx.find(child.get()->GetTx().GetId());
        assert(updateIt != mapTx.end());
        UpdateParent(updateIt, it, false);
    }
}

void CTxMemPool::UpdateForRemoveFromMempool(const setEntries &entriesToRemove) {
    for (txiter removeIt : entriesToRemove) {
        // Note that UpdateParentsOf severs the child links that point to
        // removeIt in the entries for the parents of removeIt.
        UpdateParentsOf(false, removeIt);
    }

    // After updating all the parent links, we can now sever the link between
    // each transaction being removed and any mempool children (ie, update
    // CTxMemPoolEntry::m_parents for each direct child of a transaction being
    // removed).
    for (txiter removeIt : entriesToRemove) {
        UpdateChildrenForRemoval(removeIt);
    }
}

CTxMemPool::CTxMemPool(const Config &config, Options opts)
    : m_finalizedTxsFitter(node::BlockFitter(config)),
      m_orphanage(std::make_unique<TxOrphanage>()),
      m_conflicting(std::make_unique<TxConflicting>()),
      m_opts{std::move(opts)} {
    static OrdinaryPolicy ordinary;
    m_policy = m_opts.policy ? m_opts.policy.get() : &ordinary;
    LOCK(cs);
    SizeLimitNow();
    _clear();
    node::PublishMempoolSnapshot(*this);
}

CTxMemPool::~CTxMemPool() = default;

bool CTxMemPool::isSpent(const COutPoint &outpoint) const {
    return mapNextTx.contains(outpoint);
}

unsigned int CTxMemPool::GetTransactionsUpdated() const {
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n) {
    nTransactionsUpdated += n;
}

CTxMemPool::txiter CTxMemPool::addUnchecked(
    CTxMemPoolEntryRef entry,
    bool has_mempool_parents,
    const std::vector<int32_t> *batch_parent_indices,
    const std::vector<txiter> *batch_iters,
    std::span<const txiter> known_parent_iters,
    std::optional<uint64_t> reuse_entry_id) {
    AssertLockHeld(cs);
    // get a guaranteed unique id (in case tests re-use the same object), or
    // the place of the entry this one replaces
    entry->SetEntryId(reuse_entry_id ? *reuse_entry_id : nextEntryId++);

    // Update transaction for any feeDelta created by PrioritiseTransaction
    if (!mapDeltas.empty()) {
        Amount feeDelta = Amount::zero();
        ApplyDelta(entry->GetTx().GetId(), feeDelta);
        // The following call to UpdateModifiedFee assumes no previous fee
        // modifications
        Assume(entry->GetFee() == entry->GetModifiedFee());
        entry->UpdateModifiedFee(feeDelta);
    }

    const bool had_mempool_txs = !mapTx.empty();

    // Add to memory pool without checking anything.
    // Used by AcceptToMemoryPool(), which DOES do all the appropriate checks.
    auto [newit, inserted] = mapTx.insert(entry);
    // Sanity check: It is a programming error if insertion fails (uniqueness
    // invariants in mapTx are violated, etc)
    assert(inserted);
    m_size.store(mapTx.size(), std::memory_order_release);
    // Sanity check: We should always end up inserting at the end of the
    // entry_id index
    assert(reuse_entry_id || &*mapTx.get<entry_id>().rbegin() == &*newit);
    m_tx_tree.insert(entry);

    // Update cachedInnerUsage to include contained transaction's usage.
    // (When we update the entry for in-mempool parents, memory usage will be
    // further updated.)
    cachedInnerUsage += entry->DynamicMemoryUsage();

    const CTransactionRef tx = entry->GetSharedTx();
    const TxId *last_parent_txid = nullptr;
    for (size_t i = 0; i < tx->vin.size(); ++i) {
        const CTxIn &in = tx->vin[i];
        if (in.nFlags == 3) {
            continue;
        }
        // Admission excludes conflicting claims under cs before reaching here.
        Assume(m_next_tx.insert(in.prevout, tx));
        m_utxo_fast_filter.MarkSpentInMempool(in.prevout.GetTxId().begin(),
                                              in.prevout.GetN());
        if (has_mempool_parents && had_mempool_txs &&
            (last_parent_txid == nullptr ||
             *last_parent_txid != in.prevout.GetTxId())) {
            last_parent_txid = &in.prevout.GetTxId();
            if (batch_parent_indices != nullptr && batch_iters != nullptr &&
                i < batch_parent_indices->size() &&
                (*batch_parent_indices)[i] >= 0) {
                const txiter pit = (*batch_iters)[(*batch_parent_indices)[i]];
                if (pit != newit) {
                    UpdateParent(newit, pit, true);
                    UpdateChild(pit, newit, true);
                }
            } else {
                auto pit = mapTx.find(*last_parent_txid);
                if (pit != mapTx.end() && pit != newit) {
                    UpdateParent(newit, pit, true);
                    UpdateChild(pit, newit, true);
                }
            }
        }
    }
    if (!has_mempool_parents) {
        for (const txiter &pit : known_parent_iters) {
            if (pit != mapTx.end() && pit != newit) {
                UpdateParent(newit, pit, true);
                UpdateChild(pit, newit, true);
            }
        }
    }

    for (uint32_t i = 0; i < tx->vout.size(); ++i) {
        if (!tx->vout[i].IsNull() && !tx->vout[i].scriptPubKey.IsUnspendable()) {
            m_utxo_fast_filter.AddUnspent(tx->GetId().begin(), i);
        }
    }
    m_policy->OnTxAdded(tx, entry->GetEntryId());
    m_pending_overlay_adds.emplace_back(tx, entry->GetFee() / SATOSHI,
                                       entry->GetSigChecks());
    m_overlay_warm.store(false, std::memory_order_relaxed);

    nTransactionsUpdated++;
    totalTxSize += entry->GetTxSize();
    node::SetMempoolMetrics(mapTx.size(), totalTxSize);
    m_total_fee += entry->GetFee();
    MarkSnapshotEntryChanged(tx->GetId());
    node::PublishMempoolSnapshot(*this);
    return newit;
}

void CTxMemPool::removeUnchecked(txiter it, MemPoolRemovalReason reason) {
    // We increment mempool sequence value no matter removal reason
    // even if not directly reported below.
    uint64_t mempool_sequence = GetAndIncrementSequence();

    AssertLockHeld(cs);
    m_policy->OnTxRemoved((*it)->GetSharedTx(), (*it)->GetEntryId(), reason);

    const CTransaction &tx = (*it)->GetTx();
    const TxId &txid = tx.GetId();
    m_overlay_warm.store(false, std::memory_order_relaxed);
    ++m_snapshot_reset_seq;
    MarkSnapshotEntryChanged(txid);

    if (m_snapshot_defer_depth > 0) {
        m_pending_overlay_removes.push_back(txid);
    } else {
        FlushPendingOverlayAdds();
        RemoveTransactionFromOverlay(m_merklix_overlay, tx);
    }

    if (reason != MemPoolRemovalReason::BLOCK) {
        if (m_opts.signals) {
            // Notify clients that a transaction has been removed from the
            // mempool for any reason except being included in a block. Clients
            // interested in transactions included in blocks can subscribe to
            // the BlockConnected notification.
            m_opts.signals->TransactionRemovedFromMempool(
                (*it)->GetSharedTx(), reason, mempool_sequence);
        }

        if (auto removed_tx = finalizedTxs.remove(txid)) {
            m_finalizedTxsFitter.removeTxUnchecked(removed_tx->GetTxSize(),
                                                   removed_tx->GetSigChecks(),
                                                   removed_tx->GetFee());
        }
    }

    if (reason != MemPoolRemovalReason::BLOCK) {
        for (uint32_t i = 0; i < tx.vout.size(); ++i) {
            if (!tx.vout[i].IsNull() && !tx.vout[i].scriptPubKey.IsUnspendable())
                m_utxo_fast_filter.RemoveUnspent(txid.begin(), i);
        }
    }
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        // A removed entry only ever gives up its own claims.
        const auto removed_claim{m_next_tx.extractEntry(txin.prevout)};
        Assume(removed_claim && removed_claim->value.get() == &tx);
        m_utxo_fast_filter.UnmarkSpentInMempool(txin.prevout.GetTxId().begin(), txin.prevout.GetN());
        if (reason == MemPoolRemovalReason::BLOCK)
            m_utxo_fast_filter.RemoveUnspent(txin.prevout.GetTxId().begin(), txin.prevout.GetN());
    }

    /* add logging because unchecked */
    RemoveUnbroadcastTx(txid, true);

    totalTxSize -= (*it)->GetTxSize();
    // (one entry is about to leave mapTx)
    node::SetMempoolMetrics(mapTx.size() - 1, totalTxSize);
    if (auto *metrics{node::GetNodeMetrics()}) {
        static_assert(int(MemPoolRemovalReason::MANUAL) == 6 &&
                          int(MemPoolRemovalReason::FEE_FLOOR) == 7,
                      "update MempoolRemovalReasons() in node/metrics.cpp");
        metrics->mempool_removed.Add(size_t(reason));
    }
    m_total_fee -= (*it)->GetFee();
    cachedInnerUsage -= (*it)->DynamicMemoryUsage();
    cachedInnerUsage -=
        memusage::DynamicUsage((*it)->GetMemPoolParentsConst()) +
        memusage::DynamicUsage((*it)->GetMemPoolChildrenConst());
    m_tx_tree.remove(txid);
    mapTx.erase(it);
    m_size.store(mapTx.size(), std::memory_order_release);
    nTransactionsUpdated++;
    // After the removal is visible, so that a reader that caches a lookup under
    // this sequence can't have seen the entry that it says is gone.
    m_removal_sequence.fetch_add(1, std::memory_order_release);
}

// Calculates descendants of entry that are not already in setDescendants, and
// adds to setDescendants. Assumes entryit is already a tx in the mempool and
// CTxMemPoolEntry::m_children is correct for tx and all descendants. Also
// assumes that if an entry is in setDescendants already, then all in-mempool
// descendants of it are already in setDescendants as well, so that we can save
// time by not iterating over those entries.
void CTxMemPool::CalculateDescendants(txiter entryit,
                                      setEntries &setDescendants) const {
    setEntries stage;
    if (setDescendants.count(entryit) == 0) {
        stage.insert(entryit);
    }
    // Traverse down the children of entry, only adding children that are not
    // accounted for in setDescendants already (because those children have
    // either already been walked, or will be walked in this iteration).
    while (!stage.empty()) {
        txiter it = *stage.begin();
        setDescendants.insert(it);
        stage.erase(stage.begin());

        const CTxMemPoolEntry::Children &children =
            (*it)->GetMemPoolChildrenConst();
        for (const auto &child : children) {
            txiter childiter = mapTx.find(child.get()->GetTx().GetId());
            assert(childiter != mapTx.end());

            if (!setDescendants.count(childiter)) {
                stage.insert(childiter);
            }
        }
    }
}

void CTxMemPool::removeRecursive(const CTransaction &origTx,
                                 MemPoolRemovalReason reason) {
    // Remove transaction from memory pool.
    AssertLockHeld(cs);
    setEntries txToRemove;
    txiter origit = mapTx.find(origTx.GetId());
    if (origit != mapTx.end()) {
        txToRemove.insert(origit);
    } else {
        // When recursively removing but origTx isn't in the mempool be sure to
        // remove any children that are in the pool. This can happen during
        // chain re-orgs if origTx isn't re-accepted into the mempool for any
        // reason.
        for (uint32_t n = 0; n < origTx.vout.size(); ++n) {
            const auto child_tx{mapNextTx.get(COutPoint(origTx.GetId(), n))};
            if (!child_tx) {
                continue;
            }
            txiter nextit = mapTx.find((*child_tx)->GetId());
            assert(nextit != mapTx.end());
            txToRemove.insert(nextit);
        }
    }

    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }

    RemoveStaged(setAllRemoves, reason);
}

void CTxMemPool::removeConflicts(const CTransaction &tx) {
    // Remove transactions which depend on inputs of tx, recursively
    AssertLockHeld(cs);
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        if (auto txConflictRef = mapNextTx.get(txin.prevout).value_or(nullptr)) {
            const CTransaction &txConflict = *txConflictRef;
            if (txConflict != tx) {
                // We reject blocks that contains a tx conflicting with a
                // finalized tx, so this should never happen
                Assume(!isAvalancheFinalizedPreConsensus(txConflict.GetId()));
                ClearPrioritisation(txConflict.GetId());
                removeRecursive(txConflict, MemPoolRemovalReason::CONFLICT);
            }
        }
    }
}

/**
 * Called when a block is connected. Updates the miner fee estimator.
 */
void CTxMemPool::updateFeeForBlock() {
    AssertLockHeld(cs);
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = true;
    node::PublishMempoolSnapshot(*this);
}

void CTxMemPool::removeForFinalizedBlock(
    const std::unordered_set<TxId, SaltedTxIdHasher>
        &confirmedTxIdsInNonFinalizedBlocks) {
    AssertLockHeld(cs);

    ScopedSnapshotDefer snapshot_defer(*this);
    std::vector<CTxMemPoolEntryRef> finalizedTxsToKeep;
    finalizedTxs.forEachLeaf(
        [&](const CTxMemPoolEntryRef &entry) NO_THREAD_SAFETY_ANALYSIS {
            if (mapTx.count(entry->GetTx().GetId()) > 0 ||
                confirmedTxIdsInNonFinalizedBlocks.count(
                    entry->GetTx().GetId()) > 0) {
                // The transaction is either in the mempool (not confirmed) or
                // confirmed in a non-finalized block (which might be rejeted by
                // avalanche), so we keep it in the radix tree.
                finalizedTxsToKeep.push_back(entry);
            }

            // All the other transactions are either confirmed in the finalized
            // block or in one of its ancestors.
            return true;
        });

    // Clear the radix tree and add back the transactions that are not confirmed
    decltype(finalizedTxs) empty;
    std::swap(finalizedTxs, empty);

    m_finalizedTxsFitter.resetBlock();
    for (const auto &entry : finalizedTxsToKeep) {
        // We don't need to proceed to all the checks that happen during
        // finalization here so we only recompute the size and sigchecks.
        if (finalizedTxs.insert(entry)) {
            m_finalizedTxsFitter.addTx(entry->GetTxSize(),
                                       entry->GetSigChecks(), entry->GetFee());
        }
    }

    nTransactionsUpdated++;
    node::PublishMempoolSnapshot(*this);
}

void CTxMemPool::_clear() {
    AssertLockHeld(cs);
    m_policy->OnCleared();
    {
        StdLockGuard guard(m_unbroadcast_log_mutex);
        m_unbroadcast_log.clear();
        m_unbroadcast_count.store(0, std::memory_order_relaxed);
    }
    m_snapshot_changed_entries.clear();
    m_snapshot_needs_reset = true;
    ++m_snapshot_reset_seq;
    m_pending_overlay_adds.clear();
    m_pending_overlay_removes.clear();
    m_merklix_overlay.Clear();
    m_overlay_warm.store(true, std::memory_order_relaxed);
    m_tx_tree = LiveTxTree{};
    mapTx.clear();
    m_size.store(0, std::memory_order_release);
    m_next_tx.clear();
    mapTx.get_allocator().resource()->ReleaseUnusedChunks();
    m_removal_sequence.fetch_add(1, std::memory_order_release);
    m_utxo_fast_filter.ClearMempool();
    totalTxSize = 0;
    m_total_fee = Amount::zero();
    node::SetMempoolMetrics(0, 0);
    cachedInnerUsage = 0;
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = false;
    rollingMinimumFeeRate = 0;
    ++nTransactionsUpdated;
}

void CTxMemPool::FlushPendingOverlayAdds() const {
    AssertLockHeld(cs);
    if (m_pending_overlay_adds.empty() && m_pending_overlay_removes.empty()) {
        return;
    }
    if (m_pending_overlay_removes.empty()) {
        auto pending = std::move(m_pending_overlay_adds);
        m_pending_overlay_adds.clear();
        AddTransactionsToOverlayBatch(m_merklix_overlay, pending);
        return;
    }
    if (mapTx.empty() || m_pending_overlay_removes.size() >= mapTx.size()) {
        m_pending_overlay_adds.clear();
        m_pending_overlay_removes.clear();
        // Rebuilding the live pool must not discard frozen consensus epochs.
        auto &spec = m_merklix_overlay.GetSpeculativeOverlay();
        spec.Reset(spec.GetParentBlockId(), spec.GetBaseUtxoRoot(),
                   spec.GetBaseMonetaryState(), spec.GetHeight(),
                   spec.GetParentMtp(), spec.GetLayerId());
        std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> remaining;
        remaining.reserve(mapTx.size());
        for (const auto &entry : mapTx.get<entry_id>()) {
            remaining.emplace_back(entry->GetSharedTx(),
                                   entry->GetFee() / SATOSHI,
                                   entry->GetSigChecks());
        }
        AddTransactionsToOverlayBatch(m_merklix_overlay, remaining);
        return;
    }
    // Remove the old identity first. Only the final mapTx incarnation of a
    // transaction is added below, so remove->re-add and add->remove commute
    // correctly across a deferred scope.
    for (const TxId &txid : m_pending_overlay_removes) {
        lotus::v2::Hash id{};
        std::memcpy(id.data(), txid.begin(), 32);
        m_merklix_overlay.RemoveTransaction(id);
    }
    m_pending_overlay_removes.clear();
    auto pending = std::move(m_pending_overlay_adds);
    m_pending_overlay_adds.clear();
    std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> current;
    current.reserve(pending.size());
    for (const auto &[tx, fee, sigchecks] : pending) {
        const auto found = mapTx.find(tx->GetId());
        if (found != mapTx.end()) {
            current.emplace_back((*found)->GetSharedTx(),
                                 (*found)->GetFee() / SATOSHI,
                                 (*found)->GetSigChecks());
        }
    }
    AddTransactionsToOverlayBatch(m_merklix_overlay, current);
}

const lotus::v2::MempoolOverlayLayer &CTxMemPool::FreezeEpochBatch() {
    AssertLockHeld(cs);
    FlushPendingOverlayAdds();
    const auto &frozen = m_merklix_overlay.FreezeEpochBatch();
    node::PublishMempoolSnapshot(*this);
    return frozen;
}

std::shared_ptr<const lotus::v2::txmerklix::Snapshot>
CTxMemPool::PinTxMerklixSnapshot() const {
    AssertLockHeld(cs);
    FlushPendingOverlayAdds();
    const auto &spec = m_merklix_overlay.GetSpeculativeOverlay();
    if (spec.GetTxCount() != mapTx.size() ||
        spec.GetTxTree().Count() != mapTx.size()) {
        return nullptr;
    }
    return spec.PinTxTree();
}

void CTxMemPool::SyncMerklixOverlayToTip(const BlockHash &tip_hash,
                                         uint64_t next_height,
                                         uint64_t next_mtp) const {
    AssertLockHeld(cs);
    lotus::v2::Hash tip_id{};
    std::memcpy(tip_id.data(), tip_hash.begin(), 32);
    if (m_merklix_overlay.IsAnchoredAt(tip_id, next_height, next_mtp) &&
        (m_merklix_overlay.GetSpeculativeOverlay().GetBaseUtxoRoot() !=
             nullptr ||
         next_height <= 1)) {
        return;
    }
    if (m_merklix_overlay.GetSpeculativeOverlay().GetTxCount() > 0 ||
        !m_pending_overlay_removes.empty()) {
        FlushPendingOverlayAdds();
    }
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state = lotus::v2::GetInitialV2MonetaryState();
    GetV2BlockStateSnapshot(tip_hash, utxo_root, mon_state);
    if (m_merklix_overlay.GetSpeculativeOverlay().GetTxCount() == 0) {
        m_merklix_overlay.ResetToTip(tip_id, std::move(utxo_root), mon_state,
                                     next_height, next_mtp);
    } else {
        m_merklix_overlay.ReanchorExistingTxs(tip_id, std::move(utxo_root),
                                              mon_state, next_height, next_mtp);
    }
}

void CTxMemPool::ConnectBlockReset(const BlockHash &new_tip_hash,
                                   uint64_t next_height,
                                   uint64_t next_mtp) {
    AssertLockHeld(cs);
    m_overlay_warm.store(false, std::memory_order_relaxed);
    lotus::v2::Hash tip_id{};
    std::memcpy(tip_id.data(), new_tip_hash.begin(), 32);
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state = lotus::v2::GetInitialV2MonetaryState();
    GetV2BlockStateSnapshot(new_tip_hash, utxo_root, mon_state);
    if (mapTx.empty()) {
        m_pending_overlay_adds.clear();
        m_pending_overlay_removes.clear();
        m_merklix_overlay.ResetToTip(tip_id, std::move(utxo_root), mon_state,
                                     next_height, next_mtp);
        m_overlay_warm.store(true, std::memory_order_release);
    } else if (!m_pending_overlay_removes.empty()) {
        m_pending_overlay_adds.clear();
        m_pending_overlay_removes.clear();
        m_merklix_overlay.ResetToTip(tip_id, std::move(utxo_root), mon_state,
                                     next_height, next_mtp);
        std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> remaining;
        remaining.reserve(mapTx.size());
        for (const auto &entry : mapTx.get<entry_id>()) {
            remaining.emplace_back(entry->GetSharedTx(),
                                   entry->GetFee() / SATOSHI,
                                   entry->GetSigChecks());
        }
        AddTransactionsToOverlayBatch(m_merklix_overlay, remaining);
    } else {
        FlushPendingOverlayAdds();
        m_merklix_overlay.ReanchorExistingTxs(
            tip_id, std::move(utxo_root), mon_state, next_height, next_mtp);
    }
}

void CTxMemPool::WarmMerklixOverlayIfNeeded(const BlockHash &tip_hash,
                                            uint64_t next_height,
                                            uint64_t next_mtp) const {
    if (m_overlay_warm.load(std::memory_order_acquire) || tip_hash.IsNull()) {
        return;
    }
    TRY_LOCK(cs, lock_mp);
    if (!lock_mp) {
        LogDebug(BCLog::MEMPOOL, "Merklix overlay warm deferred: mempool lock busy\n");
        return;
    }
    if (mapTx.empty()) {
        m_overlay_warm.store(true, std::memory_order_release);
        return;
    }
    SyncMerklixOverlayToTip(tip_hash, next_height, next_mtp);
    FlushPendingOverlayAdds();
    const auto &spec = m_merklix_overlay.GetSpeculativeOverlay();
    (void)spec.GetSubtreeARoot();
    (void)spec.GetUtxoRoot();
    m_overlay_warm.store(true, std::memory_order_release);
}

bool CTxMemPool::TryClearAllForConnectedBlock(
    const std::vector<CTransactionRef> &vtx) {
    AssertLockHeld(cs);
    if (!mapDeltas.empty() || vtx.size() <= 1 ||
        mapTx.size() != vtx.size() - 1) {
        return false;
    }
    setEntries entries;
    for (size_t i = 1; i < vtx.size(); ++i) {
        const auto found = mapTx.find(vtx[i]->GetId());
        if (found == mapTx.end() || !entries.insert(found).second) {
            return false;
        }
    }
    // A single staged removal retains fee history, epoch snapshots, filter
    // updates, sequence accounting and every per-entry side effect. Publishing
    // remains coalesced, without _clear's unrelated reset semantics.
    ScopedSnapshotDefer defer(*this);
    RemoveStaged(entries, MemPoolRemovalReason::BLOCK);
    updateFeeForBlock();
    node::PublishMempoolSnapshot(*this);
    return true;
}

void CTxMemPool::clear(bool include_finalized_txs) {
    LOCK(cs);
    _clear();
    if (include_finalized_txs) {
        RadixTree<CTxMemPoolEntry, MemPoolEntryRadixTreeAdapter> empty;
        std::swap(finalizedTxs, empty);
        m_finalizedTxsFitter.resetBlock();
    }
    node::PublishMempoolSnapshot(*this);
}

void CTxMemPool::check(const CCoinsViewCache &active_coins_tip,
                       int64_t spendheight) const {
    if (m_opts.check_ratio == 0) {
        return;
    }

    if (FastRandomContext().randrange(m_opts.check_ratio) >= 1) {
        return;
    }

    AssertLockHeld(::cs_main);
    LOCK(cs);
    LogDebug(BCLog::MEMPOOL,
             "Checking mempool with %u transactions and %u inputs\n",
             (unsigned int)mapTx.size(), (unsigned int)mapNextTx.size());

    uint64_t checkTotal = 0;
    Amount check_total_fee{Amount::zero()};
    uint64_t innerUsage = 0;

    CCoinsViewCache mempoolDuplicate(
        const_cast<CCoinsViewCache *>(&active_coins_tip));

    // Every direct parent is checked below to have a smaller entry_id.
    // By induction this also proves the ordering of every transitive ancestor;
    // walking that entire set for every entry would make a chain quadratic.
    for (const CTxMemPoolEntryRef &entry : mapTx.get<entry_id>()) {
        checkTotal += entry->GetTxSize();
        check_total_fee += entry->GetFee();
        innerUsage += entry->DynamicMemoryUsage();
        const CTransaction &tx = entry->GetTx();
        assert(m_tx_tree.get(tx.GetId()).get() == entry.get());
        innerUsage += memusage::DynamicUsage(entry->GetMemPoolParentsConst()) +
                      memusage::DynamicUsage(entry->GetMemPoolChildrenConst());

        CTxMemPoolEntry::Parents setParentCheck;
        for (const CTxIn &txin : tx.vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            // Check that every mempool transaction's inputs refer to available
            // coins, or other mempool tx's.
            txiter parentIt = mapTx.find(txin.prevout.GetTxId());
            if (parentIt != mapTx.end()) {
                const CTransaction &parentTx = (*parentIt)->GetTx();
                assert(parentTx.vout.size() > txin.prevout.GetN() &&
                       !parentTx.vout[txin.prevout.GetN()].IsNull());
                setParentCheck.insert(*parentIt);
                // also check that parents have a topological ordering before
                // their children
                assert((*parentIt)->GetEntryId() < entry->GetEntryId());
            }
            // We are iterating through the mempool entries sorted
            // topologically.
            // All parents must have been checked before their children and
            // their coins added to the mempoolDuplicate coins cache.
            assert(mempoolDuplicate.HaveCoin(txin.prevout));
            // Check whether its inputs are marked in mapNextTx.
            auto prevoutNext = mapNextTx.get(txin.prevout);
            assert(prevoutNext.has_value());
            assert(prevoutNext->get() == &tx);
        }
        auto comp = [](const auto &a, const auto &b) -> bool {
            return a.get()->GetTx().GetId() == b.get()->GetTx().GetId();
        };
        assert(setParentCheck.size() == entry->GetMemPoolParentsConst().size());
        assert(std::equal(setParentCheck.begin(), setParentCheck.end(),
                          entry->GetMemPoolParentsConst().begin(), comp));

        // Check children against mapNextTx
        CTxMemPoolEntry::Children setChildrenCheck;
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            const auto child_tx{mapNextTx.get(COutPoint(tx.GetId(), n))};
            if (!child_tx) {
                continue;
            }
            txiter childIt = mapTx.find((*child_tx)->GetId());
            // mapNextTx points to in-mempool transactions
            assert(childIt != mapTx.end());
            setChildrenCheck.insert(*childIt);
        }
        assert(setChildrenCheck.size() ==
               entry->GetMemPoolChildrenConst().size());
        assert(std::equal(setChildrenCheck.begin(), setChildrenCheck.end(),
                          entry->GetMemPoolChildrenConst().begin(), comp));

        // Not used. CheckTxInputs() should always pass
        TxValidationState dummy_state;
        Amount txfee{Amount::zero()};
        assert(!tx.IsCoinBase());
        assert(Consensus::CheckTxInputs(tx, dummy_state, mempoolDuplicate,
                                        spendheight, txfee));
        for (const auto &input : tx.vin) {
            if (input.nFlags == 3) {
                continue;
            }
            mempoolDuplicate.SpendCoin(input.prevout);
        }
        AddCoins(mempoolDuplicate, tx, std::numeric_limits<int>::max());
    }

    mapNextTx.forEach([&](const COutPoint &, const CTransactionRef &nextTx)
                          NO_THREAD_SAFETY_ANALYSIS {
                              txiter it = mapTx.find(nextTx->GetId());
                              assert(it != mapTx.end());
                              assert((*it)->GetSharedTx() == nextTx);
                              return true;
                          });

    assert(totalTxSize == checkTotal);
    assert(m_total_fee == check_total_fee);
    assert(innerUsage == cachedInnerUsage);
    assert(HeldConsistent());
}

bool CTxMemPool::CompareTopologically(const TxId &txida,
                                      const TxId &txidb) const {
    LOCK(cs);
    auto it1 = mapTx.find(txida);
    if (it1 == mapTx.end()) {
        return false;
    }
    auto it2 = mapTx.find(txidb);
    if (it2 == mapTx.end()) {
        return true;
    }
    return (*it1)->GetEntryId() < (*it2)->GetEntryId();
}

void CTxMemPool::getAllTxIds(std::vector<TxId> &vtxid) const {
    LOCK(cs);

    vtxid.clear();
    vtxid.reserve(mapTx.size());

    for (const auto &entry : mapTx.get<entry_id>()) {
        vtxid.push_back(entry->GetTx().GetId());
    }
}

static TxMempoolInfo GetInfo(const CTxMemPoolEntry &entry) {
    const Amount fee = entry.GetFee();
    const Amount modified_fee = entry.GetModifiedFee();
    return TxMempoolInfo{entry.GetSharedTx(), entry.GetTime(), fee,
                         entry.GetTxSize(), modified_fee - fee};
}

std::vector<TxMempoolInfo> CTxMemPool::infoAll() const {
    LOCK(cs);

    std::vector<TxMempoolInfo> ret;
    ret.reserve(mapTx.size());

    const auto &index = mapTx.get<entry_id>();
    for (auto it = index.begin(); it != index.end(); ++it) {
        ret.push_back(GetInfo(**it));
    }

    return ret;
}

CTxMemPool::RelayAdmissions
CTxMemPool::ReadRelayAdmissionsAfter(uint64_t cursor) const {
    AssertLockHeld(cs);
    RelayAdmissions result{nextEntryId - 1, {}};
    if (cursor > result.watermark) {
        throw std::invalid_argument("relay admission cursor exceeds watermark");
    }
    const auto &index = mapTx.get<entry_id>();
    // Seek directly into the ordered ID index; do not enumerate/copy the
    // prefix or reserve storage proportional to the entire mempool.
    auto it = index.upper_bound(
        cursor, [](uint64_t id, const CTxMemPoolEntryRef &entry) {
            return id < entry->GetEntryId();
        });
    for (; it != index.end(); ++it) {
        const auto &entry = *it;
        result.entries.push_back({entry->GetTx().GetId(), entry->GetEntryId(),
                                  entry->GetFee(), entry->GetTxSize()});
    }
    return result;
}

bool CTxMemPool::setAvalancheFinalized(const CTxMemPoolEntryRef &tx,
                                       const Consensus::Params &params,
                                       const CBlockIndex &active_chain_tip,
                                       Chainstate &active_chainstate,
                                       std::vector<TxId> &finalizedTxIds) {
    AssertLockHeld(::cs_main);
    AssertLockHeld(cs);

    auto it = mapTx.find(tx->GetTx().GetId());
    if (it == mapTx.end()) {
        // Trying to finalize a tx that is not in the mempool !
        LogInfoEvent(BCLog::ALL, "mempool_finalization_transaction_missing",
                     "Trying to finalize tx {txid} that is not in the mempool")
            .Field(BCLog::LogField::TxId, tx->GetTx().GetId());
        return false;
    }

    if (isAvalancheFinalizedPreConsensus(tx->GetTx().GetId())) {
        finalizedTxIds.clear();
        return true;
    }

    setEntries setAncestors;
    setAncestors.insert(it);
    CalculateMemPoolAncestors(tx, setAncestors,
                              /*fSearchForParents=*/false,
                              /*fSearchFinalized=*/false);

    // Make sure the unfinalized tx chain would fit the block before adding
    // them.
    uint64_t sumOfTxSize{0};
    uint64_t sumOfTxSigChecks{0};
    for (txiter ancestor_it : setAncestors) {
        CTxMemPoolEntryRef entry = *ancestor_it;

        TxValidationState state;
        if (!ContextualCheckTransactionForCurrentBlock(active_chain_tip, params,
                                                       entry->GetTx(), state)) {
            LogDebug(BCLog::AVALANCHE,
                     "Delay storing finalized tx %s that would cause the block "
                     "to be invalid%s (%s)\n",
                     tx->GetTx().GetId().ToString(),
                     entry->GetSharedTx()->GetId() == tx->GetSharedTx()->GetId()
                         ? ""
                         : strprintf(" for parent %s",
                                     entry->GetSharedTx()->GetId().ToString()),
                     state.ToString());
            return false;
        }

        if (m_finalizedTxsFitter.isBelowBlockMinFeeRate(
                entry->GetModifiedFeeRate())) {
            LogDebug(BCLog::AVALANCHE,
                     "Delay storing finalized tx %s due to fee rate below the "
                     "block mininmum%s (see -blockmintxfee)\n",
                     tx->GetTx().GetId().ToString(),
                     entry->GetSharedTx()->GetId() == tx->GetSharedTx()->GetId()
                         ? ""
                         : strprintf(" for parent %s",
                                     entry->GetSharedTx()->GetId().ToString()));
            return false;
        }

        // Avoid transient state by delaying finalization until the block that
        // spends the coin is avalanche-finalized.
        for (const CTxIn &txin : entry->GetTx().vin) {
            // Mempool parent
            if (mapTx.count(txin.prevout.GetTxId()) != 0) {
                continue;
            }

            const Coin &coin =
                active_chainstate.CoinsTip().AccessCoin(txin.prevout);
            if (coin.IsSpent()) {
                // Coin is empty, aka not in the UTXO set. Should never happen
                // outside of tests.
                continue;
            }

            const CBlockIndex *pindex =
                active_chainstate.m_chain[coin.GetHeight()];
            if (!active_chainstate.IsBlockAvalancheFinalized(pindex)) {
                LogDebug(
                    BCLog::AVALANCHE,
                    "Delay storing finalized tx %s as it spends a "
                    "coin from a non-finalized block%s\n",
                    tx->GetTx().GetId().ToString(),
                    entry->GetSharedTx()->GetId() == tx->GetSharedTx()->GetId()
                        ? ""
                        : strprintf(" for parent %s",
                                    entry->GetSharedTx()->GetId().ToString()));
                return false;
            }
        }

        sumOfTxSize += entry->GetTxSize();
        sumOfTxSigChecks += entry->GetSigChecks();
    }

    if (!m_finalizedTxsFitter.testTxFits(sumOfTxSize, sumOfTxSigChecks)) {
        LogDebug(
            BCLog::AVALANCHE,
            "Delay storing finalized tx %s as it won't fit in the next block\n",
            tx->GetTx().GetId().ToString());
        return false;
    }

    finalizedTxIds.clear();

    // Now let's add the txs !
    // At this stage the set of ancestors is free of already finalized txs
    for (txiter ancestor_it : setAncestors) {
        if (finalizedTxs.insert(*ancestor_it)) {
            m_finalizedTxsFitter.addTx((*ancestor_it)->GetTxSize(),
                                       (*ancestor_it)->GetSigChecks(),
                                       (*ancestor_it)->GetFee());

            finalizedTxIds.push_back((*ancestor_it)->GetTx().GetId());

            if (m_opts.signals) {
                m_opts.signals->TransactionFinalized(
                    (*ancestor_it)->GetSharedTx());
            }
        }
    }

    nTransactionsUpdated++;
    node::PublishMempoolSnapshot(*this);

    return true;
}

bool CTxMemPool::isWorthPolling(const CTransactionRef &tx) const {
    AssertLockHeld(cs);
    AssertLockNotHeld(cs_conflicting);

    const TxId &txid = tx->GetId();
    if (auto it = GetIter(txid)) {
        CTxMemPoolEntryRef entry = **it;

        // The tx is in the mempool, check it would fit the next block or if
        // it's already full of finalized txs.
        return !m_finalizedTxsFitter.isBelowBlockMinFeeRate(
                   entry->GetModifiedFeeRate()) &&
               m_finalizedTxsFitter.testTxFits(entry->GetTxSize(),
                                               entry->GetSigChecks());
    }

    // Otherwise check if it's in the conflicting pool. If we reach this point
    // this means that the transaction has been rejected so no need to check if
    // it fits the block, however we don't want to discard it either so the vote
    // continue until the tx is invalidated.
    return WITH_LOCK(cs_conflicting,
                     return m_conflicting && m_conflicting->HaveTx(txid));
}

CTransactionRef CTxMemPool::get(const TxId &txid) const {
    CTransactionRef tx;
    m_tx_tree.withLeaf(
        txid, [&](const CTxMemPoolEntry &entry) { tx = entry.GetSharedTx(); });
    return tx;
}

TxMempoolInfo CTxMemPool::info(const TxId &txid) const {
    TxMempoolInfo result;
    m_tx_tree.withLeaf(txid, [&](const CTxMemPoolEntry &entry) {
        result = GetInfo(entry);
    });
    return result;
}

TxMempoolInfo CTxMemPool::info_for_relay(const TxId &txid,
                                         uint64_t last_sequence) const {
    RCUPtr<const CTxMemPoolEntry> entry = m_tx_tree.get(txid);
    if (!entry || entry->GetSequence() >= last_sequence) {
        return TxMempoolInfo();
    }

    return GetInfo(*entry);
}

CFeeRate CTxMemPool::estimateFee() const {
    const int64_t now_ms =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    const uint64_t rpc_rate_per_kcu =
        lotus::v2::GetGlobalFeeHysteresisController().GetRpcAdmissionRatePerKCu(
            now_ms);
    const CFeeRate hysteresis_feerate(
        Amount(static_cast<int64_t>(rpc_rate_per_kcu) * SATOSHI));

    LOCK(cs);

    // minerPolicy uses recent blocks to figure out a reasonable fee.  This
    // may disagree with the rollingMinimumFeerate under certain scenarios
    // where the mempool  increases rapidly, or blocks are being mined which
    // do not contain propagated transactions.
    return std::max({m_opts.min_relay_feerate, GetMinFee(), hysteresis_feerate});
}

void CTxMemPool::PrioritiseTransaction(const TxId &txid,
                                       const Amount nFeeDelta) {
    {
        LOCK(cs);
        Amount &delta = mapDeltas[txid];
        delta.SaturatingAdd(nFeeDelta);
        txiter it = mapTx.find(txid);
        if (it != mapTx.end()) {
            mapTx.modify(it, [&nFeeDelta](CTxMemPoolEntryRef &e) {
                e->UpdateModifiedFee(nFeeDelta);
            });
            ++nTransactionsUpdated;
            ++m_snapshot_reset_seq;
            MarkSnapshotEntryChanged(txid);
        }
        node::PublishMempoolSnapshot(*this);
    }
    LogInfoEvent(BCLog::ALL, "mempool_transaction_priority_changed",
                 "PrioritiseTransaction: {txid} fee += {fee_delta}")
        .Field(BCLog::LogField::TxId, txid)
        .Field(BCLog::LogField::FeeDelta, FormatMoney(nFeeDelta))
        .Field(BCLog::LogField::AmountSats, nFeeDelta / SATOSHI);
}

void CTxMemPool::ApplyDelta(const TxId &txid, Amount &nFeeDelta) const {
    AssertLockHeld(cs);
    if (mapDeltas.empty()) {
        return;
    }
    std::map<TxId, Amount>::const_iterator pos = mapDeltas.find(txid);
    if (pos == mapDeltas.end()) {
        return;
    }

    nFeeDelta += pos->second;
}

void CTxMemPool::ClearPrioritisation(const TxId &txid) {
    AssertLockHeld(cs);
    if (mapDeltas.erase(txid) > 0) {
        ++m_snapshot_reset_seq;
        MarkSnapshotEntryChanged(txid);
        node::PublishMempoolSnapshot(*this);
    }
}

CTransactionRef CTxMemPool::GetConflictTx(const COutPoint &prevout) const {
    return mapNextTx.get(prevout).value_or(nullptr);
}

std::optional<CTxMemPool::txiter> CTxMemPool::GetIter(const TxId &txid) const {
    auto it = mapTx.find(txid);
    if (it != mapTx.end()) {
        return it;
    }
    return std::nullopt;
}

CTxMemPool::setEntries
CTxMemPool::GetIterSet(const std::set<TxId> &txids) const {
    CTxMemPool::setEntries ret;
    for (const auto &txid : txids) {
        const auto mi = GetIter(txid);
        if (mi) {
            ret.insert(*mi);
        }
    }
    return ret;
}

bool CTxMemPool::HasNoInputsOf(const CTransaction &tx) const {
    for (const CTxIn &in : tx.vin) {
        if (exists(in.prevout.GetTxId())) {
            return false;
        }
    }

    return true;
}

CCoinsViewMemPool::CCoinsViewMemPool(CCoinsView *baseIn,
                                     const CTxMemPool &mempoolIn)
    : CCoinsViewBacked(baseIn), mempool(mempoolIn) {}

std::optional<Coin>
CCoinsViewMemPool::GetCoin(const COutPoint &outpoint) const {
    // Check to see if the inputs are made available by another tx in the
    // package. These Coins would not be available in the underlying CoinsView.
    if (auto it = m_temp_added.find(outpoint); it != m_temp_added.end()) {
        return it->second;
    }

    // If an entry in the mempool exists, always return that one, as it's
    // guaranteed to never conflict with the underlying cache, and it cannot
    // have pruned entries (as it contains full) transactions. First checking
    // the underlying cache risks returning a pruned entry instead.
    CTransactionRef ptx = mempool.get(outpoint.GetTxId());
    if (ptx) {
        if (outpoint.GetN() < ptx->vout.size()) {
            Coin coin(ptx->vout[outpoint.GetN()], MEMPOOL_HEIGHT, false);
            m_non_base_coins.emplace(outpoint);
            return coin;
        }
        return std::nullopt;
    }
    return base->GetCoin(outpoint);
}

void CCoinsViewMemPool::PackageAddTransaction(const CTransactionRef &tx) {
    for (uint32_t n = 0; n < tx->vout.size(); ++n) {
        m_temp_added.emplace(COutPoint(tx->GetId(), n),
                             Coin(tx->vout[n], MEMPOOL_HEIGHT, false));
        m_non_base_coins.emplace(COutPoint(tx->GetId(), n));
    }
}
void CCoinsViewMemPool::Reset() {
    m_temp_added.clear();
    m_non_base_coins.clear();
}

size_t CTxMemPool::DynamicMemoryUsageLocked() const {
    AssertLockHeld(cs);
    // Node and bucket storage belongs to the allocator's retained chunks;
    // count it even when most slots are free. Entries are separate objects.
    return mapTx.get_allocator().resource()->TotalAllocatedBytes() +
           memusage::MallocUsage(sizeof(CTxMemPoolEntry)) * mapTx.size() +
           memusage::DynamicUsage(mapNextTx) + m_tx_tree.nodeMemoryUsage() +
           memusage::DynamicUsage(mapDeltas) + cachedInnerUsage;
}

size_t CTxMemPool::DynamicMemoryUsage() const {
    LOCK(cs);
    return DynamicMemoryUsageLocked();
}

bool CTxMemPool::CanFitRawTxBatch(
    const std::vector<const CTxMemPoolEntry *> &entries) const {
    AssertLockHeld(cs);
    const size_t memory_limit = SizeLimitNow();
    size_t usage = DynamicMemoryUsageLocked();
    const size_t entry_overhead = memusage::MallocUsage(sizeof(CTxMemPoolEntry));
    const size_t initial_usage = usage;
    size_t staged_nodes = 0;
    const CTxMemPoolEntry::Parents empty_links;
    const size_t edge_usage = 2 * memusage::IncrementalDynamicUsage(empty_links);
    // An entry can also add an interior node, so this bound is deliberately high.
    const size_t next_tx_node_usage = NextTxMap::EntryUsageUpperBound();
    std::set<TxId> staged;
    for (const auto *entry : entries) {
        usage += entry_overhead + entry->DynamicMemoryUsage() +
                 LiveTxTree::NodeBytes();
        std::set<TxId> parents;
        for (const auto &input : entry->GetTx().vin) {
            if (input.nFlags != 3) {
                usage += next_tx_node_usage;
            }
            const auto &id = input.prevout.GetTxId();
            if (exists(id) || staged.count(id)) parents.insert(id);
        }
        usage += parents.size() * edge_usage;
        ++staged_nodes;
        size_t projected = usage +
            mapTx.get_allocator().resource()->AdditionalChunkBytes(staged_nodes);
        const auto &index = mapTx.get<0>();
        if (mapTx.size() + staged_nodes > index.bucket_count() * index.max_load_factor()) {
            // Boost grows its prime bucket table geometrically. Reserve room
            // for both the old table and an upper bound on the new table.
            projected += 2 * (index.bucket_count() + mapTx.size() + staged_nodes) *
                         sizeof(void *);
        }
        if (projected < initial_usage || projected > memory_limit) return false;
        staged.insert(entry->GetTx().GetId());
    }
    return usage <= memory_limit;
}

void CTxMemPool::AddUnbroadcastTx(const TxId &txid) {
    // Holding cs across the whole update keeps the flag, the count and the log
    // coherent with removal: nothing can detach the entry between finding it and
    // counting it.
    LOCK(cs);
    RCUPtr<const CTxMemPoolEntry> entry = m_tx_tree.get(txid);
    if (!entry || entry->IsUnbroadcast()) {
        return;
    }
    // Count first, so a lock-free reader can't see the flag set and the count low.
    m_unbroadcast_count.fetch_add(1, std::memory_order_relaxed);
    entry->SetUnbroadcast(true);
    {
        StdLockGuard guard(m_unbroadcast_log_mutex);
        m_unbroadcast_log.push_back(txid);
        // Entries stay in the log after removal until compaction. Compact on size
        // too, so that a burst of submissions between rebroadcasts stays bounded.
        constexpr size_t MIN_LOG_TO_COMPACT{1024};
        if (m_unbroadcast_log.size() >= MIN_LOG_TO_COMPACT &&
            m_unbroadcast_log.size() >=
                2 * m_unbroadcast_count.load(std::memory_order_relaxed)) {
            CompactUnbroadcastLog();
        }
    }
    node::PublishMempoolUnbroadcastSnapshot(*this, txid, true);
}

std::set<TxId> CTxMemPool::CompactUnbroadcastLog() const {
    std::set<TxId> res;
    for (const TxId &txid : m_unbroadcast_log) {
        RCUPtr<const CTxMemPoolEntry> entry = m_tx_tree.get(txid);
        if (entry && entry->IsUnbroadcast()) {
            res.insert(txid);
        }
    }
    m_unbroadcast_log.assign(res.begin(), res.end());
    return res;
}

std::set<TxId> CTxMemPool::GetUnbroadcastTxs() const {
    StdLockGuard guard(m_unbroadcast_log_mutex);
    // An adder counts before it logs and logs under this mutex, so a zero read
    // here can't discard an entry that is already logged.
    if (m_unbroadcast_count.load(std::memory_order_relaxed) == 0) {
        m_unbroadcast_log.clear();
        return {};
    }
    return CompactUnbroadcastLog();
}

CTxMemPool::ScopedSnapshotDefer::~ScopedSnapshotDefer() {
    AssertLockHeld(m_pool.cs);
    assert(m_pool.m_snapshot_defer_depth > 0);
    if (--m_pool.m_snapshot_defer_depth == 0) {
        if (m_pool.m_snapshot_dirty && m_flush_on_exit) {
            m_pool.m_snapshot_dirty = false;
            node::PublishMempoolSnapshot(m_pool);
        }
    }
}

void CTxMemPool::RemoveUnbroadcastTx(const TxId &txid, const bool unchecked) {
    if (m_unbroadcast_count.load(std::memory_order_relaxed) == 0) {
        return;
    }
    LOCK(cs);
    RCUPtr<const CTxMemPoolEntry> entry = m_tx_tree.get(txid);
    if (!entry || !entry->SetUnbroadcast(false)) {
        return;
    }
    m_unbroadcast_count.fetch_sub(1, std::memory_order_relaxed);
    if (!unchecked) {
        node::PublishMempoolUnbroadcastSnapshot(*this, txid, false);
    }
    LogDebug(
        BCLog::MEMPOOL, "Removed %i from set of unbroadcast txns%s\n",
        txid.GetHex(),
        (unchecked ? " before confirmation that txn was sent out" : ""));
}

std::optional<CTxMemPool::txiter>
CTxMemPool::ReplaceVariant(const CTransactionRef &variant, int64_t sigchecks, unsigned int height,
                           std::shared_ptr<const std::vector<Coin>> spent_coins) {
    AssertLockHeld(cs);
    const auto old{GetIter(variant->GetId())};
    if (!old || (**old)->GetTx().GetHash() == variant->GetHash()) return std::nullopt;
    // One snapshot for the whole replacement, never the pool without either.
    ScopedSnapshotDefer snapshot_defer(*this);
    // What the pool keeps about a TxId stays with it: whether it still awaits
    // a first broadcast, and whether it was finalized.
    const bool unbroadcast{(**old)->IsUnbroadcast()};
    const bool finalized{finalizedTxs.get(variant->GetId()) != nullptr};
    std::vector<TxId> children;
    for (const auto &child : (**old)->GetMemPoolChildrenConst()) {
        children.push_back(child.get()->GetTx().GetId());
    }
    const Amount fee{(**old)->GetFee()};
    const LockPoints lock_points{(**old)->GetLockPoints()};
    const uint64_t id{(**old)->GetEntryId()};
    const int64_t time{count_seconds((**old)->GetTime())};
    // Same TxId: peers it was announced to may still fetch it.
    const uint64_t sequence{(**old)->GetSequence()};
    const TxHash replaced_hash{(**old)->GetTx().GetHash()};
    // The children's links to it are severed here and made again below, under
    // one hold of the lock.
    RemoveStaged({*old}, MemPoolRemovalReason::CONFLICT);
    CTxMemPoolEntry *made{new CTxMemPoolEntry(variant, fee, time, height, sequence, sigchecks,
                                                 lock_points)};
    auto entry{CTxMemPoolEntryRef::acquire(made)};
    const txiter it{addUnchecked(std::move(entry), /*has_mempool_parents=*/true, nullptr, nullptr,
                                 {}, id)};
    for (const TxId &txid : children) {
        const auto child{mapTx.find(txid)};
        if (child == mapTx.end()) continue;
        UpdateParent(child, it, true);
        UpdateChild(it, child, true);
    }
    // Held children spend its outputs as they spent the entry's, so their
    // links follow it to the variant.
    RelinkHeldChildren(PoolKey{variant->GetId(), replaced_hash}, PoolKey::Of(*variant));
    if (finalized && finalizedTxs.insert(*it)) {
        m_finalizedTxsFitter.addTx((*it)->GetTxSize(), (*it)->GetSigChecks(),
                                   (*it)->GetFee());
    }
    if (m_opts.signals) {
        m_opts.signals->TransactionAddedToMempool(variant, std::move(spent_coins),
                                                  GetAndIncrementSequence());
    }
    if (unbroadcast) AddUnbroadcastTx(variant->GetId());
    node::PublishMempoolSnapshot(*this);
    return it;
}

void CTxMemPool::RemoveStaged(const setEntries &stage,
                              MemPoolRemovalReason reason) {
    AssertLockHeld(cs);
    ScopedSnapshotDefer snapshot_defer(*this);
    UpdateForRemoveFromMempool(stage);

    // Remove txs in reverse-topological order
    const setRevTopoEntries stageRevTopo(stage.begin(), stage.end());
    for (txiter it : stageRevTopo) {
        removeUnchecked(it, reason);
    }
    if (!stage.empty()) node::PublishMempoolSnapshot(*this);
}

void CTxMemPool::RemoveBelowV2FeeFloor(const lotus::v2::FeeIndex &index) {
    AssertLockHeld(cs);
    const auto &profile = NodeV2MonetaryProfile();
    setEntries stage;
    for (auto it = mapTx.begin(); it != mapTx.end(); ++it) {
        const CTxMemPoolEntry &entry = **it;
        const CTransaction &tx = entry.GetTx();
        if (tx.nVersion != 7) {
            continue;
        }

        // Admission already checked the fixed token burn. Only the indexed
        // byte fee can raise the consensus floor as the tip changes.
        const auto paid = entry.GetFee() / SATOSHI;
        const auto byte_fee =
            lotus::v2::IndexedByteFee(tx.GetTotalSize(), index, profile);
        if (paid < 0 || uint64_t(paid) < byte_fee) {
            CalculateDescendants(it, stage);
        }
    }
    if (!stage.empty()) {
        RemoveStaged(stage, MemPoolRemovalReason::FEE_FLOOR);
    }
}

int CTxMemPool::Expire(std::chrono::seconds time,
                       const std::function<bool(const TxId &)> &keep) {
    AssertLockHeld(cs);
    indexed_transaction_set::index<entry_time>::type::iterator it =
        mapTx.get<entry_time>().begin();
    if (it == mapTx.get<entry_time>().end() || (*it)->GetTime() >= time) {
        return 0;
    }
    ScopedSnapshotDefer snapshot_defer(*this);
    setEntries toremove;
    size_t skippedFinalizedTxs{0};
    while (it != mapTx.get<entry_time>().end() && (*it)->GetTime() < time) {
        if (isAvalancheFinalizedPreConsensus((*it)->GetTx().GetId()) ||
            (keep && keep((*it)->GetTx().GetId()))) {
            // Don't expire finalized transactions, nor any the caller keeps
            ++skippedFinalizedTxs;
        } else {
            toremove.insert(mapTx.project<0>(it));
        }

        it++;
    }

    if (skippedFinalizedTxs > 0) {
        LogDebug(BCLog::MEMPOOL, "Not expiring %u finalized transaction\n",
                 skippedFinalizedTxs);
    }

    setEntries stage;
    for (txiter removeit : toremove) {
        CalculateDescendants(removeit, stage);
    }

    RemoveStaged(stage, MemPoolRemovalReason::EXPIRY);
    return stage.size();
}

void CTxMemPool::LimitSize(CCoinsViewCache &coins_cache) {
    AssertLockHeld(::cs_main);
    AssertLockHeld(cs);
    const auto expire_before = GetTime<std::chrono::seconds>() - m_opts.expiry;
    const auto &by_time = mapTx.get<entry_time>();
    const bool has_expired{!by_time.empty() &&
                           (*by_time.begin())->GetTime() < expire_before};
    const size_t max_size{static_cast<size_t>(std::max<int64_t>(0, m_opts.max_size_bytes))};
    // A part sharing the budget may give back room it borrowed first.
    const size_t limit{m_policy->SizeLimit(max_size, DynamicMemoryUsageLocked())};
    m_size_limit_now.store(limit, std::memory_order_relaxed);
    if (!has_expired && DynamicMemoryUsageLocked() <= limit) {
        return;
    }
    ScopedSnapshotDefer snapshot_defer(*this);
    // What the sharing part depends on is spared by both, the same for each.
    const std::function<bool(const TxId &)> keep{m_policy->TrimKeep()};
    int expired = Expire(expire_before, keep);
    if (expired != 0) {
        LogDebug(BCLog::MEMPOOL,
                 "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    TrimToSize(limit, &vNoSpendsRemaining, keep);
    for (const COutPoint &removed : vNoSpendsRemaining) {
        coins_cache.Uncache(removed);
    }
}

void CTxMemPool::UpdateChild(txiter entry, txiter child, bool add) {
    AssertLockHeld(cs);
    MarkSnapshotEntryChanged((*entry)->GetTx().GetId());
    CTxMemPoolEntry::Children s;
    if (add && (*entry)->GetMemPoolChildren().insert(*child).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && (*entry)->GetMemPoolChildren().erase(*child)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

void CTxMemPool::UpdateParent(txiter entry, txiter parent, bool add) {
    AssertLockHeld(cs);
    MarkSnapshotEntryChanged((*entry)->GetTx().GetId());
    CTxMemPoolEntry::Parents s;
    if (add && (*entry)->GetMemPoolParents().insert(*parent).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && (*entry)->GetMemPoolParents().erase(*parent)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

CFeeRate CTxMemPool::GetMinFee(std::optional<size_t> limit) const {
    const double rate = rollingMinimumFeeRate.load(std::memory_order_relaxed);
    if (!blockSinceLastRollingFeeBump.load(std::memory_order_relaxed) ||
        rate == 0) {
        return CFeeRate(int64_t(ceill(rate)) * SATOSHI);
    }

    LOCK(cs);
    if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0) {
        return CFeeRate(int64_t(ceill(rollingMinimumFeeRate.load(
                                    std::memory_order_relaxed))) *
                        SATOSHI);
    }

    const size_t sizelimit{limit ? *limit
                                 : m_size_limit_now.load(std::memory_order_relaxed)};
    int64_t time = GetTime();
    if (time > lastRollingFeeUpdate + 10) {
        double halflife = ROLLING_FEE_HALFLIFE;
        if (DynamicMemoryUsage() < sizelimit / 4) {
            halflife /= 4;
        } else if (DynamicMemoryUsage() < sizelimit / 2) {
            halflife /= 2;
        }

        rollingMinimumFeeRate =
            rollingMinimumFeeRate /
            pow(2.0, (time - lastRollingFeeUpdate) / halflife);
        lastRollingFeeUpdate = time;
    }
    return CFeeRate(int64_t(ceill(rollingMinimumFeeRate.load(
                                std::memory_order_relaxed))) *
                    SATOSHI);
}

void CTxMemPool::trackPackageRemoved(const CFeeRate &rate) {
    AssertLockHeld(cs);
    if ((rate.GetFeePerK() / SATOSHI) > rollingMinimumFeeRate) {
        rollingMinimumFeeRate = rate.GetFeePerK() / SATOSHI;
        blockSinceLastRollingFeeBump = false;
    }
}

size_t CTxMemPool::SizeLimitNow() const {
    AssertLockHeld(cs);
    const size_t max_size{static_cast<size_t>(std::max<int64_t>(0, m_opts.max_size_bytes))};
    const size_t limit{m_policy->SizeLimitNow(max_size)};
    m_size_limit_now.store(limit, std::memory_order_relaxed);
    return limit;
}

void CTxMemPool::TrimToSize(size_t sizelimit,
                            std::vector<COutPoint> *pvNoSpendsRemaining,
                            const std::function<bool(const TxId &)> &keep) {
    AssertLockHeld(cs);
    if (mapTx.empty() || DynamicMemoryUsageLocked() <= sizelimit) {
        return;
    }
    ScopedSnapshotDefer snapshot_defer(*this);

    unsigned nTxnRemoved = 0;
    size_t finalizedTxsSkipped = 0;
    CFeeRate maxFeeRateRemoved(Amount::zero());
    while (!mapTx.empty() && DynamicMemoryUsageLocked() > sizelimit) {
        auto &by_modified_feerate = mapTx.get<modified_feerate>();
        // Lowest fee first
        auto rit = by_modified_feerate.rbegin();

        // We don't evict finalized transactions, even if they have lower fee,
        // nor any the caller keeps
        while (isAvalancheFinalizedPreConsensus((*rit)->GetTx().GetId()) ||
               (keep && keep((*rit)->GetTx().GetId()))) {
            ++finalizedTxsSkipped;
            ++rit;
            if (rit == by_modified_feerate.rend()) {
                // Nothing we can trim
                break;
            }
        }

        // Convert to forward iterator.
        // If rit == rend(), the forward iterator will be equivalent to begin()
        // and we can't decrement it, there is nothing to remove. This could
        // only happen if all the transactions are finalized, which in turns
        // implies that the mempool cannot contain a block worth of txs.
        // In this case we still exit the loop so we get the proper log message.
        if (rit == by_modified_feerate.rend()) {
            break;
        }
        auto it = rit.base();
        --it;

        // We set the new mempool min fee to the feerate of the removed
        // transaction, plus the "minimum reasonable fee rate" (ie some value
        // under which we consider txn to have 0 fee). This way, we don't allow
        // txn to enter mempool with feerate equal to txn which were removed
        // with no block in between.
        CFeeRate removed = (*it)->GetModifiedFeeRate();
        removed += MEMPOOL_FULL_FEE_INCREMENT;

        trackPackageRemoved(removed);
        maxFeeRateRemoved = std::max(maxFeeRateRemoved, removed);

        setEntries stage;
        CalculateDescendants(mapTx.project<0>(it), stage);
        nTxnRemoved += stage.size();

        if (pvNoSpendsRemaining) {
            for (const txiter &iter : stage) {
                for (const CTxIn &txin : (*iter)->GetTx().vin) {
                    if (!exists(txin.prevout.GetTxId())) {
                        pvNoSpendsRemaining->push_back(txin.prevout);
                    }
                }
            }
        }

        RemoveStaged(stage, MemPoolRemovalReason::SIZELIMIT);
    }

    if (maxFeeRateRemoved > CFeeRate(Amount::zero())) {
        LogEvent(BCLog::MEMPOOL, "mempool_minimum_fee_raised",
                 "Removed {count} txn, rolling minimum fee bumped to {fee_rate}")
            .Field(BCLog::LogField::Count, nTxnRemoved)
            .Field(BCLog::LogField::FeeRate, maxFeeRateRemoved);
    }

    if (finalizedTxsSkipped > 0) {
        LogDebug(BCLog::AVALANCHE,
                 "Not evicting %u finalized txn for low fee\n",
                 finalizedTxsSkipped);
    }
}

bool CTxMemPool::GetLoadTried() const {
    LOCK(cs);
    return m_load_tried;
}

void CTxMemPool::SetLoadTried(bool load_tried) {
    LOCK(cs);
    if (m_load_tried == load_tried) return;
    m_load_tried = load_tried;
    node::PublishMempoolSnapshot(*this);
}

std::string RemovalReasonToString(const MemPoolRemovalReason &r) noexcept {
    switch (r) {
        case MemPoolRemovalReason::EXPIRY:
            return "expiry";
        case MemPoolRemovalReason::SIZELIMIT:
            return "sizelimit";
        case MemPoolRemovalReason::REORG:
            return "reorg";
        case MemPoolRemovalReason::BLOCK:
            return "block";
        case MemPoolRemovalReason::CONFLICT:
            return "conflict";
        case MemPoolRemovalReason::AVALANCHE:
            return "avalanche";
        case MemPoolRemovalReason::MANUAL:
            return "manual";
        case MemPoolRemovalReason::FEE_FLOOR:
            return "fee_floor";
    }
    assert(false);
}

size_t CTxMemPool::HeldUsageOf(const CTransaction &tx, size_t parents) {
    // The transaction, the map node with its entry, its parent vector, and for
    // each input a spender entry and a link.
    return RecursiveDynamicUsage(tx) +
           memusage::MallocUsage(sizeof(std::pair<const PoolKey, HeldEntry>) +
                                 3 * sizeof(void *)) +
           memusage::MallocUsage(parents * sizeof(PoolKey)) +
           tx.vin.size() *
               (memusage::MallocUsage(sizeof(PoolKey)) +
                memusage::MallocUsage(
                    sizeof(std::pair<const COutPoint, std::vector<PoolKey>>) +
                    sizeof(void *))) +
           parents * memusage::MallocUsage(sizeof(std::pair<PoolKey, PoolKey>) +
                                           3 * sizeof(void *));
}

const HeldEntry *CTxMemPool::Hold(CTransactionRef tx, Amount fee,
                                  int sig_checks,
                                  std::vector<PoolKey> parents) {
    AssertLockHeld(cs);
    const PoolKey key{PoolKey::Of(*tx)};
    if (m_held.count(key)) return nullptr;
    // A body spending two outputs of one parent links to it once.
    std::sort(parents.begin(), parents.end());
    parents.erase(std::unique(parents.begin(), parents.end()), parents.end());
    for (const CTxIn &in : tx->vin) {
        if (in.nFlags == 3) continue;
        m_held_next[in.prevout].push_back(key);
    }
    for (const PoolKey &parent : parents) {
        m_held_links.emplace(parent, key);
    }
    m_held_usage += HeldUsageOf(*tx, parents.size());
    HeldEntry entry{.tx = std::move(tx),
                    .fee = fee,
                    .sig_checks = sig_checks,
                    .entry_id = nextEntryId++,
                    .parents = std::move(parents)};
    return &m_held.emplace(key, std::move(entry)).first->second;
}

std::optional<HeldEntry> CTxMemPool::EvictHeld(const PoolKey &key) {
    AssertLockHeld(cs);
    auto it{m_held.find(key)};
    if (it == m_held.end()) return std::nullopt;
    HeldEntry entry{std::move(it->second)};
    m_held.erase(it);
    for (const CTxIn &in : entry.tx->vin) {
        if (in.nFlags == 3) continue;
        auto spenders{m_held_next.find(in.prevout)};
        if (spenders == m_held_next.end()) continue;
        auto &keys{spenders->second};
        keys.erase(std::remove(keys.begin(), keys.end(), key), keys.end());
        if (keys.empty()) m_held_next.erase(spenders);
    }
    for (const PoolKey &parent : entry.parents) {
        m_held_links.erase({parent, key});
    }
    m_held_usage -= HeldUsageOf(*entry.tx, entry.parents.size());
    return entry;
}

const HeldEntry *CTxMemPool::FindHeld(const PoolKey &key) const {
    AssertLockHeld(cs);
    const auto it{m_held.find(key)};
    return it == m_held.end() ? nullptr : &it->second;
}

std::vector<const HeldEntry *>
CTxMemPool::FindHeldByTxId(const TxId &txid) const {
    AssertLockHeld(cs);
    std::vector<const HeldEntry *> found;
    for (auto it{m_held.lower_bound(PoolKey{txid, TxHash{}})};
         it != m_held.end() && it->first.txid == txid; ++it) {
        found.push_back(&it->second);
    }
    return found;
}

std::span<const PoolKey>
CTxMemPool::HeldSpendersOf(const COutPoint &outpoint) const {
    AssertLockHeld(cs);
    const auto it{m_held_next.find(outpoint)};
    if (it == m_held_next.end()) return {};
    return it->second;
}

std::vector<PoolKey> CTxMemPool::HeldChildrenOf(const PoolKey &parent) const {
    AssertLockHeld(cs);
    std::vector<PoolKey> children;
    for (auto it{m_held_links.lower_bound({parent, PoolKey{}})};
         it != m_held_links.end() && it->first == parent; ++it) {
        children.push_back(it->second);
    }
    return children;
}

void CTxMemPool::RelinkHeldChildren(const PoolKey &from, const PoolKey &to) {
    AssertLockHeld(cs);
    for (const PoolKey &child : HeldChildrenOf(from)) {
        HeldEntry &entry{m_held.at(child)};
        m_held_usage -= HeldUsageOf(*entry.tx, entry.parents.size());
        m_held_links.erase({from, child});
        std::replace(entry.parents.begin(), entry.parents.end(), from, to);
        // It may have linked to both.
        std::sort(entry.parents.begin(), entry.parents.end());
        entry.parents.erase(std::unique(entry.parents.begin(), entry.parents.end()),
                            entry.parents.end());
        m_held_links.emplace(to, child);
        m_held_usage += HeldUsageOf(*entry.tx, entry.parents.size());
    }
}

std::vector<PoolKey>
CTxMemPool::HeldParentsFirst(const std::set<PoolKey> &members) const {
    AssertLockHeld(cs);
    // Ids give the order bodies were held in, which a body evicted and held
    // again breaks: the links decide, and ids only between unrelated bodies.
    std::vector<std::pair<uint64_t, PoolKey>> by_id;
    by_id.reserve(members.size());
    for (const PoolKey &member : members) {
        by_id.emplace_back(m_held.at(member).entry_id, member);
    }
    std::sort(by_id.begin(), by_id.end());
    std::vector<PoolKey> order;
    order.reserve(members.size());
    std::set<PoolKey> placed, open;
    // Depth first over the parents among the members, without recursion: a
    // chain can be as long as the set.
    std::vector<std::pair<PoolKey, size_t>> stack;
    for (const auto &[id, start] : by_id) {
        if (placed.count(start)) continue;
        stack.emplace_back(start, 0);
        open.insert(start);
        while (!stack.empty()) {
            const PoolKey key{stack.back().first};
            const auto &parents{m_held.at(key).parents};
            if (stack.back().second < parents.size()) {
                const PoolKey &parent{parents[stack.back().second++]};
                if (members.count(parent) && !placed.count(parent) &&
                    open.insert(parent).second) {
                    stack.emplace_back(parent, 0);
                }
                continue;
            }
            stack.pop_back();
            open.erase(key);
            placed.insert(key);
            order.push_back(key);
        }
    }
    return order;
}

std::vector<PoolKey> CTxMemPool::HeldDescendantsOf(const PoolKey &key) const {
    AssertLockHeld(cs);
    std::set<PoolKey> seen;
    std::vector<PoolKey> stack{HeldChildrenOf(key)};
    while (!stack.empty()) {
        const PoolKey next{stack.back()};
        stack.pop_back();
        if (!seen.insert(next).second) continue;
        for (const PoolKey &child : HeldChildrenOf(next)) stack.push_back(child);
    }
    return HeldParentsFirst(seen);
}

std::vector<const HeldEntry *> CTxMemPool::HeldOrdered() const {
    AssertLockHeld(cs);
    std::set<PoolKey> all;
    for (const auto &[key, entry] : m_held) all.insert(all.end(), key);
    std::vector<const HeldEntry *> ordered;
    ordered.reserve(all.size());
    for (const PoolKey &key : HeldParentsFirst(all)) ordered.push_back(&m_held.at(key));
    return ordered;
}

bool CTxMemPool::HeldConsistent() const {
    AssertLockHeld(cs);
    size_t spends{0}, links{0}, usage{0};
    for (const auto &[key, entry] : m_held) {
        if (!(PoolKey::Of(*entry.tx) == key)) return false;
        for (const CTxIn &in : entry.tx->vin) {
            if (in.nFlags == 3) continue;
            const auto spenders{HeldSpendersOf(in.prevout)};
            if (std::count(spenders.begin(), spenders.end(), key) != 1) return false;
            ++spends;
        }
        for (const PoolKey &parent : entry.parents) {
            if (!m_held_links.count({parent, key})) return false;
            ++links;
        }
        usage += HeldUsageOf(*entry.tx, entry.parents.size());
    }
    size_t indexed{0};
    for (const auto &[outpoint, keys] : m_held_next) indexed += keys.size();
    return indexed == spends && m_held_links.size() == links &&
           usage == m_held_usage;
}
