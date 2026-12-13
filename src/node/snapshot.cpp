// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/snapshot.h>

#include <node/miner.h>
#include <node/metrics.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <lotus_v2/node_profile.h>
#include <consensus/validation.h>
#include <lotus_v2/commitment.h>
#include <node/blockfitter.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <pow/pow.h>
#include <rpc/async_waiter.h>
#include <streams.h>
#include <timedata.h>
#include <txmempool.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <cstring>
#include <queue>
#include <unordered_map>

namespace node {
namespace {

double ComputeDifficultyFromBits(uint32_t nBits) {
    int nShift = (nBits >> 24) & 0xff;
    double dDiff = double(0x0000ffff) / double(nBits & 0x00ffffff);
    while (nShift < 29) {
        dDiff *= 256.0;
        nShift++;
    }
    while (nShift > 29) {
        dDiff /= 256.0;
        nShift--;
    }
    return dDiff;
}

std::string SerializeTxToHex(const CTransaction &tx) {
    DataStream ssTx{};
    ssTx << tx;
    return HexStr(ssTx);
}

std::optional<int> ComputePruneHeight(const BlockManager &blockman,
                                      const CChain &chain)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    AssertLockHeld(::cs_main);
    const CBlockIndex *first_block{chain[1]};
    const CBlockIndex *chain_tip{chain.Tip()};
    if (!first_block || !chain_tip) {
        return std::nullopt;
    }
    if (!(chain_tip->nStatus.hasData() && chain_tip->nStatus.hasUndo())) {
        return chain_tip->nHeight;
    }
    const CBlockIndex *first_unpruned{
        blockman.GetFirstBlock(*chain_tip, [](const BlockStatus &status) {
            return status.hasData() && status.hasUndo();
        })};
    if (!first_unpruned || first_unpruned == first_block ||
        !first_unpruned->pprev) {
        return std::nullopt;
    }
    return first_unpruned->pprev->nHeight;
}

std::shared_ptr<ChainAndMempoolSnapshot>
CloneChainStateOnly(const ChainAndMempoolSnapshot *prev) {
    auto next = std::allocate_shared<ChainAndMempoolSnapshot>(
        SnapshotAllocator<ChainAndMempoolSnapshot>{});
    if (!prev) {
        return next;
    }
    next->chainman_ptr = prev->chainman_ptr;
    next->chain_valid = prev->chain_valid;
    next->height = prev->height;
    next->headers_height = prev->headers_height;
    next->best_block_hash = prev->best_block_hash;
    next->finalized_block_hash = prev->finalized_block_hash;
    next->avalanche_finalized_height = prev->avalanche_finalized_height;
    next->difficulty = prev->difficulty;
    next->time = prev->time;
    next->mediantime = prev->mediantime;
    next->next_block_size_limit = prev->next_block_size_limit;
    next->verification_progress = prev->verification_progress;
    next->initial_block_download = prev->initial_block_download;
    next->chainwork = prev->chainwork;
    next->size_on_disk = prev->size_on_disk;
    next->pruned = prev->pruned;
    next->has_prune_height = prev->has_prune_height;
    next->prune_height = prev->prune_height;
    next->automatic_pruning = prev->automatic_pruning;
    next->prune_target_size = prev->prune_target_size;
    next->fast_sync_active = prev->fast_sync_active;
    next->earliest_verified_height = prev->earliest_verified_height;
    next->chain_type_string = prev->chain_type_string;
    next->nBits = prev->nBits;
    next->next_nBits = prev->next_nBits;
    next->next_subsidy = prev->next_subsidy;
    next->next_dust_limit = prev->next_dust_limit;
    next->consensus_params = prev->consensus_params;
    next->next_script_flags = prev->next_script_flags;
    next->prev_header_received_time = prev->prev_header_received_time;
    next->has_utxo_snapshot = prev->has_utxo_snapshot;
    next->tip_utxo_root = prev->tip_utxo_root;
    next->tip_mon_state = prev->tip_mon_state;
    return next;
}

MempoolEntrySnapshot MakeMempoolEntrySnapshot(const CTxMemPoolEntry &e,
                                              const CTxMemPool &mempool)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    MempoolEntrySnapshot entry_snap{};
    entry_snap.txid = e.GetTx().GetId();
    entry_snap.tx = e.GetSharedTx();
    entry_snap.fee = e.GetFee();
    entry_snap.modified_fee = e.GetModifiedFee();
    entry_snap.tx_size = e.GetTxSize();
    entry_snap.time = count_seconds(e.GetTime());
    entry_snap.sigchecks = e.GetSigChecks();
    entry_snap.entry_id = e.GetEntryId();
    entry_snap.modified_feerate = e.GetModifiedFeeRate();
    entry_snap.height = static_cast<int>(e.GetHeight());

    const auto &parents = e.GetMemPoolParentsConst();
    entry_snap.depends.reserve(parents.size());
    for (const auto &parent : parents) {
        entry_snap.depends.push_back(parent.get()->GetTx().GetId());
    }

    const auto &children = e.GetMemPoolChildrenConst();
    entry_snap.spentby.reserve(children.size());
    for (const auto &child : children) {
        entry_snap.spentby.push_back(child.get()->GetTx().GetId());
    }
    // Sorted, as the depends list, so the order does not depend on
    // admission order.
    std::sort(entry_snap.spentby.begin(), entry_snap.spentby.end());
    entry_snap.unbroadcast = e.IsUnbroadcast();
    return entry_snap;
}

void CaptureMempoolEntriesLocked(ChainAndMempoolSnapshot &snap,
                                 const CTxMemPool &mempool,
                                 const ChainAndMempoolSnapshot *prev)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    const bool full = mempool.SnapshotNeedsReset() || !prev ||
                      prev->mempool_ptr != &mempool || !prev->entry_tree;
    if (!full && mempool.SnapshotChangedEntries().empty()) {
        snap.entry_tree = prev->entry_tree;
        return;
    }
    // The published tree is immutable: its sole mutable builder is moved
    // into the snapshot below. Pinning prev keeps it alive while the new
    // builder shares its root, so no global writer grace period is needed.
    auto tree =
        full ? std::allocate_shared<MempoolSnapshotTree>(
                   SnapshotAllocator<MempoolSnapshotTree>{})
             : std::allocate_shared<MempoolSnapshotTree>(
                   SnapshotAllocator<MempoolSnapshotTree>{}, *prev->entry_tree,
                   MempoolSnapshotTree::ImmutableSnapshotTag{});
    auto capture = [&](const CTxMemPoolEntry &entry) EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
        tree->insertOrAssign(RCUPtr<ImmutableMempoolEntry>::make(
            MakeMempoolEntrySnapshot(entry, mempool)));
    };
    if (full) {
        for (const auto &entry : mempool.mapTx) capture(*entry);
    } else {
        for (const TxId &id : mempool.SnapshotChangedEntries()) {
            const auto it = mempool.mapTx.find(id);
            if (it != mempool.mapTx.end()) {
                capture(**it);
            } else {
                tree->remove(Uint256RadixKey(id));
            }
        }
    }
    snap.entry_tree = std::move(tree);
    mempool.ClearSnapshotChanges();
}

void PopulateMempoolScalarsLocked(ChainAndMempoolSnapshot &snap,
                                  const CTxMemPool &mempool)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    snap.mempool_ptr = &mempool;
    snap.mempool_valid = true;
    snap.mempool_loaded = mempool.GetLoadTried();
    snap.mempool_size = mempool.size();
    snap.mempool_bytes = mempool.GetTotalTxSize();
    snap.finalized_txs_size = mempool.GetFinalizedTxCount();
    snap.finalized_txs_bytes = mempool.GetTotalFinalizedTxSize();
    snap.finalized_txs_sigchecks = mempool.GetTotalFinalizedTxSigchecks();
    snap.mempool_usage = mempool.DynamicMemoryUsage();
    snap.total_fee = mempool.GetTotalFee();
    snap.max_mempool = mempool.m_opts.max_size_bytes;
    snap.mempool_min_fee = mempool.GetMinFee();
    snap.rolling_minimum_fee_rate = mempool.GetRollingMinimumFeeRate();
    snap.last_rolling_fee_update = mempool.GetLastRollingFeeUpdate();
    snap.block_since_last_rolling_fee_bump =
        mempool.GetBlockSinceLastRollingFeeBump();
    snap.unbroadcast_count = mempool.GetUnbroadcastTxCount();
    snap.transactions_updated = mempool.GetTransactionsUpdated();
    snap.mempool_sequence = mempool.GetSequence();
    snap.mempool_reset_seq = mempool.GetSnapshotResetSequence();
    snap.mempool_has_fee_deltas = !mempool.mapDeltas.empty();

    const auto &id_idx = mempool.mapTx.get<entry_id>();
    snap.last_mempool_entry_id =
        id_idx.empty() ? 0 : (*std::prev(id_idx.end()))->GetEntryId();

}

// Entries copied from the previous snapshot keep their old unbroadcast flag;
// the unbroadcast set changes without adding or removing an entry.
static void RefreshUnbroadcast(std::vector<MempoolEntrySnapshot> &entries,
                               const CTxMemPool &mempool)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    for (MempoolEntrySnapshot &entry : entries) {
        entry.unbroadcast = mempool.IsUnbroadcastTx(entry.txid);
    }
}

void PopulateMempoolVectorsLocked(ChainAndMempoolSnapshot &snap,
                                  const CTxMemPool &mempool,
                                  const ChainAndMempoolSnapshot *prev)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    const auto &id_idx = mempool.mapTx.get<entry_id>();
    const bool can_reuse_prev =
        prev && prev->mempool_valid && prev->mempool_ptr == &mempool &&
        prev->mempool_vectors_ready;
    if (can_reuse_prev && prev->mempool_reset_seq == snap.mempool_reset_seq &&
        mempool.mapDeltas.empty() && prev->last_mempool_entry_id != 0 &&
        id_idx.size() >= prev->mempool_entries.size() &&
        !prev->mempool_entries.empty()) {
        const size_t delta_count = id_idx.size() - prev->mempool_entries.size();
        const auto new_begin = std::prev(id_idx.end(), delta_count);
        if (new_begin != id_idx.begin() &&
            (*std::prev(new_begin))->GetEntryId() ==
                prev->last_mempool_entry_id) {
            const uint64_t prev_max_entry_id = prev->last_mempool_entry_id;
            if (delta_count == 0) {
                snap.mempool_txids = prev->mempool_txids;
                snap.mempool_entries = prev->mempool_entries;
                snap.mempool_spent_outpoints = prev->mempool_spent_outpoints;
                RefreshUnbroadcast(snap.mempool_entries, mempool);
                snap.mempool_vectors_ready = true;
                return;
            }

            snap.mempool_txids = prev->mempool_txids;
            snap.mempool_txids.reserve(id_idx.size());

            std::vector<COutPoint> delta_spent;
            delta_spent.reserve(delta_count * 2);
            std::vector<MempoolEntrySnapshot> delta_entries;
            delta_entries.reserve(delta_count);
            std::vector<std::pair<TxId, TxId>> parent_spentby_updates;

            for (auto it = new_begin; it != id_idx.end(); ++it) {
                const CTxMemPoolEntry &e = **it;
                const CTransaction &tx = e.GetTx();
                const TxId &txid = tx.GetId();
                snap.mempool_txids.push_back(txid);

                for (const CTxIn &txin : tx.vin) {
                    if (!txin.prevout.IsNull()) {
                        delta_spent.push_back(txin.prevout);
                    }
                }
                for (const auto &parent : e.GetMemPoolParentsConst()) {
                    if (parent.get()->GetEntryId() <= prev_max_entry_id) {
                        parent_spentby_updates.emplace_back(
                            parent.get()->GetTx().GetId(), txid);
                    }
                }
                delta_entries.push_back(MakeMempoolEntrySnapshot(e, mempool));
            }

            std::sort(delta_spent.begin(), delta_spent.end());
            snap.mempool_spent_outpoints.clear();
            snap.mempool_spent_outpoints.reserve(
                prev->mempool_spent_outpoints.size() + delta_spent.size());
            std::merge(prev->mempool_spent_outpoints.begin(),
                       prev->mempool_spent_outpoints.end(),
                       delta_spent.begin(), delta_spent.end(),
                       std::back_inserter(snap.mempool_spent_outpoints));

            auto entry_cmp = [](const MempoolEntrySnapshot &a,
                                const MempoolEntrySnapshot &b) {
                return a.txid < b.txid;
            };
            std::sort(delta_entries.begin(), delta_entries.end(), entry_cmp);
            snap.mempool_entries.clear();
            snap.mempool_entries.reserve(prev->mempool_entries.size() +
                                         delta_entries.size());
            std::merge(prev->mempool_entries.begin(),
                       prev->mempool_entries.end(), delta_entries.begin(),
                       delta_entries.end(),
                       std::back_inserter(snap.mempool_entries), entry_cmp);

            for (auto &[parent_txid, child_txid] : parent_spentby_updates) {
                auto pit = std::lower_bound(
                    snap.mempool_entries.begin(), snap.mempool_entries.end(),
                    parent_txid,
                    [](const MempoolEntrySnapshot &entry, const TxId &id) {
                        return entry.txid < id;
                    });
                if (pit != snap.mempool_entries.end() &&
                    pit->txid == parent_txid) {
                    pit->spentby.insert(
                        std::upper_bound(pit->spentby.begin(),
                                         pit->spentby.end(), child_txid),
                        child_txid);
                }
            }
            RefreshUnbroadcast(snap.mempool_entries, mempool);
            snap.mempool_vectors_ready = true;
            return;
        }
    }

    snap.mempool_txids.clear();
    mempool.getAllTxIds(snap.mempool_txids);

    snap.mempool_entries.clear();
    snap.mempool_entries.reserve(mempool.mapTx.size());
    snap.mempool_spent_outpoints.clear();
    snap.mempool_spent_outpoints.reserve(mempool.mapNextTx.size());
    for (const CTxMemPoolEntryRef &e : id_idx) {
        const CTransaction &tx = e->GetTx();
        const TxId &txid = tx.GetId();
        for (const CTxIn &txin : tx.vin) {
            if (!txin.prevout.IsNull()) {
                snap.mempool_spent_outpoints.push_back(txin.prevout);
            }
        }

        const auto &parents = e->GetMemPoolParentsConst();
        const auto &children = e->GetMemPoolChildrenConst();
        if (can_reuse_prev && prev->mempool_vectors_ready) {
            const auto it = std::lower_bound(
                prev->mempool_entries.begin(), prev->mempool_entries.end(), txid,
                [](const MempoolEntrySnapshot &entry, const TxId &id) {
                    return entry.txid < id;
                });
            const MempoolEntrySnapshot *prev_entry =
                (it != prev->mempool_entries.end() && it->txid == txid)
                    ? &(*it)
                    : nullptr;
            if (prev_entry && prev_entry->tx.get() == &tx &&
                prev_entry->modified_fee == e->GetModifiedFee() &&
                prev_entry->depends.size() == parents.size() &&
                prev_entry->spentby.size() == children.size()) {
                MempoolEntrySnapshot entry_snap = *prev_entry;
                entry_snap.unbroadcast = mempool.IsUnbroadcastTx(txid);
                snap.mempool_entries.push_back(std::move(entry_snap));
                continue;
            }
        }

        snap.mempool_entries.push_back(MakeMempoolEntrySnapshot(*e, mempool));
    }
    std::sort(snap.mempool_entries.begin(), snap.mempool_entries.end(),
              [](const MempoolEntrySnapshot &a,
                 const MempoolEntrySnapshot &b) { return a.txid < b.txid; });
    std::sort(snap.mempool_spent_outpoints.begin(),
              snap.mempool_spent_outpoints.end());
    snap.mempool_vectors_ready = true;
}

void PopulateMempoolFieldsLocked(ChainAndMempoolSnapshot &snap,
                                 const CTxMemPool &mempool,
                                 const ChainAndMempoolSnapshot *prev)
    EXCLUSIVE_LOCKS_REQUIRED(mempool.cs) {
    PopulateMempoolScalarsLocked(snap, mempool);
    PopulateMempoolVectorsLocked(snap, mempool, prev);
}

} // namespace

void ChainAndMempoolSnapshot::EnsureMempoolTxIds() const {
    std::lock_guard<std::mutex> lock(*mempool_vectors_mutex);
    if (mempool_txids_ready || mempool_vectors_ready) return;
    if (entry_tree) {
        mempool_txids.reserve(mempool_size);
        entry_tree->forEachLeaf([&](const auto &value) {
            mempool_txids.push_back(value->entry.txid);
            return true;
        });
    }
    std::sort(mempool_txids.begin(), mempool_txids.end());
    mempool_txids_ready = true;
}

void ChainAndMempoolSnapshot::EnsureMempoolVectors() const {
    std::lock_guard<std::mutex> lock(*mempool_vectors_mutex);
    if (mempool_vectors_ready) return;
    if (entry_tree) {
        if (!mempool_txids_ready) {
            mempool_txids.reserve(mempool_size);
        }
        mempool_entries.reserve(mempool_size);
        entry_tree->forEachLeaf([&](const auto &value) {
            const auto &entry = value->entry;
            if (!mempool_txids_ready) {
                mempool_txids.push_back(entry.txid);
            }
            mempool_entries.push_back(entry);
            for (const auto &input : entry.tx->vin)
                if (input.nFlags != 3) mempool_spent_outpoints.push_back(input.prevout);
            return true;
        });
    }
    if (!mempool_txids_ready) {
        std::sort(mempool_txids.begin(), mempool_txids.end());
        mempool_txids_ready = true;
    }
    std::sort(mempool_entries.begin(), mempool_entries.end(),
              [](const auto &a, const auto &b) { return a.txid < b.txid; });
    std::sort(mempool_spent_outpoints.begin(), mempool_spent_outpoints.end());
    mempool_vectors_ready = true;
}

const std::vector<std::string> &MiningTemplateSnapshot::EnsureTxHex() const {
    if (!tx_hex_mutex) {
        return tx_hex;
    }
    std::lock_guard<std::mutex> lock(*tx_hex_mutex);
    if (tx_hex.size() < non_coinbase_txs.size()) {
        tx_hex.resize(non_coinbase_txs.size());
    }
    for (size_t i = 0; i < non_coinbase_txs.size(); ++i) {
        if (tx_hex[i].empty() && non_coinbase_txs[i]) {
            tx_hex[i] = SerializeTxToHex(*non_coinbase_txs[i]);
        }
    }
    return tx_hex;
}

void MiningTemplateSnapshot::EnsureRoots() const {
    if (!tx_hex_mutex) {
        return;
    }
    std::lock_guard<std::mutex> lock(*tx_hex_mutex);
    if (roots_ready) {
        return;
    }
    // When the template is the whole mempool, the overlay has already
    // applied these transactions; its state is the one building from the
    // transactions gives, without the work.
    if (mempool_ptr != nullptr && !non_coinbase_txs.empty()) {
        TRY_LOCK(mempool_ptr->cs, lock_mp);
        if (lock_mp &&
            mempool_ptr->GetTransactionsUpdated() == transactions_updated &&
            mempool_ptr->size() == non_coinbase_txs.size()) {
            mempool_ptr->SyncMerklixOverlayToTip(prev_block_hash,
                                                 uint64_t(next_height),
                                                 uint64_t(parent_mtp));
            const auto &overlay =
                mempool_ptr->GetMerklixOverlay().GetSpeculativeOverlay();
            if (overlay.GetTxCount() == non_coinbase_txs.size()) {
                subtree_a_root = overlay.GetSubtreeARoot();
                v2_base_state = V2TemplateBaseStateOfOverlay(overlay);
                roots_ready = true;
                return;
            }
        }
    }
    v2_base_state = BuildV2TemplateBaseState(
        non_coinbase_txs, prev_block_hash, uint64_t(next_height),
        uint64_t(parent_mtp));
    std::vector<lotus::v2::TxIdentityPair> id_pairs;
    id_pairs.reserve(non_coinbase_txs.size());
    for (const auto &ptx : non_coinbase_txs) {
        lotus::v2::TxIdentityPair pair{};
        std::memcpy(pair.tx_hash.data(), ptx->GetHash().begin(), 32);
        std::memcpy(pair.tx_id.data(), ptx->GetId().begin(), 32);
        id_pairs.push_back(pair);
    }
    subtree_a_root = lotus::v2::TransactionSubtreeARoot(id_pairs);
    roots_ready = true;
}

SnapshotPublisher::SnapshotPublisher() {
    auto empty = std::allocate_shared<const ChainAndMempoolSnapshot>(
        SnapshotAllocator<ChainAndMempoolSnapshot>{});
    std::atomic_store_explicit(&m_latest, std::move(empty),
                               std::memory_order_release);
}

void SnapshotPublisher::Publish(
    std::shared_ptr<const ChainAndMempoolSnapshot> next) {
    if (!next) {
        return;
    }
    const MempoolInfoSnapshot info{next->mempool_ptr, next->mempool_valid,
        next->mempool_loaded, next->mempool_size, next->mempool_bytes,
        next->finalized_txs_size, next->finalized_txs_bytes,
        next->finalized_txs_sigchecks, next->mempool_usage,
        next->total_fee / SATOSHI, next->max_mempool,
        next->rolling_minimum_fee_rate, next->last_rolling_fee_update,
        next->block_since_last_rolling_fee_bump, next->unbroadcast_count};
    std::lock_guard<std::mutex> lock(m_publish_mutex);
    m_info.Store(info.Values());
    std::atomic_store_explicit(&m_latest, std::move(next),
                               std::memory_order_release);
}

void SnapshotPublisher::RecordMiningTemplate(
    const MiningTemplateSnapshot &tmpl) {
    if (!tmpl.template_valid || tmpl.template_id == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(m_publish_mutex);
    m_template_history[m_template_history_pos % kTemplateHistorySize] = tmpl;
    ++m_template_history_pos;
}

std::optional<MiningTemplateSnapshot>
SnapshotPublisher::FindMiningTemplate(uint64_t template_id,
                                      const BlockHash &prev_block_hash) const {
    {
        std::lock_guard<std::mutex> lock(m_publish_mutex);
        for (size_t offset = 1; offset <= m_template_history_pos &&
                                offset <= kTemplateHistorySize;
             ++offset) {
            const auto &entry =
                m_template_history[(m_template_history_pos - offset) %
                                   kTemplateHistorySize];
            if (template_id != 0 && entry.template_id == template_id) {
                entry.EnsureRoots();
                return entry;
            }
            if (template_id == 0 &&
                (prev_block_hash.IsNull() ||
                 entry.prev_block_hash == prev_block_hash)) {
                entry.EnsureRoots();
                return entry;
            }
        }
    }
    return std::nullopt;
}

std::shared_ptr<SnapshotPublisher> GetGlobalSnapshotPublisherPtr() {
    static auto g_publisher = std::make_shared<SnapshotPublisher>();
    return g_publisher;
}

SnapshotPublisher &GetGlobalSnapshotPublisher() {
    return *GetGlobalSnapshotPublisherPtr();
}

void PublishChainTipSnapshot(ChainstateManager &chainman,
                             const CTxMemPool *mempool)
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(::cs_main);
    const auto publish_start{SnapshotPublishStart()};
    SnapshotPublisher &publisher = GetGlobalSnapshotPublisher();
    auto prev = publisher.Load();
    auto next = CloneChainStateOnly(prev.get());

    Chainstate &active_chainstate = chainman.ActiveChainstate();
    const CBlockIndex *tip = active_chainstate.m_chain.Tip();
    if (!tip) {
        return;
    }

    const CChainParams &chainparams = chainman.GetParams();
    next->chainman_ptr = &chainman;
    next->chain_valid = true;
    next->height = tip->nHeight;
    next->headers_height =
        chainman.m_best_header ? chainman.m_best_header->nHeight : -1;
    next->best_block_hash = tip->GetBlockHash();
    const CBlockIndex *avalanche_finalized_tip =
        chainman.GetAvalancheFinalizedTip();
    next->finalized_block_hash =
        avalanche_finalized_tip ? avalanche_finalized_tip->GetBlockHash()
                                : chainparams.GenesisBlock().GetHash();
    next->avalanche_finalized_height.reset();
    if (avalanche_finalized_tip &&
        active_chainstate.m_chain.Contains(avalanche_finalized_tip)) {
        next->avalanche_finalized_height = avalanche_finalized_tip->nHeight;
    }
    next->difficulty = ComputeDifficultyFromBits(tip->nBits);
    next->time = tip->GetBlockTime();
    next->mediantime = tip->GetMedianTimePast();
    next->next_block_size_limit = chainman.m_blockman.NextBlockSizeLimit(tip);
    next->verification_progress =
        GuessVerificationProgress(chainparams.TxData(), tip);
    next->initial_block_download = chainman.IsInitialBlockDownload();
    next->chainwork = ArithToUint256(tip->nChainWork);
    next->size_on_disk = chainman.m_blockman.CalculateCurrentUsage();
    next->pruned = chainman.m_blockman.IsPruneMode();
    if (next->pruned) {
        const auto prune_height =
            ComputePruneHeight(chainman.m_blockman, active_chainstate.m_chain);
        next->has_prune_height = true;
        next->prune_height = prune_height ? prune_height.value() + 1 : 0;
        next->automatic_pruning =
            chainman.m_blockman.GetPruneTarget() !=
            BlockManager::PRUNE_TARGET_MANUAL;
        if (next->automatic_pruning) {
            next->prune_target_size = chainman.m_blockman.GetPruneTarget();
        }
    } else {
        next->has_prune_height = false;
        next->prune_height = 0;
        next->automatic_pruning = false;
        next->prune_target_size = 0;
    }
    next->fast_sync_active = active_chainstate.IsFastSyncActive();
    next->earliest_verified_height =
        active_chainstate.GetEarliestVerifiedHeight();
    next->chain_type_string = chainparams.GetChainTypeString();
    next->nBits = tip->nBits;
    next->consensus_params = chainparams.GetConsensus();
    next->next_script_flags = GetMempoolScriptFlags(active_chainstate);

    CBlockHeader dummyHeader;
    dummyHeader.hashPrevBlock = tip->GetBlockHash();
    dummyHeader.SetBlockTime(tip->GetBlockTime());
    next->next_nBits = GetNextWorkRequired(tip, &dummyHeader, chainparams);
    next->next_subsidy =
        GetBlockSubsidy(tip, *next->consensus_params);
    try {
        next->next_dust_limit =
            V2DustLimitAfter(tip->GetBlockHash(), uint64_t(tip->nHeight));
    } catch (const V2StateCacheError &failure) {
        // As for the tree below: the tip is published, and the node stops.
        next->next_dust_limit = NodeV2MonetaryProfile().dust_limit;
        StopOnTreeStoreFailure(chainman.GetNotifications(), failure);
    } catch (const std::runtime_error &) {
        // The tip's state is not held, so no block can be built on it yet.
        next->next_dust_limit = NodeV2MonetaryProfile().dust_limit;
    }

    next->prev_header_received_time.fill(0);
    const CBlockIndex *prev_idx = tip;
    for (size_t i = 1; i < 18 && prev_idx != nullptr; ++i) {
        next->prev_header_received_time[i] =
            prev_idx->GetHeaderReceivedTime();
        prev_idx = prev_idx->pprev;
    }

    if (tip->nHeight == 0) {
        next->tip_utxo_root.reset();
        next->tip_mon_state = lotus::v2::GetInitialV2MonetaryState();
        next->has_utxo_snapshot = true;
    } else {
        next->tip_mon_state = lotus::v2::GetInitialV2MonetaryState();
        // Every coin that exists after the tip: its tree and the coins of
        // its coinbase, which enter the tree with the next block.
        try {
            next->has_utxo_snapshot = GetV2ChildBaseState(
                tip->GetBlockHash(), next->tip_utxo_root, next->tip_mon_state);
        } catch (const V2StateCacheError &failure) {
            // Putting the tip's coinbase coins into its tree reads the
            // tree store. The tip is published without a tree, so that no
            // reader is left with the last tip's, and the node stops.
            next->tip_utxo_root.reset();
            next->has_utxo_snapshot = false;
            StopOnTreeStoreFailure(chainman.GetNotifications(), failure);
        }
    }

    if (mempool) {
        LOCK(mempool->cs);
        mempool->ClearSnapshotDirty();
        mempool->SyncMerklixOverlayToTip(
            tip->GetBlockHash(), uint64_t(tip->nHeight + 1),
            uint64_t(tip->GetMedianTimePast()));
        CaptureMempoolEntriesLocked(*next, *mempool, prev.get());
        PopulateMempoolFieldsLocked(*next, *mempool, prev.get());
    }

    publisher.Publish(std::move(next));
    RecordSnapshotPublication(SnapshotKind::CHAIN_TIP, publish_start);
}

void PublishMempoolSnapshot(const CTxMemPool &mempool)
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(mempool.cs);
    if (mempool.DeferSnapshotIfActive()) {
        return;
    }
    const auto publish_start{SnapshotPublishStart()};
    SnapshotPublisher &publisher = GetGlobalSnapshotPublisher();
    auto prev = publisher.Load();
    auto next = CloneChainStateOnly(prev.get());

    CaptureMempoolEntriesLocked(*next, mempool, prev.get());
    if (mempool.mapTx.size() <= 64) {
        PopulateMempoolFieldsLocked(*next, mempool, prev.get());
    } else {
        PopulateMempoolScalarsLocked(*next, mempool);
        next->mempool_vectors_ready = false;
    }

    publisher.Publish(std::move(next));
    RecordSnapshotPublication(SnapshotKind::MEMPOOL, publish_start);
}

void PublishMempoolUnbroadcastSnapshot(const CTxMemPool &mempool,
                                       const TxId &txid,
                                       bool unbroadcast)
    NO_THREAD_SAFETY_ANALYSIS {
    AssertLockHeld(mempool.cs);
    mempool.MarkSnapshotEntryChanged(txid);
    if (mempool.DeferSnapshotIfActive()) {
        return;
    }
    SnapshotPublisher &publisher = GetGlobalSnapshotPublisher();
    auto prev = publisher.Load();
    if (!prev || !prev->mempool_valid || prev->mempool_ptr != &mempool) {
        PublishMempoolSnapshot(mempool);
        return;
    }
    PublishMempoolSnapshot(mempool);
}

} // namespace node

