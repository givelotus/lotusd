// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/node_profile.h>
#include <primitives/block.h>
#include <primitives/block_state_store.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <core_memusage.h>
#include <hash.h>
#include <lotus_v2/candidate_state_key.h>
#include <stdexcept>
#include <lotus_v2/commitment.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/tagged_hash.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <limits>
#include <list>
#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <set>
#include <thread>
#include <tinyformat.h>
#include <unordered_map>
#include <unordered_set>

namespace {
uint64_t LinearCostOrStandIn(const CTransaction &tx,
                             const V2OutputFinder &find);
lotus::v2::MonetaryInteger EnvelopeCost(uint64_t count);
// Startup-selected process domain, immutable while node worker threads run.
lotus::v2::ChainId g_active_v2_chain_id{};
// Explicit temporary construction scopes affect only their calling thread.
thread_local const lotus::v2::ChainId *g_scoped_v2_chain_id{nullptr};
std::mutex g_v2_utxo_mutex;

// The UTXO tree of one chain on disk, as of its last flush, and what has
// happened in memory since.
struct TreeStore {
    TreeStore(const std::string &dir_in, const lotus::v2::ChainId &chain_id)
        : dir(dir_in), store(dir_in, chain_id) {}
    const std::string dir;
    BlockStateStore store;
    // Memory of the tree nodes that the states belonging to this store
    // have created since its last flush.
    size_t unflushed_bytes{0};
};
// The open stores, the first opened first. A node without a data directory
// has none and keeps whole trees in memory.
std::vector<std::unique_ptr<TreeStore>> g_v2_tree_stores;

using lotus::v2::SmtErase;
using lotus::v2::SmtInsert;
using lotus::v2::SmtNode;
using lotus::v2::SmtRoot;

struct V2BlockStateSnapshot {
    std::shared_ptr<const SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    BlockHash parent_hash{};
    std::vector<lotus::v2::Outpoint> erased_outpoints;
    std::vector<lotus::v2::Coin> inserted_coins;
    V2Supply circulating_supply{0};
    lotus::v2::HeaderHistoryFrontier history_frontier{};
    // Set when the parent's frontier could not be found, so no state root can
    // be computed for this block. The other fields are then meaningless.
    bool parent_history_frontier_missing{false};
    // The store this state belongs to: the one whose stored tree its tree
    // was derived from, and whose next flush lets go of it. A state that
    // belongs to no store holds its whole tree in memory.
    TreeStore *store{nullptr};
};

struct CandidateV2StateCacheEntry {
    bool valid{false};
    BlockHash hashPrevBlock{};
    lotus::v2::Hash parent_utxo_digest{};
    lotus::v2::MonetaryState parent_mon_state{};
    lotus::v2::HeaderHistoryFrontier next_history_frontier{};
    uint64_t nHeight{0};
    uint64_t nParentMtp{0};
    uint32_t nBits{0};
    size_t tx_count{0};
    lotus::v2::Hash transaction_commitment{};
    V2BlockStateSnapshot snapshot{};
};

// States that belong to no store are kept up to this number, the least
// recently used going first. A state that belongs to a store stays until
// that store is flushed.
constexpr size_t kMaxStatesWithoutStore = 256;
std::map<BlockHash, V2BlockStateSnapshot> g_v2_state_snapshots;
std::list<BlockHash> g_v2_state_lru;
std::map<BlockHash, std::list<BlockHash>::iterator> g_v2_state_lru_pos;
size_t g_v2_states_without_store = 0;
std::array<CandidateV2StateCacheEntry, 8> g_v2_candidate_cache{};
size_t g_v2_candidate_cache_pos = 0;
V2Supply g_latest_v2_circulating_supply = 0;

// The genesis block's state: the empty tree. It belongs to no store and it
// is never forgotten.
std::optional<std::pair<BlockHash, V2BlockStateSnapshot>> g_v2_genesis_state;

// What each block recorded since the last flush commits to, without its
// tree: a flush stores these, so that the state of a block whose tree is no
// longer in memory can still be reported, and its tree derived again from a
// neighbour's. A record goes to the store its state belongs to; that of a
// state that belongs to none goes to whichever store is flushed next. Kept
// only while a store is open.
struct UnflushedState {
    StoredBlockState state;
    const TreeStore *store{nullptr};
};
std::map<BlockHash, UnflushedState> g_v2_unflushed_states;

// Takes the records that the flush of `store` is to write.
std::vector<std::pair<BlockHash, StoredBlockState>>
TakeUnflushedStatesLocked(const TreeStore *store) {
    std::vector<std::pair<BlockHash, StoredBlockState>> taken;
    for (auto it = g_v2_unflushed_states.begin();
         it != g_v2_unflushed_states.end();) {
        if (it->second.store == store || it->second.store == nullptr) {
            taken.emplace_back(it->first, std::move(it->second.state));
            it = g_v2_unflushed_states.erase(it);
        } else {
            ++it;
        }
    }
    return taken;
}

void TouchV2StateLruLocked(std::unique_lock<std::mutex> &, const BlockHash &blockHash) {
    auto it = g_v2_state_lru_pos.find(blockHash);
    if (it != g_v2_state_lru_pos.end()) g_v2_state_lru.erase(it->second);
    g_v2_state_lru.push_back(blockHash);
    g_v2_state_lru_pos[blockHash] = std::prev(g_v2_state_lru.end());
}

void ForgetBlockStateLocked(const BlockHash &blockHash) {
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        if (!held->second.store) {
            --g_v2_states_without_store;
        }
        g_v2_state_snapshots.erase(held);
    }
    auto position = g_v2_state_lru_pos.find(blockHash);
    if (position != g_v2_state_lru_pos.end()) {
        g_v2_state_lru.erase(position->second);
        g_v2_state_lru_pos.erase(position);
    }
}

void ClearCandidateStatesLocked() {
    for (auto &slot : g_v2_candidate_cache) {
        slot = CandidateV2StateCacheEntry{};
    }
}

// Keeps a state at hand.
void CacheV2BlockStateLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                             V2BlockStateSnapshot &&snap) {
    ForgetBlockStateLocked(blockHash);
    // What the block changed was needed to build the tree, not to keep it.
    snap.erased_outpoints = {};
    snap.inserted_coins = {};
    if (!snap.store) {
        ++g_v2_states_without_store;
    }
    g_v2_state_snapshots[blockHash] = std::move(snap);
    TouchV2StateLruLocked(lock, blockHash);
    for (auto oldest = g_v2_state_lru.begin();
         g_v2_states_without_store > kMaxStatesWithoutStore &&
         oldest != g_v2_state_lru.end();) {
        const BlockHash candidate = *oldest++;
        if (!g_v2_state_snapshots.at(candidate).store) {
            ForgetBlockStateLocked(candidate);
        }
    }
}

lotus::v2::MonetaryState InitialV2MonetaryState() {
    return lotus::v2::GetInitialV2MonetaryState();
}

V2BlockStateSnapshot SnapshotOfStoredState(const StoredBlockState &stored,
                                           TreeStore *store) {
    V2BlockStateSnapshot snap{};
    snap.utxo_root = stored.utxo_root;
    snap.mon_state = stored.mon_state;
    snap.history_frontier = stored.history_frontier;
    snap.parent_hash = stored.parent_hash;
    snap.circulating_supply = lotus::v2::SmtTotal(snap.utxo_root);
    snap.store = store;
    return snap;
}

// The state of a block that is not at hand and whose tree a store holds:
// the block a store was last flushed at. False for any other block: its
// tree is not stored, and that is never the empty tree, which only the
// genesis block has. Throws V2StateCacheError when the store fails.
bool LoadV2BlockStateFromDiskLocked(std::unique_lock<std::mutex> &, const BlockHash &blockHash,
                                    V2BlockStateSnapshot &snap) {
    if (g_v2_genesis_state && g_v2_genesis_state->first == blockHash) {
        snap = g_v2_genesis_state->second;
        return true;
    }
    for (const auto &tree_store : g_v2_tree_stores) {
        const auto &flushed = tree_store->store.Flushed();
        if (flushed && flushed->first == blockHash) {
            snap = SnapshotOfStoredState(flushed->second, tree_store.get());
            return true;
        }
    }
    return false;
}

// What a block commits to, as recorded when its state was derived: still in
// memory, or stored by a flush. The tree of the result cannot be read.
std::optional<StoredBlockState>
FindRecordedBlockStateLocked(std::unique_lock<std::mutex> &, const BlockHash &blockHash) {
    const auto unflushed = g_v2_unflushed_states.find(blockHash);
    if (unflushed != g_v2_unflushed_states.end()) {
        return unflushed->second.state;
    }
    for (const auto &tree_store : g_v2_tree_stores) {
        if (auto stored = tree_store->store.ReadState(blockHash)) {
            return stored;
        }
    }
    return std::nullopt;
}

// Keeps the state just derived for a block, in memory only. `store` is the
// store the state belongs to, if any, and `derived_from` the tree it was
// derived from: the nodes the new tree has and that one lacks are what the
// store's next flush has to write, and their memory is counted until then.
void HoldBlockStateLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                          uint64_t nHeight, V2BlockStateSnapshot &&snap,
                          TreeStore *store,
                          const std::shared_ptr<const SmtNode> &derived_from) {
    if (g_v2_genesis_state && g_v2_genesis_state->first == blockHash) {
        // The genesis state is the empty tree and belongs to no store.
        snap.store = nullptr;
        g_v2_genesis_state->second = snap;
        CacheV2BlockStateLocked(lock, blockHash, std::move(snap));
        return;
    }
    snap.store = store;
    if (store) {
        // What the tree shares with the one it was derived from, it shares
        // as that tree's own nodes: whoever built it (the mempool overlay,
        // a block template) may have worked on a copy that keeps in memory
        // what a flush has since stored.
        size_t created = 0;
        snap.utxo_root = lotus::v2::SmtGraft(
            derived_from, snap.utxo_root,
            [&](const std::shared_ptr<const SmtNode> &node) {
                created += lotus::v2::SmtNodeMemory(*node);
            });
        store->unflushed_bytes += created;
    }
    if (!g_v2_tree_stores.empty()) {
        StoredBlockState recorded{snap.utxo_root, snap.mon_state,
                                  snap.history_frontier, snap.parent_hash,
                                  nHeight};
        if (recorded.utxo_root) {
            // The record must not keep the tree in memory.
            recorded.utxo_root = lotus::v2::SmtUnloaded(*recorded.utxo_root);
        }
        g_v2_unflushed_states[blockHash] = {std::move(recorded), store};
    }
    CacheV2BlockStateLocked(lock, blockHash, std::move(snap));
}

// Keeps the state of a block derived from its parent's (`link`). Nothing
// is written: the state stays in memory until the store it belongs to is
// flushed. It belongs to its parent's store; the child of a block that
// belongs to none (the genesis block, or a state imported whole) starts in
// the first store.
void CommitBlockStateLocked(std::unique_lock<std::mutex> &lock, const BlockHash &blockHash,
                              uint64_t nHeight, V2BlockStateSnapshot &&snap,
                              const BlockHash &link) {
    TreeStore *store =
        g_v2_tree_stores.empty() ? nullptr : g_v2_tree_stores.front().get();
    // Without the parent's tree at hand the whole tree counts as new.
    std::shared_ptr<const SmtNode> parent_root;
    V2BlockStateSnapshot parent;
    const auto held = g_v2_state_snapshots.find(link);
    if (held != g_v2_state_snapshots.end()) {
        parent = held->second;
        parent_root = parent.utxo_root;
    } else if (LoadV2BlockStateFromDiskLocked(lock, link, parent)) {
        parent_root = parent.utxo_root;
    }
    if (parent.store) {
        store = parent.store;
    }
    HoldBlockStateLocked(lock, blockHash, nHeight, std::move(snap), store,
                         parent_root);
}

// The issuance step this node commits in a block's state root: the parent's
// reserve, tail, work average and cost average carried one block forward.
// Fees and the coinbase claim do not enter the state; block connection checks
// them against it (CheckV2BlockIssuance in validation.cpp).
static lotus::v2::MonetaryState AdvanceCommittedMonetaryState(
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::MonetaryInteger &work,
    const lotus::v2::MonetaryInteger &block_cost) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    if (profile.ref_shift != 0) {
        return lotus::v2::NextMonetaryState(profile, parent_mon_state, work,
                                            block_cost);
    }
    // The development profile's coinbase is still paid by the inherited
    // schedule, so this step is entered with no transactions and no claim. A
    // cost whose burn floor would exceed the tail is replaced by the minimum
    // average, as before.
    const lotus::v2::MonetaryInteger capped_cost =
        lotus::v2::RequiredBlockBurn(block_cost,
                                     parent_mon_state.ema_block_cost, profile) >
                parent_mon_state.tail_subsidy
            ? lotus::v2::MonetaryInteger(profile.ema_min)
            : block_cost;
    const lotus::v2::MonetaryTransition transition = lotus::v2::AdvanceMonetary(
        profile, parent_mon_state, work, {}, /*coinbase_native_outputs=*/0,
        /*coinbase_native_burn=*/0, /*coinbase_bytes=*/0,
        /*tx_frame_prefix_bytes=*/0, capped_cost, capped_cost);
    return transition.state;
}

lotus::v2::MonetaryState
AdvanceV2MonetaryStateForBlock(const lotus::v2::MonetaryState &parent_mon_state,
                               uint32_t nBits,
                               const lotus::v2::MonetaryInteger &block_cost) {
    lotus::v2::Hash pow_limit{};
    pow_limit.fill(0xff);
    lotus::v2::Hash target_hash{};
    lotus::v2::MonetaryInteger work = 2;
    if (lotus::v2::DecodeTarget(nBits, pow_limit, target_hash)) {
        lotus::v2::MonetaryInteger target_int = 0;
        for (size_t i = target_hash.size(); i > 0; --i) {
            target_int <<= 8;
            target_int += target_hash[i - 1];
        }
        work = (lotus::v2::MonetaryInteger(1) << 256) / (target_int + 1);
        if (work == 0) {
            work = 1;
        }
    }
    return AdvanceCommittedMonetaryState(parent_mon_state, work, block_cost);
}

bool MonetaryStatesEqual(const lotus::v2::MonetaryState &a,
                         const lotus::v2::MonetaryState &b) noexcept {
    return a.bootstrap_reserve == b.bootstrap_reserve &&
           a.tail_subsidy == b.tail_subsidy && a.prev_work == b.prev_work &&
           a.ema_block_cost == b.ema_block_cost &&
           a.ref_work_acc == b.ref_work_acc &&
           a.history_root == b.history_root;
}

/**
 * The frontier a block at nHeight commits to: its parent's frontier extended by
 * the parent's hash. A block's history root covers all of its ancestors, so
 * there is no other way to derive it. Returns nothing when the parent's frontier
 * is unavailable or doesn't cover exactly nHeight - 1 blocks, because any root
 * computed then would be wrong. A null parent hash has no ancestors to commit.
 */
std::optional<lotus::v2::HeaderHistoryFrontier> NextHistoryFrontierFromParent(
    const BlockHash &hashPrevBlock, uint64_t nHeight,
    const std::optional<lotus::v2::HeaderHistoryFrontier> &parent_frontier) {
    if (nHeight == 0 || hashPrevBlock.IsNull()) {
        return lotus::v2::HeaderHistoryFrontier{};
    }
    // Genesis is never connected, so it has no recorded state. Its frontier is
    // empty by definition.
    if (!parent_frontier && nHeight != 1) {
        return std::nullopt;
    }
    const lotus::v2::HeaderHistoryFrontier parent =
        parent_frontier.value_or(lotus::v2::HeaderHistoryFrontier{});
    if (parent.count != nHeight - 1) {
        return std::nullopt;
    }
    lotus::v2::Hash256 parent_hash_v2{};
    std::memcpy(parent_hash_v2.data(), hashPrevBlock.begin(), 32);
    return lotus::v2::AppendHeaderToFrontier(GetActiveV2ChainId(), parent,
                                             parent_hash_v2);
}

V2BlockStateSnapshot BuildNextV2BlockState(const CBlock &block,
                                           const BlockHash &hashPrevBlock,
                                           uint64_t nHeight,
                                           uint64_t nParentMtp) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), hashPrevBlock, {}, {}, 0};
    if (nHeight == 0) {
        return state;
    }

    // Commit every byte of both identities, in block order. The previous
    // two-word mixer ignored 24 bytes of each identity and was not binding.
    lotus::v2::CandidateStateHasher candidate_hasher(std::span<const uint8_t, 32>(hashPrevBlock.begin(), 32));
    for (const auto &ptx : block.vtx) {
        candidate_hasher.Add(std::span<const uint8_t, 32>(ptx->GetId().begin(), 32),
                             std::span<const uint8_t, 32>(ptx->GetHash().begin(), 32));
    }
    const auto transaction_commitment = candidate_hasher.Finalize();

    lotus::v2::Hash parent_utxo_digest{};
    lotus::v2::MonetaryState parent_mon_state{};
    lotus::v2::HeaderHistoryFrontier next_history_frontier{};
    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        std::optional<lotus::v2::HeaderHistoryFrontier> parent_history_frontier;
        if (!hashPrevBlock.IsNull()) {
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                state.utxo_root = it->second.utxo_root;
                state.mon_state = it->second.mon_state;
                state.circulating_supply = it->second.circulating_supply;
                parent_history_frontier = it->second.history_frontier;
            } else if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, state)) {
                parent_history_frontier = state.history_frontier;
                V2BlockStateSnapshot cached = state;
                CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(cached));
                state.parent_hash = hashPrevBlock;
                state.erased_outpoints.clear();
                state.inserted_coins.clear();
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, parent_history_frontier);
        if (!next_frontier) {
            state.parent_history_frontier_missing = true;
            return state;
        }
        next_history_frontier = *next_frontier;
        state.history_frontier = next_history_frontier;
        parent_utxo_digest = SmtRoot(state.utxo_root);
        parent_mon_state = state.mon_state;

        for (const auto &entry : g_v2_candidate_cache) {
            if (entry.valid && entry.hashPrevBlock == hashPrevBlock &&
                entry.nHeight == nHeight && entry.nParentMtp == nParentMtp &&
                entry.nBits == block.nBits &&
                entry.tx_count == block.vtx.size() &&
                entry.transaction_commitment == transaction_commitment &&
                entry.parent_utxo_digest == parent_utxo_digest &&
                MonetaryStatesEqual(entry.parent_mon_state, parent_mon_state) &&
                entry.next_history_frontier == next_history_frontier) {
                return entry.snapshot;
            }
        }
    }

    std::vector<uint64_t> tx_linear_costs;
    tx_linear_costs.reserve(block.vtx.size());
    std::unordered_set<lotus::v2::Outpoint, lotus::v2::OutpointHasher>
        block_spent;
    block_spent.reserve(block.vtx.size() * 2);
    std::vector<lotus::v2::Outpoint> ordered_spent;
    ordered_spent.reserve(block.vtx.size() * 2);
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Coin,
                       lotus::v2::OutpointHasher>
        block_created;
    block_created.reserve(block.vtx.size() * 2);
    std::vector<lotus::v2::Coin> ordered_created;
    ordered_created.reserve(block.vtx.size() * 2);

    // CTOR may place a child before its parent. Fee lookup must include all
    // block-created values, while the coalesced state update stays unchanged.
    for (const auto &transaction : block.vtx) {
        lotus::v2::Hash id{};
        std::copy_n(transaction->GetId().begin(), 32, id.begin());
        for (size_t index = 0; index < transaction->vout.size(); ++index) {
            if (transaction->vout[index].scriptPubKey.IsUnspendable()) continue;
            const auto output = transaction->vout[index].ToV2Output();
            if (!output.IsBurn()) {
                const lotus::v2::Outpoint outpoint{id, uint32_t(index)};
                block_created.emplace(outpoint, lotus::v2::Coin{outpoint, output});
            }
        }
    }
    // Prices each transaction against the coins it spends: one created
    // earlier in this block (in any order, as above) or one in the parent's
    // tree.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = block_created.find(op);
        if (created != block_created.end()) {
            return created->second.output;
        }
        if (auto found = lotus::v2::SmtFind(state.utxo_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };
    for (const auto &ptx : block.vtx) {
        const CTransaction &tx = *ptx;
        tx_linear_costs.push_back(LinearCostOrStandIn(tx, find_spent));
        uint64_t resolved_in_value = 0;
        bool all_inputs_resolved = !tx.IsCoinBase();
        if (!tx.IsCoinBase()) {
            for (const auto &txin : tx.vin) {
                if (txin.nFlags != 3) {
                    lotus::v2::Outpoint op{};
                    std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                                32);
                    op.index = txin.prevout.GetN();
                    if (all_inputs_resolved) {
                        auto it_bc = block_created.find(op);
                        if (it_bc != block_created.end()) {
                            if (!it_bc->second.output.HasToken()) {
                                resolved_in_value += it_bc->second.output.value;
                            }
                        } else if (auto found =
                                       lotus::v2::SmtFind(state.utxo_root, op)) {
                            if (!found->output.HasToken()) {
                                resolved_in_value += found->output.value;
                            }
                        } else {
                            all_inputs_resolved = false;
                        }
                    }
                    block_spent.insert(op);
                    ordered_spent.push_back(op);
                }
            }
        }
        size_t spendable_outputs = 0;
        uint64_t native_out_value = 0;
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.HasToken()) {
                native_out_value += v2out.value;
            }
            if (!v2out.IsBurn()) {
                ++spendable_outputs;
            }
        }
        const uint64_t tx_fee_atoms =
            (all_inputs_resolved && resolved_in_value >= native_out_value)
                ? (resolved_in_value - native_out_value)
                : 0;
        const uint64_t fee_per_output =
            tx.IsCoinBase() ? 0
                            : lotus::v2::ComputeTxFeePerSpendableOutput(
                                  tx_fee_atoms, spendable_outputs);
        const uint64_t exp_height = lotus::v2::ComputeUtxoExpirationHeight(
            nHeight, tx.IsCoinBase(), fee_per_output);

        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                lotus::v2::Coin coin{
                    {txid, static_cast<uint32_t>(j)},
                    v2out,
                    nHeight,
                    nParentMtp,
                    tx.IsCoinBase(),
                    fee_per_output,
                    exp_height};
                block_created[coin.outpoint] = coin;
                ordered_created.push_back(std::move(coin));
            }
        }
    }

    // Apply base-chain erasures first, then surviving block creations so that
    // intra-block CTOR parent-child spends (even when child TxId < parent TxId)
    // elide cleanly and produce identical UTXO roots to topological execution.
    for (const auto &op : ordered_spent) {
        if (block_created.find(op) == block_created.end()) {
            state.erased_outpoints.push_back(op);
        }
    }
    for (auto &coin : ordered_created) {
        if (block_spent.find(coin.outpoint) == block_spent.end()) {
            state.inserted_coins.push_back(std::move(coin));
        }
    }
    if (state.erased_outpoints.size() + state.inserted_coins.size() >= 32) {
        lotus::v2::SmtBatchUpdateParallel(state.utxo_root,
                                          state.erased_outpoints,
                                          state.inserted_coins);
    } else {
        for (const auto &op : state.erased_outpoints) {
            SmtErase(state.utxo_root, op);
        }
        for (const auto &coin : state.inserted_coins) {
            SmtInsert(state.utxo_root, coin);
        }
    }

    // C17a deterministic block-level expiry sweep (capped at MAX_EXPIRY_SWEEPS_PER_BLOCK).
    if (state.utxo_root &&
        state.utxo_root->min_expiration_height <= nHeight) {
        const auto expired_coins =
            lotus::v2::SmtCollectExpired(state.utxo_root, nHeight);
        for (const auto &exp_coin : expired_coins) {
            SmtErase(state.utxo_root, exp_coin.outpoint);
            state.erased_outpoints.push_back(exp_coin.outpoint);
        }
    }

    // A launch profile charges nothing for the header or block framing: the
    // block's cost is the sum of its transactions' costs. The development
    // profile keeps its stand-in envelope.
    const lotus::v2::MonetaryInteger block_cost = lotus::v2::BlockEffectiveCost(
        EnvelopeCost(block.vtx.size()), tx_linear_costs,
        lotus::v2::GetDefaultV2MonetaryProfile());
    state.mon_state = AdvanceV2MonetaryStateForBlock(state.mon_state,
                                                     block.nBits, block_cost);
    state.history_frontier = next_history_frontier;
    state.mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), state.history_frontier);
    state.circulating_supply =
        lotus::v2::SmtTotal(state.utxo_root);

    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto &slot =
            g_v2_candidate_cache[g_v2_candidate_cache_pos++ %
                                 g_v2_candidate_cache.size()];
        slot.valid = true;
        slot.hashPrevBlock = hashPrevBlock;
        slot.parent_utxo_digest = parent_utxo_digest;
        slot.parent_mon_state = parent_mon_state;
        slot.next_history_frontier = next_history_frontier;
        slot.nHeight = nHeight;
        slot.nParentMtp = nParentMtp;
        slot.nBits = block.nBits;
        slot.tx_count = block.vtx.size();
        slot.transaction_commitment = transaction_commitment;
        slot.snapshot = state;
    }

    return state;
}

void ExtractOverlayTxData(
    const CTransaction &tx,
    uint64_t nHeight,
    uint64_t nParentMtp,
    int64_t fee_sats,
    lotus::v2::Hash &tx_id,
    lotus::v2::Hash &tx_hash,
    uint64_t &linear_cost,
    std::vector<lotus::v2::Outpoint> &spent_outpoints,
    std::vector<lotus::v2::Coin> &created_coins,
    const V2OutputFinder &find_spent) {
    std::memcpy(tx_id.data(), tx.GetId().begin(), 32);
    std::memcpy(tx_hash.data(), tx.GetHash().begin(), 32);
    linear_cost = LinearCostOrStandIn(tx, find_spent);

    spent_outpoints.clear();
    if (!tx.IsCoinBase()) {
        spent_outpoints.reserve(tx.vin.size());
        for (const auto &txin : tx.vin) {
            if (txin.nFlags != 3) {
                lotus::v2::Outpoint op{};
                std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                            32);
                op.index = txin.prevout.GetN();
                spent_outpoints.push_back(op);
            }
        }
    }

    created_coins.clear();
    created_coins.reserve(tx.vout.size());
    size_t spendable_outputs = 0;
    for (const auto &output : tx.vout) {
        if (!output.scriptPubKey.IsUnspendable() &&
            !output.ToV2Output().IsBurn()) ++spendable_outputs;
    }
    const uint64_t fee_share = tx.IsCoinBase() ? 0 :
        lotus::v2::ComputeTxFeePerSpendableOutput(
            fee_sats > 0 ? static_cast<uint64_t>(fee_sats) : 0,
            spendable_outputs);
    const uint64_t exp_height = lotus::v2::ComputeUtxoExpirationHeight(
        nHeight, tx.IsCoinBase(), fee_share);
    for (size_t j = 0; j < tx.vout.size(); ++j) {
        if (tx.vout[j].scriptPubKey.IsUnspendable()) {
            continue;
        }
        const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
        if (!v2out.IsBurn()) {
            lotus::v2::Coin coin{
                {tx_id, static_cast<uint32_t>(j)},
                v2out,
                nHeight,
                nParentMtp,
                tx.IsCoinBase(),
                fee_share,
                exp_height};
            created_coins.push_back(std::move(coin));
        }
    }
}

void CollectSmtCoins(const std::shared_ptr<const SmtNode> &node,
                     std::vector<lotus::v2::Coin> &out) {
    if (!node) {
        return;
    }
    std::shared_ptr<const SmtNode> hold;
    const SmtNode *loaded = lotus::v2::SmtLoad(node, hold);
    if (loaded->IsLeaf()) {
        out.push_back(*loaded->coin);
        return;
    }
    CollectSmtCoins(loaded->child[0], out);
    CollectSmtCoins(loaded->child[1], out);
}
} // namespace

lotus::v2::MonetaryInteger V2WorkFromBits(uint32_t nBits) {
    lotus::v2::Hash pow_limit{};
    pow_limit.fill(0xff);
    lotus::v2::Hash target_hash{};
    lotus::v2::MonetaryInteger work = 2;
    if (lotus::v2::DecodeTarget(nBits, pow_limit, target_hash)) {
        lotus::v2::MonetaryInteger target_int = 0;
        for (size_t i = target_hash.size(); i > 0; --i) {
            target_int <<= 8;
            target_int += target_hash[i - 1];
        }
        work = (lotus::v2::MonetaryInteger(1) << 256) / (target_int + 1);
        if (work == 0) {
            work = 1;
        }
    }
    return work;
}

bool V2IssuanceGovernsCoinbase() {
    return lotus::v2::GetDefaultV2MonetaryProfile().ref_shift != 0;
}

uint64_t V2StandInLinearCost(const CTransaction &tx) {
    return ::GetSerializeSize(tx) +
           uint64_t(tx.vin.size() * 64 + tx.vout.size() * 64);
}

namespace {
std::atomic<V2TransactionCostFn> g_v2_tx_cost_fn{nullptr};
// Prices by transaction hash. The hash fixes the transaction, its witnesses
// and, through its outpoints, every output it spends, so a price never
// changes. Bounded: dropped whole when full, then refilled on demand.
std::mutex g_v2_tx_cost_cache_mutex;
std::map<uint256, uint64_t> g_v2_tx_cost_cache;
constexpr size_t V2_TX_COST_CACHE_ENTRIES = size_t{1} << 19;
} // namespace

void SetV2TransactionCostFunction(V2TransactionCostFn fn) {
    g_v2_tx_cost_fn.store(fn);
}

std::optional<uint64_t>
V2TransactionLinearCost(const CTransaction &tx,
                        const lotus::v2::ResolvedCoins &spent) {
    if (!V2IssuanceGovernsCoinbase()) {
        return V2StandInLinearCost(tx);
    }
    const uint256 key = tx.GetHash();
    {
        std::lock_guard<std::mutex> lock(g_v2_tx_cost_cache_mutex);
        const auto it = g_v2_tx_cost_cache.find(key);
        if (it != g_v2_tx_cost_cache.end()) {
            return it->second;
        }
    }
    const V2TransactionCostFn fn = g_v2_tx_cost_fn.load();
    if (fn == nullptr) {
        throw std::logic_error(
            "the launch cost schedule is not linked into this program");
    }
    const std::optional<uint64_t> cost = fn(tx, spent);
    if (cost) {
        std::lock_guard<std::mutex> lock(g_v2_tx_cost_cache_mutex);
        if (g_v2_tx_cost_cache.size() >= V2_TX_COST_CACHE_ENTRIES) {
            g_v2_tx_cost_cache.clear();
        }
        g_v2_tx_cost_cache.emplace(key, *cost);
    }
    return cost;
}

lotus::v2::ResolvedCoins V2ResolveSpentOutputs(const CTransaction &tx,
                                               const V2OutputFinder &find) {
    lotus::v2::ResolvedCoins spent(tx.vin.size());
    if (tx.IsCoinBase()) {
        return spent;
    }
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn &txin = tx.vin[i];
        if (!txin.IsLegacy() && txin.nFlags != 1) {
            continue;
        }
        lotus::v2::Outpoint op{};
        std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
        op.index = txin.prevout.GetN();
        spent[i] = find(op);
    }
    return spent;
}

namespace {
// A transaction's cost where the caller builds state from a block or a
// template. One that cannot be priced is invalid and is rejected where the
// block or the transaction is validated; the stand-in only keeps the
// arithmetic here defined for it.
uint64_t LinearCostOrStandIn(const CTransaction &tx,
                             const V2OutputFinder &find) {
    if (!V2IssuanceGovernsCoinbase()) {
        return V2StandInLinearCost(tx);
    }
    return V2TransactionLinearCost(tx, V2ResolveSpentOutputs(tx, find))
        .value_or(V2StandInLinearCost(tx));
}
// Header and framing cost of a block of `count` transactions: nothing on a
// launch profile, the stand-in on the development profile.
lotus::v2::MonetaryInteger EnvelopeCost(uint64_t count) {
    return V2IssuanceGovernsCoinbase()
               ? lotus::v2::MonetaryInteger(0)
               : lotus::v2::MonetaryInteger(138 + count * 64);
}
} // namespace

V2BlockCost ComputeV2BlockCost(const CBlock &block,
                               const std::vector<uint64_t> &linear) {
    if (linear.size() != block.vtx.size()) {
        throw std::invalid_argument("one linear cost per transaction");
    }
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    V2BlockCost cost;
    // `own` is the coinbase's cost, which counts in the block's cost but is
    // not billed linearly.
    cost.block = lotus::v2::BlockEffectiveCost(EnvelopeCost(block.vtx.size()),
                                               linear, profile);
    if (!block.vtx.empty()) {
        cost.own = lotus::v2::BlockEffectiveCost(EnvelopeCost(1), {linear[0]},
                                                 profile);
        cost.coinbase_bytes = ::GetSerializeSize(*block.vtx[0]);
    }
    return cost;
}


const lotus::v2::MonetaryProfile &NodeV2MonetaryProfile() {
    return lotus::v2::GetDefaultV2MonetaryProfile();
}

ScopedV2ChainId::ScopedV2ChainId(const lotus::v2::ChainId &chain_id) noexcept
    : m_chain_id(chain_id), m_previous(g_scoped_v2_chain_id) {
    g_scoped_v2_chain_id = &m_chain_id;
}

ScopedV2ChainId::~ScopedV2ChainId() noexcept {
    assert(g_scoped_v2_chain_id == &m_chain_id);
    g_scoped_v2_chain_id = m_previous;
}

const lotus::v2::ChainId &GetActiveV2ChainId() {
    return g_scoped_v2_chain_id ? *g_scoped_v2_chain_id : g_active_v2_chain_id;
}

void SetActiveV2ChainId(const lotus::v2::ChainId &chain_id) {
    g_active_v2_chain_id = chain_id;
}

namespace {
TreeStore *FindTreeStoreLocked(const std::string &dir) {
    for (const auto &tree_store : g_v2_tree_stores) {
        if (tree_store->dir == dir) {
            return tree_store.get();
        }
    }
    return nullptr;
}

TreeStore &OpenTreeStoreLocked(const std::string &dir) {
    if (TreeStore *tree_store = FindTreeStoreLocked(dir)) {
        return *tree_store;
    }
    throw V2StateCacheError("utxo tree store in " + dir + " is not open");
}

// Forgets the states that belong to `store`, all but that of `keep`.
void ForgetStatesOfStoreLocked(const TreeStore *store, const BlockHash &keep) {
    std::vector<BlockHash> dropped;
    for (const auto &[hash, snapshot] : g_v2_state_snapshots) {
        if (snapshot.store == store && hash != keep) {
            dropped.push_back(hash);
        }
    }
    for (const BlockHash &hash : dropped) {
        ForgetBlockStateLocked(hash);
    }
    // A candidate may be built on a state that was just forgotten.
    ClearCandidateStatesLocked();
}
} // namespace

void OpenBlockStateStore(const std::string &dir) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (!FindTreeStoreLocked(dir)) {
        g_v2_tree_stores.push_back(
            std::make_unique<TreeStore>(dir, GetActiveV2ChainId()));
    }
}

void CloseBlockStateStore(const std::string &dir) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const TreeStore *closing = FindTreeStoreLocked(dir);
    if (!closing) {
        return;
    }
    ForgetStatesOfStoreLocked(closing, BlockHash());
    std::erase_if(g_v2_tree_stores,
                  [&](const auto &held) { return held.get() == closing; });
    std::erase_if(g_v2_unflushed_states, [&](const auto &unflushed) {
        return unflushed.second.store == closing || g_v2_tree_stores.empty();
    });
}

BlockStateStoreInfo GetBlockStateStoreInfo(const std::string &dir) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    BlockStateStoreInfo info;
    if (const TreeStore *tree_store = FindTreeStoreLocked(dir)) {
        info.open = true;
        info.states = tree_store->store.StateCount();
        info.nodes = tree_store->store.NodeCount();
        info.unflushed_bytes = tree_store->unflushed_bytes;
        if (const auto &flushed = tree_store->store.Flushed()) {
            info.flushed_block = flushed->first;
            info.flushed_height = flushed->second.height;
        }
    }
    return info;
}

BlockStateFlushResult FlushBlockStates(const std::string &dir,
                                       const BlockHash &blockHash,
                                       uint64_t nHeight,
                                       uint64_t prune_below_height) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    TreeStore &tree_store = OpenTreeStoreLocked(dir);
    V2BlockStateSnapshot snap;
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        snap = held->second;
    } else if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, snap)) {
        throw V2StateCacheError("utxo tree store: the state of block " +
                                blockHash.GetHex() +
                                " is not in memory, so its tree cannot be "
                                "flushed");
    }
    // Records are taken off the list only once they are stored.
    std::vector<std::pair<BlockHash, StoredBlockState>> recorded;
    for (const auto &[hash, unflushed] : g_v2_unflushed_states) {
        if (unflushed.store == &tree_store || unflushed.store == nullptr) {
            recorded.emplace_back(hash, unflushed.state);
        }
    }
    const BlockStateFlushResult result = tree_store.store.Flush(
        blockHash,
        StoredBlockState{snap.utxo_root, snap.mon_state, snap.history_frontier,
                         snap.parent_hash, nHeight},
        recorded, prune_below_height);
    TakeUnflushedStatesLocked(&tree_store);
    tree_store.unflushed_bytes = 0;
    // Of the states that belong to this store only the flushed block's can
    // still be read from it: the others may name nodes the flush deleted.
    // The flushed block's tree is now read from the store, and the nodes
    // that were held for it in memory are let go.
    ForgetStatesOfStoreLocked(&tree_store, blockHash);
    if (!(g_v2_genesis_state && g_v2_genesis_state->first == blockHash)) {
        CacheV2BlockStateLocked(
            lock, blockHash,
            SnapshotOfStoredState(tree_store.store.Flushed()->second,
                                  &tree_store));
    }
    return result;
}

void StoreBlockStateRecords(const std::string &dir) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    TreeStore &tree_store = OpenTreeStoreLocked(dir);
    const auto &flushed = tree_store.store.Flushed();
    if (!flushed) {
        throw V2StateCacheError("utxo tree store in " + dir +
                                " holds no tree yet, so it takes no records");
    }
    std::vector<std::pair<BlockHash, StoredBlockState>> recorded;
    for (const auto &[hash, unflushed] : g_v2_unflushed_states) {
        if (unflushed.store == &tree_store || unflushed.store == nullptr) {
            recorded.emplace_back(hash, unflushed.state);
        }
    }
    // The stored tree stays as it is: the same block, nothing to write
    // but the records.
    const BlockHash block = flushed->first;
    const StoredBlockState state = flushed->second;
    tree_store.store.Flush(block, state, recorded, 0);
    TakeUnflushedStatesLocked(&tree_store);
}

bool GetRecordedBlockState(const BlockHash &blockHash,
                           lotus::v2::MonetaryState &mon_state_out,
                           lotus::v2::HeaderHistoryFrontier &frontier_out) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        mon_state_out = held->second.mon_state;
        frontier_out = held->second.history_frontier;
        return true;
    }
    if (const auto recorded = FindRecordedBlockStateLocked(lock, blockHash)) {
        mon_state_out = recorded->mon_state;
        frontier_out = recorded->history_frontier;
        return true;
    }
    return false;
}

bool RecordParentBlockState(
    const BlockHash &childHash, const BlockHash &parentHash,
    uint64_t parent_height, std::span<const lotus::v2::Outpoint> created,
    std::span<const lotus::v2::Coin> restored,
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::HeaderHistoryFrontier &parent_frontier,
    const lotus::v2::Hash *committed_state_root) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    V2BlockStateSnapshot child;
    const auto held = g_v2_state_snapshots.find(childHash);
    if (held != g_v2_state_snapshots.end()) {
        child = held->second;
    } else if (!LoadV2BlockStateFromDiskLocked(lock, childHash, child)) {
        throw V2StateCacheError("utxo tree store: the state of block " +
                                childHash.GetHex() +
                                " is not in memory, so its parent's cannot "
                                "be derived from it");
    }
    V2BlockStateSnapshot parent{};
    parent.utxo_root = child.utxo_root;
    if (lotus::v2::SmtBatchUpdateParallel(parent.utxo_root, created,
                                          restored) != 0) {
        // A coin to restore was still in the child's tree.
        return false;
    }
    parent.mon_state = parent_mon_state;
    parent.history_frontier = parent_frontier;
    if (committed_state_root &&
        lotus::v2::StateRoot(GetActiveV2ChainId(), parent_height,
                             lotus::v2::SmtRoot(parent.utxo_root),
                             parent.mon_state) != *committed_state_root) {
        return false;
    }
    parent.circulating_supply = lotus::v2::SmtTotal(parent.utxo_root);
    HoldBlockStateLocked(lock, parentHash, parent_height, std::move(parent),
                         child.store, child.utxo_root);
    return true;
}

void DetachBlockState(const BlockHash &blockHash) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    V2BlockStateSnapshot snap;
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        snap = held->second;
    } else if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, snap)) {
        throw V2StateCacheError("utxo tree store: the state of block " +
                                blockHash.GetHex() + " is not in memory");
    }
    if (!snap.store) {
        return;
    }
    snap.utxo_root = lotus::v2::SmtResident(snap.utxo_root);
    snap.store = nullptr;
    CacheV2BlockStateLocked(lock, blockHash, std::move(snap));
}

bool GetV2BlockStateSnapshot(
    const BlockHash &blockHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out) {
    if (blockHash.IsNull()) {
        utxo_root_out.reset();
        mon_state_out = InitialV2MonetaryState();
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        utxo_root_out = it->second.utxo_root;
        mon_state_out = it->second.mon_state;
        TouchV2StateLruLocked(lock, blockHash);
        return true;
    }
    V2BlockStateSnapshot loaded{{}, InitialV2MonetaryState(), BlockHash(), {}, {}};
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
        utxo_root_out = loaded.utxo_root;
        mon_state_out = loaded.mon_state;
        CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
        return true;
    }
    utxo_root_out.reset();
    mon_state_out = InitialV2MonetaryState();
    return false;
}

uint256 ComputeV2BlockStateRoot(const CBlock &block,
                                const BlockHash &hashPrevBlock,
                                uint64_t nHeight,
                                uint64_t nParentMtp,
                                bool record) {
    V2BlockStateSnapshot next_state =
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp);
    if (next_state.parent_history_frontier_missing) {
        return uint256{};
    }
    const lotus::v2::Hash utxo_root = SmtRoot(next_state.utxo_root);
    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, utxo_root, next_state.mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    // Return the computed root to the validation caller even on mismatch: peer
    // input must be rejected through BlockValidationState, not an exception.
    // Only a header that actually commits this state may publish a snapshot.
    if (record && block.hashStateRoot == out) {
        CBlockHeader hdr = block.GetBlockHeader();
        const BlockHash blockHash = hdr.GetHash();
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        const auto supply = next_state.circulating_supply;
        CommitBlockStateLocked(lock, blockHash, nHeight, std::move(next_state),
                                 hashPrevBlock);
        g_latest_v2_circulating_supply = supply;
    }
    return out;
}

void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp) {
    RecordV2BlockState(block, blockHash, hashPrevBlock, nHeight, nParentMtp, false);
}

void RecordV2BlockState(const CBlock &block,
                        const BlockHash &blockHash,
                        const BlockHash &hashPrevBlock,
                        uint64_t nHeight,
                        uint64_t nParentMtp,
                        bool allow_uncommitted_state_root) {
    V2BlockStateSnapshot next_state =
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp);
    if (next_state.parent_history_frontier_missing) {
        throw V2StateCacheError("Parent header history frontier is unavailable");
    }
    const auto state_root = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, SmtRoot(next_state.utxo_root), next_state.mon_state);
    if (std::memcmp(state_root.data(), block.hashStateRoot.begin(), 32) != 0 &&
        !(allow_uncommitted_state_root && block.hashStateRoot.IsNull())) {
        throw std::invalid_argument("V2 block header state root mismatch");
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = next_state.circulating_supply;
    if (nHeight == 0) {
        g_v2_genesis_state.emplace(blockHash, next_state);
        CacheV2BlockStateLocked(lock, blockHash, std::move(next_state));
    } else {
        CommitBlockStateLocked(lock, blockHash, nHeight, std::move(next_state),
                                 hashPrevBlock);
    }
    g_latest_v2_circulating_supply = supply;
}

V2Supply GetV2BlockCirculatingSupply(const BlockHash &blockHash) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (blockHash.IsNull()) {
        return g_latest_v2_circulating_supply;
    }
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        return it->second.circulating_supply;
    }
    V2BlockStateSnapshot snap;
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, snap)) {
        const V2Supply supply = snap.circulating_supply;
        CacheV2BlockStateLocked(lock, blockHash, std::move(snap));
        g_latest_v2_circulating_supply = supply;
        return supply;
    }
    return g_latest_v2_circulating_supply;
}

void ForgetBlockStatesForTest() {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    g_v2_state_snapshots.clear();
    g_v2_state_lru.clear();
    g_v2_state_lru_pos.clear();
    g_v2_states_without_store = 0;
    g_v2_unflushed_states.clear();
    ClearCandidateStatesLocked();
    for (const auto &tree_store : g_v2_tree_stores) {
        tree_store->unflushed_bytes = 0;
    }
}

void SetV2BlockCirculatingSupplyForTest(const BlockHash &blockHash,
                                        V2Supply circulating_supply) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    if (!blockHash.IsNull()) {
        V2BlockStateSnapshot snap;
        const auto it = g_v2_state_snapshots.find(blockHash);
        if (it != g_v2_state_snapshots.end()) snap = it->second;
        if (snap.mon_state.tail_subsidy == 0) snap.mon_state = InitialV2MonetaryState();
        snap.circulating_supply = circulating_supply;
        CacheV2BlockStateLocked(lock, blockHash, std::move(snap));
    }
    g_latest_v2_circulating_supply = circulating_supply;
}

uint256 ComputeV2TxRootFromSubtreeA(const CTransaction &coinbase_tx,
                                    const lotus::v2::Hash &subtree_a_root) {
    std::array<uint8_t, 65> cb_buf{};
    cb_buf[0] = 0x00;
    std::memcpy(cb_buf.data() + 1, coinbase_tx.GetId().begin(), 32);
    std::memcpy(cb_buf.data() + 33, coinbase_tx.GetHash().begin(), 32);
    const lotus::v2::Hash cb_leaf =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::TxRoot, cb_buf);

    std::array<uint8_t, 65> top{};
    top[0] = 0x03;
    std::memcpy(top.data() + 1, cb_leaf.data(), 32);
    std::memcpy(top.data() + 33, subtree_a_root.data(), 32);
    const lotus::v2::Hash tx_root =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::TxRoot, top);

    uint256 out;
    std::memcpy(out.begin(), tx_root.data(), 32);
    return out;
}

uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits, uint64_t nHeight, uint64_t nParentMtp,
    bool record, const BlockHash *pBlockHash) {
    return ComputeV2StateRootFromOverlay(coinbase_tx, overlay, nBits, nHeight,
                                       nParentMtp, record, pBlockHash, nullptr);
}

uint256 ComputeV2StateRootFromOverlay(
    const CTransaction &coinbase_tx,
    const lotus::v2::MempoolOverlayLayer &overlay,
    uint32_t nBits,
    uint64_t nHeight,
    uint64_t nParentMtp,
    bool record,
    const BlockHash *pBlockHash,
    const uint256 *declared_state_root) {
    if (nHeight == 0) {
        const lotus::v2::Hash utxo_root = lotus::v2::EmptyUtxoRoot();
        const lotus::v2::MonetaryState mon_state = InitialV2MonetaryState();
        const lotus::v2::Hash sroot = lotus::v2::StateRoot(
            GetActiveV2ChainId(), 0, utxo_root, mon_state);
        uint256 out;
        std::memcpy(out.begin(), sroot.data(), 32);
        return out;
    }

    lotus::v2::Hash cb_txid{};
    std::memcpy(cb_txid.data(), coinbase_tx.GetId().begin(), 32);
    std::shared_ptr<const SmtNode> final_utxo_root = overlay.GetUtxoRoot();
    std::vector<lotus::v2::Coin> cb_coins;
    for (size_t j = 0; j < coinbase_tx.vout.size(); ++j) {
        if (coinbase_tx.vout[j].scriptPubKey.IsUnspendable()) {
            continue;
        }
        const lotus::v2::Output v2out = coinbase_tx.vout[j].ToV2Output();
        if (!v2out.IsBurn()) {
            lotus::v2::Coin coin{
                {cb_txid, static_cast<uint32_t>(j)},
                v2out,
                nHeight,
                nParentMtp,
                true};
            SmtInsert(final_utxo_root, coin);
            if (record) {
                cb_coins.push_back(std::move(coin));
            }
        }
    }
    const lotus::v2::Hash utxo_digest = SmtRoot(final_utxo_root);

    const uint64_t cb_linear_cost = LinearCostOrStandIn(coinbase_tx, {});
    const uint64_t cb_eff_cost = lotus::v2::TransactionEffectiveCost(
        cb_linear_cost, lotus::v2::GetDefaultV2MonetaryProfile());
    const lotus::v2::MonetaryInteger envelope_cost =
        EnvelopeCost(1 + overlay.GetTxCount());
    const lotus::v2::MonetaryInteger block_cost =
        envelope_cost + lotus::v2::MonetaryInteger(cb_eff_cost) +
        lotus::v2::MonetaryInteger(overlay.GetSumNonCbEffectiveCost());

    uint256 parent_raw;
    std::memcpy(parent_raw.begin(), overlay.GetParentBlockId().data(), 32);
    const BlockHash parent_block_hash{parent_raw};
    const auto next_history_frontier =
        GetV2NextBlockHistoryFrontier(parent_block_hash, nHeight);
    if (!next_history_frontier) {
        return uint256{};
    }

    lotus::v2::MonetaryState next_mon_state =
        AdvanceV2MonetaryStateForBlock(overlay.GetBaseMonetaryState(), nBits,
                                       block_cost);
    next_mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), *next_history_frontier);

    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), nHeight, utxo_digest, next_mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);

    if (record && pBlockHash != nullptr && declared_state_root != nullptr &&
        *declared_state_root == out) {
        V2BlockStateSnapshot next_state;
        next_state.utxo_root = std::move(final_utxo_root);
        next_state.mon_state = next_mon_state;
        next_state.history_frontier = *next_history_frontier;
        next_state.parent_hash = parent_block_hash;
        next_state.erased_outpoints = overlay.GetNetErasedOutpoints();
        next_state.inserted_coins = overlay.GetNetInsertedCoins();
        for (auto &c : cb_coins) {
            next_state.inserted_coins.push_back(std::move(c));
        }
        next_state.circulating_supply =
            lotus::v2::SmtTotal(next_state.utxo_root);
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        const auto supply = next_state.circulating_supply;
        CommitBlockStateLocked(lock, *pBlockHash, nHeight, std::move(next_state),
                                 parent_block_hash);
        g_latest_v2_circulating_supply = supply;
    }

    return out;
}

namespace {
//! Retained-body charge for pinned reconciliation views; matches the former
//! full-mempool snapshot capture charge max(serialized, recursive usage).
uint32_t OverlayPayloadBytes(const CTransactionRef &ptx) {
    const size_t bytes = std::max<size_t>(GetSerializeSize(*ptx),
                                          RecursiveDynamicUsage(ptx));
    return static_cast<uint32_t>(
        std::min<size_t>(bytes, std::numeric_limits<uint32_t>::max()));
}
} // namespace

bool AddTransactionToOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                             const CTransactionRef &ptx,
                             int64_t fee_sats,
                             int64_t sigchecks) {
    if (!ptx || ptx->IsCoinBase()) {
        return false;
    }
    lotus::v2::Hash tx_id{};
    lotus::v2::Hash tx_hash{};
    uint64_t linear_cost = 0;
    std::vector<lotus::v2::Outpoint> spent;
    std::vector<lotus::v2::Coin> created;
    // The coins this transaction spends are in the overlay it joins.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        if (auto found = lotus::v2::SmtFind(overlay.GetUtxoRoot(), op)) {
            return found->output;
        }
        return std::nullopt;
    };
    ExtractOverlayTxData(*ptx, overlay.GetHeight(), overlay.GetParentMtp(),
                         fee_sats, tx_id, tx_hash, linear_cost, spent, created,
                         find_spent);
    return overlay.AddTransaction(tx_id, tx_hash, linear_cost, spent, created,
                                  fee_sats, sigchecks, ptx,
                                  OverlayPayloadBytes(ptx));
}

bool AddTransactionToOverlay(lotus::v2::MerklixOverlayManager &manager,
                             const CTransactionRef &ptx,
                             int64_t fee_sats,
                             int64_t sigchecks) {
    return AddTransactionToOverlay(manager.GetSpeculativeOverlay(), ptx,
                                   fee_sats, sigchecks);
}

size_t AddTransactionsToOverlayBatch(
    lotus::v2::MempoolOverlayLayer &overlay,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs) {
    if (txs.empty()) {
        return 0;
    }
    if (txs.size() == 1) {
        const auto &[ptx, fee_sats, sigchecks] = txs[0];
        return AddTransactionToOverlay(overlay, ptx, fee_sats, sigchecks) ? 1 : 0;
    }

    const uint64_t nHeight = overlay.GetHeight();
    const uint64_t nParentMtp = overlay.GetParentMtp();
    std::vector<lotus::v2::OverlayTxEntry> entries(txs.size());

    // A transaction is priced against the coins it spends. Its price is
    // normally remembered from when it was admitted; otherwise its coins are
    // in the overlay or are outputs of another transaction of this batch.
    // Both lookups only read, so the workers below share them.
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        batch_created;
    std::shared_ptr<const SmtNode> overlay_root;
    if (V2IssuanceGovernsCoinbase()) {
        overlay_root = overlay.GetUtxoRoot();
        for (const auto &[ptx, fee_sats, sigchecks] : txs) {
            if (!ptx || ptx->IsCoinBase()) {
                continue;
            }
            lotus::v2::Hash id{};
            std::memcpy(id.data(), ptx->GetId().begin(), 32);
            for (size_t j = 0; j < ptx->vout.size(); ++j) {
                if (ptx->vout[j].scriptPubKey.IsUnspendable()) {
                    continue;
                }
                batch_created.emplace(
                    lotus::v2::Outpoint{id, uint32_t(j)},
                    ptx->vout[j].ToV2Output());
            }
        }
    }
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = batch_created.find(op);
        if (created != batch_created.end()) {
            return created->second;
        }
        if (auto found = lotus::v2::SmtFind(overlay_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };

    auto extract_range = [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            const auto &[ptx, fee_sats, sigchecks] = txs[i];
            if (!ptx || ptx->IsCoinBase()) {
                continue;
            }
            auto &e = entries[i];
            ExtractOverlayTxData(*ptx, nHeight, nParentMtp, fee_sats, e.tx_id, e.tx_hash,
                                 e.linear_cost, e.spent_outpoints,
                                 e.created_coins, find_spent);
            e.fee_sats = fee_sats;
            e.sigchecks = sigchecks;
            e.tx_ref = ptx;
            e.payload_bytes = OverlayPayloadBytes(ptx);
        }
    };

    if (txs.size() >= 64) {
        const unsigned hw = std::thread::hardware_concurrency();
        const size_t num_workers = std::min<size_t>(
            std::max<unsigned>(1, hw == 0 ? 4 : hw),
            (txs.size() + 31) / 32);
        if (num_workers <= 1) {
            extract_range(0, txs.size());
        } else {
            const size_t chunk = (txs.size() + num_workers - 1) / num_workers;
            std::vector<std::thread> workers;
            workers.reserve(num_workers - 1);
            for (size_t w = 1; w < num_workers; ++w) {
                const size_t begin = w * chunk;
                if (begin >= txs.size()) {
                    break;
                }
                const size_t end = std::min(txs.size(), begin + chunk);
                workers.emplace_back(extract_range, begin, end);
            }
            extract_range(0, std::min(txs.size(), chunk));
            for (auto &t : workers) {
                t.join();
            }
        }
    } else {
        extract_range(0, txs.size());
    }

    size_t write_idx = 0;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].tx_ref) {
            if (write_idx != i) {
                entries[write_idx] = std::move(entries[i]);
            }
            ++write_idx;
        }
    }
    entries.resize(write_idx);

    return overlay.AddTransactionBatch(entries);
}

size_t AddTransactionsToOverlayBatch(
    lotus::v2::MerklixOverlayManager &manager,
    std::span<const std::tuple<CTransactionRef, int64_t, int64_t>> txs) {
    return AddTransactionsToOverlayBatch(manager.GetSpeculativeOverlay(), txs);
}

bool RemoveTransactionFromOverlay(lotus::v2::MempoolOverlayLayer &overlay,
                                  const CTransaction &tx) {
    lotus::v2::Hash tx_id{};
    std::memcpy(tx_id.data(), tx.GetId().begin(), 32);
    return overlay.RemoveTransaction(tx_id);
}

bool RemoveTransactionFromOverlay(lotus::v2::MerklixOverlayManager &manager,
                                  const CTransaction &tx) {
    return RemoveTransactionFromOverlay(manager.GetSpeculativeOverlay(), tx);
}

std::optional<lotus::v2::HeaderHistoryFrontier> GetV2NextBlockHistoryFrontier(
    const BlockHash &hashPrevBlock,
    uint64_t nHeight) {
    std::optional<lotus::v2::HeaderHistoryFrontier> parent_frontier;
    if (nHeight != 0 && !hashPrevBlock.IsNull()) {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto it = g_v2_state_snapshots.find(hashPrevBlock);
        if (it != g_v2_state_snapshots.end()) {
            parent_frontier = it->second.history_frontier;
        } else {
            V2BlockStateSnapshot disk_state{};
            if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                parent_frontier = disk_state.history_frontier;
                CacheV2BlockStateLocked(lock, hashPrevBlock,
                                        std::move(disk_state));
            }
        }
    }
    return NextHistoryFrontierFromParent(hashPrevBlock, nHeight, parent_frontier);
}

V2TemplateBaseState BuildV2TemplateBaseState(
    std::span<const CTransactionRef> non_coinbase_txs,
    const BlockHash &hashPrevBlock,
    uint64_t nHeight,
    uint64_t nParentMtp) {
    V2TemplateBaseState base{};
    base.mon_state = InitialV2MonetaryState();
    base.height = nHeight;
    base.parent_mtp = nParentMtp;
    base.non_cb_tx_count = non_coinbase_txs.size();
    if (nHeight == 0) {
        return base;
    }
    if (!hashPrevBlock.IsNull()) {
        std::optional<lotus::v2::HeaderHistoryFrontier> parent_frontier;
        {
            std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                base.utxo_root = it->second.utxo_root;
                base.mon_state = it->second.mon_state;
                parent_frontier = it->second.history_frontier;
            } else {
                V2BlockStateSnapshot disk_state{};
                if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                    base.utxo_root = disk_state.utxo_root;
                    base.mon_state = disk_state.mon_state;
                    parent_frontier = disk_state.history_frontier;
                    CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(disk_state));
                }
            }
        }
        // A missing frontier stays empty here, and the count check in
        // ComputeV2StateRootFromTemplate refuses to produce a root from it.
        base.history_frontier =
            NextHistoryFrontierFromParent(hashPrevBlock, nHeight, parent_frontier)
                .value_or(lotus::v2::HeaderHistoryFrontier{});
    }
    // Each transaction is priced against the coins it spends: outputs of
    // another transaction of the template, or coins still in the tree when
    // its turn comes (only its own inputs are erased after it is priced).
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        template_created;
    if (V2IssuanceGovernsCoinbase()) {
        for (const auto &ptx : non_coinbase_txs) {
            lotus::v2::Hash id{};
            std::memcpy(id.data(), ptx->GetId().begin(), 32);
            for (size_t j = 0; j < ptx->vout.size(); ++j) {
                if (ptx->vout[j].scriptPubKey.IsUnspendable()) {
                    continue;
                }
                template_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
                                         ptx->vout[j].ToV2Output());
            }
        }
    }
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = template_created.find(op);
        if (created != template_created.end()) {
            return created->second;
        }
        if (auto found = lotus::v2::SmtFind(base.utxo_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };
    for (const auto &ptx : non_coinbase_txs) {
        const CTransaction &tx = *ptx;
        const uint64_t linear_cost = LinearCostOrStandIn(tx, find_spent);
        base.sum_non_cb_effective_cost +=
            lotus::v2::TransactionEffectiveCost(linear_cost,
                                                lotus::v2::GetDefaultV2MonetaryProfile());
        if (!tx.IsCoinBase()) {
            for (const auto &txin : tx.vin) {
                if (txin.nFlags != 3) {
                    lotus::v2::Outpoint op{};
                    std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                                32);
                    op.index = txin.prevout.GetN();
                    SmtErase(base.utxo_root, op);
                }
            }
        }
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                lotus::v2::Coin coin{
                    {txid, static_cast<uint32_t>(j)},
                    v2out,
                    nHeight,
                    nParentMtp,
                    tx.IsCoinBase()};
                SmtInsert(base.utxo_root, coin);
            }
        }
    }
    return base;
}

uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state,
    const CTransaction &coinbase_tx,
    uint32_t nBits) {
    lotus::v2::MonetaryState mon_state = base_state.mon_state;
    lotus::v2::Hash utxo_root_hash{};
    if (base_state.height > 0) {
        // Block H commits exactly H ancestors.
        if (base_state.history_frontier.count != base_state.height) {
            return uint256{};
        }
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), coinbase_tx.GetId().begin(), 32);
        if (base_state.utxo_arena) {
            std::vector<lotus::v2::Coin> cb_coins;
            cb_coins.reserve(coinbase_tx.vout.size());
            for (size_t j = 0; j < coinbase_tx.vout.size(); ++j) {
                if (coinbase_tx.vout[j].scriptPubKey.IsUnspendable()) {
                    continue;
                }
                const lotus::v2::Output v2out =
                    coinbase_tx.vout[j].ToV2Output();
                if (!v2out.IsBurn()) {
                    cb_coins.push_back(lotus::v2::Coin{
                        {txid, static_cast<uint32_t>(j)},
                        v2out,
                        base_state.height,
                        base_state.parent_mtp,
                        true});
                }
            }
            utxo_root_hash =
                base_state.utxo_arena->RootDigestWithExtraCoins(cb_coins);
        } else {
            std::shared_ptr<const SmtNode> utxo_root = base_state.utxo_root;
            for (size_t j = 0; j < coinbase_tx.vout.size(); ++j) {
                if (coinbase_tx.vout[j].scriptPubKey.IsUnspendable()) {
                    continue;
                }
                const lotus::v2::Output v2out =
                    coinbase_tx.vout[j].ToV2Output();
                if (!v2out.IsBurn()) {
                    lotus::v2::Coin coin{
                        {txid, static_cast<uint32_t>(j)},
                        v2out,
                        base_state.height,
                        base_state.parent_mtp,
                        true};
                    SmtInsert(utxo_root, coin);
                }
            }
            utxo_root_hash = SmtRoot(utxo_root);
        }
        const uint64_t cb_linear_cost = LinearCostOrStandIn(coinbase_tx, {});
        const lotus::v2::MonetaryInteger cb_effective_cost =
            lotus::v2::TransactionEffectiveCost(cb_linear_cost,
                                                lotus::v2::GetDefaultV2MonetaryProfile());
        const lotus::v2::MonetaryInteger envelope_cost =
            EnvelopeCost(1 + base_state.non_cb_tx_count);
        const lotus::v2::MonetaryInteger block_cost =
            envelope_cost + cb_effective_cost +
            base_state.sum_non_cb_effective_cost;

        mon_state = AdvanceV2MonetaryStateForBlock(mon_state, nBits, block_cost);
        mon_state.history_root = lotus::v2::HeaderHistoryRoot(
            GetActiveV2ChainId(), base_state.history_frontier);
    } else {
        utxo_root_hash = base_state.utxo_arena
                             ? base_state.utxo_arena->RootDigest()
                             : SmtRoot(base_state.utxo_root);
    }
    const lotus::v2::Hash sroot = lotus::v2::StateRoot(
        GetActiveV2ChainId(), base_state.height, utxo_root_hash, mon_state);
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    return out;
}

bool GetV2CommittedMonetaryState(const BlockHash &blockHash, uint64_t nHeight,
                                 lotus::v2::MonetaryState &monetary_out) {
    if (nHeight == 0) {
        monetary_out = InitialV2MonetaryState();
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        monetary_out = held->second.mon_state;
        return true;
    }
    // The monetary state is recorded apart from the tree, so it is known
    // for blocks whose tree is no longer in memory.
    if (const auto recorded = FindRecordedBlockStateLocked(lock, blockHash)) {
        monetary_out = recorded->mon_state;
        return true;
    }
    monetary_out = InitialV2MonetaryState();
    return false;
}

bool GetV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    uint64_t nHeight,
    std::vector<lotus::v2::Coin> &coins_out,
    lotus::v2::MonetaryState &monetary_out) {
    coins_out.clear();
    if (nHeight == 0) {
        monetary_out = InitialV2MonetaryState();
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    V2BlockStateSnapshot snapshot;
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it == g_v2_state_snapshots.end()) {
        V2BlockStateSnapshot loaded;
        if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
            return false;
        }
        snapshot = loaded;
        CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
    } else {
        snapshot = it->second;
        TouchV2StateLruLocked(lock, blockHash);
    }
    monetary_out = snapshot.mon_state;
    CollectSmtCoins(snapshot.utxo_root, coins_out);
    std::sort(coins_out.begin(), coins_out.end(),
              [](const lotus::v2::Coin &a, const lotus::v2::Coin &b) {
                  if (a.outpoint.tx_id != b.outpoint.tx_id) {
                      return a.outpoint.tx_id < b.outpoint.tx_id;
                  }
                  return a.outpoint.index < b.outpoint.index;
              });
    return true;
}

void ImportV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    const lotus::v2::HeaderHistoryFrontier &history_frontier,
    bool is_tip) {
    V2BlockStateSnapshot snap{{}, monetary_state, BlockHash{}, {}, {}};
    snap.history_frontier = history_frontier;
    snap.mon_state.history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), snap.history_frontier);
    if (coins.size() >= 32) {
        std::vector<lotus::v2::Outpoint> empty_erased;
        SmtBatchUpdateParallel(snap.utxo_root, empty_erased, coins);
    } else {
        for (const auto &coin : coins) {
            SmtInsert(snap.utxo_root, coin);
        }
    }
    snap.circulating_supply =
        lotus::v2::SmtTotal(snap.utxo_root);
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = snap.circulating_supply;
    // The frontier of a block holds one entry per ancestor: its height. The
    // tree was built from the coins, so it is whole in memory and belongs
    // to no store until one is flushed at this block.
    HoldBlockStateLocked(lock, blockHash, history_frontier.count,
                         std::move(snap), nullptr, nullptr);
    if (is_tip || g_latest_v2_circulating_supply == 0)
        g_latest_v2_circulating_supply = supply;
}

lotus::v2::MonetaryState AdvanceV2BlockMonetaryState(
    const CBlock &block,
    const lotus::v2::MonetaryState &parent_mon_state,
    const std::vector<uint64_t> &tx_linear_costs) {
    if (tx_linear_costs.size() != block.vtx.size()) {
        throw std::invalid_argument("one linear cost per transaction");
    }
    lotus::v2::Hash pow_limit{};
    pow_limit.fill(0xff);
    lotus::v2::Hash target_hash{};
    lotus::v2::MonetaryInteger work = 2;
    if (lotus::v2::DecodeTarget(block.nBits, pow_limit, target_hash)) {
        lotus::v2::MonetaryInteger target_int = 0;
        for (size_t i = target_hash.size(); i > 0; --i) {
            target_int <<= 8;
            target_int += target_hash[i - 1];
        }
        work = (lotus::v2::MonetaryInteger(1) << 256) / (target_int + 1);
        if (work == 0) {
            work = 1;
        }
    }
    // A launch profile charges nothing for the header or block framing: the
    // block's cost is the sum of its transactions' costs. The development
    // profile keeps its stand-in envelope.
    const lotus::v2::MonetaryInteger block_cost = lotus::v2::BlockEffectiveCost(
        EnvelopeCost(block.vtx.size()), tx_linear_costs,
        lotus::v2::GetDefaultV2MonetaryProfile());
    return AdvanceCommittedMonetaryState(parent_mon_state, work, block_cost);
}

std::shared_ptr<const SmtNode> GetV2BlockUtxoRoot(const BlockHash &blockHash,
                                                  bool *found_out) {
    if (blockHash.IsNull()) {
        if (found_out) {
            *found_out = false;
        }
        return nullptr;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    auto it = g_v2_state_snapshots.find(blockHash);
    if (it != g_v2_state_snapshots.end()) {
        if (found_out) {
            *found_out = true;
        }
        return it->second.utxo_root;
    }
    V2BlockStateSnapshot disk_state{};
    if (LoadV2BlockStateFromDiskLocked(lock, blockHash, disk_state)) {
        auto root = disk_state.utxo_root;
        CacheV2BlockStateLocked(lock, blockHash, std::move(disk_state));
        if (found_out) {
            *found_out = true;
        }
        return root;
    }
    if (found_out) {
        *found_out = false;
    }
    return nullptr;
}

std::optional<CTxOut> LookupV2SmtCoin(const std::shared_ptr<const SmtNode> &root,
                                      const COutPoint &outpoint,
                                      uint32_t *height_out,
                                      bool *coinbase_out) {
    if (!root) {
        return std::nullopt;
    }
    lotus::v2::Outpoint op{};
    std::memcpy(op.tx_id.data(), outpoint.GetTxId().begin(), 32);
    op.index = outpoint.GetN();
    const std::shared_ptr<const lotus::v2::Coin> coin =
        lotus::v2::SmtFind(root, op);
    if (!coin) {
        return std::nullopt;
    }
    if (height_out) {
        *height_out = static_cast<uint32_t>(coin->creation_height);
    }
    if (coinbase_out) {
        *coinbase_out = coin->coinbase;
    }
    return CTxOut::FromV2Output(coin->output);
}

lotus::v2::Header CBlockHeader::ToV2Header() const {
    lotus::v2::Header h;
    std::memcpy(h.prev_id.data(), hashPrevBlock.begin(), 32);
    h.bits = nBits;
    h.time = static_cast<uint64_t>(GetBlockTime());
    h.nonce = nNonce;
    h.version = nHeaderVersion;
    h.size = nSize;
    h.height = nHeight;
    std::memcpy(h.tx_root.data(), hashMerkleRoot.begin(), 32);
    std::memcpy(h.state_root.data(), hashStateRoot.begin(), 32);
    return h;
}

CBlockHeader CBlockHeader::FromV2Header(const lotus::v2::Header &h) {
    CBlockHeader hdr;
    std::memcpy(hdr.hashPrevBlock.begin(), h.prev_id.data(), 32);
    hdr.nBits = h.bits;
    hdr.SetBlockTime(h.time);
    hdr.nNonce = h.nonce;
    hdr.nHeaderVersion = h.version;
    hdr.nSize = h.size;
    hdr.nHeight = h.height;
    std::memcpy(hdr.hashMerkleRoot.begin(), h.tx_root.data(), 32);
    std::memcpy(hdr.hashStateRoot.begin(), h.state_root.data(), 32);
    return hdr;
}

BlockHash CBlockHeader::GetHash() const {
    const lotus::v2::Header h = ToV2Header();
    lotus::v2::Hash id{};
    lotus::v2::BlockId(GetActiveV2ChainId(), h, id);
    uint256 out;
    std::memcpy(out.begin(), id.data(), 32);
    return BlockHash{out};
}

std::string CBlock::ToString() const {
    std::stringstream s;
    s << strprintf(
        "CBlock(hash=%s, hashPrevBlock=%s, bits=0x%08x, time=%u, "
        "nonce=%u, headerversion=%u, size=%u, height=%u, "
        "hashMerkleRoot=%s, hashStateRoot=%s, vtx=%u)\n",
        GetHash().ToString(), hashPrevBlock.ToString(), nBits, GetBlockTime(),
        nNonce, nHeaderVersion, GetSize(), nHeight, hashMerkleRoot.ToString(),
        hashStateRoot.ToString(), vtx.size());
    for (const auto &tx : vtx) {
        s << "  " << tx->ToString() << "\n";
    }
    return s.str();
}
