// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <lotus_v2/node_profile.h>
#include <primitives/block.h>
#include <primitives/block_state_store.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <core_memusage.h>
#include <hash.h>
#include <lotus_v2/block_cost.h>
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
#include <tinyformat.h>
#include <unordered_map>
#include <unordered_set>
#include <util/parallel_range.h>

namespace {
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
    // The block's own difficulty bits. Its child appends this block to the
    // history tree, and the leaf carries the work of these bits.
    uint32_t bits{0};
    // The spendable outputs of the block's own coinbase
    // (V2PendingCoinbaseCoins). They are not in utxo_root: they enter the
    // tree of the block's child.
    std::vector<lotus::v2::Coin> pending_coinbase;
    // The tree the block's child starts from: utxo_root with
    // pending_coinbase inserted. Built when first asked for (ChildBaseOf).
    std::shared_ptr<const SmtNode> child_base;
    bool child_base_built{false};
    // Reconstructed historical trees already have a durable state record.
    bool historical{false};
    bool Evictable() const { return !store || historical; }
};

// Native atoms of a state's coins: those of its tree and those of its
// coinbase, which the tree does not hold yet.
V2Supply SupplyOf(const std::shared_ptr<const SmtNode> &utxo_root,
                  const std::vector<lotus::v2::Coin> &pending_coinbase) {
    V2Supply supply = lotus::v2::SmtTotal(utxo_root);
    for (const lotus::v2::Coin &coin : pending_coinbase) {
        if (!coin.output.HasToken()) {
            supply += coin.output.value;
        }
    }
    return supply;
}

// THE RULE (C17): a block's coinbase coins enter the tree one block late.
// The tree of block h is built on this: the tree of block h-1 with the coins
// of block h-1's coinbase inserted. Every builder of a block's tree starts
// from here and from nowhere else, and nothing else inserts a coinbase coin.
std::shared_ptr<const SmtNode> ChildBaseOf(V2BlockStateSnapshot &parent) {
    if (!parent.child_base_built) {
        // Inserted as a block's other coins are (BuildV2TemplateBaseState).
        std::shared_ptr<const SmtNode> root = parent.utxo_root;
        if (parent.pending_coinbase.size() >= 32) {
            lotus::v2::SmtBatchUpdateParallel(
                root, std::span<const lotus::v2::Outpoint>{},
                parent.pending_coinbase);
        } else {
            for (const lotus::v2::Coin &coin : parent.pending_coinbase) {
                SmtInsert(root, coin);
            }
        }
        parent.child_base = std::move(root);
        parent.child_base_built = true;
    }
    return parent.child_base;
}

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

// Bound reconstructed history and trees without a store by the same LRU.
// New states that still need a flush stay resident.
constexpr size_t kMaxEvictableStates = 256;
std::map<BlockHash, V2BlockStateSnapshot> g_v2_state_snapshots;
std::list<BlockHash> g_v2_state_lru;
std::map<BlockHash, std::list<BlockHash>::iterator> g_v2_state_lru_pos;
size_t g_v2_evictable_states = 0;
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
        if (held->second.Evictable()) {
            --g_v2_evictable_states;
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
    if (snap.Evictable()) {
        ++g_v2_evictable_states;
    }
    g_v2_state_snapshots[blockHash] = std::move(snap);
    TouchV2StateLruLocked(lock, blockHash);
    for (auto oldest = g_v2_state_lru.begin();
         g_v2_evictable_states > kMaxEvictableStates &&
         oldest != g_v2_state_lru.end();) {
        const BlockHash candidate = *oldest++;
        if (g_v2_state_snapshots.at(candidate).Evictable()) {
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
    snap.bits = stored.bits;
    snap.parent_hash = stored.parent_hash;
    snap.pending_coinbase = stored.pending_coinbase;
    snap.circulating_supply =
        SupplyOf(snap.utxo_root, snap.pending_coinbase);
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

// The state of a block that is at hand or whose tree a store holds, kept at
// hand from now on; nullptr for any other block.
V2BlockStateSnapshot *
BlockStateAtHandLocked(std::unique_lock<std::mutex> &lock,
                       const BlockHash &blockHash) {
    auto held = g_v2_state_snapshots.find(blockHash);
    if (held == g_v2_state_snapshots.end()) {
        V2BlockStateSnapshot loaded;
        if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
            return nullptr;
        }
        CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
        held = g_v2_state_snapshots.find(blockHash);
        if (held == g_v2_state_snapshots.end()) {
            return nullptr;
        }
    }
    return &held->second;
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
        snap.child_base.reset();
        snap.child_base_built = false;
    }
    if (!snap.historical && !g_v2_tree_stores.empty()) {
        StoredBlockState recorded{snap.utxo_root, snap.mon_state,
                                  snap.history_frontier, snap.parent_hash,
                                  nHeight, snap.bits, snap.pending_coinbase};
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

} // namespace

// The issuance step this node commits in a block's state root: the parent's
// reserve, tail and work average carried one block forward. Fees and the
// coinbase claim do not enter the state; block connection checks them
// against it (CheckV2BlockIssuance in validation.cpp).
lotus::v2::MonetaryState
AdvanceV2MonetaryStateForBlock(const lotus::v2::MonetaryState &parent_mon_state,
                               uint32_t nBits) {
    // The block's work, from the one function chain selection uses, so that
    // the chain work the state commits is the chain work blocks are chosen
    // by. A target no header may carry has no work; the monetary rules need
    // some, and such a block is never connected.
    lotus::v2::MonetaryInteger work("0x" + GetBlockProof(nBits).GetHex());
    if (work == 0) {
        work = 2;
    }
    return lotus::v2::NextMonetaryState(
        lotus::v2::GetDefaultV2MonetaryProfile(), parent_mon_state, work);
}

namespace {

bool MonetaryStatesEqual(const lotus::v2::MonetaryState &a,
                         const lotus::v2::MonetaryState &b) noexcept {
    return a.bootstrap_reserve == b.bootstrap_reserve &&
           a.tail_subsidy == b.tail_subsidy && a.prev_work == b.prev_work &&
           a.ref_work_acc == b.ref_work_acc &&
           a.history_root == b.history_root;
}

/** What a block's child needs of it to extend the history tree. */
struct ParentHistory {
    lotus::v2::HeaderHistoryFrontier frontier{};
    uint32_t bits{0};
};

ParentHistory ParentHistoryOf(const V2BlockStateSnapshot &parent) {
    return {parent.history_frontier, parent.bits};
}

/**
 * The frontier a block at nHeight commits to: its parent's frontier extended
 * by the parent's leaf, which is the parent's hash, the work of the parent's
 * bits and the parent's median-time-past. A block's history root covers all
 * of its ancestors, so there is no other way to derive it. Returns nothing
 * when the parent's state is unavailable or doesn't cover exactly nHeight - 1
 * blocks, because any root computed then would be wrong, and when the tree's
 * rules forbid the append (times out of order or work past 2^256), which no
 * chain of valid headers reaches. A null parent hash has no ancestors to
 * commit.
 */
std::optional<lotus::v2::HeaderHistoryFrontier> NextHistoryFrontierFromParent(
    const BlockHash &hashPrevBlock, uint64_t nHeight, uint64_t nParentMtp,
    const std::optional<ParentHistory> &parent) {
    if (nHeight == 0 || hashPrevBlock.IsNull()) {
        return lotus::v2::HeaderHistoryFrontier{};
    }
    if (!parent || parent->frontier.count != nHeight - 1) {
        return std::nullopt;
    }
    lotus::v2::Hash256 parent_hash_v2{};
    std::memcpy(parent_hash_v2.data(), hashPrevBlock.begin(), 32);
    return lotus::v2::AppendHeaderToFrontier(
        GetActiveV2ChainId(), parent->frontier, parent_hash_v2,
        V2HistoryWorkOfBits(parent->bits), nParentMtp);
}

} // namespace

Amount V2TransactionFee(const CTransaction &tx,
                        const V2OutputFinder &find_spent) {
    if (tx.IsCoinBase()) {
        return Amount::zero();
    }
    Amount native_in = Amount::zero();
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        lotus::v2::Outpoint op{};
        std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
        op.index = txin.prevout.GetN();
        const std::optional<lotus::v2::Output> spent = find_spent(op);
        if (!spent) {
            return Amount::zero();
        }
        if (!spent->HasToken()) {
            native_in += int64_t(spent->value) * SATOSHI;
        }
    }
    return std::max(Amount::zero(), TransactionFee(tx, native_in));
}

std::vector<lotus::v2::Coin> V2CreatedCoins(const CTransaction &tx,
                                            uint64_t nHeight,
                                            uint64_t nParentMtp,
                                            const Amount fee,
                                            const lotus::v2::RentRate &rent) {
    const lotus::v2::CoinTerms terms = CoinTermsOf(tx, nHeight, fee, rent);
    lotus::v2::Hash txid{};
    std::memcpy(txid.data(), tx.GetId().begin(), 32);
    std::vector<lotus::v2::Coin> coins;
    coins.reserve(tx.vout.size());
    for (size_t j = 0; j < tx.vout.size(); ++j) {
        if (!tx.vout[j].CreatesCoin()) {
            continue;
        }
        coins.push_back(lotus::v2::Coin{{txid, static_cast<uint32_t>(j)},
                                        tx.vout[j].ToV2Output(),
                                        nHeight,
                                        nParentMtp,
                                        tx.IsCoinBase(),
                                        terms.fee_per_output,
                                        terms.expiration_height});
    }
    return coins;
}

std::vector<lotus::v2::Coin>
V2PendingCoinbaseCoins(const CTransaction &coinbase, uint64_t nHeight,
                       uint64_t nParentMtp) {
    // The genesis block's transactions are not connected: it creates no
    // coins, so none wait for block 1.
    if (nHeight == 0 || !coinbase.IsCoinBase()) {
        return {};
    }
    // A coinbase pays no fee and its coins live the longest lifespan, at
    // any price of lifespan (ComputeCoinTerms), so no rate is needed.
    return V2CreatedCoins(coinbase, nHeight, nParentMtp, Amount::zero(),
                          lotus::v2::RentRate{});
}

bool V2CoinIsPendingAt(const lotus::v2::Coin &coin, uint64_t nHeight) {
    return nHeight >= 1 && coin.coinbase && coin.creation_height == nHeight;
}

namespace {
V2BlockStateSnapshot FinishV2BlockState(V2TemplateBaseState base,
                                        const CTransaction *coinbase_tx,
                                        uint32_t nBits);

V2BlockStateSnapshot BuildNextV2BlockState(const CBlock &block,
                                           const BlockHash &hashPrevBlock,
                                           uint64_t nHeight,
                                           uint64_t nParentMtp) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), hashPrevBlock, {}, {}, 0};
    state.bits = block.nBits;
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
        std::optional<ParentHistory> parent_history_frontier;
        if (!hashPrevBlock.IsNull()) {
            auto it = g_v2_state_snapshots.find(hashPrevBlock);
            if (it != g_v2_state_snapshots.end()) {
                state.utxo_root = it->second.utxo_root;
                state.mon_state = it->second.mon_state;
                state.circulating_supply = it->second.circulating_supply;
                parent_history_frontier = ParentHistoryOf(it->second);
            } else if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, state)) {
                parent_history_frontier = ParentHistoryOf(state);
                V2BlockStateSnapshot cached = state;
                CacheV2BlockStateLocked(lock, hashPrevBlock, std::move(cached));
                state.parent_hash = hashPrevBlock;
                state.erased_outpoints.clear();
                state.inserted_coins.clear();
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, nParentMtp, parent_history_frontier);
        state.bits = block.nBits;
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

    // One construction for every caller: the non-coinbase transactions
    // applied to the parent's tree, then the coinbase and the rest of the
    // block's transition. A template takes the same two steps apart.
    const std::span<const CTransactionRef> non_coinbase =
        block.vtx.empty() ? std::span<const CTransactionRef>{}
                          : std::span<const CTransactionRef>{block.vtx}.subspan(1);
    V2TemplateBaseState base = BuildV2TemplateBaseState(
        non_coinbase, hashPrevBlock, nHeight, nParentMtp);
    state = FinishV2BlockState(
        std::move(base), block.vtx.empty() ? nullptr : block.vtx[0].get(),
        block.nBits);
    if (state.parent_history_frontier_missing) {
        return state;
    }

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

// What one transaction does to the state a block commits: the coins it
// spends, the coins it creates (with the fee share and expiry its fee buys)
// and what it adds to the block's cost. A block's state is these effects for
// each of its transactions, applied to the parent's state; the mempool's
// overlay applies the same effects as each transaction arrives. The result
// does not depend on the order the transactions are applied in: the tree is
// the parent's coins less every coin spent plus every coin created and not
// spent, and the cost is a sum.
struct V2TransactionEffects {
    uint64_t linear_cost{0};
    std::vector<lotus::v2::Outpoint> spent;
    std::vector<lotus::v2::Coin> created;
};

V2TransactionEffects V2EffectsOf(const CTransaction &tx, uint64_t nHeight,
                                 uint64_t nParentMtp,
                                 const lotus::v2::RentRate &rent,
                                 const V2OutputFinder &find_spent) {
    V2TransactionEffects effects;
    // A transaction with no cost (it is outside the VM's width limits) is
    // invalid and is rejected where the block or the transaction is
    // validated; zero only keeps the bookkeeping here defined for it.
    effects.linear_cost = V2TransactionLinearCost(tx).value_or(0);
    if (!tx.IsCoinBase()) {
        effects.spent.reserve(tx.vin.size());
        for (const auto &txin : tx.vin) {
            if (txin.nFlags != 3) {
                lotus::v2::Outpoint op{};
                std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(),
                            32);
                op.index = txin.prevout.GetN();
                effects.spent.push_back(op);
            }
        }
    }
    effects.created = V2CreatedCoins(tx, nHeight, nParentMtp,
                                     V2TransactionFee(tx, find_spent), rent);
    return effects;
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

// Declared in chain.h. It is defined here because the state a block commits
// needs it, and this file is part of the consensus library.
arith_uint256 GetBlockProof(uint32_t nBits) {
    arith_uint256 bnTarget;
    bool fNegative;
    bool fOverflow;
    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);
    if (fNegative || fOverflow || bnTarget == 0) {
        return 0;
    }
    // We need to compute 2**256 / (bnTarget+1), but we can't represent 2**256
    // as it's too large for an arith_uint256. However, as 2**256 is at least as
    // large as bnTarget+1, it is equal to ((2**256 - bnTarget - 1) /
    // (bnTarget+1)) + 1, or ~bnTarget / (bnTarget+1) + 1.
    return (~bnTarget / (bnTarget + 1)) + 1;
}

lotus::v2::HistoryWork V2HistoryWorkOfBits(uint32_t nBits) {
    const uint256 work = ArithToUint256(GetBlockProof(nBits));
    lotus::v2::HistoryWork out{};
    std::memcpy(out.data(), work.begin(), 32);
    return out;
}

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

namespace {
std::atomic<V2TransactionCostFn> g_v2_tx_cost_fn{nullptr};
// Prices by transaction hash. The hash fixes the transaction and its
// witnesses, which are all a price is read from, so a price never changes. Bounded: dropped whole when full, then refilled on demand.
std::mutex g_v2_tx_cost_cache_mutex;
std::map<uint256, uint64_t> g_v2_tx_cost_cache;
constexpr size_t V2_TX_COST_CACHE_ENTRIES = size_t{1} << 19;
} // namespace

void SetV2TransactionCostFunction(V2TransactionCostFn fn) {
    g_v2_tx_cost_fn.store(fn);
}

std::optional<uint64_t> V2TransactionLinearCost(const CTransaction &tx) {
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
            "the cost schedule is not linked into this program");
    }
    const std::optional<uint64_t> cost = fn(tx);
    if (cost) {
        std::lock_guard<std::mutex> lock(g_v2_tx_cost_cache_mutex);
        if (g_v2_tx_cost_cache.size() >= V2_TX_COST_CACHE_ENTRIES) {
            g_v2_tx_cost_cache.clear();
        }
        g_v2_tx_cost_cache.emplace(key, *cost);
    }
    return cost;
}

std::optional<uint64_t> V2TransactionScriptCost(const CTransaction &tx) {
    const std::optional<uint64_t> linear = V2TransactionLinearCost(tx);
    if (!linear) {
        return std::nullopt;
    }
    // L(tx) is the byte charge plus the script charge, so it is never less
    // than the byte charge.
    return *linear -
           lotus::v2::WIRE_BYTE_COST * uint64_t(::GetSerializeSize(tx));
}

CTransactionRef UnserializeFramedTransaction(Span<const uint8_t> frame) {
    SpanReader reader{frame};
    CTransactionRef tx = SharedPtrDeserializer<CTransaction>::Make(reader);
    if (!reader.empty()) {
        throw std::ios_base::failure("block transaction frame not consumed");
    }
    return tx;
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
        info.replaced_schema = tree_store->store.Nodes().ReplacedSchema();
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
                         snap.parent_hash, nHeight, snap.bits,
                         snap.pending_coinbase},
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
    std::span<const lotus::v2::Coin> parent_pending,
    const lotus::v2::MonetaryState &parent_mon_state,
    const lotus::v2::HeaderHistoryFrontier &parent_frontier,
    uint32_t parent_bits, const lotus::v2::Hash *committed_state_root) {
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
    // The parent's coinbase coins entered the tree with the child
    // (ChildBaseOf). Undoing the child takes them out again, and they wait
    // with the parent's state as before. Each must be the parent's own
    // coinbase coin and be in the child's tree as given.
    std::vector<lotus::v2::Outpoint> leaving(created.begin(), created.end());
    leaving.reserve(created.size() + parent_pending.size());
    for (const lotus::v2::Coin &coin : parent_pending) {
        const std::shared_ptr<const lotus::v2::Coin> in_child =
            lotus::v2::SmtFind(child.utxo_root, coin.outpoint);
        std::vector<uint8_t> given, found;
        if (!V2CoinIsPendingAt(coin, parent_height) || !in_child ||
            !lotus::v2::EncodeCoin(coin, given) ||
            !lotus::v2::EncodeCoin(*in_child, found) || given != found) {
            return false;
        }
        leaving.push_back(coin.outpoint);
    }
    parent.pending_coinbase.assign(parent_pending.begin(),
                                   parent_pending.end());
    if (lotus::v2::SmtBatchUpdateParallel(parent.utxo_root, leaving,
                                          restored) != 0) {
        // A coin to restore was still in the child's tree.
        return false;
    }
    parent.mon_state = parent_mon_state;
    parent.history_frontier = parent_frontier;
    parent.bits = parent_bits;
    if (committed_state_root &&
        lotus::v2::StateRoot(GetActiveV2ChainId(), parent_height,
                             lotus::v2::SmtRoot(parent.utxo_root),
                             parent.mon_state) != *committed_state_root) {
        return false;
    }
    parent.circulating_supply =
        SupplyOf(parent.utxo_root, parent.pending_coinbase);
    parent.historical = child.store && child.store->store.ReadState(parentHash).has_value();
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
    snap.child_base.reset();
    snap.child_base_built = false;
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

bool GetV2ChildBaseState(
    const BlockHash &parentHash,
    std::shared_ptr<const lotus::v2::SmtNode> &utxo_root_out,
    lotus::v2::MonetaryState &mon_state_out) {
    utxo_root_out.reset();
    mon_state_out = InitialV2MonetaryState();
    if (parentHash.IsNull()) {
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    V2BlockStateSnapshot *parent = BlockStateAtHandLocked(lock, parentHash);
    if (!parent) {
        return false;
    }
    utxo_root_out = lotus::v2::SmtHeld(ChildBaseOf(*parent));
    mon_state_out = parent->mon_state;
    TouchV2StateLruLocked(lock, parentHash);
    return true;
}

bool GetV2BlockPendingCoinbase(const BlockHash &blockHash,
                               std::vector<lotus::v2::Coin> &pending_out) {
    pending_out.clear();
    if (blockHash.IsNull()) {
        return true;
    }
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        pending_out = held->second.pending_coinbase;
        return true;
    }
    if (g_v2_genesis_state && g_v2_genesis_state->first == blockHash) {
        return true;
    }
    if (const auto recorded = FindRecordedBlockStateLocked(lock, blockHash)) {
        pending_out = recorded->pending_coinbase;
        return true;
    }
    return false;
}

bool GetRecordedBlockUtxoRoot(const BlockHash &blockHash,
                              lotus::v2::Hash &utxo_root_out) {
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto held = g_v2_state_snapshots.find(blockHash);
    if (held != g_v2_state_snapshots.end()) {
        utxo_root_out = SmtRoot(held->second.utxo_root);
        return true;
    }
    if (g_v2_genesis_state && g_v2_genesis_state->first == blockHash) {
        utxo_root_out = SmtRoot(nullptr);
        return true;
    }
    if (const auto recorded = FindRecordedBlockStateLocked(lock, blockHash)) {
        utxo_root_out = SmtRoot(recorded->utxo_root);
        return true;
    }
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
        throw std::invalid_argument("block header state root mismatch");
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
    g_v2_evictable_states = 0;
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
    std::memcpy(tx_id.data(), ptx->GetId().begin(), 32);
    std::memcpy(tx_hash.data(), ptx->GetHash().begin(), 32);
    // The coins this transaction spends are in the overlay it joins.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        if (auto found = lotus::v2::SmtFind(overlay.GetUtxoRoot(), op)) {
            return found->output;
        }
        return std::nullopt;
    };
    const V2TransactionEffects effects = V2EffectsOf(
        *ptx, overlay.GetHeight(), overlay.GetParentMtp(),
        lotus::v2::IndexedRentPerBlock(overlay.GetBaseMonetaryState()), find_spent);
    return overlay.AddTransaction(tx_id, tx_hash, effects.linear_cost,
                                  effects.spent, effects.created, fee_sats,
                                  sigchecks, ptx, OverlayPayloadBytes(ptx));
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

    // A transaction's fee and cost come from the coins it spends, which are
    // in the overlay or are outputs of another transaction of this batch.
    // Both lookups only read, so the workers below share them.
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        batch_created;
    const std::shared_ptr<const SmtNode> overlay_root = overlay.GetUtxoRoot();
    for (const auto &[ptx, fee_sats, sigchecks] : txs) {
        if (!ptx || ptx->IsCoinBase()) {
            continue;
        }
        lotus::v2::Hash id{};
        std::memcpy(id.data(), ptx->GetId().begin(), 32);
        for (size_t j = 0; j < ptx->vout.size(); ++j) {
            if (ptx->vout[j].CreatesCoin()) {
                batch_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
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

    const lotus::v2::RentRate rent =
        lotus::v2::IndexedRentPerBlock(overlay.GetBaseMonetaryState());
    auto extract_range = [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            const auto &[ptx, fee_sats, sigchecks] = txs[i];
            if (!ptx || ptx->IsCoinBase()) {
                continue;
            }
            auto &e = entries[i];
            std::memcpy(e.tx_id.data(), ptx->GetId().begin(), 32);
            std::memcpy(e.tx_hash.data(), ptx->GetHash().begin(), 32);
            V2TransactionEffects effects =
                V2EffectsOf(*ptx, nHeight, nParentMtp, rent, find_spent);
            e.linear_cost = effects.linear_cost;
            e.spent_outpoints = std::move(effects.spent);
            e.created_coins = std::move(effects.created);
            e.fee_sats = fee_sats;
            e.sigchecks = sigchecks;
            e.tx_ref = ptx;
            e.payload_bytes = OverlayPayloadBytes(ptx);
        }
    };

    // A coin read from the tree may meet a damaged store. The executor hands
    // the error of any worker back here, so it reaches the caller like any
    // other read failure of the store.
    if (txs.size() >= 64) {
        util::GetParallelRangeExecutor().Run(txs.size(), /*grain=*/32,
                                             extract_range);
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
    uint64_t nHeight,
    uint64_t nParentMtp) {
    std::optional<ParentHistory> parent_frontier;
    if (nHeight != 0 && !hashPrevBlock.IsNull()) {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto it = g_v2_state_snapshots.find(hashPrevBlock);
        if (it != g_v2_state_snapshots.end()) {
            parent_frontier = ParentHistoryOf(it->second);
        } else {
            V2BlockStateSnapshot disk_state{};
            if (LoadV2BlockStateFromDiskLocked(lock, hashPrevBlock, disk_state)) {
                parent_frontier = ParentHistoryOf(disk_state);
                CacheV2BlockStateLocked(lock, hashPrevBlock,
                                        std::move(disk_state));
            }
        }
    }
    return NextHistoryFrontierFromParent(hashPrevBlock, nHeight, nParentMtp,
                                         parent_frontier);
}

V2TemplateBaseState BuildV2TemplateBaseState(
    std::span<const CTransactionRef> non_coinbase_txs,
    const BlockHash &hashPrevBlock,
    uint64_t nHeight,
    uint64_t nParentMtp) {
    V2TemplateBaseState base{};
    base.mon_state = InitialV2MonetaryState();
    base.parent_hash = hashPrevBlock;
    base.height = nHeight;
    base.parent_mtp = nParentMtp;
    base.non_cb_tx_count = non_coinbase_txs.size();
    if (nHeight == 0) {
        return base;
    }
    // Keep the parent readable through the unlocked lookups and all tree
    // updates. Updating the root replaces its pointer, so the hold must
    // live separately and must not become part of a cached block state.
    std::shared_ptr<const SmtNode> parent_root;
    std::shared_ptr<const SmtNode> held_parent;
    {
        std::optional<ParentHistory> parent_frontier;
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        if (!hashPrevBlock.IsNull()) {
            if (V2BlockStateSnapshot *parent =
                    BlockStateAtHandLocked(lock, hashPrevBlock)) {
                // The parent's coinbase coins enter with this block.
                parent_root = ChildBaseOf(*parent);
                held_parent = lotus::v2::SmtHeld(parent_root);
                base.mon_state = parent->mon_state;
                parent_frontier = ParentHistoryOf(*parent);
            }
        }
        const auto next_frontier = NextHistoryFrontierFromParent(
            hashPrevBlock, nHeight, nParentMtp, parent_frontier);
        if (!next_frontier) {
            base.parent_history_frontier_missing = true;
            return base;
        }
        base.history_frontier = *next_frontier;
    }
    base.utxo_root = held_parent;
    lotus::v2::SmtReadScope read_scope(held_parent);

    std::unordered_set<lotus::v2::Outpoint, lotus::v2::OutpointHasher>
        block_spent;
    block_spent.reserve(non_coinbase_txs.size() * 2);
    std::vector<lotus::v2::Outpoint> ordered_spent;
    ordered_spent.reserve(non_coinbase_txs.size() * 2);
    std::unordered_map<lotus::v2::Outpoint, lotus::v2::Output,
                       lotus::v2::OutpointHasher>
        block_created;
    block_created.reserve(non_coinbase_txs.size() * 2);
    std::vector<lotus::v2::Coin> ordered_created;
    ordered_created.reserve(non_coinbase_txs.size() * 2);

    // CTOR may place a child before its parent, so the fee and cost lookups
    // see every output of the block from the start.
    for (const auto &ptx : non_coinbase_txs) {
        lotus::v2::Hash id{};
        std::memcpy(id.data(), ptx->GetId().begin(), 32);
        for (size_t j = 0; j < ptx->vout.size(); ++j) {
            if (ptx->vout[j].CreatesCoin()) {
                block_created.emplace(lotus::v2::Outpoint{id, uint32_t(j)},
                                      ptx->vout[j].ToV2Output());
            }
        }
    }
    // A transaction's fee and cost come from the coins it spends: outputs of
    // this block, in any order, or coins of the tree the block starts from.
    const V2OutputFinder find_spent =
        [&](const lotus::v2::Outpoint &op) -> std::optional<lotus::v2::Output> {
        const auto created = block_created.find(op);
        if (created != block_created.end()) {
            return created->second;
        }
        if (auto found = lotus::v2::SmtFind(base.utxo_root, op)) {
            return found->output;
        }
        return std::nullopt;
    };
    // No rate is derived for a block with no transaction to price.
    const lotus::v2::RentRate rent =
        non_coinbase_txs.empty()
            ? lotus::v2::RentRate{}
            : lotus::v2::IndexedRentPerBlock(base.mon_state);
    for (const auto &ptx : non_coinbase_txs) {
        V2TransactionEffects effects =
            V2EffectsOf(*ptx, nHeight, nParentMtp, rent, find_spent);
        for (const lotus::v2::Outpoint &op : effects.spent) {
            block_spent.insert(op);
            ordered_spent.push_back(op);
        }
        for (lotus::v2::Coin &coin : effects.created) {
            ordered_created.push_back(std::move(coin));
        }
    }

    // Erase the earlier coins the block spends, then insert the coins it
    // creates and does not itself spend. A coin created and spent inside the
    // block never enters the tree, whichever of the two comes first in CTOR.
    for (const auto &op : ordered_spent) {
        if (block_created.find(op) == block_created.end()) {
            base.erased_outpoints.push_back(op);
        }
    }
    for (auto &coin : ordered_created) {
        if (block_spent.find(coin.outpoint) == block_spent.end()) {
            base.inserted_coins.push_back(std::move(coin));
        }
    }
    if (base.erased_outpoints.size() + base.inserted_coins.size() >= 32) {
        lotus::v2::SmtBatchUpdateParallel(base.utxo_root, base.erased_outpoints,
                                          base.inserted_coins);
    } else {
        for (const auto &op : base.erased_outpoints) {
            SmtErase(base.utxo_root, op);
        }
        for (const auto &coin : base.inserted_coins) {
            SmtInsert(base.utxo_root, coin);
        }
    }
    if (base.utxo_root == held_parent) {
        base.utxo_root = std::move(parent_root);
    }
    return base;
}

namespace {
// The monetary state a block of these bits commits on this base, whose
// frontier is there. Nothing of the block's coinbase enters it.
lotus::v2::MonetaryState MonetaryStateOfBase(const V2TemplateBaseState &base,
                                             uint32_t nBits) {
    lotus::v2::MonetaryState mon_state =
        AdvanceV2MonetaryStateForBlock(base.mon_state, nBits);
    // The frontier came from AppendHeaderToFrontier, which returns none
    // that has no root.
    mon_state.history_root =
        lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(),
                                     base.history_frontier)
            .value();
    return mon_state;
}

V2BlockStateSnapshot FinishV2BlockState(V2TemplateBaseState base,
                                        const CTransaction *coinbase_tx,
                                        uint32_t nBits) {
    V2BlockStateSnapshot state{{}, InitialV2MonetaryState(), base.parent_hash,
                               {}, {}, 0};
    state.bits = nBits;
    if (base.height == 0) {
        return state;
    }
    if (base.parent_history_frontier_missing) {
        state.parent_history_frontier_missing = true;
        return state;
    }
    state.utxo_root = std::move(base.utxo_root);
    state.erased_outpoints = std::move(base.erased_outpoints);
    state.inserted_coins = std::move(base.inserted_coins);
    state.history_frontier = base.history_frontier;

    // The coinbase's coins do not enter this block's tree. They are kept
    // with the state, and the block's child inserts them (ChildBaseOf). So
    // the tree, and with it the state root, is the same whatever the
    // coinbase pays.
    if (coinbase_tx != nullptr) {
        state.pending_coinbase = V2PendingCoinbaseCoins(
            *coinbase_tx, base.height, base.parent_mtp);
    }

    state.mon_state = MonetaryStateOfBase(base, nBits);
    state.circulating_supply =
        SupplyOf(state.utxo_root, state.pending_coinbase);
    return state;
}
} // namespace

uint256 ComputeV2StateRootFromTemplate(
    const V2TemplateBaseState &base_state, uint32_t nBits) {
    // A template's frontier covers exactly the ancestors of its height.
    if (base_state.height != 0 &&
        base_state.history_frontier.count != base_state.height) {
        return uint256{};
    }
    if (base_state.parent_history_frontier_missing) {
        return uint256{};
    }
    // What FinishV2BlockState commits, without the copy of the base: the
    // tree is the base's, as no coinbase coin enters it.
    const lotus::v2::Hash sroot =
        base_state.height == 0
            ? lotus::v2::StateRoot(GetActiveV2ChainId(), 0,
                                   SmtRoot(nullptr), InitialV2MonetaryState())
            : lotus::v2::StateRoot(GetActiveV2ChainId(), base_state.height,
                                   SmtRoot(base_state.utxo_root),
                                   MonetaryStateOfBase(base_state, nBits));
    uint256 out;
    std::memcpy(out.begin(), sroot.data(), 32);
    return out;
}

V2TemplateBaseState
V2TemplateBaseStateOfOverlay(const lotus::v2::MempoolOverlayLayer &overlay) {
    V2TemplateBaseState base{};
    uint256 parent_raw;
    std::memcpy(parent_raw.begin(), overlay.GetParentBlockId().data(), 32);
    base.parent_hash = BlockHash{parent_raw};
    base.height = overlay.GetHeight();
    base.parent_mtp = overlay.GetParentMtp();
    base.mon_state = overlay.GetBaseMonetaryState();
    base.non_cb_tx_count = overlay.GetTxCount();
    if (base.height == 0) {
        return base;
    }
    const auto frontier =
        GetV2NextBlockHistoryFrontier(base.parent_hash, base.height,
                                      base.parent_mtp);
    if (!frontier) {
        base.parent_history_frontier_missing = true;
        return base;
    }
    base.history_frontier = *frontier;
    base.utxo_root = overlay.GetUtxoRoot();
    base.erased_outpoints = overlay.GetNetErasedOutpoints();
    base.inserted_coins = overlay.GetNetInsertedCoins();
    return base;
}

uint256 ComputeV2StateRootFromOverlay(
    const lotus::v2::MempoolOverlayLayer &overlay, uint32_t nBits) {
    return ComputeV2StateRootFromTemplate(V2TemplateBaseStateOfOverlay(overlay),
                                          nBits);
}

namespace {
V2PreparedBlockState MakePrepared(V2BlockStateSnapshot state,
                                  uint64_t nHeight) {
    uint256 root;
    if (!state.parent_history_frontier_missing) {
        const lotus::v2::Hash sroot = lotus::v2::StateRoot(
            GetActiveV2ChainId(), nHeight, SmtRoot(state.utxo_root),
            state.mon_state);
        std::memcpy(root.begin(), sroot.data(), 32);
    }
    return V2PreparedBlockState(
        std::make_shared<V2BlockStateSnapshot>(std::move(state)), root);
}
} // namespace

V2PreparedBlockState PrepareV2BlockState(const CBlock &block,
                                         const BlockHash &hashPrevBlock,
                                         uint64_t nHeight,
                                         uint64_t nParentMtp) {
    return MakePrepared(
        BuildNextV2BlockState(block, hashPrevBlock, nHeight, nParentMtp),
        nHeight);
}

V2PreparedBlockState PrepareV2BlockState(V2TemplateBaseState base,
                                         const CTransaction &coinbase_tx,
                                         uint32_t nBits) {
    const uint64_t height = base.height;
    return MakePrepared(FinishV2BlockState(std::move(base), &coinbase_tx, nBits),
                        height);
}

void V2PreparedBlockState::Commit(const BlockHash &blockHash) {
    auto state = std::static_pointer_cast<V2BlockStateSnapshot>(m_state);
    if (!state || state->parent_history_frontier_missing) {
        throw V2StateCacheError("Parent header history frontier is unavailable");
    }
    m_state.reset();
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = state->circulating_supply;
    // A block's frontier holds its ancestors: as many as its height.
    const uint64_t height = state->history_frontier.count;
    const BlockHash parent = state->parent_hash;
    CommitBlockStateLocked(lock, blockHash, height, std::move(*state), parent);
    g_latest_v2_circulating_supply = supply;
}

lotus::v2::RentRate V2RentRateAfter(const BlockHash &parentHash,
                                    uint64_t nParentHeight) {
    lotus::v2::MonetaryState parent{};
    if (!GetV2CommittedMonetaryState(parentHash, nParentHeight, parent)) {
        throw std::runtime_error(
            "monetary state to price coin lifespan is unavailable");
    }
    try {
        return lotus::v2::IndexedRentPerBlock(parent);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
}

uint64_t V2DustLimitOf(const lotus::v2::MonetaryState &parent) {
    try {
        return lotus::v2::IndexedDustLimit(NodeV2MonetaryProfile(), parent);
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
}

uint64_t V2DustLimitAfter(const BlockHash &parentHash,
                          uint64_t nParentHeight) {
    const lotus::v2::MonetaryProfile &profile = NodeV2MonetaryProfile();
    // Asked for every transaction that enters the mempool: remember the
    // last few parents.
    static std::mutex cache_mutex;
    static std::map<BlockHash, uint64_t> cache;
    static const lotus::v2::MonetaryProfile *cache_profile = nullptr;
    {
        std::lock_guard<std::mutex> lock(cache_mutex);
        if (cache_profile != &profile) {
            cache.clear();
            cache_profile = &profile;
        }
        if (const auto found = cache.find(parentHash); found != cache.end()) {
            return found->second;
        }
    }
    lotus::v2::MonetaryState parent{};
    if (!GetV2CommittedMonetaryState(parentHash, nParentHeight, parent)) {
        throw std::runtime_error(
            "monetary state to derive the dust limit is unavailable");
    }
    const uint64_t limit = V2DustLimitOf(parent);
    std::lock_guard<std::mutex> lock(cache_mutex);
    if (cache.size() >= 64) {
        cache.clear();
    }
    cache.emplace(parentHash, limit);
    return limit;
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

bool ReadBlockStateTree(
    const BlockHash &blockHash, uint64_t nHeight,
    const std::function<void(const std::shared_ptr<const SmtNode> &,
                             const lotus::v2::MonetaryState &)> &read) {
    if (nHeight == 0) {
        read(nullptr, InitialV2MonetaryState());
        return true;
    }
    std::shared_ptr<const SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    {
        std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
        auto it = g_v2_state_snapshots.find(blockHash);
        if (it == g_v2_state_snapshots.end()) {
            V2BlockStateSnapshot loaded;
            if (!LoadV2BlockStateFromDiskLocked(lock, blockHash, loaded)) {
                return false;
            }
            utxo_root = loaded.utxo_root;
            mon_state = loaded.mon_state;
            CacheV2BlockStateLocked(lock, blockHash, std::move(loaded));
        } else {
            utxo_root = it->second.utxo_root;
            mon_state = it->second.mon_state;
            TouchV2StateLruLocked(lock, blockHash);
        }
        utxo_root = lotus::v2::SmtHeld(utxo_root);
    }
    lotus::v2::SmtReadScope scope(utxo_root);
    read(utxo_root, mon_state);
    return true;
}

bool GetV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    uint64_t nHeight,
    std::vector<lotus::v2::Coin> &coins_out,
    lotus::v2::MonetaryState &monetary_out) {
    coins_out.clear();
    return ReadBlockStateTree(
        blockHash, nHeight,
        [&](const std::shared_ptr<const SmtNode> &utxo_root,
            const lotus::v2::MonetaryState &mon_state) {
            monetary_out = mon_state;
            CollectSmtCoins(utxo_root, coins_out);
            std::sort(coins_out.begin(), coins_out.end(),
                      [](const lotus::v2::Coin &a, const lotus::v2::Coin &b) {
                          if (a.outpoint.tx_id != b.outpoint.tx_id) {
                              return a.outpoint.tx_id < b.outpoint.tx_id;
                          }
                          return a.outpoint.index < b.outpoint.index;
                      });
        });
}

bool ImportV2BlockStateCoinsAndMonetary(
    const BlockHash &blockHash,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    const lotus::v2::HeaderHistoryFrontier &history_frontier,
    const std::vector<lotus::v2::Coin> &pending_coinbase,
    uint32_t nBits,
    bool is_tip) {
    // A state whose record does not decode is refused here, before it is
    // cached: it could be neither stored nor served to a peer.
    if (!lotus::v2::MonetaryStateDecodes(monetary_state)) {
        return false;
    }
    // The block's height is the number of its ancestors. No coin but its
    // own coinbase coins waits to enter its child's tree. (That none of
    // them is among `coins` is the caller's to check: it knows where the
    // coins came from.)
    const uint64_t height = history_frontier.count;
    for (const lotus::v2::Coin &coin : pending_coinbase) {
        if (!V2CoinIsPendingAt(coin, height)) {
            return false;
        }
    }
    V2BlockStateSnapshot snap{{}, monetary_state, BlockHash{}, {}, {}};
    snap.pending_coinbase = pending_coinbase;
    snap.history_frontier = history_frontier;
    snap.bits = nBits;
    const auto history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), snap.history_frontier);
    if (!history_root) {
        return false;
    }
    snap.mon_state.history_root = *history_root;
    if (coins.size() >= 32) {
        std::vector<lotus::v2::Outpoint> empty_erased;
        SmtBatchUpdateParallel(snap.utxo_root, empty_erased, coins);
    } else {
        for (const auto &coin : coins) {
            SmtInsert(snap.utxo_root, coin);
        }
    }
    snap.circulating_supply =
        SupplyOf(snap.utxo_root, snap.pending_coinbase);
    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    const auto supply = snap.circulating_supply;
    // The frontier of a block holds one entry per ancestor: its height. The
    // tree was built from the coins, so it is whole in memory and belongs
    // to no store until one is flushed at this block.
    HoldBlockStateLocked(lock, blockHash, history_frontier.count,
                         std::move(snap), nullptr, nullptr);
    if (is_tip || g_latest_v2_circulating_supply == 0)
        g_latest_v2_circulating_supply = supply;
    return true;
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
                                      bool *coinbase_out,
                                      uint64_t *fee_per_output_out,
                                      uint64_t *expiration_height_out) {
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
    if (fee_per_output_out) {
        *fee_per_output_out = coin->fee_per_output;
    }
    if (expiration_height_out) {
        *expiration_height_out = lotus::v2::ComputeUtxoExpirationHeight(*coin);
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
