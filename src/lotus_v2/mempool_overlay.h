// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_MEMPOOL_OVERLAY_H
#define LOTUS_V2_MEMPOOL_OVERLAY_H

#include "commitment.h"
#include "header.h"
#include "monetary.h"
#include "output.h"
#include "sparse_state.h"
#include "tagged_hash.h"
#include "tx_merklix.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <unordered_map>
#include <vector>

namespace lotus::v2 {

/** A sum of native coin values, 128 bits wide. */
using SmtValue = unsigned __int128;

/**
 * An SmtValue stored as two 64-bit words, so that a tree node holding one
 * needs 8-byte alignment and 8 more bytes, not the 16 of each that a native
 * 128-bit member costs.
 */
struct SmtStoredValue {
    uint64_t lo{0};
    uint64_t hi{0};

    constexpr SmtStoredValue() noexcept = default;
    constexpr SmtStoredValue(SmtValue value) noexcept
        : lo(static_cast<uint64_t>(value)),
          hi(static_cast<uint64_t>(value >> 64)) {}
    constexpr SmtValue Wide() const noexcept {
        return (SmtValue{hi} << 64) | lo;
    }
};

/**
 * Persistent node of the UTXO state tree, shared across historical block
 * snapshots and mempool overlay layers. A leaf holds one coin; an interior
 * node splits at `depth` into two non-empty children. `key` is the leaf's key,
 * or for an interior node a key in its subtree (its bits below `depth` are
 * the subtree's common prefix). An interior node's `digest` is its own hash;
 * SmtRoot() gives the tree root.
 *
 * A node may be unloaded: it then carries its digest, key, depth and sums,
 * but neither its coin nor its children, which are in the node store
 * (utxo_tree_cache.h). Everything that reads `coin` or `child` goes through
 * SmtLoad() first. Without a store attached every node is loaded.
 */
struct SmtNode {
    Hash digest{};
    // Coins below this node. A coin set can pass 2^32 coins.
    uint64_t count{0};
    uint32_t min_expiration_height{UINT32_MAX};
    // Split depth of an interior node; UTXO_LEAF_DEPTH for a leaf.
    uint16_t depth{UTXO_LEAF_DEPTH};
    // Native atoms of every coin below this node; token amounts are not
    // counted. The supply can pass 2^64 atoms, so the sum is 128 bits wide.
    // It is bookkeeping only: it is not hashed into the digest and is
    // rebuilt from the coins whenever a tree is loaded.
    SmtStoredValue total_value{};
    Hash key{};
    std::shared_ptr<const Coin> coin;
    std::array<std::shared_ptr<const SmtNode>, 2> child;

    bool IsLeaf() const noexcept { return depth == UTXO_LEAF_DEPTH; }
    bool IsLoaded() const noexcept {
        return IsLeaf() ? coin != nullptr : child[0] != nullptr;
    }
    UtxoSubtree Subtree() const noexcept { return {digest, key, depth}; }
    void Refresh();
};

/** The native atoms below a node; zero for an empty tree. */
inline SmtValue SmtTotal(const SmtNode *node) noexcept {
    return node ? node->total_value.Wide() : SmtValue{0};
}
inline SmtValue SmtTotal(const std::shared_ptr<const SmtNode> &node) noexcept {
    return SmtTotal(node.get());
}
inline SmtValue SmtTotal(const std::shared_ptr<SmtNode> &node) noexcept {
    return SmtTotal(node.get());
}

bool SmtKeyBit(const Hash &key, unsigned depth) noexcept;
// False, leaving `root` unchanged, for an invalid coin or one whose key a
// different outpoint holds. A coin with the same outpoint is replaced.
bool SmtInsert(std::shared_ptr<const SmtNode> &root, const Coin &coin);
void SmtErase(std::shared_ptr<const SmtNode> &root, const Outpoint &outpoint);
/**
 * 16-shard MonadDB-style parallel Sparse Merkle Tree batch update.
 * Pre-computes OutpointKey and UtxoLeaf digests in parallel, partitions
 * mutations across the 16 independent subtrees at depth 4 (`key[0] & 0x0F`),
 * updates all 16 subtrees in parallel with zero lock contention, and zips the
 * 16 depth-4 roots through depths 3 -> 2 -> 1 -> 0.
 * Guaranteed 100% bit-identical to serial SmtErase + SmtInsert. Returns the
 * number of inserted coins left out, as SmtInsert would reject them.
 */
size_t SmtBatchUpdateParallel(
    std::shared_ptr<const SmtNode> &root,
    std::span<const Outpoint> erased,
    std::span<const Coin> inserted);
std::shared_ptr<const Coin> SmtFind(const std::shared_ptr<const SmtNode> &root,
                                    const Outpoint &outpoint);
Hash SmtRoot(const std::shared_ptr<const SmtNode> &root);
std::vector<Coin> SmtCollectExpired(
    const std::shared_ptr<const SmtNode> &root, uint64_t block_height,
    size_t max_sweeps = MAX_EXPIRY_SWEEPS_PER_BLOCK);
ExpirySweepResult SmtSweepExpired(
    std::shared_ptr<const SmtNode> &root, uint64_t block_height,
    uint64_t total_block_fees_atoms = 0,
    size_t max_sweeps = MAX_EXPIRY_SWEEPS_PER_BLOCK);

/**
 * Contiguous arena node for the radix-256 Transaction Commitment Subtree A
 * (non-coinbase transactions keyed by 256-bit TxID, LSB-first bit routing).
 */
struct TxOverlayNode {
    Hash digest{};
    uint32_t count{0};
    uint32_t left{0};
    uint32_t right{0};
    Hash key{};
    Hash tx_hash{};
    bool is_leaf{false};
    bool digest_dirty{false};
};

/**
 * Persistent path-copying arena for Subtree A (non-coinbase transactions).
 * Produces digests bit-for-bit identical to consensus TransactionRoot Subtree A.
 *
 * Legacy reference only: production overlay layers use txmerklix::Tree
 * (slab-backed, path-compressed, reference-counted, reclaiming). This
 * append-only arena never reclaims superseded path copies until Reset and is
 * retained for equivalence tests and A/B microbenchmarks.
 */
class TxOverlayArena {
public:
    static constexpr uint32_t kNullIdx = 0;

    TxOverlayArena();

    void Reset();
    void Reserve(size_t capacity);

    uint32_t InsertTxLeaf(uint32_t root_idx, const Hash &tx_id,
                          const Hash &tx_hash);
    uint32_t EraseTxLeaf(uint32_t root_idx, const Hash &tx_id);

    /**
     * 16-shard parallel batch insertion into the contiguous TxOverlayArena.
     * Partitions transactions by `tx_id[0] & 0x0F` (depth-4 routing prefix),
     * builds per-shard arena subtrees in parallel, splices them into the
     * contiguous `nodes_` vector, and zips depths 3 -> 2 -> 1 -> 0.
     * Produces a SubtreeARoot 100% bit-identical to serial InsertTxLeaf.
     */
    uint32_t InsertBatchParallel(
        uint32_t root_idx,
        std::span<const std::pair<Hash, Hash>> txs);

    Hash SubtreeARoot(uint32_t root_idx) const;
    uint32_t Count(uint32_t root_idx) const noexcept;
    size_t ArenaNodeCount() const noexcept { return nodes_.size(); }

private:
    mutable std::vector<TxOverlayNode> nodes_;

    uint32_t AllocNode(const TxOverlayNode &node);
    uint32_t MakeLeaf(const Hash &tx_id, const Hash &tx_hash,
                      const Hash &leaf_hash);
    uint32_t JoinLeaves(uint32_t existing_idx, uint32_t added_idx,
                        unsigned depth);
    uint32_t InsertAt(uint32_t node_idx, const Hash &tx_id,
                      const Hash &tx_hash, const Hash &leaf_hash,
                      unsigned depth);
    uint32_t EraseAt(uint32_t node_idx, const Hash &tx_id, unsigned depth);
    Hash ChildHash(uint32_t idx) const;
    void RefreshNode(uint32_t idx, unsigned depth) const;
    void EnsureDigest(uint32_t idx, unsigned depth) const;
};

/**
 * Contiguous arena node for UTXO Sparse Merkle Tree overlays.
 * Supports lazy O(1) structural sharing from a base SmtNode snapshot.
 */
struct UtxoOverlayNode {
    Hash digest{};
    uint64_t count{0};
    std::array<uint32_t, 2> child{{0, 0}};
    std::array<std::shared_ptr<const SmtNode>, 2> base_child{{nullptr, nullptr}};
    std::shared_ptr<const SmtNode> base_self{nullptr};
    Hash key{};
    std::shared_ptr<const Coin> coin;
    uint16_t depth{UTXO_LEAF_DEPTH}; // Split depth of an interior node.
    bool is_leaf{false};
    bool digest_dirty{false};
};

/**
 * Contiguous arena-backed UTXO SMT overlay supporting O(1) initialization from
 * a parent block's SmtNode root and path-copying InsertCoin / EraseOutpoint.
 *
 * [Optimization — Rolls into Patch 020]:
 * Eliminates duplicate per-coin SmtInsert/SmtErase tree walks and BLAKE3 hashes
 * during InsertCoin/EraseOutpoint. Instead, all mutations operate solely on the
 * contiguous `nodes_` arena and `GetSmtRoot()` lazily exports `current_smt_root_`
 * from `nodes_[root_idx_]` on demand with zero BLAKE3 re-hashing.
 */
class UtxoOverlayArena {
public:
    static constexpr uint32_t kNullIdx = 0;

    UtxoOverlayArena();
    explicit UtxoOverlayArena(std::shared_ptr<const SmtNode> base_root);

    void Reset(std::shared_ptr<const SmtNode> base_root = nullptr);
    void Reserve(size_t capacity);

    // False, leaving the tree unchanged, as SmtInsert.
    bool InsertCoin(const Coin &coin);
    void EraseOutpoint(const Outpoint &outpoint);

    /**
     * 16-shard MonadDB-style parallel batch update on the contiguous UTXO
     * overlay arena. Guaranteed 100% bit-identical to serial EraseOutpoint +
     * InsertCoin. Returns the number of inserted coins left out, as
     * InsertCoin would reject them.
     */
    size_t BatchUpdateParallel(
        std::span<const Outpoint> erased,
        std::span<const Coin> inserted);

    Hash RootDigest() const;
    Hash RootDigestWithExtraCoins(std::span<const Coin> extra_coins) const;
    uint32_t RootIdx() const noexcept { return root_idx_; }
    const std::shared_ptr<const SmtNode> &GetSmtRoot() const;
    bool IsSmtRootReady() const noexcept { return !smt_root_dirty_; }
    const std::shared_ptr<const SmtNode> &GetBaseSmtRoot() const noexcept {
        return base_smt_root_;
    }
    size_t ArenaNodeCount() const noexcept { return nodes_.size(); }

private:
    mutable std::vector<UtxoOverlayNode> nodes_;
    uint32_t root_idx_{kNullIdx};
    std::shared_ptr<const SmtNode> base_smt_root_;
    mutable std::shared_ptr<const SmtNode> current_smt_root_;
    mutable bool smt_root_dirty_{false};

    uint32_t AllocNode(const UtxoOverlayNode &node);
    uint32_t ImportSmtNode(const std::shared_ptr<const SmtNode> &smt_node);
    std::shared_ptr<const SmtNode> ExportSmtNode(uint32_t node_idx) const;
    uint32_t MakeLeaf(const Coin &coin, const Hash &key, const Hash &leaf_hash);
    uint32_t SplitAbove(uint32_t existing_idx, uint32_t added_idx, unsigned split);
    uint32_t EnsureChildLoaded(uint32_t node_idx, unsigned bit);
    // Sets *rejected when a different outpoint holds `key`.
    uint32_t InsertAt(uint32_t node_idx, const Coin &coin, const Hash &key,
                      const Hash &leaf_hash, bool *rejected = nullptr);
    uint32_t EraseAt(uint32_t node_idx, const Outpoint &outpoint,
                     const Hash &key);
    UtxoSubtree ChildSubtree(const UtxoOverlayNode &node, unsigned bit) const;
    uint64_t ChildCount(const UtxoOverlayNode &node, unsigned bit) const;
    void RefreshNode(uint32_t idx) const;
    // `top`: hash the 16 prefix subtrees in parallel when the tree is large.
    void EnsureDigest(uint32_t idx, bool top) const;
};

Hash EmptyTxRoot();

/**
 * O(1) hash functor for Outpoint in unordered_map tables.
 */
struct OutpointHasher {
    size_t operator()(const Outpoint &op) const noexcept {
        uint64_t h = 0;
        std::memcpy(&h, op.tx_id.data(), sizeof(h));
        return static_cast<size_t>(
            h ^ (static_cast<uint64_t>(op.index) * 0x9e3779b97f4a7c15ULL));
    }
};

/**
 * Comparator matching Bitcoin/Lotus CTOR TxId ordering (uint256::Compare,
 * comparing bytes from index 31 down to 0).
 */
struct CtorTxIdCompare {
    bool operator()(const Hash &a, const Hash &b) const noexcept {
        for (size_t i = 0; i < 32; ++i) {
            const uint8_t ba = a[31 - i];
            const uint8_t bb = b[31 - i];
            if (ba != bb) {
                return ba < bb;
            }
        }
        return false;
    }
};

struct OverlayTxEntry {
    Hash tx_id{};
    Hash tx_hash{};
    uint64_t linear_cost{0};
    uint64_t effective_cost{0};
    int64_t fee_sats{0};
    int64_t sigchecks{0};
    //! Conservative retained-body charge used by pinned reconciliation views.
    uint32_t payload_bytes{0};
    std::vector<Outpoint> spent_outpoints;
    std::vector<Coin> created_coins;
    std::shared_ptr<const void> tx_ref;
};

/**
 * A single overlay layer in the progressive Merklix Overlay Stack:
 *   Layer 0 (Confirmed Chain Tip) -> Layer 1..k (Frozen Epoch Batches) -> Speculative Tip.
 *
 * Maintains:
 *   - Subtree A (non-coinbase TxRoot Merklix) via txmerklix::Tree: lazy
 *     digests, O(1) structural pins for advertised/hashed snapshots, and an
 *     incrementally maintained bottom-k MinHash of the same membership
 *   - UTXO State Root SMT via UtxoOverlayArena (with intra-overlay spend elision)
 *   - Additive non-coinbase effective block cost for O(1) MonetaryState transition
 *   - CTOR-sorted active transaction map for O(1) block template emission
 */
class MempoolOverlayLayer {
public:
    MempoolOverlayLayer();
    MempoolOverlayLayer(const Hash &parent_block_id,
                        std::shared_ptr<const SmtNode> base_utxo_root,
                        const MonetaryState &base_mon_state,
                        uint64_t height,
                        uint64_t parent_mtp,
                        uint64_t layer_id = 0);

    void Reset(const Hash &parent_block_id,
               std::shared_ptr<const SmtNode> base_utxo_root,
               const MonetaryState &base_mon_state,
               uint64_t height,
               uint64_t parent_mtp,
               uint64_t layer_id = 0);

    bool AddTransaction(const Hash &tx_id,
                        const Hash &tx_hash,
                        uint64_t linear_cost,
                        const std::vector<Outpoint> &spent_outpoints,
                        const std::vector<Coin> &created_coins,
                        int64_t fee_sats = 0,
                        int64_t sigchecks = 0,
                        std::shared_ptr<const void> tx_ref = nullptr,
                        uint32_t payload_bytes = 0);

    /**
     * Coalesced batch transaction insertion into the overlay. Transaction
     * tree inserts are sequential path-copy/in-place updates without hashing;
     * the UTXO arena is rebuilt lazily as before.
     */
    size_t AddTransactionBatch(std::span<OverlayTxEntry> entries);

    /**
     * Re-anchoring support: adopt an existing transaction tree whose
     * membership exactly equals the entries subsequently re-added with
     * AddTransactionBatch(entries, tree_already_contains = true).
     */
    void AdoptTxTree(txmerklix::Tree tree) { tx_tree_ = std::move(tree); }
    size_t AddTransactionBatch(std::span<OverlayTxEntry> entries,
                               bool tree_already_contains);

    bool RemoveTransaction(const Hash &tx_id);

    bool Contains(const Hash &tx_id) const;

    /** Lazily completes only dirty digests; caller holds the writer lock. */
    Hash GetSubtreeARoot() const { return tx_tree_.RootDigest(); }
    /** O(1) immutable view of the current Subtree A membership + MinHash. */
    std::shared_ptr<const txmerklix::Snapshot> PinTxTree() const {
        return tx_tree_.Pin();
    }
    Hash GetUtxoRootDigest() const {
        EnsureUtxoArenaUpdated();
        return utxo_arena_.RootDigest();
    }
    const std::shared_ptr<const SmtNode> &GetUtxoRoot() const {
        EnsureUtxoArenaUpdated();
        return utxo_arena_.GetSmtRoot();
    }
    bool IsOverlayWarm() const noexcept {
        return !utxo_arena_dirty_ && utxo_arena_.IsSmtRootReady();
    }
    const std::shared_ptr<const SmtNode> &GetBaseUtxoRoot() const noexcept {
        return utxo_arena_.GetBaseSmtRoot();
    }
    const MonetaryState &GetBaseMonetaryState() const noexcept {
        return base_mon_state_;
    }
    uint64_t GetSumNonCbEffectiveCost() const noexcept {
        return sum_non_cb_effective_cost_;
    }
    size_t GetTxCount() const noexcept { return active_txs_.size(); }
    const Hash &GetParentBlockId() const noexcept { return parent_block_id_; }
    uint64_t GetHeight() const noexcept { return height_; }
    uint64_t GetParentMtp() const noexcept { return parent_mtp_; }
    uint64_t GetLayerId() const noexcept { return layer_id_; }

    const std::map<Hash, OverlayTxEntry, CtorTxIdCompare> &
    GetOrderedTxs() const noexcept {
        return active_txs_;
    }

    /**
     * Export net base-chain erased outpoints and surviving created coins
     * (with intra-overlay ephemeral outputs elided) for atomic MDBX commit.
     */
    std::vector<Outpoint> GetNetErasedOutpoints() const;
    std::vector<Coin> GetNetInsertedCoins() const;

    const txmerklix::Tree &GetTxTree() const noexcept { return tx_tree_; }
    const UtxoOverlayArena &GetUtxoArena() const {
        EnsureUtxoArenaUpdated();
        return utxo_arena_;
    }

private:
    void EnsureUtxoArenaUpdated() const;

    uint64_t layer_id_{0};
    Hash parent_block_id_{};
    uint64_t height_{1};
    uint64_t parent_mtp_{0};
    MonetaryState base_mon_state_{};

    txmerklix::Tree tx_tree_;
    mutable UtxoOverlayArena utxo_arena_;
    mutable bool utxo_arena_dirty_{false};
    uint64_t sum_non_cb_effective_cost_{0};

    std::map<Hash, OverlayTxEntry, CtorTxIdCompare> active_txs_;
    std::unordered_map<Outpoint, Coin, OutpointHasher> created_coins_;
    std::unordered_map<Outpoint, uint32_t, OutpointHasher> spent_outpoints_;
};

/**
 * Manages the progressive stack of frozen pre-consensus epoch overlay layers
 * and the mutable speculative mempool tip overlay.
 */
class MerklixOverlayManager {
public:
    MerklixOverlayManager();

    void ResetToTip(const Hash &tip_block_id,
                    std::shared_ptr<const SmtNode> base_utxo_root,
                    const MonetaryState &base_mon_state,
                    uint64_t next_height,
                    uint64_t parent_mtp);

    void Clear();

    bool IsAnchoredAt(const Hash &tip_block_id,
                      uint64_t next_height,
                      uint64_t parent_mtp) const noexcept;

    /**
     * Re-anchors existing speculative transactions onto a new tip snapshot
     * (e.g. after a block connects or when height/MTP changes).
     */
    void ReanchorExistingTxs(const Hash &tip_block_id,
                             std::shared_ptr<const SmtNode> base_utxo_root,
                             const MonetaryState &base_mon_state,
                             uint64_t next_height,
                             uint64_t parent_mtp);

    bool AddTransaction(const Hash &tx_id,
                        const Hash &tx_hash,
                        uint64_t linear_cost,
                        const std::vector<Outpoint> &spent_outpoints,
                        const std::vector<Coin> &created_coins,
                        int64_t fee_sats = 0,
                        int64_t sigchecks = 0,
                        std::shared_ptr<const void> tx_ref = nullptr);

    size_t AddTransactionBatch(std::span<OverlayTxEntry> entries);

    bool RemoveTransaction(const Hash &tx_id);

    /**
     * Freezes the current speculative state as an immutable epoch overlay
     * snapshot and increments the epoch counter.
     */
    const MempoolOverlayLayer &FreezeEpochBatch();

    const MempoolOverlayLayer &GetSpeculativeOverlay() const noexcept {
        return speculative_layer_;
    }
    MempoolOverlayLayer &GetSpeculativeOverlay() noexcept {
        return speculative_layer_;
    }
    const std::vector<MempoolOverlayLayer> &GetFrozenEpochs() const noexcept {
        return frozen_epochs_;
    }

private:
    uint64_t next_epoch_id_{1};
    MempoolOverlayLayer speculative_layer_;
    std::vector<MempoolOverlayLayer> frozen_epochs_;
};

// Profile and genesis record of the active network.
const MonetaryProfile &GetDefaultV2MonetaryProfile() noexcept;
MonetaryState GetInitialV2MonetaryState();

} // namespace lotus::v2

#endif // LOTUS_V2_MEMPOOL_OVERLAY_H
