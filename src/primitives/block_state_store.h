// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_STATE_STORE_H
#define BITCOIN_PRIMITIVES_BLOCK_STATE_STORE_H

#include <lotus_v2/header_history.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/utxo_tree_store.h>
#include <primitives/blockhash.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

/** The state a block commits to, as the store keeps it. */
struct StoredBlockState {
    //! The UTXO tree after the block; nullptr when it is empty.
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    lotus::v2::HeaderHistoryFrontier history_frontier;
    BlockHash parent_hash;
};

/**
 * The block states of a node on disk: for each retained block, its monetary
 * state, its header history frontier and the root of its UTXO tree, with the
 * tree's nodes in the same store (lotus::v2::UtxoTreeStore).
 *
 * While a store is open, the UTXO tree nodes of every state it returns are
 * read from it on demand (lotus_v2/utxo_tree_cache.h). One store is open at
 * a time.
 *
 * Every failure of the store, and every stored state or node that is damaged
 * or missing where it must be present, throws lotus::v2::UtxoTreeStoreError.
 * "This block has no stored state" is an empty optional, never an error and
 * never an empty tree.
 */
class BlockStateStore {
public:
    BlockStateStore(const std::string &dir, const lotus::v2::ChainId &chain_id);
    ~BlockStateStore();

    BlockStateStore(const BlockStateStore &) = delete;
    BlockStateStore &operator=(const BlockStateStore &) = delete;

    bool Has(const BlockHash &block) const;

    /** The state of `block`, its tree unloaded. */
    std::optional<StoredBlockState> Read(const BlockHash &block) const;

    /**
     * Stores the state of `block`. From then on its tree can be read from
     * the store: the caller keeps the tree unloaded (lotus::v2::SmtUnloaded
     * of its root) and the nodes the block created are held by the node
     * cache. Returns false and changes nothing when the block already has a
     * stored state.
     *
     * The tree is stored as its difference from the tree of `link` when
     * `link` has a stored state (a block's parent; for a state derived
     * backwards, its child), so the cost is what the block changed.
     * Otherwise every node of the tree is written.
     */
    bool Commit(const BlockHash &block, uint64_t height,
           const StoredBlockState &state, const BlockHash &link);

    /** Makes everything committed so far durable. */
    void Sync();

    /**
     * Drops the states of blocks below `below_height`, and the tree nodes
     * only they used. A state that other states are still stored as
     * differences from on both sides stays, and so does the last state.
     */
    void Prune(uint64_t below_height);

    uint64_t StateCount() const { return m_store.VersionCount(); }
    uint64_t NodeCount() const { return m_store.NodeCount(); }

private:
    lotus::v2::UtxoTreeStore m_store;
};

#endif // BITCOIN_PRIMITIVES_BLOCK_STATE_STORE_H
