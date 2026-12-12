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
#include <span>
#include <string>
#include <utility>
#include <vector>

/** The state a block commits to, as the store keeps it. */
struct StoredBlockState {
    //! The UTXO tree after the block; nullptr when it is empty. In a state
    //! read from the store this is the unloaded root: its digest and sums.
    //! Its nodes can be read only while the store holds this block's tree.
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState mon_state;
    lotus::v2::HeaderHistoryFrontier history_frontier;
    BlockHash parent_hash;
    uint64_t height{0};
    //! The block's own difficulty bits: its child appends the block to the
    //! history tree, and the leaf carries the work of these bits.
    uint32_t bits{0};
    //! The spendable outputs of the block's own coinbase. They are not in
    //! its tree: they enter the tree of the block's child
    //! (V2PendingCoinbaseCoins).
    std::vector<lotus::v2::Coin> pending_coinbase;
};

// What a flush wrote (primitives/block.h).
struct BlockStateFlushResult;

/**
 * The UTXO tree of one chain on disk, as of the last flush: the nodes of the
 * tree of one block (lotus::v2::UtxoTreeStore), that block's hash, and for
 * recent blocks a small record of the rest of their state (monetary state,
 * header history frontier, the root of their tree).
 *
 * Connecting a block does not write here. The node keeps the trees of the
 * blocks connected since the last flush in memory, and Flush then writes the
 * difference between the stored tree and the tree of the block it is given.
 *
 * While a store is open, the unloaded nodes of trees are read from it on
 * demand (lotus_v2/utxo_tree_cache.h).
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

    /** The block whose tree is stored, with its state; nothing when new. */
    const std::optional<std::pair<BlockHash, StoredBlockState>> &
    Flushed() const {
        return m_flushed;
    }

    /** The recorded state of a block. Only the flushed block's tree can be
     * read; for any other block the root names nodes that may be gone. */
    std::optional<StoredBlockState> ReadState(const BlockHash &block) const;

    /**
     * Makes the stored tree the tree of `block`, durably, in one
     * transaction: writes the nodes its tree has and the stored tree lacks,
     * deletes the nodes only the stored tree has, both in key order, records
     * `states` (which need not include `block`) and drops the records of
     * blocks below `prune_below_height`. The nodes written are handed to
     * the node cache, so the caller can let go of them and keep the
     * unloaded root that Flushed() then returns.
     */
    BlockStateFlushResult
    Flush(const BlockHash &block, const StoredBlockState &state,
          std::span<const std::pair<BlockHash, StoredBlockState>> states,
          uint64_t prune_below_height);

    uint64_t StateCount() const { return m_store.BlockStateCount(); }
    uint64_t NodeCount() const { return m_store.NodeCount(); }
    /** The nodes on disk, for consistency checks. */
    const lotus::v2::UtxoTreeStore &Nodes() const { return m_store; }

private:
    lotus::v2::UtxoTreeStore m_store;
    std::optional<std::pair<BlockHash, StoredBlockState>> m_flushed;
};

#endif // BITCOIN_PRIMITIVES_BLOCK_STATE_STORE_H
