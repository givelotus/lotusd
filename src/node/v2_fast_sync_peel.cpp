// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fast_sync_peel.h>

#include <node/v2_state_checkpoint.h>
#include <primitives/block.h>
#include <util/fs.h>

#include <algorithm>
#include <set>

namespace {
bool SameCoin(const lotus::v2::Coin &a, const lotus::v2::Coin &b) {
    std::vector<uint8_t> x, y;
    return lotus::v2::EncodeCoin(a, x) && lotus::v2::EncodeCoin(b, y) && x == y;
}
} // namespace

bool UndoV2BlockOnTree(const std::shared_ptr<const lotus::v2::SmtNode> &child,
                       const std::vector<lotus::v2::Coin> &created,
                       const std::vector<lotus::v2::Outpoint> &intra_spent,
                       const std::vector<lotus::v2::Coin> &prior_spent,
                       const std::vector<lotus::v2::Coin> &expired_swept,
                       const std::vector<lotus::v2::Coin> &parent_pending, uint64_t height,
                       std::shared_ptr<const lotus::v2::SmtNode> &parent,
                       std::vector<lotus::v2::Outpoint> &erased,
                       std::vector<lotus::v2::Coin> &inserted, std::string &error) {
    erased.clear();
    inserted.clear();
    for (const auto &op : intra_spent) {
        if (lotus::v2::SmtFindBorrowed(child.get(), op)) {
            error = "Intra-block spent coin present in end-of-block UTXO";
            return false;
        }
    }
    erased.reserve(created.size() + parent_pending.size());
    for (const auto &coin : created) {
        const auto actual = lotus::v2::SmtFindBorrowed(child.get(), coin.outpoint);
        if (!actual || !SameCoin(*actual, coin)) {
            error = "Net block output missing or mismatched in UTXO_h";
            return false;
        }
        erased.push_back(coin.outpoint);
    }
    for (const auto &coin : parent_pending) {
        const auto actual = lotus::v2::SmtFindBorrowed(child.get(), coin.outpoint);
        if (!actual || !SameCoin(*actual, coin)) {
            error = "UTXO_h coinbase coins of block h-1 do not match its coinbase";
            return false;
        }
        erased.push_back(coin.outpoint);
    }
    std::set<lotus::v2::Outpoint, lotus::v2::OutpointLess> restored;
    inserted.reserve(prior_spent.size() + expired_swept.size());
    for (const auto &coin : prior_spent) {
        if (lotus::v2::SmtFindBorrowed(child.get(), coin.outpoint) || !restored.insert(coin.outpoint).second) {
            error = "Failed to restore prior-block spent coin";
            return false;
        }
        inserted.push_back(coin);
    }
    for (const auto &coin : expired_swept) {
        std::vector<uint8_t> encoded;
        if (lotus::v2::SmtFindBorrowed(child.get(), coin.outpoint) || !lotus::v2::EncodeCoin(coin, encoded) ||
            coin.output.IsBurn() || !lotus::v2::IsUtxoExpired(coin, height) ||
            !restored.insert(coin.outpoint).second) {
            error = "Failed to restore expired swept coin";
            return false;
        }
        inserted.push_back(coin);
    }
    // A restored coin is never one the block created (those were found in
    // the child's tree, restored ones were not), so the order is free.
    parent = child;
    if (erased.size() + inserted.size() >= 32) {
        lotus::v2::SmtBatchUpdateParallel(parent, erased, inserted);
    } else {
        for (const auto &op : erased) lotus::v2::SmtErase(parent, op);
        for (const auto &coin : inserted) lotus::v2::SmtInsert(parent, coin);
    }
    return true;
}

namespace {
void CollectCoinbaseCoins(const lotus::v2::SmtNode *node, uint64_t height,
                          std::vector<lotus::v2::Coin> &out) {
    if (!node) return;
    if (node->IsLeaf()) {
        if (node->coin->coinbase && node->coin->creation_height == height) out.push_back(*node->coin);
        return;
    }
    CollectCoinbaseCoins(node->child[0].get(), height, out);
    CollectCoinbaseCoins(node->child[1].get(), height, out);
}
} // namespace

std::vector<lotus::v2::Coin>
V2CoinbaseCoinsCreatedAt(const std::shared_ptr<const lotus::v2::SmtNode> &root,
                         uint64_t height) {
    std::vector<lotus::v2::Coin> out;
    CollectCoinbaseCoins(root.get(), height, out);
    // One coinbase: the same transaction id, so output order is index order.
    std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) {
        return a.outpoint.index < b.outpoint.index;
    });
    return out;
}

bool StoreV2PeeledState(const BlockHash &parent, int parent_height, const BlockHash &child,
                        std::shared_ptr<const lotus::v2::SmtNode> root,
                        std::vector<lotus::v2::Outpoint> erased,
                        std::vector<lotus::v2::Coin> inserted,
                        const lotus::v2::MonetaryState &monetary,
                        const lotus::v2::HeaderHistoryFrontier &frontier,
                        std::vector<lotus::v2::Coin> pending) {
    const auto tree = root;
    const auto parent_pending = pending;
    if (!ImportV2BlockStateTree(parent, child, std::move(root), std::move(erased),
                                std::move(inserted), monetary, frontier, std::move(pending))) {
        return false;
    }
    const std::string dir = GetV2StatePersistDir();
    if (dir.empty() || parent_height <= 0 ||
        uint64_t(parent_height) % V2StateCheckpointInterval() != 0) {
        return true;
    }
    auto complete = monetary;
    complete.history_root = lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(), frontier);
    // The change file just written is the state's durable copy; the
    // complete file replaces it atomically on the checkpointer's thread, as
    // writing it (about 1.4 s at 3 million coins) under cs_main would stall
    // the node.
    return GetV2StateCheckpointer().WriteInBackground(fs::PathFromString(dir), parent,
                                                      parent_height, tree, complete, frontier,
                                                      parent_pending);
}
