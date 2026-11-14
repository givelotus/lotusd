// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fast_sync_peel.h>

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
