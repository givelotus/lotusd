// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fee_context.h>

#include <arith_uint256.h>
#include <blockindex.h>
#include <chain.h>
#include <coins.h>
#include <lotus_v2/network_profile.h>
#include <lotus_v2/node_profile.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <txmempool.h>
#include <uint256.h>

#include <algorithm>
#include <stdexcept>

namespace node {
namespace {
lotus::v2::Hash HeaderWork(const CBlockIndex &block,
                           const lotus::v2::MonetaryProfile &profile) {
    if (block.nHeight == 0) {
        return profile.genesis_work;
    }
    const uint256 work = ArithToUint256(GetBlockProof(block));
    if (work.IsNull()) {
        throw V2StateCacheError("V2 fee index header has zero work");
    }
    lotus::v2::Hash bytes;
    std::copy(work.begin(), work.end(), bytes.begin());
    return bytes;
}
} // namespace

V2FeeContext GetV2FeeContext(const CBlockIndex &parent,
                            const lotus::v2::MonetaryState &parent_state,
                            uint64_t coinbase_maturity) {
    if (parent.nHeight < 0) {
        throw V2StateCacheError("V2 fee index parent has negative height");
    }
    const auto &profile = NodeV2MonetaryProfile();
    if (parent_state.prev_work != HeaderWork(parent, profile)) {
        throw V2StateCacheError(
            "V2 fee index parent work does not match its header");
    }
    const uint64_t parent_height = uint64_t(parent.nHeight);
    const uint64_t lag_height =
        lotus::v2::FeeIndexAncestorHeight(parent_height + 1, coinbase_maturity);
    const auto candidate = lotus::v2::SubsidyFeeIndex(profile, parent_state);
    if (lag_height == parent_height) {
        return {candidate, candidate, parent_state.ema_block_cost, lag_height};
    }
    const auto *ancestor = parent.GetAncestor(int32_t(lag_height));
    if (!ancestor) {
        throw V2StateCacheError("V2 fee index ancestor is unavailable");
    }
    const auto byte_fee = lotus::v2::SubsidyFeeIndex(
        profile, lotus::v2::GetV2BootstrapReserveAtHeight(ancestor->nHeight),
        HeaderWork(*ancestor, profile));
    return {candidate, byte_fee, parent_state.ema_block_cost, lag_height};
}

V2FeeContext GetV2FeeContext(const CBlockIndex &parent,
                            const lotus::v2::Hash &utxo_root,
                            const lotus::v2::MonetaryState &parent_state,
                            uint64_t coinbase_maturity) {
    if (parent.nHeight < 0 || parent.hashStateRoot.IsNull()) {
        throw V2StateCacheError("V2 fee index parent has no committed state");
    }
    const auto digest = lotus::v2::StateRoot(
        GetActiveV2ChainId(), static_cast<uint64_t>(parent.nHeight), utxo_root,
        parent_state);
    if (!std::equal(digest.begin(), digest.end(), parent.hashStateRoot.begin())) {
        throw V2StateCacheError("V2 fee index snapshot does not match parent state root");
    }
    return GetV2FeeContext(parent, parent_state, coinbase_maturity);
}

lotus::v2::Coin ToV2Coin(const COutPoint &outpoint, const Coin &coin,
                        uint64_t creation_parent_mtp) {
    lotus::v2::Outpoint v2_outpoint;
    std::copy_n(outpoint.GetTxId().begin(), v2_outpoint.tx_id.size(),
                v2_outpoint.tx_id.begin());
    v2_outpoint.index = outpoint.GetN();
    return {v2_outpoint, coin.GetTxOut().ToV2Output(), coin.GetHeight(),
            creation_parent_mtp, coin.IsCoinBase(), coin.GetFeePerOutput(),
            coin.GetExpirationHeight()};
}

std::vector<lotus::v2::Coin>
V2ResolvedSpendCoins(const CTransaction &tx, std::span<const Coin> spent,
                     const CBlockIndex &parent) {
    if (tx.nVersion != 7 || tx.IsCoinBase() || spent.size() != tx.vin.size() ||
        parent.nHeight < 0) {
        throw std::invalid_argument(
            "V2 spend projection requires input-aligned coins and a candidate parent");
    }
    const uint64_t candidate_height = uint64_t(parent.nHeight) + 1;
    std::vector<lotus::v2::Coin> coins;
    coins.reserve(spent.size());
    for (size_t i = 0; i < spent.size(); ++i) {
        const CTxIn &input = tx.vin[i];
        if (input.nFlags == 3) {
            continue;
        }
        const Coin &coin = spent[i];
        const uint32_t height = coin.GetHeight();
        if (input.nFlags != 1 || coin.IsSpent() || height == MEMPOOL_HEIGHT ||
            height > candidate_height) {
            throw std::invalid_argument(
                "V2 spend projection requires confirmed or same-block coins");
        }
        const uint64_t creation_parent_mtp = height == 0
            ? 0
            : uint64_t(parent.GetAncestor(height - 1)->GetMedianTimePast());
        coins.push_back(ToV2Coin(input.prevout, coin, creation_parent_mtp));
    }
    return coins;
}
} // namespace node
