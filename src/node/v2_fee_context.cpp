// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fee_context.h>

#include <arith_uint256.h>
#include <blockindex.h>
#include <chain.h>
#include <coins.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/network_profile.h>
#include <lotus_v2/node_profile.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <txmempool.h>
#include <uint256.h>
#include <undo.h>
#include <validation.h>

#include <algorithm>
#include <map>
#include <stdexcept>

namespace node {
namespace {
bool IsV2SpendableOutput(const CTxOut &output) {
    return !output.scriptPubKey.IsUnspendable() &&
           (output.nFlags & lotus::v2::OUTPUT_FLAG_IS_BURN) == 0;
}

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

uint64_t NextByteFeeHeight(const CBlockIndex &parent,
                           uint64_t coinbase_maturity) {
    if (parent.nHeight < 0) {
        throw V2StateCacheError("V2 fee index parent has negative height");
    }
    return lotus::v2::FeeIndexAncestorHeight(uint64_t(parent.nHeight) + 1,
                                             coinbase_maturity);
}

const CBlockIndex &FeeIndexAncestor(const CBlockIndex &parent, uint64_t height) {
    const auto *ancestor = parent.GetAncestor(int32_t(height));
    if (!ancestor) {
        throw V2StateCacheError("V2 fee index ancestor is unavailable");
    }
    return *ancestor;
}

lotus::v2::FeeIndex HeaderFeeIndex(const CBlockIndex &ancestor,
                                 const lotus::v2::MonetaryProfile &profile) {
    return lotus::v2::SubsidyFeeIndex(
        profile, lotus::v2::GetV2BootstrapReserveAtHeight(ancestor.nHeight),
        HeaderWork(ancestor, profile));
}
} // namespace

V2TransactionFeeQuote
QuoteV2TransactionFee(const V2FeeContext &context,
                      const lotus::v2::Transaction &tx,
                      const lotus::v2::ChainId &chain_id,
                      const std::vector<lotus::v2::Coin> &resolved_spends) {
    if (!tx.inputs.empty() && tx.inputs.front().flags == 2) {
        throw std::invalid_argument("Coinbase has no standalone relay fee");
    }
    const auto priced = lotus::v2::PriceP05Transaction(
        tx, lotus::v2::DefaultTxProfile, chain_id, resolved_spends,
        NodeV2VmProfile(), NodeV2VmCost());
    const auto &profile = NodeV2MonetaryProfile();
    const auto cost = lotus::v2::TransactionEffectiveCost(
        priced.linear_costs.account_linear, profile);
    const auto tokens = std::count_if(
        tx.outputs.begin(), tx.outputs.end(),
        [](const lotus::v2::Output &output) { return output.HasToken(); });
    const auto fees = lotus::v2::QuoteIndexedWalletFee(
        priced.serialized_bytes, uint32_t(tokens), cost, /*base_cost=*/0,
        context.ema_block_cost, context.byte_index, context.candidate_index,
        profile);
    return {
        priced.serialized_bytes, cost, fees,
        std::max(lotus::v2::MonetaryInteger(fees.byte_fee), fees.token_burn)};
}

V2FeeContext GetV2FeeContext(const CBlockIndex &parent,
                            const lotus::v2::MonetaryState &parent_state,
                            uint64_t coinbase_maturity) {
    const uint64_t lag_height = NextByteFeeHeight(parent, coinbase_maturity);
    const auto &profile = NodeV2MonetaryProfile();
    if (parent_state.prev_work != HeaderWork(parent, profile)) {
        throw V2StateCacheError(
            "V2 fee index parent work does not match its header");
    }
    const auto candidate = lotus::v2::SubsidyFeeIndex(profile, parent_state);
    if (lag_height == uint64_t(parent.nHeight)) {
        return {candidate, candidate, parent_state.ema_block_cost, lag_height};
    }
    const auto byte_fee = HeaderFeeIndex(FeeIndexAncestor(parent, lag_height),
                                         profile);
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

lotus::v2::FeeIndex V2NextByteFeeIndex(const CBlockIndex &parent,
                                     uint64_t coinbase_maturity) {
    const uint64_t height = NextByteFeeHeight(parent, coinbase_maturity);
    return HeaderFeeIndex(FeeIndexAncestor(parent, height),
                          NodeV2MonetaryProfile());
}

uint64_t V2WindowByteFee(const CBlockIndex &parent,
                         const V2FeeContext &context,
                         uint64_t serialized_bytes,
                         uint64_t coinbase_maturity) {
    if (coinbase_maturity < V2_FEE_WINDOW_BLOCKS - 1) {
        throw V2StateCacheError("V2 byte-fee window extends beyond known headers");
    }
    const uint64_t next_height = NextByteFeeHeight(parent, coinbase_maturity);
    if (context.byte_fee_state_height != next_height) {
        throw V2StateCacheError("V2 byte-fee window context height mismatch");
    }
    const uint64_t last_height = lotus::v2::FeeIndexAncestorHeight(
        uint64_t(parent.nHeight) + V2_FEE_WINDOW_BLOCKS, coinbase_maturity);
    const auto &profile = NodeV2MonetaryProfile();
    uint64_t fee = lotus::v2::IndexedByteFee(serialized_bytes, context.byte_index,
                                            profile);
    if (last_height == next_height) return fee;

    // These lagged heights are consecutive. Price each distinct header once,
    // excluding the next block's index already supplied by the caller.
    const CBlockIndex *ancestor = &FeeIndexAncestor(parent, last_height);
    for (uint64_t height = last_height; height > next_height; --height) {
        if (!ancestor || ancestor->nHeight != int32_t(height)) {
            throw V2StateCacheError("V2 fee index ancestor is unavailable");
        }
        const auto index = HeaderFeeIndex(*ancestor, profile);
        fee = std::max(fee, lotus::v2::IndexedByteFee(serialized_bytes, index,
                                                     profile));
        ancestor = ancestor->pprev;
    }
    return fee;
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

uint64_t V2FeePerSpendableOutput(const CTransaction &tx, Amount fee) {
    if (!MoneyRange(fee)) {
        throw std::invalid_argument("V2 spendable output fee out of range");
    }
    if (tx.IsCoinBase()) return 0;
    return lotus::v2::ComputeTxFeePerSpendableOutput(
        static_cast<uint64_t>(fee / SATOSHI),
        std::count_if(tx.vout.begin(), tx.vout.end(), IsV2SpendableOutput));
}

std::vector<lotus::v2::P05PricedTransaction> PriceV2Block(
    const CBlock &block, const CBlockUndo &undo, std::span<const Amount> fees,
    const CBlockIndex &parent, const lotus::v2::VmProfile &vm_profile,
    const lotus::v2::VmCostProfile &preparation_cost) {
    if (parent.nHeight < 0 || !parent.phashBlock ||
        block.hashPrevBlock != parent.GetBlockHash()) {
        throw std::invalid_argument("V2 block pricing parent mismatch");
    }
    if (block.vtx.empty() || !block.vtx.front()->IsCoinBase() ||
        fees.size() != block.vtx.size() - 1 || undo.vtxundo.size() != fees.size()) {
        throw std::invalid_argument("V2 block prices require aligned undo and fees");
    }

    std::map<TxId, size_t> creators;
    std::vector<uint64_t> fee_shares(block.vtx.size());
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const CTransaction &tx = *block.vtx[i];
        if (tx.nVersion != 7) {
            throw std::domain_error(
                "P05 legacy transaction charge is unavailable");
        }
        if ((i != 0 && tx.IsCoinBase()) || !creators.emplace(tx.GetId(), i).second) {
            throw std::invalid_argument(
                "V2 block pricing transaction order or identity");
        }
        if (i != 0) fee_shares[i] = V2FeePerSpendableOutput(tx, fees[i - 1]);
    }

    const uint64_t height = uint64_t(parent.nHeight) + 1;
    const auto &chain_id = GetActiveV2ChainId();
    std::vector<lotus::v2::P05PricedTransaction> prices;
    prices.reserve(block.vtx.size());
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const CTransaction &tx = *block.vtx[i];
        std::vector<lotus::v2::Coin> resolved;
        if (i != 0) {
            const auto &spent = undo.vtxundo[i - 1].vprevout;
            resolved = V2ResolvedSpendCoins(tx, spent, parent);
            size_t spend_index = 0;
            for (size_t j = 0; j < tx.vin.size(); ++j) {
                const CTxIn &input = tx.vin[j];
                if (input.nFlags == 3) continue;
                auto &coin = resolved[spend_index++];
                const auto creator = creators.find(input.prevout.GetTxId());
                if (creator == creators.end()) {
                    if (coin.creation_height == height) {
                        throw std::invalid_argument(
                            "V2 same-block spend has no creator");
                    }
                    continue;
                }
                const size_t creator_index = creator->second;
                const auto &outputs = block.vtx[creator_index]->vout;
                const auto output_index = input.prevout.GetN();
                if (creator_index == 0 || coin.coinbase ||
                    coin.creation_height != height ||
                    output_index >= outputs.size() ||
                    !IsV2SpendableOutput(outputs[output_index]) ||
                    outputs[output_index] != spent[j].GetTxOut()) {
                    throw std::invalid_argument(
                        "V2 same-block spend disagrees with its creator");
                }
                // Outputs may have been staged before the creator was checked.
                coin.fee_per_output = fee_shares[creator_index];
                coin.expiration_height = lotus::v2::ComputeUtxoExpirationHeight(
                    height, coin.coinbase, coin.fee_per_output);
            }
        }
        prices.push_back(lotus::v2::PriceP05Transaction(
            tx.ToV2Transaction(), lotus::v2::DefaultTxProfile, chain_id,
            resolved, vm_profile, preparation_cost));
    }
    return prices;
}
} // namespace node
