// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_V2_FEE_CONTEXT_H
#define BITCOIN_NODE_V2_FEE_CONTEXT_H

#include <consensus/amount.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>

#include <cstdint>
#include <span>
#include <vector>

class CBlock;
class CBlockIndex;
class CBlockUndo;
class Coin;
class COutPoint;
class CTransaction;

namespace node {
struct V2FeeContext {
    lotus::v2::FeeIndex candidate_index;
    lotus::v2::FeeIndex byte_index;
    uint64_t ema_block_cost;
    uint64_t byte_fee_state_height;
};

struct V2TransactionFeeQuote {
    uint64_t serialized_bytes;
    uint64_t transaction_cost;
    lotus::v2::WalletFeeQuote fees;
    lotus::v2::MonetaryInteger consensus_floor;
};

// Standalone indexed relay pricing. The caller selects the active indexed
// profile and supplies its fee context and authenticated coins in spend order.
// Mint inputs carry witnesses and do not have a coin. Pricing does not execute
// scripts and does not depend on the transaction's current paid fee.
V2TransactionFeeQuote
QuoteV2TransactionFee(const V2FeeContext &context,
                      const lotus::v2::Transaction &tx,
                      const lotus::v2::ChainId &chain_id,
                      const std::vector<lotus::v2::Coin> &resolved_spends);

// The caller authenticates parent_state to this parent and supplies its fully
// indexed ancestry. Only that branch's headers are needed for the lagged fee.
V2FeeContext GetV2FeeContext(const CBlockIndex &parent,
                            const lotus::v2::MonetaryState &parent_state,
                            uint64_t coinbase_maturity);

// Authenticate a locally loaded snapshot against the same parent header
// before deriving a quote. Indexed previews require a committed state root.
V2FeeContext GetV2FeeContext(const CBlockIndex &parent,
                            const lotus::v2::Hash &utxo_root,
                            const lotus::v2::MonetaryState &parent_state,
                            uint64_t coinbase_maturity);

// Derive the next block's lagged byte-fee index from the parent branch alone.
lotus::v2::FeeIndex V2NextByteFeeIndex(const CBlockIndex &parent,
                                     uint64_t coinbase_maturity);

inline constexpr uint64_t V2_FEE_WINDOW_BLOCKS = 6;

// Maximum exact byte fee across the next six candidate heights. The context
// must belong to this parent. Maturity must put every lagged index on its
// known ancestry.
uint64_t V2WindowByteFee(const CBlockIndex &parent,
                         const V2FeeContext &context,
                         uint64_t serialized_bytes,
                         uint64_t coinbase_maturity);

lotus::v2::Coin ToV2Coin(const COutPoint &outpoint, const Coin &coin,
                        uint64_t creation_parent_mtp);

// The caller supplies authenticated coins aligned with the transaction's inputs
// and a fully indexed candidate parent. Same-block coins must already have their
// final lifetime metadata. Mint slots are omitted from the result.
std::vector<lotus::v2::Coin>
V2ResolvedSpendCoins(const CTransaction &tx, std::span<const Coin> spent,
                     const CBlockIndex &parent);

uint64_t V2FeePerSpendableOutput(const CTransaction &tx, Amount fee);

// The caller supplies authenticated undo and checked ordinary fees in block
// order, excluding coinbase. Undo slots align to vin, including mint slots.
// Returns transaction prices in body order, including coinbase first.
std::vector<lotus::v2::P05PricedTransaction> PriceV2Block(
    const CBlock &block, const CBlockUndo &undo, std::span<const Amount> fees,
    const CBlockIndex &parent, const lotus::v2::VmProfile &vm_profile,
    const lotus::v2::VmCostProfile &preparation_cost);
} // namespace node

#endif // BITCOIN_NODE_V2_FEE_CONTEXT_H
