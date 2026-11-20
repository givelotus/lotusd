// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_BLOCK_COST_H
#define LOTUS_V2_BLOCK_COST_H
#include "monetary.h"

#include <span>

namespace lotus::v2 {
// Explicit development schedule, never launch defaults. Hash charges reserve
// 64 domain bytes per digest, plus base and payload bytes. State update charges
// conservatively cover 27 collapsed sparse-tree levels per key. Asset lookup uses
// a conservative quadratic comparison bound; no expected hash-table bound.
// This is an abstract development schedule, not calibrated/frozen resource costs.
// Oracle view copying/rebuilding and repeated checks of authenticated ancestor
// headers are bookkeeping outside this model. Their implementation overhead
// remains an uncalibrated measurement gap, not a resource-safety claim.
struct BlockCostProfile {
    uint64_t hash_base;
    uint64_t hash_byte;
    uint64_t resolve_byte;
    uint64_t asset_comparison;
};
struct TransactionCosts {
    uint64_t account_linear = 0;
    uint64_t enforce_linear = 0;
};
// Genesis allocation only: authenticated VM charge is shared by both views.
// Extensions must supply separate authenticated accounting/execution engines
// before they can use this acceptance boundary (no caller cost override).
TransactionCosts
AuthenticatedTransactionCosts(const Transaction &tx, const TxProfile &profile,
                              const DevelopmentUtxoView &view, uint64_t height,
                              uint64_t parent_mtp, VmCostUnits invocation_cost,
                              const BlockCostProfile &cost);
// Same arithmetic over the validated transaction's resolved spends, in input
// order with mint/coinbase inputs omitted. This avoids backend reads or a
// complete UTXO map in the persistent connector. Reject mismatched records.
TransactionCosts AuthenticatedTransactionCostsResolved(
    const Transaction &tx, const TxProfile &profile,
    const std::vector<Coin> &resolved_spends, uint64_t height,
    uint64_t parent_mtp, VmCostUnits invocation_cost,
    const BlockCostProfile &cost,
    const uint64_t *precomputed_wire_bytes = nullptr);
MonetaryInteger AuthenticatedEnvelopeCost(uint64_t frame_prefix_bytes,
                                          uint32_t count,
                                          const BlockCostProfile &cost);
// An independently computed sum of the frozen P05 script-size bounds,
// including structural bytes but excluding the 6 cu witness setup. A legacy
// bridge verification, when present, contributes its own schedule charge
// to this total. Development VM charges do not satisfy this input contract.
struct P05InvocationCost {
    VmCostUnits script_and_bridge{};
};

// Prices a framed V2 transaction against the approved outer schedule and the
// supplied invocation bounds. Resolved coins must be authenticated, in spend
// input order, with mint and coinbase inputs omitted. The length cache, when
// provided, must come from validation of this transaction's canonical wire.
uint64_t P05TransactionLinearCost(
    const Transaction &tx, const TxProfile &profile,
    const std::vector<Coin> &resolved_spends, P05InvocationCost invocation,
    const uint64_t *precomputed_wire_bytes = nullptr);

MonetaryInteger P05EnvelopeCost(uint64_t frame_prefix_bytes, uint32_t count);

struct P05PricedTransaction {
    uint64_t serialized_bytes;
    TransactionCosts linear_costs;
};

// Prices a canonical V2 transaction against authenticated spends in input
// order, omitting mint and coinbase slots. Preparation authenticates the
// selected witnesses without executing them. A legacy bridge has no approved
// price here and raises std::domain_error. Both genesis cost views coincide.
P05PricedTransaction PriceP05Transaction(
    const Transaction &tx, const TxProfile &profile, const ChainId &chain_id,
    const std::vector<Coin> &resolved_spends, const VmProfile &vm_profile,
    const VmCostProfile &preparation_cost);

struct P05BlockCosts {
    uint64_t frame_prefix_bytes;
    uint64_t account_cost;
    uint64_t enforce_cost;
    uint64_t enforce_own_cost;
};

// Aggregate checked transaction prices in block order, with coinbase first.
P05BlockCosts ComputeP05BlockCosts(
    std::span<const P05PricedTransaction> transactions,
    const MonetaryProfile &profile);
} // namespace lotus::v2
#endif
