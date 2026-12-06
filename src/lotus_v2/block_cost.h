// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_BLOCK_COST_H
#define LOTUS_V2_BLOCK_COST_H
#include "monetary.h"
namespace lotus::v2 {
// Explicit development schedule, never launch defaults. Hash charges reserve
// 64 domain bytes per digest, plus base and payload bytes. State update charges
// conservatively cover 27 collapsed sparse-tree levels per key. Asset lookup uses
// a conservative quadratic comparison bound; no expected hash-table bound.
// This is an abstract development schedule, not calibrated/frozen P05 costs.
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
// The approved P05 schedule for L(tx): the weights of the resource pricing
// decision of 2026-11-18 with 2 cost units per wire byte. Hashes are charged
// per 64-byte block with 64 bytes reserved for the domain tag.
struct ScheduledCostProfile {
    uint64_t wire_byte = 2;
    uint64_t hash_block = 1;
    uint64_t invocation_base = 6; // per script invocation, beside its VM charge
    uint64_t coin_read = 64;      // one storage read to resolve a spent coin
    uint64_t coin_byte = 1;       // per byte of a resolved coin
    uint64_t key_read = 64;       // storage for one state-tree key update
    uint64_t key_levels = 27;     // tree levels reserved per key
    uint64_t path_match = 2;      // path and branch matching, per spend
    uint64_t asset_record = 1;    // per input, output and spend
    uint64_t mint_lookup = 2;
};
inline constexpr ScheduledCostProfile ApprovedCostSchedule{};
// One BIP340 check: the charge of an input that spends a legacy coin, which
// runs no VM script.
inline constexpr uint64_t SCHEDULED_LEGACY_INPUT_CHARGE = 210;
// L(tx) under a ScheduledCostProfile. `resolved` has one entry per input, the
// spent output for a spend and nothing otherwise. `invocation_cost` is the
// summed static VM charge of the transaction's script invocations
// (TransactionStaticInvocationCost). `wire_bytes` overrides the encoded length
// of `tx` for a transaction that travels in another serialization. Throws
// std::invalid_argument for a transaction or coin that does not encode.
uint64_t ScheduledTransactionLinearCost(const Transaction &tx,
                                        const TxProfile &profile,
                                        const ResolvedCoins &resolved,
                                        VmCostUnits invocation_cost,
                                        const ScheduledCostProfile &schedule,
                                        const uint64_t *wire_bytes = nullptr);
MonetaryInteger AuthenticatedEnvelopeCost(uint64_t frame_prefix_bytes,
                                          uint32_t count,
                                          const BlockCostProfile &cost);
} // namespace lotus::v2
#endif
