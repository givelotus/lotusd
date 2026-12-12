// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_BLOCK_COST_H
#define LOTUS_V2_BLOCK_COST_H
#include "monetary.h"
namespace lotus::v2 {
// Cost units charged per byte of a transaction as it travels.
inline constexpr uint64_t WIRE_BYTE_COST = 2;
// L(tx) on the launch networks, the whole of it: WIRE_BYTE_COST for each of
// the transaction's `wire_bytes`, plus `invocation_cost`, the summed static
// charge of the scripts it reveals (TransactionStaticInvocationCost). Both
// are read from the transaction alone; the coins it spends play no part.
// Throws std::invalid_argument if the sum does not fit 64 bits.
uint64_t TransactionLinearCost(uint64_t wire_bytes,
                               VmCostUnits invocation_cost);
} // namespace lotus::v2
#endif
