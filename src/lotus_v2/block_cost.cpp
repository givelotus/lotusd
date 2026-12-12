// Copyright (c) 2026 The Lotus developers
#include "block_cost.h"
#include <limits>
#include <stdexcept>
namespace lotus::v2 {
namespace {
    using Int = MonetaryInteger;
    void Require(bool v, const char *why) {
        if (!v) throw std::invalid_argument(why);
    }
    uint64_t Narrow(const Int &v) {
        Require(v >= 0 && v <= std::numeric_limits<uint64_t>::max(),
                "transaction linear cost width");
        return v.convert_to<uint64_t>();
    }
} // namespace
uint64_t TransactionLinearCost(uint64_t wire_bytes, VmCostUnits invocation) {
    Int vm = static_cast<uint64_t>(invocation >> 64);
    vm <<= 64;
    vm += static_cast<uint64_t>(invocation);
    return Narrow(Int(WIRE_BYTE_COST) * wire_bytes + vm);
}
} // namespace lotus::v2
