// Copyright (c) 2026 The Lotus developers
// Prints L(tx) under the approved P05 schedule for check_reference.py.
//
// One row per line on standard input:
//   TX_HEX N COIN_1 ... COIN_N
// where COIN_i is the coin output spent by input i in hex (EncodeCoinOutput),
// or "-" for an input that spends nothing. Each row prints
//   INVOCATION_COST LINEAR_COST
// or ERR.
#include "../block_cost.h"
#include "../vm.h"

#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace lotus::v2;

namespace {
std::vector<uint8_t> Unhex(const std::string &text) {
    if (text.size() % 2) throw std::invalid_argument("odd hex");
    std::vector<uint8_t> out;
    for (size_t i = 0; i < text.size(); i += 2)
        out.push_back(uint8_t(std::stoul(text.substr(i, 2), nullptr, 16)));
    return out;
}
} // namespace

int main() {
    const VmProfile vm{8192, 64, 8192, 1000, 1000, 1 << 20, 64, 1000000};
    const VmCostProfile cost = ApprovedVmCostProfile(VmCostUnits(1) << 22);
    std::string line;
    while (std::getline(std::cin, line)) {
        try {
            std::istringstream in(line);
            std::string tx_hex;
            size_t count;
            if (!(in >> tx_hex >> count)) throw std::invalid_argument("row");
            Transaction tx;
            std::string error;
            if (!DecodeTransaction(Unhex(tx_hex), DefaultTxProfile, tx, error))
                throw std::invalid_argument(error);
            ResolvedCoins resolved(count);
            for (size_t i = 0; i < count; ++i) {
                std::string coin;
                if (!(in >> coin)) throw std::invalid_argument("row");
                if (coin == "-") continue;
                Output output;
                if (!DecodeCoinOutput(Unhex(coin), output, error))
                    throw std::invalid_argument(error);
                resolved[i] = std::move(output);
            }
            VmCostUnits invocation = 0;
            if (!TransactionStaticInvocationCost(
                    tx, DefaultTxProfile, resolved, vm, cost,
                    SCHEDULED_LEGACY_INPUT_CHARGE, invocation, error))
                throw std::invalid_argument(error);
            std::cout << uint64_t(invocation) << ' '
                      << ScheduledTransactionLinearCost(
                             tx, DefaultTxProfile, resolved, invocation,
                             ApprovedCostSchedule)
                      << '\n';
        } catch (const std::exception &) {
            std::cout << "ERR\n";
        }
    }
    return 0;
}
