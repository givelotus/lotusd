// Copyright (c) 2026 The Lotus developers
// Prints L(tx) of the launch networks for check_reference.py.
//
// One transaction in hex per line on standard input. Each line prints
//   INVOCATION_COST LINEAR_COST
// or ERR.
#include "../block_cost.h"
#include "../vm.h"

#include <iostream>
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
            const std::vector<uint8_t> wire = Unhex(line);
            Transaction tx;
            std::string error;
            if (!DecodeTransaction(wire, DefaultTxProfile, tx, error))
                throw std::invalid_argument(error);
            VmCostUnits invocation = 0;
            if (!TransactionStaticInvocationCost(tx, DefaultTxProfile, vm,
                                                 cost, invocation, error))
                throw std::invalid_argument(error);
            std::cout << uint64_t(invocation) << ' '
                      << TransactionLinearCost(wire.size(), invocation)
                      << '\n';
        } catch (const std::exception &) {
            std::cout << "ERR\n";
        }
    }
    return 0;
}
