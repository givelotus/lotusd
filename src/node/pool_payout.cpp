// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/pool_payout.h>

#include <arith_uint256.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/transaction.h>

#include <algorithm>
#include <map>

namespace lotus::v2::node {

size_t PoolWorkerOutputCapacity(uint64_t base_size, size_t required_count,
                                uint64_t output_size) {
    // The output count is one byte in base_size and three from 253 outputs.
    const uint64_t fixed = base_size + 2;
    if (output_size == 0 || fixed >= MAX_COINBASE_BYTES ||
        required_count >= MAX_TX_OUTPUTS) {
        return 0;
    }
    return size_t(std::min<uint64_t>((MAX_COINBASE_BYTES - fixed) / output_size,
                                     MAX_TX_OUTPUTS - required_count));
}

std::vector<PoolPayment> ComputePoolPayments(std::span<const PoolShare> window,
                                             Amount reward, size_t max_outputs,
                                             Amount dust) {
    if (reward <= Amount::zero() || reward < dust || max_outputs == 0) {
        return {};
    }

    // Recipients, and the weight of each in the payout window.
    std::map<PoolPayee, uint64_t> weights;
    uint64_t total_weight = 0;
    for (auto share = window.rbegin(); share != window.rend(); ++share) {
        if (weights.size() == max_outputs && !weights.contains(share->payee)) {
            break;
        }
        weights[share->payee] += share->weight;
        total_weight += share->weight;
    }
    if (total_weight == 0) {
        return {};
    }

    // The recipient of the remainder: the first of the greatest weight.
    const PoolPayee *greatest = nullptr;
    uint64_t greatest_weight = 0;
    for (const auto &[payee, weight] : weights) {
        if (weight > greatest_weight) {
            greatest_weight = weight;
            greatest = &payee;
        }
    }

    // Credit. The recipient of the remainder has the greatest credit, so
    // with the remainder it is paid at least the dust limit.
    std::vector<PoolPayment> payments;
    PoolPayment *remainder_to = nullptr;
    Amount paid = Amount::zero();
    payments.reserve(weights.size());
    for (const auto &[payee, weight] : weights) {
        arith_uint256 scaled{uint64_t(reward / SATOSHI)};
        scaled *= arith_uint256{weight};
        scaled /= arith_uint256{total_weight};
        const Amount credit = int64_t(scaled.GetLow64()) * SATOSHI;
        const bool pay = credit >= dust || &payee == greatest;
        payments.push_back({payee, pay ? credit : Amount::zero()});
        paid += payments.back().amount;
        if (&payee == greatest) {
            remainder_to = &payments.back();
        }
    }
    remainder_to->amount += reward - paid;
    return payments;
}

} // namespace lotus::v2::node
