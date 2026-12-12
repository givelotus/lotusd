// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_POOL_PAYOUT_H
#define BITCOIN_NODE_POOL_PAYOUT_H

#include <consensus/amount.h>
#include <lotus_v2/output.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

/**
 * Whom a block of the mining pool pays.
 *
 * The pool pays its workers in the coinbase of each block it finds and keeps
 * no account of anyone: nothing is owed and nothing is held. A coinbase has
 * room for fewer outputs than a pool may have workers, so a block pays the
 * most recent shares, as many recipients as fit.
 */
namespace lotus::v2::node {

/** Who a worker payout goes to: the branch root of its one-leaf output. */
using PoolPayee = Hash32;

/** A share of the PPLNS window: who it pays and its difficulty. */
struct PoolShare {
    PoolPayee payee{};
    //! At most 2^48, so that a window's weights sum without overflow.
    uint64_t weight{0};
};

/** What a pool block pays one recipient of its payout window. */
struct PoolPayment {
    PoolPayee payee{};
    //! Zero for a recipient that gets no output.
    Amount amount{Amount::zero()};

    friend bool operator==(const PoolPayment &a, const PoolPayment &b) {
        return a.payee == b.payee && a.amount == b.amount;
    }
};

/**
 * How many worker outputs a pool coinbase has room for.
 *
 * @param base_size      the coinbase's size with its required outputs only
 * @param required_count how many outputs that is
 * @param output_size    the size of one worker output
 */
size_t PoolWorkerOutputCapacity(uint64_t base_size, size_t required_count,
                                uint64_t output_size);

/**
 * The one rule for whom a pool block pays, and how much.
 *
 * Nothing is paid when the reward is below the dust limit, when no worker
 * output fits, or when the window has no weight.
 *
 * Recipients: the window is walked from its newest share backwards, and the
 * walk stops before the share that would add recipient max_outputs + 1. The
 * shares walked are the payout window; when every recipient fits it is the
 * whole window.
 *
 * Credit: each recipient gets floor(reward * weight / total weight), by the
 * weight of its shares in the payout window. A credit below the dust limit
 * is not paid.
 *
 * Remainder: the atoms not paid by that, whether left over by the division
 * or below the dust limit, go to the recipient with the greatest weight
 * (the lowest payee of equals).
 *
 * There is one payment for each recipient, ordered by payee and at most
 * max_outputs of them. Each is zero or at least the dust limit, and they
 * sum to the reward.
 *
 * @param window the PPLNS window, oldest share first
 */
std::vector<PoolPayment> ComputePoolPayments(std::span<const PoolShare> window,
                                             Amount reward, size_t max_outputs,
                                             Amount dust);

} // namespace lotus::v2::node

#endif // BITCOIN_NODE_POOL_PAYOUT_H
