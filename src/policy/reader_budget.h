// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_READER_BUDGET_H
#define BITCOIN_POLICY_READER_BUDGET_H

#include <policy/policy.h>
#include <primitives/transaction.h>

#include <map>

/** Counts pending readers until the package is submitted or discarded. */
class PackageReaderBudget {
    std::map<COutPoint, size_t> pending;

public:
    bool Reserve(const COutPoint &coin, size_t waiting) {
        auto &count = pending[coin];
        if (waiting >= MAX_MEMPOOL_READERS_PER_COIN ||
            count >= MAX_MEMPOOL_READERS_PER_COIN - waiting) {
            return false;
        }
        ++count;
        return true;
    }
};

#endif // BITCOIN_POLICY_READER_BUDGET_H
