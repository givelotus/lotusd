// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_V2_STATE_RETENTION_H
#define BITCOIN_PRIMITIVES_V2_STATE_RETENTION_H

#include <cstddef>
#include <cstdint>

/**
 * How much memory the node's cache of V2 block states may hold.
 *
 * A cached state shares its tree with its parent except for the paths its
 * block changed, and keeps that block's change lists. Counting states alone
 * bounds nothing: 64 states of 100,000-transaction blocks hold gigabytes.
 * Each cached state is charged an estimate of what it holds beyond its
 * parent, and the oldest states are evicted (written to disk first if they
 * are not there) while the total is over the budget.
 */

/** Default budget for the cached V2 states, in bytes. */
static constexpr uint64_t DEFAULT_V2_STATE_CACHE_BYTES{512ull << 20};

/** At least this many states stay cached whatever their size: the tip and
 *  the parent a reorganization or the next block needs first. */
static constexpr size_t MIN_CACHED_V2_STATES{2};

/**
 * The estimated bytes a state holds beyond its parent: `erased` spent
 * outpoints and `inserted` new coins in its change lists, and the tree
 * nodes the changes created in a tree of `coins` coins (a path from the
 * root to each change, shared above the depth where changes spread out).
 */
uint64_t EstimateV2StateRetainedBytes(uint64_t erased, uint64_t inserted, uint64_t coins);

/**
 * Bytes held outside the cache that count against the same budget: the
 * whole tree the fast-sync server keeps for peers (charged as a state of
 * all its coins inserted). The cache then holds less.
 */
void SetV2StateServedBytes(uint64_t bytes);
uint64_t GetV2StateServedBytes();

/** The budget (set by -v2statecachebytes; tests set it directly). */
void SetV2StateCacheBudget(uint64_t bytes);
uint64_t GetV2StateCacheBudget();

#endif // BITCOIN_PRIMITIVES_V2_STATE_RETENTION_H
