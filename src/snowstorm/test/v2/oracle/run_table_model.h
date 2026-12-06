// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// §8.3: a second, independently written generator for the integer run table, and a
// slow exact-rational recursion to confirm it for small K. Its digest must equal the
// implementer's; neither generator may be derived from the other.
#pragma once
#include "common.h"
#include <map>
#include <optional>
#include <string>

namespace snowstorm_v2_oracle::run_table {
inline constexpr u32 S = 4;           // §8.3 score fraction bits.
inline constexpr u32 Q_BITS = 120;    // §8.3 Q=2^120.
inline constexpr u32 MAX_R = 4096;    // §8.3 feasibility.
inline constexpr u64 MAX_WORK = u64{1} << 42;
inline constexpr u64 NONE = UINT64_MAX;

struct Ratio {
    u64 num{};
    u64 den{1};
};
/** §8.3: min{y : Pr[Binomial(K,(1+beta)/2) >= y] < 1/2}, by exact comparison. */
u32 success_threshold(u32 k, Ratio beta);
/** §8.3: e'_K(y) = floor(2^s * -log2 Pr[Binomial(K,p0) >= y]), exact, for 0<=y<=K. */
u64 score(u32 k, Ratio beta, u32 y);

struct ScopeList {
    u32 run_max{};            ///< R, inclusive.
    std::vector<u64> t;       ///< T_r for r in 3..R; t[r-3]. NONE means no score qualifies.
    /** T_r lookup, or nullopt. */
    std::optional<u64> threshold(u32 r) const;
    /** §8.3: length and score are clamped at R by the caller; r<3 never qualifies. */
    bool qualifies(u64 r, u64 score_sum) const;
};
struct KEntry {
    u32 k{}, a{};
    std::vector<u32> e;       ///< e'_K(a..K), so e[y-a].
    ScopeList root, item;
    u64 work{};               ///< DP transitions spent on this K.
};
enum class Build : u8 { ok, invalid_argument, infeasible };
/** §8.3 steps 1-5 for one K. `work_limit` bounds the DP transitions for this call. */
Build build_k(u32 k, Ratio beta, Ratio epsilon, KEntry &out, u64 work_limit = MAX_WORK);

struct Table {
    Ratio beta, epsilon;
    u32 first_k{}, last_k{};
    std::vector<KEntry> entries;
    const KEntry *find(u32 k) const;
};
/** §8.3: table bytes: tag; s; beta and epsilon in lowest terms; first and last K; then per K
 * a, e'(a..K), root list, item list. s, the K bounds and a are u32 (CONTRACT-QUESTIONS Q1). */
Bytes canonical_bytes(const Table &table);
/** Bytes of one K's contribution, so a table can be assembled from parallel workers. */
Bytes canonical_entry(const KEntry &entry);
Hash32 digest(const Table &table);
std::string hex(ByteView bytes);

/** Exact-rational comparison for small K and small r: returns, for each attainable
 * score t at length r, the exact value of Q*G_r(t)= Q * 2^r * Pr[S_r >= t, all Y_i >= a]
 * as a pair of decimal strings is unnecessary, so the check is performed here:
 * true when every recursion value is an upper bound on the exact one, the excess is
 * at most the accumulated rounding, and T_r computed exactly agrees with `entry`,
 * except where the exact tail lies inside that rounding window. Slow. */
bool exact_rational_agrees(const KEntry &entry, Ratio beta, Ratio epsilon, u32 max_r, std::string &why);
} // namespace snowstorm_v2_oracle::run_table
