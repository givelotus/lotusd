// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <cstdint>
namespace snowstorm::v2::detail {
/** §§1.4, 4.2: one SplitMix64 output. The only randomness source of the core. */
inline std::uint64_t splitmix64(std::uint64_t &state) noexcept {
    state += 0x9e3779b97f4a7c15ULL;
    auto z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
/** §1.4: rejects u >= 2^64-(2^64 mod n) and returns u mod n. Requires n>=1. */
inline std::uint64_t bounded(std::uint64_t &state, std::uint64_t n) noexcept {
    const auto remainder = (~n + 1) % n;  // 2^64 mod n.
    for (;;) {
        const auto u = splitmix64(state);
        // With remainder 0 nothing is rejected, because the bound is 2^64 itself.
        if (remainder == 0 || u < std::uint64_t{0} - remainder) return u % n;
    }
}
} // namespace snowstorm::v2::detail
