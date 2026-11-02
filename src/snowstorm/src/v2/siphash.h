// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <bit>
#include <cstdint>
namespace snowstorm::v2::detail {
/** SipHash-2-4 of the fixed 9-byte message `domain || LE64(x)` (§6.3). Proofs hash this
 * message once per candidate, so it has its own allocation-free form. */
inline std::uint64_t siphash_domain_id(std::uint64_t k0, std::uint64_t k1, std::uint8_t domain,
                                       std::uint64_t x) noexcept {
    std::uint64_t a = 0x736f6d6570736575ULL ^ k0, b = 0x646f72616e646f6dULL ^ k1;
    std::uint64_t c = 0x6c7967656e657261ULL ^ k0, d = 0x7465646279746573ULL ^ k1;
    const auto round = [&] {
        a += b; b = std::rotl(b, 13); b ^= a; a = std::rotl(a, 32);
        c += d; d = std::rotl(d, 16); d ^= c;
        a += d; d = std::rotl(d, 21); d ^= a;
        c += b; b = std::rotl(b, 17); b ^= c; c = std::rotl(c, 32);
    };
    const auto compress = [&](std::uint64_t word) { d ^= word; round(); round(); a ^= word; };
    compress(std::uint64_t{domain} | (x << 8));
    compress((x >> 56) | (std::uint64_t{9} << 56));
    c ^= 0xff;
    round(); round(); round(); round();
    return a ^ b ^ c ^ d;
}
} // namespace snowstorm::v2::detail
