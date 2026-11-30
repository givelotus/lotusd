// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/types.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
namespace snowstorm::v2::detail {
/** FIPS 180-4, for table identities (§§6.8, 8.3); the core has no other use for a hash. */
class Sha256 {
    std::array<std::uint32_t, 8> h_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<Byte, 64> block_{};
    std::size_t fill_{};
    std::uint64_t length_{};
    void compress() noexcept {
        static constexpr std::array<std::uint32_t, 64> K{
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = std::uint32_t{block_[i * 4]} << 24 | std::uint32_t{block_[i * 4 + 1]} << 16 |
                   std::uint32_t{block_[i * 4 + 2]} << 8 | block_[i * 4 + 3];
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const auto s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        auto s = h_;
        for (std::size_t i = 0; i < 64; ++i) {
            const auto t1 = s[7] + (std::rotr(s[4], 6) ^ std::rotr(s[4], 11) ^ std::rotr(s[4], 25)) +
                ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
            const auto t2 = (std::rotr(s[0], 2) ^ std::rotr(s[0], 13) ^ std::rotr(s[0], 22)) +
                ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s = {t1 + t2, s[0], s[1], s[2], s[3] + t1, s[4], s[5], s[6]};
        }
        for (std::size_t i = 0; i < 8; ++i) h_[i] += s[i];
    }
public:
    void update(const Byte *data, std::size_t size) noexcept {
        length_ += size;
        while (size != 0) {
            const auto chunk = std::min(size, block_.size() - fill_);
            std::memcpy(block_.data() + fill_, data, chunk);
            fill_ += chunk; data += chunk; size -= chunk;
            if (fill_ == block_.size()) { compress(); fill_ = 0; }
        }
    }
    template <typename UInt> void integer(UInt value) noexcept {
        std::array<Byte, sizeof(UInt)> bytes{};
        for (std::size_t i = 0; i < sizeof(UInt); ++i) bytes[i] = static_cast<Byte>(value >> (8 * i));
        update(bytes.data(), bytes.size());
    }
    std::array<Byte, 32> finish() noexcept {
        const auto bits = length_ * 8;
        const Byte marker = 0x80;
        update(&marker, 1);
        const Byte zero = 0;
        while (fill_ != 56) update(&zero, 1);
        std::array<Byte, 8> size{};
        for (std::size_t i = 0; i < 8; ++i) size[i] = static_cast<Byte>(bits >> (56 - 8 * i));
        update(size.data(), size.size());
        std::array<Byte, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            for (std::size_t j = 0; j < 4; ++j) out[i * 4 + j] = static_cast<Byte>(h_[i] >> (24 - 8 * j));
        }
        return out;
    }
};
} // namespace snowstorm::v2::detail
