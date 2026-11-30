// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "common.h"
#include <bit>
#include <numeric>
#include <stdexcept>

namespace snowstorm_v2_oracle {
Hash32 sha256(ByteView input) {
    static constexpr u32 k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    const auto compress = [&](const u8 *block) {
        u32 w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = u32{block[4 * i]} << 24 | u32{block[4 * i + 1]} << 16 | u32{block[4 * i + 2]} << 8 | block[4 * i + 3];
        }
        for (int i = 16; i < 64; ++i) {
            const u32 s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const u32 s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], z = h[7];
        for (int i = 0; i < 64; ++i) {
            const u32 t1 = z + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            const u32 t2 = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            z = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += z;
    };
    std::size_t offset = 0;
    for (; input.size() - offset >= 64; offset += 64) compress(input.data() + offset);
    u8 tail[128]{};
    const std::size_t left = input.size() - offset;
    for (std::size_t i = 0; i < left; ++i) tail[i] = input[offset + i];
    tail[left] = 0x80;
    const std::size_t pad = left < 56 ? 64 : 128;
    const u64 bits = static_cast<u64>(input.size()) * 8;
    for (int i = 0; i < 8; ++i) tail[pad - 1 - i] = static_cast<u8>(bits >> (8 * i));
    compress(tail);
    if (pad == 128) compress(tail + 64);
    Hash32 out{};
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<u8>(h[i] >> (24 - 8 * j));
    }
    return out;
}

u64 siphash24(u64 k0, u64 k1, ByteView m) {
    u64 v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL;
    u64 v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
    const auto round = [&] {
        v0 += v1; v1 = std::rotl(v1, 13); v1 ^= v0; v0 = std::rotl(v0, 32);
        v2 += v3; v3 = std::rotl(v3, 16); v3 ^= v2;
        v0 += v3; v3 = std::rotl(v3, 21); v3 ^= v0;
        v2 += v1; v1 = std::rotl(v1, 17); v1 ^= v2; v2 = std::rotl(v2, 32);
    };
    std::size_t i = 0;
    for (; m.size() - i >= 8; i += 8) {
        u64 word = 0;
        for (int b = 0; b < 8; ++b) word |= u64{m[i + b]} << (8 * b);
        v3 ^= word; round(); round(); v0 ^= word;
    }
    u64 last = u64{static_cast<u8>(m.size())} << 56;
    for (std::size_t b = 0; b < m.size() - i; ++b) last |= u64{m[i + b]} << (8 * b);
    v3 ^= last; round(); round(); v0 ^= last;
    v2 ^= 0xff;
    round(); round(); round(); round();
    return v0 ^ v1 ^ v2 ^ v3;
}

u64 short_id(u64 k0, u64 k1, const Hash32 &tx_hash) {
    const u64 value = siphash24(k0, k1, tx_hash);
    return value == 0 ? 1 : value;
}

u64 SplitMix64::next() {
    state += 0x9e3779b97f4a7c15ULL;
    u64 z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
u64 SplitMix64::bounded(u64 n) {
    if (n == 0) throw std::invalid_argument("bounded(0)");
    // 2^64 mod n, computed without a 128-bit literal: (2^64-n) mod n.
    const u64 remainder = (0 - n) % n;
    for (;;) {
        const u64 u = next();
        // Reject u >= 2^64-r. For r==0 nothing is rejected; 2^64 is not representable.
        if (remainder == 0 || u < 0 - remainder) return u % n;
    }
}
std::vector<u32> draw_sample(SplitMix64 &rng, u32 population, u32 k) {
    if (k > population) throw std::invalid_argument("sample larger than population");
    std::vector<u32> positions(population);
    std::iota(positions.begin(), positions.end(), u32{0});
    for (u32 i = 0; i < k; ++i) std::swap(positions[i], positions[i + static_cast<u32>(rng.bounded(population - i))]);
    positions.resize(k);
    return positions;
}
Nonce16 draw_nonce(SplitMix64 &rng) {
    Nonce16 nonce{};
    for (int word = 0; word < 2; ++word) {
        const u64 value = rng.next();
        for (int b = 0; b < 8; ++b) nonce[8 * word + b] = static_cast<u8>(value >> (8 * b));
    }
    return nonce;
}
namespace {
u64 le64(const u8 *p) {
    u64 out = 0;
    for (int b = 0; b < 8; ++b) out |= u64{p[b]} << (8 * b);
    return out;
}
u64 domain_xor(const Nonce16 &nonce, u8 domain, std::span<const u64> ids) {
    const u64 k0 = le64(nonce.data()), k1 = le64(nonce.data() + 8);
    u64 out = 0;
    for (const u64 id : ids) {
        u8 message[9];
        message[0] = domain;
        for (int b = 0; b < 8; ++b) message[1 + b] = static_cast<u8>(id >> (8 * b));
        out ^= siphash24(k0, k1, ByteView(message, 9));
    }
    return out;
}
} // namespace
Proof16 candidate_proof(const Nonce16 &nonce, std::span<const u64> ids) {
    Proof16 proof{};
    for (u8 domain = 0; domain < 2; ++domain) {
        const u64 value = domain_xor(nonce, domain, ids);
        for (int b = 0; b < 8; ++b) proof[8 * domain + b] = static_cast<u8>(value >> (8 * b));
    }
    return proof;
}
u64 basis_check(const Nonce16 &nonce, std::span<const u64> ids) { return domain_xor(nonce, 2, ids); }
} // namespace snowstorm_v2_oracle
