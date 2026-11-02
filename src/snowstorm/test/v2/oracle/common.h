// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Primitive helpers for the contract v4.1 oracles. Every file in this directory is
// written from the normative span alone: nothing here includes a production header
// or links node code, so these models cannot inherit an implementation defect.
#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace snowstorm_v2_oracle {
using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using u128 = unsigned __int128;
using Bytes = std::vector<u8>;
using ByteView = std::span<const u8>;
using Hash32 = std::array<u8, 32>;
using Nonce16 = std::array<u8, 16>;
using Proof16 = std::array<u8, 16>;

/** FIPS 180-4 SHA-256. */
Hash32 sha256(ByteView data);
/** SipHash-2-4 with key (k0,k1). */
u64 siphash24(u64 k0, u64 k1, ByteView data);
/** §3.2: SipHash-2-4 of the canonical 32-byte tx hash; a zero result maps to one. */
u64 short_id(u64 k0, u64 k1, const Hash32 &tx_hash);

/** §§1.4,4.2: the only randomness source. */
struct SplitMix64 {
    u64 state{};
    u64 next();
    /** §1.4: draw u, reject u >= 2^64-(2^64 mod n), return u mod n. Requires n>=1. */
    u64 bounded(u64 n);
};
/** §8.1: partial Fisher-Yates over positions [0,population): for i in 0..k-1, swap
 * position i with i+bounded(population-i). Output is in selection order. */
std::vector<u32> draw_sample(SplitMix64 &rng, u32 population, u32 k);
/** §6.3: a slot nonce: two consecutive generator outputs, each little-endian. */
Nonce16 draw_nonce(SplitMix64 &rng);
/** §6.3: the two-domain proof over distinct candidate IDs, order independent. */
Proof16 candidate_proof(const Nonce16 &nonce, std::span<const u64> distinct_ids);
/** §6.2: domain-2 XOR over the raw set, read as a little-endian u64. */
u64 basis_check(const Nonce16 &nonce, std::span<const u64> distinct_ids);
} // namespace snowstorm_v2_oracle
