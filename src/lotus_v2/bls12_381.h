// Copyright (c) 2026 The Lotus developers
// BLS12-381 operations of the BLS_G1_MSM (f7) and BLS_PAIRING_CHECK (f8)
// opcodes, on the vendored blst library. Every input point is decoded
// strictly and checked to lie in the prime-order subgroup; every scalar is
// 32 little-endian bytes below the group order r. Inputs that fail any of
// these checks are refused with an error message; nothing is reduced or
// repaired.
#ifndef LOTUS_V2_BLS12_381_H
#define LOTUS_V2_BLS12_381_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace lotus::v2::bls12_381 {

constexpr size_t G1_BYTES = 48;
constexpr size_t G2_BYTES = 96;
constexpr size_t SCALAR_BYTES = 32;

using G1Bytes = std::array<uint8_t, G1_BYTES>;

// One term of a multi-scalar multiplication or one pair of a pairing
// product, as spans into the caller's operands. Sizes are checked.
struct MsmTerm {
    std::span<const uint8_t> point;
    std::span<const uint8_t> scalar;
};
struct PairingTerm {
    std::span<const uint8_t> g1;
    std::span<const uint8_t> g2;
};

// Whether `bytes` is a canonical compressed point of the prime-order
// subgroup (the point at infinity's one encoding, c0 then zeros, included).
bool IsValidG1(std::span<const uint8_t> bytes);
bool IsValidG2(std::span<const uint8_t> bytes);
// Whether `bytes` is 32 little-endian bytes of an integer below r.
bool IsValidScalar(std::span<const uint8_t> bytes);

// sum(s_i * P_i), compressed. False (with `error` set) if any point or
// scalar is not valid; the result is then unset. An empty sum is the point
// at infinity.
bool G1MultiScalarMul(std::span<const MsmTerm> terms, G1Bytes &result,
                      std::string &error);

// Whether prod e(P_i, Q_i) is the identity of the target group. False
// (with `error` set) if any point is not valid; `is_one` is then unset. A
// pair with a point at infinity contributes the identity; an empty product
// is the identity.
bool PairingProductIsOne(std::span<const PairingTerm> terms, bool &is_one,
                         std::string &error);

} // namespace lotus::v2::bls12_381

#endif // LOTUS_V2_BLS12_381_H
