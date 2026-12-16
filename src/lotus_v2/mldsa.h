// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// ML-DSA (FIPS 204) verification for the CHECKDATASIG profiles 4, 5 and 6,
// over the pinned pq-crystals reference code in vendor/mldsa.
#ifndef LOTUS_V2_MLDSA_H
#define LOTUS_V2_MLDSA_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace lotus::v2 {

enum class MlDsaParams {
    MlDsa44, // FIPS 204 Table 1, category 2
    MlDsa65, // category 3
    MlDsa87, // category 5
};

// FIPS 204 Table 2.
constexpr size_t MLDSA44_PUBLIC_KEY_BYTES = 1312;
constexpr size_t MLDSA44_SECRET_KEY_BYTES = 2560;
constexpr size_t MLDSA44_SIGNATURE_BYTES = 2420;
constexpr size_t MLDSA65_PUBLIC_KEY_BYTES = 1952;
constexpr size_t MLDSA65_SECRET_KEY_BYTES = 4032;
constexpr size_t MLDSA65_SIGNATURE_BYTES = 3309;
constexpr size_t MLDSA87_PUBLIC_KEY_BYTES = 2592;
constexpr size_t MLDSA87_SECRET_KEY_BYTES = 4896;
constexpr size_t MLDSA87_SIGNATURE_BYTES = 4627;

size_t MlDsaPublicKeyBytes(MlDsaParams);
size_t MlDsaSecretKeyBytes(MlDsaParams);
size_t MlDsaSignatureBytes(MlDsaParams);

// ML-DSA.Verify (FIPS 204 Algorithm 3), the pure variant: the message the
// signature covers is M' = 0x00 || len(ctx) || ctx || msg. Every public key
// of the right size decodes (pkDecode cannot fail), so the key is checked
// only for its size. A signature verifies only if it has exactly the
// parameter set's size, its hint encoding is canonical (HintBitUnpack,
// Algorithm 21: per-polynomial counts nondecreasing and at most omega,
// indices strictly increasing within a polynomial, unused positions zero),
// ||z||inf < gamma1 - beta, and the challenge matches. Returns false for a
// key of the wrong size, a context longer than 255 bytes, or any signature
// that does not verify.
bool MlDsaVerify(MlDsaParams, std::span<const uint8_t> public_key,
                 std::span<const uint8_t> message,
                 std::span<const uint8_t> context,
                 std::span<const uint8_t> signature);

// Key generation and signing, for tests and tools only: the node never
// signs. They draw their randomness (the key seed xi and the signing
// randomness rnd) from the source installed here; without one they abort.
// `fill` writes `len` bytes to `out`.
using MlDsaRandomSource = void (*)(uint8_t *out, size_t len);
void SetMlDsaRandomSource(MlDsaRandomSource);
void MlDsaKeypair(MlDsaParams, std::vector<uint8_t> &public_key,
                  std::vector<uint8_t> &secret_key);
std::vector<uint8_t> MlDsaSign(MlDsaParams, std::span<const uint8_t> secret_key,
                               std::span<const uint8_t> message,
                               std::span<const uint8_t> context);

} // namespace lotus::v2
#endif
