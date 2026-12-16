// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mldsa.h"

#include <atomic>
#include <cstdlib>
#include <stdexcept>

extern "C" {
// vendor/mldsa/ref/api.h, the three parameter sets built (DILITHIUM_MODE
// 2, 3 and 5), declared here per mode.
#define LOTUS_MLDSA_DECLARE(mode)                                              \
    int pqcrystals_dilithium##mode##_ref_keypair(uint8_t *pk, uint8_t *sk);    \
    int pqcrystals_dilithium##mode##_ref_signature(                           \
        uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,          \
        const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);                \
    int pqcrystals_dilithium##mode##_ref_verify(                              \
        const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,     \
        const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
LOTUS_MLDSA_DECLARE(2)
LOTUS_MLDSA_DECLARE(3)
LOTUS_MLDSA_DECLARE(5)
#undef LOTUS_MLDSA_DECLARE
// The vendored code's randombytes(), renamed at compile time. Only key
// generation and signing call it.
void lotus_mldsa_randombytes(uint8_t *out, size_t outlen);
}

namespace lotus::v2 {
namespace {
std::atomic<MlDsaRandomSource> random_source{nullptr};
} // namespace
} // namespace lotus::v2

extern "C" void lotus_mldsa_randombytes(uint8_t *out, size_t outlen) {
    const auto source = lotus::v2::random_source.load();
    if (!source) std::abort();
    source(out, outlen);
}

namespace lotus::v2 {

namespace {
// One parameter set: its sizes (FIPS 204 Table 2) and the vendored code
// compiled for it.
struct MlDsaSet {
    size_t public_key, secret_key, signature;
    int (*keypair)(uint8_t *, uint8_t *);
    int (*sign)(uint8_t *, size_t *, const uint8_t *, size_t, const uint8_t *,
                size_t, const uint8_t *);
    int (*verify)(const uint8_t *, size_t, const uint8_t *, size_t,
                  const uint8_t *, size_t, const uint8_t *);
};
const MlDsaSet &Set(MlDsaParams p) {
    static const MlDsaSet sets[] = {
        {MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SECRET_KEY_BYTES,
         MLDSA44_SIGNATURE_BYTES, pqcrystals_dilithium2_ref_keypair,
         pqcrystals_dilithium2_ref_signature, pqcrystals_dilithium2_ref_verify},
        {MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SECRET_KEY_BYTES,
         MLDSA65_SIGNATURE_BYTES, pqcrystals_dilithium3_ref_keypair,
         pqcrystals_dilithium3_ref_signature, pqcrystals_dilithium3_ref_verify},
        {MLDSA87_PUBLIC_KEY_BYTES, MLDSA87_SECRET_KEY_BYTES,
         MLDSA87_SIGNATURE_BYTES, pqcrystals_dilithium5_ref_keypair,
         pqcrystals_dilithium5_ref_signature, pqcrystals_dilithium5_ref_verify},
    };
    return sets[size_t(p)];
}
} // namespace

size_t MlDsaPublicKeyBytes(MlDsaParams p) { return Set(p).public_key; }
size_t MlDsaSecretKeyBytes(MlDsaParams p) { return Set(p).secret_key; }
size_t MlDsaSignatureBytes(MlDsaParams p) { return Set(p).signature; }

bool MlDsaVerify(MlDsaParams p, std::span<const uint8_t> public_key,
                 std::span<const uint8_t> message,
                 std::span<const uint8_t> context,
                 std::span<const uint8_t> signature) {
    if (public_key.size() != MlDsaPublicKeyBytes(p) ||
        signature.size() != MlDsaSignatureBytes(p) || context.size() > 255)
        return false;
    return Set(p).verify(signature.data(), signature.size(), message.data(),
                         message.size(), context.data(), context.size(),
                         public_key.data()) == 0;
}

void SetMlDsaRandomSource(MlDsaRandomSource source) {
    random_source.store(source);
}

void MlDsaKeypair(MlDsaParams p, std::vector<uint8_t> &public_key,
                  std::vector<uint8_t> &secret_key) {
    public_key.assign(MlDsaPublicKeyBytes(p), 0);
    secret_key.assign(MlDsaSecretKeyBytes(p), 0);
    if (Set(p).keypair(public_key.data(), secret_key.data()) != 0)
        throw std::runtime_error("ML-DSA key generation failed");
}

std::vector<uint8_t> MlDsaSign(MlDsaParams p,
                               std::span<const uint8_t> secret_key,
                               std::span<const uint8_t> message,
                               std::span<const uint8_t> context) {
    if (secret_key.size() != MlDsaSecretKeyBytes(p) || context.size() > 255)
        throw std::invalid_argument("ML-DSA secret key or context size");
    std::vector<uint8_t> signature(MlDsaSignatureBytes(p));
    size_t length = 0;
    if (Set(p).sign(signature.data(), &length, message.data(), message.size(),
             context.data(), context.size(), secret_key.data()) != 0 ||
        length != signature.size())
        throw std::runtime_error("ML-DSA signing failed");
    return signature;
}

} // namespace lotus::v2
