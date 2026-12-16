// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "mldsa.h"

#include <atomic>
#include <cstdlib>
#include <stdexcept>

extern "C" {
// vendor/mldsa/ref/api.h, the two parameter sets built (DILITHIUM_MODE 2
// and 3). Declared here rather than included: api.h declares mode 5 too,
// which is not built.
int pqcrystals_dilithium2_ref_keypair(uint8_t *pk, uint8_t *sk);
int pqcrystals_dilithium2_ref_signature(uint8_t *sig, size_t *siglen,
                                        const uint8_t *m, size_t mlen,
                                        const uint8_t *ctx, size_t ctxlen,
                                        const uint8_t *sk);
int pqcrystals_dilithium2_ref_verify(const uint8_t *sig, size_t siglen,
                                     const uint8_t *m, size_t mlen,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *pk);
int pqcrystals_dilithium3_ref_keypair(uint8_t *pk, uint8_t *sk);
int pqcrystals_dilithium3_ref_signature(uint8_t *sig, size_t *siglen,
                                        const uint8_t *m, size_t mlen,
                                        const uint8_t *ctx, size_t ctxlen,
                                        const uint8_t *sk);
int pqcrystals_dilithium3_ref_verify(const uint8_t *sig, size_t siglen,
                                     const uint8_t *m, size_t mlen,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *pk);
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

size_t MlDsaPublicKeyBytes(MlDsaParams p) {
    return p == MlDsaParams::MlDsa44 ? MLDSA44_PUBLIC_KEY_BYTES
                                     : MLDSA65_PUBLIC_KEY_BYTES;
}
size_t MlDsaSecretKeyBytes(MlDsaParams p) {
    return p == MlDsaParams::MlDsa44 ? MLDSA44_SECRET_KEY_BYTES
                                     : MLDSA65_SECRET_KEY_BYTES;
}
size_t MlDsaSignatureBytes(MlDsaParams p) {
    return p == MlDsaParams::MlDsa44 ? MLDSA44_SIGNATURE_BYTES
                                     : MLDSA65_SIGNATURE_BYTES;
}

bool MlDsaVerify(MlDsaParams p, std::span<const uint8_t> public_key,
                 std::span<const uint8_t> message,
                 std::span<const uint8_t> context,
                 std::span<const uint8_t> signature) {
    if (public_key.size() != MlDsaPublicKeyBytes(p) ||
        signature.size() != MlDsaSignatureBytes(p) || context.size() > 255)
        return false;
    const auto verify = p == MlDsaParams::MlDsa44
                            ? pqcrystals_dilithium2_ref_verify
                            : pqcrystals_dilithium3_ref_verify;
    return verify(signature.data(), signature.size(), message.data(),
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
    const auto keypair = p == MlDsaParams::MlDsa44
                             ? pqcrystals_dilithium2_ref_keypair
                             : pqcrystals_dilithium3_ref_keypair;
    if (keypair(public_key.data(), secret_key.data()) != 0)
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
    const auto sign = p == MlDsaParams::MlDsa44
                          ? pqcrystals_dilithium2_ref_signature
                          : pqcrystals_dilithium3_ref_signature;
    if (sign(signature.data(), &length, message.data(), message.size(),
             context.data(), context.size(), secret_key.data()) != 0 ||
        length != signature.size())
        throw std::runtime_error("ML-DSA signing failed");
    return signature;
}

} // namespace lotus::v2
