// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/sha256.h>
#include <key.h>
#include <net/netsize.h>
#include <random.h>
#include <secp256k1.h>

#include <cassert>

// Cost of the network-size id: checking one claim, and what an attacker
// pays per fresh key when it searches for a small id (key generation,
// hash-to-curve and gamma). For comparison, the same search under a plain
// hash-of-public-key id, where the next key's public key is one point
// addition away (pk + G).

namespace {
struct EccScope {
    EccScope() { ECC_Start(); }
    ~EccScope() { ECC_Stop(); }
};
} // namespace

static void NetSizeVerifyClaim(benchmark::Bench &bench) {
    EccScope ecc;
    FastRandomContext rng{true};
    const BlockHash block{rng.rand256()};
    const auto claim{netsize::MakeClaim(CKey::MakeCompressedKey(), block)};
    assert(claim);
    bench.unit("claim").run([&] {
        const auto id{netsize::VerifyClaim(*claim)};
        assert(id);
    });
}

static void NetSizeFreshKeyAttempt(benchmark::Bench &bench) {
    EccScope ecc;
    FastRandomContext rng{true};
    const BlockHash block{rng.rand256()};
    arith_uint256 best{~arith_uint256{0}};
    bench.unit("key").run([&] {
        const CKey key{CKey::MakeCompressedKey()};
        const CPubKey pub{key.GetPubKey()};
        netsize::Point pk;
        std::copy(pub.begin(), pub.end(), pk.begin());
        const auto h{netsize::HashToCurve(pk, block)};
        const auto gamma{netsize::GammaFor(key, *h)};
        const auto id{netsize::ClaimId(*gamma)};
        if (id < best) {
            best = id;
        }
    });
}

static void NetSizeHashOfPubKeyAttempt(benchmark::Bench &bench) {
    // The design this replaced: id = hash(tag, pk, block), the next key
    // being sk + 1, whose public key is pk + G.
    secp256k1_context *ctx{secp256k1_context_create(SECP256K1_CONTEXT_NONE)};
    FastRandomContext rng{true};
    const uint256 block{rng.rand256()};
    const CKey start{[] {
        ECC_Start();
        CKey k{CKey::MakeCompressedKey()};
        return k;
    }()};
    secp256k1_pubkey pk;
    int ok{secp256k1_ec_pubkey_create(ctx, &pk, start.begin())};
    assert(ok);
    // G itself, the public key of the secret key 1
    uint8_t one[32]{};
    one[31] = 1;
    secp256k1_pubkey g;
    ok = secp256k1_ec_pubkey_create(ctx, &g, one);
    assert(ok);
    uint8_t best[32];
    std::fill(std::begin(best), std::end(best), 0xff);
    bench.unit("key").run([&] {
        // One point addition: pk + G
        const secp256k1_pubkey *parts[2]{&pk, &g};
        secp256k1_pubkey next;
        ok = secp256k1_ec_pubkey_combine(ctx, &next, parts, 2);
        assert(ok);
        pk = next;
        uint8_t ser[33];
        size_t len{sizeof(ser)};
        secp256k1_ec_pubkey_serialize(ctx, ser, &len, &pk,
                                      SECP256K1_EC_COMPRESSED);
        uint8_t id[32];
        CSHA256()
            .Write(ser, len)
            .Write(block.begin(), block.size())
            .Finalize(id);
        if (std::lexicographical_compare(id, id + 32, best, best + 32)) {
            std::copy(id, id + 32, best);
        }
    });
    ECC_Stop();
    secp256k1_context_destroy(ctx);
}

BENCHMARK(NetSizeVerifyClaim);
BENCHMARK(NetSizeFreshKeyAttempt);
BENCHMARK(NetSizeHashOfPubKeyAttempt);
