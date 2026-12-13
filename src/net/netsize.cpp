// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/netsize.h>

#include <crypto/sha256.h>
#include <random.h>
#include <secp256k1.h>
#include <support/cleanse.h>
#include <util/fs_helpers.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string_view>

namespace netsize {

namespace {

    /** Context for the curve operations (signing-capable, randomized) */
    const secp256k1_context *Ctx() {
        static const secp256k1_context *const ctx{[] {
            secp256k1_context *c{
                secp256k1_context_create(SECP256K1_CONTEXT_NONE)};
            std::array<uint8_t, 32> seed;
            GetRandBytes(seed);
            const int ok{secp256k1_context_randomize(c, seed.data())};
            assert(ok);
            return c;
        }()};
        return ctx;
    }

    /** SHA256(SHA256(tag) || SHA256(tag) || ...): BIP340-style tagged hash */
    CSHA256 Tagged(std::string_view tag) {
        uint8_t th[CSHA256::OUTPUT_SIZE];
        CSHA256()
            .Write(reinterpret_cast<const uint8_t *>(tag.data()), tag.size())
            .Finalize(th);
        CSHA256 h;
        h.Write(th, sizeof(th)).Write(th, sizeof(th));
        return h;
    }

    constexpr std::string_view TAG_H{"LotusNetSize/H"};
    constexpr std::string_view TAG_NONCE{"LotusNetSize/nonce"};
    constexpr std::string_view TAG_CHALLENGE{"LotusNetSize/challenge"};
    constexpr std::string_view TAG_ID{"LotusNetSize/id"};

    bool Parse(const Point &p, secp256k1_pubkey &out) {
        // Compressed points only
        if (p[0] != 0x02 && p[0] != 0x03) {
            return false;
        }
        return secp256k1_ec_pubkey_parse(Ctx(), &out, p.data(), p.size());
    }

    Point Serialize(const secp256k1_pubkey &p) {
        Point out;
        size_t len{out.size()};
        const int ok{secp256k1_ec_pubkey_serialize(
            Ctx(), out.data(), &len, &p, SECP256K1_EC_COMPRESSED)};
        assert(ok && len == out.size());
        return out;
    }

    Scalar Challenge(const Point &pk, const Point &h, const Point &gamma,
                     const Point &a, const Point &b) {
        Scalar c;
        Tagged(TAG_CHALLENGE)
            .Write(pk.data(), pk.size())
            .Write(h.data(), h.size())
            .Write(gamma.data(), gamma.size())
            .Write(a.data(), a.size())
            .Write(b.data(), b.size())
            .Finalize(c.data());
        return c;
    }

    /** P - y*Q, nullopt if a step fails or the result is infinity */
    std::optional<secp256k1_pubkey> SubMul(const secp256k1_pubkey &p,
                                           const secp256k1_pubkey &q,
                                           const Scalar &y) {
        secp256k1_pubkey yq{q};
        if (!secp256k1_ec_pubkey_tweak_mul(Ctx(), &yq, y.data()) ||
            !secp256k1_ec_pubkey_negate(Ctx(), &yq)) {
            return std::nullopt;
        }
        const secp256k1_pubkey *parts[2]{&p, &yq};
        secp256k1_pubkey out;
        if (!secp256k1_ec_pubkey_combine(Ctx(), &out, parts, 2)) {
            return std::nullopt;
        }
        return out;
    }

} // namespace

std::optional<Point> HashToCurve(const Point &pubkey, const BlockHash &block) {
    for (unsigned counter = 0; counter < 256; ++counter) {
        const uint8_t ctr{uint8_t(counter)};
        Point candidate;
        candidate[0] = 0x02;
        Tagged(TAG_H)
            .Write(pubkey.data(), pubkey.size())
            .Write(block.begin(), block.size())
            .Write(&ctr, 1)
            .Finalize(candidate.data() + 1);
        secp256k1_pubkey p;
        if (secp256k1_ec_pubkey_parse(Ctx(), &p, candidate.data(),
                                      candidate.size())) {
            return candidate;
        }
    }
    return std::nullopt;
}

arith_uint256 ClaimId(const Point &gamma) {
    uint256 digest;
    Tagged(TAG_ID).Write(gamma.data(), gamma.size()).Finalize(digest.begin());
    // Big-endian reading: the first digest byte is the most significant.
    std::reverse(digest.begin(), digest.end());
    return UintToArith256(digest);
}

double IdFraction(const arith_uint256 &id) {
    return std::ldexp(id.getdouble(), -256);
}

std::optional<Point> GammaFor(const CKey &key, const Point &h) {
    secp256k1_pubkey gamma;
    // gamma = sk * H (constant time in sk)
    if (!key.IsValid() || !Parse(h, gamma) ||
        !secp256k1_ec_pubkey_tweak_mul(Ctx(), &gamma, key.begin())) {
        return std::nullopt;
    }
    return Serialize(gamma);
}

std::optional<Claim> MakeClaim(const CKey &key, const BlockHash &block) {
    if (!key.IsValid() || !key.IsCompressed()) {
        return std::nullopt;
    }
    Claim claim;
    claim.block = block;
    const CPubKey pub{key.GetPubKey()};
    std::copy(pub.begin(), pub.end(), claim.pubkey.begin());

    const auto h{HashToCurve(claim.pubkey, block)};
    secp256k1_pubkey hp;
    if (!h || !Parse(*h, hp)) {
        return std::nullopt;
    }
    const auto gamma{GammaFor(key, *h)};
    if (!gamma) {
        return std::nullopt;
    }
    claim.gamma = *gamma;

    for (unsigned counter = 0; counter < 256; ++counter) {
        const uint8_t ctr{uint8_t(counter)};
        // Deterministic nonce from (sk, H)
        Scalar k;
        Tagged(TAG_NONCE)
            .Write(key.begin(), key.size())
            .Write(h->data(), h->size())
            .Write(&ctr, 1)
            .Finalize(k.data());
        secp256k1_pubkey a, b{hp};
        if (!secp256k1_ec_seckey_verify(Ctx(), k.data()) ||
            !secp256k1_ec_pubkey_create(Ctx(), &a, k.data()) ||
            !secp256k1_ec_pubkey_tweak_mul(Ctx(), &b, k.data())) {
            memory_cleanse(k.data(), k.size());
            continue;
        }
        claim.c = Challenge(claim.pubkey, *h, claim.gamma, Serialize(a),
                            Serialize(b));
        // c must be a valid scalar: no reduction, try the next nonce
        // instead (probability about 2^-128).
        // s = k + c * sk, with the library's scalar arithmetic.
        Scalar s;
        std::copy(key.begin(), key.end(), s.begin());
        const bool ok{
            secp256k1_ec_seckey_verify(Ctx(), claim.c.data()) &&
            secp256k1_ec_seckey_tweak_mul(Ctx(), s.data(), claim.c.data()) &&
            secp256k1_ec_seckey_tweak_add(Ctx(), s.data(), k.data())};
        memory_cleanse(k.data(), k.size());
        if (ok) {
            claim.s = s;
            memory_cleanse(s.data(), s.size());
            return claim;
        }
        memory_cleanse(s.data(), s.size());
    }
    return std::nullopt;
}

std::optional<arith_uint256> VerifyClaim(const Claim &claim) {
    secp256k1_pubkey pk, gamma, hp;
    if (!Parse(claim.pubkey, pk) || !Parse(claim.gamma, gamma) ||
        !secp256k1_ec_seckey_verify(Ctx(), claim.c.data()) ||
        !secp256k1_ec_seckey_verify(Ctx(), claim.s.data())) {
        return std::nullopt;
    }
    const auto h{HashToCurve(claim.pubkey, claim.block)};
    if (!h || !Parse(*h, hp)) {
        return std::nullopt;
    }
    // A' = s*G - c*pk, B' = s*H - c*gamma
    secp256k1_pubkey sg, sh{hp};
    if (!secp256k1_ec_pubkey_create(Ctx(), &sg, claim.s.data()) ||
        !secp256k1_ec_pubkey_tweak_mul(Ctx(), &sh, claim.s.data())) {
        return std::nullopt;
    }
    const auto a{SubMul(sg, pk, claim.c)};
    const auto b{SubMul(sh, gamma, claim.c)};
    if (!a || !b) {
        return std::nullopt;
    }
    if (Challenge(claim.pubkey, *h, claim.gamma, Serialize(*a),
                  Serialize(*b)) != claim.c) {
        return std::nullopt;
    }
    return ClaimId(claim.gamma);
}

std::optional<CKey> LoadOrCreateKey(const fs::path &path, std::string &error) {
    CKey key;
    if (fs::exists(path)) {
        std::ifstream file{path};
        std::string text;
        file >> text;
        const auto bytes{TryParseHex<uint8_t>(text)};
        if (bytes && bytes->size() == 32) {
            key.Set(bytes->begin(), bytes->end(), /*fCompressedIn=*/true);
        }
        if (!key.IsValid()) {
            error = strprintf("%s is not a valid network-size key",
                              fs::PathToString(path));
            return std::nullopt;
        }
        return key;
    }
    key.MakeNewKey(/*fCompressed=*/true);
    const fs::path tmp{fs::PathFromString(fs::PathToString(path) + ".new")};
    FILE *f{fsbridge::fopen(tmp, "wb")};
    if (!f) {
        error = strprintf("cannot write %s", fs::PathToString(tmp));
        return std::nullopt;
    }
    fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);
    std::string hex{HexStr(Span{key.begin(), key.size()}) + "\n"};
    const bool written{fwrite(hex.data(), 1, hex.size(), f) == hex.size() &&
                       FileCommit(f)};
    memory_cleanse(hex.data(), hex.size());
    if (fclose(f) != 0 || !written || !RenameOver(tmp, path)) {
        error = strprintf("cannot write %s", fs::PathToString(path));
        return std::nullopt;
    }
    return key;
}

} // namespace netsize
