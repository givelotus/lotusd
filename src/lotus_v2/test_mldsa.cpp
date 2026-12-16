// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// ML-DSA verification (mldsa.h) against the NIST ACVP sigVer vectors in
// mldsa_test/acvp_sigver_pure.json, and against signatures made here and
// then damaged in every way FIPS 204's decoding must refuse.
// Usage: test_lotus_mldsa <directory holding acvp_sigver_pure.json>

#include "mldsa.h"

extern "C" void pqcrystals_dilithium_fips202_ref_shake256(uint8_t *out, size_t outlen,
                                                        const uint8_t *in,
                                                        size_t inlen);

#include <univalue.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>

using namespace lotus::v2;

namespace {
int failures = 0;
void Check(bool ok, const std::string &what) {
    if (!ok) {
        ++failures;
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    }
}

std::vector<uint8_t> FromHex(const std::string &hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(uint8_t(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

// Deterministic randomness for key generation and signing in this test.
uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
void TestRandom(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        out[i] = uint8_t(rng_state);
    }
}

struct Shape {
    MlDsaParams params;
    const char *name;
    size_t ctilde;  // lambda / 4
    size_t omega;   // hint weight bound
    size_t k;       // rows
};
constexpr Shape SHAPES[] = {
    {MlDsaParams::MlDsa44, "ML-DSA-44", 32, 80, 4},
    {MlDsaParams::MlDsa65, "ML-DSA-65", 48, 55, 6},
    {MlDsaParams::MlDsa87, "ML-DSA-87", 64, 75, 8},
};
MlDsaParams ParamsNamed(const std::string &name) {
    return name == "ML-DSA-44"   ? MlDsaParams::MlDsa44
           : name == "ML-DSA-65" ? MlDsaParams::MlDsa65
                                 : MlDsaParams::MlDsa87;
}

void Acvp(const std::string &dir) {
    std::ifstream file(dir + "/acvp_sigver_pure.json");
    const std::string text((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
    UniValue root;
    Check(root.read(text), "parse acvp_sigver_pure.json");
    const UniValue &tests = root["tests"];
    size_t count = 0, valid = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue &t = tests[i];
        const MlDsaParams p = ParamsNamed(t["parameterSet"].get_str());
        const bool expected = t["testPassed"].get_bool();
        const bool got =
            MlDsaVerify(p, FromHex(t["pk"].get_str()),
                        FromHex(t["message"].get_str()),
                        FromHex(t["context"].get_str()),
                        FromHex(t["signature"].get_str()));
        Check(got == expected, "ACVP " + t["parameterSet"].get_str() +
                                   " tcId " +
                                   std::to_string(t["tcId"].getInt<int>()) +
                                   " (" + t["reason"].get_str() + ")");
        ++count;
        valid += expected;
    }
    Check(count == 45 && valid == 9, "ACVP case count");
}

// Keys and signatures made by the independent Python ML-DSA
// (mldsa_test/gen_reference_vectors.py) from a seed xi and signing
// randomness rnd: the C code given the same xi and rnd makes the same key
// and the same signature, and each verifies.
std::vector<uint8_t> replay;
size_t replay_pos = 0;
void ReplayRandom(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; ++i)
        out[i] = replay_pos < replay.size() ? replay[replay_pos++] : 0;
}
std::string Shake32Hex(const std::vector<uint8_t> &data) {
    uint8_t digest[32];
    pqcrystals_dilithium_fips202_ref_shake256(digest, 32, data.data(),
                                              data.size());
    static const char *digits = "0123456789abcdef";
    std::string hex;
    for (uint8_t b : digest) {
        hex.push_back(digits[b >> 4]);
        hex.push_back(digits[b & 15]);
    }
    return hex;
}
void Reference(const std::string &dir) {
    std::ifstream file(dir + "/reference_sign.json");
    const std::string text((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
    UniValue root;
    Check(root.read(text), "parse reference_sign.json");
    const UniValue &tests = root["tests"];
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue &t = tests[i];
        const std::string name = t["parameterSet"].get_str();
        const MlDsaParams p = ParamsNamed(name);
        const std::string what = "reference " + name + " case " +
                                 std::to_string(i);
        const auto message = FromHex(t["message"].get_str());
        const auto expected = FromHex(t["signature"].get_str());
        replay = FromHex(t["xi"].get_str());
        replay_pos = 0;
        SetMlDsaRandomSource(ReplayRandom);
        std::vector<uint8_t> pk, sk;
        MlDsaKeypair(p, pk, sk);
        Check(replay_pos == 32, what + " keygen draws xi");
        Check(Shake32Hex(pk) == t["pk"].get_str(), what + " public key");
        Check(Shake32Hex(sk) == t["sk"].get_str(), what + " secret key");
        replay = FromHex(t["rnd"].get_str());
        replay_pos = 0;
        const auto sig = MlDsaSign(p, sk, message, {});
        Check(replay_pos == 32, what + " signing draws rnd");
        Check(sig == expected, what + " signature");
        Check(MlDsaVerify(p, pk, message, {}, expected), what + " verifies");
    }
    Check(tests.size() == 12, "reference case count");
    SetMlDsaRandomSource(TestRandom);
}

void Generated(const Shape &s) {
    const std::string name = s.name;
    std::vector<uint8_t> pk, sk;
    MlDsaKeypair(s.params, pk, sk);
    Check(pk.size() == MlDsaPublicKeyBytes(s.params), name + " key size");
    const std::vector<uint8_t> msg(32, 0xab), ctx;
    const auto sig = MlDsaSign(s.params, sk, msg, ctx);
    Check(MlDsaVerify(s.params, pk, msg, ctx, sig), name + " verifies");

    // The pure variant binds the context and the message.
    const std::vector<uint8_t> other_ctx{0x00};
    Check(!MlDsaVerify(s.params, pk, msg, other_ctx, sig),
          name + " another context");
    auto other_msg = msg;
    other_msg[31] ^= 1;
    Check(!MlDsaVerify(s.params, pk, other_msg, ctx, sig),
          name + " another message");
    const std::vector<uint8_t> long_ctx(256, 0);
    Check(!MlDsaVerify(s.params, pk, msg, long_ctx, sig),
          name + " context over 255 bytes");

    // Sizes.
    auto shorter = sig;
    shorter.pop_back();
    Check(!MlDsaVerify(s.params, pk, msg, ctx, shorter), name + " short sig");
    auto longer = sig;
    longer.push_back(0);
    Check(!MlDsaVerify(s.params, pk, msg, ctx, longer), name + " long sig");
    Check(!MlDsaVerify(s.params, pk, msg, ctx, {}), name + " empty sig");
    auto short_pk = pk;
    short_pk.pop_back();
    Check(!MlDsaVerify(s.params, short_pk, msg, ctx, sig), name + " short key");
    // The other sets' sizes.
    for (const auto &other : SHAPES)
        if (other.params != s.params)
            Check(!MlDsaVerify(other.params, pk, msg, ctx, sig),
                  name + " under " + other.name);

    // Challenge commitment.
    auto bad_c = sig;
    bad_c[0] ^= 1;
    Check(!MlDsaVerify(s.params, pk, msg, ctx, bad_c), name + " challenge");

    // z: the first coefficient packed as 0 decodes to gamma1, outside
    // ||z||inf < gamma1 - beta.
    auto bad_z = sig;
    bad_z[s.ctilde] = 0;
    bad_z[s.ctilde + 1] = 0;
    bad_z[s.ctilde + 2] &= uint8_t(s.params == MlDsaParams::MlDsa44 ? 0xfc : 0xf0);
    Check(!MlDsaVerify(s.params, pk, msg, ctx, bad_z), name + " z bound");

    // Hint encoding (FIPS 204 Algorithm 21). The last omega + k bytes:
    // omega index bytes, then k cumulative counts.
    const size_t hint = sig.size() - s.omega - s.k;
    const size_t counts = sig.size() - s.k;
    const size_t used = sig[counts + s.k - 1];
    Check(used <= s.omega, name + " hint weight in range");

    auto over = sig; // a count above omega
    over[counts + s.k - 1] = uint8_t(s.omega + 1);
    Check(!MlDsaVerify(s.params, pk, msg, ctx, over), name + " count > omega");

    // A count below the previous one. Find a row boundary to lower.
    for (size_t r = 1; r < s.k; ++r) {
        if (sig[counts + r] == 0) continue;
        auto dec = sig;
        dec[counts + r - 1] = uint8_t(sig[counts + r] + (sig[counts + r] < s.omega));
        if (dec[counts + r - 1] > dec[counts + r]) {
            Check(!MlDsaVerify(s.params, pk, msg, ctx, dec),
                  name + " decreasing counts");
            break;
        }
    }

    // Indices within a row not strictly increasing: duplicate an index.
    {
        size_t start = 0;
        bool done = false;
        for (size_t r = 0; r < s.k && !done; ++r) {
            const size_t end = sig[counts + r];
            if (end >= start + 2) {
                auto dup = sig;
                dup[hint + start + 1] = dup[hint + start];
                Check(!MlDsaVerify(s.params, pk, msg, ctx, dup),
                      name + " repeated hint index");
                auto swap = sig;
                std::swap(swap[hint + start], swap[hint + start + 1]);
                Check(!MlDsaVerify(s.params, pk, msg, ctx, swap),
                      name + " decreasing hint indices");
                done = true;
            }
            start = end;
        }
        Check(done, name + " found a row with two hints");
    }

    // An unused index position that is not zero.
    if (used < s.omega) {
        auto pad = sig;
        pad[hint + s.omega - 1] = 1;
        Check(!MlDsaVerify(s.params, pk, msg, ctx, pad),
              name + " nonzero hint padding");
    }

    // Moving a hint index keeps the encoding canonical but breaks the
    // signature.
    if (used >= 1) {
        auto moved = sig;
        const uint8_t last = moved[hint + used - 1];
        moved[hint + used - 1] = uint8_t(last == 255 ? 254 : last + 1);
        Check(!MlDsaVerify(s.params, pk, msg, ctx, moved), name + " moved hint");
    }

    // Any key of the right size decodes; a random one verifies nothing.
    std::vector<uint8_t> random_pk(pk.size());
    TestRandom(random_pk.data(), random_pk.size());
    Check(!MlDsaVerify(s.params, random_pk, msg, ctx, sig), name + " other key");
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <mldsa_test directory>\n", argv[0]);
        return 2;
    }
    SetMlDsaRandomSource(TestRandom);
    Acvp(argv[1]);
    Reference(argv[1]);
    for (const auto &shape : SHAPES)
        for (int i = 0; i < 8; ++i) Generated(shape);
    if (failures) {
        std::fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    std::printf("ML-DSA: all checks passed\n");
    return 0;
}
