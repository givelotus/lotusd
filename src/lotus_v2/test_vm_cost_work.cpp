// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Work done per unit of cost charged, measured on the node's own VM profile
// and approved cost schedule. One cost unit is one tagged BLAKE3 hash of a
// two-compression message, and every other price is meant to be at least
// 1.5 times its worst measured ratio to that hash. This program times that
// hash, then times scripts and the static cost pass, and reports how many
// hash-times of work each one does for every unit it is charged.
//
// It exits nonzero when a case does more than MAX_RATIO hash-times of work
// per unit charged. The `static` group, which times the static cost pass,
// is in the default test run (vm_cost_work_static_test); the rest is a
// review tool run by hand. The `batch` group times every signature opcode
// verified in place and, for the VERIFY forms, left to the batch, and prints
// the price the calibration method asks: ceil(1.5 t / 100 ns), and the same
// in units of the hash timed just before the row.
// Every case below is a script a transaction can reveal within the node's
// limits (10,000 script bytes, 1,000 stack items, 8,192-byte elements,
// 1,000,000 units per invocation) unless its name says otherwise.
#include "commitment.h"
#include "mldsa.h"
#include "shrincs.h"
#include "output.h"
#include "signing.h"
#include "transaction.h"
#include "vm.h"

#include <crypto/sha3.h>
#include <util/strencodings.h>
#include <univalue.h>

#include <fstream>
#include <sstream>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>

#include <blst.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <span.h>

// The signature batch draws its randomizers from the node's generator, which
// this standalone tool does not link. The `batch` group times batches with
// these fixed weights: the work is the same as with random ones.
void GetStrongRandBytes(Span<uint8_t> bytes) noexcept {
    std::fill(bytes.begin(), bytes.end(), uint8_t{0x5c});
}

using namespace lotus::v2;

namespace {
// The node's profile and schedule (NodeV2VmProfile and NodeV2VmCost in
// validation.cpp).
constexpr VmProfile NODE_PROFILE{10000, 65535, 8192, 1000,
                                 1000,  65536, 64,   1000000};
constexpr uint64_t NODE_INVOCATION_CAP = 1000000;
// A case fails when it does more than this many hash-times of work per unit.
constexpr double MAX_RATIO = 4.0;

using Clock = std::chrono::steady_clock;
double Seconds(Clock::time_point a, Clock::time_point b) {
    return std::chrono::duration<double>(b - a).count();
}

struct Script {
    VmBytes bytes;
    Script &Op(uint8_t op) {
        bytes.push_back(op);
        return *this;
    }
    Script &Ops(uint8_t op, size_t count) {
        bytes.insert(bytes.end(), count, op);
        return *this;
    }
    // A 16-byte numeric literal.
    Script &Num(__int128_t value) {
        if (value == 0) return Op(0x00);
        if (value >= 1 && value <= 16) return Op(uint8_t(0x4d + value));
        bytes.push_back(16);
        __uint128_t v = __uint128_t(value);
        for (int i = 0; i < 16; ++i) {
            bytes.push_back(uint8_t(v));
            v >>= 8;
        }
        return *this;
    }
    Script &Push(const VmBytes &data) {
        if (data.empty() || data.size() > 75) {
            bytes.push_back(0x4c);
            if (data.size() < 253) {
                bytes.push_back(uint8_t(data.size()));
            } else {
                bytes.push_back(253);
                bytes.push_back(uint8_t(data.size()));
                bytes.push_back(uint8_t(data.size() >> 8));
            }
        } else {
            bytes.push_back(uint8_t(data.size()));
        }
        bytes.insert(bytes.end(), data.begin(), data.end());
        return *this;
    }
    Script &Append(const Script &other) {
        bytes.insert(bytes.end(), other.bytes.begin(), other.bytes.end());
        return *this;
    }
};

double g_hash_seconds = 0;
int g_failures = 0;

double TimeHash() {
    Hash a{}, b{};
    a.fill(0x11);
    b.fill(0x22);
    const size_t rounds = 2000000;
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto start = Clock::now();
        for (size_t i = 0; i < rounds; ++i) {
            a = BranchNode(a, b);
        }
        best = std::min(best, Seconds(start, Clock::now()) / rounds);
    }
    return best;
}

void Report(const std::string &name, double seconds, double units,
            bool expect_within) {
    const double ratio = seconds / (units * g_hash_seconds);
    const bool over = ratio > MAX_RATIO;
    std::printf("%-58s %10.3f ms %12.0f cu %9.1f hash-times/cu %s\n",
                name.c_str(), seconds * 1e3, units, ratio,
                over ? "OVER" : "ok");
    if (over && expect_within) ++g_failures;
}

// Runs the script as the node does (static charge, then execution) and
// reports the time against the charge. Returns the charge, 0 on failure.
double RunCase(const std::string &name, const Script &script,
               const std::vector<VmBytes> &args = {}, int repeats = 3) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    double best = 1e9;
    VmChargedResult result;
    for (int i = 0; i < repeats; ++i) {
        const auto start = Clock::now();
        result = EvaluateVmCharged(script.bytes, args, NODE_PROFILE, cost);
        best = std::min(best, Seconds(start, Clock::now()));
    }
    if (result.invocation.status != VmStatus::Success || !result.charged) {
        std::printf("%-58s NOT RUN: %s (script %zu bytes)\n", name.c_str(),
                    result.invocation.error.c_str(), script.bytes.size());
        ++g_failures;
        return 0;
    }
    // What the transaction pays for this witness: the static charge plus
    // two units for each byte it travels in.
    size_t wire = script.bytes.size() + 3;
    for (const auto &arg : args) wire += arg.size() + 1;
    const double units = double(result.accounting_cost) + 2.0 * double(wire);
    Report(name, best, units, true);
    return units;
}

// The static pass alone, as the node runs it on a transaction before any
// coin is looked up (TransactionStaticInvocationCost).
void StaticCase(const std::string &name, const Script &script,
                const std::vector<VmBytes> &args, bool valid_when_run) {
    Transaction tx;
    Input spend;
    spend.flags = 1;
    spend.prev_txid.fill(0x11);
    spend.sequence = UINT32_MAX;
    spend.witnesses.push_back(BranchWitness{script.bytes, {}, args});
    tx.inputs.push_back(spend);
    Output created;
    created.value = 1000;
    created.branches = {Hash32{}};
    created.branches[0].fill(0x44);
    created.paths = {{0}};
    tx.outputs.push_back(created);
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    VmCostUnits total = 0;
    std::string error;
    const auto start = Clock::now();
    const bool ok = TransactionStaticInvocationCost(
        tx, DefaultTxProfile, NODE_PROFILE, cost, total, error);
    const double seconds = Seconds(start, Clock::now());
    if (!ok) {
        std::printf("%-58s NOT RUN: %s\n", name.c_str(), error.c_str());
        ++g_failures;
        return;
    }
    size_t wire = script.bytes.size() + 3 + 41 + 60;
    for (const auto &arg : args) wire += arg.size() + 1;
    const double units = double(total) + 2.0 * double(wire);
    Report(name + (valid_when_run ? "" : " [rejected when run]"), seconds,
           units, true);
}

// <outer> ENUMERATE <inner> ENUMERATE body DROP END DROP END, then True.
// `body` must leave the stack as it found it.
Script Loop2(size_t outer, size_t inner, const Script &body) {
    Script s;
    s.Num(outer).Op(0x69).Num(inner).Op(0x69);
    s.Append(body);
    s.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
    return s;
}

VmBytes Filled(size_t size, uint8_t byte) { return VmBytes(size, byte); }

// A positive number of `size` bytes with every limb nonzero.
VmBytes BigPositive(size_t size, uint8_t fill = 0xa5) {
    VmBytes out(size, fill);
    out.back() = 0x7f;
    return out;
}

bool Ed25519Sign(const VmBytes &message, VmBytes &key, VmBytes &signature) {
    const VmBytes seed(32, 0x42);
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                  seed.data(), seed.size());
    if (!pkey) return false;
    key.resize(32);
    size_t key_len = 32, sig_len = 64;
    signature.resize(64);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool ok =
        EVP_PKEY_get_raw_public_key(pkey, key.data(), &key_len) == 1 &&
        EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
        EVP_DigestSign(ctx, signature.data(), &sig_len, message.data(),
                       message.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
// A P-256 key and a low-S signature of `message`, as CHECKDATASIG profile 1
// takes them: the SEC1 compressed key and r || s.
bool P256Sign(const VmBytes &message, VmBytes &key, VmBytes &signature) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    if (!pkey) return false;
    bool ok = false;
    EVP_PKEY_CTX *ctx = nullptr;
    ECDSA_SIG *sig = nullptr;
    BIGNUM *order = BN_new(), *half = BN_new(), *low = BN_new();
    do {
        key.assign(33, 0);
        size_t key_len = 0;
        if (EVP_PKEY_set_utf8_string_param(
                pkey, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                "compressed") != 1 ||
            EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                            key.data(), key.size(),
                                            &key_len) != 1 ||
            key_len != 33)
            break;
        ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
        unsigned char der[80];
        size_t der_len = sizeof(der);
        if (!ctx || EVP_PKEY_sign_init(ctx) != 1 ||
            EVP_PKEY_sign(ctx, der, &der_len, message.data(),
                          message.size()) != 1)
            break;
        const unsigned char *at = der;
        sig = d2i_ECDSA_SIG(nullptr, &at, long(der_len));
        if (!sig) break;
        BN_hex2bn(&order, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84"
                          "F3B9CAC2FC632551");
        BN_rshift1(half, order);
        const BIGNUM *s = ECDSA_SIG_get0_s(sig);
        if (BN_cmp(s, half) > 0) {
            BN_sub(low, order, s);
            s = low;
        }
        signature.assign(64, 0);
        ok = BN_bn2binpad(ECDSA_SIG_get0_r(sig), signature.data(), 32) == 32 &&
             BN_bn2binpad(s, signature.data() + 32, 32) == 32;
    } while (false);
    BN_free(order);
    BN_free(half);
    BN_free(low);
    ECDSA_SIG_free(sig);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
// A secp256k1 key and a compact low-S ECDSA signature of `message`, as
// CHECKDATASIG profile 3 takes them, or a BIP340 key and signature
// (profile 0).
bool Secp256k1Sign(const VmBytes &message, bool schnorr, VmBytes &key,
                   VmBytes &signature) {
    std::array<uint8_t, 32> secret{};
    secret.fill(0x24);
    if (schnorr) {
        Hash digest;
        std::copy(message.begin(), message.end(), digest.begin());
        std::string error;
        std::vector<uint8_t> sig;
        if (!SignBip340Message(secret, digest, 0, {}, sig, error)) return false;
        signature = sig;
        secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        secp256k1_keypair pair;
        secp256k1_xonly_pubkey xonly;
        key.assign(32, 0);
        const bool ok =
            secp256k1_keypair_create(ctx, &pair, secret.data()) &&
            secp256k1_keypair_xonly_pub(ctx, &xonly, nullptr, &pair) &&
            secp256k1_xonly_pubkey_serialize(ctx, key.data(), &xonly);
        secp256k1_context_destroy(ctx);
        return ok;
    }
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pubkey pub;
    secp256k1_ecdsa_signature sig;
    key.assign(33, 0);
    signature.assign(64, 0);
    size_t key_len = 33;
    const bool ok =
        secp256k1_ec_pubkey_create(ctx, &pub, secret.data()) &&
        secp256k1_ec_pubkey_serialize(ctx, key.data(), &key_len, &pub,
                                      SECP256K1_EC_COMPRESSED) &&
        secp256k1_ecdsa_sign(ctx, &sig, message.data(), secret.data(),
                             nullptr, nullptr) &&
        secp256k1_ecdsa_signature_serialize_compact(ctx, signature.data(),
                                                    &sig);
    secp256k1_context_destroy(ctx);
    return ok;
}

// `count` data-signature checks of one profile in one script: a loop of
// `sig message key N(algorithm) op`, the plain form dropping its result.
Script DataSigLoop(size_t outer, size_t inner, const VmBytes &signature,
                   const VmBytes &message, const VmBytes &key, int algorithm,
                   uint8_t op) {
    Script body;
    body.Push(signature).Push(message).Push(key).Num(algorithm).Op(op);
    if (op == 0xbd) body.Op(0x79);
    return Loop2(outer, inner, body);
}

// Time per signature of a plain form: `scripts` runs of `script`, each
// checking `per_script` signatures at once. The batch is not used.
// `charged` is the script's charge for each signature it checks, the loop
// and the pushes included.
double PlainSeconds(const Script &script, size_t per_script, size_t scripts,
                    double &charged) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto start = Clock::now();
        for (size_t r = 0; r < scripts; ++r) {
            const auto result =
                EvaluateVmCharged(script.bytes, {}, NODE_PROFILE, cost);
            if (result.invocation.status != VmStatus::Success) return -1;
            charged = double(result.accounting_cost) / double(per_script);
        }
        best = std::min(best, Seconds(start, Clock::now()));
    }
    return best / double(per_script * scripts);
}
// Time per signature of a VERIFY form: `scripts` runs of `script` into one
// collector, then the collector checked on one thread, as one worker of
// block validation checks its share. Both parts are counted.
// With `each`, every run's collector is checked on its own (batches of
// `per_script`).
double BatchedSeconds(const Script &script, size_t per_script, size_t scripts,
                      double &charged, bool each = false) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        BatchSigCollector batch;
        const auto start = Clock::now();
        for (size_t r = 0; r < scripts; ++r) {
            const auto result = EvaluateVmCharged(
                script.bytes, {}, NODE_PROFILE, cost, 0, 0, nullptr, &batch);
            if (result.invocation.status != VmStatus::Success) return -1;
            charged = double(result.accounting_cost) / double(per_script);
            if (each) {
                if (batch.Size() != per_script || !batch.VerifyAll(1))
                    return -1;
                batch.Clear();
            }
        }
        if (!each &&
            (batch.Size() != per_script * scripts || !batch.VerifyAll(1)))
            return -1;
        best = std::min(best, Seconds(start, Clock::now()));
    }
    return best / double(per_script * scripts);
}
// Time per signature of a VERIFY form in batches of `size`: `groups` times,
// `size` runs of a one-signature `script` into one collector, which is then
// checked on one thread and cleared. A block or a mempool acceptance that
// holds `size` deferred signatures does this work once.
double GroupedSeconds(const Script &script, size_t size, size_t groups,
                      double &charged) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        BatchSigCollector batch;
        const auto start = Clock::now();
        for (size_t g = 0; g < groups; ++g) {
            for (size_t r = 0; r < size; ++r) {
                const auto result = EvaluateVmCharged(
                    script.bytes, {}, NODE_PROFILE, cost, 0, 0, nullptr,
                    &batch);
                if (result.invocation.status != VmStatus::Success) return -1;
                charged = double(result.accounting_cost);
            }
            if (batch.Size() != size || !batch.VerifyAll(1)) return -1;
            batch.Clear();
        }
        best = std::min(best, Seconds(start, Clock::now()));
        // Batches of thousands of Ed25519 checks take seconds: once is enough.
        if (best > 5.0) break;
    }
    return best / double(size * groups);
}
// How many batches of `size` to time so that a row checks about `target`
// signatures.
size_t GroupsFor(size_t size, size_t target) {
    return std::max<size_t>(1, target / size);
}
// `hash` is the reference hash timed just before the row, so that a change
// of load or of core between rows cancels out of the ratio.
// A one-input spend whose witness runs `script` on the argument `sig`, a
// BIP340 signature by secret key 0x24.. of the input's FULL message: the
// transaction signature opcodes timed where they run, with their preimage.
struct SpendCase {
    Transaction tx;
    ResolvedCoins resolved;
    ChainId chain{};
    VmBytes sig;
    TxProfile profile{32, 32, 8, 8192, 16, 8192, 64};
    bool Build(const Script &script) {
        const auto wire = ParseHex(
            "07000000000000000000000001000100"
            "1111111111111111111111111111111111111111111111111111111111111111"
            "00000000ffffffff0100012220f9308a019258c31049344f85f89d5229b531c845"
            "836f99b08601f113bce036f9bb000140"
            "09e6e53f26ae3e88e7285ccd2b575765701337b6768ba6d3101ccd313160d97850"
            "36a837fcf9870de0bf5f32bdd94a016518ada0623ccfd164ef9a0f85f63ae0"
            "00e803000000000000015a4ea0e3643f8db37b6c44cf8b43426a4b54cabaa6e460"
            "bd25f2dc9e454facd3010100");
        const auto coin_wire = ParseHex(
            "00d007000000000000015a4ea0e3643f8db37b6c44cf8b4"
            "3426a4b54cabaa6e460bd25f2dc9e454facd3010100");
        std::string error;
        Output coin;
        if (!DecodeTransaction(wire, profile, tx, error) ||
            !DecodeOutput(coin_wire, coin, error))
            return false;
        resolved = {coin};
        tx.inputs[0].witnesses[0].script = script.bytes;
        resolved[0]->branches[0] = BranchLeaf(script.bytes);
        Hash message;
        std::array<uint8_t, 32> secret{};
        secret.fill(0x24);
        std::vector<uint8_t> signature;
        if (!SigningMessage(tx, profile, chain, resolved, 0, 0, 0, std::nullopt,
                            message, error) ||
            !SignBip340Message(secret, message, 0, {}, signature, error))
            return false;
        sig = signature;
        tx.inputs[0].witnesses[0].arguments = {sig};
        return true;
    }
    // Seconds per signature over `runs` runs of `checks` signatures each;
    // with `batch`, every run's checks go to one collector, checked on one
    // thread at the end (or after each run when `each`).
    double Time(size_t checks, size_t runs, bool batch, bool each,
                   double &charged) {
        const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
        const VmExecutionContext context{tx, profile, chain, resolved,
                                         0,  0,       std::nullopt};
        const auto &witness = tx.inputs[0].witnesses[0];
        double best = 1e9;
        for (int attempt = 0; attempt < 3; ++attempt) {
            BatchSigCollector collector;
            const auto start = Clock::now();
            for (size_t r = 0; r < runs; ++r) {
                const auto result = EvaluateVmCharged(
                    witness.script, witness.arguments, NODE_PROFILE, cost, 1,
                    1, &context, batch ? &collector : nullptr);
                if (result.invocation.status != VmStatus::Success) return -1;
                charged = double(result.accounting_cost) / double(checks);
                if (batch && each) {
                    if (collector.Size() != checks || !collector.VerifyAll(1))
                        return -1;
                    collector.Clear();
                }
            }
            if (batch && !each &&
                (collector.Size() != checks * runs || !collector.VerifyAll(1)))
                return -1;
            best = std::min(best, ::Seconds(start, Clock::now()));
        }
        return best / double(checks * runs);
    }
    // Seconds per signature of a one-signature witness: `groups` times,
    // `size` runs, then (with `batch`) their collector checked and cleared.
    double TimeGroups(size_t size, size_t groups, bool batch, double &charged) {
        const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
        const VmExecutionContext context{tx, profile, chain, resolved,
                                         0,  0,       std::nullopt};
        const auto &witness = tx.inputs[0].witnesses[0];
        double best = 1e9;
        for (int attempt = 0; attempt < 3; ++attempt) {
            BatchSigCollector collector;
            const auto start = Clock::now();
            for (size_t g = 0; g < groups; ++g) {
                for (size_t r = 0; r < size; ++r) {
                    const auto result = EvaluateVmCharged(
                        witness.script, witness.arguments, NODE_PROFILE, cost,
                        1, 1, &context, batch ? &collector : nullptr);
                    if (result.invocation.status != VmStatus::Success)
                        return -1;
                    charged = double(result.accounting_cost);
                }
                if (batch) {
                    if (collector.Size() != size || !collector.VerifyAll(1))
                        return -1;
                    collector.Clear();
                }
            }
            best = std::min(best, ::Seconds(start, Clock::now()));
        }
        return best / double(size * groups);
    }
};
// `outer` x `inner` loop over the argument signature (stack: sig, then the
// two loop indices): `2 PICK <key> op`, the plain forms dropping their
// Boolean; CHECKMULTISIG(VERIFY) as a 1-of-`keys` selecting the first key
// (the others are named and not checked).
Script SpendLoop(size_t outer, size_t inner, const VmBytes &key, uint8_t op,
                 size_t keys = 1) {
    const bool multisig = op == 0xc4 || op == 0xc5;
    Script s;
    s.Num(int64_t(outer)).Op(0x69).Num(int64_t(inner)).Op(0x69);
    if (multisig) {
        VmBytes bitfield((keys + 7) / 8, 0);
        bitfield[0] = 1;
        s.Push(bitfield);
    }
    s.Num(multisig ? 3 : 2).Op(0x7d).Push(key);
    if (multisig) {
        for (size_t k = 1; k < keys; ++k) s.Push(Filled(32, uint8_t(k)));
        s.Num(1).Num(int64_t(keys));
    }
    s.Op(op);
    if (op == 0xbb || op == 0xc4) s.Op(0x79);
    s.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x79).Op(0x4e);
    return s;
}
// BLS12-381 test points: multiples of the generators by fixed odd scalars
// close to r, all distinct, compressed.
std::vector<uint8_t> BlsScalar(uint64_t seed) {
    // r - 1 - 2 * seed, little-endian: 255-bit scalars with dense bits.
    std::vector<uint8_t> s = ParseHex(
        "00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73");
    uint64_t borrow = 2 * seed;
    for (size_t i = 0; i < s.size() && borrow; ++i) {
        const uint64_t v = s[i];
        s[i] = uint8_t(v - (borrow & 0xff));
        borrow = (borrow >> 8) + (v < (borrow & 0xff) ? 1 : 0);
    }
    return s;
}
VmBytes BlsG1(uint64_t seed) {
    const auto k = BlsScalar(seed + 1000);
    blst_p1 p;
    blst_p1_mult(&p, blst_p1_generator(), k.data(), 255);
    VmBytes out(48);
    blst_p1_compress(out.data(), &p);
    return out;
}
VmBytes BlsG2(uint64_t seed) {
    const auto k = BlsScalar(seed + 2000);
    blst_p2 p;
    blst_p2_mult(&p, blst_p2_generator(), k.data(), 255);
    VmBytes out(96);
    blst_p2_compress(out.data(), &p);
    return out;
}
// Seconds per BLS instruction and its charge, over `runs` runs of a script
// that executes it `per_script` times.
double BlsSeconds(const Script &script, size_t per_script, size_t runs,
                  double &charged) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto start = Clock::now();
        VmChargedResult result;
        for (size_t r = 0; r < runs; ++r) {
            result = EvaluateVmCharged(script.bytes, {}, NODE_PROFILE, cost);
            if (result.invocation.status != VmStatus::Success) {
                std::printf("NOT RUN: %s\n", result.invocation.error.c_str());
                return -1;
            }
        }
        best = std::min(best, Seconds(start, Clock::now()));
        charged = double(result.accounting_cost) / double(per_script);
    }
    return best / double(runs * per_script);
}
// ML-DSA keys and signatures for the timing rows, from a fixed stream:
// the key and the signature are as costly to check as random ones.
uint64_t g_mldsa_rng = 0x9e3779b97f4a7c15ULL;
void MlDsaTimingRandom(uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        g_mldsa_rng ^= g_mldsa_rng << 13;
        g_mldsa_rng ^= g_mldsa_rng >> 7;
        g_mldsa_rng ^= g_mldsa_rng << 17;
        out[i] = uint8_t(g_mldsa_rng);
    }
}
// SHRINCS (CHECKDATASIG / CHECKDATAMULTISIG algorithms 7..9). The signatures are the
// shared vectors (vm_test/shrincs_vectors.json), made by the BIP 363
// reference. A stateful check's work is fixed by its depth (the constant
// sum fixes 240 chain steps). A stateless one's varies with the digits the
// hypertree's messages give: `steps` is what this signature took, and the
// projection scales the time to the worst case, 5 layers of 510 steps (all
// 32 message digits 0, checksum 1e0), keeping the rest of the work, about
// SHRINCS_FIXED_HASHES compressions, fixed.
constexpr double SHRINCS_WORST_STEPS = 5 * 510;
constexpr double SHRINCS_FIXED_HASHES = 250;
struct ShrincsVector {
    std::string name;
    int algorithm;
    VmBytes pk, msg, sig;
};
std::vector<ShrincsVector> LoadShrincsVectors(const char *path) {
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    UniValue root;
    std::vector<ShrincsVector> out;
    if (!root.read(ss.str())) return out;
    const UniValue &valid = root["valid"];
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue &v = valid[i];
        out.push_back({v["name"].get_str(), v["algorithm"].getInt<int>(),
                       ParseHex(v["pubkey"].get_str()),
                       ParseHex(v["msg"].get_str()),
                       ParseHex(v["sig"].get_str())});
    }
    return out;
}
// The opcode alone: the operands are the invocation's arguments, so the
// charge is the opcode's own price and two pushes and bytes of script.
Script ShrincsScript(const ShrincsVector &v, uint8_t op) {
    Script s;
    s.Num(v.algorithm).Op(op);
    if (op == 0xbd) s.Op(0x79);
    s.Op(0x4e);
    return s;
}
// Time per check: `runs` evaluations; the VERIFY form's collector, holding
// that one check, is verified after each (a batch of one).
double ShrincsSeconds(const ShrincsVector &v, uint8_t op, size_t runs,
                      double &charged) {
    const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
    const Script script = ShrincsScript(v, op);
    const std::vector<VmBytes> args{v.sig, v.msg, v.pk};
    double best = 1e9;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto start = Clock::now();
        for (size_t r = 0; r < runs; ++r) {
            BatchSigCollector batch;
            const auto result =
                EvaluateVmCharged(script.bytes, args, NODE_PROFILE, cost, 0, 0,
                                  nullptr, op == 0xc6 ? &batch : nullptr);
            if (result.invocation.status != VmStatus::Success) return -1;
            if (op == 0xc6 && (batch.Size() != 1 || !batch.VerifyAll(1)))
                return -1;
            charged = double(result.accounting_cost);
        }
        best = std::min(best, Seconds(start, Clock::now()));
    }
    return best / double(runs);
}

void PriceRow(const std::string &name, double seconds, double charged,
              double hash) {
    if (seconds < 0) {
        std::printf("%-52s NOT RUN\n", name.c_str());
        ++g_failures;
        return;
    }
    // The price the calibration method asks for, 1.5 times the time, in
    // units of 100 ns and in units of the hash timed above.
    const double ratio = seconds / (charged * hash);
    std::printf("%-52s %8.2f us  hash %5.1f ns  1.5t/100ns %6.0f  1.5t/hash "
                "%6.0f  charged %8.1f  %4.2f hash-times/cu %s\n",
                name.c_str(), seconds * 1e6, hash * 1e9,
                std::ceil(1.5 * seconds / 1e-7),
                std::ceil(1.5 * seconds / hash), charged, ratio,
                ratio > MAX_RATIO ? "OVER" : "ok");
    if (ratio > MAX_RATIO) ++g_failures;
}
} // namespace

int main(int argc, char **argv) {
    const std::string only = argc > 1 ? argv[1] : "";
    auto want = [&](const char *group) {
        return only.empty() || only == group;
    };
    g_hash_seconds = TimeHash();
    std::printf("one cost unit (tagged BLAKE3 node hash): %.1f ns\n",
                g_hash_seconds * 1e9);
    std::printf("a case is OVER above %.1f hash-times per unit charged\n\n",
                MAX_RATIO);

    if (want("baseline")) {
        // NODEHASH in a loop: the reference the schedule is built on.
        Script body;
        body.Push(Filled(32, 1)).Push(Filled(32, 2)).Op(0xbf).Op(0x79);
        RunCase("NODEHASH loop", Loop2(100, 100, body));
    }

    if (want("batch") || want("mldsa")) {
        // ML-DSA (profiles 4 to 6) is checked inline in both forms, so its
        // VERIFY form is the plain one: timed as a one-signature script and
        // as a loop of eight, on valid signatures (the accepting path does
        // every step of verification).
        SetMlDsaRandomSource(MlDsaTimingRandom);
        const VmBytes message = Filled(32, 0x33);
        for (const uint8_t algorithm : {uint8_t(4), uint8_t(5), uint8_t(6)}) {
            const MlDsaParams params = algorithm == 4   ? MlDsaParams::MlDsa44
                                       : algorithm == 5 ? MlDsaParams::MlDsa65
                                                        : MlDsaParams::MlDsa87;
            const char *name = algorithm == 4   ? "ML-DSA-44"
                               : algorithm == 5 ? "ML-DSA-65"
                                                : "ML-DSA-87";
            std::vector<uint8_t> pk, sk;
            MlDsaKeypair(params, pk, sk);
            const VmBytes key(pk.begin(), pk.end());
            const VmBytes signature = MlDsaSign(params, sk, message, {});
            for (const uint8_t op : {uint8_t(0xbd), uint8_t(0xc6)}) {
                const std::string form = op == 0xbd ? " plain" : " VERIFY";
                double charged = 0;
                double hash = TimeHash();
                const Script one =
                    DataSigLoop(1, 1, signature, message, key, algorithm, op);
                const double one_seconds = PlainSeconds(one, 1, 2048, charged);
                PriceRow(std::string(name) + form + ", one per script",
                         one_seconds, charged, hash);
                hash = TimeHash();
                const Script loop =
                    DataSigLoop(2, 4, signature, message, key, algorithm, op);
                const double loop_seconds = PlainSeconds(loop, 8, 256, charged);
                PriceRow(std::string(name) + form + ", eight per script",
                         loop_seconds, charged, hash);
                // A wrong signature of the right size does as much work: a
                // byte of z flipped, past the 32-, 48- or 64-byte challenge.
                VmBytes wrong = signature;
                wrong[algorithm == 4 ? 40 : algorithm == 5 ? 56 : 72] ^= 1;
                if (op == 0xbd) {
                    hash = TimeHash();
                    const Script bad = DataSigLoop(1, 1, wrong, message, key,
                                                   algorithm, op);
                    const double bad_seconds =
                        PlainSeconds(bad, 1, 2048, charged);
                    PriceRow(std::string(name) + " plain, failing signature",
                             bad_seconds, charged, hash);
                }
            }
        }
    }
    if (want("shrincs")) {
        const auto vectors = LoadShrincsVectors(
            std::getenv("SHRINCS_VECTORS") ? std::getenv("SHRINCS_VECTORS")
                                           : LOTUS_SHRINCS_VECTORS);
        if (vectors.empty()) {
            std::printf("shrincs: no vectors at %s\n", LOTUS_SHRINCS_VECTORS);
            ++g_failures;
        }
        for (const auto &v : vectors) {
            size_t steps = 0;
            if (!VerifyShrincsSignature(v.msg, v.sig, {}, v.pk,
                                        uint8_t(v.algorithm - 7), &steps)) {
                std::printf("%s does not verify\n", v.name.c_str());
                ++g_failures;
                continue;
            }
            const bool stateless = v.sig[0] == 0xff;
            const size_t depth = stateless ? 0 : 255 - v.sig[0];
            for (const uint8_t op : {uint8_t(0xbd), uint8_t(0xc6)}) {
                double charged = 0;
                double hash = TimeHash();
                const double seconds = ShrincsSeconds(v, op, 64, charged);
                char label[160];
                std::snprintf(label, sizeof(label), "%s %s (%s, msg %zu)",
                              v.name.c_str(), op == 0xbd ? "plain" : "VERIFY",
                              stateless ? "stateless"
                                        : ("depth " + std::to_string(depth)).c_str(),
                              v.msg.size());
                PriceRow(label, seconds, charged, hash);
                if (stateless && seconds > 0) {
                    const double worst =
                        seconds * (SHRINCS_FIXED_HASHES + SHRINCS_WORST_STEPS) /
                        (SHRINCS_FIXED_HASHES + double(steps));
                    std::snprintf(label, sizeof(label),
                                  "  projected worst case (%zu -> %.0f steps)",
                                  steps, SHRINCS_WORST_STEPS);
                    PriceRow(label, worst, charged, hash);
                }
            }
        }
    }
    if (want("datamultisig")) {
        // CHECKDATAMULTISIG (fd) and CHECKDATAMULTISIGVERIFY (fe) over every
        // profile, at m = n = 1 and 16, and ML-DSA also at the largest m = n
        // whose keys and signatures fit the stack (17 of ML-DSA-44, 12 of
        // ML-DSA-65, 9 of ML-DSA-87). The operands are arguments, every signature valid (the
        // accepting path does every step). Each row times the script
        // `<m> <n> <alg> op [DROP] ONE` over its arguments, as a node runs
        // it; the VERIFY form of profiles 0 to 3 is run into a collector of
        // its own, which is then checked on one thread (a batch of m, as a
        // block holding the script alone would check it). The row fails
        // unless ceil(1.5 x t / t(H_ref)) <= the script's charge, which is
        // CHECKDATASIG(VERIFY)'s price times m and 13 to 48 units more.
        SetMlDsaRandomSource(MlDsaTimingRandom);
        const VmBytes message = Filled(32, 0x33);
        struct Profile {
            int algorithm;
            const char *name;
            VmBytes key, signature;
            uint64_t plain, verify;
            bool ok = false;
        };
        std::vector<Profile> profiles{
            {0, "BIP340", {}, {}, 320, 320},
            {1, "P-256", {}, {}, 870, 870},
            {2, "Ed25519", {}, {}, 49'400, 41'000},
            {3, "secp256k1 ECDSA", {}, {}, 330, 330},
            {4, "ML-DSA-44", {}, {}, 730, 730},
            {5, "ML-DSA-65", {}, {}, 1'150, 1'150},
            {6, "ML-DSA-87", {}, {}, 2'000, 2'000}};
        profiles[0].ok = Secp256k1Sign(message, true, profiles[0].key,
                                       profiles[0].signature);
        profiles[1].ok =
            P256Sign(message, profiles[1].key, profiles[1].signature);
        profiles[2].ok =
            Ed25519Sign(message, profiles[2].key, profiles[2].signature);
        profiles[3].ok = Secp256k1Sign(message, false, profiles[3].key,
                                       profiles[3].signature);
        for (const int a : {4, 5, 6}) {
            const MlDsaParams params = a == 4   ? MlDsaParams::MlDsa44
                                       : a == 5 ? MlDsaParams::MlDsa65
                                                : MlDsaParams::MlDsa87;
            std::vector<uint8_t> pk, sk;
            MlDsaKeypair(params, pk, sk);
            profiles[a].key.assign(pk.begin(), pk.end());
            profiles[a].signature = MlDsaSign(params, sk, message, {});
            profiles[a].ok = true;
        }
        const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
        for (const Profile &p : profiles) {
            if (!p.ok) {
                std::printf("%-52s NOT RUN: no key\n", p.name);
                ++g_failures;
                continue;
            }
            // 16 ML-DSA-65 or ML-DSA-87 keys and signatures do not fit the
            // stack.
            std::vector<size_t> sizes{1};
            if (p.algorithm < 5) sizes.push_back(16);
            if (p.algorithm == 4) sizes.push_back(17);
            if (p.algorithm == 5) sizes.push_back(12);
            if (p.algorithm == 6) sizes.push_back(9);
            for (const size_t m : sizes)
                for (const uint8_t op : {uint8_t(0xfd), uint8_t(0xfe)}) {
                    const bool deferred = op == 0xfe && p.algorithm <= 3;
                    std::vector<VmBytes> args;
                    VmBytes field((m + 7) / 8, 0);
                    for (size_t k = 0; k < m; ++k)
                        field[k / 8] |= uint8_t(1u << (k % 8));
                    args.push_back(field);
                    for (size_t k = 0; k < m; ++k) args.push_back(p.signature);
                    args.push_back(message);
                    for (size_t k = 0; k < m; ++k) args.push_back(p.key);
                    Script script;
                    script.Num(int64_t(m)).Num(int64_t(m)).Num(p.algorithm);
                    script.Op(op);
                    if (op == 0xfd) script.Op(0x79);
                    script.Op(0x4e);
                    const size_t runs = std::max<size_t>(1, 32 / m);
                    double charged = 0;
                    auto run = [&](const Script &s, bool collect) {
                        double best = 1e9;
                        for (int attempt = 0; attempt < 5; ++attempt) {
                            const auto start = Clock::now();
                            for (size_t r = 0; r < runs; ++r) {
                                BatchSigCollector batch;
                                const auto result = EvaluateVmCharged(
                                    s.bytes, args, NODE_PROFILE, cost, 0, 0,
                                    nullptr, collect ? &batch : nullptr);
                                if (result.invocation.status !=
                                        VmStatus::Success ||
                                    (collect && (batch.Size() != m ||
                                                 !batch.VerifyAll(1))))
                                    return -1.0;
                                charged = double(result.accounting_cost);
                            }
                            best = std::min(best, Seconds(start, Clock::now()));
                        }
                        return best / double(runs);
                    };
                    const std::string name =
                        std::string(op == 0xfd ? "CHECKDATAMULTISIG "
                                               : "CHECKDATAMULTISIGVERIFY ") +
                        p.name + " " + std::to_string(m) + "-of-" +
                        std::to_string(m);
                    const double t = run(script, deferred);
                    if (t < 0) {
                        std::printf("%-52s NOT RUN\n", name.c_str());
                        ++g_failures;
                        continue;
                    }
                    // The script around the opcode: its bytes, three
                    // constants, DROP and ONE, under 64 units.
                    const double price =
                        double(m) * double(op == 0xfd ? p.plain : p.verify);
                    if (charged < price || charged > price + 64) {
                        std::printf("%-52s WRONG CHARGE %.0f\n", name.c_str(),
                                    charged);
                        ++g_failures;
                    }
                    const double hash = TimeHash();
                    PriceRow(name, t, charged, hash);
                    if (std::ceil(1.5 * t / hash) > charged) {
                        std::printf("%-52s UNDER-CHARGED: needs %.0f, charged "
                                    "%.1f\n",
                                    name.c_str(), std::ceil(1.5 * t / hash),
                                    charged);
                        ++g_failures;
                    }
                }
        }
    }
    if (want("static")) {
        // Pricing must take time linear in the script, as its charge does.
        // These scripts made it quadratic while the size pass copied its
        // whole abstract stack for every instruction it visited. A loop
        // whose literal bound is zero is charged nothing for its body,
        // which the pass still walks: its state after the loop depends on
        // the body.
        {
            // 0 ENUMERATE { 0 ENUMERATE { push x N, 2DROP x N/2 } } True
            Script s;
            const size_t pushes = 6600;
            s.Num(0).Op(0x69).Num(0).Op(0x69);
            s.Ops(0x00, pushes).Ops(0x72, pushes / 2).Op(0x79);
            s.Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("static pass: zero-bound nested loops, balanced body", s,
                    {}, 1);
            StaticCase("static pass alone: same script", s, {}, true);
        }
        {
            // 0 ENUMERATE { push x N } True: one walk, never balanced.
            Script s;
            s.Num(0).Op(0x69).Ops(0x00, 9990).Op(0x6a).Op(0x4e);
            RunCase("static pass: zero-bound loop of 9,990 pushes", s, {}, 1);
        }
        {
            // Straight-line code under 1,000 arguments, all dropped again.
            Script s;
            s.Ops(0x60, 9000).Ops(0x72, 499).Op(0x79).Op(0x4e);
            const std::vector<VmBytes> args(999, VmBytes{});
            RunCase("static pass: 9,000 NOPs under 999 arguments", s, args,
                    1);
        }
        {
            // A witness may carry 65,535 arguments (the transaction
            // profile's cap). The VM refuses more than 1,000, but the cost
            // of the transaction is computed first, from the witness alone.
            Script s;
            s.Ops(0x60, 9999).Op(0x4e);
            const std::vector<VmBytes> args(65535, VmBytes{});
            StaticCase("static pass alone: 9,999 NOPs, 65,535 arguments", s,
                       args, false);
        }
        // Instructions whose rule touches the whole tracked stack, over the
        // deepest stack a script can build: conditionals, breaks and
        // computed PICK and ROLL indices.
        const std::vector<VmBytes> deep(999, VmBytes{});
        {
            // 999 arguments, 4,000 pushes, then 1,990 empty conditionals.
            Script s;
            s.Ops(0x00, 4000);
            for (int i = 0; i < 1990; ++i) s.Op(0x00).Op(0x61).Op(0x64);
            StaticCase("static pass alone: 1,990 IFs over 5,000 items", s,
                       deep, false);
        }
        {
            // 999 arguments, 4,000 pushes, then 1,190 non-empty IF 0 DROP ENDIF.
            Script s;
            s.Ops(0x00, 4000);
            for (int i = 0; i < 1190; ++i)
                s.Op(0x00).Op(0x61).Op(0x00).Op(0x79).Op(0x64);
            StaticCase("static pass alone: 1,190 IF 0 DROP ENDIF, 5,000 items",
                       s, deep, false);
        }
        {
            Script s;
            s.Ops(0x00, 4000);
            for (int i = 0; i < 1990; ++i) s.Op(0x00).Op(0x60).Op(0x7d);
            StaticCase("static pass alone: 1,990 computed PICKs, 5,000 items",
                       s, deep, false);
        }
        {
            Script s;
            s.Ops(0x00, 4000);
            for (int i = 0; i < 1990; ++i) s.Op(0x00).Op(0x60).Op(0x7e);
            StaticCase("static pass alone: 1,990 computed ROLLs, 5,000 items",
                       s, deep, false);
        }
        {
            // A loop body of 1,990 COND_BREAKs that are never taken.
            Script s;
            s.Ops(0x00, 4000).Op(0x4e).Op(0x69).Op(0x79);
            for (int i = 0; i < 1990; ++i) s.Op(0x00).Op(0x4e).Op(0x6d);
            s.Op(0x6a).Op(0x4e);
            StaticCase("static pass alone: 1,990 COND_BREAKs, 5,000 items", s,
                       deep, false);
        }
        {
            // Nested loops whose bodies widen a bound: walked four times.
            Script s;
            s.Push(VmBytes(1, 0xaa)).Num(2).Op(0x69).Op(0x79).Num(2).Op(0x69)
                .Op(0x79);
            for (int i = 0; i < 4950; ++i) s.Op(0x7a).Op(0x88);
            s.Op(0x6a).Op(0x6a).Op(0x79).Op(0x4e);
            StaticCase("static pass alone: nested widening loops", s, {},
                       false);
        }
    }

    if (want("stack")) {
        {
            // ROLL from the bottom of a 982-item stack (within invocation cap).
            Script s;
            s.Ops(0x00, 980);
            Script body;
            body.Num(980).Op(0x7e);
            Script loop = Loop2(160, 160, body);
            loop.bytes.pop_back();
            s.Append(loop).Ops(0x72, 490).Op(0x4e);
            RunCase("ROLL 980 deep, 25,600 times", s);
        }
        {
            // Copy and release an 8,192-byte element.
            Script body;
            body.Num(2).Op(0x7d).Op(0x79);
            Script s;
            s.Push(Filled(8192, 7));
            Script loop = Loop2(100, 100, body);
            loop.bytes.pop_back();
            s.Append(loop).Op(0x79).Op(0x4e);
            RunCase("PICK/DROP of an 8,192-byte element", s);
        }
    }

    if (want("numeric")) {
        const VmBytes big = BigPositive(1024);
        const VmBytes half = BigPositive(512, 0x5a);
        VmBytes quarter = BigPositive(1024, 0x11);
        quarter.back() = 0x01;
        struct Unary {
            const char *name;
            uint8_t op;
        };
        for (const Unary &u : {Unary{"LOG of 1,024 bytes", 0xb3},
                               Unary{"SQRT of 1,024 bytes", 0xb4},
                               Unary{"NEGATE of 1,024 bytes", 0x9a},
                               Unary{"BIN2NUM of 1,024 bytes", 0x8b}}) {
            Script s;
            s.Push(big);
            Script loop;
            // The operand sits under the loop indexes: PICK it instead.
            loop.Num(8).Op(0x69).Num(8).Op(0x69);
            loop.Num(2).Op(0x7d).Op(u.op).Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x79).Op(0x4e);
            RunCase(u.name, s);
        }
        struct Binary {
            const char *name;
            uint8_t op;
            const VmBytes *a, *b;
        };
        for (const Binary &b :
             {Binary{"MUL 1,024 x 1,024 bytes", 0xa0, &big, &big},
              Binary{"DIV 1,024 / 512 bytes", 0xa1, &big, &half},
              Binary{"MOD 1,024 % 512 bytes", 0xa2, &big, &half},
              Binary{"ADD 1,024 + 512 bytes", 0x9e, &quarter, &half},
              Binary{"MUL128_WIDE 1,024 x 1,024 bytes", 0xb2, &big, &big},
              Binary{"NUMEQUAL 1,024 bytes", 0xa6, &big, &big}}) {
            Script s;
            s.Push(*b.a).Push(*b.b);
            Script loop;
            loop.Num(8).Op(0x69).Num(8).Op(0x69);
            loop.Num(3).Op(0x7d).Num(3).Op(0x7d).Op(b.op).Op(0x79);
            if (b.op == 0xb2) loop.Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x72).Op(0x4e);
            RunCase(b.name, s);
        }
    }

    if (want("modular")) {
        // MULMOD (83), MODEXP (f9) and MODINV (fa) at worst-case operands:
        // odd moduli of every width up to 1,024 bytes, operands as wide as
        // the modulus, all-ones exponents, and consecutive Fibonacci numbers
        // for MODINV (the most extended-Euclid steps for their size). Each
        // row times `iters` executions of the opcode against the same script
        // with the opcode replaced by drops, and compares the difference,
        // per execution, with the difference in charge: the price the
        // calibration rule asks is ceil(1.5 x t / t(H_ref)).
        auto odd = [](size_t width, uint8_t fill) {
            VmBytes v = BigPositive(width, fill);
            v[0] |= 1;
            return v;
        };
        // A positive N of `bits` one bits.
        auto ones = [](size_t bits) {
            VmBytes v(std::max<size_t>(16, bits / 8 + 1), 0);
            for (size_t i = 0; i < bits; ++i) v[i / 8] |= uint8_t(1u << (i % 8));
            return v;
        };
        // F(n-1), F(n) with F(n) at most `width` bytes as a positive N.
        auto fibonacci = [](size_t width) {
            std::vector<uint8_t> a(width + 1, 0), b(width + 1, 0);
            b[0] = 1;
            while (true) {
                std::vector<uint8_t> c(width + 1, 0);
                unsigned carry = 0;
                for (size_t i = 0; i <= width; ++i) {
                    unsigned t = unsigned(a[i]) + b[i] + carry;
                    c[i] = uint8_t(t);
                    carry = t >> 8;
                }
                if (carry || c[width] || (c[width - 1] & 0x80)) break;
                a = b;
                b = c;
            }
            a.resize(width);
            b.resize(width);
            return std::pair<VmBytes, VmBytes>{VmBytes(a.begin(), a.end()),
                                                VmBytes(b.begin(), b.end())};
        };
        struct Mod {
            std::string name;
            std::vector<VmBytes> operands; // bottom to top
            uint8_t op;
            size_t iters;
            bool literal_exponent = false;
            int64_t exponent = 65537; // the constant pushed when literal_exponent
        };
        std::vector<Mod> rows;
        for (size_t w : {16, 32, 48, 64, 128, 256, 512, 1024}) {
            const VmBytes m = odd(w, 0xc3);
            rows.push_back({"MULMOD " + std::to_string(w) + " bytes",
                            {BigPositive(w, 0x5a), BigPositive(w, 0x3c), m}, 0x83,
                            size_t(w >= 512 ? 16 : 128)});
            auto [f0, f1] = fibonacci(w);
            rows.push_back({"MODINV " + std::to_string(w) + " bytes (Fibonacci)",
                            {f0, f1}, 0xfa, size_t(w >= 512 ? 2 : 16)});
            // An odd a under a power of two always has an inverse.
            VmBytes pow2(w, 0);
            pow2[w - 1] = 0x40;
            rows.push_back({"MODINV " + std::to_string(w) + " bytes (random)",
                            {odd(w, 0x5a), pow2}, 0xfa, size_t(w >= 512 ? 2 : 16)});
        }
        for (size_t w : {16, 32, 48, 64, 128, 256, 512, 1024}) {
            const VmBytes m = odd(w, 0xc3);
            for (size_t bits : {size_t(17), size_t(128), 8 * w - 1}) {
                if (bits > 8 * w - 1) continue;
                // A full exponent at 512 bytes or more is charged over the
                // invocation cap, so it never runs.
                if (w >= 512 && bits == 8 * w - 1) continue;
                rows.push_back({"MODEXP " + std::to_string(w) + " bytes, " +
                                    std::to_string(bits) + "-bit exponent",
                                {BigPositive(w, 0x5a), m, ones(bits)}, 0xf9,
                                size_t(w >= 256 ? 1 : 8)});
            }
        }
        // 65537 as a constant just before the opcode: priced at 17 bits.
        rows.push_back({"MODEXP 256 bytes, constant exponent 65537",
                        {BigPositive(256, 0x5a), odd(256, 0xc3)}, 0xf9, 8, true});
        // Wide operands under a small modulus: the reduction divides by m
        // once per quotient limb, so its cost follows the operand's width,
        // not the modulus's.
        for (size_t wm : {16, 32, 64}) {
            const VmBytes m = odd(wm, 0xc3);
            const std::string mod = ", m " + std::to_string(wm) + " bytes";
            for (size_t wa : {256, 1024}) {
                const std::string a = std::to_string(wa) + " bytes";
                rows.push_back({"MULMOD a " + a + ", b 16" + mod,
                                {BigPositive(wa, 0x5a), BigPositive(16, 0x3c), m},
                                0x83, 128});
                rows.push_back({"MULMOD a, b " + a + mod,
                                {BigPositive(wa, 0x5a), BigPositive(wa, 0x3c), m},
                                0x83, 128});
                rows.push_back({"MODEXP base " + a + ", e = 0" + mod,
                                {BigPositive(wa, 0x5a), m, ones(0)}, 0xf9, 128});
                rows.push_back({"MODEXP base " + a + ", 17-bit e" + mod,
                                {BigPositive(wa, 0x5a), m, ones(17)}, 0xf9, 64});
                rows.push_back({"MODINV a " + a + mod,
                                {BigPositive(wa, 0x5a), m}, 0xfa, 16});
                // A constant exponent prices MODEXP at its bit length, so
                // the base's reduction is most of what a small one pays.
                for (int64_t e : {int64_t(0), int64_t(3)}) {
                    rows.push_back({"MODEXP base " + a + ", constant e = " +
                                        std::to_string(e) + mod,
                                    {BigPositive(wa, 0x5a), m}, 0xf9, 128, true, e});
                }
            }
        }
        {
            // Shapes an independent review tried against the pricing:
            // negative operands under wide moduli, small moduli in wide
            // containers, m = 1, moduli whose top limb maximises Knuth
            // normalisation, wide exponents, and e = 0 at small sizes.
            auto neg = [](size_t width, uint8_t low) { // -low as width bytes
                VmBytes v(width, 0xff);
                v[0] = uint8_t(0x100 - low);
                return v;
            };
            // small value `val` in a `width`-byte container
            auto smallv = [](size_t width, uint64_t lo, uint64_t hi) {
                VmBytes v(width, 0);
                for (int i = 0; i < 8; ++i) v[i] = uint8_t(lo >> (8 * i));
                for (int i = 0; i < 8; ++i) v[8 + i] = uint8_t(hi >> (8 * i));
                return v;
            };
            // modulus with top machine limb = 1 (shift 63), width bytes
            auto toplimb1 = [&](size_t width) {
                VmBytes v = odd(width, 0xff);
                for (size_t i = width - 8; i < width; ++i) v[i] = 0;
                v[width - 8] = 1;
                return v;
            };
            for (size_t w : {128, 256, 512, 768, 1024}) {
                const std::string ws = std::to_string(w);
                rows.push_back({"NEG MULMOD -1,-1 m " + ws, {neg(16, 1), neg(16, 1), odd(w, 0xc3)}, 0x83, size_t(w >= 512 ? 16 : 64)});
                rows.push_back({"NEG MULMOD -1,-1 m " + ws + " top1", {neg(16, 1), neg(16, 1), toplimb1(w)}, 0x83, size_t(w >= 512 ? 16 : 64)});
                rows.push_back({"NEG MULMOD -1,-1 m " + ws + " 0x80..", {neg(16, 1), neg(16, 1), odd(w, 0xff)}, 0x83, size_t(w >= 512 ? 16 : 64)});
                rows.push_back({"NEG MULMOD -1, b w, m " + ws, {neg(16, 1), BigPositive(w, 0x5a), odd(w, 0xc3)}, 0x83, size_t(w >= 512 ? 16 : 64)});
                rows.push_back({"REF MULMOD w,w m " + ws, {BigPositive(w, 0x5a), BigPositive(w, 0x3c), odd(w, 0xc3)}, 0x83, size_t(w >= 512 ? 16 : 64)});
            }
            // wide operands, moduli in between
            for (size_t wm : {128, 512, 768, 1000})
                rows.push_back({"MID MULMOD 1024,1024 m " + std::to_string(wm), {BigPositive(1024, 0x5a), BigPositive(1024, 0x3c), odd(wm, 0xc3)}, 0x83, 16});
            for (size_t wm : {128, 512, 768, 1000})
                rows.push_back({"MID MODINV 1024 m " + std::to_string(wm), {BigPositive(1024, 0x5a), odd(wm, 0xc3)}, 0xfa, 4});
            // wide exponents, small moduli
            rows.push_back({"WIDE MODEXP m16 e8191", {BigPositive(16, 0x5a), odd(16, 0xc3), ones(8191)}, 0xf9, 2});
            rows.push_back({"WIDE MODEXP m16 top1 e8191", {BigPositive(16, 0x5a), smallv(16, 0xfffffffffffffff1ull, 1), ones(8191)}, 0xf9, 2});
            rows.push_back({"WIDE MODEXP m16 1limb e8191", {BigPositive(16, 0x5a), smallv(16, 0xfffffffffffffff1ull, 0), ones(8191)}, 0xf9, 2});
            rows.push_back({"WIDE MODEXP m16=1 e8191 base1024", {BigPositive(1024, 0x5a), smallv(16, 1, 0), ones(8191)}, 0xf9, 2});
            rows.push_back({"WIDE MODEXP m32 e8191", {BigPositive(32, 0x5a), odd(32, 0xc3), ones(8191)}, 0xf9, 1});
            rows.push_back({"WIDE MODEXP m32 top1 e8191", {BigPositive(32, 0x5a), toplimb1(32), ones(8191)}, 0xf9, 1});
            rows.push_back({"WIDE MODEXP m48 e4000", {BigPositive(48, 0x5a), odd(48, 0xc3), ones(4000)}, 0xf9, 1});
            rows.push_back({"MODEXP m16 e127 neg base", {neg(16, 1), odd(16, 0xc3), ones(127)}, 0xf9, 8});
            // padded moduli: small value in a wide container
            for (size_t wb : {64, 128, 192, 256}) {
                for (size_t wm : {64, 128, 192, 256}) {
                    if (wm > wb) continue;
                    rows.push_back({"PAD MODEXP base " + std::to_string(wb) + " m(2limb) in " + std::to_string(wm) + " e=0", {BigPositive(wb, 0x5a), smallv(wm, 0xfffffffffffffff1ull, 1)}, 0xf9, 128, true, 0});
                    rows.push_back({"PAD MODEXP base " + std::to_string(wb) + " m(1limb) in " + std::to_string(wm) + " e=0", {BigPositive(wb, 0x5a), smallv(wm, 0xfffffffffffffff1ull, 0)}, 0xf9, 128, true, 0});
                }
            }
            // m = 1
            rows.push_back({"M1 MULMOD 1024,1024 m=1", {BigPositive(1024, 0x5a), BigPositive(1024, 0x3c), smallv(16, 1, 0)}, 0x83, 16});
            rows.push_back({"M1 MODINV 1024 m=1", {BigPositive(1024, 0x5a), smallv(16, 1, 0)}, 0xfa, 16});
            rows.push_back({"SMALLM MULMOD 1024,1024 m=3", {BigPositive(1024, 0x5a), BigPositive(1024, 0x3c), smallv(16, 3, 0)}, 0x83, 16});
            rows.push_back({"SMALLM MULMOD 1024,16 m=1limb", {BigPositive(1024, 0x5a), BigPositive(16, 0x3c), smallv(16, 0xfffffffffffffff1ull, 0)}, 0x83, 32});
            rows.push_back({"SMALLM MULMOD 1024,16 m top1", {BigPositive(1024, 0x5a), BigPositive(16, 0x3c), smallv(16, 0xfffffffffffffff1ull, 1)}, 0x83, 32});
            rows.push_back({"SMALLM MODINV 1024 m 1limb", {BigPositive(1024, 0x5a), smallv(16, 0xfffffffffffffff1ull, 0)}, 0xfa, 16});
            rows.push_back({"SMALLM MODEXP base1024 const0 m 1limb", {BigPositive(1024, 0x5a), smallv(16, 0xfffffffffffffff1ull, 0)}, 0xf9, 64, true, 0});
            rows.push_back({"SMALLM MODEXP base1024 const0 m top1", {BigPositive(1024, 0x5a), smallv(16, 0xfffffffffffffff1ull, 1)}, 0xf9, 64, true, 0});
            rows.push_back({"SMALLM MODEXP base1024 const0 m32 top1", {BigPositive(1024, 0x5a), toplimb1(32)}, 0xf9, 64, true, 0});
            for (size_t w : {16, 32, 64}) {
                auto [f0, f1] = fibonacci(w);
                rows.push_back({"FIB MODINV " + std::to_string(w), {f0, f1}, 0xfa, 16});
            }
            rows.push_back({"CTRL MODEXP base 64 m 64 odd e=0", {BigPositive(64, 0x5a), odd(64, 0xc3)}, 0xf9, 128, true, 0});
            rows.push_back({"CTRL MODEXP base 128 m 128 odd e=0", {BigPositive(128, 0x5a), odd(128, 0xc3)}, 0xf9, 128, true, 0});
            rows.push_back({"CTRL MODEXP base 16 m 16 odd e=0", {BigPositive(16, 0x5a), odd(16, 0xc3)}, 0xf9, 128, true, 0});
            rows.push_back({"CTRL MULMOD 16 16 16", {BigPositive(16, 0x5a), BigPositive(16, 0x3c), odd(16, 0xc3)}, 0x83, 128});
            rows.push_back({"PAD MULMOD 128,128 m(2limb) in 128", {BigPositive(128, 0x5a), BigPositive(128, 0x3c), smallv(128, 0xfffffffffffffff1ull, 1)}, 0x83, 128});
            rows.push_back({"PAD MODINV 128 m(2limb) in 128", {BigPositive(128, 0x5a), smallv(128, 0xfffffffffffffff1ull, 1)}, 0xfa, 32});
        }
        const VmCostProfile cost = ApprovedVmCostProfile(NODE_INVOCATION_CAP);
        for (const Mod &row : rows) {
            const size_t n = row.operands.size() + (row.literal_exponent ? 1 : 0);
            auto build = [&](bool with_op) {
                Script s;
                for (const auto &o : row.operands) s.Push(o);
                s.Num(int64_t(row.iters)).Op(0x69);
                // Copy the operands from under the loop index.
                for (size_t i = 0; i < row.operands.size(); ++i)
                    s.Num(int64_t(row.operands.size())).Op(0x7d);
                if (row.literal_exponent) s.Num(row.exponent);
                if (with_op) {
                    s.Op(row.op).Op(0x79);
                } else {
                    s.Ops(0x79, n);
                }
                s.Op(0x79).Op(0x6a).Ops(0x79, row.operands.size()).Op(0x4e);
                return s;
            };
            auto run = [&](const Script &s, size_t &charged) {
                double best = 1e9;
                VmChargedResult result;
                for (int i = 0; i < 3; ++i) {
                    const auto start = Clock::now();
                    result = EvaluateVmCharged(s.bytes, {}, NODE_PROFILE, cost);
                    best = std::min(best, Seconds(start, Clock::now()));
                }
                if (result.invocation.status != VmStatus::Success || !result.charged) {
                    std::printf("%-52s NOT RUN: %s\n", row.name.c_str(),
                                result.invocation.error.c_str());
                    ++g_failures;
                    return -1.0;
                }
                charged = result.accounting_cost;
                return best;
            };
            size_t with_cost = 0, without_cost = 0;
            const double t_with = run(build(true), with_cost);
            const double t_without = run(build(false), without_cost);
            if (t_with < 0 || t_without < 0) continue;
            const double t = std::max(0.0, t_with - t_without) / double(row.iters);
            // The opcode's own charge: the difference plus the drops it
            // replaced, each charged 1.
            const double charged =
                (double(with_cost) - double(without_cost)) / double(row.iters) +
                double(n) - 1.0;
            const double hash = TimeHash();
            PriceRow(row.name, t, charged, hash);
            // The calibration rule itself: the charge must cover 1.5 times
            // the time in hash units, on every row.
            if (std::ceil(1.5 * t / hash) > charged) {
                std::printf("%-52s UNDER-CHARGED: needs %.0f, charged %.1f\n",
                            row.name.c_str(), std::ceil(1.5 * t / hash),
                            charged);
                ++g_failures;
            }
        }
    }

    if (want("primitive")) {
        // The hash primitives alone, outside the VM, against the reference
        // hash timed just before each row: the per-KiB coefficient the
        // calibration method asks is ceil(1.5 x t(1 KiB) / t(H_ref)),
        // measured on 8,192 bytes. The VM's dispatch is in the base charge.
        const VmBytes input = Filled(8192, 9);
        auto per_kib = [&](const char *name, auto &&fn) {
            const double h = TimeHash();
            const size_t rounds = 2000;
            double best = 1e9;
            for (int attempt = 0; attempt < 5; ++attempt) {
                const auto start = Clock::now();
                for (size_t i = 0; i < rounds; ++i) fn();
                best = std::min(best, Seconds(start, Clock::now()) / rounds);
            }
            const double kib = best / 8.0;
            std::printf("%-40s %8.1f ns/KiB  %6.2f H_ref/KiB  price %3.0f cu/KiB\n",
                        name, kib * 1e9, kib / h, std::ceil(1.5 * kib / h));
        };
        volatile uint8_t sink = 0;
        per_kib("SHA256 (EVP)", [&] {
            uint8_t out[32];
            unsigned int len = 0;
            EVP_Digest(input.data(), input.size(), out, &len, EVP_sha256(),
                       nullptr);
            sink = sink + out[0];
        });
        per_kib("KECCAK256", [&] {
            uint8_t out[32];
            Keccak256 hasher;
            hasher.Write(Span<const uint8_t>{input.data(), input.size()});
            hasher.Finalize(Span<uint8_t>{out, 32});
            sink = sink + out[0];
        });
        per_kib("SHA3_256", [&] {
            uint8_t out[32];
            SHA3_256 hasher;
            hasher.Write(Span<const uint8_t>{input.data(), input.size()});
            hasher.Finalize(Span<uint8_t>{out, 32});
            sink = sink + out[0];
        });
        per_kib("POPCOUNT", [&] {
            uint64_t count = 0;
            const uint8_t *p = input.data();
            size_t n = input.size();
            auto swar = [](uint64_t x) {
                x -= (x >> 1) & 0x5555555555555555ULL;
                x = (x & 0x3333333333333333ULL) +
                    ((x >> 2) & 0x3333333333333333ULL);
                x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
                return (x * 0x0101010101010101ULL) >> 56;
            };
            while (n >= 8) {
                uint64_t word;
                std::memcpy(&word, p, 8);
                count += swar(word);
                p += 8;
                n -= 8;
            }
            if (n > 0) {
                uint64_t tail = 0;
                std::memcpy(&tail, p, n);
                count += swar(tail);
            }
            sink = sink + uint8_t(count);
        });
    }

    if (want("hash")) {
        struct Hasher {
            const char *name;
            uint8_t op;
        };
        for (const Hasher &h : {Hasher{"SHA256 of 8,192 bytes", 0xb8},
                                Hasher{"HASH256 of 8,192 bytes", 0xb9},
                                Hasher{"BLAKE3 of 8,192 bytes", 0xba},
                                Hasher{"LEAFHASH of 8,192 bytes", 0xbe},
                                Hasher{"KECCAK256 of 8,192 bytes", 0xb7},
                                Hasher{"SHA3_256 of 8,192 bytes", 0x84},
                                Hasher{"POPCOUNT of 8,192 bytes", 0x97}}) {
            Script s;
            s.Push(Filled(8192, 9));
            Script loop;
            loop.Num(16).Op(0x69).Num(16).Op(0x69);
            loop.Num(2).Op(0x7d).Op(h.op).Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x79).Op(0x4e);
            RunCase(h.name, s);
        }
        // The base charges: the same opcodes on one byte, where the
        // dispatch, not the bytes, is the work.
        for (const Hasher &h : {Hasher{"SHA256 of 1 byte", 0xb8},
                                Hasher{"KECCAK256 of 1 byte", 0xb7},
                                Hasher{"SHA3_256 of 1 byte", 0x84},
                                Hasher{"POPCOUNT of 1 byte", 0x97}}) {
            Script s;
            s.Push(Filled(1, 9));
            Script loop;
            loop.Num(16).Op(0x69).Num(16).Op(0x69);
            loop.Num(2).Op(0x7d).Op(h.op).Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x79).Op(0x4e);
            RunCase(h.name, s);
        }
        {
            // STATEHASH of 64 empty items.
            Script loop;
            loop.Num(64).Op(0x69).Num(64).Op(0x69);
            for (int i = 0; i < 64; ++i) loop.Op(0x4c).Op(0x00);
            loop.Num(64).Op(0xc3).Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("STATEHASH of 64 empty items", loop);
        }
    }

    if (want("hash")) {
        Script smt;
        smt.Op(0xc7).Op(0x79).Op(0x4e);
        RunCase("SMT_ROOT 256 siblings", smt,
                {Filled(32, 1), Filled(32, 2), Filled(32, 0xff), Filled(8192, 3)});
    }

    if (want("pq")) {
        auto pack_wots = [](uint32_t hash_alg, uint32_t n_code, uint32_t w_code,
                            uint32_t mode, uint32_t adrs_mode,
                            uint32_t target_sum = 0) -> __int128_t {
            return __int128_t(hash_alg | (n_code << 2) | (w_code << 3) |
                              (mode << 5) | (adrs_mode << 7) |
                              (target_sum << 9));
        };
        {
            // With zero seed, address, message and counter the first
            // sixteen SHA256 bytes give a nibble sum of 222.
            Script s;
            s.Num(pack_wots(0, 0, 1, 1, 1, 222)).Op(0xb5).Op(0x79).Op(0x4e);
            RunCase("WOTS_PK WOTS+C SHA256 n=16 b=4", s,
                    {Filled(514, 0), Filled(32, 0), Filled(16, 0), Filled(22, 0)});
        }
        {
            Script s;
            s.Num(pack_wots(1, 1, 0, 0, 1, 0)).Op(0xb5).Op(0x79).Op(0x4e);
            RunCase("WOTS_PK WOTS-TW BLAKE3 n=32 b=2 L=133", s,
                    {Filled(133 * 32, 0xaa), Filled(32, 0), Filled(32, 0x99),
                     Filled(22, 0)});
        }
        // WOTS_PK: WOTS-TW (n=16, b=4, L=35, worst-case msg = 0^16 -> 525 steps, 1074 cu)
        for (uint32_t alg : {0u, 1u}) {
            const char *name = alg == 0
                ? "WOTS_PK WOTS-TW SHA256 n=16 b=4 (525 steps)"
                : "WOTS_PK WOTS-TW BLAKE3 n=16 b=4 (525 steps)";
            Script s;
            s.Push(Filled(35 * 16, 0x55))
                .Push(Filled(16, 0x00))
                .Push(Filled(16, 0x44))
                .Push(Filled(22, 0x00));
            Script loop;
            loop.Num(8).Op(0x69).Num(8).Op(0x69);
            // Stack: sig msg pk_seed adrs_base i j (depth 6; sig is 5, msg 4, pk 3, adrs 2)
            loop.Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(pack_wots(alg, 0, 1, 0, 1, 0))
                .Op(0xb5)
                .Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x72).Op(0x72).Op(0x4e);
            RunCase(name, s);
        }
        // WOTS_PK: Plain WOTS (n=32, b=4, L=67, worst-case msg = 0^32, 2082 cu)
        for (uint32_t alg : {0u, 1u}) {
            const char *name = alg == 0
                ? "WOTS_PK Plain SHA256 n=32 b=4 (1005 steps)"
                : "WOTS_PK Plain BLAKE3 n=32 b=4 (1005 steps)";
            Script s;
            s.Push(Filled(67 * 32, 0x77))
                .Push(Filled(32, 0x00))
                .Push(VmBytes{})
                .Push(VmBytes{});
            Script loop;
            loop.Num(4).Op(0x69).Num(8).Op(0x69);
            loop.Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(pack_wots(alg, 1, 1, 2, 0, 0))
                .Op(0xb5)
                .Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x72).Op(0x72).Op(0x4e);
            RunCase(name, s);
        }
        // WOTS_PK: Worst-case b=8 (n=32, b=8, L=34, msg=0^32, 17,380 cu)
        for (uint32_t alg : {0u, 1u}) {
            const char *name = alg == 0
                ? "WOTS_PK WOTS-TW SHA256 n=32 b=8 (8670 steps)"
                : "WOTS_PK WOTS-TW BLAKE3 n=32 b=8 (8670 steps)";
            Script s;
            s.Push(Filled(34 * 32, 0x33))
                .Push(Filled(32, 0x00))
                .Push(Filled(32, 0x44))
                .Push(Filled(22, 0x00));
            Script loop;
            loop.Num(2).Op(0x69).Num(4).Op(0x69);
            loop.Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(pack_wots(alg, 1, 2, 0, 1, 0))
                .Op(0xb5)
                .Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x72).Op(0x72).Op(0x4e);
            RunCase(name, s);
        }
        // TWEAK_MERKLE: 255-step FXMSS (n=16: 513 cu, n=32: 1023 cu)
        for (uint32_t alg : {0u, 1u}) {
            for (uint32_t n_code : {0u, 1u}) {
                const size_t n = n_code ? 32 : 16;
                const char *name =
                    alg == 0
                        ? (n_code ? "TWEAK_MERKLE SHA256 n=32 k=255"
                                  : "TWEAK_MERKLE SHA256 n=16 k=255")
                        : (n_code ? "TWEAK_MERKLE BLAKE3 n=32 k=255"
                                  : "TWEAK_MERKLE BLAKE3 n=16 k=255");
                Script s;
                s.Push(Filled(n, 0x11))
                    .Push(Filled(255 * n, 0x22))
                    .Push(Filled(n, 0x33))
                    .Push(Filled(22, 0x00));
                Script loop;
                loop.Num(8).Op(0x69).Num(8).Op(0x69);
                loop.Num(5).Op(0x7d)
                    .Num(5).Op(0x7d)
                    .Num(5).Op(0x7d)
                    .Num(5).Op(0x7d)
                    .Num(__int128_t(alg | (n_code << 2)))
                    .Op(0xb6)
                    .Op(0x79);
                loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
                s.Append(loop).Op(0x72).Op(0x72).Op(0x4e);
                RunCase(name, s);
            }
        }
        // TWEAK_MERKLE: FORS 13-step with hash_leaf=1 (n=16: 31 cu)
        for (uint32_t alg : {0u, 1u}) {
            const char *name = alg == 0
                ? "TWEAK_MERKLE FORS SHA256 n=16 k=13 hash_leaf=1"
                : "TWEAK_MERKLE FORS BLAKE3 n=16 k=13 hash_leaf=1";
            Script s;
            s.Push(Filled(16, 0x11))
                .Push(Filled(13 * 16, 0x22))
                .Push(Filled(16, 0x33))
                .Push(Filled(22, 0x00));
            Script loop;
            loop.Num(16).Op(0x69).Num(16).Op(0x69);
            loop.Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(5).Op(0x7d)
                .Num(__int128_t(alg | 8u | 16u))
                .Op(0xb6)
                .Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a);
            s.Append(loop).Op(0x72).Op(0x72).Op(0x4e);
            RunCase(name, s);
        }
    }

    if (want("sig")) {
        const VmBytes message = Filled(32, 0x33);
        VmBytes key, signature;
        if (Ed25519Sign(message, key, signature)) {
            // sig message key N(2) CHECKDATASIG
            Script loop;
            loop.Num(4).Op(0x69).Num(4).Op(0x69);
            loop.Push(signature).Push(message).Push(key).Num(2).Op(0xbd);
            loop.Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("CHECKDATASIG Ed25519, valid signature", loop);
            // An empty signature still decodes the key.
            Script empty;
            empty.Num(4).Op(0x69).Num(4).Op(0x69);
            empty.Op(0x4c).Op(0x00).Push(message).Push(key).Num(2).Op(0xbd);
            empty.Op(0x79);
            empty.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("CHECKDATASIG Ed25519, empty signature", empty);
        } else {
            std::printf("Ed25519 signing unavailable\n");
        }
        VmBytes p256_key, p256_signature;
        if (P256Sign(message, p256_key, p256_signature)) {
            Script loop;
            loop.Num(4).Op(0x69).Num(4).Op(0x69);
            loop.Push(p256_signature).Push(message).Push(p256_key).Num(1).Op(
                0xbd);
            loop.Op(0x79);
            loop.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("CHECKDATASIG P-256, valid signature", loop);
            // An empty signature still imports and checks the key.
            Script empty;
            empty.Num(4).Op(0x69).Num(4).Op(0x69);
            empty.Op(0x4c).Op(0x00).Push(message).Push(p256_key).Num(1).Op(
                0xbd);
            empty.Op(0x79);
            empty.Op(0x79).Op(0x6a).Op(0x79).Op(0x6a).Op(0x4e);
            RunCase("CHECKDATASIG P-256, empty signature", empty);
        } else {
            std::printf("P-256 signing unavailable\n");
        }
    }

    if (want("batch")) {
        // The transaction signature opcodes, with their preimage.
        for (const uint8_t op : {0xbb, 0xbc, 0xc4, 0xc5}) {
            const char *name = op == 0xbb   ? "CHECKSIG"
                               : op == 0xbc ? "CHECKSIGVERIFY"
                               : op == 0xc4 ? "CHECKMULTISIG 1-of-1"
                                            : "CHECKMULTISIGVERIFY 1-of-1";
            const bool verify = op == 0xbc || op == 0xc5;
            SpendCase spend;
            VmBytes key, unused;
            if (!Secp256k1Sign(VmBytes(32, 1), true, key, unused) ||
                !spend.Build(SpendLoop(8, 8, key, op))) {
                std::printf("%s spend unavailable\n", name);
                ++g_failures;
                continue;
            }
            double charged = 0;
            double hash = TimeHash();
            if (!verify) {
                const double seconds = spend.Time(64, 8, false, false, charged);
                PriceRow(std::string(name) + ", checked at once", seconds,
                         charged, hash);
                continue;
            }
            for (const size_t batch : {64, 1024, 8192}) {
                hash = TimeHash();
                const double seconds =
                    spend.Time(64, batch / 64, true, false, charged);
                PriceRow(std::string(name) + ", batch of " +
                             std::to_string(batch),
                         seconds, charged, hash);
            }
        }
        // A 1-of-64: one signature paid for, 64 keys named. Only the
        // selected key is parsed; the others are width-checked and moved.
        {
            SpendCase spend;
            VmBytes key, unused;
            if (!Secp256k1Sign(VmBytes(32, 1), true, key, unused) ||
                !spend.Build(SpendLoop(8, 8, key, 0xc4, 64))) {
                std::printf("CHECKMULTISIG 1-of-64 spend unavailable\n");
                ++g_failures;
            } else {
                double charged = 0;
                const double hash = TimeHash();
                const double seconds = spend.Time(64, 8, false, false, charged);
                PriceRow("CHECKMULTISIG 1-of-64, checked at once", seconds,
                         charged, hash);
            }
        }

        // Each profile's plain form, checked at once, against its VERIFY
        // form, left to the batch: BIP340 and Ed25519 verified together,
        // the ECDSA profiles one by one after the scripts. The charge
        // column is the price of one check; the loop around it adds a few
        // units, which are left out.
        const VmBytes message = Filled(32, 0x33);
        struct Profile {
            const char *name;
            int algorithm;
            VmBytes key, signature;
            bool ok;
        };
        std::vector<Profile> profiles(4);
        profiles[0] = {"BIP340", 0, {}, {}, false};
        profiles[0].ok = Secp256k1Sign(message, true, profiles[0].key,
                                       profiles[0].signature);
        profiles[1] = {"P-256", 1, {}, {}, false};
        profiles[1].ok =
            P256Sign(message, profiles[1].key, profiles[1].signature);
        profiles[2] = {"Ed25519", 2, {}, {}, false};
        profiles[2].ok =
            Ed25519Sign(message, profiles[2].key, profiles[2].signature);
        profiles[3] = {"secp256k1 ECDSA", 3, {}, {}, false};
        profiles[3].ok = Secp256k1Sign(message, false, profiles[3].key,
                                       profiles[3].signature);
        for (const auto &p : profiles) {
            if (!p.ok) {
                std::printf("%s signing unavailable\n", p.name);
                ++g_failures;
                continue;
            }
            // Ed25519 checks take milliseconds: fewer of them.
            const bool slow = p.algorithm == 2;
            const size_t outer = slow ? 2 : 8, inner = slow ? 4 : 8;
            const size_t per_script = outer * inner;
            const Script plain = DataSigLoop(outer, inner, p.signature,
                                             message, p.key, p.algorithm, 0xbd);
            const Script verify = DataSigLoop(outer, inner, p.signature,
                                              message, p.key, p.algorithm,
                                              0xc6);
            double charged = 0;
            double hash = TimeHash();
            const double plain_seconds =
                PlainSeconds(plain, per_script, slow ? 1 : 8, charged);
            PriceRow(std::string(p.name) + " plain, checked at once",
                     plain_seconds, charged, hash);
            // A batch of one: a transaction alone in the mempool.
            {
                const Script one = DataSigLoop(1, 1, p.signature, message,
                                               p.key, p.algorithm, 0xc6);
                hash = TimeHash();
                const double seconds =
                    BatchedSeconds(one, 1, slow ? 1 : 64, charged, true);
                PriceRow(std::string(p.name) + " VERIFY, batches of 1",
                         seconds, charged, hash);
            }
            for (const size_t batch : slow ? std::vector<size_t>{8, 64}
                                           : std::vector<size_t>{64, 1024,
                                                                 8192}) {
                hash = TimeHash();
                const double seconds = BatchedSeconds(
                    verify, per_script, batch / per_script, charged);
                PriceRow(std::string(p.name) + " VERIFY, batch of " +
                             std::to_string(batch),
                         seconds, charged, hash);
            }
        }

        // One signature per script, the shape of a payment's witness, so
        // that the plain and the VERIFY rows carry the same invocation
        // around the check: their difference is the deferral's own cost.
        // `charged` here is the whole script's charge.
        const std::vector<size_t> sizes{1, 2, 4, 8, 64, 1024, 8192};
        for (const uint8_t op : {0xbb, 0xbc}) {
            SpendCase spend;
            VmBytes key, unused;
            if (!Secp256k1Sign(VmBytes(32, 1), true, key, unused) ||
                !spend.Build(SpendLoop(1, 1, key, op))) {
                std::printf("one-signature spend unavailable\n");
                ++g_failures;
                continue;
            }
            double charged = 0;
            double hash = TimeHash();
            if (op == 0xbb) {
                const double seconds = spend.TimeGroups(1, 512, false, charged);
                PriceRow("CHECKSIG, one per script, checked at once", seconds,
                         charged, hash);
                continue;
            }
            for (const size_t size : sizes) {
                hash = TimeHash();
                const double seconds = spend.TimeGroups(
                    size, GroupsFor(size, 8192), true, charged);
                PriceRow("CHECKSIGVERIFY, one per script, batch of " +
                             std::to_string(size),
                         seconds, charged, hash);
            }
        }
        for (const auto &p : profiles) {
            if (!p.ok) continue;
            const bool slow = p.algorithm == 2;
            const Script plain = DataSigLoop(1, 1, p.signature, message, p.key,
                                             p.algorithm, 0xbd);
            const Script verify = DataSigLoop(1, 1, p.signature, message,
                                              p.key, p.algorithm, 0xc6);
            double charged = 0;
            double hash = TimeHash();
            const double plain_seconds =
                PlainSeconds(plain, 1, slow ? 16 : 512, charged);
            PriceRow(std::string(p.name) + " plain, one per script",
                     plain_seconds, charged, hash);
            for (const size_t size : sizes) {
                hash = TimeHash();
                const double seconds = GroupedSeconds(
                    verify, size, GroupsFor(size, slow ? 16 : 8192), charged);
                PriceRow(std::string(p.name) +
                             " VERIFY, one per script, batch of " +
                             std::to_string(size),
                         seconds, charged, hash);
            }
        }
    }

    if (want("bls")) {
        // BLS_G1_MSM and BLS_PAIRING_CHECK with k terms or pairs: distinct
        // points, every one decoded and subgroup-checked, 255-bit scalars
        // with dense bits. The price fits base + per-term * k over these
        // rows; a single scalar multiplication (k = 1) is the dearest per
        // term, since the bucket method shares work between terms.
        for (const size_t k : {1, 2, 3, 4, 8, 16, 32, 64}) {
            Script one;
            for (size_t j = 0; j < k; ++j)
                one.Push(BlsG1(j)).Push(BlsScalar(j));
            one.Num(__int128_t(k)).Op(0xf7).Op(0x79);
            const size_t per = std::max<size_t>(1, 9000 / one.bytes.size());
            Script s;
            for (size_t j = 0; j < std::min<size_t>(per, 8); ++j) s.Append(one);
            s.Op(0x4e);
            double charged = 0;
            const double hash = TimeHash();
            const double seconds =
                BlsSeconds(s, std::min<size_t>(per, 8), k > 16 ? 8 : 32,
                           charged);
            PriceRow("BLS_G1_MSM, " + std::to_string(k) + " terms", seconds,
                     charged, hash);
        }
        // Inputs that make the bucket method do its slow cases: one point
        // repeated (bucket doublings), a point and its negation (bucket
        // cancellations), one scalar repeated (every term in the same
        // buckets).
        const VmBytes p0 = BlsG1(0);
        VmBytes p0neg = p0;
        p0neg[0] ^= 0x20;
        for (const size_t k : {2, 4, 16, 64}) {
            for (int shape = 0; shape < 4; ++shape) {
                Script one;
                for (size_t j = 0; j < k; ++j) {
                    const VmBytes &point =
                        shape == 0 ? p0
                        : shape == 1 ? (j % 2 ? p0neg : p0)
                                     : BlsG1(j);
                    one.Push(point).Push(BlsScalar(shape >= 2 ? 0 : j));
                }
                if (shape == 3) { // equal points and equal scalars
                    one = Script();
                    for (size_t j = 0; j < k; ++j)
                        one.Push(p0).Push(BlsScalar(0));
                }
                one.Num(__int128_t(k)).Op(0xf7).Op(0x79).Op(0x4e);
                double charged = 0;
                const double hash = TimeHash();
                static const char *names[] = {"one repeated point",
                                              "a point and its negation",
                                              "one repeated scalar",
                                              "one repeated term"};
                const double seconds =
                    BlsSeconds(one, 1, k > 16 ? 8 : 32, charged);
                PriceRow("BLS_G1_MSM, " + std::to_string(k) + " terms, " +
                             names[shape],
                         seconds, charged, hash);
            }
        }
        for (const size_t k : {1, 2, 3, 4, 8, 16}) {
            Script one;
            for (size_t j = 0; j < k; ++j) one.Push(BlsG1(j)).Push(BlsG2(j));
            one.Num(__int128_t(k)).Op(0xf8).Op(0x79);
            const size_t per = std::max<size_t>(1, 9000 / one.bytes.size());
            Script s;
            for (size_t j = 0; j < std::min<size_t>(per, 4); ++j) s.Append(one);
            s.Op(0x4e);
            double charged = 0;
            const double hash = TimeHash();
            const double seconds =
                BlsSeconds(s, std::min<size_t>(per, 4), 8, charged);
            PriceRow("BLS_PAIRING_CHECK, " + std::to_string(k) + " pairs",
                     seconds, charged, hash);
        }
    }

    std::printf("\n%d case(s) over the bound or not run\n", g_failures);
    return g_failures ? 1 : 0;
}
