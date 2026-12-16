// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// CHECKMULTISIG (c4) and CHECKMULTISIGVERIFY (c5) of the version 7 script
// engine:
//
//   bitfield sig_1 ... sig_m key_1 ... key_n N(m) N(n) CHECKMULTISIG -> Boolean
//   bitfield sig_1 ... sig_m key_1 ... key_n N(m) N(n) CHECKMULTISIGVERIFY ->
//
// CHECKMULTISIG pushes true when every selected signature verifies and false
// when any does not; CHECKMULTISIGVERIFY pushes nothing and fails unless all
// verify. Malformed keys, counts and bitfields are script errors under both.
//
// The shared vectors are the reference model's
// vectors/checkmultisig_vectors.json in the monorepo, written by its
// gen_checkmultisig_vectors.py; src/test/data/checkmultisig_vectors.json is
// a byte-identical copy.

#include <lotus_v2/batch_randomizers.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/output.h>
#include <lotus_v2/signing.h>
#include <lotus_v2/transaction.h>
#include <lotus_v2/vm.h>

#include <util/strencodings.h>

#include <test/data/checkmultisig_vectors.json.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <univalue.h>

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <vector>

using namespace lotus::v2;

namespace {

constexpr uint8_t VM_CHECKMULTISIG = 0xc4;
constexpr uint8_t VM_CHECKMULTISIGVERIFY = 0xc5;
constexpr uint64_t SIG_PRICE = 320;
constexpr uint64_t VERIFY_SIG_PRICE = 320;
constexpr size_t MAX_KEYS = 64;
// The node's launch limits and the approved schedule.
constexpr VmProfile VM{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
constexpr TxProfile TX_PROFILE{256, 256, 256, 8192, 1024, 8192, 64};

const VmCostProfile &Cost() {
    static const VmCostProfile cost = ApprovedVmCostProfile(1000000);
    return cost;
}

const UniValue &Vectors() {
    static const UniValue vectors = [] {
        UniValue parsed;
        BOOST_REQUIRE(parsed.read(json_tests::checkmultisig_vectors));
        BOOST_REQUIRE(parsed.isObject());
        return parsed;
    }();
    return vectors;
}

VmBytes Number(int64_t value) {
    VmBytes out(16, value < 0 ? 0xff : 0x00);
    for (size_t i = 0; i < 8; ++i) out[i] = uint8_t(uint64_t(value) >> (8 * i));
    return out;
}

void Push(VmBytes &script, const VmBytes &data) {
    BOOST_REQUIRE(!data.empty() && data.size() <= 75);
    script.push_back(uint8_t(data.size()));
    script.insert(script.end(), data.begin(), data.end());
}

// The shortest constant: 1..16 as one byte, else a 16-byte push.
void Literal(VmBytes &script, int64_t value) {
    if (value >= 1 && value <= 16) {
        script.push_back(uint8_t(0x4d + value));
    } else {
        Push(script, Number(value));
    }
}

std::array<uint8_t, 32> Secret(size_t index) {
    std::array<uint8_t, 32> secret{};
    secret[31] = uint8_t(index + 1);
    return secret;
}

// One spend of one coin by one witness, as in the shared vectors.
struct Spend {
    Transaction tx;
    ResolvedCoins resolved;
    ChainId chain{};

    explicit Spend(const VmBytes &script) {
        for (size_t i = 0; i < 32; ++i) chain[i] = uint8_t(i);
        Input input;
        input.flags = 1;
        input.prev_txid.fill(0x11);
        input.sequence = UINT32_MAX;
        input.witnesses.push_back(BranchWitness{script, {}, {}});
        tx.inputs.push_back(input);
        Output created;
        created.value = 1000;
        created.branches = {BranchLeaf(VmBytes{0x4e})};
        created.paths = {{0}};
        tx.outputs.push_back(created);
        Output coin;
        coin.value = 2000;
        coin.branches = {BranchLeaf(script)};
        coin.paths = {{0}};
        resolved = {coin};
    }

    lotus::v2::Hash Message(uint8_t mode) const {
        lotus::v2::Hash message;
        std::string error;
        BOOST_REQUIRE_MESSAGE(SigningMessage(tx, TX_PROFILE, chain, resolved, 0,
                                             0, mode, std::nullopt, message,
                                             error),
                              error);
        return message;
    }

    VmBytes Sign(size_t key, uint8_t mode = 0) const {
        std::vector<uint8_t> signature;
        std::string error;
        BOOST_REQUIRE_MESSAGE(SignBip340Message(Secret(key), Message(mode), mode,
                                                {}, signature, error),
                              error);
        return signature;
    }

    VmChargedResult Run(const std::vector<VmBytes> &arguments,
                        BatchSigCollector *batch = nullptr,
                        const VmCostProfile &cost = Cost()) {
        tx.inputs[0].witnesses[0].arguments = arguments;
        const VmExecutionContext context{tx, TX_PROFILE, chain,       resolved,
                                         0,  0,          std::nullopt};
        const auto &witness = tx.inputs[0].witnesses[0];
        return EvaluateVmCharged(witness.script, witness.arguments, VM, cost, 0,
                                 0, &context, batch);
    }

    uint64_t StaticCost() const {
        VmCostUnits total = 0;
        std::string error;
        BOOST_REQUIRE_MESSAGE(TransactionStaticInvocationCost(
                                  tx, TX_PROFILE, VM, Cost(), total, error),
                              error);
        return uint64_t(total);
    }
};

std::vector<VmBytes> Keys(size_t n) {
    std::vector<VmBytes> keys;
    for (size_t i = 0; i < n; ++i) {
        // The x-only key of secret i + 1.
        secp256k1_context *ctx =
            secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
        secp256k1_keypair pair;
        const auto secret = Secret(i);
        BOOST_REQUIRE(secp256k1_keypair_create(ctx, &pair, secret.data()));
        secp256k1_xonly_pubkey xonly;
        BOOST_REQUIRE(secp256k1_keypair_xonly_pub(ctx, &xonly, nullptr, &pair));
        VmBytes key(32);
        BOOST_REQUIRE(secp256k1_xonly_pubkey_serialize(ctx, key.data(), &xonly));
        secp256k1_context_destroy(ctx);
        keys.push_back(std::move(key));
    }
    return keys;
}

VmBytes MultisigScript(const std::vector<VmBytes> &keys, size_t m,
                       const VmBytes &suffix = {},
                       uint8_t opcode = VM_CHECKMULTISIG) {
    VmBytes script;
    for (const auto &key : keys) Push(script, key);
    Literal(script, int64_t(m));
    Literal(script, int64_t(keys.size()));
    script.push_back(opcode);
    script.insert(script.end(), suffix.begin(), suffix.end());
    return script;
}

VmBytes Bitfield(size_t n, const std::vector<size_t> &selected) {
    VmBytes field((n + 7) / 8, 0);
    for (size_t i : selected) field[i / 8] |= uint8_t(1 << (i % 8));
    return field;
}

// bitfield, then one signature for each selected key in ascending order.
std::vector<VmBytes> Arguments(const Spend &spend, size_t n,
                               const std::vector<size_t> &selected) {
    std::vector<VmBytes> arguments{Bitfield(n, selected)};
    for (size_t i : selected) arguments.push_back(spend.Sign(i));
    return arguments;
}

// Static charge of `<key>*n <m> <n> c4` on the approved schedule: one unit
// per script byte, two per push or constant, and the signature price for
// each of the m signatures.
uint64_t ExpectedCost(const VmBytes &script, size_t n, size_t m) {
    return script.size() + 2 * (n + 2) + SIG_PRICE * m;
}

bool Succeeded(const VmChargedResult &result) {
    return result.invocation.status == VmStatus::Success;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(vm_checkmultisig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(ed25519_batch_zero_draw_keeps_signature) {
    std::array<uint8_t, 16> draw{};
    const auto zero = Ed25519BatchWeight(draw.data());
    BOOST_CHECK(std::any_of(zero.begin(), zero.end(),
                            [](uint8_t byte) { return byte != 0; }));
    draw.back() = 1;
    BOOST_CHECK(zero != Ed25519BatchWeight(draw.data()));
}

BOOST_AUTO_TEST_CASE(opcode_is_assigned) {
    BOOST_CHECK(ClassifyVmOpcode(VM_CHECKMULTISIG) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(VM_CHECKMULTISIGVERIFY) ==
                VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xc6) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xc7) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xb5) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xb6) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xfb) == VmOpcodeClass::Assigned);
    BOOST_CHECK(ClassifyVmOpcode(0xfc) == VmOpcodeClass::Assigned);
    // No longer an automatic success: without a context the counts are
    // still checked, and a well-formed call needs the transaction.
    BOOST_CHECK(EvaluateVm(VmBytes{VM_CHECKMULTISIG, 0x4c}, {}, VM).status ==
                VmStatus::Invalid);
    const auto keys = Keys(1);
    const auto no_context = EvaluateVm(
        MultisigScript(keys, 1), {VmBytes{0x01}, VmBytes(64, 0x11)}, VM);
    BOOST_CHECK(no_context.status == VmStatus::Unsupported);
    BOOST_CHECK_EQUAL(no_context.error, "CHECKSIG needs authenticated context");
    BOOST_CHECK_EQUAL(uint64_t(Cost().opcode[VM_CHECKMULTISIG].base), SIG_PRICE);
    BOOST_CHECK_EQUAL(uint64_t(Cost().opcode[VM_CHECKMULTISIGVERIFY].base),
                      VERIFY_SIG_PRICE);
    std::string error;
    BOOST_CHECK(ValidateVmCostProfile(VM, Cost(), error));
}

// Every row of the shared vectors: validity, the static charge (as the
// invocation is charged and as the transaction is priced before its coins
// are known), the three signing messages, and the same verdict when the
// signatures are left to the batch collector.
BOOST_AUTO_TEST_CASE(shared_vectors) {
    const UniValue &vectors = Vectors();
    BOOST_CHECK_EQUAL(vectors["opcode"].get_str(), "c4");
    BOOST_CHECK_EQUAL(vectors["verify_opcode"].get_str(), "c5");
    BOOST_CHECK_EQUAL(vectors["signature_price"].getInt<uint64_t>(), SIG_PRICE);
    BOOST_CHECK_EQUAL(vectors["verify_signature_price"].getInt<uint64_t>(),
                      VERIFY_SIG_PRICE);
    BOOST_CHECK_EQUAL(vectors["max_keys"].getInt<uint64_t>(), MAX_KEYS);
    const UniValue &cases = vectors["cases"];
    BOOST_REQUIRE(cases.size() >= 60);
    for (size_t index = 0; index < cases.size(); ++index) {
        const UniValue &row = cases[index];
        const std::string name = row["name"].get_str();
        BOOST_TEST_CONTEXT("vector " << index << " (" << name << ")") {
            Transaction tx;
            Output coin;
            std::string error;
            BOOST_REQUIRE_MESSAGE(
                DecodeTransaction(ParseHex(row["transaction"].get_str()),
                                  TX_PROFILE, tx, error),
                error);
            BOOST_REQUIRE_MESSAGE(
                DecodeOutput(ParseHex(row["coin"].get_str()), coin, error),
                error);
            const ResolvedCoins resolved{coin};
            ChainId chain{};
            const auto chain_bytes = ParseHex(vectors["chain_id"].get_str());
            BOOST_REQUIRE_EQUAL(chain_bytes.size(), chain.size());
            std::copy(chain_bytes.begin(), chain_bytes.end(), chain.begin());
            const auto &witness = tx.inputs.at(0).witnesses.at(0);
            BOOST_CHECK(witness.script == ParseHex(row["script"].get_str()));
            BOOST_REQUIRE_EQUAL(witness.arguments.size(),
                                row["arguments"].size());
            for (size_t a = 0; a < witness.arguments.size(); ++a) {
                BOOST_CHECK(witness.arguments[a] ==
                            ParseHex(row["arguments"][a].get_str()));
            }
            for (uint8_t mode = 0; mode < 3; ++mode) {
                lotus::v2::Hash message;
                BOOST_REQUIRE_MESSAGE(
                    SigningMessage(tx, TX_PROFILE, chain, resolved, 0, 0, mode,
                                   std::nullopt, message, error),
                    error);
                BOOST_CHECK_EQUAL(HexStr(message),
                                  row["messages"][mode].get_str());
            }
            const bool valid = row["valid"].get_bool();
            const uint64_t static_cost = row["static_cost"].getInt<uint64_t>();
            const VmExecutionContext context{
                tx, TX_PROFILE, chain, resolved, 0, 0, std::nullopt};

            const auto direct =
                EvaluateVmCharged(witness.script, witness.arguments, VM, Cost(),
                                  0, 0, &context);
            BOOST_CHECK_MESSAGE(Succeeded(direct) == valid,
                                "status " << int(direct.invocation.status)
                                          << " error "
                                          << direct.invocation.error);
            BOOST_CHECK(direct.charged);
            BOOST_CHECK_EQUAL(uint64_t(direct.accounting_cost), static_cost);
            BOOST_CHECK_EQUAL(uint64_t(direct.enforcement_cost), static_cost);
            BOOST_CHECK(direct.invocation.status != VmStatus::Unsupported &&
                        direct.invocation.status !=
                            VmStatus::OperationalError &&
                        direct.invocation.status != VmStatus::AutomaticSuccess);
            if (valid) {
                // What ran never costs more than what was charged.
                BOOST_CHECK(direct.invocation.executed_cost <=
                            direct.accounting_cost);
            }

            VmCostUnits priced = 0;
            BOOST_REQUIRE_MESSAGE(
                TransactionStaticInvocationCost(tx, TX_PROFILE, VM, Cost(),
                                                priced, error),
                error);
            BOOST_CHECK_EQUAL(uint64_t(priced), static_cost);

            // With a collector the signatures may be verified later; the
            // verdict of script plus batch must be the same.
            BatchSigCollector batch;
            const auto deferred =
                EvaluateVmCharged(witness.script, witness.arguments, VM, Cost(),
                                  0, 0, &context, &batch);
            BOOST_CHECK_EQUAL(Succeeded(deferred) && batch.VerifyAll(), valid);
            BOOST_CHECK_EQUAL(uint64_t(deferred.accounting_cost), static_cost);
        }
    }
}

// m-of-n for every n up to the most keys, signed here with the node's own
// signer: the lowest m keys, the highest m keys and an alternating choice.
BOOST_AUTO_TEST_CASE(valid_shapes_and_exact_cost) {
    const auto all_keys = Keys(MAX_KEYS);
    for (size_t n : {size_t(1), size_t(2), size_t(3), size_t(5), size_t(8),
                     size_t(9), size_t(15), size_t(16), size_t(17), size_t(63),
                     size_t(64)}) {
        const std::vector<VmBytes> keys(all_keys.begin(), all_keys.begin() + n);
        for (size_t m : {size_t(1), (n + 1) / 2, n}) {
            const VmBytes script = MultisigScript(keys, m);
            Spend spend(script);
            std::vector<std::vector<size_t>> choices(3);
            for (size_t i = 0; i < m; ++i) {
                choices[0].push_back(i);
                choices[1].push_back(n - m + i);
            }
            for (size_t i = 0; i < n && choices[2].size() < m; i += 2)
                choices[2].push_back(i);
            for (size_t i = 1; i < n && choices[2].size() < m; i += 2)
                choices[2].push_back(i);
            std::sort(choices[2].begin(), choices[2].end());
            for (const auto &selected : choices) {
                BOOST_TEST_CONTEXT(m << "-of-" << n) {
                    const auto arguments = Arguments(spend, n, selected);
                    const auto result = spend.Run(arguments);
                    BOOST_CHECK_MESSAGE(Succeeded(result),
                                        result.invocation.error);
                    BOOST_REQUIRE_EQUAL(result.invocation.final_stack.size(), 1U);
                    BOOST_CHECK(result.invocation.final_stack[0] == Number(1));
                    BOOST_CHECK_EQUAL(uint64_t(result.accounting_cost),
                                      ExpectedCost(script, n, m));
                    BOOST_CHECK_EQUAL(spend.StaticCost(),
                                      ExpectedCost(script, n, m));
                    // The meter agrees with the static charge exactly: the
                    // script is straight-line and every size is known.
                    BOOST_CHECK_EQUAL(uint64_t(result.invocation.executed_cost),
                                      ExpectedCost(script, n, m));
                    BatchSigCollector batch;
                    BOOST_CHECK(Succeeded(spend.Run(arguments, &batch)));
                    BOOST_CHECK_EQUAL(batch.Size(), m);
                    BOOST_CHECK(batch.VerifyAll());
                }
            }
        }
    }
}

// The static charge of every m-of-n, without running anything.
BOOST_AUTO_TEST_CASE(static_cost_of_every_m_of_n) {
    const auto all_keys = Keys(MAX_KEYS);
    for (size_t n = 1; n <= MAX_KEYS; ++n) {
        const std::vector<VmBytes> keys(all_keys.begin(), all_keys.begin() + n);
        for (size_t m = 1; m <= n; ++m) {
            const VmBytes script = MultisigScript(keys, m);
            Spend spend(script);
            spend.tx.inputs[0].witnesses[0].arguments =
                std::vector<VmBytes>(m + 1, VmBytes(64, 0));
            BOOST_REQUIRE_EQUAL(spend.StaticCost(), ExpectedCost(script, n, m));
        }
    }
    // The prices quoted in the specification.
    const auto price = [&](size_t m, size_t n) {
        const std::vector<VmBytes> keys(all_keys.begin(), all_keys.begin() + n);
        return Spend(MultisigScript(keys, m)).StaticCost();
    };
    BOOST_CHECK_EQUAL(price(2, 3), 752U);
    BOOST_CHECK_EQUAL(price(3, 5), 1142U);
    BOOST_CHECK_EQUAL(price(11, 15), 4052U);
    BOOST_CHECK_EQUAL(price(64, 64), 22759U);
    // The dearest call is far below the per-invocation cap, and a cap
    // below a script's charge refuses it before anything runs.
    BOOST_CHECK(price(64, 64) < uint64_t(Cost().max_invocation_cost));
    const std::vector<VmBytes> three(all_keys.begin(), all_keys.begin() + 3);
    Spend capped(MultisigScript(three, 2));
    const auto refused = capped.Run(Arguments(capped, 3, {0, 1}), nullptr,
                                    ApprovedVmCostProfile(751));
    BOOST_CHECK(refused.invocation.status == VmStatus::Invalid);
    BOOST_CHECK_EQUAL(refused.invocation.error, "static cost cap exceeded");
    BOOST_CHECK(Succeeded(capped.Run(Arguments(capped, 3, {0, 1}), nullptr,
                                     ApprovedVmCostProfile(752))));
}

BOOST_AUTO_TEST_CASE(count_bounds) {
    const auto all_keys = Keys(MAX_KEYS);
    const std::vector<VmBytes> three(all_keys.begin(), all_keys.begin() + 3);
    auto counts = [&](int64_t m, int64_t n) {
        VmBytes script;
        for (const auto &key : three) Push(script, key);
        Push(script, Number(m));
        Push(script, Number(n));
        script.push_back(VM_CHECKMULTISIG);
        Spend spend(script);
        return spend.Run({VmBytes{0x03}, VmBytes(64, 0), VmBytes(64, 0)})
            .invocation;
    };
    for (const auto &[m, n] : std::vector<std::pair<int64_t, int64_t>>{
             {0, 3}, {-1, 3}, {4, 3}, {2, 0}, {2, -1}, {1, 65}, {65, 65},
             {0, 0}}) {
        const auto result = counts(m, n);
        BOOST_CHECK(result.status == VmStatus::Invalid);
        BOOST_CHECK_EQUAL(result.error, "CHECKMULTISIG counts");
    }
    // In range, the next check is reached: three signatures are needed.
    BOOST_CHECK_EQUAL(counts(3, 3).error, "stack underflow");
    // 65 keys cannot be named even when all are present.
    std::vector<VmBytes> many = all_keys;
    many.push_back(all_keys[0]);
    Spend over(MultisigScript(many, 1));
    const auto refused = over.Run(Arguments(over, 65, {0}));
    BOOST_CHECK_EQUAL(refused.invocation.error, "CHECKMULTISIG counts");
}

BOOST_AUTO_TEST_CASE(malformed_bitfields) {
    const auto keys = Keys(9);
    const std::vector<VmBytes> three(keys.begin(), keys.begin() + 3);
    Spend spend(MultisigScript(three, 2));
    const VmBytes s0 = spend.Sign(0), s1 = spend.Sign(1), s2 = spend.Sign(2);
    auto error = [&](const VmBytes &field) {
        const auto result = spend.Run({field, s0, s1});
        BOOST_CHECK(result.invocation.status == VmStatus::Invalid);
        return result.invocation.error;
    };
    BOOST_CHECK(Succeeded(spend.Run({VmBytes{0x03}, s0, s1})));
    BOOST_CHECK_EQUAL(error({}), "CHECKMULTISIG bitfield width");
    BOOST_CHECK_EQUAL(error({0x03, 0x00}), "CHECKMULTISIG bitfield width");
    BOOST_CHECK_EQUAL(error(Number(3)), "CHECKMULTISIG bitfield width");
    for (unsigned bit = 3; bit < 8; ++bit) {
        // A bit at or above n, whatever the count.
        BOOST_CHECK_EQUAL(error({uint8_t(0x03 | (1u << bit))}),
                          "CHECKMULTISIG bitfield range");
        BOOST_CHECK_EQUAL(error({uint8_t(0x01 | (1u << bit))}),
                          "CHECKMULTISIG bitfield range");
    }
    BOOST_CHECK_EQUAL(error({0x00}), "CHECKMULTISIG bitfield count");
    BOOST_CHECK_EQUAL(error({0x01}), "CHECKMULTISIG bitfield count");
    BOOST_CHECK_EQUAL(error({0x04}), "CHECKMULTISIG bitfield count");
    BOOST_CHECK_EQUAL(error({0x07}), "CHECKMULTISIG bitfield count");
    // Every one-byte bitfield for n = 3, m = 2: only the three pairs pass
    // the bitfield checks.
    for (unsigned value = 0; value < 256; ++value) {
        const auto result = spend.Run({VmBytes{uint8_t(value)}, s0, s1});
        const bool pair = value == 0x03 || value == 0x05 || value == 0x06;
        const std::string &message = result.invocation.error;
        BOOST_CHECK_EQUAL(message.rfind("CHECKMULTISIG bitfield", 0) == 0,
                          !pair);
    }
    // Two-byte bitfield, n = 9: bits 9..15 must be zero.
    Spend nine(MultisigScript(keys, 2));
    const VmBytes n0 = nine.Sign(0), n8 = nine.Sign(8);
    BOOST_CHECK(Succeeded(nine.Run({VmBytes{0x01, 0x01}, n0, n8})));
    for (unsigned bit = 1; bit < 8; ++bit) {
        const auto result =
            nine.Run({VmBytes{0x01, uint8_t(1u << bit)}, n0, n8});
        BOOST_CHECK_EQUAL(result.invocation.error,
                          "CHECKMULTISIG bitfield range");
    }
    BOOST_CHECK_EQUAL(nine.Run({VmBytes{0x03}, n0, n8}).invocation.error,
                      "CHECKMULTISIG bitfield width");
    (void)s2;
}

BOOST_AUTO_TEST_CASE(signatures_must_match_the_selected_keys_in_order) {
    const auto keys = Keys(3);
    Spend spend(MultisigScript(keys, 2));
    const VmBytes s0 = spend.Sign(0), s1 = spend.Sign(1), s2 = spend.Sign(2);
    // NOT and CHECKMULTISIGVERIFY over the same keys, signed for their own
    // scripts.
    Spend negated(MultisigScript(keys, 2, VmBytes{0x9c}));
    Spend verify(
        MultisigScript(keys, 2, VmBytes{0x4e}, VM_CHECKMULTISIGVERIFY));
    auto resign = [](const Spend &other, const std::vector<VmBytes> &arguments,
                     const std::vector<int> &signers) {
        std::vector<VmBytes> out{arguments[0]};
        for (size_t k = 0; k < signers.size(); ++k)
            out.push_back(signers[k] < 0 ? arguments[k + 1]
                                         : other.Sign(size_t(signers[k])));
        return out;
    };
    auto refused = [&](const std::vector<VmBytes> &arguments,
                       const std::vector<int> &signers) {
        // CHECKMULTISIG pushes false: the final stack fails.
        const auto result = spend.Run(arguments);
        BOOST_CHECK(result.invocation.status == VmStatus::Invalid);
        BOOST_CHECK_EQUAL(result.invocation.error, "unclean final stack");
        // As the last instruction it may leave the checks to the batch: the
        // script passes and the batch fails.
        BatchSigCollector batch;
        BOOST_CHECK(Succeeded(spend.Run(arguments, &batch)));
        BOOST_CHECK_EQUAL(batch.Size(), 2U);
        BOOST_CHECK(!batch.VerifyAll());
        BOOST_CHECK(batch.FirstFailingIndex().has_value());
        // Not last, it is checked in place and false is pushed cleanly.
        BatchSigCollector unused;
        BOOST_CHECK(Succeeded(
            negated.Run(resign(negated, arguments, signers), &unused)));
        BOOST_CHECK(unused.Empty());
        // CHECKMULTISIGVERIFY fails, in place or through the batch.
        const auto verify_arguments = resign(verify, arguments, signers);
        BOOST_CHECK_EQUAL(verify.Run(verify_arguments).invocation.error,
                          "CHECKMULTISIGVERIFY false");
        BatchSigCollector verify_batch;
        BOOST_CHECK(Succeeded(verify.Run(verify_arguments, &verify_batch)));
        BOOST_CHECK(!verify_batch.VerifyAll());
    };
    BOOST_CHECK(Succeeded(spend.Run({VmBytes{0x05}, s0, s2})));
    BOOST_CHECK(Succeeded(verify.Run({VmBytes{0x05}, verify.Sign(0),
                                      verify.Sign(2)})));
    refused({VmBytes{0x05}, s2, s0}, {2, 0}); // wrong order
    refused({VmBytes{0x03}, s0, s2}, {0, 2}); // a signature for an unselected key
    refused({VmBytes{0x06}, s0, s1}, {0, 1}); // the bitfield names the wrong pair
    refused({VmBytes{0x03}, s0, s0}, {0, 0}); // one signature twice
    VmBytes altered = s1;
    altered[40] ^= 0x80;
    refused({VmBytes{0x03}, s0, altered}, {0, -1});

    // Duplicate keys: positions are counted, not keys.
    Spend twin(MultisigScript({keys[0], keys[0], keys[1]}, 2));
    const VmBytes t0 = twin.Sign(0), t1 = twin.Sign(1);
    BOOST_CHECK(Succeeded(twin.Run({VmBytes{0x03}, t0, t0})));
    BOOST_CHECK(Succeeded(twin.Run({VmBytes{0x06}, t0, t1})));
    BOOST_CHECK(!Succeeded(twin.Run({VmBytes{0x06}, t1, t0})));
}

BOOST_AUTO_TEST_CASE(partial_mode_signatures) {
    const auto keys = Keys(3);
    Spend spend(MultisigScript(keys, 2));
    for (uint8_t first : {0, 1, 2}) {
        for (uint8_t second : {0, 1, 2}) {
            const VmBytes a = spend.Sign(0, first), b = spend.Sign(2, second);
            BOOST_CHECK_EQUAL(a.size(), first ? 65U : 64U);
            BOOST_CHECK(Succeeded(spend.Run({VmBytes{0x05}, a, b})));
            BatchSigCollector batch;
            BOOST_CHECK(Succeeded(spend.Run({VmBytes{0x05}, a, b}, &batch)));
            BOOST_CHECK(batch.VerifyAll());
            // A signature made in one mode does not verify under another.
            if (first != second) {
                VmBytes relabelled = a;
                if (second == 0) {
                    relabelled.resize(64);
                } else if (first == 0) {
                    relabelled.push_back(second);
                } else {
                    relabelled.back() = second;
                }
                BOOST_CHECK_EQUAL(
                    spend.Run({VmBytes{0x05}, relabelled, b}).invocation.error,
                    "unclean final stack");
            }
        }
    }
    // A signature of another width or mode byte does not verify: false, as
    // for CHECKSIG, with no cryptographic check and nothing left to a batch.
    Spend negated(MultisigScript(keys, 2, VmBytes{0x9c}));
    const VmBytes good = spend.Sign(0), negated_good = negated.Sign(0);
    for (const VmBytes &bad :
         {VmBytes{}, VmBytes(63, 0x11), VmBytes(66, 0x11), VmBytes(65, 0x00),
          [] {
              VmBytes v(65, 0x11);
              v.back() = 3;
              return v;
          }()}) {
        BOOST_CHECK_EQUAL(spend.Run({VmBytes{0x03}, good, bad}).invocation.error,
                          "unclean final stack");
        BOOST_CHECK_EQUAL(spend.Run({VmBytes{0x03}, bad, good}).invocation.error,
                          "unclean final stack");
        BOOST_CHECK(Succeeded(negated.Run({VmBytes{0x03}, negated_good, bad})));
        BOOST_CHECK(Succeeded(negated.Run({VmBytes{0x03}, bad, bad})));
    }
    // Mode 02 needs the paired output.
    Spend unpaired(MultisigScript(keys, 2));
    const VmBytes paired = unpaired.Sign(0, 2);
    unpaired.tx.outputs.clear();
    BOOST_CHECK_EQUAL(
        unpaired.Run({VmBytes{0x03}, paired, paired}).invocation.error,
        "unclean final stack");
}

// There is no abstain value: 64 zero bytes is an ordinary signature that
// does not verify, in some positions or all of them.
BOOST_AUTO_TEST_CASE(signatures_that_do_not_verify) {
    const auto keys = Keys(3);
    const VmBytes zero(64, 0x00);
    const VmBytes op_not{0x9c};
    Spend negated(MultisigScript(keys, 2, op_not));
    const VmBytes s0 = negated.Sign(0), s1 = negated.Sign(1);
    for (const auto &arguments :
         {std::vector<VmBytes>{VmBytes{0x03}, zero, zero},
          std::vector<VmBytes>{VmBytes{0x03}, zero, s1},
          std::vector<VmBytes>{VmBytes{0x03}, s0, zero},
          std::vector<VmBytes>{VmBytes{0x03}, VmBytes{}, s1}}) {
        // False is pushed and NOT makes the script valid; the checks are
        // made in place, with nothing left to the batch.
        BatchSigCollector batch;
        BOOST_CHECK(Succeeded(negated.Run(arguments, &batch)));
        BOOST_CHECK(batch.Empty());
    }
    // With real signatures CHECKMULTISIG pushes true, so NOT fails.
    BOOST_CHECK(!Succeeded(negated.Run({VmBytes{0x03}, s0, s1})));
    // CHECKMULTISIGVERIFY fails on any of them.
    Spend verify(MultisigScript(keys, 2, VmBytes{0x4e}, VM_CHECKMULTISIGVERIFY));
    const VmBytes v0 = verify.Sign(0), v1 = verify.Sign(1);
    BOOST_CHECK(Succeeded(verify.Run({VmBytes{0x03}, v0, v1})));
    for (const auto &arguments :
         {std::vector<VmBytes>{VmBytes{0x03}, zero, zero},
          std::vector<VmBytes>{VmBytes{0x03}, v0, zero},
          std::vector<VmBytes>{VmBytes{0x03}, VmBytes{}, v1}}) {
        BOOST_CHECK_EQUAL(verify.Run(arguments).invocation.error,
                          "CHECKMULTISIGVERIFY false");
        BatchSigCollector batch;
        const auto deferred = verify.Run(arguments, &batch);
        BOOST_CHECK(!(Succeeded(deferred) && batch.VerifyAll()));
    }
    // 1-of-1 and 3-of-3.
    Spend one(MultisigScript({keys[0]}, 1, op_not));
    BOOST_CHECK(Succeeded(one.Run({VmBytes{0x01}, zero})));
    Spend three(MultisigScript(keys, 3, op_not));
    BOOST_CHECK(Succeeded(three.Run({VmBytes{0x07}, zero, zero, zero})));
    // The bitfield is still checked.
    BOOST_CHECK_EQUAL(negated.Run({VmBytes{0x07}, zero, zero}).invocation.error,
                      "CHECKMULTISIG bitfield count");
    BOOST_CHECK_EQUAL(verify.Run({VmBytes{0x07}, zero, zero}).invocation.error,
                      "CHECKMULTISIG bitfield count");
}

// CHECKMULTISIGVERIFY is charged VERIFY_SIG_PRICE a signature and leaves
// every check to the batch.
BOOST_AUTO_TEST_CASE(verify_form_cost_and_batch) {
    const auto all_keys = Keys(MAX_KEYS);
    for (size_t n : {size_t(1), size_t(3), size_t(16), size_t(64)}) {
        const std::vector<VmBytes> keys(all_keys.begin(), all_keys.begin() + n);
        for (size_t m : {size_t(1), n}) {
            BOOST_TEST_CONTEXT(m << "-of-" << n) {
                const VmBytes script =
                    MultisigScript(keys, m, VmBytes{0x4e}, VM_CHECKMULTISIGVERIFY);
                Spend spend(script);
                std::vector<size_t> selected;
                for (size_t i = 0; i < m; ++i) selected.push_back(n - m + i);
                const auto arguments = Arguments(spend, n, selected);
                const uint64_t expected = script.size() + 2 * (n + 3) +
                                          VERIFY_SIG_PRICE * m;
                const auto result = spend.Run(arguments);
                BOOST_CHECK_MESSAGE(Succeeded(result), result.invocation.error);
                BOOST_CHECK_EQUAL(uint64_t(result.accounting_cost), expected);
                BOOST_CHECK_EQUAL(spend.StaticCost(), expected);
                BatchSigCollector batch;
                BOOST_CHECK(Succeeded(spend.Run(arguments, &batch)));
                BOOST_CHECK_EQUAL(batch.Size(), m);
                BOOST_CHECK(batch.VerifyAll());
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(keys) {
    const auto keys = Keys(3);
    const VmBytes off_curve = ParseHex(
        "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34");
    // An unselected key need only be 32 bytes.
    Spend spend(MultisigScript({keys[0], off_curve, keys[2]}, 2));
    const VmBytes s0 = spend.Sign(0), s2 = spend.Sign(2);
    BOOST_CHECK(Succeeded(spend.Run({VmBytes{0x05}, s0, s2})));
    // A selected key must be a point, as CHECKSIG requires: a script error
    // under both forms, whatever the signature.
    BOOST_CHECK_EQUAL(spend.Run({VmBytes{0x03}, s0, s2}).invocation.error,
                      "CHECKSIG key encoding");
    BatchSigCollector batch;
    BOOST_CHECK_EQUAL(
        spend.Run({VmBytes{0x03}, s0, s2}, &batch).invocation.error,
        "CHECKSIG key encoding");
    Spend verify(MultisigScript({keys[0], off_curve, keys[2]}, 2, VmBytes{0x4e},
                                VM_CHECKMULTISIGVERIFY));
    BOOST_CHECK_EQUAL(
        verify.Run({VmBytes{0x03}, VmBytes{}, VmBytes{}}).invocation.error,
        "CHECKSIG key encoding");
    // Every key must be 32 bytes, selected or not.
    for (size_t width : {size_t(31), size_t(33)}) {
        VmBytes odd(width, 0x02);
        Spend wide(MultisigScript({keys[0], odd, keys[2]}, 2));
        BOOST_CHECK_EQUAL(wide.Run({VmBytes{0x05}, wide.Sign(0), wide.Sign(2)})
                              .invocation.error,
                          "CHECKMULTISIG key width");
    }
}

// Counts that are not the two constants just before the opcode are valid
// and pay for the most signatures.
BOOST_AUTO_TEST_CASE(nonconstant_counts_pay_the_most) {
    const auto keys = Keys(3);
    VmBytes script;
    for (const auto &key : keys) Push(script, key);
    script.insert(script.end(), {0x4e, 0x4e, 0x9e, 0x50, VM_CHECKMULTISIG});
    Spend spend(script);
    const auto result = spend.Run(Arguments(spend, 3, {0, 2}));
    BOOST_CHECK_MESSAGE(Succeeded(result), result.invocation.error);
    BOOST_CHECK_EQUAL(uint64_t(result.accounting_cost),
                      script.size() + 2 * 6 + 3 + SIG_PRICE * MAX_KEYS);
    // The meter charges the two signatures that were checked.
    BOOST_CHECK_EQUAL(uint64_t(result.invocation.executed_cost),
                      script.size() + 2 * 6 + 3 + SIG_PRICE * 2);
}

BOOST_AUTO_TEST_SUITE_END()
