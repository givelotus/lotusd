// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The wallet's multisig template against the consensus vectors of
// CHECKMULTISIG: the script it writes, the witness it assembles from
// signatures by key index, and the cost it prices a spend at before signing.

#include <lotus_v2/multisig.h>

#include <lotus_v2/transaction.h>
#include <lotus_v2/vm.h>
#include <util/strencodings.h>

#include <test/data/checkmultisig_vectors.json.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <map>
#include <set>
#include <string>
#include <vector>

using namespace lotus::v2;

namespace {

using Bytes = std::vector<uint8_t>;

// The node's launch limits and the approved schedule, as in
// vm_checkmultisig_tests.cpp.
constexpr VmProfile VM{10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
constexpr TxProfile TX_PROFILE{256, 256, 256, 8192, 1024, 8192, 64};
constexpr uint64_t SIGNATURE_PRICE = 210;

UniValue Vectors() {
    UniValue parsed;
    BOOST_REQUIRE(parsed.read(json_tests::checkmultisig_vectors));
    return parsed;
}

MultisigPolicy Policy(size_t required, size_t keys) {
    MultisigPolicy policy;
    policy.required = required;
    for (size_t i = 0; i < keys; ++i) {
        MultisigKey key;
        key.fill(uint8_t(i + 1));
        policy.keys.push_back(key);
    }
    return policy;
}

// A signature stand-in that says which key it answers.
Bytes Mark(size_t key) { return Bytes(64, uint8_t(0xa0 + key)); }

std::vector<Bytes> Assemble(const MultisigPolicy &policy,
                            const std::set<uint16_t> &signers) {
    std::map<uint16_t, Bytes> signatures;
    for (const uint16_t key : signers) signatures.emplace(key, Mark(key));
    std::vector<Bytes> arguments;
    std::string error;
    BOOST_REQUIRE_MESSAGE(
        MultisigArguments(policy, signatures, arguments, error), error);
    return arguments;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(native_multisig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(program_and_witness_reproduce_the_consensus_vectors) {
    const UniValue vectors = Vectors();
    BOOST_CHECK_EQUAL(vectors["signature_price"].getInt<uint64_t>(),
                      SIGNATURE_PRICE);
    const VmCostProfile cost = ApprovedVmCostProfile(1000000);
    std::set<std::string> matched;
    for (const UniValue &row : vectors["cases"].getValues()) {
        const Bytes script = ParseHex(row["script"].get_str());
        const auto policy = ParseMultisigProgram(script);
        // Only a plain valid spend in mode 00 is the wallet's template.
        if (!policy || !row["valid"].get_bool() || !row["pushed"].get_bool()) {
            continue;
        }
        std::vector<Bytes> arguments;
        for (const UniValue &argument : row["arguments"].getValues()) {
            arguments.push_back(ParseHex(argument.get_str()));
        }
        bool plain = arguments.size() == 1 + policy->required;
        for (size_t a = 1; plain && a < arguments.size(); ++a) {
            plain = arguments[a].size() == 64;
        }
        if (!plain) continue;
        const std::string name = row["name"].get_str();
        BOOST_TEST_CONTEXT(name) {
            // The script the wallet writes for this policy is the vector's.
            Bytes program;
            std::string error;
            BOOST_REQUIRE_MESSAGE(MultisigProgram(*policy, program, error),
                                  error);
            BOOST_CHECK(program == script);

            // Signatures by the key indices the vector's bitfield selects
            // assemble into the vector's witness.
            std::map<uint16_t, Bytes> signatures;
            size_t next = 1;
            for (uint16_t key = 0; key < policy->keys.size(); ++key) {
                if ((arguments[0][key / 8] >> (key % 8)) & 1) {
                    signatures.emplace(key, arguments[next++]);
                }
            }
            std::vector<Bytes> assembled;
            BOOST_REQUIRE_MESSAGE(
                MultisigArguments(*policy, signatures, assembled, error),
                error);
            BOOST_CHECK(assembled == arguments);

            // Priced before signing, with placeholders of the final sizes,
            // the spend costs what the vector says the signed one does: m
            // signature checks, because m and n are constants directly
            // before the opcode.
            Transaction tx;
            BOOST_REQUIRE_MESSAGE(
                DecodeTransaction(ParseHex(row["transaction"].get_str()),
                                  TX_PROFILE, tx, error),
                error);
            tx.inputs[0].witnesses[0].arguments =
                MultisigArgumentShape(*policy, 64);
            VmCostUnits priced = 0;
            BOOST_REQUIRE_MESSAGE(TransactionStaticInvocationCost(
                                      tx, TX_PROFILE, VM, cost, priced, error),
                                  error);
            const uint64_t static_cost = row["static_cost"].getInt<uint64_t>();
            BOOST_CHECK_EQUAL(uint64_t(priced), static_cost);
            BOOST_CHECK_GE(static_cost,
                           script.size() + SIGNATURE_PRICE * policy->required);
            BOOST_CHECK_LT(static_cost,
                           script.size() +
                               SIGNATURE_PRICE * (policy->required + 1));
        }
        matched.insert(name);
    }
    for (const char *expected :
         {"1-of-1", "2-of-3 keys 1+2", "2-of-3 keys 1+3", "2-of-3 keys 2+3",
          "5-of-9", "16-of-16", "17-of-17", "1-of-64 last key", "33-of-64",
          "64-of-64"}) {
        BOOST_CHECK_MESSAGE(matched.contains(expected), expected);
    }
}

BOOST_AUTO_TEST_CASE(bitfield_of_the_selected_keys) {
    // Bit i is byte i/8, bit i%8; the bitfield is ceil(n/8) bytes.
    BOOST_CHECK(Assemble(Policy(1, 1), {0})[0] == Bytes{0x01});
    BOOST_CHECK(Assemble(Policy(2, 3), {0, 1})[0] == Bytes{0x03});
    BOOST_CHECK(Assemble(Policy(2, 3), {0, 2})[0] == Bytes{0x05});
    BOOST_CHECK(Assemble(Policy(2, 3), {1, 2})[0] == Bytes{0x06});
    BOOST_CHECK(Assemble(Policy(1, 8), {7})[0] == Bytes{0x80});
    // n = 9: the ninth key is the first bit of a second byte.
    BOOST_CHECK(Assemble(Policy(1, 9), {8})[0] == (Bytes{0x00, 0x01}));
    BOOST_CHECK(Assemble(Policy(2, 9), {7, 8})[0] == (Bytes{0x80, 0x01}));
    BOOST_CHECK(Assemble(Policy(1, 9), {0})[0] == (Bytes{0x01, 0x00}));
    BOOST_CHECK(Assemble(Policy(1, 16), {15})[0] == (Bytes{0x00, 0x80}));
    BOOST_CHECK(Assemble(Policy(1, 17), {16})[0] ==
                (Bytes{0x00, 0x00, 0x01}));
    // n = 64: eight bytes, the last key the top bit of the last.
    BOOST_CHECK(Assemble(Policy(1, 64), {63})[0] ==
                (Bytes{0, 0, 0, 0, 0, 0, 0, 0x80}));
    BOOST_CHECK(Assemble(Policy(2, 64), {0, 63})[0] ==
                (Bytes{0x01, 0, 0, 0, 0, 0, 0, 0x80}));
    std::set<uint16_t> all;
    for (uint16_t key = 0; key < 64; ++key) all.insert(key);
    const auto full = Assemble(Policy(64, 64), all);
    BOOST_CHECK(full[0] == Bytes(8, 0xff));
    BOOST_CHECK_EQUAL(full.size(), 65U);
    // n = 63: still eight bytes, and the top bit stays clear.
    BOOST_CHECK(Assemble(Policy(1, 63), {62})[0] ==
                (Bytes{0, 0, 0, 0, 0, 0, 0, 0x40}));
}

BOOST_AUTO_TEST_CASE(signatures_follow_ascending_key_order) {
    const MultisigPolicy policy = Policy(3, 9);
    // Whatever order they arrive in, they leave in key order.
    std::map<uint16_t, Bytes> signatures;
    for (const uint16_t key : {8, 0, 4}) signatures.emplace(key, Mark(key));
    std::vector<Bytes> arguments;
    std::string error;
    BOOST_REQUIRE(MultisigArguments(policy, signatures, arguments, error));
    BOOST_CHECK(arguments ==
                (std::vector<Bytes>{{0x11, 0x01}, Mark(0), Mark(4), Mark(8)}));

    // More signatures than required: the m of the lowest keys, and the
    // bitfield names exactly those.
    signatures.emplace(2, Mark(2));
    signatures.emplace(6, Mark(6));
    BOOST_REQUIRE(MultisigArguments(policy, signatures, arguments, error));
    BOOST_CHECK(arguments ==
                (std::vector<Bytes>{{0x15, 0x00}, Mark(0), Mark(2), Mark(4)}));
}

BOOST_AUTO_TEST_CASE(refusals) {
    const MultisigPolicy policy = Policy(2, 3);
    std::vector<Bytes> arguments{{0x42}};
    std::string error;
    // Fewer signatures than required: nothing is assembled.
    BOOST_CHECK(!MultisigArguments(policy, {{1, Mark(1)}}, arguments, error));
    BOOST_CHECK_EQUAL(error, "multisig has 1 of 2 required signatures");
    BOOST_CHECK(!MultisigArguments(policy, {}, arguments, error));
    BOOST_CHECK_EQUAL(error, "multisig has 0 of 2 required signatures");
    // A signature under an index that names no key of the script.
    BOOST_CHECK(!MultisigArguments(policy, {{0, Mark(0)}, {3, Mark(3)}},
                                   arguments, error));
    BOOST_CHECK_EQUAL(error,
                      "multisig signature names a key outside the script");
    BOOST_CHECK(arguments == (std::vector<Bytes>{{0x42}}));

    // Counts outside 1 <= m <= n <= 64 have no script.
    Bytes script;
    BOOST_CHECK(!MultisigProgram(Policy(0, 3), script, error));
    BOOST_CHECK(!MultisigProgram(Policy(4, 3), script, error));
    BOOST_CHECK(!MultisigProgram(Policy(1, 65), script, error));
    BOOST_CHECK(!MultisigProgram(Policy(0, 0), script, error));
    BOOST_CHECK(script.empty());
}

BOOST_AUTO_TEST_CASE(program_round_trip) {
    for (const auto &[required, keys] :
         std::vector<std::pair<size_t, size_t>>{
             {1, 1}, {2, 3}, {16, 16}, {16, 17}, {17, 17}, {1, 64}, {64, 64}}) {
        const MultisigPolicy policy = Policy(required, keys);
        Bytes script;
        std::string error;
        BOOST_REQUIRE(MultisigProgram(policy, script, error));
        // One byte for a count up to 16, a 16-byte number above.
        BOOST_CHECK_EQUAL(script.size(), 33 * keys + (required > 16 ? 17 : 1) +
                                             (keys > 16 ? 17 : 1) + 1);
        const auto parsed = ParseMultisigProgram(script);
        BOOST_REQUIRE(parsed);
        BOOST_CHECK(*parsed == policy);

        // Nothing but the exact program is the template.
        Bytes longer = script;
        longer.push_back(0x4e);
        BOOST_CHECK(!ParseMultisigProgram(longer));
        Bytes shorter(script.begin(), script.end() - 1);
        BOOST_CHECK(!ParseMultisigProgram(shorter));
        Bytes other = script;
        other.back() = 0xbb;
        BOOST_CHECK(!ParseMultisigProgram(other));
    }
    BOOST_CHECK(!ParseMultisigProgram(Bytes{}));
    BOOST_CHECK(!ParseMultisigProgram(Bytes{0xc4}));
    // A count written longer than it need be is another script, with
    // another address.
    Bytes script;
    std::string error;
    BOOST_REQUIRE(MultisigProgram(Policy(2, 3), script, error));
    Bytes wide(script.begin(), script.end() - 3);
    wide.push_back(0x10);
    wide.push_back(2);
    wide.insert(wide.end(), 15, 0);
    wide.insert(wide.end(), script.end() - 2, script.end());
    BOOST_CHECK(!ParseMultisigProgram(wide));
}

BOOST_AUTO_TEST_SUITE_END()
