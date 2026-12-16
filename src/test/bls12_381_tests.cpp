// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The BLS12-381 operations of BLS_G1_MSM and BLS_PAIRING_CHECK (blst)
// against the shared vectors of the reference model (py_ecc), which adapt
// the EIP-2537 and Ethereum consensus vectors and add adversarial ones; see
// tools/lotus-v2-reference/vectors/gen_bls12_381_vectors.py in the lotus
// repository.

#include <lotus_v2/bls12_381.h>
#include <lotus_v2/vm.h>

#include <test/data/bls12_381_vectors.json.h>
#include <test/data/bls_opcode_vectors.json.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <vector>

namespace bls = lotus::v2::bls12_381;

namespace {
UniValue ReadVectors() {
    UniValue v;
    BOOST_REQUIRE(v.read(json_tests::bls12_381_vectors) && v.isObject());
    return v;
}
std::vector<uint8_t> Hex(const UniValue &v) {
    if (v.isNull()) return {};
    return ParseHex(v.get_str());
}
} // namespace

BOOST_AUTO_TEST_SUITE(bls12_381_tests)

BOOST_AUTO_TEST_CASE(decode_vectors) {
    const UniValue doc = ReadVectors();
    size_t n = 0;
    for (const char *group : {"decode_g1", "decode_g2"}) {
        const UniValue &cases = doc[group];
        for (size_t i = 0; i < cases.size(); ++i) {
            const auto bytes = Hex(cases[i]["point"]);
            const bool valid = cases[i]["valid"].get_bool();
            const bool g1 = std::string(group) == "decode_g1";
            BOOST_CHECK_MESSAGE((g1 ? bls::IsValidG1(bytes)
                                    : bls::IsValidG2(bytes)) == valid,
                                group << " " << cases[i]["name"].get_str());
            ++n;
        }
    }
    BOOST_CHECK(n > 50);
}

BOOST_AUTO_TEST_CASE(msm_vectors) {
    const UniValue cases = ReadVectors()["msm"];
    BOOST_CHECK(cases.size() > 100);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue &c = cases[i];
        std::vector<std::vector<uint8_t>> storage;
        const UniValue &terms = c["terms"];
        for (size_t t = 0; t < terms.size(); ++t) {
            storage.push_back(Hex(terms[t][0]));
            storage.push_back(Hex(terms[t][1]));
        }
        std::vector<bls::MsmTerm> spans;
        for (size_t t = 0; t < storage.size(); t += 2)
            spans.push_back({storage[t], storage[t + 1]});
        bls::G1Bytes out;
        std::string error;
        const bool ok = bls::G1MultiScalarMul(spans, out, error);
        const std::string name = c["name"].get_str();
        if (c.exists("error")) {
            BOOST_CHECK_MESSAGE(!ok && !error.empty(), name);
        } else {
            BOOST_CHECK_MESSAGE(ok, name << " " << error);
            BOOST_CHECK_MESSAGE(ok && HexStr(out) == c["result"].get_str(),
                                name);
        }
    }
}

BOOST_AUTO_TEST_CASE(pairing_vectors) {
    const UniValue cases = ReadVectors()["pairing"];
    BOOST_CHECK(cases.size() > 100);
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue &c = cases[i];
        std::vector<std::vector<uint8_t>> storage;
        const UniValue &pairs = c["pairs"];
        for (size_t t = 0; t < pairs.size(); ++t) {
            storage.push_back(Hex(pairs[t][0]));
            storage.push_back(Hex(pairs[t][1]));
        }
        std::vector<bls::PairingTerm> spans;
        for (size_t t = 0; t < storage.size(); t += 2)
            spans.push_back({storage[t], storage[t + 1]});
        bool is_one = false;
        std::string error;
        const bool ok = bls::PairingProductIsOne(spans, is_one, error);
        const std::string name = c["name"].get_str();
        if (c.exists("error")) {
            BOOST_CHECK_MESSAGE(!ok && !error.empty(), name);
        } else {
            BOOST_CHECK_MESSAGE(ok, name << " " << error);
            BOOST_CHECK_MESSAGE(ok && is_one == c["result"].get_bool(), name);
        }
    }
}

BOOST_AUTO_TEST_CASE(scalar_edges) {
    std::vector<uint8_t> s(32, 0);
    BOOST_CHECK(bls::IsValidScalar(s));
    s = ParseHex(
        "00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73");
    BOOST_CHECK(bls::IsValidScalar(s)); // r - 1
    s[0] = 1;
    BOOST_CHECK(!bls::IsValidScalar(s)); // r
    s.assign(32, 0xff);
    BOOST_CHECK(!bls::IsValidScalar(s));
    s.assign(31, 0);
    BOOST_CHECK(!bls::IsValidScalar(s));
    s.assign(33, 0);
    BOOST_CHECK(!bls::IsValidScalar(s));
}

// The opcodes in scripts, against the shared script vectors (the reference's
// gen_bls_opcode_vectors.py): the Groth16 and KZG checks of the compiler's
// gallery, negation by XOR, counts that are not constants, and failures. The
// static charge must be the reference's to the unit.
BOOST_AUTO_TEST_CASE(opcode_vectors) {
    namespace v2 = lotus::v2;
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::bls_opcode_vectors) && doc.isObject());
    const v2::VmProfile profile{8192, 64, 8192, 1000, 1000, 1 << 20, 64,
                                1'000'000};
    const v2::VmCostProfile approved = v2::ApprovedVmCostProfile(1'000'000);
    auto args_of = [](const UniValue &row) {
        std::vector<v2::VmBytes> args;
        for (const UniValue &a : row["args_hex"].getValues()) {
            const auto bytes = ParseHex(a.get_str());
            args.emplace_back(bytes.begin(), bytes.end());
        }
        return args;
    };
    const v2::VmBytes one = [] {
        v2::VmBytes b(16, 0);
        b[0] = 1;
        return b;
    }();
    for (const UniValue &row : doc["valid"].getValues()) {
        BOOST_TEST_CONTEXT(row["name"].get_str()) {
            const auto script = ParseHex(row["script_hex"].get_str());
            const auto r = v2::EvaluateVmCharged(script, args_of(row), profile,
                                                 approved, 1, 1);
            BOOST_CHECK(r.invocation.status == v2::VmStatus::Success);
            BOOST_CHECK(r.invocation.final_stack == std::vector<v2::VmBytes>{one});
            BOOST_CHECK(r.accounting_cost ==
                        v2::VmCostUnits(row["static_cost"].getInt<int64_t>()));
        }
    }
    for (const UniValue &row : doc["errors"].getValues()) {
        BOOST_TEST_CONTEXT(row["name"].get_str()) {
            const auto script = ParseHex(row["script_hex"].get_str());
            const auto r = v2::EvaluateVmCharged(script, args_of(row), profile,
                                                 approved, 1, 1);
            BOOST_CHECK(r.invocation.status == v2::VmStatus::Invalid);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
