// Copyright (c) 2018-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>

#include <lotus_v2/commitment.h>
#include <lotus_v2/output.h>
#include <primitives/transaction.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <iomanip>
#include <string>

BOOST_FIXTURE_TEST_SUITE(core_io_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(parse_hex_test) {
    std::string s = "0x";
    BOOST_CHECK_THROW(ParseScript(s), std::runtime_error);

    for (int numZeroes = 1; numZeroes <= 32; numZeroes++) {
        s += "0";
        if (numZeroes % 2 == 0) {
            BOOST_CHECK_NO_THROW(ParseScript(s));
        } else {
            BOOST_CHECK_THROW(ParseScript(s), std::runtime_error);
        }
    }
}

static void PrintLE(std::ostringstream &testString, size_t bytes,
                    size_t pushLength) {
    testString << "0x";
    while (bytes != 0) {
        testString << std::setfill('0') << std::setw(2) << std::hex
                   << pushLength % 256;
        pushLength /= 256;
        bytes--;
    }
}

static std::string TestPushOpcode(size_t pushWidth, size_t pushLength,
                                  size_t actualLength) {
    std::ostringstream testString;

    switch (pushWidth) {
        case 1:
            testString << "PUSHDATA1 ";
            break;
        case 2:
            testString << "PUSHDATA2 ";
            break;
        case 4:
            testString << "PUSHDATA4 ";
            break;
        default:
            assert(false);
    }
    PrintLE(testString, pushWidth, pushLength);
    testString << " 0x";

    for (size_t i = 0; i < actualLength; i++) {
        testString << "01";
    }

    return testString.str();
}

BOOST_AUTO_TEST_CASE(printle_tests) {
    // Ensure the test generator is doing what we think it is.
    std::ostringstream testString;
    PrintLE(testString, 04, 0x8001);
    BOOST_CHECK_EQUAL(testString.str(), "0x01800000");
}

BOOST_AUTO_TEST_CASE(testpushopcode_tests) {
    BOOST_CHECK_EQUAL(TestPushOpcode(1, 2, 2), "PUSHDATA1 0x02 0x0101");
    BOOST_CHECK_EQUAL(TestPushOpcode(2, 2, 2), "PUSHDATA2 0x0200 0x0101");
    BOOST_CHECK_EQUAL(TestPushOpcode(4, 2, 2), "PUSHDATA4 0x02000000 0x0101");
}

BOOST_AUTO_TEST_CASE(parse_push_test) {
    BOOST_CHECK_NO_THROW(ParseScript("0x01 0x01"));
    BOOST_CHECK_NO_THROW(ParseScript("0x01 XOR"));
    BOOST_CHECK_NO_THROW(ParseScript("0x01 1"));
    BOOST_CHECK_NO_THROW(ParseScript("0x01 ''"));
    BOOST_CHECK_NO_THROW(ParseScript("0x02 0x0101"));
    BOOST_CHECK_NO_THROW(ParseScript("0x02 42"));
    BOOST_CHECK_NO_THROW(ParseScript("0x02 'a'"));

    BOOST_CHECK_THROW(ParseScript("0x01 0x0101"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x01 42"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 0x01"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 XOR"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 1"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 ''"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 0x010101"), std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("0x02 'ab'"), std::runtime_error);

    // Note sizes are LE encoded.  Also, some of these values are not
    // minimally encoded intentionally -- nor are they being required to be
    // minimally encoded.
    BOOST_CHECK_NO_THROW(ParseScript("PUSHDATA4 0x02000000 0x0101"));
    BOOST_CHECK_THROW(ParseScript("PUSHDATA4 0x03000000 0x0101"),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("PUSHDATA4 0x02000000 0x010101"),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("PUSHDATA4 0x020000 0x0101"),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("PUSHDATA4 0x0200000000 0x0101"),
                      std::runtime_error);

    BOOST_CHECK_NO_THROW(ParseScript("PUSHDATA2 0x0200 0x0101"));
    BOOST_CHECK_THROW(ParseScript("PUSHDATA2 0x0300 0x0101"),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("PUSHDATA2 0x030000 0x0101"),
                      std::runtime_error);
    BOOST_CHECK_NO_THROW(ParseScript("PUSHDATA1 0x02 0x0101"));
    BOOST_CHECK_THROW(ParseScript("PUSHDATA1 0x02 0x010101"),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript("PUSHDATA1 0x0200 0x010101"),
                      std::runtime_error);

    // Ensure pushdata handling is not using 1's complement
    BOOST_CHECK_NO_THROW(ParseScript(TestPushOpcode(1, 0xC8, 0xC8)));
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(1, 0xC8, 0xC9)),
                      std::runtime_error);

    BOOST_CHECK_NO_THROW(ParseScript(TestPushOpcode(2, 0x8000, 0x8000)));
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(2, 0x8000, 0x8001)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(2, 0x8001, 0x8000)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(2, 0x80, 0x81)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(2, 0x80, 0x7F)),
                      std::runtime_error);

    // Can't build something too long.
    BOOST_CHECK_NO_THROW(ParseScript(TestPushOpcode(4, 0x8000, 0x8000)));
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(4, 0x8000, 0x8001)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(4, 0x8001, 0x8000)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(4, 0x80, 0x81)),
                      std::runtime_error);
    BOOST_CHECK_THROW(ParseScript(TestPushOpcode(4, 0x80, 0x7F)),
                      std::runtime_error);

    BOOST_CHECK_EXCEPTION(
        ParseScript("11111111111111111111"), std::runtime_error,
        HasReason("script parse error: decimal numeric value only allowed in "
                  "the range -0x7FFFFFFFFFFFFFFF...0x7FFFFFFFFFFFFFFF"));
}

void TestFormatRoundTrip(const std::string &script) {
    BOOST_CHECK_EQUAL(script, FormatScript(ParseScript(script)));
}

BOOST_AUTO_TEST_CASE(format_script_test) {
    TestFormatRoundTrip("0 1 5 CHECKDATASIG CHECKSIG XOR NOP5 NOP10 "
                        "CHECKDATASIGVERIFY DEPTH RETURN VERIFY SPLIT INVERT "
                        "EQUAL HASH256 GREATERTHANOREQUAL RSHIFT");
}

// A V2 output's scriptPubKey is its wire encoding, not a script. The decoded
// type names the kind of output the V2 consensus rules define: a spendable
// native output (C14c: no HAS_TOKEN, no IS_BURN), a token output (C14a:
// HAS_TOKEN) or a burn output (IS_BURN, with or without a token). The lock
// itself is an opaque branch root: a keyhash or multisig policy cannot be
// told from any other root (addresses.md), so it is reported as native.
BOOST_AUTO_TEST_CASE(v2_output_type_test) {
    using lotus::v2::Output;
    // The type-1 keyhash program of the addresses.md vector (public scalar 1).
    const std::vector<uint8_t> keyhash_program = ParseHex(
        "7aba20f9f2a0b353f482f415281da3a00929d08a7d9a6498054f5ef6623b5580e607"
        "f792bb");
    const auto keyhash_leaf = lotus::v2::BranchLeaf(keyhash_program);
    BOOST_CHECK_EQUAL(
        HexStr(keyhash_leaf),
        "84f3ac422780d391bc9210fa6e19dc8d0fd2bb1acd390e065c6a0acda9f667bb");

    Output keyhash;
    keyhash.value = 1000000;
    keyhash.branches = {keyhash_leaf};
    keyhash.paths = {{0}};

    Output two_branches = keyhash;
    two_branches.branches.push_back(lotus::v2::BranchLeaf(ParseHex("51")));
    two_branches.paths = {{0, 1}};

    Output token = keyhash;
    token.flags = 0x01;
    token.token_id[0] = 0x42;

    Output burn;
    burn.flags = 0x02;
    burn.branches = {keyhash_leaf};

    Output token_burn = burn;
    token_burn.flags = 0x03;
    token_burn.token_id[0] = 0x42;

    CMutableTransaction mtx;
    mtx.nVersion = 7;
    CTxIn input(COutPoint(TxId(uint256{1}), 0));
    input.nFlags = 1;
    input.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = keyhash_program;
    input.vWitnesses = {witness};
    mtx.vin.push_back(input);
    // The second input spends a legacy coin, which keeps its script type.
    input.prevout = COutPoint(TxId(uint256{1}), 1);
    mtx.vin.push_back(input);
    for (const Output &out : {keyhash, two_branches, token, burn, token_burn}) {
        mtx.vout.push_back(CTxOut::FromV2Output(out));
    }
    const CTransaction tx(mtx);

    Output spent = keyhash;
    spent.value = 100000000;
    CTxUndo undo;
    undo.vprevout.emplace_back(CTxOut::FromV2Output(spent), 1, false);
    undo.vprevout.emplace_back(
        CTxOut(100000000 * SATOSHI, CScript() << OP_DUP << OP_HASH160
                                              << std::vector<uint8_t>(20)
                                              << OP_EQUALVERIFY << OP_CHECKSIG),
        1, false);

    UniValue entry(UniValue::VOBJ);
    TxToUniv(tx, BlockHash(), entry, /*include_hex=*/false, &undo,
             TxVerbosity::SHOW_DETAILS_AND_PREVOUT);

    const UniValue &vout = entry["vout"];
    BOOST_REQUIRE_EQUAL(vout.size(), 5U);
    const std::vector<std::string> expected{"native", "native", "token", "burn",
                                            "burn"};
    for (size_t i = 0; i < expected.size(); ++i) {
        const UniValue &spk = vout[i]["scriptPubKey"];
        BOOST_CHECK_EQUAL(spk["type"].get_str(), expected[i]);
        BOOST_CHECK_EQUAL(spk["hex"].get_str(),
                          HexStr(tx.vout[i].scriptPubKey));
        BOOST_CHECK(spk["address"].isNull());
        BOOST_CHECK(spk["addresses"].isNull());
    }
    BOOST_CHECK_EQUAL(
        entry["vin"][0]["prevout"]["scriptPubKey"]["type"].get_str(), "native");
    BOOST_CHECK_EQUAL(
        entry["vin"][1]["prevout"]["scriptPubKey"]["type"].get_str(),
        "pubkeyhash");
}

BOOST_AUTO_TEST_SUITE_END()
