// Copyright (c) 2012-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <compressor.h>
#include <script/standard.h>
#include <streams.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <limits>
#include <optional>

// amounts 0.000001 .. 0.1 XPI
#define NUM_MULTIPLES_UNIT 100000

// amounts 0.01 .. 100.00 XPI
#define NUM_MULTIPLES_CENT 10000

// amounts 1 .. 10000 XPI
#define NUM_MULTIPLES_1XPI 10000

// amounts 50 .. 21000000 XPI
#define NUM_MULTIPLES_50XPI 420000

BOOST_FIXTURE_TEST_SUITE(compress_tests, BasicTestingSetup)

static bool TestEncode(Amount in) {
    return in == DecompressAmount(CompressAmount(in));
}

static bool TestDecode(uint64_t in) {
    const std::optional<Amount> amount = DecompressAmount(in);
    return amount && in == CompressAmount(*amount);
}

static bool TestPair(Amount dec, CompressedAmount enc) {
    return CompressAmount(dec) == enc && DecompressAmount(enc) == dec;
}

BOOST_AUTO_TEST_CASE(compress_amounts) {
    BOOST_CHECK(TestPair(Amount::zero(), 0x0));
    BOOST_CHECK(TestPair(SATOSHI, 0x1));
    BOOST_CHECK(TestPair(CENT, 0x5));
    BOOST_CHECK(TestPair(COIN, 0x7));
    BOOST_CHECK(TestPair(50 * COIN, 0x30));
    BOOST_CHECK(TestPair(21000000 * COIN, 0x33450));

    for (int64_t i = 1; i <= NUM_MULTIPLES_UNIT; i++) {
        BOOST_CHECK(TestEncode(i * SATOSHI));
    }

    for (int64_t i = 1; i <= NUM_MULTIPLES_CENT; i++) {
        BOOST_CHECK(TestEncode(i * CENT));
    }

    for (int64_t i = 1; i <= NUM_MULTIPLES_1XPI; i++) {
        BOOST_CHECK(TestEncode(i * COIN));
    }

    for (int64_t i = 1; i <= NUM_MULTIPLES_50XPI; i++) {
        BOOST_CHECK(TestEncode(i * 50 * COIN));
    }

    for (int64_t i = 0; i < 100000; i++) {
        BOOST_CHECK(TestDecode(i));
    }
}

// MAX_MONEY is 2^62 atoms. An amount without trailing zeros compresses to
// about nine times itself, so the top of the range needs more than 64 bits.
BOOST_AUTO_TEST_CASE(compress_amounts_up_to_max_money) {
    const CompressedAmount max_encoding =
        (CompressedAmount{2} << 64) | 0x3ffffffffffffffbULL;
    BOOST_CHECK(TestPair(MAX_MONEY, max_encoding));
    BOOST_CHECK(TestPair(MAX_MONEY - SATOSHI,
                         (CompressedAmount{2} << 64) | 0x3ffffffffffffff1ULL));
    BOOST_CHECK(CompressAmount(MAX_MONEY) > std::numeric_limits<uint64_t>::max());
    for (int64_t shift = 60; shift <= 62; ++shift) {
        for (int64_t delta = -12; delta <= 0; ++delta) {
            BOOST_CHECK(TestEncode(((int64_t{1} << shift) + delta) * SATOSHI));
        }
    }

    // Encodings past MAX_MONEY decode to nothing, and so fail to unserialize.
    BOOST_CHECK(!DecompressAmount(max_encoding + 10));
    BOOST_CHECK(!DecompressAmount(std::numeric_limits<CompressedAmount>::max()));
    DataStream ss{};
    ss << VARINT(max_encoding + 10);
    Amount amount;
    BOOST_CHECK_THROW(ss >> Using<AmountCompression>(amount),
                      std::ios_base::failure);

    // A coin at MAX_MONEY survives the compact serialization.
    DataStream coin{};
    const CTxOut out(MAX_MONEY, CScript() << OP_TRUE);
    coin << Using<TxOutCompression>(out);
    CTxOut read;
    coin >> Using<TxOutCompression>(read);
    BOOST_CHECK(read == out);
}

BOOST_AUTO_TEST_CASE(compress_script_to_ckey_id) {
    // case CKeyID
    CKey key;
    key.MakeNewKey(true);
    CPubKey pubkey = key.GetPubKey();

    CScript script = CScript()
                     << OP_DUP << OP_HASH160 << ToByteVector(pubkey.GetID())
                     << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(script.size(), 25U);

    std::vector<uint8_t> out;
    bool done = CompressScript(script, out);
    BOOST_CHECK_EQUAL(done, true);

    // Check compressed script
    BOOST_CHECK_EQUAL(out.size(), 21U);
    BOOST_CHECK_EQUAL(out[0], 0x00);
    // compare the 20 relevant chars of the CKeyId in the script
    BOOST_CHECK_EQUAL(memcmp(out.data() + 1, script.data() + 3, 20), 0);
}

BOOST_AUTO_TEST_CASE(compress_script_to_cscript_id) {
    // case CScriptID
    CScript script, redeemScript;
    script << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
    BOOST_CHECK_EQUAL(script.size(), 23U);

    std::vector<uint8_t> out;
    bool done = CompressScript(script, out);
    BOOST_CHECK_EQUAL(done, true);

    // Check compressed script
    BOOST_CHECK_EQUAL(out.size(), 21U);
    BOOST_CHECK_EQUAL(out[0], 0x01);
    // compare the 20 relevant chars of the CScriptId in the script
    BOOST_CHECK_EQUAL(memcmp(out.data() + 1, script.data() + 2, 20), 0);
}

BOOST_AUTO_TEST_CASE(compress_script_to_compressed_pubkey_id) {
    CKey key;
    // case compressed PubKeyID
    key.MakeNewKey(true);

    // COMPRESSED_PUBLIC_KEY_SIZE (33)
    CScript script = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(script.size(), 35U);

    std::vector<uint8_t> out;
    bool done = CompressScript(script, out);
    BOOST_CHECK_EQUAL(done, true);

    // Check compressed script
    BOOST_CHECK_EQUAL(out.size(), 33U);
    BOOST_CHECK_EQUAL(memcmp(out.data(), script.data() + 1, 1), 0);
    // compare the 32 chars of the compressed CPubKey
    BOOST_CHECK_EQUAL(memcmp(out.data() + 1, script.data() + 2, 32), 0);
}

BOOST_AUTO_TEST_CASE(compress_script_to_uncompressed_pubkey_id) {
    CKey key;
    // case uncompressed PubKeyID
    key.MakeNewKey(false);
    // PUBLIC_KEY_SIZE (65)
    CScript script = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
    // 1 char code + 65 char pubkey + OP_CHECKSIG
    BOOST_CHECK_EQUAL(script.size(), 67U);

    std::vector<uint8_t> out;
    bool done = CompressScript(script, out);
    BOOST_CHECK_EQUAL(done, true);

    // Check compressed script
    BOOST_CHECK_EQUAL(out.size(), 33U);
    // first 32 chars of CPubKey are copied into out[1:]
    BOOST_CHECK_EQUAL(memcmp(out.data() + 1, script.data() + 2, 32), 0);
    // least significant bit (lsb) of last char of pubkey is mapped into out[0]
    BOOST_CHECK_EQUAL(out[0], 0x04 | (script[65] & 0x01));
}

BOOST_AUTO_TEST_SUITE_END()
