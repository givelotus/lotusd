// Copyright (c) 2011-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <uint256.h>

#include <arith_uint256.h>
#include <primitives/blockhash.h>
#include <primitives/txid.h>
#include <span.h>
#include <streams.h>
#include <util/strencodings.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(uint256_tests, BasicTestingSetup)

const uint8_t R1Array[] =
    "\x9c\x52\x4a\xdb\xcf\x56\x11\x12\x2b\x29\x12\x5e\x5d\x35\xd2\xd2"
    "\x22\x81\xaa\xb5\x33\xf0\x08\x32\xd5\x56\xb1\xf9\xea\xe5\x1d\x7d";
const char R1ArrayHex[] =
    "7D1DE5EAF9B156D53208F033B5AA8122D2d2355d5e12292b121156cfdb4a529c";
const uint256 R1L = uint256(std::vector<uint8_t>(R1Array, R1Array + 32));
const uint160 R1S = uint160(std::vector<uint8_t>(R1Array, R1Array + 20));

const uint8_t R2Array[] =
    "\x70\x32\x1d\x7c\x47\xa5\x6b\x40\x26\x7e\x0a\xc3\xa6\x9c\xb6\xbf"
    "\x13\x30\x47\xa3\x19\x2d\xda\x71\x49\x13\x72\xf0\xb4\xca\x81\xd7";
const uint256 R2L = uint256(std::vector<uint8_t>(R2Array, R2Array + 32));
const uint160 R2S = uint160(std::vector<uint8_t>(R2Array, R2Array + 20));

const uint8_t ZeroArray[] =
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const uint256 ZeroL = uint256(std::vector<uint8_t>(ZeroArray, ZeroArray + 32));
const uint160 ZeroS = uint160(std::vector<uint8_t>(ZeroArray, ZeroArray + 20));

const uint8_t OneArray[] =
    "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const uint256 OneL = uint256(std::vector<uint8_t>(OneArray, OneArray + 32));
const uint160 OneS = uint160(std::vector<uint8_t>(OneArray, OneArray + 20));

const uint8_t MaxArray[] =
    "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
    "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";
const uint256 MaxL = uint256(std::vector<uint8_t>(MaxArray, MaxArray + 32));
const uint160 MaxS = uint160(std::vector<uint8_t>(MaxArray, MaxArray + 20));

static std::string ArrayToString(const uint8_t A[], unsigned int width) {
    std::stringstream Stream;
    Stream << std::hex;
    for (unsigned int i = 0; i < width; ++i) {
        Stream << std::setw(2) << std::setfill('0')
               << (unsigned int)A[width - i - 1];
    }
    return Stream.str();
}

// constructors, equality, inequality
BOOST_AUTO_TEST_CASE(basics) {
    // constructor uint256(vector<char>):
    BOOST_CHECK_EQUAL(R1L.ToString(), ArrayToString(R1Array, 32));
    BOOST_CHECK_EQUAL(R1S.ToString(), ArrayToString(R1Array, 20));
    BOOST_CHECK_EQUAL(R2L.ToString(), ArrayToString(R2Array, 32));
    BOOST_CHECK_EQUAL(R2S.ToString(), ArrayToString(R2Array, 20));
    BOOST_CHECK_EQUAL(ZeroL.ToString(), ArrayToString(ZeroArray, 32));
    BOOST_CHECK_EQUAL(ZeroS.ToString(), ArrayToString(ZeroArray, 20));
    BOOST_CHECK_EQUAL(OneL.ToString(), ArrayToString(OneArray, 32));
    BOOST_CHECK_EQUAL(OneS.ToString(), ArrayToString(OneArray, 20));
    BOOST_CHECK_EQUAL(MaxL.ToString(), ArrayToString(MaxArray, 32));
    BOOST_CHECK_EQUAL(MaxS.ToString(), ArrayToString(MaxArray, 20));
    BOOST_CHECK_NE(OneL.ToString(), ArrayToString(ZeroArray, 32));
    BOOST_CHECK_NE(OneS.ToString(), ArrayToString(ZeroArray, 20));

    // == and !=
    BOOST_CHECK_NE(R1L, R2L);
    BOOST_CHECK_NE(R1S, R2S);
    BOOST_CHECK_NE(ZeroL, OneL);
    BOOST_CHECK_NE(ZeroS, OneS);
    BOOST_CHECK_NE(OneL, ZeroL);
    BOOST_CHECK_NE(OneS, ZeroS);
    BOOST_CHECK_NE(MaxL, ZeroL);
    BOOST_CHECK_NE(MaxS, ZeroS);

    // String Constructor and Copy Constructor
    BOOST_CHECK_EQUAL(uint256S("0x" + R1L.ToString()), R1L);
    BOOST_CHECK_EQUAL(uint256S("0x" + R2L.ToString()), R2L);
    BOOST_CHECK_EQUAL(uint256S("0x" + ZeroL.ToString()), ZeroL);
    BOOST_CHECK_EQUAL(uint256S("0x" + OneL.ToString()), OneL);
    BOOST_CHECK_EQUAL(uint256S("0x" + MaxL.ToString()), MaxL);
    BOOST_CHECK_EQUAL(uint256S(R1L.ToString()), R1L);
    BOOST_CHECK_EQUAL(uint256S("   0x" + R1L.ToString() + "   "), R1L);
    BOOST_CHECK_EQUAL(uint256S("   0x" + R1L.ToString() + "-trash;%^&   "),
                      R1L);
    BOOST_CHECK_EQUAL(uint256S("\t \n  \n \f\n\r\t\v\t   0x" + R1L.ToString() +
                               "  \t \n  \n \f\n\r\t\v\t "),
                      R1L);
    BOOST_CHECK_EQUAL(uint256S(""), ZeroL);
    BOOST_CHECK_EQUAL(R1L, uint256S(R1ArrayHex));
    BOOST_CHECK_EQUAL(R1L, Uint256FromNumericHex(R1ArrayHex));
    BOOST_CHECK_EQUAL(uint256(R1L), R1L);
    BOOST_CHECK_EQUAL(uint256(ZeroL), ZeroL);
    BOOST_CHECK_EQUAL(uint256(OneL), OneL);

    BOOST_CHECK_EQUAL(uint160S("0x" + R1S.ToString()), R1S);
    BOOST_CHECK_EQUAL(uint160S("0x" + R2S.ToString()), R2S);
    BOOST_CHECK_EQUAL(uint160S("0x" + ZeroS.ToString()), ZeroS);
    BOOST_CHECK_EQUAL(uint160S("0x" + OneS.ToString()), OneS);
    BOOST_CHECK_EQUAL(uint160S("0x" + MaxS.ToString()), MaxS);
    BOOST_CHECK_EQUAL(uint160S(R1S.ToString()), R1S);
    BOOST_CHECK_EQUAL(uint160S("   0x" + R1S.ToString() + "   "), R1S);
    BOOST_CHECK_EQUAL(uint160S("   0x" + R1S.ToString() + "-trash;%^&   "),
                      R1S);
    BOOST_CHECK_EQUAL(uint160S(" \t \n  \n \f\n\r\t\v\t  0x" + R1S.ToString() +
                               "   \t \n  \n \f\n\r\t\v\t"),
                      R1S);
    BOOST_CHECK_EQUAL(uint160S(""), ZeroS);
    BOOST_CHECK_EQUAL(R1S, uint160S(ArrayToString(R1Array, 20)));

    BOOST_CHECK_EQUAL(uint160(R1S), R1S);
    BOOST_CHECK_EQUAL(uint160(ZeroS), ZeroS);
    BOOST_CHECK_EQUAL(uint160(OneS), OneS);
}

template <typename UintType>
static void CheckComparison(const UintType &a, const UintType &b) {
    BOOST_CHECK_LT(a, b);
    BOOST_CHECK_LE(a, b);
    BOOST_CHECK_GT(b, a);
    BOOST_CHECK_GE(b, a);
}

// <= >= < >
BOOST_AUTO_TEST_CASE(comparison) {
    uint256 LastL;
    for (int i = 0; i < 256; i++) {
        uint256 TmpL;
        *(TmpL.begin() + (i >> 3)) |= 1 << (i & 7);
        CheckComparison(LastL, TmpL);
        LastL = TmpL;
        BOOST_CHECK_LE(LastL, LastL);
        BOOST_CHECK_GE(LastL, LastL);
    }

    CheckComparison(ZeroL, R1L);
    CheckComparison(R1L, R2L);
    CheckComparison(ZeroL, OneL);
    CheckComparison(OneL, MaxL);
    CheckComparison(R1L, MaxL);
    CheckComparison(R2L, MaxL);

    uint160 LastS;
    for (int i = 0; i < 160; i++) {
        uint160 TmpS;
        *(TmpS.begin() + (i >> 3)) |= 1 << (i & 7);
        CheckComparison(LastS, TmpS);
        LastS = TmpS;
        BOOST_CHECK_LE(LastS, LastS);
        BOOST_CHECK_GE(LastS, LastS);
    }

    CheckComparison(ZeroS, R1S);
    CheckComparison(R2S, R1S);
    CheckComparison(ZeroS, OneS);
    CheckComparison(OneS, MaxS);
    CheckComparison(R1S, MaxS);
    CheckComparison(R2S, MaxS);

    // The comparison has the same numeric order as the explicitly numeric hex.
    CheckComparison(
        Uint256FromNumericHex("1000000000000000000000000000000000000000000000000000000000000"
                        "002"),
        Uint256FromNumericHex("2000000000000000000000000000000000000000000000000000000000000"
                        "001"));
}

BOOST_AUTO_TEST_CASE(comparison_word_boundaries) {
    static_assert(uint256{1} < uint256{2});
    static_assert(uint256{1} == uint256{1});
    static_assert(uint256{1} != uint256{2});

    // Exercise every possible first differing byte, including partial words.
    auto check = []<unsigned int BITS>() {
        base_blob<BITS> a;
        base_blob<BITS> b;
        std::fill(a.begin(), a.end(), 0x80);
        b = a;
        for (size_t i = 0; i < a.size(); ++i) {
            b.begin()[i] = 0x81;
            // Lower bytes must not override the first differing high byte.
            std::fill(b.begin(), b.begin() + i, 0);
            BOOST_CHECK(a < b);
            BOOST_CHECK(b > a);
            BOOST_CHECK(a != b);
            b = a;
        }
        BOOST_CHECK_EQUAL(a.Compare(b), 0);
        BOOST_CHECK(a == b);
    };
    check.operator()<8>();
    check.operator()<40>();
    check.operator()<160>();
    check.operator()<256>();
}

// GetHex SetHexDeprecated FromHex begin() end() size() GetLow64
// GetSerializeSize, Serialize, Unserialize
BOOST_AUTO_TEST_CASE(methods) {
    BOOST_CHECK_EQUAL(R1L.GetHex(), R1L.ToString());
    BOOST_CHECK_EQUAL(R2L.GetHex(), R2L.ToString());
    BOOST_CHECK_EQUAL(OneL.GetHex(), OneL.ToString());
    BOOST_CHECK_EQUAL(MaxL.GetHex(), MaxL.ToString());
    uint256 TmpL(R1L);
    BOOST_CHECK_EQUAL(TmpL, R1L);
    // Verify previous values don't persist when setting to truncated string.
    TmpL.SetHexDeprecated("21");
    BOOST_CHECK_EQUAL(
        TmpL.ToString(),
        "0000000000000000000000000000000000000000000000000000000000000021");
    BOOST_CHECK_EQUAL(uint256::FromHex(R2L.ToString()).value(), R2L);
    BOOST_CHECK_EQUAL(uint256::FromHex(ZeroL.ToString()).value(), uint256());

    TmpL = uint256::FromHex(R1L.ToString()).value();
    BOOST_CHECK_EQUAL(memcmp(R1L.begin(), R1Array, 32), 0);
    BOOST_CHECK_EQUAL(memcmp(TmpL.begin(), R1Array, 32), 0);
    BOOST_CHECK_EQUAL(memcmp(R2L.begin(), R2Array, 32), 0);
    BOOST_CHECK_EQUAL(memcmp(ZeroL.begin(), ZeroArray, 32), 0);
    BOOST_CHECK_EQUAL(memcmp(OneL.begin(), OneArray, 32), 0);
    BOOST_CHECK_EQUAL(R1L.size(), sizeof(R1L));
    BOOST_CHECK_EQUAL(sizeof(R1L), 32);
    BOOST_CHECK_EQUAL(R1L.size(), 32);
    BOOST_CHECK_EQUAL(R2L.size(), 32);
    BOOST_CHECK_EQUAL(ZeroL.size(), 32);
    BOOST_CHECK_EQUAL(MaxL.size(), 32);
    BOOST_CHECK_EQUAL(R1L.begin() + 32, R1L.end());
    BOOST_CHECK_EQUAL(R2L.begin() + 32, R2L.end());
    BOOST_CHECK_EQUAL(OneL.begin() + 32, OneL.end());
    BOOST_CHECK_EQUAL(MaxL.begin() + 32, MaxL.end());
    BOOST_CHECK_EQUAL(TmpL.begin() + 32, TmpL.end());
    BOOST_CHECK_EQUAL(GetSerializeSize(R1L), 32);
    BOOST_CHECK_EQUAL(GetSerializeSize(ZeroL), 32);

    DataStream ss{};
    ss << R1L;
    BOOST_CHECK_EQUAL(ss.str(), std::string(R1Array, R1Array + 32));
    ss >> TmpL;
    BOOST_CHECK_EQUAL(R1L, TmpL);
    ss.clear();
    ss << ZeroL;
    BOOST_CHECK_EQUAL(ss.str(), std::string(ZeroArray, ZeroArray + 32));
    ss >> TmpL;
    BOOST_CHECK_EQUAL(ZeroL, TmpL);
    ss.clear();
    ss << MaxL;
    BOOST_CHECK_EQUAL(ss.str(), std::string(MaxArray, MaxArray + 32));
    ss >> TmpL;
    BOOST_CHECK_EQUAL(MaxL, TmpL);
    ss.clear();

    BOOST_CHECK_EQUAL(R1S.GetHex(), R1S.ToString());
    BOOST_CHECK_EQUAL(R2S.GetHex(), R2S.ToString());
    BOOST_CHECK_EQUAL(OneS.GetHex(), OneS.ToString());
    BOOST_CHECK_EQUAL(MaxS.GetHex(), MaxS.ToString());
    uint160 TmpS(R1S);
    BOOST_CHECK_EQUAL(TmpS, R1S);
    BOOST_CHECK_EQUAL(uint160::FromHex(R2S.ToString()).value(), R2S);
    BOOST_CHECK_EQUAL(uint160::FromHex(ZeroS.ToString()).value(), uint160());

    TmpS = uint160::FromHex(R1S.ToString()).value();
    BOOST_CHECK_EQUAL(memcmp(R1S.begin(), R1Array, 20), 0);
    BOOST_CHECK_EQUAL(memcmp(TmpS.begin(), R1Array, 20), 0);
    BOOST_CHECK_EQUAL(memcmp(R2S.begin(), R2Array, 20), 0);
    BOOST_CHECK_EQUAL(memcmp(ZeroS.begin(), ZeroArray, 20), 0);
    BOOST_CHECK_EQUAL(memcmp(OneS.begin(), OneArray, 20), 0);
    BOOST_CHECK_EQUAL(R1S.size(), sizeof(R1S));
    BOOST_CHECK_EQUAL(sizeof(R1S), 20);
    BOOST_CHECK_EQUAL(R1S.size(), 20);
    BOOST_CHECK_EQUAL(R2S.size(), 20);
    BOOST_CHECK_EQUAL(ZeroS.size(), 20);
    BOOST_CHECK_EQUAL(MaxS.size(), 20);
    BOOST_CHECK_EQUAL(R1S.begin() + 20, R1S.end());
    BOOST_CHECK_EQUAL(R2S.begin() + 20, R2S.end());
    BOOST_CHECK_EQUAL(OneS.begin() + 20, OneS.end());
    BOOST_CHECK_EQUAL(MaxS.begin() + 20, MaxS.end());
    BOOST_CHECK_EQUAL(TmpS.begin() + 20, TmpS.end());
    BOOST_CHECK_EQUAL(GetSerializeSize(R1S), 20);
    BOOST_CHECK_EQUAL(GetSerializeSize(ZeroS), 20);

    ss << R1S;
    BOOST_CHECK_EQUAL(ss.str(), std::string(R1Array, R1Array + 20));
    ss >> TmpS;
    BOOST_CHECK_EQUAL(R1S, TmpS);
    ss.clear();
    ss << ZeroS;
    BOOST_CHECK_EQUAL(ss.str(), std::string(ZeroArray, ZeroArray + 20));
    ss >> TmpS;
    BOOST_CHECK_EQUAL(ZeroS, TmpS);
    ss.clear();
    ss << MaxS;
    BOOST_CHECK_EQUAL(ss.str(), std::string(MaxArray, MaxArray + 20));
    ss >> TmpS;
    BOOST_CHECK_EQUAL(MaxS, TmpS);
    ss.clear();

    // Check that '0x' and leading spaces are correctly skipped in
    // SetHexDeprecated
    const auto baseHexstring{uint256S(
        "0x7d1de5eaf9b156d53208f033b5aa8122d2d2355d5e12292b121156cfdb4a529c")};
    const auto hexstringWithCharactersToSkip{uint256S(
        " 0x7d1de5eaf9b156d53208f033b5aa8122d2d2355d5e12292b121156cfdb4a529c")};
    const auto wrongHexstringWithCharactersToSkip{uint256S(
        " 0x7d1de5eaf9b156d53208f033b5aa8122d2d2355d5e12292b121156cfdb4a529d")};

    BOOST_CHECK_EQUAL(baseHexstring, hexstringWithCharactersToSkip);
    BOOST_CHECK_NE(baseHexstring, wrongHexstringWithCharactersToSkip);
}

BOOST_AUTO_TEST_CASE(conversion) {
    BOOST_CHECK_EQUAL(ArithToUint256(UintToArith256(ZeroL)), ZeroL);
    BOOST_CHECK_EQUAL(ArithToUint256(UintToArith256(OneL)), OneL);
    BOOST_CHECK_EQUAL(ArithToUint256(UintToArith256(R1L)), R1L);
    BOOST_CHECK_EQUAL(ArithToUint256(UintToArith256(R2L)), R2L);
    BOOST_CHECK_EQUAL(UintToArith256(ZeroL), 0);
    BOOST_CHECK_EQUAL(UintToArith256(OneL), 1);
    BOOST_CHECK_EQUAL(ArithToUint256(0), ZeroL);
    BOOST_CHECK_EQUAL(ArithToUint256(1), OneL);
    BOOST_CHECK(arith_uint256(UintToArith256(uint256S(R1L.GetHex()))) ==
                UintToArith256(R1L));
    BOOST_CHECK(arith_uint256(UintToArith256(uint256S(R2L.GetHex()))) ==
                UintToArith256(R2L));
    // Both the number's hex (most significant digit first) and the blob's
    // reversed text hex read the stored bytes last first.
    BOOST_CHECK_EQUAL(UintToArith256(R1L).GetHex(), ArrayToString(R1Array, 32));
    BOOST_CHECK_EQUAL(UintToArith256(R2L).GetHex(), ArrayToString(R2Array, 32));
    BOOST_CHECK_EQUAL(UintToArith256(R1L).GetHex(), R1L.GetHex());
}

// A hash is written and read as byte-reversed hex in text forms, while its
// bytes in memory, on disk and on the wire stay in digest order. Numbers
// (chain work, targets and limits) keep their separate numeric hex on
// arith_uint256, most significant digit first, so a block hash and its target
// read the same way.
BOOST_AUTO_TEST_CASE(reversed_text_order) {
    // 32 distinct bytes, so no order is confused with another.
    std::vector<uint8_t> bytes(32);
    for (size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = uint8_t(0x10 + i);
    }
    const std::string digest_hex{
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"};
    const std::string reversed_hex{
        "2f2e2d2c2b2a292827262524232221201f1e1d1c1b1a19181716151413121110"};
    BOOST_CHECK_EQUAL(HexStr(bytes), digest_hex);

    const uint256 blob{bytes};
    const TxId txid{blob};
    const TxHash txhash{blob};
    const BlockHash block_hash{blob};

    // Written: byte-reversed hex, for the blob and every id type.
    BOOST_CHECK_EQUAL(blob.GetHex(), reversed_hex);
    BOOST_CHECK_EQUAL(blob.ToString(), reversed_hex);
    BOOST_CHECK_EQUAL(txid.GetHex(), reversed_hex);
    BOOST_CHECK_EQUAL(txid.ToString(), reversed_hex);
    BOOST_CHECK_EQUAL(txhash.ToString(), reversed_hex);
    BOOST_CHECK_EQUAL(block_hash.GetHex(), reversed_hex);
    BOOST_CHECK_EQUAL(block_hash.ToString(), reversed_hex);

    // Read: reversed hex gives the exact raw bytes back.
    BOOST_CHECK(uint256::FromHex(reversed_hex).value() == blob);
    BOOST_CHECK(TxId::FromHex(reversed_hex).value() == txid);
    BOOST_CHECK(BlockHash::FromHex(reversed_hex).value() == block_hash);
    BOOST_CHECK(BlockHash::FromUserHex("0x" + reversed_hex).value() ==
                block_hash);
    BOOST_CHECK(uint256S(reversed_hex) == blob);
    BOOST_CHECK(std::equal(bytes.begin(), bytes.end(),
                           TxId::FromHex(reversed_hex)->begin()));

    // Digest-order hex parses to a different hash.
    BOOST_CHECK(uint256::FromHex(digest_hex).value() != blob);
    BOOST_CHECK(TxId::FromHex(digest_hex).value() != txid);
    BOOST_CHECK(BlockHash::FromHex(digest_hex).value() != block_hash);
    BOOST_CHECK(uint256S(digest_hex) != blob);
    BOOST_CHECK_EQUAL(TxId::FromHex(digest_hex)->GetHex(), digest_hex);

    // A hash is 64 digits; nothing shorter or longer is one.
    BOOST_CHECK(!TxId::FromHex(reversed_hex.substr(2)));
    BOOST_CHECK(!TxId::FromHex(reversed_hex + "00"));
    BOOST_CHECK(!BlockHash::FromHex("0x" + reversed_hex));

    // 160-bit blobs follow the same rule.
    const uint160 short_blob{Span{bytes}.first(20)};
    const std::string short_reversed_hex{
        "232221201f1e1d1c1b1a19181716151413121110"};
    BOOST_CHECK_EQUAL(short_blob.GetHex(), short_reversed_hex);
    BOOST_CHECK(uint160::FromHex(short_reversed_hex).value() == short_blob);
    BOOST_CHECK(uint160::FromHex(digest_hex.substr(0, 40)).value() !=
                short_blob);

    // Numbers. The same 32 bytes read as proof of work reads them, least
    // significant first, are a number whose hex is most significant digit
    // first: matching the hash's reversed text form.
    const arith_uint256 number{UintToArith256(blob)};
    BOOST_CHECK_EQUAL(number.GetHex(), reversed_hex);
    BOOST_CHECK_EQUAL(number.ToString(), reversed_hex);
    BOOST_CHECK(ArithFromUserHex(reversed_hex).value() == number);
    BOOST_CHECK(ArithFromUserHex(digest_hex).value() != number);
    BOOST_CHECK(Uint256FromNumericHex(reversed_hex) == blob);

    // Chain work and targets: small numbers have leading zero digits.
    const arith_uint256 work{0x0123456789abcdefULL};
    BOOST_CHECK_EQUAL(work.GetHex(), std::string(48, '0') + "0123456789abcdef");
    BOOST_CHECK(ArithFromUserHex("0x123456789abcdef").value() == work);
    BOOST_CHECK(ArithFromUserHex("123456789ABCDEF").value() == work);
    BOOST_CHECK(ArithFromUserHex("").value() == arith_uint256{0});
    BOOST_CHECK(ArithFromUserHex("0").value() == arith_uint256{0});
    arith_uint256 target;
    target.SetCompact(0x1d00ffff);
    BOOST_CHECK_EQUAL(
        target.GetHex(),
        "00000000ffff0000000000000000000000000000000000000000000000000000");
    BOOST_CHECK(ArithFromUserHex(target.GetHex()).value() == target);
    // A block hash and its target read the same way.
    BOOST_CHECK_EQUAL(ArithToUint256(target).GetHex(), target.GetHex());

    // Not numbers.
    BOOST_CHECK(!ArithFromUserHex(" 1"));
    BOOST_CHECK(!ArithFromUserHex("1 "));
    BOOST_CHECK(!ArithFromUserHex("0x0x1"));
    BOOST_CHECK(!ArithFromUserHex("g"));
    BOOST_CHECK(!ArithFromUserHex(std::string(65, '1')));
}

// Use *& to remove self-assign warning.
#define SELF(x) (*&(x))

BOOST_AUTO_TEST_CASE(operator_with_self) {
    arith_uint256 v = UintToArith256(uint256S("02"));
    v *= SELF(v);
    BOOST_CHECK_EQUAL(v, UintToArith256(uint256S("04")));
    v /= SELF(v);
    BOOST_CHECK_EQUAL(v, UintToArith256(uint256S("01")));
    v += SELF(v);
    BOOST_CHECK_EQUAL(v, UintToArith256(uint256S("02")));
    v -= SELF(v);
    BOOST_CHECK_EQUAL(v, UintToArith256(uint256S("0")));
}

BOOST_AUTO_TEST_CASE(check_ONE) {
    uint256 one = uint256S(
        "0000000000000000000000000000000000000000000000000000000000000001");
    BOOST_CHECK_EQUAL(one, uint256::ONE);
}

BOOST_AUTO_TEST_CASE(parse) {
    {
        std::string s_12{
            "0000000000000000000000000000000000000000000000000000000000000012"};
        BOOST_CHECK_EQUAL(uint256S("12\0").GetHex(), s_12);
        BOOST_CHECK_EQUAL(uint256S(std::string{"12\0", 3}).GetHex(), s_12);
        BOOST_CHECK_EQUAL(uint256S("0x12").GetHex(), s_12);
        BOOST_CHECK_EQUAL(uint256S(" 0x12").GetHex(), s_12);
        BOOST_CHECK_EQUAL(uint256S(" 12").GetHex(), s_12);
    }
    {
        std::string s_1{uint256::ONE.GetHex()};
        BOOST_CHECK_EQUAL(uint256S("1\0").GetHex(), s_1);
        BOOST_CHECK_EQUAL(uint256S(std::string{"1\0", 2}).GetHex(), s_1);
        BOOST_CHECK_EQUAL(uint256S("0x1").GetHex(), s_1);
        BOOST_CHECK_EQUAL(uint256S(" 0x1").GetHex(), s_1);
        BOOST_CHECK_EQUAL(uint256S(" 1").GetHex(), s_1);
    }
    {
        std::string s_0{uint256::ZERO.GetHex()};
        BOOST_CHECK_EQUAL(uint256S("\0").GetHex(), s_0);
        BOOST_CHECK_EQUAL(uint256S(std::string{"\0", 1}).GetHex(), s_0);
        BOOST_CHECK_EQUAL(uint256S("0x").GetHex(), s_0);
        BOOST_CHECK_EQUAL(uint256S(" 0x").GetHex(), s_0);
        BOOST_CHECK_EQUAL(uint256S(" ").GetHex(), s_0);
    }
}

BOOST_AUTO_TEST_CASE(from_user_hex) {
    BOOST_CHECK_EQUAL(uint256::FromUserHex("").value(), uint256::ZERO);
    BOOST_CHECK_EQUAL(uint256::FromUserHex("0x").value(), uint256::ZERO);
    BOOST_CHECK_EQUAL(uint256::FromUserHex("0").value(), uint256::ZERO);
    BOOST_CHECK_EQUAL(uint256::FromUserHex("00").value(), uint256::ZERO);
    BOOST_CHECK_EQUAL(uint256::FromUserHex("1").value(), uint256::ONE);
    BOOST_CHECK_EQUAL(uint256::FromUserHex("0x10").value(), uint256{0x10});
    BOOST_CHECK_EQUAL(uint256::FromUserHex("10").value(), uint256{0x10});
    BOOST_CHECK_EQUAL(uint256::FromUserHex("0xFf").value(), uint256{0xff});
    BOOST_CHECK_EQUAL(uint256::FromUserHex("Ff").value(), uint256{0xff});
    const std::string valid_hex_64{
        "0x0123456789abcdef0123456789abcdef0123456789ABDCEF0123456789ABCDEF"};
    // 0x prefix and 64 hex digits
    BOOST_REQUIRE_EQUAL(valid_hex_64.size(), 2 + 64);
    BOOST_CHECK_EQUAL(
        uint256::FromUserHex(valid_hex_64.substr(2)).value().ToString(),
        ToLower(valid_hex_64.substr(2)));
    BOOST_CHECK_EQUAL(
        uint256::FromUserHex(valid_hex_64.substr(0)).value().ToString(),
        ToLower(valid_hex_64.substr(2)));

    // no spaces at end,
    BOOST_CHECK(!uint256::FromUserHex("0x0 "));
    // or beginning,
    BOOST_CHECK(!uint256::FromUserHex(" 0x0"));
    // or middle,
    BOOST_CHECK(!uint256::FromUserHex("0x 0"));
    // etc.
    BOOST_CHECK(!uint256::FromUserHex(" "));
    // invalid character
    BOOST_CHECK(!uint256::FromUserHex("0x0ga"));
    // broken prefix
    BOOST_CHECK(!uint256::FromUserHex("x0"));
    // two prefixes not allowed
    BOOST_CHECK(!uint256::FromUserHex("0x0x00"));
    // 1 hex digit too many
    BOOST_CHECK(!uint256::FromUserHex(valid_hex_64.substr(2) + "0"));
    // 1 hex digit too many
    BOOST_CHECK(!uint256::FromUserHex(valid_hex_64 + "a"));
    // whitespace after max length
    BOOST_CHECK(!uint256::FromUserHex(valid_hex_64 + " "));
    // invalid character after max length
    BOOST_CHECK(!uint256::FromUserHex(valid_hex_64 + "z"));
}

BOOST_AUTO_TEST_SUITE_END()
