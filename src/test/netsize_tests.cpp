// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/netsize.h>

#include <streams.h>
#include <util/strencodings.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <fstream>

using namespace netsize;

namespace {

CKey KeyFromHex(const std::string &hex) {
    const auto bytes{ParseHex(hex)};
    CKey key;
    key.Set(bytes.begin(), bytes.end(), true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

BlockHash BlockFromHex(const std::string &hex) {
    // Digest order: the bytes as hashed
    const auto bytes{ParseHex(hex)};
    BlockHash h;
    std::copy(bytes.begin(), bytes.end(), h.begin());
    return h;
}

template <size_t N> std::string Hex(const std::array<uint8_t, N> &a) {
    return HexStr(a);
}

const std::string VECTOR_KEY{
    "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef"};
const std::string VECTOR_BLOCK{
    "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"};

} // namespace

BOOST_FIXTURE_TEST_SUITE(netsize_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fixed_vector) {
    const CKey key{KeyFromHex(VECTOR_KEY)};
    const BlockHash block{BlockFromHex(VECTOR_BLOCK)};
    const auto claim{MakeClaim(key, block)};
    BOOST_REQUIRE(claim);
    const auto h{HashToCurve(claim->pubkey, block)};
    BOOST_REQUIRE(h);
    BOOST_TEST_MESSAGE("pk " << Hex(claim->pubkey));
    BOOST_TEST_MESSAGE("H " << Hex(*h));
    BOOST_TEST_MESSAGE("gamma " << Hex(claim->gamma));
    BOOST_TEST_MESSAGE("c " << Hex(claim->c));
    BOOST_TEST_MESSAGE("s " << Hex(claim->s));
    BOOST_TEST_MESSAGE("id " << ClaimId(claim->gamma).GetHex());
    BOOST_CHECK_EQUAL(
        Hex(claim->pubkey),
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659");
    BOOST_CHECK_EQUAL(Hex(*h), "022ab6901613b31eb3893e3b611caf895b0a75132668323121575f95574f74b05f");
    BOOST_CHECK_EQUAL(Hex(claim->gamma), "02f6e288d89fa632393f7460cd1d9dde63c03f511efd662435e53e2c9972e244b6");
    BOOST_CHECK_EQUAL(Hex(claim->c), "37a148d16fae0391ff7408280916056eed63238bd4f4150865909336424b04aa");
    BOOST_CHECK_EQUAL(Hex(claim->s), "0378658728485749b2e82e7123d69a9f603e6fe53cad458dcc52d842f9007d43");
    BOOST_CHECK_EQUAL(ClaimId(claim->gamma).GetHex(), "2529ca2f3ce3c1758f8c82797d3a764a2604e8298b863ef5e20dcc8f55d931ff");

    const auto id{VerifyClaim(*claim)};
    BOOST_REQUIRE(id);
    BOOST_CHECK(*id == ClaimId(claim->gamma));

    DataStream ss{};
    ss << *claim;
    BOOST_CHECK_EQUAL(ss.size(), CLAIM_SIZE);
    BOOST_CHECK_EQUAL(HexStr(ss).substr(0, 64), VECTOR_BLOCK);
    Claim back;
    ss >> back;
    BOOST_CHECK(back == *claim);
}

BOOST_AUTO_TEST_CASE(deterministic) {
    // The id is fixed by the key and the block: the key holder cannot
    // choose it by signing again.
    const CKey key{KeyFromHex(VECTOR_KEY)};
    const BlockHash block{BlockFromHex(VECTOR_BLOCK)};
    const auto a{MakeClaim(key, block)};
    const auto b{MakeClaim(key, block)};
    BOOST_REQUIRE(a && b);
    BOOST_CHECK(*a == *b);

    // Another block gives another id.
    BlockHash other{block};
    other.begin()[0] ^= 1;
    const auto c{MakeClaim(key, other)};
    BOOST_REQUIRE(c);
    BOOST_CHECK(ClaimId(c->gamma) != ClaimId(a->gamma));
}

BOOST_AUTO_TEST_CASE(bad_proofs) {
    const CKey key{KeyFromHex(VECTOR_KEY)};
    CKey other_key;
    other_key.MakeNewKey(true);
    const BlockHash block{BlockFromHex(VECTOR_BLOCK)};
    const auto good{MakeClaim(key, block)};
    BOOST_REQUIRE(good);
    BOOST_CHECK(VerifyClaim(*good));

    // gamma replaced by another key's gamma for the same block
    {
        Claim bad{*good};
        bad.gamma = MakeClaim(other_key, block)->gamma;
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // gamma replaced by a point that is not on the curve / not compressed
    {
        Claim bad{*good};
        bad.gamma[0] = 0x04;
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // c or s altered
    for (Scalar Claim::*field : {&Claim::c, &Claim::s}) {
        Claim bad{*good};
        (bad.*field)[31] ^= 1;
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // c or s zero, or not below the group order
    for (Scalar Claim::*field : {&Claim::c, &Claim::s}) {
        Claim bad{*good};
        (bad.*field).fill(0);
        BOOST_CHECK(!VerifyClaim(bad));
        (bad.*field).fill(0xff);
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // made for another block
    {
        Claim bad{*good};
        bad.block.begin()[5] ^= 0x10;
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // made by another key (public key swapped)
    {
        Claim bad{*good};
        const CPubKey pub{other_key.GetPubKey()};
        std::copy(pub.begin(), pub.end(), bad.pubkey.begin());
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // invalid public key
    {
        Claim bad{*good};
        bad.pubkey.fill(0);
        bad.pubkey[0] = 0x02;
        BOOST_CHECK(!VerifyClaim(bad));
    }
    // random keys all verify
    for (int i = 0; i < 20; ++i) {
        CKey k;
        k.MakeNewKey(true);
        const auto c{MakeClaim(k, block)};
        BOOST_REQUIRE(c);
        BOOST_CHECK(VerifyClaim(*c));
    }
}

BOOST_AUTO_TEST_CASE(id_fraction) {
    BOOST_CHECK_EQUAL(IdFraction(arith_uint256{0}), 0.0);
    BOOST_CHECK_EQUAL(IdFraction(arith_uint256{1} << 255), 0.5);
    BOOST_CHECK(IdFraction(~arith_uint256{0}) <= 1.0);
}

BOOST_AUTO_TEST_CASE(key_file) {
    const fs::path path{m_args.GetDataDirBase() / KEY_FILE_NAME};
    std::string error;
    const auto made{LoadOrCreateKey(path, error)};
    BOOST_REQUIRE(made);
    BOOST_CHECK(fs::exists(path));
    // Read back: the same key
    const auto read{LoadOrCreateKey(path, error)};
    BOOST_REQUIRE(read);
    BOOST_CHECK(read->GetPubKey() == made->GetPubKey());
#ifndef WIN32
    BOOST_CHECK((fs::status(path).permissions() & fs::perms::group_all) ==
                fs::perms::none);
#endif
    // A damaged file is an error, not a new key
    {
        std::ofstream f{path, std::ios::trunc};
        f << "nothex\n";
    }
    error.clear();
    BOOST_CHECK(!LoadOrCreateKey(path, error));
    BOOST_CHECK(!error.empty());
}

BOOST_AUTO_TEST_SUITE_END()
