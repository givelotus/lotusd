// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/tagged_hash.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(lotus_tagged_hash_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(blake3_domain_vectors) {
    using lotus::v2::HashDomain;
    using lotus::v2::TaggedHash;
    // Native vectors computed independently as BLAKE3(tag || 0 || payload).
    BOOST_CHECK_EQUAL(
        HexStr(TaggedHash(HashDomain::TxRoot, {})),
        "aaeafa04bd3527c4214ef0595ce6674640488d79b5cf34664a9e2ceb6f3091d7");
    const std::array<uint8_t, 4> binary{0, 1, 2, 255};
    BOOST_CHECK_EQUAL(
        HexStr(TaggedHash(HashDomain::HeaderWork, binary)),
        "4bfe32de9a01ba43de071457caf20a0cb10b9867867e3d97a0055503859c68c7");
    const std::array<uint8_t, 3> ascii{'a', 'b', 'c'};
    BOOST_CHECK_EQUAL(
        HexStr(TaggedHash(HashDomain::Output, ascii)),
        "408fd9036f47a6df86f6b81c909c5e1dd15fb68b401e179ae281fd2234c88b3e");
}

BOOST_AUTO_TEST_SUITE_END()
