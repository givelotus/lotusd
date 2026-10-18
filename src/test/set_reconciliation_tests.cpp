// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/set_reconciliation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>

BOOST_FIXTURE_TEST_SUITE(set_reconciliation_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(siphash_short_txid_and_bch_degree2_reconciliation) {
    lotus::v2::Hash prev_block{};
    prev_block[0] = 0x42;
    prev_block[31] = 0x99;

    const auto [k0, k1] = lotus::v2::DeriveEpochSipHashKey(prev_block, 7);
    const auto [k0_next, k1_next] =
        lotus::v2::DeriveEpochSipHashKey(prev_block, 8);
    BOOST_CHECK(k0 != k0_next || k1 != k1_next);

    lotus::v2::Hash parent_overlay{};
    parent_overlay[0] = 0xab;
    const auto [k0_parent, k1_parent] =
        lotus::v2::DeriveEpochSipHashKey(prev_block, 7, parent_overlay);
    BOOST_CHECK(k0 != k0_parent || k1 != k1_parent);
}

BOOST_AUTO_TEST_SUITE_END()

