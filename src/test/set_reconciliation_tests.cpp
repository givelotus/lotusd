// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/set_reconciliation.h>
#include <lotus_v2/tagged_hash.h>
#include <lotus_v2/vendor/blake3/blake3.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstring>
#include <string_view>

BOOST_FIXTURE_TEST_SUITE(set_reconciliation_tests, BasicTestingSetup)

// The epoch SipHash key has a domain of its own, "Lotus/v2/recon/sipkey":
// BLAKE3(tag || 00 || prev_block_id || LE64(epoch) || parent_overlay_id),
// k0 and k1 its first two little-endian words. It is not a branch hash.
BOOST_AUTO_TEST_CASE(epoch_siphash_key_has_its_own_domain) {
    lotus::v2::Hash prev_block{}, parent_overlay{};
    prev_block[0] = 0x42;
    prev_block[31] = 0x99;
    parent_overlay[0] = 0xab;
    const uint64_t epoch = 0x0102030405060708ULL;
    std::array<uint8_t, 72> payload{};
    std::memcpy(payload.data(), prev_block.data(), 32);
    for (unsigned i = 0; i < 8; ++i) {
        payload[32 + i] = uint8_t(epoch >> (8 * i));
    }
    std::memcpy(payload.data() + 40, parent_overlay.data(), 32);
    auto words = [](const uint8_t *digest) {
        uint64_t k0 = 0, k1 = 0;
        for (unsigned i = 0; i < 8; ++i) {
            k0 |= uint64_t(digest[i]) << (8 * i);
            k1 |= uint64_t(digest[8 + i]) << (8 * i);
        }
        return std::make_pair(k0, k1);
    };
    constexpr std::string_view tag{"Lotus/v2/recon/sipkey"};
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, tag.data(), tag.size());
    const uint8_t separator = 0;
    blake3_hasher_update(&hasher, &separator, 1);
    blake3_hasher_update(&hasher, payload.data(), payload.size());
    std::array<uint8_t, 32> expected{};
    blake3_hasher_finalize(&hasher, expected.data(), expected.size());

    const auto key =
        lotus::v2::DeriveEpochSipHashKey(prev_block, epoch, parent_overlay);
    BOOST_CHECK(key == words(expected.data()));
    const lotus::v2::Hash branch =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::Branch, payload);
    BOOST_CHECK(key != words(branch.data()));
}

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

