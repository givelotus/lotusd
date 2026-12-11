// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The price of coin lifespan follows the chain's subsidy index. One function,
// lotus::v2::CoinRentRate, derives it from the monetary state a block's
// parent committed; these tests pin its value at each network's launch
// state, its movement with the index, and the rounding of the lifespan a fee
// buys.

#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

using namespace lotus::v2;

namespace {
MonetaryInteger Q(const RentRate &rate) {
    return (MonetaryInteger(rate.whole) << 64) + rate.fraction;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_coin_rent_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(a_fee_share_buys_whole_blocks_rounded_down) {
    const RentRate one{1, 0};
    const RentRate half{0, uint64_t{1} << 63};
    const RentRate tenth{0, UINT64_MAX / 10};
    const RentRate three_and_a_half{3, uint64_t{1} << 63};
    BOOST_CHECK_EQUAL(RentedBlocks(one, 0), 0U);
    BOOST_CHECK_EQUAL(RentedBlocks(one, 12345), 12345U);
    BOOST_CHECK_EQUAL(RentedBlocks(half, 1), 0U);
    BOOST_CHECK_EQUAL(RentedBlocks(half, 2), 1U);
    BOOST_CHECK_EQUAL(RentedBlocks(half, 3), 1U);
    BOOST_CHECK_EQUAL(RentedBlocks(three_and_a_half, 3), 10U);
    // The rate itself is rounded down to a multiple of 2^-64, so a product
    // that would be a whole number at the exact rate can come out one lower,
    // never higher.
    BOOST_CHECK_EQUAL(RentedBlocks(tenth, 9), 0U);
    BOOST_CHECK_EQUAL(RentedBlocks(tenth, 10), 0U);
    BOOST_CHECK_EQUAL(RentedBlocks(tenth, 11), 1U);
    BOOST_CHECK_EQUAL(RentedBlocks(tenth, 1000), 99U);
    // The smallest rate is not zero: a large enough fee still buys a block.
    const RentRate smallest{0, 1};
    BOOST_CHECK_EQUAL(RentedBlocks(smallest, UINT64_MAX), 0U);
    BOOST_CHECK_EQUAL(RentedBlocks(RentRate{0, 4}, uint64_t{1} << 62), 1U);
    // No overflow at the largest amounts and rates.
    const RentRate largest{UINT64_MAX, UINT64_MAX};
    BOOST_CHECK_EQUAL(RentedBlocks(largest, uint64_t{1} << 62), UINT64_MAX);
    BOOST_CHECK_EQUAL(RentedBlocks(largest, UINT64_MAX), UINT64_MAX);
    BOOST_CHECK_EQUAL(RentedBlocks(largest, 1), UINT64_MAX);
    BOOST_CHECK_EQUAL(RentedBlocks(RentRate{UINT64_MAX, 0}, 1), UINT64_MAX);
    BOOST_CHECK_EQUAL(RentedBlocks(RentRate{UINT64_MAX - 1, 0}, 1),
                      UINT64_MAX - 1);

    // The lifespan: the minimum plus what the fee buys, at most the maximum.
    const UtxoLifespanParams &main = MAIN_UTXO_LIFESPAN;
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 0, one), 262980U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 1000, tenth),
                      262980U + 99U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 1000, one),
                      262980U + 1000U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false,
                                                uint64_t{1} << 62, largest),
                      21024000U);
    BOOST_CHECK_EQUAL(
        ComputeUtxoLifespanBlocks(main, false, 21024000 - 262980 - 1, one),
        21024000U - 1);
    BOOST_CHECK_EQUAL(
        ComputeUtxoLifespanBlocks(main, false, 21024000 - 262980, one),
        21024000U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, true, 0, tenth),
                      21024000U);
    // A calibration constant of r atoms per block divides the flat rate.
    BOOST_CHECK(FlatRentRate({1000, 2000, 1}) == one);
    BOOST_CHECK(FlatRentRate({1000, 2000, 2}) == half);
}

// The rate comes from one call on (profile, parent state). Until the shared
// index conversion replaces its body, it is 1 atom per block everywhere.
BOOST_AUTO_TEST_CASE(the_rate_is_one_atom_per_block_at_launch) {
    for (const MonetaryNetwork network :
         {MonetaryNetwork::Mainnet, MonetaryNetwork::Testnet,
          MonetaryNetwork::RegtestLaunch, MonetaryNetwork::Development}) {
        BOOST_CHECK(CoinRentRate(MonetaryProfileFor(network),
                                 InitialMonetaryStateFor(network)) ==
                    (RentRate{1, 0}));
    }
    BOOST_CHECK(CoinRentRate(InitialMonetaryStateFor(
                    GetActiveMonetaryNetwork())) == (RentRate{1, 0}));
}

// The same fee share buys a different lifespan at a different rate, and the
// lifespan is the minimum plus floor(fee * q / 2^64), fixed in the coin.
BOOST_AUTO_TEST_CASE(the_lifespan_follows_the_rate_it_is_given) {
    const RentRate at_launch{1, 0};
    const RentRate ten_times{10, 0};
    const RentRate a_tenth{0, UINT64_MAX / 10};
    const uint64_t fee = 1'000'000;
    for (const RentRate &rate : {at_launch, ten_times, a_tenth}) {
        const MonetaryInteger exact = (MonetaryInteger(fee) * Q(rate)) >> 64;
        const CoinTerms terms = ComputeCoinTerms(500, false, 2 * fee, 2, rate);
        BOOST_CHECK_EQUAL(terms.fee_per_output, fee);
        const MonetaryInteger blocks =
            std::min<MonetaryInteger>(exact, UtxoLifespan().max_blocks -
                                                 UtxoLifespan().min_blocks);
        BOOST_CHECK(MonetaryInteger(terms.expiration_height) ==
                    500 + UtxoLifespan().min_blocks + blocks);
    }
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, false, fee, 1, a_tenth).expiration_height,
        500 + UtxoLifespan().min_blocks + 99'999);
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, false, fee, 1, at_launch).expiration_height,
        500 + UtxoLifespan().min_blocks + 1'000'000);
    // A coinbase coin pays no rent at any rate.
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, true, 0, 1, a_tenth).expiration_height,
        500 + UtxoLifespan().max_blocks);
}

BOOST_AUTO_TEST_SUITE_END()
