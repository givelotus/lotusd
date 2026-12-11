// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The price of coin lifespan follows the chain's index. One function,
// lotus::v2::IndexedRentPerBlock, derives it from the monetary state a block's
// parent committed; these tests pin its value at each network's launch
// state and the rounding of the lifespan a fee buys. Its movement with the
// index is tested with the fee rate and the dust limit in indexed_fee_tests.

#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

using namespace lotus::v2;

namespace {
using Wide = unsigned __int128;
constexpr Wide ONE_ATOM = Wide(1) << INDEXED_RENT_SHIFT;
} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_coin_rent_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(a_fee_share_buys_whole_blocks_rounded_down) {
    const RentRate one{ONE_ATOM};
    const RentRate two{2 * ONE_ATOM};
    const RentRate ten{10 * ONE_ATOM};
    BOOST_CHECK_EQUAL(IndexedRentLifetime(0, one), 0U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(12345, one), 12345U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(1, two), 0U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(2, two), 1U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(3, two), 1U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(9, ten), 0U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(10, ten), 1U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(11, ten), 1U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(1000, ten), 100U);
    // A rate one step above three atoms buys one block less than three atoms
    // would: the lifetime is rounded down.
    BOOST_CHECK_EQUAL(IndexedRentLifetime(9, RentRate{3 * ONE_ATOM}), 3U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(9, RentRate{3 * ONE_ATOM + 1}), 2U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(10, RentRate{3 * ONE_ATOM + 1}), 3U);
    // A rate below one atom buys more than one block an atom.
    BOOST_CHECK_EQUAL(IndexedRentLifetime(1, RentRate{Wide(1) << 22}), 1024U);
    // The smallest rate, and no overflow at the largest amounts and rates.
    const RentRate smallest{1};
    BOOST_CHECK_EQUAL(IndexedRentLifetime(1, smallest), uint64_t{1} << 32);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(UINT64_MAX, smallest), UINT64_MAX);
    const RentRate largest{~Wide(0)};
    BOOST_CHECK_EQUAL(IndexedRentLifetime(UINT64_MAX, largest), 0U);
    BOOST_CHECK_EQUAL(IndexedRentLifetime(UINT64_MAX, RentRate{ONE_ATOM}),
                      UINT64_MAX);
    BOOST_CHECK_THROW(IndexedRentLifetime(1, RentRate{0}),
                      std::invalid_argument);

    // The lifespan: the minimum plus what the fee buys, at most the maximum.
    const UtxoLifespanParams &main = MAIN_UTXO_LIFESPAN;
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 0, one), 262980U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 1000, ten),
                      262980U + 100U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false, 1000, one),
                      262980U + 1000U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, false,
                                                uint64_t{1} << 62, smallest),
                      21024000U);
    BOOST_CHECK_EQUAL(
        ComputeUtxoLifespanBlocks(main, false, 21024000 - 262980 - 1, one),
        21024000U - 1);
    BOOST_CHECK_EQUAL(
        ComputeUtxoLifespanBlocks(main, false, 21024000 - 262980, one),
        21024000U);
    BOOST_CHECK_EQUAL(ComputeUtxoLifespanBlocks(main, true, 0, ten),
                      21024000U);
    // A network's flat rate is its rent_atoms_per_block.
    BOOST_CHECK(FlatRentRate({1000, 2000, 1}) == one);
    BOOST_CHECK(FlatRentRate({1000, 2000, 2}) == two);
}

// The rate comes from one call on (profile, parent state). At every
// network's launch state it is 1 atom per block, and the development
// profile, which has no index, keeps that rate.
BOOST_AUTO_TEST_CASE(the_rate_is_one_atom_per_block_at_launch) {
    for (const MonetaryNetwork network :
         {MonetaryNetwork::Mainnet, MonetaryNetwork::Testnet,
          MonetaryNetwork::RegtestLaunch, MonetaryNetwork::Development}) {
        BOOST_CHECK(IndexedRentPerBlock(MonetaryProfileFor(network),
                                        InitialMonetaryStateFor(network)) ==
                    (RentRate{ONE_ATOM}));
    }
    BOOST_CHECK(IndexedRentPerBlock(InitialMonetaryStateFor(
                    GetActiveMonetaryNetwork())) == (RentRate{ONE_ATOM}));
}

// The same fee share buys a different lifespan at a different rate, and the
// lifespan is the minimum plus floor(fee * 2^32 / rate), fixed in the coin.
BOOST_AUTO_TEST_CASE(the_lifespan_follows_the_rate_it_is_given) {
    const RentRate at_launch{ONE_ATOM};
    const RentRate ten_atoms{10 * ONE_ATOM};
    const RentRate a_tenth{ONE_ATOM / 10};
    const uint64_t fee = 1'000'000;
    for (const RentRate &rate : {at_launch, ten_atoms, a_tenth}) {
        const MonetaryInteger exact =
            (MonetaryInteger(fee) << INDEXED_RENT_SHIFT) /
            MonetaryInteger(rate.per_block);
        const CoinTerms terms = ComputeCoinTerms(500, false, 2 * fee, 2, rate);
        BOOST_CHECK_EQUAL(terms.fee_per_output, fee);
        const MonetaryInteger blocks =
            std::min<MonetaryInteger>(exact, UtxoLifespan().max_blocks -
                                                 UtxoLifespan().min_blocks);
        BOOST_CHECK(MonetaryInteger(terms.expiration_height) ==
                    500 + UtxoLifespan().min_blocks + blocks);
    }
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, false, fee, 1, ten_atoms).expiration_height,
        500 + UtxoLifespan().min_blocks + 100'000);
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, false, fee, 1, at_launch).expiration_height,
        500 + UtxoLifespan().min_blocks + 1'000'000);
    // A coinbase coin pays no rent at any rate.
    BOOST_CHECK_EQUAL(
        ComputeCoinTerms(500, true, 0, 1, ten_atoms).expiration_height,
        500 + UtxoLifespan().max_blocks);
}

BOOST_AUTO_TEST_SUITE_END()
