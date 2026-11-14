// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/amount.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/network_profile.h>
#include <node/miner.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <util/chaintype.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <stdexcept>
#include <string>
#include <vector>

using namespace lotus::v2;

BOOST_FIXTURE_TEST_SUITE(lotus_v2_network_profile_tests, BasicTestingSetup)

namespace {
MonetaryInteger Work(const lotus::v2::Hash &bytes) {
    MonetaryInteger value = 0;
    for (size_t i = bytes.size(); i > 0; --i) {
        value <<= 8;
        value += bytes[i - 1];
    }
    return value;
}

// floor(2^256 / (target + 1)) for a compact target.
MonetaryInteger WorkForBits(uint32_t bits) {
    const uint32_t size = bits >> 24;
    const MonetaryInteger target = MonetaryInteger(bits & 0x007fffff)
                                   << (8 * (size - 3));
    return (MonetaryInteger(1) << 256) / (target + 1);
}
} // namespace

// The regtest variant section of docs/lotus-v2/development-profile.md states
// these values. A change to either the section or this profile must change
// the other, and this test with them.
BOOST_AUTO_TEST_CASE(regtest_profile_is_the_documented_regtest_variant) {
    const NetworkMonetaryConstants &c = RegtestMonetaryConstants;
    BOOST_CHECK_EQUAL(c.bootstrap_reserve, 0U);
    BOOST_CHECK_EQUAL(c.genesis_tail, 5'000'000'000U);
    BOOST_CHECK_EQUAL(c.tail_min, 5'000'000'000U);
    BOOST_CHECK_EQUAL(c.tail_max, 5'000'000'000U);
    BOOST_CHECK(Work(c.genesis_work) == WorkForBits(0x207fffff));
    BOOST_CHECK(Work(c.genesis_work) == 2);
    BOOST_CHECK_EQUAL(*c.tx_knee_shift, 17U);
    BOOST_CHECK_EQUAL(*c.ema_shift, 10U);
    BOOST_CHECK_EQUAL(*c.initial_ema, 65'536U);
    BOOST_CHECK_EQUAL(*c.ema_min, 65'536U);
    BOOST_CHECK_EQUAL(*c.linear_shift, 64U);
    BOOST_CHECK_EQUAL(*c.quad_shift, 32U);
    BOOST_CHECK(c.cost_stand_ins);
    BOOST_CHECK_EQUAL(c.min_fee_per_kb, 1'000U);
    BOOST_CHECK_EQUAL(c.dust_limit, 546U);
    BOOST_CHECK_EQUAL(c.cleaning_crew_reward, 2'000U);
    BOOST_CHECK(UnsetMonetaryConstants(c).empty());
}

// Set A (issuance calibration note) and the owner's fee, dust, E_0,
// E_min and cleaning-crew values.
BOOST_AUTO_TEST_CASE(mainnet_and_testnet_use_set_a) {
    for (const NetworkMonetaryConstants *c :
         {&MainnetMonetaryConstants, &TestnetMonetaryConstants}) {
        BOOST_CHECK_EQUAL(c->boot_shift, 20U);
        BOOST_CHECK_EQUAL(c->bootstrap_reserve >> c->boot_shift,
                          150'000 * uint64_t(COIN / SATOSHI));
        BOOST_CHECK_EQUAL(c->bootstrap_reserve,
                          uint64_t(157'286'400'000) * uint64_t(COIN / SATOSHI));
        BOOST_CHECK_EQUAL(c->genesis_tail, 378 * uint64_t(COIN / SATOSHI));
        BOOST_CHECK_EQUAL(c->tail_min, c->genesis_tail / 4);
        BOOST_CHECK_EQUAL(SET_A_TAIL_MAX_MULTIPLE, 32U);
        BOOST_CHECK_EQUAL(c->tail_max, 32 * c->genesis_tail);
        BOOST_CHECK(Work(c->genesis_work) == WorkForBits(0x1a280830));
        BOOST_CHECK(Work(c->genesis_work) == 1'800'000'641'450'944);
        BOOST_CHECK_EQUAL(*c->tx_knee_shift, 17U);
        BOOST_CHECK_EQUAL(*c->ema_shift, 10U);
        BOOST_CHECK_EQUAL(c->min_fee_per_kb, 1'000U);
        BOOST_CHECK_EQUAL(c->dust_limit, 546U);
        BOOST_CHECK_EQUAL(2 * c->dust_limit, 1'092U); // C14a token burn
        BOOST_CHECK_EQUAL(*c->initial_ema, uint64_t{1} << 34);
        BOOST_CHECK_EQUAL(*c->ema_min, uint64_t{1} << 34);
        BOOST_CHECK_EQUAL(c->cleaning_crew_reward, 2'000U);
    }
    const auto main = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const auto test = CreateChainParams(ArgsManager{}, ChainType::TESTNET);
    const auto regtest = CreateChainParams(ArgsManager{}, ChainType::REGTEST);
    BOOST_CHECK(&main->V2Monetary() == &MainnetMonetaryConstants);
    BOOST_CHECK(&test->V2Monetary() == &TestnetMonetaryConstants);
    BOOST_CHECK(&regtest->V2Monetary() == &RegtestMonetaryConstants);
}

BOOST_AUTO_TEST_CASE(networks_with_unset_constants_refuse_to_start) {
    const std::vector<std::string> expected{
        "S_linear", "S_quad", "cu weights", "C_envelope"};
    for (const ChainType type : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto params = CreateChainParams(ArgsManager{}, type);
        BOOST_CHECK(UnsetMonetaryConstants(params->V2Monetary()) == expected);
        BOOST_CHECK_THROW(ResolveMonetaryProfile(params->V2Monetary()),
                          std::logic_error);
        const std::optional<std::string> error = V2NetworkStartupError(*params);
        BOOST_REQUIRE(error.has_value());
        for (const std::string &name : expected) {
            BOOST_CHECK_MESSAGE(error->find(name) != std::string::npos,
                                *error);
        }
    }
    const auto regtest = CreateChainParams(ArgsManager{}, ChainType::REGTEST);
    BOOST_CHECK(!V2NetworkStartupError(*regtest).has_value());

    // Selecting such a network leaves no profile to read.
    {
        const ScopedV2MonetaryNetwork scoped(MainnetMonetaryConstants);
        BOOST_CHECK_THROW(GetDefaultV2MonetaryProfile(), std::logic_error);
        // Its placeholder genesis still commits Set A's initial state.
        const MonetaryState genesis = GetInitialV2MonetaryState();
        BOOST_CHECK_EQUAL(genesis.bootstrap_reserve,
                          MainnetMonetaryConstants.bootstrap_reserve);
        BOOST_CHECK_EQUAL(genesis.tail_subsidy,
                          MainnetMonetaryConstants.genesis_tail);
        BOOST_CHECK_EQUAL(genesis.ema_block_cost, uint64_t{1} << 34);
    }
    BOOST_CHECK_NO_THROW(GetDefaultV2MonetaryProfile());
}

// C16a: the whole reserve plus T_max in every block for 1,000 years stays
// below MAX_MONEY = 2^62 atoms.
BOOST_AUTO_TEST_CASE(set_a_is_within_the_issuance_bound) {
    static_assert(MAX_MONEY == int64_t(MAX_NATIVE_AMOUNT) * SATOSHI);
    const NetworkMonetaryConstants &c = MainnetMonetaryConstants;
    const MonetaryInteger worst =
        MonetaryInteger(c.bootstrap_reserve) +
        MonetaryInteger(262'980'000) * c.tail_max;
    BOOST_CHECK(worst == MonetaryInteger(3'338'292'480'000'000'000ULL));
    BOOST_CHECK(worst < MonetaryInteger(MAX_NATIVE_AMOUNT));

    MonetaryProfile profile = ResolveMonetaryProfile(RegtestMonetaryConstants);
    profile.tail_min = c.tail_min;
    profile.tail_max = c.tail_max;
    profile.genesis_tail = c.genesis_tail;
    profile.genesis_work = c.genesis_work;
    BOOST_CHECK(WithinIssuanceBound(profile, c.bootstrap_reserve));

    // A T_max that crosses the bound fails at genesis.
    profile.tail_max = (MAX_NATIVE_AMOUNT - c.bootstrap_reserve) / 262'980'000 + 1;
    BOOST_CHECK(!WithinIssuanceBound(profile, c.bootstrap_reserve));
    MonetaryState genesis{};
    genesis.bootstrap_reserve = c.bootstrap_reserve;
    genesis.tail_subsidy = c.genesis_tail;
    genesis.prev_work = c.genesis_work;
    BOOST_CHECK_THROW(InitializeMonetaryGenesis(profile, genesis, 0),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
