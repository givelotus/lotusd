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
    BOOST_CHECK_EQUAL(c.stake_dust, 10'000'000'000U);
    BOOST_CHECK_EQUAL(c.min_quorum_stake, 1'000'000'000'000U);
    BOOST_CHECK(UnsetMonetaryConstants(c).empty());

    // Every regtest block pays the flat 5,000 XPI tail.
    const MonetaryProfile profile = ResolveMonetaryProfile(c);
    const MonetaryState genesis =
        InitializeMonetaryGenesis(profile, GenesisMonetaryState(c), 0);
    BOOST_CHECK_EQUAL(BlockSubsidy(profile, genesis), 5'000'000'000U);
    const ScopedV2MonetaryNetwork scoped(RegtestMonetaryConstants);
    BOOST_CHECK(GetBlockSubsidy(genesis) == 5000 * COIN);
}

// Set A (issuance calibration note) and the owner's fee, dust, stake, E_0,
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
        BOOST_CHECK_EQUAL(c->stake_dust, 100'000'000'000U);
        BOOST_CHECK_EQUAL(c->min_quorum_stake, 10'000'000'000'000U);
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

// Each row was computed by the reference package (tools/lotus-v2-reference,
// monetary.advance on calibration.RECOMMENDED.profile()) from Set A's
// genesis state, one block per row with the given work: the bootstrap paid,
// S_n, and the reserve and tail left afterwards.
BOOST_AUTO_TEST_CASE(set_a_issuance_matches_the_reference) {
    const NetworkMonetaryConstants &c = MainnetMonetaryConstants;
    // S_linear and S_quad are unset, and don't affect issuance; the
    // reference uses these for its issuance tables.
    const MonetaryProfile profile{c.boot_shift, *c.tx_knee_shift,
                                  *c.ema_shift, *c.ema_min, 64, 64,
                                  c.tail_min, c.tail_max, c.dust_limit,
                                  c.min_fee_per_kb, c.genesis_tail,
                                  c.genesis_work, c.cleaning_crew_reward};
    struct Row {
        uint64_t work, bootstrap, subsidy, reserve, tail;
    };
    const Row rows[] = {
        {1800000641450944, 150000000000, 150378000000, 157286250000000000, 378000000},
        {1800000641450944, 149999856948, 150377856948, 157286100000143052, 378000000},
        {28800010263215104, 149999713897, 150377713897, 157285950000429155, 1512000000},
        {112500040090684, 149999570846, 151511570846, 157285800000858309, 94500000},
        {56250020045342, 149999427796, 150093927796, 157285650001430513, 94500000},
        {1843200656845766656, 149999284745, 150093784745, 157285500002145768, 12096000000},
        {3686401313691533312, 149999141695, 162095141695, 157285350003004073, 12096000000},
        {1, 149998998644, 162094998644, 157285200004005429, 94500000},
        {1800000641450944, 149998855594, 150093355594, 157285050005149835, 378000000},
    };
    MonetaryState state =
        InitializeMonetaryGenesis(profile, GenesisMonetaryState(c), 0);
    for (const Row &row : rows) {
        BOOST_CHECK_EQUAL(BlockSubsidy(profile, state), row.subsidy);
        const MonetaryTransition t = AdvanceMonetary(
            profile, state, row.work, {}, 0, 0, 0, 0, 0, 0);
        BOOST_CHECK_EQUAL(t.bootstrap_issued, row.bootstrap);
        BOOST_CHECK_EQUAL(t.subsidy, row.subsidy);
        BOOST_CHECK_EQUAL(t.state.bootstrap_reserve, row.reserve);
        BOOST_CHECK_EQUAL(t.state.tail_subsidy, row.tail);
        state = t.state;
    }

    // One year (262,980 blocks) at genesis work: the reserve left, the total
    // issued and the last block's subsidy, from the same reference.
    state = InitializeMonetaryGenesis(profile, GenesisMonetaryState(c), 0);
    MonetaryInteger issued = 0;
    uint64_t last = 0;
    const MonetaryInteger work = Work(c.genesis_work);
    for (int n = 0; n < 262'980; ++n) {
        const MonetaryTransition t =
            AdvanceMonetary(profile, state, work, {}, 0, 0, 0, 0, 0, 0);
        issued += t.subsidy;
        last = t.subsidy;
        state = t.state;
    }
    BOOST_CHECK_EQUAL(state.bootstrap_reserve, 122'397'134'152'063'278ULL);
    BOOST_CHECK(issued == MonetaryInteger(34'988'672'287'936'722ULL));
    BOOST_CHECK_EQUAL(last, 117'105'114'562ULL);
}

// The node computes a block's monetary transition, and so its state root,
// from the active network's profile, not from one built into the node.
// Mainnet's cost constants are unset, so it borrows regtest's stand-ins here.
BOOST_AUTO_TEST_CASE(node_monetary_state_follows_the_active_network) {
    NetworkMonetaryConstants mainnet = MainnetMonetaryConstants;
    mainnet.linear_shift = RegtestMonetaryConstants.linear_shift;
    mainnet.quad_shift = RegtestMonetaryConstants.quad_shift;
    mainnet.cost_stand_ins = true;

    CMutableTransaction coinbase =
        ::node::CreateCoinbaseShell(7, BlockHash(), /*height=*/1);
    coinbase.vout = {OpTrueOutput(Amount::zero())};
    CBlock block;
    block.nBits = 0x207fffff;
    block.vtx = {MakeTransactionRef(coinbase)};

    MonetaryTransition results[2];
    const NetworkMonetaryConstants *networks[2] = {&RegtestMonetaryConstants,
                                                   &mainnet};
    for (size_t i = 0; i < 2; ++i) {
        const ScopedV2MonetaryNetwork scoped(*networks[i]);
        const MonetaryProfile profile = ResolveMonetaryProfile(*networks[i]);
        const MonetaryState parent = GetInitialV2MonetaryState();
        BOOST_CHECK_EQUAL(parent.bootstrap_reserve,
                          networks[i]->bootstrap_reserve);
        results[i] = V2BlockMonetaryTransition(block, parent, {}, 0,
                                               Amount::zero());
        BOOST_CHECK_EQUAL(results[i].subsidy, BlockSubsidy(profile, parent));
        BOOST_CHECK_EQUAL(results[i].state.bootstrap_reserve,
                          parent.bootstrap_reserve -
                              results[i].bootstrap_issued);
    }
    // Regtest pays its flat 5,000 XPI tail from no reserve; Set A pays the
    // first block of its reference table, drawing on its reserve.
    BOOST_CHECK_EQUAL(results[0].subsidy, 5'000'000'000U);
    BOOST_CHECK_EQUAL(results[0].state.bootstrap_reserve, 0U);
    BOOST_CHECK_EQUAL(results[1].subsidy, 150'378'000'000U);
    BOOST_CHECK_EQUAL(results[1].bootstrap_issued, 150'000'000'000U);
    BOOST_CHECK(results[0].state.ema_block_cost !=
                results[1].state.ema_block_cost);
}

BOOST_AUTO_TEST_SUITE_END()
