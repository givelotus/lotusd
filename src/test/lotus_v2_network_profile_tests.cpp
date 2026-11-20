// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockindex.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <consensus/amount.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/network_profile.h>
#include <node/miner.h>
#include <node/v2_fee_context.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/v2_outputs.h>
#include <txmempool.h>
#include <undo.h>
#include <util/chaintype.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <limits>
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
    BOOST_CHECK(Work(c.genesis_work) == WorkForBits(0x207fffff));
    BOOST_CHECK(Work(c.genesis_work) == 2);
    // The development profile's knee (revision of 2026-11-18), as on Set A.
    BOOST_CHECK_EQUAL(*c.tx_knee_shift, 18U);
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

    // Regtest does not retarget, so its work stays at the genesis anchor and
    // every block pays the 5,000 XPI tail.
    const MonetaryProfile profile = ResolveMonetaryProfile(c);
    const MonetaryState genesis =
        InitializeMonetaryGenesis(profile, GenesisMonetaryState(c), 0);
    BOOST_CHECK_EQUAL(BlockSubsidy(profile, genesis), 5'000'000'000U);
    const ScopedV2MonetaryNetwork scoped(RegtestMonetaryConstants);
    BOOST_CHECK(GetBlockSubsidy(genesis) == 5000 * COIN);
}

// Set A (issuance calibration note) and the owner's fee, dust, stake, E_0,
// E_min and cleaning-crew values.
BOOST_AUTO_TEST_CASE(indexed_regtest_uses_a_separate_genesis_and_storage) {
    using Options = CChainParams::ChainOptions;
    const auto compatibility = CChainParams::RegTest(Options{});
    const auto indexed = CChainParams::RegTest(Options{.indexed_v2_regtest = true});
    BOOST_CHECK(!compatibility->GetConsensus().enableV2IndexedFee);
    BOOST_CHECK(indexed->GetConsensus().enableV2IndexedFee);
    BOOST_CHECK(!indexed->GetConsensus().allowNullStateRoot);
    BOOST_CHECK(!indexed->GetConsensus().allowLegacyCoinbase);
    BOOST_CHECK(compatibility->V2ChainId() != indexed->V2ChainId());
    BOOST_CHECK(compatibility->NetMagic() != indexed->NetMagic());
    BOOST_CHECK(compatibility->DiskMagic() != indexed->DiskMagic());
    BOOST_CHECK(compatibility->GetConsensus().hashGenesisBlock != indexed->GetConsensus().hashGenesisBlock);
    BOOST_CHECK(!V2NetworkStartupError(*indexed));
    const auto profile = ResolveMonetaryProfile(indexed->V2Monetary());
    BOOST_CHECK_EQUAL(profile.ema_min, uint64_t{1} << 34);
    BOOST_CHECK_EQUAL(profile.linear_shift, 32U);
    const auto base = CreateBaseChainParams(ChainType::REGTEST, true);
    BOOST_CHECK_EQUAL(base->DataDir(), "regtest-v2-indexed");
    BOOST_CHECK_THROW(CreateBaseChainParams(ChainType::MAIN, true), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(mainnet_and_testnet_use_set_a) {
    for (const NetworkMonetaryConstants *c :
         {&MainnetMonetaryConstants, &TestnetMonetaryConstants}) {
        BOOST_CHECK_EQUAL(c->boot_shift, 20U);
        BOOST_CHECK_EQUAL(c->bootstrap_reserve >> c->boot_shift,
                          150'000 * uint64_t(COIN / SATOSHI));
        BOOST_CHECK_EQUAL(c->bootstrap_reserve,
                          uint64_t(157'286'400'000) * uint64_t(COIN / SATOSHI));
        BOOST_CHECK_EQUAL(c->genesis_tail, 378 * uint64_t(COIN / SATOSHI));
        BOOST_CHECK(Work(c->genesis_work) == WorkForBits(0x1a280830));
        BOOST_CHECK(Work(c->genesis_work) == 1'800'000'641'450'944);
        // The approved knee (P05): 2^18 = 262,144 cu.
        BOOST_CHECK_EQUAL(*c->tx_knee_shift, 18U);
        BOOST_CHECK_EQUAL(*c->ema_shift, 10U);
        BOOST_CHECK_EQUAL(c->min_fee_per_kb, 1'000U);
        BOOST_CHECK_EQUAL(c->dust_limit, 546U);
        BOOST_CHECK_EQUAL(2 * c->dust_limit, 1'092U); // token-output burn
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

// Each row is one block from Set A's genesis state with the given work: the
// bootstrap paid, S_n, and the reserve and tail left afterwards. The tail is
// P06's T = isqrt(floor(T_g^2 * W / W_g)) with no clip, computed from that
// formula alone; the rows where the old T_min/T_max clip did not bind equal
// the reference package's values (tools/lotus-v2-reference, monetary.advance).
BOOST_AUTO_TEST_CASE(set_a_issuance_matches_the_reference) {
    const NetworkMonetaryConstants &c = MainnetMonetaryConstants;
    // S_linear and S_quad are unset, and don't affect issuance; the
    // reference uses these for its issuance tables.
    const MonetaryProfile profile{c.boot_shift, *c.tx_knee_shift,
                                  *c.ema_shift, *c.ema_min, 64, 64,
                                  c.dust_limit, c.min_fee_per_kb,
                                  c.genesis_tail, c.genesis_work,
                                  c.cleaning_crew_reward};
    struct Row {
        uint64_t work, bootstrap, subsidy, reserve, tail;
    };
    const Row rows[] = {
        {1800000641450944, 150000000000, 150378000000, 157286250000000000, 378000000},
        {1800000641450944, 149999856948, 150377856948, 157286100000143052, 378000000},
        {28800010263215104, 149999713897, 150377713897, 157285950000429155, 1512000000},
        {112500040090684, 149999570846, 151511570846, 157285800000858309, 94500000},
        {56250020045342, 149999427796, 150093927796, 157285650001430513, 66821590},
        {1843200656845766656, 149999284745, 150066106335, 157285500002145768, 12096000000},
        {3686401313691533312, 149999141695, 162095141695, 157285350003004073, 17106327250},
        {1, 149998998644, 167105325894, 157285200004005429, 8},
        {1800000641450944, 149998855594, 149998855602, 157285050005149835, 378000000},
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

namespace {
MonetaryProfile SetAIssuanceProfile() {
    // S_linear, S_quad and the cu weights are unset on mainnet and don't
    // affect issuance.
    NetworkMonetaryConstants c = MainnetMonetaryConstants;
    c.linear_shift = 64;
    c.quad_shift = 64;
    c.cost_stand_ins = true;
    return ResolveMonetaryProfile(c);
}
} // namespace

BOOST_AUTO_TEST_CASE(fee_index_follows_header_ancestry_after_maturity_lag) {
    NetworkMonetaryConstants constants = RegtestMonetaryConstants;
    constants.boot_shift = 2;
    constants.bootstrap_reserve = 20;
    constants.genesis_tail = 100;
    const ScopedV2MonetaryNetwork scoped(constants);
    CBlockIndex genesis;
    genesis.nBits = 0x207fffff; // Work 2.

    // Reconstruct two indexed branches from headers without block data or
    // old state snapshots. Only their first post-genesis target differs.
    std::array<CBlockIndex, 3> first;
    std::array<CBlockIndex, 3> fork;
    const auto link = [&](auto &branch, uint32_t first_bits) {
        CBlockIndex *previous = &genesis;
        for (auto &block : branch) {
            block.pprev = previous;
            block.nHeight = previous->nHeight + 1;
            block.nBits = block.nHeight == 1 ? first_bits : genesis.nBits;
            block.BuildSkip();
            previous = &block;
        }
    };
    link(first, 0x203fffff); // Work 4, tail floor(sqrt(20,000)) = 141.
    link(fork, 0x201fffff);  // Work 8, tail 200.

    // Reserve sequence starts 20, 15, 12, 9; maturity 2 keeps block 3
    // on the genesis anchor and first advances the lagged index at block 4.
    const MonetaryState second{12, 100, WorkFromU64(2), 7};
    const auto early = ::node::GetV2FeeContext(first[1], second, 2);
    BOOST_CHECK_EQUAL(early.byte_fee_state_height, 0U);
    BOOST_CHECK_EQUAL(early.byte_index.subsidy, 105U);
    BOOST_CHECK(early.byte_index.parent_work == WorkFromU64(2));
    BOOST_CHECK_EQUAL(early.candidate_index.subsidy, 103U);
    BOOST_CHECK_EQUAL(early.ema_block_cost, 7U);

    const MonetaryState third{9, 100, WorkFromU64(2), 8};
    const auto current = ::node::GetV2FeeContext(first[2], third, 2);
    const auto alternate = ::node::GetV2FeeContext(fork[2], third, 2);
    BOOST_CHECK_EQUAL(current.byte_fee_state_height, 1U);
    BOOST_CHECK_EQUAL(alternate.byte_fee_state_height, 1U);
    BOOST_CHECK_EQUAL(current.byte_index.subsidy, 144U);
    BOOST_CHECK(current.byte_index.parent_work == WorkFromU64(4));
    BOOST_CHECK_EQUAL(alternate.byte_index.subsidy, 203U);
    BOOST_CHECK(alternate.byte_index.parent_work == WorkFromU64(8));
    BOOST_CHECK_EQUAL(current.candidate_index.subsidy, 102U);
    BOOST_CHECK_EQUAL(alternate.candidate_index.subsidy, 102U);

    auto mismatch = third;
    mismatch.prev_work = WorkFromU64(4);
    mismatch.tail_subsidy = 141;
    BOOST_CHECK_THROW(::node::GetV2FeeContext(first[2], mismatch, 2),
                      V2StateCacheError);
    const auto unlagged = ::node::GetV2FeeContext(first[2], third, 0);
    BOOST_CHECK_EQUAL(unlagged.byte_fee_state_height, 3U);
    BOOST_CHECK_EQUAL(unlagged.byte_index.subsidy, 102U);
    BOOST_CHECK(unlagged.byte_index.parent_work == WorkFromU64(2));
}

BOOST_AUTO_TEST_CASE(byte_fee_window_prices_six_heights_on_the_candidate_branch) {
    NetworkMonetaryConstants constants = RegtestMonetaryConstants;
    constants.boot_shift = 2;
    constants.bootstrap_reserve = 20;
    constants.genesis_tail = 100;
    const ScopedV2MonetaryNetwork scoped(constants);
    constexpr uint64_t maturity = 100;
    constexpr uint64_t bytes = 1000;
    constexpr uint32_t work2_bits = 0x207fffff;
    constexpr uint32_t work4_bits = 0x203fffff;
    constexpr uint32_t work8_bits = 0x201fffff;

    CBlockIndex genesis;
    const auto genesis_context = ::node::GetV2FeeContext(
        genesis, GetInitialV2MonetaryState(), maturity);
    const auto genesis_index = ::node::V2NextByteFeeIndex(genesis, maturity);
    BOOST_CHECK_EQUAL(genesis_index.subsidy, 105U);
    BOOST_CHECK(genesis_index.parent_work == WorkFromU64(2));
    BOOST_CHECK_EQUAL(::node::V2WindowByteFee(genesis, genesis_context, bytes,
                                              maturity), 1025U);

    auto link = [](auto &branch, CBlockIndex *previous, auto bits_at) {
        for (auto &block : branch) {
            block.pprev = previous;
            block.nHeight = previous->nHeight + 1;
            block.nBits = bits_at(block.nHeight);
            block.BuildSkip();
            previous = &block;
        }
    };
    std::array<CBlockIndex, 5> prefix;
    link(prefix, &genesis, [=](int) { return work8_bits; });
    std::array<CBlockIndex, 101> left, right;
    link(left, &prefix.back(), [=](int height) {
        if (height == 7) return work4_bits;
        if (height == 11) return work2_bits;
        return work8_bits;
    });
    link(right, &prefix.back(), [=](int height) {
        return height == 8 ? work2_bits : work8_bits;
    });

    // Parents at 105 quote lag heights 5 through 10. The branches share the
    // first lagged header but peak at different interior heights (7 and 8).
    const MonetaryState state{0, 200, WorkFromU64(8), 65'536};
    const CBlockIndex &left_parent = left[left.size() - 2];
    const CBlockIndex &right_parent = right[right.size() - 2];
    const auto left_context = ::node::GetV2FeeContext(left_parent, state, maturity);
    const auto right_context = ::node::GetV2FeeContext(right_parent, state, maturity);
    BOOST_CHECK_EQUAL(left_context.byte_fee_state_height, 5U);
    BOOST_CHECK_EQUAL(right_context.byte_fee_state_height, 5U);
    const auto next = ::node::V2NextByteFeeIndex(left_parent, maturity);
    BOOST_CHECK_EQUAL(next.subsidy, 201U);
    BOOST_CHECK_EQUAL(next.subsidy, left_context.byte_index.subsidy);
    BOOST_CHECK(next.parent_work == left_context.byte_index.parent_work);
    BOOST_CHECK_EQUAL(::node::V2WindowByteFee(left_parent, left_context, bytes,
                                              maturity), 843U);
    BOOST_CHECK_EQUAL(::node::V2WindowByteFee(right_parent, right_context, bytes,
                                              maturity), 1005U);

    // The higher price at height 11 is excluded above. Advancing the first
    // parent one block brings that header in as the last candidate's index.
    const auto advanced = ::node::GetV2FeeContext(left.back(), state, maturity);
    BOOST_CHECK_EQUAL(::node::V2WindowByteFee(left.back(), advanced, bytes,
                                              maturity), 1000U);
    BOOST_CHECK_THROW(::node::V2WindowByteFee(left_parent, left_context, bytes, 4),
                      V2StateCacheError);
}

BOOST_AUTO_TEST_CASE(fee_context_authenticates_the_parent_state_root) {
    const ScopedV2MonetaryNetwork scoped(RegtestMonetaryConstants);
    CBlockIndex genesis;
    genesis.nBits = 0x207fffff;
    const MonetaryState snapshot = GetInitialV2MonetaryState();
    const lotus::v2::Hash utxo_root = SmtRoot(nullptr);
    BOOST_CHECK_THROW(::node::GetV2FeeContext(genesis, utxo_root, snapshot, 100),
                      V2StateCacheError);

    const auto digest = StateRoot(GetActiveV2ChainId(), 0, utxo_root, snapshot);
    std::copy(digest.begin(), digest.end(), genesis.hashStateRoot.begin());
    const auto context = ::node::GetV2FeeContext(genesis, utxo_root, snapshot, 100);
    BOOST_CHECK_EQUAL(context.byte_fee_state_height, 0U);
    BOOST_CHECK_EQUAL(context.ema_block_cost, snapshot.ema_block_cost);

    auto altered = snapshot;
    ++altered.ema_block_cost;
    BOOST_CHECK_THROW(::node::GetV2FeeContext(genesis, utxo_root, altered, 100),
                      V2StateCacheError);
    lotus::v2::Hash altered_utxo = utxo_root;
    altered_utxo[0] ^= 1;
    BOOST_CHECK_THROW(::node::GetV2FeeContext(genesis, altered_utxo, snapshot, 100),
                      V2StateCacheError);
}

BOOST_AUTO_TEST_CASE(fee_spends_project_candidate_branch_coin_records) {
    CBlockIndex genesis;
    genesis.nTime = 10;
    CBlockIndex left;
    left.pprev = &genesis;
    left.nHeight = 1;
    left.nTime = 20;
    CBlockIndex right;
    right.pprev = &genesis;
    right.nHeight = 1;
    right.nTime = 40;
    CBlockIndex left_parent;
    left_parent.pprev = &left;
    left_parent.nHeight = 2;
    left_parent.nTime = 60;
    CBlockIndex right_parent;
    right_parent.pprev = &right;
    right_parent.nHeight = 2;
    right_parent.nTime = 80;

    const CTxOut native = V0LeafOutput(3 * COIN, CScript() << OP_TRUE);
    const CTxOut legacy(4 * COIN, CScript() << OP_TRUE);
    CMutableTransaction raw;
    raw.nVersion = 7;
    for (uint8_t id = 1; id <= 4; ++id) {
        BranchWitness witness;
        witness.script = {0x4e};
        const uint32_t output_index = id == 2 ? 0 : id;
        CTxIn &input = raw.vin.emplace_back(
            COutPoint(TxId(uint256(id)), output_index), CScript(),
            uint32_t{CTxIn::SEQUENCE_FINAL});
        input.nFlags = id == 2 ? 3 : 1;
        input.vWitnesses.emplace_back(std::move(witness));
    }
    raw.vout.push_back(native);
    const CTransaction tx(raw);
    std::vector<::Coin> spent{
        {native, 2, false, 9, 1500},
        {},
        {legacy, 0, true},
        {native, 3, false, 25, 1800},
    };
    const auto coins = ::node::V2ResolvedSpendCoins(tx, spent, left_parent);
    BOOST_REQUIRE_EQUAL(coins.size(), 3U);
    BOOST_CHECK(coins[0].outpoint == (Outpoint{lotus::v2::Hash{1}, 1}));
    BOOST_CHECK_EQUAL(coins[0].creation_height, 2U);
    BOOST_CHECK_EQUAL(coins[0].creation_parent_mtp, 20U);
    BOOST_CHECK_EQUAL(coins[0].fee_per_output, 9U);
    BOOST_CHECK_EQUAL(coins[0].expiration_height, 1500U);
    BOOST_CHECK(!coins[0].coinbase);
    BOOST_CHECK(!coins[0].output.legacy_script.has_value());
    BOOST_CHECK(coins[1].outpoint == (Outpoint{lotus::v2::Hash{3}, 3}));
    BOOST_CHECK_EQUAL(coins[1].creation_height, 0U);
    BOOST_CHECK_EQUAL(coins[1].creation_parent_mtp, 0U);
    BOOST_CHECK_EQUAL(coins[1].expiration_height, UTXO_MAX_LIFESPAN_BLOCKS);
    BOOST_CHECK(coins[1].coinbase);
    BOOST_CHECK(coins[1].output.legacy_script.has_value());
    BOOST_CHECK(coins[2].outpoint == (Outpoint{lotus::v2::Hash{4}, 4}));
    BOOST_CHECK_EQUAL(coins[2].creation_height, 3U);
    BOOST_CHECK_EQUAL(coins[2].creation_parent_mtp, 20U);
    BOOST_CHECK_EQUAL(coins[2].fee_per_output, 25U);
    BOOST_CHECK_EQUAL(coins[2].expiration_height, 1800U);

    const auto alternate = ::node::V2ResolvedSpendCoins(tx, spent, right_parent);
    BOOST_REQUIRE_EQUAL(alternate.size(), coins.size());
    BOOST_CHECK_EQUAL(alternate[0].creation_parent_mtp, 40U);
    BOOST_CHECK_EQUAL(alternate[1].creation_parent_mtp, 0U);
    BOOST_CHECK_EQUAL(alternate[2].creation_parent_mtp, 40U);

    spent[3] = ::Coin(native, MEMPOOL_HEIGHT, false);
    BOOST_CHECK_THROW(::node::V2ResolvedSpendCoins(tx, spent, left_parent),
                      std::invalid_argument);
    spent[3] = ::Coin(native, 4, false);
    BOOST_CHECK_THROW(::node::V2ResolvedSpendCoins(tx, spent, left_parent),
                      std::invalid_argument);
    spent[3].Clear();
    BOOST_CHECK_THROW(::node::V2ResolvedSpendCoins(tx, spent, left_parent),
                      std::invalid_argument);
    spent.pop_back();
    BOOST_CHECK_THROW(::node::V2ResolvedSpendCoins(tx, spent, left_parent),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(p05_block_prices_follow_body_order_with_ctor_spends) {
    const BlockHash parent_hash(uint256(1));
    CBlockIndex parent;
    parent.phashBlock = &parent_hash;
    parent.nTime = 17;

    const CTxOut funded = OpTrueOutput(25 * COIN);
    const CTxOut created = OpTrueOutput(6 * COIN);
    CMutableTransaction cb;
    cb.nVersion = 7;
    cb.vin.emplace_back().nFlags = 2;
    cb.vout = {funded};

    auto spends = [&](const COutPoint &outpoint, const CTxOut &output) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        auto &input = tx.vin.emplace_back();
        input.prevout = outpoint;
        input.nFlags = 1;
        input.vWitnesses.emplace_back().script = {0x4e};
        tx.vout = {output};
        return tx;
    };
    auto creator = spends(COutPoint(TxId(uint256(2)), 0), created);
    creator.vout.push_back(OpTrueOutput(5 * COIN));
    auto burn = created.ToV2Output();
    burn.flags = OUTPUT_FLAG_IS_BURN;
    burn.paths.clear();
    burn.value = COIN / SATOSHI;
    creator.vout.push_back(CTxOut::FromV2Output(std::move(burn)));
    const auto creator_ref = MakeTransactionRef(creator);
    const auto child_ref = MakeTransactionRef(spends(
        COutPoint(creator_ref->GetId(), 0), OpTrueOutput(4 * COIN)));

    CBlock block;
    block.hashPrevBlock = parent_hash;
    block.vtx = {MakeTransactionRef(cb), child_ref, creator_ref};
    const std::array<Amount, 2> ctor_fees{2 * COIN, 13 * COIN};
    const uint64_t creator_fee_share = (ctor_fees[1] / SATOSHI) / 2;
    BOOST_CHECK_EQUAL(::node::V2FeePerSpendableOutput(*creator_ref, ctor_fees[1]),
                      creator_fee_share);
    CBlockUndo undo;
    undo.vtxundo.resize(2);
    undo.vtxundo[0].vprevout.emplace_back(created, 1, false);
    undo.vtxundo[1].vprevout.emplace_back(funded, 0, false, 7, 1500);

    const auto quote = [&](std::span<const Amount> fees) {
        return ::node::PriceV2Block(block, undo, fees, parent,
                                    NodeV2VmProfile(), NodeV2VmCost());
    };
    const auto child_first = quote(ctor_fees);
    BOOST_REQUIRE_EQUAL(child_first.size(), 3U);
    BOOST_CHECK_EQUAL(child_first[0].serialized_bytes, block.vtx[0]->GetTotalSize());
    BOOST_CHECK_EQUAL(child_first[1].serialized_bytes, child_ref->GetTotalSize());
    BOOST_CHECK_EQUAL(child_first[2].serialized_bytes, creator_ref->GetTotalSize());
    BOOST_CHECK_NE(child_first[1].linear_costs.account_linear,
                   child_first[2].linear_costs.account_linear);

    // A normal forward spend can already have the checked fee-derived share.
    // CTOR's earlier spend can hold the placeholder from pre-adding outputs.
    const uint64_t expiry = ComputeUtxoExpirationHeight(1, false, creator_fee_share);
    undo.vtxundo[0].vprevout.front() =
        ::Coin(created, 1, false, creator_fee_share, expiry);
    std::swap(block.vtx[1], block.vtx[2]);
    std::swap(undo.vtxundo[0], undo.vtxundo[1]);
    const std::array<Amount, 2> creator_first_fees{ctor_fees[1], ctor_fees[0]};
    const auto creator_first = quote(creator_first_fees);
    BOOST_REQUIRE_EQUAL(creator_first.size(), child_first.size());
    BOOST_CHECK_EQUAL(creator_first[1].linear_costs.account_linear,
                      child_first[2].linear_costs.account_linear);
    BOOST_CHECK_EQUAL(creator_first[2].linear_costs.enforce_linear,
                      child_first[1].linear_costs.enforce_linear);

    undo.vtxundo[1].vprevout.front().GetTxOut().nValue = COIN;
    BOOST_CHECK_THROW(quote(creator_first_fees), std::invalid_argument);
    undo.vtxundo[1].vprevout.front() = ::Coin(created, 0, false);
    BOOST_CHECK_THROW(quote(creator_first_fees), std::invalid_argument);
    undo.vtxundo[1].vprevout.front() = ::Coin(created, 1, false);
    BOOST_CHECK_THROW(quote(std::span(creator_first_fees).first(1)),
                      std::invalid_argument);
    block.hashPrevBlock.SetNull();
    BOOST_CHECK_THROW(quote(creator_first_fees), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(bootstrap_reserve_is_reconstructed_from_the_profile) {
    NetworkMonetaryConstants constants = MainnetMonetaryConstants;
    constants.linear_shift = RegtestMonetaryConstants.linear_shift;
    constants.quad_shift = RegtestMonetaryConstants.quad_shift;
    constants.cost_stand_ins = true;
    const ScopedV2MonetaryNetwork scoped(constants);

    BOOST_CHECK_EQUAL(GetV2BootstrapReserveAtHeight(0),
                      constants.bootstrap_reserve);
    BOOST_CHECK_EQUAL(GetV2BootstrapReserveAtHeight(262'980),
                      122'397'134'152'063'278ULL);
    BOOST_CHECK_EQUAL(
        GetV2BootstrapReserveAtHeight(std::numeric_limits<int32_t>::max()), 0U);
    {
        const ScopedV2MonetaryNetwork regtest(RegtestMonetaryConstants);
        BOOST_CHECK_EQUAL(GetV2BootstrapReserveAtHeight(262'980), 0U);
    }
    BOOST_CHECK_EQUAL(GetV2BootstrapReserveAtHeight(262'980),
                      122'397'134'152'063'278ULL);
}

// P06: the tail has no floor and no ceiling. It is T = isqrt(floor(T_g^2 *
// W / W_g)) at any work; the values are that formula's, worked by hand.
BOOST_AUTO_TEST_CASE(set_a_tail_follows_work_without_a_clip) {
    const MonetaryProfile profile = SetAIssuanceProfile();
    const MonetaryInteger w_g = Work(MainnetMonetaryConstants.genesis_work);
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, w_g), 378'000'000U);
    // A quarter of the genesis tail at W_g / 16, an eighth at W_g / 64.
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, w_g / 16), 94'500'000U);
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, w_g / 64), 47'250'000U);
    // One hash per block: floor(378e6^2 / 1,800,000,641,450,944) = 79.
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, 1), 8U);
    // 32 times the genesis tail at 1024 W_g, 64 times at 4096 W_g.
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, 1024 * w_g), 12'096'000'000U);
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, 4096 * w_g), 24'192'000'000U);
}

// C24: C_tx = L + ((L * L) >> S_tx_knee). At the approved knee of 18 a
// transaction of L = 2^18 cu pays twice its linear cost, and L = 2^22 pays
// 17 times (the constants audit's example).
BOOST_AUTO_TEST_CASE(set_a_transaction_cost_uses_knee_18) {
    const MonetaryProfile profile = SetAIssuanceProfile();
    BOOST_CHECK_EQUAL(TransactionEffectiveCost(uint64_t{1} << 18, profile),
                      uint64_t{1} << 19);
    BOOST_CHECK_EQUAL(TransactionEffectiveCost(uint64_t{1} << 22, profile),
                      17 * (uint64_t{1} << 22));
    BOOST_CHECK_EQUAL(TransactionEffectiveCost(1000, profile), 1003U);
}

// TODO(constants audit X16): the specification does not yet say what happens
// when the tail no longer fits u64, or when S_n passes MAX_MONEY. This test
// documents the current behaviour, which is not a rule: the tail is exact up
// to 2^64 - 1 and the computation throws beyond it, and a subsidy above
// MAX_MONEY throws. The boundary works are the smallest for which
// isqrt(floor(T_g^2 * W / W_g)) passes each limit.
BOOST_AUTO_TEST_CASE(set_a_tail_beyond_u64_is_unspecified) {
    const MonetaryProfile profile = SetAIssuanceProfile();
    const MonetaryInteger past_money(
        "267922090092371575233256635273719803");
    const MonetaryInteger past_u64(
        "4286753441477945201873023206715476494");
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, past_money - 1),
                      MAX_NATIVE_AMOUNT);
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, past_money),
                      MAX_NATIVE_AMOUNT + 1);
    BOOST_CHECK_EQUAL(AbsoluteTail(profile, past_u64 - 1),
                      std::numeric_limits<uint64_t>::max());
    BOOST_CHECK_THROW(AbsoluteTail(profile, past_u64), std::invalid_argument);

    // A parent whose tail is above MAX_MONEY: S_n cannot be paid today.
    MonetaryState parent{};
    parent.bootstrap_reserve = 0;
    parent.tail_subsidy = AbsoluteTail(profile, past_money);
    MonetaryInteger work = past_money;
    for (auto &byte : parent.prev_work) {
        byte = static_cast<uint8_t>((work & 0xff).convert_to<unsigned>());
        work >>= 8;
    }
    parent.ema_block_cost = uint64_t{1} << 34;
    BOOST_CHECK_THROW(BlockSubsidy(profile, parent), std::invalid_argument);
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
    // The least a spendable coinbase output may hold (C14c).
    coinbase.vout = {OpTrueOutput(546 * SATOSHI)};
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

BOOST_AUTO_TEST_CASE(indexed_block_transition_and_claim_use_the_same_p05_costs) {
    const ScopedV2MonetaryNetwork scoped(RegtestMonetaryConstants);
    const MonetaryProfile profile = ResolveMonetaryProfile(RegtestMonetaryConstants);
    const auto parent = GetInitialV2MonetaryState();
    CMutableTransaction coinbase =
        ::node::CreateCoinbaseShell(7, BlockHash(), /*height=*/1);
    coinbase.vout = {OpTrueOutput(546 * SATOSHI)};
    CBlock block;
    block.nBits = 0x207fffff;
    block.vtx = {MakeTransactionRef(coinbase)};
    const auto &tx = *block.vtx.front();
    const uint64_t size = ::GetSerializeSize(tx);
    std::array<P05PricedTransaction, 1> prices{{{size, {4096, 8192}}}};
    const V2IndexedBlockPricing pricing{SubsidyFeeIndex(profile, parent), prices};
    const auto costs = ComputeP05BlockCosts(prices, profile);
    const auto expected = AdvanceIndexedMonetary(
        profile, parent, WorkForBits(block.nBits), {}, 546, 0, size,
        costs.frame_prefix_bytes, costs.account_cost, costs.enforce_cost,
        costs.enforce_own_cost, pricing.byte_index);
    const auto actual = V2BlockMonetaryTransition(
        block, parent, {}, 0, Amount::zero(), &pricing);
    BOOST_CHECK(actual.state == expected.state);
    BOOST_CHECK(actual.required_underclaim == expected.required_underclaim);
    BOOST_CHECK(actual.state.ema_block_cost !=
                V2BlockMonetaryTransition(block, parent, {}).state.ema_block_cost);
    const auto claim = V2CoinbaseClaimOf(tx, {}, {}, block.nBits, parent, 0, &pricing);
    BOOST_CHECK(claim.limit / SATOSHI == CoinbaseClaimLimit(actual));
    BOOST_CHECK(claim.share_basis == V2CoinbaseShareBasis(actual));

    ++prices.front().serialized_bytes;
    BOOST_CHECK_THROW(V2BlockMonetaryTransition(block, parent, {}, 0, Amount::zero(),
                                                &pricing),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_SUITE_END()
