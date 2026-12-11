// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <util/chaintype.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <vector>

/**
 * The Lotus V2 difficulty rule of P04 (docs/lotus-v2/decisions/
 * header-and-mining.md, "ASERT arithmetic candidate"): every non-genesis
 * block's target is ASERT anchored at the fixed genesis target T0 and time
 * t0, with drift = parent.time - t0 - 120 * parent.height. Block one and every
 * on-schedule block keep T0. The expected bits were worked from the integer
 * formula directly, for the genesis bits 0x1a280830.
 */
BOOST_FIXTURE_TEST_SUITE(v2_asert_anchor_tests, BasicTestingSetup)

namespace {
constexpr int64_t TAU{120};
constexpr int64_t HALF_LIFE{172800};

struct Chain {
    std::unique_ptr<const CChainParams> params;
    BlockHash genesis_hash;
    //! A contiguous chain: blocks[h] is at height h, on schedule.
    std::vector<CBlockIndex> blocks;

    Chain(ChainType type, int max_height)
        : params{CreateChainParams(ArgsManager{}, type)},
          blocks(max_height + 1) {
        genesis_hash = params->GenesisBlock().GetHash();
        blocks[0] = CBlockIndex{params->GenesisBlock()};
        blocks[0].phashBlock = &genesis_hash;
        blocks[0].nHeight = 0;
        blocks[0].BuildSkip();
        for (int h = 1; h <= max_height; ++h) {
            CBlockIndex &b = blocks[h];
            b.pprev = &blocks[h - 1];
            b.nHeight = h;
            b.nTime = T0Time() + TAU * h;
            // Each block carries whatever bits the rule gives it on schedule.
            CBlockHeader header;
            header.SetBlockTime(b.nTime);
            b.nBits = h <= 2 ? GetNextWorkRequired(b.pprev, &header, *params)
                             : blocks[h - 1].nBits;
            b.BuildSkip();
        }
    }

    int64_t T0Time() const { return params->GenesisBlock().GetBlockTime(); }

    /** The required bits of the child of the block at this height, with the
     * parent's time set to `time`. */
    uint32_t Required(int height, int64_t time, int64_t child_time) {
        CBlockIndex &prev = blocks.at(height);
        const int64_t saved{prev.nTime};
        prev.nTime = time;
        CBlockHeader child;
        child.SetBlockTime(child_time);
        const uint32_t bits{GetNextWorkRequired(&prev, &child, *params)};
        prev.nTime = saved;
        return bits;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(v2_block_one_and_on_schedule_blocks_keep_t0) {
    for (const ChainType type : {ChainType::MAIN, ChainType::TESTNET}) {
        Chain c{type, 300'000};
        const uint32_t genesis_bits{c.params->GenesisBlock().nBits};
        const int64_t t0{c.T0Time()};
        // Block one: its parent is genesis, whose drift is zero.
        BOOST_CHECK_EQUAL(c.Required(0, t0, t0 + TAU), genesis_bits);
        // Block two, after an on-schedule block one.
        BOOST_CHECK_EQUAL(c.Required(1, t0 + TAU, t0 + 2 * TAU), genesis_bits);
        // Far along, on schedule.
        BOOST_CHECK_EQUAL(c.Required(1000, t0 + 1000 * TAU, t0 + 1001 * TAU),
                          genesis_bits);
    }
}

BOOST_AUTO_TEST_CASE(v2_asert_drift_from_the_genesis_anchor) {
    {
        Chain c{ChainType::MAIN, 300'000};
        BOOST_REQUIRE_EQUAL(c.params->GenesisBlock().nBits, 0x1a280830U);
        const int64_t t0{c.T0Time()};
        // One half-life behind schedule doubles T0, one ahead halves it.
        BOOST_CHECK_EQUAL(
            c.Required(10, t0 + 10 * TAU + HALF_LIFE, t0 + 10 * TAU + HALF_LIFE),
            0x1a501060U);
        BOOST_CHECK_EQUAL(
            c.Required(2000, t0 + 2000 * TAU - HALF_LIFE,
                       t0 + 2000 * TAU - HALF_LIFE + 1),
            0x1a140418U);
        // Fractional exponents, positive and negative.
        BOOST_CHECK_EQUAL(c.Required(10, t0 + 10 * TAU + HALF_LIFE / 2,
                                     t0 + 10 * TAU + HALF_LIFE / 2 + 1),
                          0x1a389be3U);
        BOOST_CHECK_EQUAL(c.Required(10, t0 + 10 * TAU - HALF_LIFE / 2,
                                     t0 + 10 * TAU - HALF_LIFE / 2 + 1),
                          0x1a1c4df1U);
        BOOST_CHECK_EQUAL(
            c.Required(10, t0 + 10 * TAU - 50000, t0 + 10 * TAU - 50000 + 1),
            0x1a20c23bU);
        // A drift under 65536ths of a half-life truncates to zero.
        BOOST_CHECK_EQUAL(c.Required(1, t0 + TAU - 1, t0 + 2 * TAU),
                          0x1a280830U);
        // A huge drift saturates at POW_LIMIT.
        const uint32_t limit_bits{
            UintToArith256(c.params->GetConsensus().powLimit).GetCompact()};
        BOOST_CHECK_EQUAL(c.Required(10, t0 + 10 * TAU + 100 * HALF_LIFE,
                                     t0 + 10 * TAU + 100 * HALF_LIFE + 1),
                          limit_bits);
        // Far ahead of schedule the target bottoms out at 1.
        BOOST_CHECK_EQUAL(c.Required(300'000, t0, t0 + 1), 0x01010000U);
    }
    {
        // Testnet: the same rule from its own genesis target, 0x1d00ffff.
        Chain c{ChainType::TESTNET, 3000};
        BOOST_REQUIRE_EQUAL(c.params->GenesisBlock().nBits, 0x1d00ffffU);
        const int64_t t0{c.T0Time()};
        BOOST_CHECK_EQUAL(
            c.Required(10, t0 + 10 * TAU + HALF_LIFE, t0 + 10 * TAU + HALF_LIFE),
            0x1d01fffeU);
        BOOST_CHECK_EQUAL(
            c.Required(2000, t0 + 2000 * TAU - HALF_LIFE,
                       t0 + 2000 * TAU - HALF_LIFE + 1),
            0x1c7fff80U);
    }
}

// Mainnet has no exception to the rule: a block mined long after its parent
// gets the ASERT target like any other. Testnet keeps one: such a block may
// be mined at the minimum difficulty.
BOOST_AUTO_TEST_CASE(v2_only_testnet_has_a_minimum_difficulty_exception) {
    {
        Chain c{ChainType::MAIN, 10};
        const int64_t t0{c.T0Time()};
        BOOST_CHECK(!c.params->GetConsensus().fPowAllowMinDifficultyBlocks);
        BOOST_CHECK(!c.params->GetConsensus().fPowNoRetargeting);
        BOOST_CHECK_EQUAL(c.Required(0, t0, t0 + 3600), 0x1a280830U);
        BOOST_CHECK_EQUAL(c.Required(5, t0 + 5 * TAU, t0 + 5 * TAU + 3 * TAU),
                          0x1a280830U);
    }
    {
        Chain c{ChainType::TESTNET, 10};
        const int64_t t0{c.T0Time()};
        const uint32_t limit_bits{
            UintToArith256(c.params->GetConsensus().powLimit).GetCompact()};
        BOOST_CHECK(c.params->GetConsensus().fPowAllowMinDifficultyBlocks);
        BOOST_CHECK_EQUAL(c.Required(5, t0 + 5 * TAU, t0 + 5 * TAU + 2 * TAU),
                          0x1d00ffffU);
        BOOST_CHECK_EQUAL(
            c.Required(5, t0 + 5 * TAU, t0 + 5 * TAU + 2 * TAU + 1),
            limit_bits);
    }
}

BOOST_AUTO_TEST_SUITE_END()
