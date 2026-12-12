// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/block_size_limit.h>

#include <blockindex.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <node/blockstorage.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <random.h>
#include <streams.h>
#include <util/chaintype.h>
#include <validation.h>

#include <test/data/block_size_vectors.json.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <deque>
#include <limits>
#include <vector>

using lotus::v2::BlockSizeLimit;
using lotus::v2::BlockSizeLimitCache;
using lotus::v2::BlockSizeLimitFromMedian;
using lotus::v2::BlockSizeLimitInfo;
using lotus::v2::BlockSizeLimitParams;
using lotus::v2::BlockSizeWindow;
using lotus::v2::BlockSizeWindowMedian;
using lotus::v2::ComputeNextBlockSizeLimit;
using lotus::v2::LowerMedian;

namespace {

constexpr uint64_t U64_MAX{std::numeric_limits<uint64_t>::max()};

// The vectors are the reference model's vectors/block_size_vectors.json in
// the monorepo, written by its gen_block_size_vectors.py;
// src/test/data/block_size_vectors.json is a byte-identical copy.
const UniValue &Vectors() {
    static const UniValue vectors = [] {
        UniValue parsed;
        BOOST_REQUIRE(parsed.read(json_tests::block_size_vectors));
        BOOST_REQUIRE(parsed.isObject());
        return parsed;
    }();
    return vectors;
}

uint64_t U64(const UniValue &value) {
    uint64_t out{0};
    BOOST_REQUIRE(ParseUInt64(value.get_str(), &out));
    return out;
}

/** A chain of block index entries declaring the given sizes. */
struct TestChain {
    std::deque<CBlockIndex> blocks;

    const CBlockIndex *Add(uint64_t size, const CBlockIndex *prev) {
        CBlockIndex &index{blocks.emplace_back()};
        index.pprev = const_cast<CBlockIndex *>(prev);
        index.nHeight = prev ? prev->nHeight + 1 : 0;
        index.nSize = size;
        index.BuildSkip();
        return &index;
    }
    const CBlockIndex *Add(uint64_t size) {
        return Add(size, blocks.empty() ? nullptr : &blocks.back());
    }
};

/** The rule written out the long way, for one block. */
BlockSizeLimitInfo Plain(const CBlockIndex *prev,
                         const BlockSizeLimitParams &params) {
    std::vector<uint64_t> sizes;
    for (const CBlockIndex *index{prev};
         index && sizes.size() < params.window; index = index->pprev) {
        sizes.push_back(index->nSize);
    }
    const uint32_t blocks{uint32_t(sizes.size())};
    // Every slot before the genesis block holds 0.
    sizes.resize(params.window, 0);
    std::sort(sizes.begin(), sizes.end());
    const uint64_t median{sizes[(sizes.size() - 1) / 2]};
    const uint64_t scaled{median > U64_MAX / params.multiplier
                              ? U64_MAX
                              : median * params.multiplier};
    return {std::max(params.floor, scaled), median, blocks};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(block_size_limit_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(launch_parameters) {
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        const BlockSizeLimitParams &rule{params->GetConsensus().blockSizeLimit};
        BOOST_CHECK_EQUAL(rule.floor, 32'000'000U);
        BOOST_CHECK_EQUAL(rule.multiplier, 4U);
        BOOST_CHECK_EQUAL(rule.window, 5040U);
    }
    BOOST_CHECK_EQUAL(BlockSizeLimitParams{}.floor, DEFAULT_MAX_BLOCK_SIZE);
}

BOOST_AUTO_TEST_CASE(shared_median_vectors) {
    const UniValue &rows{Vectors()["median_vectors"]};
    BOOST_REQUIRE(rows.size() > 0);
    for (size_t i = 0; i < rows.size(); ++i) {
        std::vector<uint64_t> sizes;
        for (size_t j = 0; j < rows[i]["sizes"].size(); ++j) {
            sizes.push_back(U64(rows[i]["sizes"][j]));
        }
        BOOST_CHECK_EQUAL(LowerMedian(sizes), U64(rows[i]["median"]));
        // A window with a block in every slot is the plain lower median.
        if (!sizes.empty()) {
            const uint32_t slots{uint32_t(sizes.size())};
            BOOST_CHECK_EQUAL(BlockSizeWindowMedian(sizes, slots),
                              U64(rows[i]["median"]));
            BlockSizeWindow window;
            window.Assign(sizes);
            BOOST_CHECK_EQUAL(window.Median(slots), U64(rows[i]["median"]));
        }
    }
}

BOOST_AUTO_TEST_CASE(shared_limit_vectors) {
    const UniValue &rows{Vectors()["limit_vectors"]};
    BOOST_REQUIRE(rows.size() > 0);
    for (size_t i = 0; i < rows.size(); ++i) {
        BlockSizeLimitParams params;
        params.floor = U64(rows[i]["floor"]);
        params.multiplier = U64(rows[i]["multiplier"]);
        BOOST_CHECK_EQUAL(
            BlockSizeLimitFromMedian(U64(rows[i]["median"]), params),
            U64(rows[i]["limit"]));
    }
}

// Every chain of the shared vectors: the limit and median of every height,
// asked of the cache in height order (the way header sync asks), of a cold
// cache at each height, and of the plain walk.
BOOST_AUTO_TEST_CASE(shared_chain_vectors) {
    const UniValue &chains{Vectors()["chains"]};
    BOOST_REQUIRE(chains.size() >= 9);
    for (size_t c = 0; c < chains.size(); ++c) {
        const UniValue &chain{chains[c]};
        BOOST_TEST_CONTEXT(chain["name"].get_str()) {
            BlockSizeLimitParams params;
            params.floor = U64(chain["floor"]);
            params.multiplier = U64(chain["multiplier"]);
            params.window = uint32_t(chain["window"].getInt<int64_t>());

            TestChain built;
            std::vector<const CBlockIndex *> prev_of{nullptr};
            for (size_t r = 0; r < chain["sizes"].size(); ++r) {
                const UniValue &run{chain["sizes"][r]};
                for (int64_t n = 0; n < run[0].getInt<int64_t>(); ++n) {
                    prev_of.push_back(built.Add(U64(run[1])));
                }
            }
            BOOST_REQUIRE_EQUAL(int64_t(built.blocks.size()),
                                chain["blocks"].getInt<int64_t>());

            BlockSizeLimitCache cache{params};
            size_t height{0};
            for (size_t r = 0; r < chain["limits"].size(); ++r) {
                const UniValue &run{chain["limits"][r]};
                const BlockSizeLimitInfo expected{
                    U64(run[1]), U64(run[2]),
                    uint32_t(std::min<size_t>(height, params.window))};
                for (int64_t n = 0; n < run[0].getInt<int64_t>();
                     ++n, ++height) {
                    BlockSizeLimitInfo want{expected};
                    want.window_blocks =
                        uint32_t(std::min<size_t>(height, params.window));
                    BOOST_REQUIRE_LT(height, prev_of.size());
                    const CBlockIndex *prev{prev_of[height]};
                    BOOST_REQUIRE(cache.Next(prev) == want);
                    // A fresh evaluation at the first and last height of
                    // each run, and now and then inside it.
                    if (n == 0 || n + 1 == run[0].getInt<int64_t>() ||
                        height % 503 == 0) {
                        BOOST_REQUIRE(ComputeNextBlockSizeLimit(prev, params) ==
                                      want);
                        BOOST_REQUIRE(BlockSizeLimitCache{params}.Next(prev) ==
                                      want);
                        BOOST_REQUIRE(Plain(prev, params) == want);
                    }
                }
            }
            BOOST_CHECK_EQUAL(height, built.blocks.size() + 1);
        }
    }
}

// Slots before the genesis block count as 0, with windows of odd and even
// length.
BOOST_AUTO_TEST_CASE(genesis_and_short_chains) {
    BlockSizeLimitParams odd;
    odd.floor = 10;
    odd.window = 5;
    // The genesis block: every slot is before it.
    BOOST_CHECK(ComputeNextBlockSizeLimit(nullptr, odd) ==
                (BlockSizeLimitInfo{10, 0, 0}));
    TestChain chain;
    // 0 0 0 0 | 100: the third of five is 0.
    const CBlockIndex *genesis{chain.Add(100)};
    BOOST_CHECK(ComputeNextBlockSizeLimit(genesis, odd) ==
                (BlockSizeLimitInfo{10, 0, 1}));
    const CBlockIndex *one{chain.Add(100)};
    BOOST_CHECK(ComputeNextBlockSizeLimit(one, odd) ==
                (BlockSizeLimitInfo{10, 0, 2}));
    // 0 0 | 100 100 100: the third of five is 100.
    const CBlockIndex *two{chain.Add(100)};
    BOOST_CHECK(ComputeNextBlockSizeLimit(two, odd) ==
                (BlockSizeLimitInfo{400, 100, 3}));

    BlockSizeLimitParams even{odd};
    even.window = 6;
    // 0 0 0 | 100 100 100: the lower of the two middle ones is 0.
    BOOST_CHECK(ComputeNextBlockSizeLimit(two, even) ==
                (BlockSizeLimitInfo{10, 0, 3}));
    const CBlockIndex *three{chain.Add(100)};
    BOOST_CHECK(ComputeNextBlockSizeLimit(three, even) ==
                (BlockSizeLimitInfo{400, 100, 4}));

    BOOST_CHECK_EQUAL(BlockSizeWindowMedian({}, 5040), 0U);
    BOOST_CHECK_EQUAL(BlockSizeWindowMedian({7, 9, 8}, 3), 8U);
    BOOST_CHECK_EQUAL(BlockSizeWindowMedian({7, 9, 8}, 4), 7U);
    BOOST_CHECK_EQUAL(BlockSizeWindowMedian({7, 9, 8}, 5), 7U);
    BOOST_CHECK_EQUAL(BlockSizeWindowMedian({7, 9, 8}, 6), 0U);
}

// A sole miner at the start of the chain cannot raise the limit: at the
// launch parameters it is the floor through height 2,520 however large the
// blocks are, because more than half of the 5,040 slots are still before
// the genesis block. Height 2,521 is the first whose limit depends on a
// block: on the smallest of the 2,521 there are.
BOOST_AUTO_TEST_CASE(sole_miner_at_chain_start) {
    const BlockSizeLimitParams params;
    TestChain chain;
    BlockSizeLimitCache cache{params};
    BOOST_CHECK(cache.Next(nullptr) ==
                (BlockSizeLimitInfo{32'000'000, 0, 0}));
    const CBlockIndex *tip{nullptr};
    // Sizes no valid chain could declare, to show the bound does not
    // depend on them; the genesis block declares 9,000,000.
    for (uint32_t height = 0; height <= 2519; ++height) {
        tip = chain.Add(height == 0 ? 9'000'000 : U64_MAX);
        // The limit of the block at height + 1.
        const BlockSizeLimitInfo want{32'000'000, 0, height + 1};
        BOOST_REQUIRE(cache.Next(tip) == want);
        if (height % 420 == 0 || height == 2519) {
            BOOST_REQUIRE(ComputeNextBlockSizeLimit(tip, params) == want);
            BOOST_REQUIRE(Plain(tip, params) == want);
        }
    }
    BOOST_CHECK_EQUAL(tip->nHeight, 2519);
    // Height 2,521: the smallest of blocks 0 to 2,520.
    tip = chain.Add(U64_MAX);
    const BlockSizeLimitInfo first{36'000'000, 9'000'000, 2521};
    BOOST_CHECK(cache.Next(tip) == first);
    BOOST_CHECK(ComputeNextBlockSizeLimit(tip, params) == first);
    // Height 2,522: the second smallest.
    tip = chain.Add(U64_MAX);
    BOOST_CHECK(cache.Next(tip) == (BlockSizeLimitInfo{U64_MAX, U64_MAX, 2522}));
}

BOOST_AUTO_TEST_CASE(floor_and_overflow) {
    const BlockSizeLimitParams params;
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(0, params), 32'000'000U);
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(8'000'000, params),
                      32'000'000U);
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(8'000'001, params),
                      32'000'004U);
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(U64_MAX / 4, params),
                      U64_MAX - 3);
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(U64_MAX / 4 + 1, params),
                      U64_MAX);
    BOOST_CHECK_EQUAL(BlockSizeLimitFromMedian(U64_MAX, params), U64_MAX);
    // Three slots: the median of the largest size twice and 0 is the
    // largest size, and four times it saturates.
    BlockSizeLimitParams three{params};
    three.window = 3;
    BOOST_CHECK_EQUAL(BlockSizeLimit({U64_MAX, U64_MAX, 0}, three), U64_MAX);
    // 5,040 slots of which three are blocks: the median is 0.
    BOOST_CHECK_EQUAL(BlockSizeLimit({U64_MAX, U64_MAX, 0}, params),
                      32'000'000U);
}

// The block's own bound on its transaction count: 12,000,000 transactions
// (100,000 a second) are within it, one more than the bound is refused when
// the count is read, before anything is allocated.
BOOST_AUTO_TEST_CASE(block_transaction_count_bound) {
    static_assert(MAX_BLOCK_TRANSACTIONS == 33'554'432);
    static_assert(MAX_BLOCK_TRANSACTIONS >= 12'000'000);
    // The count is a u32 after the header.
    const auto decode{[](uint32_t count) {
        DataStream stream{};
        stream << CBlockHeader{};
        ser_writedata32(stream, count);
        CBlock block;
        try {
            stream >> block;
        } catch (const std::ios_base::failure &e) {
            return std::string{e.what()};
        }
        return std::string{};
    }};
    BOOST_CHECK(decode(MAX_BLOCK_TRANSACTIONS + 1)
                    .find("more than MAX_BLOCK_TRANSACTIONS") !=
                std::string::npos);
    BOOST_CHECK(decode(std::numeric_limits<uint32_t>::max())
                    .find("more than MAX_BLOCK_TRANSACTIONS") !=
                std::string::npos);
    // Within the bound the count is taken and the stream then runs out.
    for (const uint32_t count :
         {uint32_t{12'000'000}, uint32_t{MAX_BLOCK_TRANSACTIONS}}) {
        const std::string error{decode(count)};
        BOOST_CHECK(!error.empty());
        BOOST_CHECK(error.find("MAX_BLOCK_TRANSACTIONS") == std::string::npos);
    }
    BOOST_CHECK(decode(0).empty());
}

// Random chains with forks: whatever order the cache is asked in, and
// whichever branch it last served, it answers as a fresh walk does. This is
// what a reorganisation and a restart need.
BOOST_AUTO_TEST_CASE(any_order_equals_fresh_evaluation) {
    FastRandomContext rng{uint256{7}};
    for (const uint32_t window : {1U, 2U, 5U, 6U, 40U}) {
        BlockSizeLimitParams params;
        params.floor = 1000;
        params.window = window;
        TestChain chain;
        std::vector<const CBlockIndex *> all{chain.Add(rng.randrange(5000))};
        BlockSizeLimitCache cache{params};
        for (int i = 0; i < 3000; ++i) {
            // Mostly extend the newest block, sometimes fork from an old one.
            const CBlockIndex *prev{
                rng.randrange(10) == 0 ? all[rng.randrange(all.size())]
                                       : all.back()};
            const CBlockIndex *added{
                chain.Add(rng.randrange(4) == 0 ? rng.randrange(100'000)
                                                : rng.randrange(3000),
                          prev)};
            all.push_back(added);
            const CBlockIndex *ask{rng.randrange(4) == 0
                                       ? all[rng.randrange(all.size())]
                                       : added};
            BOOST_REQUIRE(cache.Next(ask) == Plain(ask, params));
            BOOST_REQUIRE(ComputeNextBlockSizeLimit(ask, params) ==
                          Plain(ask, params));
        }
    }
}

// Two branches from one block, one of large blocks and one of small: each
// block's limit depends on its own branch only, whichever was asked first.
BOOST_AUTO_TEST_CASE(reorg_across_a_limit_change) {
    BlockSizeLimitParams params;
    params.floor = 1000;
    params.window = 5;
    TestChain chain;
    const CBlockIndex *fork{nullptr};
    for (int i = 0; i < 5; ++i) {
        fork = chain.Add(100, fork);
    }
    // Every slot of both branches' windows holds a block.
    const CBlockIndex *large{fork};
    const CBlockIndex *small{fork};
    for (int i = 0; i < 3; ++i) {
        large = chain.Add(1000, large);
        small = chain.Add(100, small);
    }
    BlockSizeLimitCache cache{params};
    BOOST_CHECK_EQUAL(cache.Next(fork).limit, 1000U);
    BOOST_CHECK_EQUAL(cache.Next(large).limit, 4000U);
    BOOST_CHECK_EQUAL(cache.Next(small).limit, 1000U);
    BOOST_CHECK_EQUAL(cache.Next(large).limit, 4000U);
    BOOST_CHECK_EQUAL(cache.Next(large->pprev).limit, 1000U);
    BOOST_CHECK_EQUAL(BlockSizeLimitCache{params}.Next(small).limit, 1000U);
}

BOOST_AUTO_TEST_SUITE_END()

// The header check, the block template and the block manager give one
// number for one tip.
BOOST_FIXTURE_TEST_SUITE(block_size_limit_chain_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(header_template_and_manager_agree) {
    ChainstateManager &chainman{*Assert(m_node.chainman)};
    const CBlockIndex *tip{
        WITH_LOCK(cs_main, return chainman.ActiveChain().Tip())};
    const BlockSizeLimitInfo info{chainman.m_blockman.NextBlockSizeLimit(tip)};
    const BlockSizeLimitParams &params{
        chainman.GetConsensus().blockSizeLimit};
    BOOST_CHECK(info == ComputeNextBlockSizeLimit(tip, params));
    BOOST_CHECK_EQUAL(info.window_blocks, 101U);
    BOOST_CHECK_EQUAL(info.limit, params.floor);

    // A header one byte over the limit is refused as a header, one at the
    // limit is not refused for its size.
    CBlock block{CreateBlock({}, CScript() << OP_TRUE,
                             chainman.ActiveChainstate())};
    for (const bool over : {false, true}) {
        CBlockHeader header{block.GetBlockHeader()};
        header.SetSize(info.limit + (over ? 1 : 0));
        while (!CheckProofOfWork(header.GetHash(), header.nBits,
                                 chainman.GetConsensus())) {
            ++header.nNonce;
        }
        BlockValidationState state;
        const bool accepted{chainman.ProcessNewBlockHeaders({header},
                                                            /*min_pow_checked=*/true,
                                                            state)};
        BOOST_CHECK_EQUAL(accepted, !over);
        if (over) {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-size");
            BOOST_CHECK(state.GetResult() ==
                        BlockValidationResult::BLOCK_INVALID_HEADER);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
