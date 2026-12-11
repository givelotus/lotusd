// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/block_size_limit.h>

#include <blockindex.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <lotus_v2/fee_hysteresis.h>
#include <node/blockfitter.h>
#include <policy/policy.h>
#include <pow/pow.h>
#include <protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <serialize.h>
#include <util/fs.h>
#include <validation.h>

#include <test/data/block_size_limit.json.h>
#include <test/jsonutil.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

using lotus::v2::AdvanceBlockSizeLimit;
using lotus::v2::BlockSizeLimitParams;
using lotus::v2::BlockSizeLimitState;
using lotus::v2::BlockSizeSample;
using lotus::v2::CacheNextBlockSizeLimit;
using lotus::v2::ComputeBlockSizeLimits;
using lotus::v2::GetNextBlockSizeLimit;

namespace {

constexpr uint64_t U64_MAX = std::numeric_limits<uint64_t>::max();

/**
 * A small rule whose arithmetic can be followed by hand. Over four blocks:
 * all four at a quarter of the limit grow it by a quarter, three at half
 * grow it by a tenth, and fewer than three at a quarter shrink it by a
 * quarter.
 */
BlockSizeLimitParams Tiny() {
    BlockSizeLimitParams p;
    p.window = 4;
    p.fast_count = 4;
    p.fast_num = 1;
    p.fast_den = 4;
    p.fast_rate = 4;
    p.slow_count = 3;
    p.slow_num = 1;
    p.slow_den = 2;
    p.slow_rate = 10;
    p.decay_count = 3;
    p.decay_num = 1;
    p.decay_den = 4;
    p.decay_rate = 4;
    p.floor = 1000;
    p.ceiling = 3000;
    return p;
}

/** A chain of block index entries carrying only what the rule reads. */
class IndexChain {
    std::vector<std::unique_ptr<CBlockIndex>> m_blocks;
    std::vector<std::unique_ptr<BlockHash>> m_hashes;
    uint64_t m_next_id{1};

public:
    /** Append a block on `parent` (nullptr starts at genesis). */
    CBlockIndex *Add(CBlockIndex *parent, uint64_t size,
                     const BlockSizeLimitParams *cache_with = nullptr) {
        uint256 id;
        WriteLE64(id.begin(), m_next_id++);
        m_hashes.push_back(std::make_unique<BlockHash>(id));
        m_blocks.push_back(std::make_unique<CBlockIndex>());
        CBlockIndex *index = m_blocks.back().get();
        index->phashBlock = m_hashes.back().get();
        index->pprev = parent;
        index->nHeight = parent ? parent->nHeight + 1 : 0;
        index->nSize = size;
        index->BuildSkip();
        if (cache_with) {
            CacheNextBlockSizeLimit(*index, *cache_with);
        }
        return index;
    }

    CBlockIndex *Extend(CBlockIndex *parent, const std::vector<uint64_t> &sizes,
                        const BlockSizeLimitParams *cache_with = nullptr) {
        for (const uint64_t size : sizes) {
            parent = Add(parent, size, cache_with);
        }
        return parent;
    }
};

std::vector<uint64_t> SizesTo(const CBlockIndex *tip) {
    std::vector<uint64_t> sizes(tip ? tip->nHeight + 1 : 0);
    for (; tip; tip = tip->pprev) {
        sizes[tip->nHeight] = tip->nSize;
    }
    return sizes;
}

/** `count` blocks of `large` in every `period`, the rest of `small`. */
std::vector<uint64_t> Mixed(size_t blocks, size_t period, size_t count,
                            uint64_t large, uint64_t small, size_t offset) {
    std::vector<uint64_t> sizes;
    for (size_t h = 0; h < blocks; ++h) {
        sizes.push_back((h + offset) % period < count ? large : small);
    }
    return sizes;
}

/**
 * The rule driven one block at a time, for sizes that depend on the limit
 * in force. Keeps its own record of what has left the window, so it also
 * checks ComputeBlockSizeLimits from outside.
 */
class Stepper {
    const BlockSizeLimitParams m_params;
    BlockSizeLimitState m_state;
    std::vector<BlockSizeSample> m_blocks;

public:
    explicit Stepper(const BlockSizeLimitParams &params)
        : m_params(params),
          m_state(lotus::v2::InitialBlockSizeLimitState(params)) {}
    /** The limit the next block is subject to. */
    uint64_t Limit() const { return m_state.limit; }
    void Push(uint64_t size) {
        const size_t height = m_blocks.size();
        m_blocks.push_back({size, m_state.limit});
        m_state = AdvanceBlockSizeLimit(
            m_state, size,
            height >= m_params.window ? &m_blocks[height - m_params.window]
                                      : nullptr,
            m_params);
    }
    std::vector<uint64_t> Sizes() const {
        std::vector<uint64_t> sizes;
        for (const BlockSizeSample &block : m_blocks) {
            sizes.push_back(block.size);
        }
        return sizes;
    }
};

/** Parameters as the simulation's vectors name them. A vector that names no
 * ceiling has none: the simulated rule is unbounded above. */
BlockSizeLimitParams ParamsFromJson(const UniValue &obj) {
    BlockSizeLimitParams p;
    p.ceiling = U64_MAX;
    const std::map<std::string, uint32_t *> narrow{
        {"N", &p.window},          {"KG", &p.fast_count},
        {"F_NUM", &p.fast_num},    {"F_DEN", &p.fast_den},
        {"KG2", &p.slow_count},    {"F2_NUM", &p.slow_num},
        {"F2_DEN", &p.slow_den},   {"KD", &p.decay_count},
        {"D_NUM", &p.decay_num},   {"D_DEN", &p.decay_den},
        {"ACTIVATION_HEIGHT", &p.activation_height},
    };
    const std::map<std::string, uint64_t *> wide{
        {"RG", &p.fast_rate}, {"RG2", &p.slow_rate}, {"RD", &p.decay_rate},
        {"FLOOR", &p.floor},  {"CEILING", &p.ceiling},
    };
    for (const std::string &key : obj.getKeys()) {
        if (const auto it = narrow.find(key); it != narrow.end()) {
            *it->second = obj[key].getInt<uint32_t>();
        } else if (const auto wit = wide.find(key); wit != wide.end()) {
            *wit->second = obj[key].getInt<uint64_t>();
        } else {
            // A name this rule does not have means the vectors describe a
            // different rule; say so instead of testing with defaults.
            BOOST_REQUIRE_MESSAGE(false, "unknown parameter " << key);
        }
    }
    return p;
}

uint64_t CeilDiv(uint64_t value, uint64_t by) {
    return value / by + (value % by != 0);
}

/** The size patterns the simulation's long cases are written in: the size
 * of block i as a function of i and the limit L it is subject to. */
const std::map<std::string, std::function<uint64_t(uint64_t, uint64_t)>>
    SIZE_EXPRESSIONS{
        {"L", [](uint64_t, uint64_t L) { return L; }},
        {"L if i < 30000 else 0",
         [](uint64_t i, uint64_t L) { return i < 30000 ? L : 0; }},
        {"-(-L//16)", [](uint64_t, uint64_t L) { return CeilDiv(L, 16); }},
        {"-(-L//16) - 1",
         [](uint64_t, uint64_t L) { return CeilDiv(L, 16) - 1; }},
        {"0 if i % 4 == 3 else L",
         [](uint64_t i, uint64_t L) { return i % 4 == 3 ? 0 : L; }},
        {"L if i % 25 < 19 else 0",
         [](uint64_t i, uint64_t L) { return i % 25 < 19 ? L : 0; }},
        {"L if i % 5 < 3 else 0",
         [](uint64_t i, uint64_t L) { return i % 5 < 3 ? L : 0; }},
        {"L if i % 2 == 0 else 0",
         [](uint64_t i, uint64_t L) { return i % 2 == 0 ? L : 0; }},
        {"L if i < 20000 else -(-L//12)",
         [](uint64_t i, uint64_t L) { return i < 20000 ? L : CeilDiv(L, 12); }},
        {"L if i < 20000 else -(-L//16) - 1",
         [](uint64_t i, uint64_t L) {
             return i < 20000 ? L : CeilDiv(L, 16) - 1;
         }},
    };

/**
 * Check vectors in the simulation's format: an object with "cases", an
 * array of cases, or one case. A case has "params" and either
 *   "sizes" and "limits", limits[i] being the limit after block i, that is
 *   the maximum size of block i + 1; or
 *   "n_blocks" and "size_expr", with "checkpoints" {block: limit after it},
 *   "final_limit" and "total_bytes".
 * Block 0 is the first block of the chain.
 */
size_t CheckVectors(const UniValue &doc) {
    std::vector<UniValue> cases;
    if (doc.isObject() && doc.exists("cases")) {
        cases = doc["cases"].getValues();
    } else if (doc.isArray()) {
        cases = doc.getValues();
    } else {
        cases.push_back(doc);
    }
    for (const UniValue &test : cases) {
        const std::string name =
            test.exists("name") ? test["name"].get_str() : "(unnamed)";
        const BlockSizeLimitParams params = ParamsFromJson(test["params"]);
        BOOST_REQUIRE_MESSAGE(params.IsValid(), name);
        std::vector<uint64_t> sizes;
        if (test.exists("sizes")) {
            for (const UniValue &size : test["sizes"].getValues()) {
                sizes.push_back(size.getInt<uint64_t>());
            }
        } else {
            const std::string expr = test["size_expr"].get_str();
            const auto pattern = SIZE_EXPRESSIONS.find(expr);
            BOOST_REQUIRE_MESSAGE(pattern != SIZE_EXPRESSIONS.end(),
                                  name << ": no implementation of size_expr "
                                       << expr);
            Stepper stepper(params);
            const uint64_t blocks = test["n_blocks"].getInt<uint64_t>();
            for (uint64_t i = 0; i < blocks; ++i) {
                stepper.Push(pattern->second(i, stepper.Limit()));
            }
            sizes = stepper.Sizes();
        }
        // after[i + 1] is the limit after block i.
        const std::vector<uint64_t> after =
            ComputeBlockSizeLimits(sizes, params);
        auto check = [&](size_t block, uint64_t expected) {
            BOOST_REQUIRE_MESSAGE(block < sizes.size(),
                                  name << ": no block " << block);
            BOOST_REQUIRE_MESSAGE(after[block + 1] == expected,
                                  name << ": limit after block " << block
                                       << " is " << after[block + 1]
                                       << ", vectors say " << expected);
        };
        if (test.exists("limits")) {
            const std::vector<UniValue> &limits = test["limits"].getValues();
            BOOST_REQUIRE_MESSAGE(limits.size() == sizes.size(), name);
            for (size_t i = 0; i < limits.size(); ++i) {
                check(i, limits[i].getInt<uint64_t>());
            }
        }
        if (test.exists("checkpoints")) {
            const UniValue &checkpoints = test["checkpoints"];
            BOOST_REQUIRE_MESSAGE(!checkpoints.getKeys().empty(), name);
            for (const std::string &block : checkpoints.getKeys()) {
                check(std::stoull(block), checkpoints[block].getInt<uint64_t>());
            }
        }
        if (test.exists("final_limit")) {
            check(sizes.size() - 1, test["final_limit"].getInt<uint64_t>());
        }
        if (test.exists("total_bytes")) {
            uint64_t total = 0;
            for (const uint64_t size : sizes) {
                total += size;
            }
            BOOST_REQUIRE_MESSAGE(
                total == test["total_bytes"].getInt<uint64_t>(), name);
        }
        BOOST_REQUIRE_MESSAGE(test.exists("limits") ||
                                  test.exists("checkpoints"),
                              name << ": nothing to compare");
    }
    return cases.size();
}

} // namespace

BOOST_AUTO_TEST_SUITE(block_size_limit_tests)

BOOST_AUTO_TEST_CASE(default_parameters) {
    const BlockSizeLimitParams p;
    BOOST_CHECK(p.IsValid());
    BOOST_CHECK_EQUAL(p.window, 10'080U);
    BOOST_CHECK_EQUAL(p.fast_count, 7'561U);
    BOOST_CHECK_EQUAL(p.slow_count, 5'041U);
    BOOST_CHECK_EQUAL(p.decay_count, 5'041U);
    BOOST_CHECK_EQUAL(p.fast_rate, 94'785U);
    BOOST_CHECK_EQUAL(p.slow_rate, 379'140U);
    BOOST_CHECK_EQUAL(p.decay_rate, 94'785U);
    BOOST_CHECK_EQUAL(p.floor, 32'000'000U);
    // The most transactions a block can be read with, at the least size of
    // a transaction.
    BOOST_CHECK_EQUAL(p.ceiling, 3'355'443'200U);
    BOOST_CHECK_EQUAL(p.ceiling, MAX_SIZE * MIN_TX_SIZE);
    BOOST_CHECK_EQUAL(p.ceiling, BlockSizeLimitParams::MAX_CEILING);
    BOOST_CHECK_EQUAL(p.activation_height, 0U);
    // The counts are one more than three quarters and one more than half.
    BOOST_CHECK_EQUAL(p.fast_count, p.window * 3 / 4 + 1);
    BOOST_CHECK_EQUAL(p.slow_count, p.window / 2 + 1);
    // The floor is the size the node accepted before the rule existed.
    BOOST_CHECK_EQUAL(p.floor, DEFAULT_MAX_BLOCK_SIZE);
    BOOST_CHECK_EQUAL(GetNextBlockSizeLimit(nullptr, p), p.floor);
    BOOST_CHECK_EQUAL(ComputeBlockSizeLimits({}, p).size(), 1U);
    BOOST_CHECK_EQUAL(ComputeBlockSizeLimits({}, p)[0], p.floor);

    for (const auto &breaker :
         std::vector<std::function<void(BlockSizeLimitParams &)>>{
             [](auto &b) { b.window = 0; },
             [](auto &b) { b.fast_count = 0; },
             [](auto &b) { b.slow_count = 0; },
             [](auto &b) { b.fast_den = 0; },
             [](auto &b) { b.slow_num = 0; },
             [](auto &b) { b.decay_den = 0; },
             [](auto &b) { b.fast_rate = 0; },
             [](auto &b) { b.slow_rate = 0; },
             [](auto &b) { b.decay_rate = 0; },
             [](auto &b) { b.floor = 0; },
             [](auto &b) { b.floor = b.ceiling + 1; },
         }) {
        BlockSizeLimitParams bad;
        breaker(bad);
        BOOST_CHECK(!bad.IsValid());
    }
}

BOOST_AUTO_TEST_CASE(tally_thresholds_are_exact) {
    const BlockSizeLimitParams p;
    const BlockSizeLimitState start{.limit = 32'000'000};
    // A sixteenth of the limit counts for fast growth and against decay; an
    // eighth counts for slow growth as well. One byte less does not.
    auto after = [&](uint64_t size) {
        return AdvanceBlockSizeLimit(start, size, nullptr, p);
    };
    BOOST_CHECK(after(1'999'999) == (BlockSizeLimitState{32'000'000, 0, 0, 0}));
    BOOST_CHECK(after(2'000'000) == (BlockSizeLimitState{32'000'000, 1, 0, 1}));
    BOOST_CHECK(after(3'999'999) == (BlockSizeLimitState{32'000'000, 1, 0, 1}));
    BOOST_CHECK(after(4'000'000) == (BlockSizeLimitState{32'000'000, 1, 1, 1}));
    // The fractions round up: with a limit of 32,000,001 the sizes that
    // count are (limit + 15) >> 4 and (limit + 7) >> 3.
    const BlockSizeLimitState odd{.limit = 32'000'001};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(odd, 2'000'000, nullptr, p).fast,
                      0U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(odd, 2'000'001, nullptr, p).fast,
                      1U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(odd, 4'000'000, nullptr, p).slow,
                      0U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(odd, 4'000'001, nullptr, p).slow,
                      1U);

    // The counts decide at exactly their value, and the steps divide down.
    BlockSizeLimitState s{.limit = 40'000'000,
                          .fast = 7'560,
                          .slow = 5'040,
                          .decay = 7'560};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 0, nullptr, p).limit,
                      40'000'000U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 2'500'000, nullptr, p).limit,
                      40'000'000U + 40'000'000U / 94'785);
    s.fast = 5'000;
    s.decay = 5'000;
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 5'000'000, nullptr, p).limit,
                      40'000'000U + 40'000'000U / 379'140);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 0, nullptr, p).limit,
                      40'000'000U - 40'000'000U / 94'785);
    s.decay = 5'040;
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 2'500'000, nullptr, p).limit,
                      40'000'000U);
    // The block leaving the window is taken out before the new one is put
    // in, by the limit it was itself subject to.
    const BlockSizeSample counted{2'000'000, 32'000'000};
    const BlockSizeSample uncounted{2'000'000, 40'000'000};
    s = BlockSizeLimitState{40'000'000, 7'561, 0, 7'561};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 0, &counted, p).fast, 7'560U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(s, 0, &uncounted, p).fast, 7'561U);
}

BOOST_AUTO_TEST_CASE(step_by_step) {
    const BlockSizeLimitParams p = Tiny();
    // Tallies are written F/S/D: at a quarter, at half, at a quarter.
    const std::vector<uint64_t> sizes{300, 300, 300, 300, 600, 800, 300,
                                      1000, 1000, 0, 0, 0, 0};
    const std::vector<uint64_t> expected{
        1000, // 0: nothing before it
        1000, // 1: after 300 of 1000, 1/0/1: fewer than 3, decay stops at floor
        1000, // 2: 2/0/2
        1000, // 3: 3/0/3: neither grows nor decays
        1250, // 4: 4/0/4: fast, 1000 + 1000/4
        1562, // 5: 600 of 1250 counts, block 0 leaves, 4/0/4: + 1250/4
        1952, // 6: 800 of 1562 counts for all three, 4/1/4: + 1562/4
        1952, // 7: 300 of 1952 counts for nothing, 3/1/3
        1952, // 8: 1000 of 1952 counts for all, block 3 leaves, 3/2/3
        2147, // 9: 1000 again, block 4 leaves, 3/3/3: slow, + 1952/10
        1611, // 10: empty, block 5 leaves, 2/2/2: decay, - 2147/4
        1209, // 11: empty, block 6 counted for nothing, 2/2/2: - 1611/4
        1000, // 12: empty, block 7 leaves, 1/1/1: 1209 - 302 is under the floor
        1000, // the block after the last
    };
    BOOST_CHECK(ComputeBlockSizeLimits(sizes, p) == expected);
    // Block 6 is the one that shows what a size is compared with: 300 was
    // enough against a limit of 1000 and is not against 1952.
}

BOOST_AUTO_TEST_CASE(nothing_moves_before_enough_blocks_exist) {
    const BlockSizeLimitParams p;
    // Whatever the first blocks declare, the limit cannot move until there
    // are enough of them to fill a tally: 5,041 for the slow tier.
    const std::vector<uint64_t> sizes(p.window, U64_MAX);
    const std::vector<uint64_t> limits = ComputeBlockSizeLimits(sizes, p);
    for (size_t h = 0; h < p.slow_count; ++h) {
        BOOST_REQUIRE_EQUAL(limits[h], p.floor);
    }
    BOOST_CHECK_EQUAL(limits[p.slow_count], p.floor + p.floor / p.slow_rate);
    // The fast tier takes over at its own count.
    BOOST_CHECK_EQUAL(limits[p.fast_count] - limits[p.fast_count - 1],
                      limits[p.fast_count - 1] / p.fast_rate);

    // Blocks below the activation height count for nothing and are held to
    // the floor; from there on the rule runs as it does from genesis.
    BlockSizeLimitParams late = p;
    late.activation_height = 1000;
    const std::vector<uint64_t> more(p.window + 1000, U64_MAX);
    const std::vector<uint64_t> shifted = ComputeBlockSizeLimits(more, late);
    for (size_t h = 0; h <= 1000; ++h) {
        BOOST_REQUIRE_EQUAL(shifted[h], p.floor);
    }
    for (size_t h = 0; h < limits.size(); ++h) {
        BOOST_REQUIRE_EQUAL(shifted[h + 1000], limits[h]);
    }
}

BOOST_AUTO_TEST_CASE(half_the_blocks_cannot_move_the_limit) {
    const BlockSizeLimitParams p;
    const size_t blocks = size_t{p.window} * 4;
    // Half of every window as large as a block can be, in three
    // arrangements, the other half empty or just under the fast threshold.
    for (const size_t offset : {size_t{0}, size_t{5'040}, size_t{7'000}}) {
        for (const uint64_t small : {uint64_t{0}, p.floor / 16 - 1}) {
            for (const uint64_t limit : ComputeBlockSizeLimits(
                     Mixed(blocks, p.window, 5'040, p.floor, small, offset),
                     p)) {
                BOOST_REQUIRE_EQUAL(limit, p.floor);
            }
        }
    }
    for (const uint64_t limit : ComputeBlockSizeLimits(
             Mixed(blocks, 2, 1, p.floor, 0, 0), p)) {
        BOOST_REQUIRE_EQUAL(limit, p.floor);
    }
    // One block more than half moves it, at the slow rate only.
    std::vector<uint64_t> limits = ComputeBlockSizeLimits(
        Mixed(blocks, p.window, 5'041, p.floor, 0, 0), p);
    BOOST_CHECK_GT(limits.back(), p.floor);
    for (size_t h = 1; h < limits.size(); ++h) {
        BOOST_REQUIRE_LE(limits[h] - limits[h - 1],
                         limits[h - 1] / p.slow_rate);
    }
    // Three quarters is still one block short of the fast rate.
    limits = ComputeBlockSizeLimits(
        Mixed(blocks, p.window, 7'560, U64_MAX, 0, 0), p);
    for (size_t h = 1; h < limits.size(); ++h) {
        BOOST_REQUIRE_LE(limits[h] - limits[h - 1],
                         limits[h - 1] / p.slow_rate);
    }
    limits = ComputeBlockSizeLimits(
        Mixed(blocks, p.window, 7'561, U64_MAX, 0, 0), p);
    bool fast = false;
    for (size_t h = 1; h < limits.size(); ++h) {
        fast |= limits[h] - limits[h - 1] > limits[h - 1] / p.slow_rate;
    }
    BOOST_CHECK(fast);
    // Blocks under a sixteenth of the limit do nothing, however many.
    for (const uint64_t limit : ComputeBlockSizeLimits(
             std::vector<uint64_t>(blocks, p.floor / 16 - 1), p)) {
        BOOST_REQUIRE_EQUAL(limit, p.floor);
    }
}

BOOST_AUTO_TEST_CASE(a_few_large_blocks_no_longer_raise_the_limit) {
    // Under the rule this replaces, a block raised the average to at least
    // half its size and the limit was four times the average, so six blocks,
    // each as large as the limit then allowed, took the limit from 32 MB to
    // the 1 GB ceiling.
    const BlockSizeLimitParams p;
    for (const size_t first : {size_t{0}, size_t{5'038}, size_t{10'077},
                               size_t{15'000}}) {
        std::vector<uint64_t> sizes(3 * size_t{p.window}, 1000);
        std::fill_n(sizes.begin() + first, 6, U64_MAX);
        for (const uint64_t limit : ComputeBlockSizeLimits(sizes, p)) {
            BOOST_REQUIRE_EQUAL(limit, p.floor);
        }
    }
    // The node's published limit does not move with connected blocks either.
    lotus::v2::FeeHysteresisController controller;
    for (int i = 0; i < 6; ++i) {
        BOOST_CHECK_EQUAL(controller.RecordConnectedBlock(32'000'000, i),
                          32'000'000U);
    }
    for (int i = 0; i < 100; ++i) {
        controller.RecordConnectedBlock(1'000'000'000, 10 + i);
    }
    BOOST_CHECK_EQUAL(controller.GetAdaptiveMaxBlockSize(), 32'000'000U);
    BOOST_CHECK_EQUAL(controller.GetFeeRateInfo(200).adaptive_max_block_size,
                      32'000'000U);
}

BOOST_AUTO_TEST_CASE(growth_is_bounded_per_quarter) {
    constexpr size_t QUARTER = 64'800;
    BlockSizeLimitParams p;
    p.ceiling = U64_MAX; // measure the rate, not the ceiling
    // Every block as large as any limit could allow: the fastest growth.
    const std::vector<uint64_t> sizes(3 * QUARTER, U64_MAX);
    const std::vector<uint64_t> limits = ComputeBlockSizeLimits(sizes, p);
    for (size_t h = 0; h + QUARTER < limits.size(); ++h) {
        BOOST_REQUIRE_LT(limits[h + QUARTER], 2 * limits[h]);
    }
    for (size_t h = 1; h < limits.size(); ++h) {
        BOOST_REQUIRE_GE(limits[h], limits[h - 1]);
        BOOST_REQUIRE_LE(limits[h] - limits[h - 1],
                         limits[h - 1] / p.fast_rate);
    }
    // At the fast rate throughout, doubling takes 65,771 blocks.
    uint64_t limit = p.floor;
    size_t steps = 0;
    while (limit < 2 * p.floor) {
        limit += limit / p.fast_rate;
        ++steps;
    }
    BOOST_CHECK_EQUAL(steps, 65'771U);
    BOOST_CHECK_GT(steps, QUARTER);
}

BOOST_AUTO_TEST_CASE(growth_stops_at_the_ceiling) {
    const BlockSizeLimitParams p;
    const std::vector<uint64_t> sizes(460'000, U64_MAX);
    const std::vector<uint64_t> limits = ComputeBlockSizeLimits(sizes, p);
    BOOST_CHECK_EQUAL(limits.back(), p.ceiling);
    for (const uint64_t limit : limits) {
        BOOST_REQUIRE_LE(limit, p.ceiling);
    }
    // From the floor that takes 448,073 full blocks: 311 days at a block a
    // minute.
    const auto reached{std::find(limits.begin(), limits.end(), p.ceiling)};
    BOOST_CHECK_EQUAL(reached - limits.begin(), 448'073);
    // A limit one step short of the ceiling lands on it, not past it.
    const BlockSizeLimitState near{p.ceiling - 1, p.window, p.window, p.window};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(near, U64_MAX, nullptr, p).limit,
                      p.ceiling);
}

BOOST_AUTO_TEST_CASE(decay_returns_to_the_floor) {
    const BlockSizeLimitParams p;
    std::vector<uint64_t> sizes(40'000, U64_MAX);
    sizes.resize(40'000 + 60'000, 0);
    const std::vector<uint64_t> limits = ComputeBlockSizeLimits(sizes, p);
    BOOST_CHECK_GT(limits[40'000], 45'000'000U);
    // Growth carries on until the window is no longer three quarters full,
    // holds until it is half empty, and then only falls.
    const size_t turning = 40'000 + p.window - p.decay_count;
    BOOST_CHECK_GT(limits[turning], limits[40'000]);
    BOOST_CHECK_LT(limits[turning + 1], limits[turning]);
    for (size_t h = turning + 1; h < limits.size(); ++h) {
        BOOST_REQUIRE_LE(limits[h], limits[h - 1]);
        BOOST_REQUIRE_GE(limits[h], p.floor);
        BOOST_REQUIRE_LE(limits[h - 1] - limits[h],
                         limits[h - 1] / p.decay_rate);
    }
    BOOST_CHECK_EQUAL(limits.back(), p.floor);
}

BOOST_AUTO_TEST_CASE(arithmetic_does_not_wrap) {
    BlockSizeLimitParams p;
    p.window = 3;
    p.fast_count = 1;
    p.fast_rate = 1; // double each block
    p.slow_count = 1;
    p.decay_count = 3;
    p.decay_rate = 2; // halve each block
    p.fast_num = std::numeric_limits<uint32_t>::max() - 1;
    p.fast_den = std::numeric_limits<uint32_t>::max();
    p.decay_num = 1;
    p.decay_den = std::numeric_limits<uint32_t>::max();
    p.floor = 1;
    p.ceiling = U64_MAX;
    BOOST_REQUIRE(p.IsValid());

    std::vector<uint64_t> sizes(80, U64_MAX);
    const std::vector<uint64_t> limits = ComputeBlockSizeLimits(sizes, p);
    for (size_t h = 0; h < 64; ++h) {
        BOOST_REQUIRE_EQUAL(limits[h], uint64_t{1} << h);
    }
    // 2^63 doubled does not fit: the limit rests at the ceiling.
    for (size_t h = 64; h < limits.size(); ++h) {
        BOOST_REQUIRE_EQUAL(limits[h], U64_MAX);
    }
    // At the top of the range the comparisons still order correctly.
    const BlockSizeLimitState top{.limit = U64_MAX};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, U64_MAX, nullptr, p).fast, 1U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, U64_MAX - 5, nullptr, p).fast,
                      1U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, U64_MAX / 2, nullptr, p).fast,
                      0U);
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, U64_MAX, nullptr, p).limit,
                      U64_MAX);
    // One block in three counted is too few: halve, rounding the step down.
    p.fast_count = 3;
    p.slow_count = 3;
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, U64_MAX, nullptr, p).limit,
                      U64_MAX / 2 + 1);
    // Tallies never go below zero, whatever is said to be leaving.
    const BlockSizeSample leaving{U64_MAX, 1};
    BOOST_CHECK_EQUAL(AdvanceBlockSizeLimit(top, 0, &leaving, p).fast, 0U);
}

BOOST_AUTO_TEST_CASE(reorg_matches_fresh_evaluation) {
    BlockSizeLimitParams p;
    p.window = 16;
    p.fast_count = 13;
    p.fast_rate = 8;
    p.slow_count = 9;
    p.slow_rate = 32;
    p.decay_count = 9;
    p.decay_rate = 8;
    p.floor = 1000;
    p.ceiling = 1'000'000;

    // A stem long enough for the limit to be moving and for the window to
    // reach back into it from either branch, then two branches: one stays
    // full and grows, the other empties and decays.
    IndexChain chain;
    CBlockIndex *stem = chain.Extend(
        nullptr, std::vector<uint64_t>(29, 1'000'000), &p);
    CBlockIndex *full =
        chain.Extend(stem, std::vector<uint64_t>(60, 1'000'000), &p);
    CBlockIndex *empty = chain.Extend(stem, std::vector<uint64_t>(60, 0), &p);
    // The same blocks again, with nothing stored on them.
    IndexChain plain;
    CBlockIndex *plain_stem =
        plain.Extend(nullptr, std::vector<uint64_t>(29, 1'000'000));
    CBlockIndex *plain_empty =
        plain.Extend(plain_stem, std::vector<uint64_t>(60, 0));
    // And with only the stem stored, as when blocks arrive one at a time.
    CBlockIndex *late_empty =
        chain.Extend(stem, std::vector<uint64_t>(60, 0));

    BOOST_CHECK_GT(GetNextBlockSizeLimit(stem, p), p.floor);
    BOOST_CHECK_GT(GetNextBlockSizeLimit(full, p),
                   GetNextBlockSizeLimit(stem, p));
    BOOST_CHECK_EQUAL(GetNextBlockSizeLimit(empty, p), p.floor);

    // Every block on both branches: the stored value, the value derived
    // from ancestors, and the value from the list of sizes all agree.
    const CBlockIndex *b = plain_empty;
    const CBlockIndex *c = late_empty;
    for (const CBlockIndex *a = empty; a; a = a->pprev, b = b->pprev) {
        const uint64_t fresh = ComputeBlockSizeLimits(SizesTo(a), p).back();
        BOOST_REQUIRE_EQUAL(a->m_block_size_limit.limit, fresh);
        BOOST_REQUIRE_EQUAL(GetNextBlockSizeLimit(a, p), fresh);
        BOOST_REQUIRE_EQUAL(b->m_block_size_limit.limit, 0U);
        BOOST_REQUIRE_EQUAL(GetNextBlockSizeLimit(b, p), fresh);
        if (c != stem) {
            BOOST_REQUIRE_EQUAL(c->m_block_size_limit.limit, 0U);
            BOOST_REQUIRE_EQUAL(GetNextBlockSizeLimit(c, p), fresh);
            c = c->pprev;
        }
    }
    for (const CBlockIndex *a = full; a; a = a->pprev) {
        BOOST_REQUIRE_EQUAL(GetNextBlockSizeLimit(a, p),
                            ComputeBlockSizeLimits(SizesTo(a), p).back());
    }

    // A node that followed one branch and reorganised to the other
    // publishes what a node that only ever saw the other publishes.
    lotus::v2::FeeHysteresisController moved, direct;
    moved.SyncActiveTip(full, 1, p);
    BOOST_CHECK_EQUAL(moved.GetAdaptiveMaxBlockSize(),
                      GetNextBlockSizeLimit(full, p));
    for (const CBlockIndex *tip : {empty->pprev->pprev, empty}) {
        moved.SyncActiveTip(tip, 2, p);
        direct.SyncActiveTip(tip, 2, p);
        BOOST_CHECK_EQUAL(moved.GetAdaptiveMaxBlockSize(),
                          direct.GetAdaptiveMaxBlockSize());
        BOOST_CHECK_EQUAL(moved.GetAdaptiveMaxBlockSize(),
                          ComputeBlockSizeLimits(SizesTo(tip), p).back());
    }
    // Back to the fork point, to before it, and forward again.
    for (const CBlockIndex *tip : {stem, stem->pprev->pprev->pprev, full}) {
        moved.SyncActiveTip(tip, 3, p);
        BOOST_CHECK_EQUAL(moved.GetAdaptiveMaxBlockSize(),
                          ComputeBlockSizeLimits(SizesTo(tip), p).back());
    }
    // A restart: a new controller given only the tip.
    lotus::v2::FeeHysteresisController restarted;
    restarted.SyncActiveTip(full, 5, p);
    BOOST_CHECK_EQUAL(restarted.GetAdaptiveMaxBlockSize(),
                      moved.GetAdaptiveMaxBlockSize());
}

BOOST_AUTO_TEST_CASE(simulation_vectors) {
    // The simulation that chose the parameters wrote these from its own
    // implementations of the rule: ten cases with small parameters that list
    // every size and limit, and ten with the default parameters.
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::block_size_limit));
    BOOST_CHECK_EQUAL(CheckVectors(doc), 20U);
    // The parameters it recommends are the defaults here.
    BlockSizeLimitParams recommended = ParamsFromJson(doc["recommended_params"]);
    recommended.ceiling = BlockSizeLimitParams{}.ceiling;
    BOOST_CHECK(recommended == BlockSizeLimitParams{});
}

BOOST_AUTO_TEST_CASE(external_vectors) {
    // Check a vectors file from elsewhere:
    //   BLOCK_SIZE_LIMIT_VECTORS=/path/vectors.json \
    //     test_bitcoin --run_test=block_size_limit_tests/external_vectors
    const char *path = std::getenv("BLOCK_SIZE_LIMIT_VECTORS");
    if (!path || !*path) {
        BOOST_TEST_MESSAGE("BLOCK_SIZE_LIMIT_VECTORS not set; nothing to do");
        return;
    }
    std::ifstream file{fs::PathFromString(path)};
    BOOST_REQUIRE_MESSAGE(file.good(), "cannot read " << path);
    std::stringstream text;
    text << file.rdbuf();
    UniValue doc;
    BOOST_REQUIRE_MESSAGE(doc.read(text.str()), "cannot parse " << path);
    BOOST_CHECK_GT(CheckVectors(doc), 0U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(block_size_limit_consumer_tests, TestChain100Setup)

/** Everything that checks or reports the limit, asked about the same tip. */
BOOST_AUTO_TEST_CASE(every_consumer_gives_the_same_limit) {
    const Config &config = GetConfig();
    const Consensus::Params &consensus = config.GetChainParams().GetConsensus();
    const BlockSizeLimitParams &p = consensus.blockSizeLimit;
    BOOST_REQUIRE(config.UsesChainBlockSizeLimit());
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();

    // A chain on which the limit starts to rise, rises further and falls
    // back, built with the chain's own parameters, and a branch that leaves
    // it before the first rise.
    IndexChain chain;
    CBlockIndex *before = chain.Extend(
        nullptr, std::vector<uint64_t>(p.slow_count - 2, p.floor), &p);
    CBlockIndex *one_short =
        chain.Extend(before, std::vector<uint64_t>(1, p.floor), &p);
    CBlockIndex *first_moved =
        chain.Extend(one_short, std::vector<uint64_t>(1, p.floor), &p);
    CBlockIndex *risen = chain.Extend(
        first_moved, std::vector<uint64_t>(p.window - 5040, p.floor), &p);
    CBlockIndex *fallen =
        chain.Extend(risen, std::vector<uint64_t>(20'000, 0), &p);
    CBlockIndex *branch =
        chain.Extend(before, std::vector<uint64_t>(6'000, 0), &p);

    BOOST_CHECK_EQUAL(GetNextBlockSizeLimit(one_short, p), p.floor);
    BOOST_CHECK_EQUAL(GetNextBlockSizeLimit(first_moved, p), 32'000'084U);
    BOOST_REQUIRE_EQUAL(risen->nHeight, 10'080);
    BOOST_CHECK_EQUAL(GetNextBlockSizeLimit(risen, p), 33'078'612U);
    BOOST_CHECK_LT(GetNextBlockSizeLimit(fallen, p),
                   GetNextBlockSizeLimit(risen, p));

    auto rpc = [&](const std::string &method, const std::string &field) {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = UniValue(UniValue::VARR);
        return tableRPC.execute(config, request)[field].getInt<uint64_t>();
    };

    int64_t now = 1;
    uint64_t largest = 0;
    for (const CBlockIndex *tip :
         {before, one_short, first_moved, risen, risen->pprev, fallen, branch,
          risen, first_moved, before}) {
        // What validation does when the active tip changes.
        controller.SyncActiveTip(tip, now++, p);

        const uint64_t limit = GetNextBlockSizeLimit(tip, p);
        // The value from nothing but the list of sizes.
        BOOST_CHECK_EQUAL(ComputeBlockSizeLimits(SizesTo(tip), p).back(),
                          limit);
        // Validation: the header check and the signature-check budget.
        BOOST_CHECK_EQUAL(GetBlockSizeLimit(config, tip), limit);
        BOOST_CHECK_EQUAL(
            GetBlockSizeLimit(BlockValidationOptions(config), consensus, tip),
            limit);
        // The configuration getter everything without a block in hand uses.
        BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), limit);
        BOOST_CHECK_EQUAL(BlockValidationOptions(config).getExcessiveBlockSize(),
                          limit);
        // The block template.
        node::BlockFitter::Options fitter;
        node::ApplyArgsManOptions(gArgs, config, fitter);
        BOOST_CHECK_EQUAL(fitter.nExcessiveBlockSize, limit);
        // What the node reports.
        BOOST_CHECK_EQUAL(rpc("getexcessiveblock", "excessiveBlockSize"),
                          limit);
        BOOST_CHECK_EQUAL(controller.GetAdaptiveMaxBlockSize(), limit);
        BOOST_CHECK_EQUAL(
            controller.GetFeeRateInfo(now).adaptive_max_block_size, limit);
        // The default size of generated blocks is the limit, less the room
        // kept for the coinbase.
        BOOST_CHECK_EQUAL(fitter.nMaxGeneratedBlockSize, limit);
        BOOST_CHECK_EQUAL(node::BlockFitter(fitter).getMaxGeneratedBlockSize(),
                          limit - 1000);
        BOOST_CHECK_EQUAL(controller.GetAdaptiveMaxGeneratedBlockSize(), limit);
        BOOST_CHECK_EQUAL(
            rpc("getfeerateinfo", "adaptive_max_generated_block_size"), limit);
        BOOST_CHECK_EQUAL(rpc("getfeerateinfo", "adaptive_max_block_size"),
                          limit);
        // Peer messages and stored blocks: bounded by the largest limit of
        // any block the node has had, which a reorg does not take back.
        largest = std::max(largest, limit);
        controller.ObserveBlockSizeLimit(limit);
        BOOST_CHECK_EQUAL(controller.GetLargestBlockSizeLimit(), largest);
        BOOST_CHECK_EQUAL(lotus::v2::GetBlockPayloadLimit(config),
                          largest + 256 * 1024);
        CMessageHeader fits(config.GetChainParams().NetMagic(),
                            NetMsgType::BLOCK, limit + 256 * 1024);
        BOOST_CHECK(!fits.IsOversized(config));
    }
    controller.Reset(0);
}

/**
 * The limit a block is validated against is set by the block's ancestors and
 * not by where the node's chain happens to be. Header acceptance, block
 * connection and the fast-sync connection all call GetBlockSizeLimit with
 * the block's parent; this asks it about each parent under every active tip,
 * including tips on another branch and tips behind and ahead of the parent.
 */
BOOST_AUTO_TEST_CASE(limit_for_a_block_ignores_the_active_tip) {
    const Config &config = GetConfig();
    const Consensus::Params &consensus = config.GetChainParams().GetConsensus();
    const BlockSizeLimitParams &p = consensus.blockSizeLimit;
    BOOST_REQUIRE(config.UsesChainBlockSizeLimit());
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();

    IndexChain chain;
    CBlockIndex *before = chain.Extend(
        nullptr, std::vector<uint64_t>(p.slow_count - 1, p.floor), &p);
    CBlockIndex *first_moved =
        chain.Extend(before, std::vector<uint64_t>(1, p.floor), &p);
    CBlockIndex *risen = chain.Extend(
        first_moved, std::vector<uint64_t>(p.window - 5040, p.floor), &p);
    CBlockIndex *fallen =
        chain.Extend(risen, std::vector<uint64_t>(20'000, 0), &p);
    CBlockIndex *branch =
        chain.Extend(before, std::vector<uint64_t>(6'000, 0), &p);
    const std::vector<const CBlockIndex *> blocks{
        nullptr, before, first_moved, risen, fallen, branch};

    // The answers differ between parents, so a tip-relative answer would
    // show.
    std::map<const CBlockIndex *, uint64_t> expected;
    std::set<uint64_t> distinct;
    for (const CBlockIndex *parent : blocks) {
        expected[parent] = parent
                               ? ComputeBlockSizeLimits(SizesTo(parent), p)
                                     .back()
                               : p.floor;
        distinct.insert(expected[parent]);
    }
    BOOST_CHECK_GE(distinct.size(), 3U);

    int64_t now = 1;
    for (const CBlockIndex *active_tip : blocks) {
        if (active_tip) {
            controller.SyncActiveTip(active_tip, now++, p);
        }
        for (const CBlockIndex *parent : blocks) {
            BOOST_CHECK_EQUAL(GetBlockSizeLimit(config, parent),
                              expected[parent]);
            BOOST_CHECK_EQUAL(GetBlockSizeLimit(BlockValidationOptions(config),
                                                consensus, parent),
                              expected[parent]);
        }
    }
    controller.Reset(0);
}

/** The node's own chain: the header check enforces the number the node
 * reports and plans its templates by. */
BOOST_AUTO_TEST_CASE(validation_enforces_the_reported_limit) {
    const Config &config = GetConfig();
    const Consensus::Params &consensus = config.GetChainParams().GetConsensus();
    BOOST_REQUIRE(config.UsesChainBlockSizeLimit());

    const CBlockIndex *tip = WITH_LOCK(
        m_node.chainman->GetMutex(), return m_node.chainman->ActiveTip());
    const uint64_t limit = GetBlockSizeLimit(config, tip);
    BOOST_CHECK_EQUAL(limit, consensus.blockSizeLimit.floor);
    // Blocks entered through the block index carry the stored value.
    BOOST_CHECK_EQUAL(tip->m_block_size_limit.limit, limit);
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), limit);
    node::BlockFitter::Options fitter;
    node::ApplyArgsManOptions(gArgs, config, fitter);
    BOOST_CHECK_EQUAL(fitter.nExcessiveBlockSize, limit);

    auto header_with_size = [&](uint64_t size) {
        CBlockHeader header = CreateBlock(
            {}, CScript() << OP_TRUE, m_node.chainman->ActiveChainstate());
        header.SetSize(size);
        while (!CheckProofOfWork(header.GetHash(), header.nBits, consensus)) {
            ++header.nNonce;
        }
        return header;
    };

    BlockValidationState accepted;
    BOOST_CHECK(m_node.chainman->ProcessNewBlockHeaders(
        {header_with_size(limit)}, true, accepted));
    BOOST_CHECK(accepted.IsValid());

    BlockValidationState rejected;
    BOOST_CHECK(!m_node.chainman->ProcessNewBlockHeaders(
        {header_with_size(limit + 1)}, true, rejected));
    BOOST_CHECK_EQUAL(rejected.GetRejectReason(), "bad-blk-size");

    // A complete block that claims more than the limit fails the same way,
    // and the template check agrees.
    CBlock block = CreateBlock({}, CScript() << OP_TRUE,
                               m_node.chainman->ActiveChainstate());
    block.SetSize(limit + 1);
    BlockValidationState template_state;
    {
        LOCK(cs_main);
        BOOST_CHECK(!TestBlockValidity(
            template_state, config.GetChainParams(),
            m_node.chainman->ActiveChainstate(), block,
            m_node.chainman->ActiveTip(),
            m_node.chainman->m_options.adjusted_time_callback,
            BlockValidationOptions(config).withCheckPoW(false)));
    }
    BOOST_CHECK_EQUAL(template_state.GetRejectReason(), "bad-blk-size");
}

/** An operator's fixed bound replaces the rule everywhere at once. */
BOOST_AUTO_TEST_CASE(fixed_bound_replaces_the_rule_for_every_consumer) {
    GlobalConfig config;
    BlockSizeLimitParams p = config.GetChainParams().GetConsensus().blockSizeLimit;
    IndexChain chain;
    CBlockIndex *tip =
        chain.Extend(nullptr, std::vector<uint64_t>(p.slow_count, p.floor), &p);
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    controller.SyncActiveTip(tip, 1, p);
    const uint64_t rule = GetNextBlockSizeLimit(tip, p);
    BOOST_CHECK_GT(rule, p.floor);
    BOOST_CHECK(config.UsesChainBlockSizeLimit());
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), rule);
    BOOST_CHECK_EQUAL(GetBlockSizeLimit(config, tip), rule);

    auto check_fixed = [&](uint64_t fixed) {
        BOOST_CHECK(!config.UsesChainBlockSizeLimit());
        BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), fixed);
        BOOST_CHECK_EQUAL(GetBlockSizeLimit(config, tip), fixed);
        BOOST_CHECK_EQUAL(GetBlockSizeLimit(config, nullptr), fixed);
        node::BlockFitter::Options fitter;
        node::ApplyArgsManOptions(gArgs, config, fitter);
        BOOST_CHECK_EQUAL(fitter.nExcessiveBlockSize, fixed);
        BOOST_CHECK_EQUAL(lotus::v2::GetBlockPayloadLimit(config),
                          fixed + 256 * 1024);
    };

    gArgs.ForceSetArg("-adaptiveblocksize", "0");
    check_fixed(DEFAULT_MAX_BLOCK_SIZE);
    gArgs.ClearForcedArg("-adaptiveblocksize");
    BOOST_CHECK(config.UsesChainBlockSizeLimit());

    gArgs.ForceSetArg("-excessiveblocksize", "40000000");
    BOOST_REQUIRE(config.SetMaxBlockSize(40'000'000));
    check_fixed(40'000'000);
    gArgs.ClearForcedArg("-excessiveblocksize");
    // A bound set in code without the option is a fixed bound as well.
    check_fixed(40'000'000);
    BOOST_REQUIRE(config.SetMaxBlockSize(DEFAULT_MAX_BLOCK_SIZE));
    BOOST_CHECK(config.UsesChainBlockSizeLimit());
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), rule);
    controller.Reset(0);
}

/** The miner's own preference is separate from the validity limit, and by
 * default it is the whole of it: nothing fixed stands below the limit. */
BOOST_AUTO_TEST_CASE(default_generated_size_fills_to_the_limit) {
    const Config &config = GetConfig();
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    controller.Reset(0);
    const uint64_t limit = config.GetMaxBlockSize();
    auto generated = [&] {
        node::BlockFitter::Options options;
        node::ApplyArgsManOptions(gArgs, config, options);
        BOOST_CHECK_EQUAL(options.nExcessiveBlockSize, limit);
        return node::BlockFitter(options).getMaxGeneratedBlockSize();
    };
    // The limit less the room reserved for the coinbase, with or without
    // anything waiting to be mined.
    BOOST_CHECK_EQUAL(generated(), limit - 1000);
    controller.RecordMempoolBacklog(10 * limit, 1);
    BOOST_CHECK_EQUAL(generated(), limit - 1000);
    // What is waiting never moves the validity limit itself.
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), limit);
    // An explicit -blockmaxsize is the miner's choice and is kept.
    gArgs.ForceSetArg("-blockmaxsize", "2000000");
    BOOST_CHECK_EQUAL(generated(), 2'000'000U);
    gArgs.ClearForcedArg("-blockmaxsize");
    // With a fixed bound in place of the rule the old fixed default stays.
    gArgs.ForceSetArg("-adaptiveblocksize", "0");
    BOOST_CHECK_EQUAL(generated(), DEFAULT_MAX_GENERATED_BLOCK_SIZE);
    gArgs.ClearForcedArg("-adaptiveblocksize");
    controller.Reset(0);
}

BOOST_AUTO_TEST_SUITE_END()
