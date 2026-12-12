// Copyright (c) 2024 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/block/rtt.h>

#include <arith_uint256.h>
#include <avalanche/processor.h>
#include <blockindex.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/activation.h>
#include <pow/pow.h>
#include <random.h>
#include <util/check.h>
#include <util/time.h>
#include <validation.h>

#include <cmath>
#include <limits>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(rtt_tests, BasicTestingSetup)

BOOST_FIXTURE_TEST_CASE(check_rtt_next_work_required, BasicTestingSetup) {
    const Consensus::Params &consensusParams = Params().GetConsensus();

    int64_t now = GetTime();
    SetMockTime(now);

    arith_uint256 prevWork = UintToArith256(consensusParams.powLimit) >> 10;

    std::vector<CBlockIndex> blocks(18);
    CBlockIndex *lastBlock = &blocks[0];
    for (auto &block : blocks) {
        // Far enough in the past that they don't impact RTT computation
        block.nTimeReceived = now - 3600;
        lastBlock->pprev = &block;
        lastBlock = &block;
    }
    blocks[0].nBits = prevWork.GetCompact();

    // No RTT applied if any of the previous block was read from disk.
    for (size_t i = 1; i < 18; i++) {
        int64_t prevTime = blocks[i].nTimeReceived;
        blocks[i].nTimeReceived = 0;

        BOOST_CHECK(!GetNextRTTWorkRequired(&blocks[1], now, consensusParams));

        blocks[i].nTimeReceived = prevTime;
    }

    // Zero time diff
    blocks[0].nTimeReceived = now;
    blocks[0].pprev->nTimeReceived = now;
    auto workZeroTimeDiff =
        GetNextRTTWorkRequired(&blocks[0], now, consensusParams);
    BOOST_CHECK(workZeroTimeDiff.has_value());
    // Negative time diff
    auto workNegTimeDiff =
        GetNextRTTWorkRequired(&blocks[0], now - 100, consensusParams);
    BOOST_CHECK(workNegTimeDiff.has_value());

    // 1s time diff
    auto workOneSecTimeDiff =
        GetNextRTTWorkRequired(&blocks[0], now + 1, consensusParams);
    BOOST_CHECK(workOneSecTimeDiff.has_value());

    auto target_lt = [](uint32_t lhs, uint32_t rhs) {
        arith_uint256 lhs256;
        lhs256.SetCompact(lhs);

        arith_uint256 rhs256;
        rhs256.SetCompact(rhs);

        return lhs256 < rhs256;
    };

    // All the work bits should be equal because <= 0 time difference is clamped
    // to 1 second
    BOOST_CHECK(*workZeroTimeDiff == *workNegTimeDiff);
    BOOST_CHECK(*workZeroTimeDiff == *workOneSecTimeDiff);
    // The RTT target is less (more difficult) than the DAA one
    BOOST_CHECK(target_lt(*workZeroTimeDiff, prevWork.GetCompact()));

    // We want the first factor at indice one to be the limiting (and only
    // accounted) factor in the test so we move the pprev receive time in
    // the past.
    blocks[0].pprev->nTimeReceived = now - 3600;

    // From there each second elapsed the RTT target will increase (lowering the
    // mining difficulty)
    auto prevRttWork = *workZeroTimeDiff;
    for (int64_t t = 2; t < 720; t++) {
        auto nextWork =
            GetNextRTTWorkRequired(&blocks[0], now + t, consensusParams);
        BOOST_CHECK(nextWork.has_value());

        // We get the same RTT output by offseting the current timestamp far in
        // the future
        for (int64_t offset : {183 * 24 * 60 * 60, 366 * 24 * 60 * 60,
                               10 * 366 * 24 * 60 * 60}) {
            for (auto &block : blocks) {
                block.nTimeReceived = now - 3600 + offset;
            }
            blocks[0].nTimeReceived = now + offset;
            BOOST_CHECK(*nextWork == *GetNextRTTWorkRequired(&blocks[0],
                                                             now + offset + t,
                                                             consensusParams));
        }

        BOOST_CHECK(target_lt(prevRttWork, *nextWork));
        prevRttWork = *nextWork;

        for (auto &block : blocks) {
            block.nTimeReceived = now - 3600;
        }
        blocks[0].nTimeReceived = now;
    }

    // The RTT can never be less difficult than the pow limit.
    prevWork = UintToArith256(consensusParams.powLimit);
    blocks[0].nBits = prevWork.GetCompact();
    // Initially it's higher difficulty than the pow limit.
    // The 22s/23s and 91s/92s values are specific to RTT_K=6.
    for (int64_t t : {-1, 0, 1, 10, 20, 22}) {
        auto minWork =
            GetNextRTTWorkRequired(&blocks[0], now + t, consensusParams);
        BOOST_CHECK(minWork.has_value());
        BOOST_CHECK(target_lt(*minWork, prevWork.GetCompact()));
    }
    // Then the RTT computation returns nullopt as the value would be lower
    // difficulty than the pow limit
    for (int64_t t : {23, 600, 1000, 3600, 24 * 60 * 60, 365 * 24 * 60 * 60}) {
        auto minWork =
            GetNextRTTWorkRequired(&blocks[0], now + t, consensusParams);
        BOOST_CHECK(!minWork.has_value());
    }

    prevWork = UintToArith256(consensusParams.powLimit) >> 10;
    blocks[0].nBits = prevWork.GetCompact();

    auto getNextWorkForPastDifftimes =
        [&](const std::vector<int64_t> &difftimes) {
            int64_t cumulatedDifftime = 0;
            for (size_t i = 0; i < difftimes.size(); i++) {
                cumulatedDifftime += difftimes[i];
                // Far enough in the past that they don't impact RTT computation
                blocks[i].nTimeReceived = now - cumulatedDifftime;
            }

            return GetNextRTTWorkRequired(&blocks[0], now, consensusParams);
        };

    // Evently spaced blocks, 2 minutes between each
    auto nextWork = getNextWorkForPastDifftimes({120, 120, 120, 120, 120, 120,
                                                 120, 120, 120, 120, 120, 120,
                                                 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // Blocks too close over the last 1 block window (average < 0.25x expected
    // spacing). For RTT_K = 6, the DAA crossing point happens at 23s.
    nextWork = getNextWorkForPastDifftimes({22, 120, 120, 120, 120, 120, 120,
                                            120, 120, 120, 120, 120, 120, 120,
                                            120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
    nextWork = getNextWorkForPastDifftimes({23, 120, 120, 120, 120, 120, 120,
                                            120, 120, 120, 120, 120, 120, 120,
                                            120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // Blocks too close over the last 2 blocks window (average < 1x expected
    // spacing). For RTT_K = 6, the DAA crossing point happens at 92s.
    nextWork =
        getNextWorkForPastDifftimes({91, 0, 120, 120, 120, 120, 120, 120, 120,
                                     120, 120, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
    nextWork =
        getNextWorkForPastDifftimes({92, 0, 120, 120, 120, 120, 120, 120, 120,
                                     120, 120, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // Blocks too close over the last 5 blocks window (average < 4x expected
    // spacing). For RTT_K = 6, the DAA crossing point happens at 368s.
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 7, 0, 120, 120, 120, 120,
                                     120, 120, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 8, 0, 120, 120, 120, 120,
                                     120, 120, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // Blocks too close over the last 11 blocks window (average < 10x expected
    // spacing). For RTT_K = 6, the DAA crossing point happens at 918s.
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 120, 120, 120, 120, 77, 0,
                                     0, 0, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 120, 120, 120, 120, 78, 0,
                                     0, 0, 120, 120, 120, 120, 120, 120});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // Blocks too close over the last 17 blocks window (average < 16x expected
    // spacing). For RTT_K = 6, the DAA crossing point happens at 1469s.
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 120, 120, 120, 120, 120,
                                     120, 120, 120, 120, 28, 0, 0, 0, 0});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
    nextWork =
        getNextWorkForPastDifftimes({120, 120, 120, 120, 120, 120, 120, 120,
                                     120, 120, 120, 120, 29, 0, 0, 0, 0});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // All blocks 12s too early:
    //  - 1 * 108s = 108s is acceptable for the 1 block window
    //  - 2 * 108s = 216s is acceptable for the 2 blocks window
    //  - 5 * 108s = 540s is acceptable for the 5 blocks window
    //  - 11 * 108s = 1188s is acceptable for the 11 blocks window
    //  - 17 * 108s = 1836s is acceptable for the 17 blocks window
    nextWork = getNextWorkForPastDifftimes({108, 108, 108, 108, 108, 108, 108,
                                            108, 108, 108, 108, 108, 108, 108,
                                            108, 108, 108});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // All blocks 24s too early:
    //  - 1 * 96s = 96s is acceptable for the 1 block window
    //  - 2 * 96s = 192s is acceptable for the 2 blocks window
    //  - 5 * 96s = 480s is acceptable for the 5 blocks window
    //  - 11 * 96s = 1056s is acceptable for the 11 blocks window
    //  - 17 * 96s = 1632s is acceptable for the 17 blocks window
    nextWork =
        getNextWorkForPastDifftimes({96, 96, 96, 96, 96, 96, 96, 96, 96, 96, 96,
                                     96, 96, 96, 96, 96, 96});
    BOOST_CHECK(nextWork.has_value());
    // RTT is higher (lower difficulty) than DAA in this case
    BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));

    // All blocks 36s too early:
    //  - 1 * 84s = 84s is acceptable for the 1 block window
    //  - 2 * 84s = 168s is acceptable for the 2 blocks window
    //  - 5 * 84s = 420s is acceptable for the 5 blocks window
    //  - 11 * 84s = 924s is barely acceptable for the 11 blocks window
    //  - 17 * 84s = 1428s is NOT acceptable for the 17 blocks window
    nextWork =
        getNextWorkForPastDifftimes({84, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84,
                                     84, 84, 84, 84, 84, 84});
    BOOST_CHECK(nextWork.has_value());
    // RTT is lower (higher difficulty) than DAA in this case
    BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));

    // With RTT_K=6 the 17 blocks window crossing point with DAA happens after
    // 1469s. This means that the difficulty will decrease and cross that mark
    // after 1469s - 1428s = 41s.
    for (int64_t t = 1; t < 41; t++) {
        auto lastWork = *nextWork;
        nextWork = GetNextRTTWorkRequired(&blocks[0], now + t, consensusParams);
        BOOST_CHECK(nextWork.has_value());
        // RTT is lower (higher difficulty) than DAA in this case
        BOOST_CHECK(target_lt(*nextWork, prevWork.GetCompact()));
        // The difficulty decreases, i.e. the target increaes
        BOOST_CHECK(target_lt(lastWork, *nextWork));
    }

    // Then the difficulty keeps decreasing but DAA would be the limiting value
    for (int64_t t = 41; t < 300; t++) {
        auto lastWork = *nextWork;
        nextWork = GetNextRTTWorkRequired(&blocks[0], now + t, consensusParams);
        BOOST_CHECK(nextWork.has_value());
        // RTT is higher (lower difficulty) than DAA in this case
        BOOST_CHECK(target_lt(prevWork.GetCompact(), *nextWork));
        // The difficulty decreases, i.e. the target increaes
        BOOST_CHECK(target_lt(lastWork, *nextWork));
    }

    // now == 0 returns nullopt even if ancestors have non-zero receive times
    BOOST_CHECK(
        !GetNextRTTWorkRequired(&blocks[0], 0, consensusParams).has_value());
}

BOOST_AUTO_TEST_CASE(rtt_policy) {
    const Consensus::Params &consensusParams = Params().GetConsensus();

    auto checkRTTPolicy = [&](const CBlockIndex &blockIndex, bool expected) {
        BlockPolicyValidationState state;
        BOOST_CHECK_EQUAL(RTTPolicy(consensusParams, blockIndex)(state),
                          expected);
        BOOST_CHECK_EQUAL(state.IsValid(), expected);
        if (!expected) {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "policy-bad-rtt");
        }
    };

    int64_t now = GetTime();
    SetMockTime(now);

    arith_uint256 prevWork = UintToArith256(consensusParams.powLimit) >> 10;
    std::vector<CBlockIndex> blocks(18);
    CBlockIndex *lastBlock = &blocks[0];
    for (auto &block : blocks) {
        block.nTimeReceived = now - 18000;
        block.nTime = now - 100000;
        lastBlock->pprev = &block;
        lastBlock = &block;
    }

    blocks[1].nBits = prevWork.GetCompact();
    BlockHash hash{ArithToUint256(prevWork)};
    blocks[0].phashBlock = &hash;

    gArgs.ForceSetArg("-enablertt", "1");

    // Diff time is 40s, same hash as before won't cut it as RTT is increasing
    // the difficulty.
    blocks[0].nTimeReceived = now;
    blocks[1].nTimeReceived = now - 40;
    blocks[2].nTimeReceived = now - 40;
    checkRTTPolicy(blocks[0], false);

    // Policy is disabled
    gArgs.ForceSetArg("-enablertt", "0");
    checkRTTPolicy(blocks[0], true);

    gArgs.ForceSetArg("-enablertt", "1");
    checkRTTPolicy(blocks[0], false);

    // Prev block index is null, the policy doesn't apply
    for (size_t i = 0; i < 17; i++) {
        blocks[i].pprev = nullptr;
        checkRTTPolicy(blocks[0], true);

        blocks[i].pprev = &blocks[i + 1];
        checkRTTPolicy(blocks[0], false);
    }

    // Hash is low enough
    hash = BlockHash(
        ArithToUint256(UintToArith256(consensusParams.powLimit) >> 20));
    checkRTTPolicy(blocks[0], true);

    hash = BlockHash{ArithToUint256(prevWork)};
    checkRTTPolicy(blocks[0], false);

    // Difftime is large enough, same hash as previous block is acceptable.
    // Since blocks[2] difftime is 40s and the DAA crossing point happens after
    // 92s with RTT_K = 6, moving time by >= 52s while keeping the same hash
    // as the previous block should be accepted.
    for (int64_t t : {52, 600, 1000, 3600, 24 * 60 * 60, 365 * 24 * 60 * 60}) {
        blocks[0].nTimeReceived = now + t;
        checkRTTPolicy(blocks[0], true);
    }

    for (int64_t t : {-1, 0, 1, 10, 50, 51}) {
        blocks[0].nTimeReceived = now + t;
        checkRTTPolicy(blocks[0], false);
    }

    gArgs.ClearForcedArg("-enablertt");
}

namespace {
/**
 * The formula getblocktemplate used to keep for itself, as it was written in
 * rpc/mining.cpp (ComputeNextRTTWorkRequiredFromSnapshot) before the template
 * took its target from the policy's own function. Kept here as an independent
 * statement of the rule: the test below holds the shared function to it.
 */
std::optional<uint32_t>
ReferenceRTTWorkRequired(int height, uint32_t nBits,
                         const std::array<int64_t, 18> &prev_header_received_time,
                         int64_t now, const Consensus::Params &consensusParams) {
    if (now == 0 || height < 16) {
        return std::nullopt;
    }
    for (size_t i = 1; i < 18; ++i) {
        if (prev_header_received_time[i] == 0) {
            return std::nullopt;
        }
    }
    arith_uint256 prevTarget;
    if (!NBitsToTarget(consensusParams, nBits, prevTarget)) {
        return std::nullopt;
    }
    static constexpr double kRttK{6.};
    static const double kFactor1 =
        kRttK * std::pow(std::tgamma(1. + 1. / kRttK), kRttK) /
        std::pow(30., kRttK - 1.);
    static const double kFactor2 =
        kRttK * std::pow(std::tgamma(1. + 1. / kRttK), kRttK) /
        std::pow(120., kRttK - 1.);
    static const double kFactor5 =
        kRttK * std::pow(std::tgamma(1. + 1. / kRttK), kRttK) /
        std::pow(480., kRttK - 1.);
    static const double kFactor11 =
        kRttK * std::pow(std::tgamma(1. + 1. / kRttK), kRttK) /
        std::pow(1200., kRttK - 1.);
    static const double kFactor17 =
        kRttK * std::pow(std::tgamma(1. + 1. / kRttK), kRttK) /
        std::pow(1920., kRttK - 1.);
    static const double kFactors[18] = {0.,       kFactor1, kFactor2, 0., 0.,
                                        kFactor5, 0.,       0.,       0., 0.,
                                        0.,       kFactor11, 0.,      0., 0.,
                                        0.,       0.,       kFactor17};

    const double prevTargetDouble = prevTarget.getdouble();
    const double powLimitDouble =
        UintToArith256(consensusParams.powLimit).getdouble();
    double minTarget = std::numeric_limits<double>::infinity();
    for (size_t i : {1, 2, 5, 11, 17}) {
        const int64_t diffTime =
            std::max<int64_t>(1, now - prev_header_received_time[i]);
        const double target =
            prevTargetDouble * kFactors[i] * std::pow(double(diffTime), kRttK - 1.);
        minTarget = std::min(minTarget, target);
    }
    arith_uint256 nextTarget = arith_uint256::fromDouble(minTarget);
    if (minTarget < 1. || minTarget > powLimitDouble ||
        nextTarget > UintToArith256(consensusParams.powLimit)) {
        return std::nullopt;
    }
    return nextTarget.GetCompact();
}
} // namespace

// One formula: what the block index gives, what a snapshot of it gives and
// what getblocktemplate's own copy gave are the same target for the same
// parent, receive times and clock.
BOOST_AUTO_TEST_CASE(rtt_one_formula) {
    const Consensus::Params &consensusParams = Params().GetConsensus();
    FastRandomContext rng{/*fDeterministic=*/true};
    const int64_t base = 1'800'000'000;

    size_t with_value = 0, without_value = 0;
    for (int round = 0; round < 20000; ++round) {
        // A chain of 1 to 30 blocks, the parent first.
        const size_t length = 1 + rng.randrange(30);
        std::vector<CBlockIndex> blocks(length);
        // Receive times go back from the parent's by gaps from a second to
        // an hour; one in eight rounds has a block read from disk.
        int64_t received = base - rng.randrange(600);
        for (size_t i = 0; i < length; ++i) {
            blocks[i].nHeight = int(length - 1 - i);
            blocks[i].pprev = i + 1 < length ? &blocks[i + 1] : nullptr;
            blocks[i].nTimeReceived = received;
            received -= rng.randrange(8) == 0 ? rng.randrange(3600)
                                              : rng.randrange(240);
        }
        if (rng.randrange(8) == 0) {
            blocks[rng.randrange(length)].nTimeReceived = 0;
        }
        const arith_uint256 prevTarget =
            UintToArith256(consensusParams.powLimit) >> rng.randrange(200);
        blocks[0].nBits = prevTarget.GetCompact();
        const int64_t now = rng.randrange(64) == 0
                                ? 0
                                : base - 10 + int64_t(rng.randrange(2000));

        const RTTHeaderReceivedTimes times =
            GetRTTHeaderReceivedTimes(&blocks[0]);
        // The times are those of the chain, zero where it has no block.
        const CBlockIndex *index = &blocks[0];
        for (size_t i = 1; i < 18; ++i) {
            BOOST_REQUIRE_EQUAL(times[i], index ? index->nTimeReceived : 0);
            index = index ? index->pprev : nullptr;
        }

        const auto from_index =
            GetNextRTTWorkRequired(&blocks[0], now, consensusParams);
        const auto from_times = GetNextRTTWorkRequired(blocks[0].nBits, times,
                                                       now, consensusParams);
        const auto reference = ReferenceRTTWorkRequired(
            blocks[0].nHeight, blocks[0].nBits, times, now, consensusParams);
        BOOST_REQUIRE(from_index == from_times);
        BOOST_REQUIRE(from_index == reference);
        ++(from_index ? with_value : without_value);
    }
    // Both outcomes were exercised.
    BOOST_CHECK_GT(with_value, 1000U);
    BOOST_CHECK_GT(without_value, 1000U);
}

// The policy enforces exactly GetRTTWorkRequiredForBlock: a block passes when
// that gives no target or its hash meets the target, and fails otherwise.
// Whoever asks that function before submitting a block is never parked for
// its real time target.
//
// And the node's decision is what it was when the minimum difficulty
// exemption was a condition in ConnectTip around the policy, on every
// network's parameters, for exempt blocks and for the rest.
BOOST_AUTO_TEST_CASE(rtt_policy_is_the_shared_rule) {
    FastRandomContext rng{/*fDeterministic=*/true};
    const int64_t base = 1'800'000'000;
    gArgs.ForceSetArg("-enablertt", "1");

    for (const auto chain_type :
         {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto chainParams = CreateChainParams(*m_node.args, chain_type);
        const Consensus::Params &consensusParams = chainParams->GetConsensus();
        const bool min_difficulty =
            consensusParams.fPowAllowMinDifficultyBlocks;
        size_t passed = 0, failed = 0, exempt = 0, exempt_saved = 0;
        for (int round = 0; round < 20000; ++round) {
            // blocks[0] is the block, blocks[1] its parent.
            std::vector<CBlockIndex> blocks(19);
            int64_t received = base;
            for (size_t i = 1; i < blocks.size(); ++i) {
                blocks[i - 1].pprev = &blocks[i];
                blocks[i].nTimeReceived = received;
                blocks[i].nTime = base;
                received -= rng.randrange(240);
            }
            const arith_uint256 prevTarget =
                UintToArith256(consensusParams.powLimit) >> rng.randrange(64);
            blocks[1].nBits = prevTarget.GetCompact();
            // The block: found some seconds after its parent, its header
            // time sometimes late enough for the minimum difficulty rule,
            // its hash somewhere up to its parent's target.
            blocks[0].nTimeReceived = base + rng.randrange(100);
            blocks[0].nTime = base + rng.randrange(480);
            const BlockHash hash{
                ArithToUint256(prevTarget >> rng.randrange(6))};
            blocks[0].phashBlock = &hash;
            const bool enabled = rng.randrange(16) != 0;
            gArgs.ForceSetArg("-enablertt", enabled ? "1" : "0");

            // The decision as ConnectTip and the policy used to make it
            // between them, written out.
            const bool late = blocks[0].GetBlockTime() >
                              blocks[1].GetBlockTime() +
                                  2 * consensusParams.nPowTargetSpacing;
            const bool was_exempt = min_difficulty && late;
            bool was_allowed = true;
            if (!was_exempt && enabled) {
                const auto formula = GetNextRTTWorkRequired(
                    &blocks[1], blocks[0].GetHeaderReceivedTime(),
                    consensusParams);
                was_allowed = !formula ||
                              CheckProofOfWork(hash, *formula, consensusParams);
            }

            BlockPolicyValidationState state;
            BOOST_REQUIRE_EQUAL(RTTPolicy(consensusParams, blocks[0])(state),
                                was_allowed);

            // The shared function says the same.
            const auto target = GetRTTWorkRequiredForBlock(
                consensusParams, &blocks[1], blocks[0].GetBlockTime(),
                blocks[0].GetHeaderReceivedTime());
            BOOST_REQUIRE_EQUAL(
                !target || CheckProofOfWork(hash, *target, consensusParams),
                was_allowed);
            BOOST_REQUIRE_EQUAL(
                RTTAppliesAtBlockTime(consensusParams,
                                      blocks[0].GetBlockTime(),
                                      blocks[1].GetBlockTime()),
                !was_exempt);

            ++(was_allowed ? passed : failed);
            if (was_exempt) {
                BOOST_REQUIRE(!target);
                ++exempt;
                // An exempt block the formula alone would have failed.
                const auto formula = GetNextRTTWorkRequired(
                    &blocks[1], blocks[0].GetHeaderReceivedTime(),
                    consensusParams);
                if (enabled && formula &&
                    !CheckProofOfWork(hash, *formula, consensusParams)) {
                    ++exempt_saved;
                }
            }
        }
        // Each case came up: blocks the policy passes, blocks it fails,
        // and, where there is an exemption, blocks only it lets through.
        BOOST_CHECK_GT(passed, 500U);
        BOOST_CHECK_GT(failed, 500U);
        BOOST_CHECK_EQUAL(exempt > 500, min_difficulty);
        BOOST_CHECK_EQUAL(exempt_saved > 100, min_difficulty);
    }
    gArgs.ClearForcedArg("-enablertt");
}

BOOST_AUTO_TEST_SUITE_END()
