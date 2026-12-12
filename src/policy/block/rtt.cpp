// Copyright (c) 2024 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/block/rtt.h>

#include <arith_uint256.h>
#include <blockindex.h>
#include <common/args.h>
#include <consensus/activation.h>
#include <consensus/params.h>
#include <logging.h>
#include <pow/pow.h>
#include <timedata.h>

#include <tinyformat.h>

#include <algorithm>
#include <cmath>
#include <limits>

bool RTTPolicy::operator()(BlockPolicyValidationState &state) {
    if (!m_blockIndex.pprev) {
        return true;
    }

    auto rttWork = GetRTTWorkRequiredForBlock(
        m_consensusParams, m_blockIndex.pprev, m_blockIndex.GetBlockTime(),
        m_blockIndex.GetHeaderReceivedTime());
    if (!rttWork.has_value()) {
        return true;
    }

    if (!CheckProofOfWork(m_blockIndex.GetBlockHash(), *rttWork,
                          m_consensusParams)) {
        return state.Invalid(
            BlockPolicyValidationResult::POLICY_VIOLATION, "policy-bad-rtt",
            strprintf(
                "Block %s at height %d violates the real time target %08x (%s "
                "> %s, time diff %ds)\n",
                m_blockIndex.GetBlockHash().ToString(), m_blockIndex.nHeight,
                *rttWork, m_blockIndex.GetBlockHash().ToString(),
                arith_uint256().SetCompact(*rttWork).ToString(),
                m_blockIndex.GetHeaderReceivedTime() -
                    m_blockIndex.pprev->GetHeaderReceivedTime()));
    }

    return true;
}

/**
 *   target(t) = target(prev_block) * RTT_CONSTANT_FACTOR * t^(RTT_K - 1)
 * Where t is the time since the previous block timestamp and RTT_K is an
 * arbitrary integer >= 1.
 * The factor is computed as:
 *   RTT_K * gamma(1 + 1/RTT_K)^RTT_K / (T^(RTT_K-1))
 * Where T is the target time between blocks, aka 120s.
 *
 * We apply this formula on a list of previous blocks so we obtain RTT for
 * various windows: 2 blocks, 5 blocks, 11 blocks and 17 blocks. The highest
 * difficulty (the lowest target) over these windows is the one that applies.
 * This is so that the target becomes more constrained as the window increases,
 * but also we have some room for the DAA to take action and let the average
 * difficulty be corrected in both directions.
 *
 * The windows are selected so they are prime numbers, skipping one between
 * successive windows. This is a best effort to avoid introducing resonant
 * frequencies due to using a series of filters. We stop at 17 blocks because
 * it makes no practical difference to go further, the selectivity of the filter
 * doesn't change by any meaningful amount anymore.
 *
 * Inspired by the research from
 * https://ledger.pitt.edu/ojs/ledger/article/download/195/187/1008
 */
static constexpr double RTT_K{6.};

static const double RTT_CONSTANT_FACTOR_1 =
    RTT_K * std::pow(std::tgamma(1. + 1. / RTT_K), RTT_K) /
    std::pow(30., RTT_K - 1.);
static const double RTT_CONSTANT_FACTOR_2 =
    RTT_K * std::pow(std::tgamma(1. + 1. / RTT_K), RTT_K) /
    std::pow(120., RTT_K - 1.);
static const double RTT_CONSTANT_FACTOR_5 =
    RTT_K * std::pow(std::tgamma(1. + 1. / RTT_K), RTT_K) /
    std::pow(480., RTT_K - 1.);
static const double RTT_CONSTANT_FACTOR_11 =
    RTT_K * std::pow(std::tgamma(1. + 1. / RTT_K), RTT_K) /
    std::pow(1200., RTT_K - 1.);
static const double RTT_CONSTANT_FACTOR_17 =
    RTT_K * std::pow(std::tgamma(1. + 1. / RTT_K), RTT_K) /
    std::pow(1920., RTT_K - 1.);
static const std::vector<double> RTT_CONSTANT_FACTOR = {
    0.,
    RTT_CONSTANT_FACTOR_1,
    RTT_CONSTANT_FACTOR_2,
    0.,
    0.,
    RTT_CONSTANT_FACTOR_5,
    0.,
    0.,
    0.,
    0.,
    0.,
    RTT_CONSTANT_FACTOR_11,
    0.,
    0.,
    0.,
    0.,
    0.,
    RTT_CONSTANT_FACTOR_17,
};

RTTHeaderReceivedTimes GetRTTHeaderReceivedTimes(const CBlockIndex *pprev) {
    RTTHeaderReceivedTimes times{};
    for (size_t i = 1; i < times.size() && pprev; i++) {
        times[i] = pprev->GetHeaderReceivedTime();
        pprev = pprev->pprev;
    }
    return times;
}

std::optional<uint32_t>
GetNextRTTWorkRequired(const CBlockIndex *pprev, int64_t now,
                       const Consensus::Params &consensusParams) {
    if (!pprev) {
        return std::nullopt;
    }
    return GetNextRTTWorkRequired(pprev->nBits,
                                  GetRTTHeaderReceivedTimes(pprev), now,
                                  consensusParams);
}

std::optional<uint32_t>
GetNextRTTWorkRequired(uint32_t prevBits,
                       const RTTHeaderReceivedTimes &prevHeaderReceivedTime,
                       int64_t now, const Consensus::Params &consensusParams) {
    if (now == 0) {
        // This block has no receive time (loaded from disk), skip RTT
        return std::nullopt;
    }

    // We look at the receive time of the past 17 blocks. We don't care about
    // the receive time of the current block.
    for (size_t i = 1; i < 18; i++) {
        if (prevHeaderReceivedTime[i] == 0) {
            // If the reception time is zero, this past block is read from the
            // disk (or there is no such block), and we have no reason to
            // apply RTT on the current block.
            return std::nullopt;
        }
    }

    arith_uint256 prevTarget;
    if (!NBitsToTarget(consensusParams, prevBits, prevTarget)) {
        return std::nullopt;
    }
    const double prevTargetDouble = prevTarget.getdouble();

    const double powLimitDouble =
        UintToArith256(consensusParams.powLimit).getdouble();
    double minTarget = std::numeric_limits<double>::infinity();
    for (size_t i : {1, 2, 5, 11, 17}) {
        // Zero (or negative) difftime are not possible, so clamp to minimum 1s
        const int64_t diffTime =
            std::max<int64_t>(1, now - prevHeaderReceivedTime[i]);

        double target = prevTargetDouble * RTT_CONSTANT_FACTOR[i] *
                        std::pow(double(diffTime), RTT_K - 1.);

        minTarget = std::min(minTarget, target);
    }

    arith_uint256 nextTarget = arith_uint256::fromDouble(minTarget);
    if (minTarget < 1. || minTarget > powLimitDouble ||
        nextTarget > UintToArith256(consensusParams.powLimit)) {
        return std::nullopt;
    }

    return nextTarget.GetCompact();
}

bool RTTAppliesAtBlockTime(const Consensus::Params &consensusParams,
                           int64_t blockTime, int64_t prevBlockTime) {
    // Special case for testnet, don't reject blocks mined with the min
    // difficulty
    return !consensusParams.fPowAllowMinDifficultyBlocks ||
           blockTime <= prevBlockTime + 2 * consensusParams.nPowTargetSpacing;
}

std::optional<uint32_t>
GetRTTWorkRequiredForBlock(const Consensus::Params &consensusParams,
                           const CBlockIndex *pprev, int64_t blockTime,
                           int64_t now) {
    if (!pprev || !isRTTEnabled(consensusParams, pprev) ||
        !RTTAppliesAtBlockTime(consensusParams, blockTime,
                               pprev->GetBlockTime())) {
        return std::nullopt;
    }
    return GetNextRTTWorkRequired(pprev, now, consensusParams);
}

bool isRTTEnabled(const Consensus::Params &params, const CBlockIndex *pprev) {
    return gArgs.GetBoolArg("-enablertt", DEFAULT_ENABLE_RTT);
}
