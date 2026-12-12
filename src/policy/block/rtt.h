// Copyright (c) 2024 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_BLOCK_RTT_H
#define BITCOIN_POLICY_BLOCK_RTT_H

#include <policy/block/parkingpolicy.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

class CBlockIndex;

namespace Consensus {
struct Params;
}

/** Default for -enablertt */
static constexpr bool DEFAULT_ENABLE_RTT{true};

class RTTPolicy : public ParkingPolicy {
private:
    const Consensus::Params &m_consensusParams;
    const CBlockIndex &m_blockIndex;

public:
    RTTPolicy(const Consensus::Params &consensusParams,
              const CBlockIndex &blockIndex)
        : m_consensusParams(consensusParams), m_blockIndex(blockIndex) {}

    bool operator()(BlockPolicyValidationState &state) override;
};

/**
 * When this node received the headers of a block's ancestors: [1] is the
 * parent, [17] the seventeenth ancestor, [0] is unused. Zero is a header with
 * no receive time (read from disk, or no such ancestor).
 */
using RTTHeaderReceivedTimes = std::array<int64_t, 18>;

/** The receive times of pprev (as [1]) and the sixteen blocks before it. */
RTTHeaderReceivedTimes GetRTTHeaderReceivedTimes(const CBlockIndex *pprev);

/**
 * The real time target formula: what the hash of a block received at `now`
 * must not exceed, given its parent's nBits and its ancestors' receive
 * times. Nothing when a receive time is missing or the result is not a
 * target below the proof of work limit. The target only grows with `now`.
 *
 * Every caller that needs the real time target gets it from here.
 */
std::optional<uint32_t>
GetNextRTTWorkRequired(uint32_t prevBits,
                       const RTTHeaderReceivedTimes &prevHeaderReceivedTime,
                       int64_t now, const Consensus::Params &consensusParams);

/**
 * Compute the real time block hash target given the previous block parameters.
 */
std::optional<uint32_t>
GetNextRTTWorkRequired(const CBlockIndex *pprev, int64_t now,
                       const Consensus::Params &consensusParams);

/**
 * Whether the policy looks at a block with this header time at all. Where
 * minimum difficulty blocks are allowed (testnet, regtest), a block whose
 * header time is more than two target spacings after its parent's is not
 * held to the real time target.
 */
bool RTTAppliesAtBlockTime(const Consensus::Params &consensusParams,
                           int64_t blockTime, int64_t prevBlockTime);

/**
 * The whole rule, as the policy enforces it: the real time target that a
 * block built on pprev with header time blockTime must meet when its header
 * is received at `now`. Nothing when the policy does not constrain it:
 * -enablertt is off, the block time exempts it, or the formula has no value.
 * The block policy, getblocktemplate and the mining pool all ask this.
 */
std::optional<uint32_t>
GetRTTWorkRequiredForBlock(const Consensus::Params &consensusParams,
                           const CBlockIndex *pprev, int64_t blockTime,
                           int64_t now);

/** Whether the RTT feature is enabled */
bool isRTTEnabled(const Consensus::Params &params, const CBlockIndex *pprev);

#endif // BITCOIN_POLICY_BLOCK_RTT_H
