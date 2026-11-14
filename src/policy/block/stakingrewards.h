// Copyright (c) 2023 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_BLOCK_STAKINGREWARDS_H
#define BITCOIN_POLICY_BLOCK_STAKINGREWARDS_H

#include <consensus/amount.h>
#include <policy/block/parkingpolicy.h>

class CBlock;
class CBlockIndex;

namespace Consensus {
struct Params;
}

namespace avalanche {
class Processor;
}

/**
 * Percentage of the coinbase share basis (V2CoinbaseClaim) sent to the staking
 * reward winner (25%).
 */
static constexpr int STAKING_REWARD_RATIO = 25;

/**
 * Parks a block whose coinbase doesn't pay a staking reward winner its share:
 * STAKING_REWARD_RATIO percent of shareBasis (V2CoinbaseClaim). A share below
 * the dust limit stays with the miner.
 */
class StakingRewardsPolicy : public ParkingPolicy {
private:
    const avalanche::Processor &m_avalanche;
    const CBlock &m_block;
    const Amount m_shareBasis;
    const Consensus::Params &m_consensusParams;
    const CBlockIndex &m_blockIndex;

public:
    StakingRewardsPolicy(const avalanche::Processor &avalanche,
                         const Consensus::Params &consensusParams,
                         const CBlockIndex &blockIndex, const CBlock &block,
                         const Amount &shareBasis)
        : m_avalanche(avalanche), m_block(block), m_shareBasis(shareBasis),
          m_consensusParams(consensusParams), m_blockIndex(blockIndex) {}

    StakingRewardsPolicy(const avalanche::Processor &avalanche,
                         const CBlockIndex &blockIndex, const CBlock &block,
                         const Consensus::Params &consensusParams,
                         const Amount &shareBasis)
        : m_avalanche(avalanche), m_block(block), m_shareBasis(shareBasis),
          m_consensusParams(consensusParams), m_blockIndex(blockIndex) {}

    bool operator()(BlockPolicyValidationState &state) override;
};

/** The staking winner's share of a block with the given share basis. */
Amount GetStakingRewardsAmount(const Amount &shareBasis);
bool IsStakingRewardsActivated(const Consensus::Params &params,
                               const CBlockIndex *pprev);

#endif // BITCOIN_POLICY_BLOCK_STAKINGREWARDS_H
