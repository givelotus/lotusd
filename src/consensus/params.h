// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <lotus_v2/sparse_state.h>
#include <primitives/blockhash.h>
#include <script/script.h>
#include <uint256.h>

#include <chrono>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace Consensus {

enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with
    // DeploymentPos
    DEPLOYMENT_P2SH = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_HEIGHTINCB,
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
};

constexpr bool ValidDeployment(BuriedDeployment dep) {
    return dep <= DEPLOYMENT_CSV;
}

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    BlockHash hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Block height at which BIP16 becomes active */
    int BIP16Height;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    BlockHash BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;

    /** Enable or disable the miner fund by default */
    bool enableMinerFund;

    /** Enable or disable the staking rewards by default */
    bool enableStakingRewards;

    /** Enable or disable the default node-developer treasury slate by default */
    bool enableDefaultTreasury{false};

    /**
     * Built-in default node-developer treasury destinations and their relative
     * weights (basis points or arbitrary positive weights).
     */
    std::vector<std::pair<CScript, uint32_t>> defaultTreasuryOutputs;

    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    /**
     * Accept a block whose V2 hashStateRoot is null without checking it.
     * Regtest only: blocks built by the functional test framework cannot
     * compute the state root. -strictstateroot turns it off.
     */
    bool allowNullStateRoot{false};
    /**
     * How long a coin lives before it expires (lotus_v2/sparse_state.h). A
     * compiled value of the network, as every parameter here; SelectParams
     * installs it for the coin lifespan functions.
     */
    lotus::v2::UtxoLifespanParams utxoLifespan{lotus::v2::MAIN_UTXO_LIFESPAN};
    /**
     * Accept a legacy coinbase (version 1 or 2, BIP34 height in scriptSig)
     * after genesis. Regtest only: the inherited test suite mines and spends
     * legacy coinbases. Elsewhere every coinbase after genesis is version 7.
     */
    bool allowLegacyCoinbase{false};
    bool fPowNoRetargeting;
    int64_t nDAAHalfLife;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::chrono::seconds PowTargetSpacing() const {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const {
        return nPowTargetTimespan / nPowTargetSpacing;
    }
    uint256 nMinimumChainWork;
    BlockHash defaultAssumeValid;

    int DeploymentHeight(BuriedDeployment dep) const {
        switch (dep) {
            case DEPLOYMENT_P2SH:
                return BIP16Height;
            case DEPLOYMENT_HEIGHTINCB:
                return BIP34Height;
            case DEPLOYMENT_CLTV:
                return BIP65Height;
            case DEPLOYMENT_DERSIG:
                return BIP66Height;
            case DEPLOYMENT_CSV:
                return CSVHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
