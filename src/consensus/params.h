// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <lotus_v2/sparse_state.h>
#include <consensus/amount.h>
#include <primitives/blockhash.h>
#include <script/script.h>
#include <uint256.h>

#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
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
 * The block size rule (consensus).
 *
 * The largest size a block may declare is
 *
 *     max(floor, multiplier * median)
 *
 * where median is the lower median of `window` values: the sizes declared
 * by the headers of the previous `window` blocks on the block's own chain.
 * The window always has `window` slots. A block at a height below `window`
 * has fewer earlier blocks than slots, and each slot before the genesis
 * block counts as size 0. So the limit of the genesis block is the floor,
 * and the limit cannot leave the floor before more than half of the slots
 * hold a block: with a window of 5,040, not before height 2,521, however
 * large the first blocks are.
 *
 * The lower median of n values sorted ascending is the one at index
 * (n - 1) / 2, counting from zero with integer division: the middle one
 * when n is odd, the smaller of the two middle ones when n is even. No
 * average is taken, so the arithmetic is exact. The product saturates at
 * the largest 64-bit value, which is also the largest size a header can
 * declare.
 *
 * The rule reads headers only, and only those before the block, so every
 * node computes the same limit for the same block whatever its own tip is.
 */
struct BlockSizeLimitParams {
    //! The limit is never below this many bytes.
    uint64_t floor{32'000'000};
    //! The limit is this many times the median.
    uint64_t multiplier{4};
    //! How many previous blocks the median is taken over.
    uint32_t window{5040};

    friend bool operator==(const BlockSizeLimitParams &,
                           const BlockSizeLimitParams &) = default;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    BlockHash hashGenesisBlock;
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

    /**
     * Block height at which the Part B SHRINCS opcode soft fork
     * (CHECKSHRINCS 0xfb / CHECKSHRINCSVERIFY 0xfc) becomes active.
     * Unset (std::nullopt) on mainnet and testnet until BIP 363 reaches
     * Complete status and a release gives at least 6 months' notice.
     */
    std::optional<int> shrincsActivationHeight;

    /** Whether a quarter of each coinbase goes to the staking reward winner. */
    bool enableStakingRewards;

    /**
     * Whether a quarter of each coinbase goes to the treasury: the slate
     * stakers voted through Avalanche, or defaultTreasuryOutputs when there
     * is no quorum or no vote.
     */
    bool enableTreasury{false};

    /** The block size rule. */
    BlockSizeLimitParams blockSizeLimit;

    /**
     * The network's default treasury slate: each payee, named by the native
     * script it is paid through, with its relative weight.
     */
    std::vector<std::pair<CScript, uint32_t>> defaultTreasuryOutputs;

    /**
     * Where the built-in mining pool pays its fee unless its operator names
     * another destination, as a native payee script. A setting of its own:
     * the treasury's destination can change by vote and this does not. Each
     * network sets it and the default treasury slate from one constant.
     */
    CScript defaultPoolFeeScript;

    /**
     * Avalanche policy, not consensus, on this network: the smallest stake a
     * proof may hold, how many confirmations a stake needs, and the total
     * stake a usable quorum needs, as an amount and as thousandths of the
     * issued supply, and how many connected avalanche nodes it needs.
     */
    Amount avalancheStakeDust;
    int avalancheStakeMaturity;
    Amount avalancheMinQuorumStake;
    uint64_t avalancheMinQuorumSupplyPermille;
    uint32_t avalancheMinQuorumNodes;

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
     * Accept transactions of the inherited versions 1 and 2, coinbases
     * included, after genesis. Regtest only: the inherited test suite mines
     * and spends legacy coins. Elsewhere every transaction is version 7, so
     * no legacy coin can exist.
     */
    // INHERITED-FORMAT-ONLY: the consensus switch that admits version 1 and 2
    // transactions, set on regtest only. It is deleted with the inherited
    // format.
    bool allowLegacyTransactions{false};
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
