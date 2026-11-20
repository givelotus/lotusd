// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow/pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <common/system.h>
#include <consensus/params.h>
#include <pow/aserti32d.h>
#include <primitives/blockhash.h>
#include <lotus_v2/asert_candidate.h>
#include <lotus_v2/header.h>

#include <cstring>
#include <vector>

uint32_t GetNextWorkRequired(const CBlockIndex *pindexPrev,
                             const CBlockHeader *pblock,
                             const CChainParams &chainParams) {
    // GetNextWorkRequired should never be called on the genesis block
    assert(pindexPrev != nullptr);

    const Consensus::Params &params = chainParams.GetConsensus();

    // Special rule for regtest: we never retarget.
    if (params.fPowNoRetargeting) {
        return pindexPrev->nBits;
    }

    // P04: every block after genesis is ASERT anchored at the genesis target
    // T0 and time t0, with drift = parent.time - t0 - spacing * parent.height.
    // Block one is not special: on schedule it keeps T0. There is no
    // minimum-difficulty exception on any network.
    const CBlockIndex *genesis = pindexPrev->GetAncestor(0);
    assert(genesis != nullptr);
    const lotus::v2::AsertInteger pow_limit{"0x" + params.powLimit.GetNumericHex()};
    const auto genesis_target =
        lotus::v2::DecodeCompactTarget(genesis->nBits, pow_limit);
    assert(genesis_target);
    assert(genesis->GetBlockTime() >= 0 && pindexPrev->GetBlockTime() >= 0);
    const auto required = lotus::v2::RequiredAsertCandidateBits(
        params.nDAAHalfLife, params.nPowTargetSpacing, *genesis_target,
        uint64_t(genesis->GetBlockTime()), pow_limit,
        {uint64_t(pindexPrev->GetBlockTime()), uint64_t(pindexPrev->nHeight)});
    assert(required);
    return required->bits;
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params &params,
                                   int64_t height, uint32_t old_nbits,
                                   uint32_t new_nbits) {
    if (params.fPowAllowMinDifficultyBlocks) {
        return true;
    }

    // Keeping the same difficulty as the prev block is always permitted,
    // assuming the initial difficulty was valid, so bail out early.
    // The initial difficulty is valid because we start from the genesis block
    // and we stop calling this function as soon as it returns false.
    // This avoids further computation for most blocks prior to the BCH fork.
    if (old_nbits == new_nbits) {
        return true;
    }

    arith_uint256 observed_new_target;
    // Check [0, powLimit] range.
    if (!NBitsToTarget(params, new_nbits, observed_new_target)) {
        return false;
    }

    // ASERT allows any difficulty transition.
    return true;
}

bool CheckProofOfWork(const BlockHash &hash, uint32_t nBits,
                      const Consensus::Params &params) {
    if (!params.hashGenesisBlock.IsNull() && hash == params.hashGenesisBlock) {
        return true;
    }

    lotus::v2::Hash pow_limit{};
    std::memcpy(pow_limit.data(), params.powLimit.begin(), 32);
    lotus::v2::Hash target{};
    if (!lotus::v2::DecodeTarget(nBits, pow_limit, target)) {
        return false;
    }

    lotus::v2::Hash block_id{};
    std::memcpy(block_id.data(), hash.begin(), 32);
    return lotus::v2::MeetsTarget(block_id, target);
}

bool NBitsToTarget(const Consensus::Params &params, uint32_t nBits,
                   arith_uint256 &target) {
    bool fNegative;
    bool fOverflow;

    target.SetCompact(nBits, &fNegative, &fOverflow);

    return !(fNegative || target == 0 || fOverflow ||
             target > UintToArith256(params.powLimit));
}

std::optional<std::string> V2NetworkStartupError(const CChainParams &params) {
    const std::vector<std::string> unset =
        lotus::v2::UnsetMonetaryConstants(params.V2Monetary());
    if (!unset.empty()) {
        std::string names;
        for (const std::string &name : unset) {
            names += (names.empty() ? "" : ", ") + name;
        }
        return "Lotus V2 " + params.GetChainTypeString() +
               " can't run yet: its consensus constants " + names +
               " are not set.";
    }
    // The genesis block id commits to its network's chain id.
    const ScopedV2ChainId scoped_chain_id(params.V2ChainId());
    const CBlock &genesis = params.GenesisBlock();
    // Without CheckProofOfWork's exemption for the genesis block itself.
    Consensus::Params consensus = params.GetConsensus();
    consensus.hashGenesisBlock = BlockHash{};
    if (!CheckProofOfWork(genesis.GetHash(), genesis.nBits, consensus)) {
        return "Lotus V2 " + params.GetChainTypeString() +
               " can't run yet: its genesis block has not been mined.";
    }
    return std::nullopt;
}
