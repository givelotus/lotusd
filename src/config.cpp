// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config.h>

#include <common/args.h>
#include <consensus/consensus.h> // DEFAULT_MAX_BLOCK_SIZE
#include <lotus_v2/fee_hysteresis.h>

#include <algorithm>

GlobalConfig::GlobalConfig()
    : useCashAddr(false), nMaxBlockSize(DEFAULT_MAX_BLOCK_SIZE) {}

bool GlobalConfig::SetMaxBlockSize(uint64_t maxBlockSize) {
    // Do not allow maxBlockSize to be set below historic 1MB limit
    // It cannot be equal either because of the "must be big" UAHF rule.
    if (maxBlockSize <= LEGACY_MAX_BLOCK_SIZE) {
        return false;
    }

    nMaxBlockSize = maxBlockSize;
    return true;
}

bool GlobalConfig::UsesChainBlockSizeLimit() const {
    // Any bound the operator chose replaces the rule: -excessiveblocksize,
    // -adaptiveblocksize=0, or a SetMaxBlockSize() call with another value.
    return nMaxBlockSize == DEFAULT_MAX_BLOCK_SIZE &&
           !gArgs.IsArgSet("-excessiveblocksize") &&
           gArgs.GetBoolArg("-adaptiveblocksize", true);
}

uint64_t GlobalConfig::GetMaxBlockSize() const {
    if (UsesChainBlockSizeLimit()) {
        // What GetNextBlockSizeLimit returned for the active tip, published
        // when the tip changed. Not recomputed here.
        return lotus::v2::GetGlobalFeeHysteresisController()
            .GetAdaptiveMaxBlockSize();
    }
    return nMaxBlockSize;
}

uint64_t GetBlockSizeUpperBound(const Config &config) {
    return config.UsesChainBlockSizeLimit()
               ? config.GetChainParams().GetConsensus().blockSizeLimit.ceiling
               : config.GetMaxBlockSize();
}

void GlobalConfig::SetChainParams(const CChainParams chainParamsIn) {
    chainParams.emplace(chainParamsIn);
}

const CChainParams &GlobalConfig::GetChainParams() const {
    if (chainParams) {
        return *chainParams;
    }
    return Params();
}

static GlobalConfig gConfig;

const Config &GetConfig() {
    return gConfig;
}

void GlobalConfig::SetCashAddrEncoding(bool c) {
    useCashAddr = c;
}
bool GlobalConfig::UseCashAddrEncoding() const {
    return useCashAddr;
}
