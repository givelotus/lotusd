// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config.h>


GlobalConfig::GlobalConfig() : useCashAddr(false) {}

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
