// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/merkle.h>
#include <currencyunit.h>
#include <logging.h>
#include <tinyformat.h>
#include <util/chaintype.h>

#include <cassert>
#include <stdexcept>

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

void ReadChainArgs(const ArgsManager &args,
                   CChainParams::ChainOptions &options) {
    options.ecash = args.GetBoolArg("-ecash", DEFAULT_ECASH);
    // Only relevant for REGTEST
    options.fastprune = args.GetBoolArg("-fastprune", false);
    options.indexed_v2_regtest = args.GetBoolArg("-v2indexedfees", false);
    // Only relevant for REGTEST
    if (const auto blocks{args.GetIntArg("-utxominlifespan")}) {
        if (*blocks < 2 ||
            static_cast<uint64_t>(*blocks) >
                lotus::v2::UTXO_MAX_LIFESPAN_BLOCKS) {
            throw std::runtime_error(
                strprintf("-utxominlifespan must be between 2 and %u blocks",
                          lotus::v2::UTXO_MAX_LIFESPAN_BLOCKS));
        }
        options.utxo_min_lifespan_blocks = static_cast<uint64_t>(*blocks);
    }
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager &args,
                                                      const ChainType chain) {
    auto opts = CChainParams::ChainOptions{};
    ReadChainArgs(args, opts);
    if (opts.indexed_v2_regtest && chain != ChainType::REGTEST) {
        throw std::invalid_argument("-v2indexedfees requires regtest.");
    }
    switch (chain) {
        case ChainType::MAIN:
            return CChainParams::Main(opts);
        case ChainType::TESTNET:
            return CChainParams::TestNet(opts);
        case ChainType::REGTEST: {
            return CChainParams::RegTest(opts);
        }
    }
    throw std::invalid_argument(
        strprintf("%s: Invalid ChainType value", __func__));
}

void SelectParams(const ChainType chain) {
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
    SetActiveV2ChainId(globalChainParams->V2ChainId());
    lotus::v2::SetActiveV2MonetaryNetwork(globalChainParams->V2Monetary());
    lotus::v2::SetUtxoMinLifespanBlocks(
        globalChainParams->UtxoMinLifespanBlocks());
}
