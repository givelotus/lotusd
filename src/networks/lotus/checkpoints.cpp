// Copyright (c) 2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/system.h>
#include <util/chaintype.h>

// The Lotus V2 networks have no history yet, so mainnet and testnet have no
// checkpoints. Regtest checkpoints its genesis block.
static CCheckpointData mainNetCheckpointData = {.mapCheckpoints = {}};

static CCheckpointData testNetCheckpointData = {.mapCheckpoints = {}};

static CCheckpointData regTestCheckpointData = {
    .mapCheckpoints = {
        {0, *BlockHash::FromHex("277e17de944fb12c7908b04cb1c7013957cdc9dbd05"
                                "92f9d711f7a88c380fe1d")},
    }};

const CCheckpointData &CheckpointData(const ChainType chain) {
    switch (chain) {
        case ChainType::MAIN:
            return mainNetCheckpointData;
        case ChainType::TESTNET:
            return testNetCheckpointData;
        case ChainType::REGTEST:
            return regTestCheckpointData;
    }
    throw std::invalid_argument(
        strprintf("%s: Invalid ChainType value", __func__));
}
