// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MINING_H
#define BITCOIN_TEST_UTIL_MINING_H

#include <node/miner.h>

#include <cstdint>
#include <memory>
#include <string>

class CBlock;
class CBlockIndex;
class Config;
class CScript;
class CTxIn;
namespace node {
struct NodeContext;
} // namespace node

/** Returns the generated coin */
CTxIn MineBlock(const Config &config, const node::NodeContext &,
                const CScript &coinbase_scriptPubKey);

/** Prepare a block to be mined */
std::shared_ptr<CBlock> PrepareBlock(const Config &config,
                                     const node::NodeContext &node,
                                     const CScript &coinbase_scriptPubKey);
std::shared_ptr<CBlock>
PrepareBlock(const Config &config, const node::NodeContext &node,
             const CScript &coinbase_scriptPubKey,
             const node::BlockAssembler::Options &assembler_options);

/** RPC-like helper function, returns the generated coin */
CTxIn generatetoaddress(const Config &config, const node::NodeContext &,
                        const std::string &address);

/**
 * Lower the coinbase output at payee_index so the coinbase leaves the block's
 * required underclaim. The fees aren't known here, so each other transaction
 * is taken to pay only its fee floor: real fees are at least that, and only
 * raise the limit. A parent with no recorded native state, such as an
 * unconnected side-branch block, leaves the coinbase unchanged.
 */
void FitCoinbaseToFeeFloors(CMutableTransaction &coinbase, size_t payee_index,
                            const CBlock &block, const BlockHash &parent);

void createCoinbaseAndMerkleRoot(CBlock *pblock, const CBlockIndex *pindexPrev,
                                 uint64_t nExcessiveBlockSize);

#endif // BITCOIN_TEST_UTIL_MINING_H
