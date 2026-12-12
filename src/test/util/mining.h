// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MINING_H
#define BITCOIN_TEST_UTIL_MINING_H

#include <consensus/amount.h>
#include <node/miner.h>

#include <cstdint>
#include <memory>
#include <string>

struct BlockHash;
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

void createCoinbaseAndMerkleRoot(CBlock *pblock, const CBlockIndex *pindexPrev);

/**
 * Subsidy of a block built on the block with this hash at this height, read
 * from the state the test recorded for that parent (RecordV2BlockState). For
 * branches a test builds before the node has processed the parent, where
 * GetBlockSubsidy has no block index to ask. The parent's state must be held.
 */
Amount SubsidyOnRecordedParent(const BlockHash &parent_hash,
                               uint64_t parent_height);

#endif // BITCOIN_TEST_UTIL_MINING_H
