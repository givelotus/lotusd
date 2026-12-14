// Copyright (c) 2025 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockfitter.h>

#include <common/args.h>
#include <config.h>
#include <consensus/consensus.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <lotus_v2/header.h>
#include <lotus_v2/monetary.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <util/moneystr.h>

#include <algorithm>
#include <limits>

namespace node {

BlockFitter::Options::Options()
    : nBlockSizeLimit(Consensus::BlockSizeLimitParams{}.floor),
      blockMinFeeRate(DEFAULT_BLOCK_MIN_TX_FEE_PER_KB) {}

BlockFitter::BlockFitter(const Options &options)
    : m_configured_max_generated_block_size{options.nMaxGeneratedBlockSize} {
    blockMinFeeRate = options.blockMinFeeRate;
    setBlockSizeLimit(options.nBlockSizeLimit);
    resetBlock();
}

uint64_t BlockFitter::CoinbaseAndHeaderSize() {
    return lotus::v2::HEADER_SIZE + BLOCK_TX_COUNT_SIZE +
           BlockFramedTxSize(lotus::v2::MAX_COINBASE_BYTES);
}

void BlockFitter::setBlockSizeLimit(uint64_t block_size_limit) {
    // No smaller than an empty block and no larger than the limit.
    const uint64_t least{CoinbaseAndHeaderSize()};
    const uint64_t most{std::max(block_size_limit, least)};
    nMaxGeneratedBlockSize = std::clamp(
        m_configured_max_generated_block_size.value_or(most), least, most);
    // Calculate the max consensus sigchecks for this block.
    // Allow the full amount of signature check operations in lieu of a separate
    // config option. (We are mining relayed transactions with validity cached
    // by everyone else, and so the block will propagate quickly, regardless of
    // how many sigchecks it contains.)
    nMaxGeneratedBlockSigChecks =
        GetMaxBlockSigChecksCount(nMaxGeneratedBlockSize);
    // The script cost budget follows the same size.
    nMaxGeneratedBlockScriptCost =
        GetMaxBlockScriptCost(nMaxGeneratedBlockSize);
}

void ApplyArgsManOptions(const ArgsManager &args, const Config &config,
                         BlockFitter::Options &options) {
    // A block is built up to the block size limit unless -blockmaxsize
    // asks for less.
    options.nBlockSizeLimit =
        config.GetChainParams().GetConsensus().blockSizeLimit.floor;
    if (const auto max_size{args.GetIntArg("-blockmaxsize")}) {
        options.nMaxGeneratedBlockSize = uint64_t(std::max<int64_t>(*max_size, 0));
    }

    Amount n = Amount::zero();
    if (gArgs.IsArgSet("-blockmintxfee") &&
        ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n)) {
        options.blockMinFeeRate = CFeeRate(n);
    }
}

static BlockFitter::Options ConfiguredOptions(const Config &config) {
    BlockFitter::Options options;
    ApplyArgsManOptions(gArgs, config, options);
    return options;
}

BlockFitter::BlockFitter(const Config &config)
    : BlockFitter(ConfiguredOptions(config)) {}

void BlockFitter::resetBlock() {
    // The header, the count and room for the largest coinbase.
    nBlockSize = CoinbaseAndHeaderSize();
    nBlockSigChecks = COINBASE_RESERVED_SIGCHECKS;
    // A coinbase reveals no script.
    nBlockScriptCost = 0;

    // These counters do not include coinbase tx.
    nBlockTx = 0;
    nFees = Amount::zero();
}

uint64_t BlockFitter::ScriptCost(const CTransaction &tx) {
    return V2TransactionScriptCost(tx).value_or(
        std::numeric_limits<uint64_t>::max());
}

void BlockFitter::addTx(size_t txSize, int64_t txSigChecks,
                        uint64_t txScriptCost, Amount txFee) {
    nBlockSize += BlockFramedTxSize(txSize);
    ++nBlockTx;
    nBlockSigChecks += txSigChecks;
    nBlockScriptCost += txScriptCost;
    nFees += txFee;
}

void BlockFitter::removeTxUnchecked(size_t txSize, int64_t txSigChecks,
                                    uint64_t txScriptCost, Amount txFee) {
    nBlockSize -= BlockFramedTxSize(txSize);
    nBlockSigChecks -= txSigChecks;
    nBlockScriptCost -= txScriptCost;
    nFees -= txFee;
    --nBlockTx;
}

bool BlockFitter::testTxFits(uint64_t txSize, int64_t txSigChecks,
                             uint64_t txScriptCost) const {
    // The block size limit allows a block of exactly the limit.
    if (nBlockSize + BlockFramedTxSize(txSize) > nMaxGeneratedBlockSize) {
        return false;
    }

    if (nBlockSigChecks + txSigChecks >= nMaxGeneratedBlockSigChecks) {
        return false;
    }

    if (nBlockScriptCost >= nMaxGeneratedBlockScriptCost ||
        txScriptCost >= nMaxGeneratedBlockScriptCost - nBlockScriptCost) {
        return false;
    }

    return true;
}

bool BlockFitter::isBelowBlockMinFeeRate(const CFeeRate &txFeeRate) const {
    return txFeeRate < blockMinFeeRate;
}
} // namespace node
