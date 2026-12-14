// Copyright (c) 2025 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_BLOCKFITTER_H
#define BITCOIN_NODE_BLOCKFITTER_H

#include <consensus/amount.h>
#include <feerate.h>

#include <cstdint>
#include <optional>

class ArgsManager;
class Config;
class CTransaction;

namespace node {
/** Check for block limits when adding transactions */
class BlockFitter {
    // Configuration parameters for the block size
    //! -blockmaxsize, if the operator gave one.
    std::optional<uint64_t> m_configured_max_generated_block_size;
    uint64_t nMaxGeneratedBlockSize;
    uint64_t nMaxGeneratedBlockSigChecks;
    uint64_t nMaxGeneratedBlockScriptCost;
    CFeeRate blockMinFeeRate{Amount::zero()};

public:
    /**
     * The bytes of a block besides its other transactions, as the block size
     * limit counts them: the header, the transaction count and the coinbase,
     * framed, at the largest size consensus allows a coinbase
     * (lotus::v2::MAX_COINBASE_BYTES). A coinbase's payees are the miner's,
     * so what fits beside the largest coinbase fits beside any. A block
     * starts here.
     */
    static uint64_t CoinbaseAndHeaderSize();
    static constexpr uint64_t COINBASE_RESERVED_SIGCHECKS{100};

    // Information on the current status of the block
    uint64_t nBlockSize;
    uint64_t nBlockTx;
    uint64_t nBlockSigChecks;
    // What the block's scripts are charged so far (V2TransactionScriptCost).
    uint64_t nBlockScriptCost;
    Amount nFees;

    struct Options {
        Options();
        //! The consensus block size limit of the block being built. The
        //! assembler sets the real one for the block's parent
        //! (setBlockSizeLimit); this is where a fitter starts.
        uint64_t nBlockSizeLimit;
        //! The largest block to build (-blockmaxsize). Unset: build up to
        //! the block size limit.
        std::optional<uint64_t> nMaxGeneratedBlockSize;
        CFeeRate blockMinFeeRate{Amount::zero()};
    };

    BlockFitter(const Options &options);
    /** The operator's options, starting from the chain's floor. */
    BlockFitter(const Config &config);

    /**
     * Build for a block whose consensus size limit is this (the block size
     * rule, BlockManager::NextBlockSizeLimit). The block built is as large
     * as the limit allows unless -blockmaxsize asks for less.
     */
    void setBlockSizeLimit(uint64_t block_size_limit);

    uint64_t getMaxGeneratedBlockSize() const { return nMaxGeneratedBlockSize; }

    /** Clear the block's state and prepare for assembling a new block */
    void resetBlock();

    /**
     * What a transaction counts toward the block's script cost budget. A
     * transaction that has no cost counts as more than any block holds, so
     * it never fits.
     */
    static uint64_t ScriptCost(const CTransaction &tx);

    /** Account for this tx */
    void addTx(size_t txSize, int64_t txSigChecks, uint64_t txScriptCost,
               Amount txFee);
    /**
     * Remove accounting for this tx. No check is done that the tx was
     * previously added to the block fitter.
     */
    void removeTxUnchecked(size_t txSize, int64_t txSigChecks,
                           uint64_t txScriptCost, Amount txFee);

    /** Test if a new Tx would "fit" in the block */
    bool testTxFits(uint64_t txSize, int64_t txSigChecks,
                    uint64_t txScriptCost) const;

    /* Check if the tx feerate is enough to be included in the block */
    bool isBelowBlockMinFeeRate(const CFeeRate &txFeeRate) const;
};

/** Apply options from ArgsManager to BlockFitter options. */
void ApplyArgsManOptions(const ArgsManager &args, const Config &config,
                         BlockFitter::Options &options);
} // namespace node

#endif // BITCOIN_NODE_BLOCKFITTER_H
