// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MINER_H
#define BITCOIN_NODE_MINER_H

#include <common/args.h>
#include <consensus/amount.h>
#include <kernel/mempool_entry.h>
#include <node/blockfitter.h>
#include <primitives/block.h>
#include <txmempool.h>

#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index_container.hpp>

#include <cstdint>
#include <memory>
#include <optional>

class CBlockIndex;
class CChainParams;
class Config;
class CScript;

namespace Consensus {
struct Params;
}

namespace avalanche {
class Processor;
}

namespace node {
static const bool DEFAULT_PRINTPRIORITY = false;
/**
 * Default version of the coinbase transactions this node builds. 1 and 2 are
 * legacy coinbases, valid only where Consensus::Params::allowLegacyCoinbase
 * (regtest); -coinbaseversion selects one there.
 */
static constexpr uint32_t DEFAULT_COINBASE_VERSION = 7;

/** Whether v is a coinbase version this node can build: 1, 2 or 7. */
constexpr bool IsCoinbaseVersion(uint32_t v) {
    return v == 1 || v == 2 || v == 7;
}

/**
 * A coinbase for the block at nHeight after prev_block, with no outputs.
 * Version 7: the V2 coinbase input, committing to the parent and height.
 * Version 1 or 2: a legacy coinbase, null prevout and a BIP34 scriptSig
 * "nHeight OP_0".
 */
CMutableTransaction CreateCoinbaseShell(uint32_t version,
                                        const BlockHash &prev_block,
                                        int nHeight);

/**
 * Set explicitly typed coinbase outputs. Native coinbases require native
 * outputs; legacy coinbases require legacy outputs. This never translates
 * a legacy script into a native program. Legacy-only reward configurations
 * fail closed until a native policy is explicitly specified.
 */
void SetCoinbaseOutputs(CMutableTransaction &coinbase,
                        const std::vector<CTxOut> &outputs);

/**
 * The coinbase input's script: the coinbase data of a version 7 coinbase, the
 * scriptSig of a legacy one.
 */
CScript GetCoinbaseScript(const CTransaction &coinbase);
CScript GetCoinbaseScript(const CMutableTransaction &coinbase);

/** Set the coinbase input's script (see GetCoinbaseScript). */
void SetCoinbaseScript(CMutableTransaction &coinbase, const CScript &script);

/** Pad the coinbase input so that the transaction is MIN_TX_SIZE bytes. */
void PadCoinbaseToMinSize(CMutableTransaction &coinbase);

/**
 * Half of a block's fees burn, and its coinbase leaves at least max(K,
 * R - the burned fees) of its entitlement unclaimed. Lower the output at
 * payee_index by whatever the finished coinbase claims beyond that limit. A
 * native output's size doesn't depend on its value, so the limit holds after.
 * Throws std::runtime_error if that output is too small to give way.
 */
void FitCoinbaseToClaimLimit(CMutableTransaction &coinbase, size_t payee_index,
                             std::span<const CTransactionRef> transactions,
                             std::span<const Amount> tx_fees, uint32_t nBits,
                             const lotus::v2::MonetaryState &parent_mon_state,
                             size_t expired_swept_count = 0);

/** The Avalanche payees a coinbase pays, besides the miner. */
struct CoinbasePayees {
    /** The staking reward winner's script, if there is a winner. */
    std::optional<CScript> staking;
    /** The winning treasury slate's committed outputs, or none. */
    std::vector<CTxOut> treasurySlate;
};

/** The shares a coinbase pays, decided by PayCoinbaseShares. */
struct CoinbaseShares {
    V2CoinbaseClaim claim;
    /** The staking output's value, zero when the share stays with the miner. */
    Amount staking;
    /** The treasury outputs paid (ScaleTreasuryOutputs). */
    std::vector<CTxOut> treasury;
    /** The miner's value: the claim limit less the other shares. */
    Amount miner;
};

/**
 * Fill a coinbase shell (CreateCoinbaseShell) with the block's payouts: the
 * miner at vout[0], then the staking winner and the treasury slate, each its
 * share of the finished coinbase's share basis (V2CoinbaseClaim). A share
 * below the dust limit stays with the miner, who also gets the rest of the
 * claim limit, including the cleaning-crew bounty for the block's
 * expired_swept_count swept coins (V2BlockExpiredSweep). The coinbase is
 * padded to MIN_TX_SIZE. Throws std::runtime_error if no coinbase satisfies
 * the block.
 */
CoinbaseShares PayCoinbaseShares(CMutableTransaction &coinbase,
                                 const CTxOut &minerPayout,
                                 const CoinbasePayees &payees,
                                 std::span<const CTransactionRef> transactions,
                                 std::span<const Amount> tx_fees, uint32_t nBits,
                                 const lotus::v2::MonetaryState &parent_mon_state,
                                 size_t expired_swept_count);

struct CBlockTemplateEntry {
    CTransactionRef tx;
    Amount fees;
    int64_t sigChecks;

    CBlockTemplateEntry(CTransactionRef _tx, Amount _fees, int64_t _sigChecks)
        : tx(_tx), fees(_fees), sigChecks(_sigChecks) {};
};

struct CBlockTemplate {
    CBlock block;

    std::vector<CBlockTemplateEntry> entries;

    /** How the coinbase's claim is shared (PayCoinbaseShares). */
    CoinbaseShares coinbaseShares;
};

/** Generate a new block, without valid proof-of-work */
class BlockAssembler {
private:
    BlockFitter blockFitter;

    // Chain context for the block
    int nHeight;
    int64_t m_lock_time_cutoff;
    const CChainParams &chainParams;

    const CTxMemPool *const m_mempool;
    Chainstate &m_chainstate;
    const avalanche::Processor *const m_avalanche;

    const bool fPrintPriority;

    // Whether to call TestBlockValidity() at the end of CreateNewBlock().
    const bool test_block_validity;

    const bool add_finalized_txs;

    const uint32_t coinbase_version;

public:
    struct Options {
        bool fPrintPriority{DEFAULT_PRINTPRIORITY};
        bool test_block_validity{true};
        bool add_finalized_txs{false};
        uint32_t coinbase_version{DEFAULT_COINBASE_VERSION};
    };

    BlockAssembler(const Config &config, Chainstate &chainstate,
                   const CTxMemPool *mempool,
                   const avalanche::Processor *avalanche = nullptr);
    BlockAssembler(const node::BlockFitter &fitter, Chainstate &chainstate,
                   const CTxMemPool *mempool,
                   const avalanche::Processor *avalanche = nullptr);
    BlockAssembler(const node::BlockFitter &fitter, Chainstate &chainstate,
                   const CTxMemPool *mempool, const Options &options,
                   const avalanche::Processor *avalanche = nullptr);

    /** Legacy payout script overload; rejected for native coinbase version 7. */
    std::unique_ptr<CBlockTemplate>
    CreateNewBlock(const CScript &scriptPubKeyIn);

    /** Native callers supply an explicit native policy; the reward sets value.
     */
    std::unique_ptr<CBlockTemplate> CreateNewBlock(const CTxOut &payout);

    uint64_t GetMaxGeneratedBlockSize() const {
        return blockFitter.getMaxGeneratedBlockSize();
    }

    /**
     * Add transactions from the mempool based on individual tx feerate.
     */
    void addTxs(const CTxMemPool &mempool, bool avoid_policy_inputs = false) EXCLUSIVE_LOCKS_REQUIRED(mempool.cs);

    /**
     * Add the finalized transactions to the block template
     */
    void addFinalizedTxs(const CTxMemPool &mempool)
        EXCLUSIVE_LOCKS_REQUIRED(mempool.cs);

    // The constructed block template
    std::unique_ptr<CBlockTemplate> pblocktemplate;

    static std::optional<int64_t> m_last_block_num_txs;
    static std::optional<int64_t> m_last_block_size;

private:
    // utility functions
    /** Clear the block's state and prepare for assembling a new block */
    void resetBlock();
    /** Add a tx to the block */
    void AddToBlock(const CTxMemPoolEntryRef &entry);

    void BuildIndexedTemplate(const CTxOut &payout, CBlockIndex &parent)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    // Methods for how to add transactions to a block.

    /// Check the transaction for finality and its fee against the consensus
    /// floor before adding to block
    bool CheckTx(const CTransaction &tx, Amount fee) const;
    /**
     * Fill the template from the newest usable overlay the mempool's policy
     * gives. A member in neither the live pool nor the held set, or with
     * another body there, or an input that spends neither a member nor a coin
     * of the chain, makes that overlay unusable, and an older one is tried.
     * @return whether an overlay was used; otherwise nothing has changed.
     */
    bool addPolicyOverlay(const CTxMemPool &mempool, const BlockHash &tip)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, mempool.cs);
    //! This template holds the policy's overlay.
    bool m_used_policy_overlay{false};
    //! That overlay failed block validation: select ordinarily instead.
    bool m_skip_policy_overlay{false};
};

int64_t UpdateTime(CBlockHeader *pblock, const CChainParams &chainParams,
                   const CBlockIndex *pindexPrev, int64_t adjustedTime);
/** Apply options from ArgsManager to BlockAssembler options. */
void ApplyArgsManOptions(const ArgsManager &args,
                         BlockAssembler::Options &options);
} // namespace node

#endif // BITCOIN_NODE_MINER_H
