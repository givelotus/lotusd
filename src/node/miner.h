// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MINER_H
#define BITCOIN_NODE_MINER_H

#include <common/args.h>
#include <consensus/amount.h>
#include <kernel/mempool_entry.h>
#include <lotus_v2/monetary.h>
#include <node/blockfitter.h>
#include <primitives/block.h>
#include <span.h>
#include <txmempool.h>

#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index_container.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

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
class BlockManager;
struct MiningTemplateSnapshot;
static const bool DEFAULT_PRINTPRIORITY = false;
/**
 * Version of the coinbase transactions this node builds. 1 and 2 are legacy
 * coinbases, valid only on regtest, where the test setting -coinbaseversion
 * selects one; the setting does not exist on another network.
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
 * Whether a block template may be handed out (getblocktemplate,
 * getrawunsolvedblock, the pool's jobs) while the node is in initial sync.
 * On a test chain it may: a fresh test chain is in initial sync until it
 * has a recent block, and only mining gives it one. Elsewhere a template is
 * handed out only once initial sync is over.
 */
bool MayHandOutBlockTemplate(const CChainParams &chainparams,
                             bool in_initial_sync);

/** Who a coinbase pays besides its miner. */
struct CoinbasePayees {
    //! The staking reward winner, named by its payout script. Without an
    //! Avalanche quorum and a winner there is none and the miner keeps the
    //! staker's share.
    std::optional<CScript> staking;
    //! The treasury slate (GetTreasurySlate): the one stakers voted, or the
    //! network's default. Empty when the treasury is not activated.
    std::vector<CTxOut> treasurySlate;
    //! The block's dust limit (V2DustLimitAfter its parent): the least a
    //! share must be for an output to carry it.
    Amount dustLimit{Amount::zero()};
};

/**
 * The payees of the block built on prev_block, which is at prev_height.
 * Throws std::runtime_error when the node does not hold that block's state.
 */
CoinbasePayees GetCoinbasePayees(const avalanche::Processor *avalanche,
                                 const Consensus::Params &params,
                                 const BlockHash &prev_block,
                                 int prev_height);

/** What each party gets of a coinbase's claim. */
struct CoinbaseShares {
    Amount miner{Amount::zero()};
    Amount staking{Amount::zero()};
    std::vector<CTxOut> treasury;
};

/**
 * How a coinbase claiming `claim` is split: a quarter to the staking reward
 * winner, a quarter to the treasury slate and the rest to the miner. A share
 * too small for an output to carry stays with the miner.
 */
CoinbaseShares SplitCoinbaseClaim(const CoinbasePayees &payees, Amount claim);

/**
 * Set the coinbase's outputs to pay `shares`: the miner through miner_payout
 * first, then the staker, then the treasury. Each payee gets the output of
 * the coinbase's own kind for its script. A version 7 miner's share that is
 * below the dust limit is not claimed.
 */
void PayCoinbaseShares(CMutableTransaction &coinbase,
                       const CTxOut &miner_payout,
                       const CoinbasePayees &payees,
                       const CoinbaseShares &shares);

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
};

/**
 * The one rule for what a block template on this node is built from.
 *
 * A Snowstorm host freezes payments. A block built on its tip holds the
 * overlay the host froze, and leaves out whatever spends an input of a frozen
 * body. BlockAssembler::CreateNewBlock is the one selection that asks the
 * host (through the mempool policy); the selection the snapshot publisher
 * runs over the mempool does not, and a block from it could contradict what
 * was frozen. So while a host runs, CreateNewBlock builds every template:
 * `generate` always did, the snapshot publishes none (node/snapshot.cpp),
 * getblocktemplate builds with it (rpc/mining.cpp), and the mining pool gets
 * its template from it (node/mining_pool.cpp). Without a host the published
 * template serves getblocktemplate and the pool as before.
 */
bool AssemblerBuildsTemplates();

/**
 * What CreateNewBlock would build on `tip` from, besides the mempool's own
 * transactions: the policy's overlays and whether it restricts ordinary
 * selection. A template kept for reuse is out of date when this changes.
 */
struct TemplatePolicyState {
    std::shared_ptr<const TemplateLayer> overlay;
    std::shared_ptr<const TemplateLayer> latest;
    bool restricts{false};

    bool operator==(const TemplatePolicyState &other) const {
        return overlay == other.overlay && latest == other.latest &&
               restricts == other.restricts;
    }
};
TemplatePolicyState TemplatePolicyStateOn(const CTxMemPool &mempool,
                                          const BlockHash &tip);

/**
 * Whether a block built on the tip is valid. The transactions after its
 * coinbase are checked in full (TestBlockValidity) once for a tip, bits and
 * header version: a later block with the same ones, in the same order, is
 * checked only for what can differ between the two, its header time, its
 * declared size and its coinbase (TestBlockHeaderAndCoinbase). accounting
 * is V2OrdinaryAccounting of each of those transactions with its fee.
 */
bool TestTemplateValidity(
    BlockValidationState &state, Chainstate &chainstate, const CBlock &block,
    CBlockIndex *pindexPrev,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &accounting)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * The record of a template CreateNewBlock built on `prev`, in the form the
 * snapshot publishes one: what getblocktemplate and the pool keep of a
 * template to recognise a block submitted against it, and what the pool
 * builds a job from. The roots are worked out on first use (EnsureRoots).
 */
MiningTemplateSnapshot MiningTemplateOf(const CBlockTemplate &built,
                                        const CBlockIndex &prev,
                                        uint64_t template_id);

/**
 * On a network with a fee floor: which of these transactions, each with its
 * fee, a block can hold together, given its parent's monetary state, its
 * size limit and its dust limit. Adding a transaction to a block raises what
 * every transaction in it owes, so the choice is made on the whole set
 * (lotus::v2::SelectAtFeeFloor); a transaction that spends an output of one
 * left out is left out too. Every flag is true on a network without the
 * floor. Every assembler of this node selects through this one function.
 */
std::vector<bool> SelectForFeeFloor(
    const lotus::v2::MonetaryState &parent, uint64_t block_size_limit,
    uint64_t dust_limit,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs);

/**
 * SelectForFeeFloor for a block built on pindexPrev, whose size limit
 * blockman gives. Throws std::runtime_error when the parent's monetary state
 * is unavailable.
 */
std::vector<bool> SelectAtFeeFloor(
    const BlockManager &blockman, const CBlockIndex *pindexPrev,
    const std::vector<std::pair<const CTransaction *, Amount>> &txs);

/** A transaction offered for a block, with its fee and signature checks. */
struct OfferedTx {
    const CTransaction *tx;
    Amount fee;
    int64_t sig_checks;
};

/**
 * Whether a block built on pindexPrev can hold a set of transactions together
 * by the rules of that tip alone: within the block size limit blockman gives,
 * with room for the largest coinbase consensus allows, the header and the
 * transaction count, within the signature-check and script-cost budgets that
 * follow, and with SelectAtFeeFloor keeping every one. A frozen overlay that
 * fails gives way to the one before it, and a frozen layer that fails on a
 * new tip is not kept across it. Options of this node alone (-blockmaxsize,
 * -blockmintxfee, priorities) don't enter: what a node keeps must be what
 * every node keeps, so the miner applies those on its own. The coinbase is
 * taken at its largest for the same reason: its payees, and so its size, are
 * the miner's.
 *
 * The set grows by Add, a layer at a time, and each Add answers for all the
 * set so far in time linear in what it adds. The constructor reads the tip,
 * with cs_main held; Add reads nothing else and needs no lock. Both throw
 * std::runtime_error when the tip's monetary state is unavailable.
 */
class MinableOnTip {
public:
    MinableOnTip(const BlockManager &blockman, const CBlockIndex *pindexPrev);
    //! Whether the set so far, with these, is minable. Once no, always no.
    bool Add(Span<const OfferedTx> txs);

private:
    BlockFitter m_fitter;
    lotus::v2::MonetaryState m_parent;
    uint64_t m_block_size_limit;
    uint64_t m_dust_limit;
    lotus::v2::FeeFloorSet m_floor;
    bool m_minable{true};
};

class BlockAssembler {
private:
    BlockFitter blockFitter;

    // Chain context for the block
    int nHeight{0};
    int64_t m_lock_time_cutoff{0};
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
                   const avalanche::Processor *avalanche = nullptr,
                   const CBlockIndex *pindexPrev = nullptr);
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

    // Methods for how to add transactions to a block.

    /// Check the transaction for finality, etc before adding to block
    bool CheckTx(const CTransaction &tx) const;

    /**
     * SelectForFeeFloor for a block built on pindexPrev.
     */
    std::vector<bool> SelectAtFeeFloor(
        const CBlockIndex *pindexPrev,
        const std::vector<std::pair<const CTransaction *, Amount>> &txs) const;
    /**
     * Drop from the template the transactions SelectForFeeFloor leaves out.
     */
    void TrimToFeeFloor(const CBlockIndex *pindexPrev);
    /**
     * Fill the template with the overlay the mempool's policy gives, in
     * block order, and nothing else. A member in neither the live pool nor
     * the held set, or with another body there, or an input that spends
     * neither a member nor a coin of the chain, or members that don't all
     * meet the fee floor together, makes that overlay unusable, and an older
     * one is tried, up to eight.
     * @return whether an overlay was used; otherwise nothing has changed.
     */
    bool addPolicyOverlay(const CTxMemPool &mempool,
                          const CBlockIndex *pindexPrev)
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
