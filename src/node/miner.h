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

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <optional>
#include <vector>

class CBlockIndex;
class CChainParams;
class ChainstateManager;
class Config;
class CScript;

namespace Consensus {
struct Params;
}

namespace avalanche {
class Processor;
}

namespace node {
struct MiningTemplateSnapshot;
class SnapshotPublisher;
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
    //! The size limit of the block it builds.
    uint64_t block_size_limit{0};
};


/**
 * What CreateNewBlock would build on `tip` from, besides the mempool's own
 * transactions: the policy's overlays and whether it restricts ordinary
 * selection. A template kept for reuse is out of date when this changes.
 */
struct TemplatePolicyState {
    std::shared_ptr<const TemplateLayer> overlay;
    std::shared_ptr<const TemplateLayer> latest;
    bool restricts{false};
    //! MempoolPolicy::TemplateHoldsOverlayOnly: the mempool's own changes
    //! then change nothing the template holds.
    bool overlay_only{false};

    bool operator==(const TemplatePolicyState &other) const {
        return overlay == other.overlay && latest == other.latest &&
               restricts == other.restricts &&
               overlay_only == other.overlay_only;
    }
};
TemplatePolicyState TemplatePolicyStateOn(const CTxMemPool &mempool,
                                          const BlockHash &tip);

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
 * A block template made ready before anyone asks: its transactions chosen,
 * checked as a block and its roots worked out. A request only fills in the
 * coinbase and the time (BlockFromTemplate).
 */
struct PreparedTemplate {
    std::shared_ptr<const MiningTemplateSnapshot> tmpl;
    //! The block it builds on
    const CBlockIndex *prev{nullptr};
    //! What it was built from
    TemplatePolicyState policy;
    unsigned int transactions_updated{0};
    std::chrono::steady_clock::time_point built_at;
    std::chrono::microseconds build_took{0};
};

/**
 * The one builder of this node's block templates. getblocktemplate,
 * getrawunsolvedblock, the generate calls and the mining pool all read the
 * template it prepares; none of them selects transactions or takes the chain
 * lock to assemble. It builds with BlockAssembler::CreateNewBlock, whose
 * source is the mempool policy's: with Snowstorm on for the tip the overlay
 * before the newest frozen one, or nothing; otherwise the mempool.
 *
 * Its thread builds again at once when the tip or what the policy offers
 * changes, and for a change of the mempool alone as BuildAgain allows; with
 * Snowstorm deciding the template, the mempool alone changes nothing in it.
 * A request is answered from the template held unless that is for another
 * tip or policy state, or the mempool changed and the build is cheap or
 * due; then it waits for the next build. Without a running thread (unit
 * tests) the request builds.
 */
class TemplateBuilder {
public:
    TemplateBuilder(ChainstateManager &chainman, const CTxMemPool &mempool,
                    const avalanche::Processor *avalanche,
                    SnapshotPublisher &publisher);
    ~TemplateBuilder();
    TemplateBuilder(const TemplateBuilder &) = delete;
    TemplateBuilder &operator=(const TemplateBuilder &) = delete;

    void Start();
    void Stop();

    /**
     * A template for the current tip. With `current`, one that holds the
     * mempool as it is now. Throws std::runtime_error when none can be
     * built.
     */
    std::shared_ptr<const PreparedTemplate> Get(bool current = false);

    /**
     * Whether a change of the mempool alone is worth building again for, as
     * the builder's thread sees it: once twenty times the last build's time
     * has passed since it, so that building holds the chain lock a twentieth
     * of the time at most however fast transactions arrive. A request waits
     * for a build under 50 ms instead. A new tip or a change of what the
     * policy offers never waits.
     */
    static bool BuildAgain(std::chrono::microseconds since_built,
                           std::chrono::microseconds build_took);

private:
    struct Key {
        BlockHash tip;
        TemplatePolicyState policy;
        unsigned int transactions_updated{0};
    };
    //! Who asks: the thread on its own, a request, or one that needs the
    //! mempool as it is now.
    enum class Want { THREAD, REQUEST, CURRENT };
    Key CurrentKey() const;
    static bool Serves(const PreparedTemplate *prepared, const Key &key,
                       Want want);
    //! Builds for `key`, publishes and returns whether it succeeded.
    bool Build(const Key &key);
    void Run();

    ChainstateManager &m_chainman;
    const CTxMemPool &m_mempool;
    const avalanche::Processor *const m_avalanche;
    SnapshotPublisher &m_publisher;

    //! One build at a time
    std::mutex m_build_mutex;
    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    std::shared_ptr<const PreparedTemplate> m_prepared;
    std::string m_last_error;
    uint64_t m_builds{0};
    bool m_wanted{false};
    bool m_current_wanted{false};
    bool m_stop{false};
    std::thread m_thread;
};

struct NodeContext;
/**
 * The node's template builder; one without a thread, whose requests build,
 * if the node started none (unit tests).
 */
TemplateBuilder &TemplateBuilderOf(NodeContext &node);

/**
 * The block a request mines on a prepared template: its coinbase paying
 * `payout` and the staking reward winner and treasury of the block's parent,
 * its time from `adjusted_time`, and its roots. Nothing is selected or
 * checked again: the template was checked as a block, and the coinbase
 * claims what it may by construction.
 */
struct TemplateBlock {
    CBlock block;
    CoinbasePayees payees;
    CoinbaseShares shares;
};
TemplateBlock BlockFromTemplate(const PreparedTemplate &prepared,
                                const CTxOut &payout,
                                uint32_t coinbase_version,
                                const avalanche::Processor *avalanche,
                                const CChainParams &chainparams,
                                int64_t adjusted_time);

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
     * Fill the template from the newest usable overlay the mempool's policy
     * gives. A member in neither the live pool nor the held set, or with
     * another body there, or an input that spends neither a member nor a coin
     * of the chain, makes that overlay unusable, and an older one is tried;
     * so does one the fee floor would cut, since the block must hold a
     * layer whole for a peer to rebuild it.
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
