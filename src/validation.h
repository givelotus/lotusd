// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_VALIDATION_H
#define BITCOIN_VALIDATION_H

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <arith_uint256.h>
#include <attributes.h>
#include <blockfileinfo.h>
#include <blockindexcomparators.h>
#include <chain.h>
#include <checkqueue.h>
#include <common/bloom.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <deploymentstatus.h>
#include <disconnectresult.h>
#include <flatfile.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/chainstatemanager_opts.h>
#include <kernel/cs_main.h>
#include <node/blockprefetch.h>
#include <lotus_v2/deferred_checks.h>
#include <lotus_v2/header_history.h>
#include <lotus_v2/monetary.h>
#include <node/blockstorage.h>
#include <policy/packages.h>
#include <script/script_error.h>
#include <sync.h>
#include <txdb.h>
#include <txmempool.h> // For CTxMemPool::cs
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/result.h>
#include <util/time.h>
#include <util/translation.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

class BlockPolicyValidationState;
class CChainParams;
class Chainstate;
class ChainstateManager;
class CScriptCheck;

/**
 * The node's V2 VM limits and cost schedule, used for every V2 invocation
 * in validation and reported by getvmprofile.
 */
const lotus::v2::VmProfile &NodeV2VmProfile();
const lotus::v2::VmCostProfile &NodeV2VmCost();
class CTxMemPool;
class CTxUndo;
class DisconnectedBlockTransactions;

struct ChainTxData;
struct FlatFilePos;
struct PrecomputedTransactionData;
struct LockPoints;
struct AssumeutxoData;
namespace node {
class SnapshotMetadata;
} // namespace node
namespace Consensus {
struct Params;
} // namespace Consensus
namespace avalanche {
class Processor;
} // namespace avalanche
namespace util {
class SignalInterrupt;
} // namespace util

#define MIN_TRANSACTION_SIZE (::GetSerializeSize(CTransaction{}))

/**
 * Block files containing a block-height within MIN_BLOCKS_TO_KEEP of
 * ActiveChain().Tip() will not be pruned.
 */
static const unsigned int MIN_BLOCKS_TO_KEEP = 288;
static const signed int DEFAULT_CHECKBLOCKS = 6;
static constexpr int DEFAULT_CHECKLEVEL{3};
/**
 * Require that user allocate at least 550 MiB for block & undo files
 * (blk???.dat and rev???.dat)
 * At 1MB per block, 288 blocks = 288MB.
 * Add 15% for Undo data = 331MB
 * Add 20% for Orphan block rate = 397MB
 * We want the low water mark after pruning to be at least 397 MB and since we
 * prune in full block file chunks, we need the high water mark which triggers
 * the prune to be one 128MB block file + added 15% undo data = 147MB greater
 * for a total of 545MB
 * Setting the target to >= 550 MiB will make it likely we can respect the
 * target.
 */
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

/**
 * Read-ahead of the block file scanner (LoadExternalBlockFile: -reindex and
 * -loadblock), and how far back it must be able to step: over one block
 * header. Neither bounds the size of a block or of a transaction.
 */
static constexpr uint64_t BLOCK_FILE_SCAN_BUFFER{2 * 1024 * 1024};
static constexpr uint64_t BLOCK_FILE_SCAN_REWIND{lotus::v2::HEADER_SIZE};

/** Maximum number of dedicated script-checking threads allowed */
static constexpr int MAX_SCRIPTCHECK_THREADS{15};

/** Current sync state passed to tip changed callbacks. */
enum class SynchronizationState { INIT_REINDEX, INIT_DOWNLOAD, POST_INIT };

extern GlobalMutex g_best_block_mutex;
extern std::condition_variable g_best_block_cv;
/** Used to notify getblocktemplate RPC of new tips. */
extern const CBlockIndex *g_best_block;

/** Documentation for argument 'checklevel'. */
extern const std::vector<std::string> CHECKLEVEL_DOC;

class BlockValidationOptions {
private:
    bool checkPoW : 1;
    bool checkMerkleRoot : 1;

public:
    // Do full validation by default
    BlockValidationOptions() : checkPoW(true), checkMerkleRoot(true) {}
    explicit BlockValidationOptions(const Config &) : BlockValidationOptions() {}

    BlockValidationOptions withCheckPoW(bool _checkPoW = true) const {
        BlockValidationOptions ret = *this;
        ret.checkPoW = _checkPoW;
        return ret;
    }

    BlockValidationOptions
    withCheckMerkleRoot(bool _checkMerkleRoot = true) const {
        BlockValidationOptions ret = *this;
        ret.checkMerkleRoot = _checkMerkleRoot;
        return ret;
    }

    bool shouldValidatePoW() const { return checkPoW; }
    bool shouldValidateMerkleRoot() const { return checkMerkleRoot; }
};

/**
 * Subsidy of the block built on pindexPrev: the bootstrap payment plus the
 * tail of the parent's committed monetary state. Zero if this node does not
 * hold that state, and zero for the genesis block (no parent), which claims
 * nothing.
 */
Amount GetBlockSubsidy(const CBlockIndex *pindexPrev,
                       const Consensus::Params &consensusParams);

/** What block-level issuance rules need to know about one ordinary transaction. */
lotus::v2::MonetaryOrdinaryTx V2OrdinaryAccounting(const CTransaction &tx,
                                                   Amount txfee);

/**
 * How many tips the relay fee rate is taken over. The rate of one block
 * follows that block's work, so it can move by a unit at any tip. 10 blocks
 * (20 minutes at the target spacing) covers the reorganisations seen in
 * ordinary running and the time between building and sending a payment,
 * while the rate moves by well under one percent across it.
 */
static constexpr int V2_INDEXED_FEE_WINDOW{10};

/** Relay fee rates of a profile whose fees follow the subsidy index. */
struct V2IndexedFeeRate {
    //! Atoms per 1,000 cost units that wallets are told to pay: the highest
    //! rate of the last V2_INDEXED_FEE_WINDOW blocks ending at the tip.
    uint64_t atoms_per_kcu{0};
    //! Height of the tip the rates were computed on.
    int height{0};
    //! Atoms per 1,000 cost units this node accepts: the lowest rate of the
    //! same blocks.
    uint64_t accepted_atoms_per_kcu{0};
    //! The two consensus amounts that follow the same index, for the block
    //! built on that tip: its dust limit in atoms (V2DustLimitAfter) and
    //! its rent rate (V2RentRateAfter). They are published with the rate
    //! and are read from the same tip. The dust limit is the unit of that
    //! block's token burn, and what each coin a transaction removes takes
    //! off the fee wallets are told to pay.
    uint64_t dust_limit_atoms{0};
    lotus::v2::RentRate rent{};
    //! What each coin removed takes off the fee this node accepts: the
    //! highest dust limit of the same blocks as the rates.
    uint64_t accepted_dust_limit_atoms{0};
    //! The least a transaction pays for its cost whatever discount it
    //! earns, as a rate: the fee floor at recent fullness. Published and
    //! accepted over the same blocks and the same way round as the rate.
    uint64_t floor_atoms_per_kcu{0};
    uint64_t accepted_floor_atoms_per_kcu{0};
    //! What the tip's rate was computed from: how full recent blocks were,
    //! as a block cost (V2RecentBlockCost), and the capacity of the next
    //! block, 2 cost units for each byte of its size limit.
    uint64_t recent_block_cost{0};
    uint64_t block_cost_capacity{0};
};

//! How many blocks, ending at the tip, the relay fee reads fullness from.
static constexpr int V2_RECENT_FULLNESS_BLOCKS = 8;
/**
 * How full recent blocks were, as a block cost in cost units: twice the mean
 * size the last V2_RECENT_FULLNESS_BLOCKS blocks ending at `index` declare
 * in their headers, the slots before the genesis block counting as empty.
 * Every node holds the headers, so every node computes the same number. It
 * is relay policy: the fee floor of a block is fixed by that block's own
 * transactions.
 */
uint64_t V2RecentBlockCost(const CBlockIndex &index);
/**
 * The relay fee rates at `tip`, each block's rate being
 * lotus::v2::IndexedFeeRatePerKcu of the state that block committed. This is
 * the one place that selects a rate: the node
 * publishes the highest of the window and admits, relays, reloads and takes
 * back after a reorganisation at the lowest, so a fee computed from a
 * published rate is accepted for the next V2_INDEXED_FEE_WINDOW - 1 blocks.
 * The discount for coins removed is selected the same way round: the node
 * publishes the tip's dust limit and accepts the highest of the window. The
 * token burn is a block rule at the tip's dust limit, so the node asks and
 * publishes exactly that.
 * Throws std::runtime_error when the node does not hold the monetary state of
 * `tip` itself; older blocks whose state it does not hold are left out of the
 * window.
 */
V2IndexedFeeRate GetV2IndexedFeeRate(const CBlockIndex *tip);
/**
 * Fee this node asks of a transaction entering the pool:
 *   token burn + max(floor, ceil(C_tx * rate / 1000)
 *                               - dust_limit * coins_removed)
 * with rate and dust_limit the accepted ones of GetV2IndexedFeeRate(tip),
 * C_tx the transaction's cost, coins_removed as CoinsRemoved counts them,
 * the token burn that of the next block (TokenOutputBurn at the tip's dust
 * limit) and floor the transaction's cost at the accepted floor rate (see
 * lotus::v2::IndexedRelayFee). It is relay policy: what a block requires of
 * the transaction is its token burn and that block's fee floor, which this
 * fee is a multiple of on a chain whose blocks are as full as recent ones.
 * The fee is read from the transaction alone, so it is known before any coin
 * the transaction spends is looked up. Throws std::runtime_error when the
 * transaction or the tip cannot be priced.
 */
Amount V2IndexedRelayFee(const CTransaction &tx, const CBlockIndex *tip);
/**
 * Consensus: whether the scripts of `block` are charged, in total, no more
 * than GetMaxBlockScriptCost(max_block_size). The charges are read from the
 * transactions alone (V2TransactionScriptCost), so this needs no coin and
 * runs no script.
 */
bool V2BlockScriptCostWithinBudget(const CBlock &block,
                                   uint64_t max_block_size);
/** The same fee from a transaction's linear cost (V2TransactionLinearCost). */
Amount V2IndexedRelayFee(uint64_t linear_cost, size_t token_outputs,
                         size_t coins_removed, const CBlockIndex *tip);
/**
 * Fee a wallet pays for a transaction of this cost: the same formula at the
 * published rate and dust limit of GetV2IndexedFeeRate(tip).
 */
Amount V2IndexedFeeToPay(uint64_t linear_cost, size_t token_outputs,
                         size_t coins_removed, const CBlockIndex *tip);
/**
 * The same for a transaction as it will be sent: its cost, its token outputs
 * and the coins it removes are read from it as V2IndexedRelayFee reads them.
 * Throws std::runtime_error when the transaction or the tip cannot be priced.
 */
Amount V2IndexedFeeToPay(const CTransaction &tx, const CBlockIndex *tip);
class CBlockUndo;
struct V2IssuanceResult {
    //! The block breaks a consensus rule; reject_reason names it.
    bool invalid{false};
    //! This node lacks the state to judge the block; the block is not invalid.
    bool local_fault{false};
    std::string reject_reason;
    std::string debug;
    Amount subsidy{Amount::zero()};
};
/**
 * Issuance rules of a profile that pays by the committed monetary state:
 * every ordinary transaction pays at least its token-output burn and, beyond
 * it, the block's fee floor for its cost; half of the fees left after the
 * token burns burn, and the coinbase claims no more than the subsidy of the
 * parent state plus the unburned half.
 *
 * tx_linear_costs is V2TransactionLinearCost of every transaction of the
 * block in block order, the coinbase first; their sum feeds the average block
 * cost the state carries. A transaction that cannot be priced makes the
 * block invalid.
 *
 * block_size_limit is the block's size limit in bytes
 * (BlockManager::NextBlockSizeLimit of its parent). With the transactions'
 * costs it fixes the block's fee floor (lotus::v2::FeeFloorFor): a
 * transaction whose fee beyond its token burn is below the floor makes the
 * block invalid (bad-txns-fee-below-floor), as does a coinbase larger than
 * lotus::v2::MAX_COINBASE_BYTES (bad-cb-size).
 *
 * known_parent supplies the parent state when the caller already holds it.
 */
V2IssuanceResult CheckV2BlockIssuance(
    const CBlock &block, const CBlockIndex *pindexPrev,
    const lotus::v2::MonetaryState *known_parent,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &transactions,
    const std::vector<std::optional<uint64_t>> &tx_linear_costs,
    uint64_t block_size_limit);

bool FatalError(kernel::Notifications &notifications,
                BlockValidationState &state, const std::string &strMessage,
                const bilingual_str &userMessage = {});

/**
 * What a failure of this node's own UTXO tree store means, on whatever
 * thread it is met: the node stops, with a fatal error that names the store.
 * Every thread that can read the tree calls this where the failure reaches
 * its top, instead of answering it as an ordinary error and running on.
 */
void StopOnTreeStoreFailure(kernel::Notifications &notifications,
                            const V2StateCacheError &failure);

/**
 * Guess verification progress (as a fraction between 0.0=genesis and
 * 1.0=current tip).
 */
double GuessVerificationProgress(const ChainTxData &data,
                                 const CBlockIndex *pindex);

/** Prune block files up to a given height */
void PruneBlockFilesManual(Chainstate &active_chainstate,
                           int nManualPruneHeight);

// clang-format off
/**
 * Validation result for a transaction evaluated by MemPoolAccept (single or
 * package).
 * Here are the expected fields and properties of a result depending on its
 * ResultType, applicable to results returned from package evaluation:
 *+--------------------------+-----------+-------------------------------------------+---------------+
 *| Field or property        |   VALID   |                   INVALID                 | MEMPOOL_ENTRY |
 *|                          |           |-------------------------------------------|               |
 *|                          |           | TX_PACKAGE_RECONSIDERABLE |    Other      |               |
 *+--------------------------+-----------+---------------------------+---------------+---------------+
 *| txid in mempool?         | yes       | no                        | no*           | yes           |
 *| m_state                  | IsValid() | IsInvalid()               | IsInvalid()   | IsValid()     |
 *| m_replaced_transactions  | yes       | no                        | no            | no            |
 *| m_vsize                  | yes       | no                        | no            | yes           |
 *| m_base_fees              | yes       | no                        | no            | yes           |
 *| m_effective_feerate      | yes       | yes                       | no            | no            |
 *| m_txids_fee_calculations | yes       | yes                       | no            | no            |
 *+--------------------------+-----------+---------------------------+---------------+---------------+
 * (*) Individual transaction acceptance doesn't return MEMPOOL_ENTRY. It
 * returns INVALID, with the error txn-already-in-mempool. In this case, the
 * txid may be in the mempool for a tx conflict (TX_AVALANCHE_RECONSIDERABLE).
 */
// clang-format on
struct MempoolAcceptResult {
    /** Used to indicate the results of mempool validation. */
    enum class ResultType {
        //! Fully validated, valid.
        VALID,
        //! Invalid.
        INVALID,
        //! Valid, transaction was already in the mempool.
        MEMPOOL_ENTRY,
    };
    /** Result type. Present in all MempoolAcceptResults. */
    const ResultType m_result_type;

    /** Contains information about why the transaction failed. */
    const TxValidationState m_state;

    /**
     * Virtual size as used by the mempool, calculated using serialized size
     * and sigchecks.
     */
    const std::optional<int64_t> m_vsize;
    /** Raw base fees in satoshis. */
    const std::optional<Amount> m_base_fees;
    /**
     * The feerate at which this transaction was considered. This includes any
     * fee delta added using prioritisetransaction (i.e. modified fees). If this
     * transaction was submitted as a package, this is the package feerate,
     * which may also include its descendants and/or ancestors
     * (see m_txids_fee_calculations below).
     */
    const std::optional<CFeeRate> m_effective_feerate;
    /**
     * Contains the txids of the transactions used for fee-related checks.
     * Includes this transaction's txid and may include others if this
     * transaction was validated as part of a package. This is not necessarily
     * equivalent to the list of transactions passed to ProcessNewPackage().
     */
    const std::optional<std::vector<TxId>> m_txids_fee_calculations;

    static MempoolAcceptResult Failure(TxValidationState state) {
        return MempoolAcceptResult(state);
    }

    static MempoolAcceptResult
    FeeFailure(TxValidationState state, CFeeRate effective_feerate,
               const std::vector<TxId> &txids_fee_calculations) {
        return MempoolAcceptResult(state, effective_feerate,
                                   txids_fee_calculations);
    }

    /** Constructor for success case */
    static MempoolAcceptResult
    Success(int64_t vsize, Amount fees, CFeeRate effective_feerate,
            const std::vector<TxId> &txids_fee_calculations) {
        return MempoolAcceptResult(ResultType::VALID, vsize, fees,
                                   effective_feerate, txids_fee_calculations);
    }

    /**
     * Constructor for already-in-mempool case. It wouldn't replace any
     * transactions.
     */
    static MempoolAcceptResult MempoolTx(int64_t vsize, Amount fees) {
        return MempoolAcceptResult(vsize, fees);
    }

    // Private constructors. Use static methods MempoolAcceptResult::Success,
    // etc. to construct.
private:
    /** Constructor for failure case */
    explicit MempoolAcceptResult(TxValidationState state)
        : m_result_type(ResultType::INVALID), m_state(state),
          m_base_fees(std::nullopt) {
        // Can be invalid or error
        Assume(!state.IsValid());
    }

    /** Generic constructor for success cases */
    explicit MempoolAcceptResult(
        ResultType result_type, int64_t vsize, Amount fees,
        CFeeRate effective_feerate,
        const std::vector<TxId> &txids_fee_calculations)
        : m_result_type(result_type), m_vsize{vsize}, m_base_fees(fees),
          m_effective_feerate(effective_feerate),
          m_txids_fee_calculations(txids_fee_calculations) {}

    /** Constructor for fee-related failure case */
    explicit MempoolAcceptResult(
        TxValidationState state, CFeeRate effective_feerate,
        const std::vector<TxId> &txids_fee_calculations)
        : m_result_type(ResultType::INVALID), m_state(state),
          m_effective_feerate(effective_feerate),
          m_txids_fee_calculations(txids_fee_calculations) {}

    /** Constructor for already-in-mempool case. */
    explicit MempoolAcceptResult(int64_t vsize, Amount fees)
        : m_result_type(ResultType::MEMPOOL_ENTRY), m_vsize{vsize},
          m_base_fees(fees) {}
};

/**
 * Validation result for package mempool acceptance.
 */
struct PackageMempoolAcceptResult {
    PackageValidationState m_state;
    /**
     * Map from txid to finished MempoolAcceptResults. The client is
     * responsible for keeping track of the transaction objects themselves.
     * If a result is not present, it means validation was unfinished for that
     * transaction. If there was a package-wide error (see result in m_state),
     * m_tx_results will be empty.
     */
    std::map<TxId, MempoolAcceptResult> m_tx_results;

    explicit PackageMempoolAcceptResult(
        PackageValidationState state,
        std::map<TxId, MempoolAcceptResult> &&results)
        : m_state{state}, m_tx_results(std::move(results)) {}

    /**
     * Constructor to create a PackageMempoolAcceptResult from a
     * MempoolAcceptResult
     */
    explicit PackageMempoolAcceptResult(const TxId &txid,
                                        const MempoolAcceptResult &result)
        : m_tx_results{{txid, result}} {}
};

/**
 * How many times the fee the node requires a broadcast or wallet path lets a
 * transaction pay when its caller names no maximum.
 */
inline constexpr uint32_t DEFAULT_MAX_INDEXED_FEE_MULTIPLE{100};

/** Optional caller fee limits, enforced before any mempool mutation in the same ATMP. */
struct MempoolAdmissionLimits {
    //! Largest fee accepted; zero for no limit.
    Amount max_fee{Amount::zero()};
    /**
     * Where the node requires an indexed fee of the transaction
     * (V2IndexedRelayFee), accept up to this multiple of it and ignore
     * max_fee, which no fixed amount can set sensibly for a fee that follows
     * the subsidy. Zero, and any profile with fixed floors, leaves max_fee
     * alone in force.
     */
    uint32_t max_indexed_fee_multiple{0};
};

/**
 * The largest fee `limits` lets a transaction pay, nullopt for no limit.
 * indexed_fee is what V2IndexedRelayFee asks of the transaction. Every
 * broadcast and wallet fee cap is this function.
 */
std::optional<Amount>
MaxAdmissionFee(const MempoolAdmissionLimits &limits,
                const std::optional<Amount> &indexed_fee);
/** Whether `fee` is above MaxAdmissionFee. */
bool ExceedsMaxAdmissionFee(const MempoolAdmissionLimits &limits, Amount fee,
                            const std::optional<Amount> &indexed_fee);

/** Diagnostic count of single-transaction admission attempts, including dry runs. */
uint64_t GetMempoolAdmissionAttempts() noexcept;

class ValidationCache;
class NativeAdmissionPreparation;

/**
 * The outcome of running a transaction's input scripts with one set of
 * script verification flags against given spent outputs.
 */
struct ScriptCheckOutcome {
    uint32_t flags{0};
    bool ran{false};
    /** Set when a script failed; mirrors what CheckInputScripts reports. */
    std::optional<TxValidationResult> error_result;
    std::string error_reason;
    std::string error_debug;
    int sigchecks{0};
};

/**
 * Admission work for one transaction that can be done without cs_main or
 * the mempool lock: context-free checks and script verification against the
 * spent outputs that were current when they were looked up.
 *
 * Script validity depends only on the transaction, the outputs it spends and
 * the verification flags. Admission uses an outcome here only when the flags
 * and every spent output (amount and scriptPubKey) equal what it resolves
 * itself under the locks; otherwise it verifies the scripts as usual. Using
 * a matching outcome therefore cannot change any admission verdict. Native
 * staged results use a separate opaque full-identity/context/coin binding;
 * the legacy fields here do not authorize a native script verdict.
 */
struct PrecomputedAdmissionChecks {
    /** The transaction these checks are for; any other is not served. */
    TxId txid;
    /** Outputs spent by each input, in input order, when looked up. */
    std::vector<CTxOut> spent_outputs;
    bool regular_tx_checked{false};
    bool regular_tx_valid{false};
    TxValidationState regular_tx_state;
    /** next-block flags | STANDARD_SCRIPT_VERIFY_FLAGS (policy checks). */
    ScriptCheckOutcome standard;
    /** next-block flags (consensus checks, cached on success). */
    ScriptCheckOutcome consensus;
    /** Native-only completed success. Opaque and never populated by the
     * public advisory PrecomputeMempoolAdmission API. */
    std::shared_ptr<const NativeAdmissionPreparation> native;
};

/** Script verification flags admission uses for the block after the tip. */
uint32_t GetMempoolScriptFlags(const Chainstate &active_chainstate)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * Fill `out` for tx: CheckRegularTransaction, then input scripts with the
 * standard and, if those pass, the consensus flags for the next block.
 * Takes no locks and touches only thread-safe state (the signature cache and
 * the transaction's own sighash cache), so it may run concurrently for many
 * transactions. `out.spent_outputs` must be set by the caller; `out.txid`
 * is set here.
 */
void ComputeAdmissionChecks(const CTransaction &tx,
                            uint32_t next_block_script_flags,
                            ValidationCache &validation_cache,
                            PrecomputedAdmissionChecks &out);

/**
 * Try to add a transaction to the mempool. This is an internal function and is
 * exposed only for testing. Client code should use
 * ChainstateManager::ProcessTransaction()
 *
 * @param[in]  active_chainstate  Reference to the active chainstate.
 * @param[in]  tx                 The transaction to submit for mempool
 *                                acceptance.
 * @param[in]  accept_time        The timestamp for adding the transaction to
 *                                the mempool.
 *                                It is also used to determine when the entry
 *                                expires.
 * @param[in]  bypass_limits      When true, don't enforce mempool fee and
 *                                capacity limits.
 * @param[in]  test_accept        When true, run validation checks but don't
 *                                submit to mempool.
 * @param[in]  heightOverride     Override the block height of the transaction.
 * @param[in]  entrySequenceOverride  The entry sequence used with
 *                                bypass_limits (zero by default). Used only
 *                                upon reorg, to keep the sequence of
 *                                transactions that were in the mempool
 *                                before it; a transaction from a disconnected
 *                                block gets zero and may be fetched at once.
 *                                Used only upon reorg.
 * @param[in]  limits             Optional caller fee limits.
 * @param[in]  precomputed        Optional checks done outside the locks; used
 *                                only where they match (see
 *                                PrecomputedAdmissionChecks).
 *
 * @returns a MempoolAcceptResult indicating whether the transaction was
 *     accepted/rejected with reason.
 */
MempoolAcceptResult
AcceptToMemoryPool(Chainstate &active_chainstate, const CTransactionRef &tx,
                   int64_t accept_time, bool bypass_limits,
                   bool test_accept = false, unsigned int heightOverride = 0,
                   const MempoolAdmissionLimits &limits = {},
                   const PrecomputedAdmissionChecks *precomputed = nullptr,
                   uint64_t entrySequenceOverride = 0)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * Validate (and maybe submit) a package to the mempool.
 * See doc/policy/packages.md for full detailson package validation rules.
 *
 * @param[in]    test_accept     When true, run validation checks but don't
 *                               submit to mempool.
 * @returns a PackageMempoolAcceptResult which includes a MempoolAcceptResult
 *     for each transaction. If a transaction fails, validation will exit early
 *     and some results may be missing. It is also possible for the package to
 *     be partially submitted.
 */
PackageMempoolAcceptResult
ProcessNewPackage(Chainstate &active_chainstate, CTxMemPool &pool,
                  const Package &txns, bool test_accept,
                  const MempoolAdmissionLimits &limits = {})
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** Maximum number of transactions in a testrawtxbatch / submitrawtxbatch call. */
static constexpr uint32_t MAX_RAWTX_BATCH_COUNT{1000};
/** Maximum total virtual size of transactions in a rawtxbatch in KB (10 MB). */
static constexpr uint32_t MAX_RAWTX_BATCH_SIZE_KB{10000};

/**
 * Pre-cs_main parallel precomputation state for a transaction in a rawtxbatch:
 * - runs context-free CheckRegularTransaction(*tx, regular_tx_state)
 * - precomputes PrecomputedTransactionData (BIP143 sighash midstates)
 */
struct PrecomputedBatchTxData {
    TxValidationState regular_tx_state;
    bool regular_tx_checked{false};
    bool regular_tx_valid{false};
    /** Set when PrepareNativeRawTxBatch verified this native transaction. The
     * batch uses it only if tip, flags, chain and every coin field still match;
     * otherwise it runs the scripts itself. */
    std::shared_ptr<const NativeAdmissionPreparation> native;
};

void PrecomputeSingleTxData(const CTransaction &tx,
                            PrecomputedBatchTxData &out);

/**
 * Verify native transactions of a raw batch against the published chain snapshot,
 * so that the signature work happens before the caller takes cs_main. Anything
 * the snapshot can't answer, such as a parent earlier in the same batch, is left
 * for ProcessRawTxBatch to verify. A failure here decides nothing either: the
 * batch checks that transaction again and reports the real reason.
 */
void PrepareNativeRawTxBatch(ChainstateManager &chainman,
                             const CTxMemPool &pool, const Package &txs,
                             std::vector<PrecomputedBatchTxData> &precomputed)
    LOCKS_EXCLUDED(cs_main);

/** Whether a batch used this preparation instead of running the scripts. */
bool NativeRawTxPreparationReused(const PrecomputedBatchTxData &precomputed)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * [Patch 036 optimization] Validate and optionally commit an all-or-nothing
 * batch of raw transactions in a single pass under cs_main, coalescing RCU
 * snapshot publication via CTxMemPool::ScopedSnapshotDefer.
 */
PackageMempoolAcceptResult
ProcessRawTxBatch(
    Chainstate &active_chainstate, CTxMemPool &pool,
    const Package &txns, bool test_accept,
    const CFeeRate &max_raw_tx_fee_rate = CFeeRate(Amount::zero()),
    const std::vector<PrecomputedBatchTxData> *precomputed_batch = nullptr,
    uint32_t max_indexed_fee_multiple = 0)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

//! Reject reason when charge_scripts below refuses.
inline constexpr const char *SCRIPT_CHARGE_REJECT_REASON{"script-charge-refused"};

/** What validating a body outside the mempool needs from its caller. */
struct OutsideMempoolArgs {
    /**
     * The body's unconfirmed ancestors, wherever the caller keeps them, in
     * any order. Its inputs resolve to chain coins or to their outputs, and
     * to nothing else. An ancestor counts only while none of its outputs is a
     * chain coin and each coin it spends is a chain coin, another counted
     * ancestor's output or a live mempool entry's output, so a list gone
     * stale can't revive a coin the chain has spent. An ancestor spending
     * only inputs that name no coin can't be checked that way.
     */
    std::vector<CTransactionRef> ancestors;
    //! Asked before any script runs, with the fee and size. False stops there.
    std::function<bool(Amount fee, size_t size)> charge_scripts;
    //! Filled in on success, as the mining code needs it
    int *sig_checks_out{nullptr};
};

/**
 * Validate a transaction for consensus and policy against the chain's coins
 * plus its ancestors' outputs, without adding it anywhere. The rest of the
 * mempool isn't seen, so what it conflicts with there doesn't matter, and its
 * fee floor is the static minimum relay fee, not the mempool's current
 * minimum. The caller must have checked that its ancestry is conflict-free,
 * as chain coins an ancestor spends still resolve.
 */
MempoolAcceptResult ValidateOutsideMempool(Chainstate &active_chainstate,
                                           const CTransactionRef &tx,
                                           const OutsideMempoolArgs &outside)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** Options for AcceptToMemoryPoolStaged. */
struct StagedAdmissionOptions {
    /**
     * Threads verifying scripts in the unlocked phase, including the
     * calling thread. 1 verifies on the caller only.
     */
    size_t script_threads{1};
    /** Node-owned pool, kept alive by the caller through this call. Enables
     * snapshot-only native preparation without taking cs_main for identity. */
    const CTxMemPool *expected_mempool{nullptr};
    /**
     * Called for each transaction, in order, with cs_main held, right before
     * it is admitted. Returning true skips it (no result). Lets a caller
     * re-apply checks it made before queueing (e.g. "already have") at the
     * point where the transaction would have been processed serially.
     */
    std::function<bool(const CTransactionRef &)> skip_at_commit;
    MempoolAdmissionLimits limits{};
    /** Tests: called with no locks held between phases B and C. */
    std::function<void()> test_between_phases;
};

/**
 * Snapshot and verify one transaction for a caller that will admit it later
 * under cs_main. Cheap checks are advisory; admission repeats them and only
 * reuses scripts when spent outputs and flags still match. No insertion.
 */
PrecomputedAdmissionChecks PrecomputeMempoolAdmission(
    ChainstateManager &chainman, const CTransactionRef &tx,
    const MempoolAdmissionLimits &limits,
    const CTxMemPool *expected_mempool = nullptr) LOCKS_EXCLUDED(cs_main);

/** Where one AcceptToMemoryPoolStaged call spent its time. */
struct StagedAdmissionStats {
    /** Legacy transactions whose checks ran in the unlocked phase. */
    size_t precomputed{0};
    /** Native transactions with completed, record-free unlocked results. */
    size_t native_prepared{0};
    /** Native transactions whose prepared script success was consumed. */
    size_t native_reused{0};
    /** Native input checks actually executed on the Phase C caller. This
     * counts input checks, including fast paths, rather than VM opcodes. */
    uint64_t native_inputs_checked{0};
    /** cs_main held while resolving inputs (phase A). */
    std::chrono::nanoseconds resolve_locked{0};
    /** Time waiting to acquire cs_main across phases A and C. */
    std::chrono::nanoseconds lock_wait{0};
    /** Unlocked parallel checks (phase B), wall time. */
    std::chrono::nanoseconds verify_unlocked{0};
    /** cs_main held while committing in order (phase C). */
    std::chrono::nanoseconds commit_locked{0};
};

/**
 * Admit transactions in order with script verification outside cs_main.
 *
 *  A. With cs_main and the mempool lock: look up the outputs each
 *     transaction spends (UTXO set, mempool, or an earlier transaction of
 *     this call). Transactions that cannot be resolved, conflict with the
 *     mempool or with an earlier transaction of this call, or are not
 *     standard skip phase B.
 *  B. Without locks, on `script_threads` threads: ComputeAdmissionChecks
 *     for legacy transactions, or completed record-free native preparation
 *     from one immutable snapshot. Missing coverage remains advisory.
 *  C. With cs_main: for each transaction in order,
 *     ChainstateManager::ProcessTransaction with its precomputed checks.
 *
 * Phase C runs the ordinary admission code under the locks, so every
 * verdict, reject reason, mempool change and notification is the one that
 * serial admission in this order at commit time would produce; the
 * precomputed script outcomes are only used where the flags and spent
 * outputs match what admission resolves (see PrecomputedAdmissionChecks).
 * Native reuse additionally matches full witness identity, exact Coin
 * metadata, the tip/rule context and completed record-free final checks.
 * A block connected or a mempool change between A and C (including our own
 * earlier commits) is therefore handled by phase C itself.
 *
 * @returns one entry per transaction, nullopt where skip_at_commit said so.
 */
std::vector<std::optional<MempoolAcceptResult>> AcceptToMemoryPoolStaged(
    ChainstateManager &chainman, const std::vector<CTransactionRef> &txs,
    const StagedAdmissionOptions &options,
    StagedAdmissionStats *stats = nullptr) LOCKS_EXCLUDED(cs_main);

/**
 * Simple class for regulating resource usage during CheckInputScripts (and
 * CScriptCheck), atomic so as to be compatible with parallel validation.
 */
class CheckInputsLimiter {
protected:
    std::atomic<int64_t> remaining;

public:
    explicit CheckInputsLimiter(int64_t limit) : remaining(limit) {}

    bool consume_and_check(int consumed) {
        auto newvalue = (remaining -= consumed);
        return newvalue >= 0;
    }

    bool check() { return remaining >= 0; }
};

class TxSigCheckLimiter : public CheckInputsLimiter {
public:
    TxSigCheckLimiter() : CheckInputsLimiter(MAX_TX_SIGCHECKS) {}

    // Let's make this bad boy copiable.
    TxSigCheckLimiter(const TxSigCheckLimiter &rhs)
        : CheckInputsLimiter(rhs.remaining.load()) {}

    TxSigCheckLimiter &operator=(const TxSigCheckLimiter &rhs) {
        remaining = rhs.remaining.load();
        return *this;
    }

    static TxSigCheckLimiter getDisabled() {
        TxSigCheckLimiter txLimiter;
        // Historically, there has not been a transaction with more than 20k sig
        // checks on testnet or mainnet, so this effectively disable sigchecks.
        txLimiter.remaining = 20000;
        return txLimiter;
    }
};

/**
 * Convenience class for initializing and passing the script execution cache
 * and signature cache.
 */
class ValidationCache {
private:
    //! Pre-initialized hasher to avoid having to recreate it for every hash
    //! calculation.
    CSHA256 m_script_execution_cache_hasher;

public:
    ScriptExecutionCache m_script_execution_cache;
    SignatureCache m_signature_cache;

    ValidationCache(size_t script_execution_cache_bytes,
                    size_t signature_cache_bytes);

    ValidationCache(const ValidationCache &) = delete;
    ValidationCache &operator=(const ValidationCache &) = delete;

    //! Return a copy of the pre-initialized hasher.
    CSHA256 ScriptExecutionCacheHasher() const {
        return m_script_execution_cache_hasher;
    }

    //! Return true if any entry has ever been inserted into the script
    //! execution cache since initialization.
    bool HasScriptCacheEntries() const noexcept {
        return m_script_execution_cache.has_entries();
    }
};

/**
 * Check whether all of this transaction's input scripts succeed.
 *
 * This involves ECDSA signature checks so can be computationally intensive.
 * This function should only be called after the cheap sanity checks in
 * CheckTxInputs passed.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being
 * performed inline. Any script checks which are not necessary (eg due to script
 * execution cache hits) are, obviously, not pushed onto pvChecks/run.
 *
 * Upon success nSigChecksOut will be filled in with either:
 * - correct total for all inputs, or,
 * - 0, in the case when checks were pushed onto pvChecks (i.e., a cache miss
 * with pvChecks non-null), in which case the total can be found by executing
 * pvChecks and adding the results.
 *
 * Setting sigCacheStore/scriptCacheStore to false will remove elements from the
 * corresponding cache which are matched. This is useful for checking blocks
 * where we will likely never need the cache entry again.
 *
 * pLimitSigChecks can be passed to limit the sigchecks count either in parallel
 * or serial validation. With pvChecks null (serial validation), breaking the
 * pLimitSigChecks limit will abort evaluation early and return false. With
 * pvChecks not-null (parallel validation): the cached nSigChecks may itself
 * break the limit in which case false is returned, OR, each entry in the
 * returned pvChecks must be executed exactly once in order to probe the limit
 * accurately.
 */
bool CheckInputScripts(const CTransaction &tx, TxValidationState &state,
                       const CCoinsViewCache &view, const uint32_t flags,
                       bool sigCacheStore, bool scriptCacheStore,
                       const PrecomputedTransactionData &txdata,
                       ValidationCache &validation_cache, int &nSigChecksOut,
                       TxSigCheckLimiter &txLimitSigChecks,
                       CheckInputsLimiter *pBlockLimitSigChecks,
                       std::vector<CScriptCheck> *pvChecks,
                       const std::vector<Coin> *read_coins = nullptr)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * Handy shortcut to full fledged CheckInputScripts call.
 */
static inline bool
CheckInputScripts(const CTransaction &tx, TxValidationState &state,
                  const CCoinsViewCache &view, const uint32_t flags,
                  bool sigCacheStore, bool scriptCacheStore,
                  const PrecomputedTransactionData &txdata,
                  ValidationCache &validation_cache, int &nSigChecksOut)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    TxSigCheckLimiter nSigChecksTxLimiter;
    return CheckInputScripts(
        tx, state, view, flags, sigCacheStore, scriptCacheStore, txdata,
        validation_cache, nSigChecksOut, nSigChecksTxLimiter, nullptr, nullptr);
}

/**
 * Mark all the coins corresponding to a given transaction inputs as spent.
 */
void SpendCoins(CCoinsViewCache &view, const CTransaction &tx, CTxUndo &txundo,
                int nHeight);

/**
 * Apply the effects of this transaction on the UTXO set represented by view.
 */
void UpdateCoins(CCoinsViewCache &view, const CTransaction &tx, CTxUndo &txundo,
                 int nHeight);

/**
 * Get the coins spent by ptx from the coins_view. Returns std::nullopt if any
 * coin is missing.
 */
std::optional<std::vector<Coin>>
GetSpentCoins(const CTransactionRef &ptx, const CCoinsViewCache &coins_view);

/**
 * Calculate LockPoints required to check if transaction will be BIP68 final in
 * the next block to be created on top of tip.
 *
 * @param[in]   tip             Chain tip for which tx sequence locks are
 *     calculated. For example, the tip of the current active chain.
 * @param[in]   coins_view      Any CCoinsView that provides access to the
 *     relevant coins for checking sequence locks. For example, it can be a
 *     CCoinsViewCache that isn't connected to anything but contains all the
 *     relevant coins, or a CCoinsViewMemPool that is connected to the mempool
 *     and chainstate UTXO set. In the latter case, the caller is responsible
 *     for holding the appropriate locks to ensure that calls to GetCoin()
 *     return correct coins.
 * @param[in]   tx              The transaction being evaluated.
 *
 * @returns The resulting height and time calculated and the hash of the block
 *          needed for calculation, or std::nullopt if there is an error.
 */
std::optional<LockPoints> CalculateLockPointsAtTip(CBlockIndex *tip,
                                                   const CCoinsView &coins_view,
                                                   const CTransaction &tx);

/**
 * Check if transaction will be BIP68 final in the next block to be created on
 * top of tip.
 * @param[in]   tip             Chain tip to check tx sequence locks against.
 *     For example, the tip of the current active chain.
 * @param[in]   lock_points     LockPoints containing the height and time at
 *     which this transaction is final.
 * Simulates calling SequenceLocks() with data from the tip passed in.
 */
bool CheckSequenceLocksAtTip(CBlockIndex *tip, const LockPoints &lock_points);

class BaseSignatureChecker;

namespace lotus::v2 {
class BatchSigCollector;
class PreparedSigningContext;
} // namespace lotus::v2

/**
 * The deferred (two-phase) V2 checks of one validation run of one version 7
 * transaction, shared by the CScriptChecks of its inputs. Each input
 * completes once, from any thread; the completion that brings the pending
 * count to zero runs the per-transaction final rules (lotus_v2/
 * deferred_checks.h). Never reused across runs.
 */
class V2DeferredTxChecks {
public:
    explicit V2DeferredTxChecks(const CTransaction &tx);
    V2DeferredTxChecks(const V2DeferredTxChecks &) = delete;
    V2DeferredTxChecks &operator=(const V2DeferredTxChecks &) = delete;

    lotus::v2::DeferredTxRun &Run() { return m_run; }
    const lotus::v2::DeferredTxRun &Run() const { return m_run; }
    //! Completes one input; returns the reject reason when this completion
    //! failed an inline or final rule.
    std::optional<std::string> CompleteInput(uint32_t input, bool succeeded,
                                             lotus::v2::DeferredRecords &&records);
    //! The reason of the first failed deferred rule, if one failed.
    std::optional<std::string> RuleFailure() const;
    //! Signature checks executed by the transaction's inputs so far.
    void AddSigChecks(int n) { m_sigchecks.fetch_add(n); }
    int SigChecks() const { return m_sigchecks.load(); }

private:
    std::vector<lotus::v2::Output> m_outputs;
    lotus::v2::DeferredTxRun m_run;
    mutable Mutex m_mutex;
    std::optional<std::string> m_rule_failure GUARDED_BY(m_mutex);
    std::atomic<int> m_sigchecks{0};
};

/**
 * Closure representing one script verification.
 * Note that this stores references to the spending transaction.
 *
 * Note that if pLimitSigChecks is passed, then failure does not imply that
 * scripts have failed.
 */
class CScriptCheck {
public:
    using V2ResolvedCoins = std::vector<std::optional<lotus::v2::Output>>;

private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    uint32_t nFlags;
    bool cacheStore;
    ScriptExecutionMetrics metrics;
    PrecomputedTransactionData txdata;
    SignatureCache *m_signature_cache;
    TxSigCheckLimiter *pTxLimitSigChecks;
    CheckInputsLimiter *pBlockLimitSigChecks;
    std::shared_ptr<const V2ResolvedCoins> m_resolved_coins;
    // Advisory verification captures the selected immutable chain identity;
    // it must not read a runtime chain-parameter constructor's global override.
    std::optional<lotus::v2::ChainId> m_v2_chain_id;
    lotus::v2::BatchSigCollector *m_sig_collector{nullptr};
    // Deferred V2 checks of the whole transaction, shared by the checks of
    // all its inputs (null: this input is checked on its own and its
    // deferred records are discarded).
    std::shared_ptr<V2DeferredTxChecks> m_v2_deferred;

    std::optional<std::pair<ScriptError, std::string>>
    CheckInput(lotus::v2::DeferredRecords &records);
    std::optional<std::pair<ScriptError, std::string>> CheckLegacyBridgeInput(
        const lotus::v2::PreparedSigningContext &signing, const CTxOut &coin,
        const std::function<std::string()> &make_debug_str);
    std::optional<std::pair<ScriptError, std::string>>
    RunLegacyScript(const CScript &scriptSig, const CScript &scriptPubKey,
                    const BaseSignatureChecker &checker,
                    const std::function<std::string()> &make_debug_str);

public:
    CScriptCheck(
        const CTxOut &outIn, const CTransaction &txToIn,
        SignatureCache &signature_cache, unsigned int nInIn, uint32_t nFlagsIn,
        bool cacheIn, const PrecomputedTransactionData &txdataIn,
        TxSigCheckLimiter *pTxLimitSigChecksIn = nullptr,
        CheckInputsLimiter *pBlockLimitSigChecksIn = nullptr,
        std::shared_ptr<const V2ResolvedCoins> resolvedCoinsIn = nullptr,
        lotus::v2::BatchSigCollector *sigCollectorIn = nullptr)
        : m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn),
          cacheStore(cacheIn), txdata(txdataIn),
          m_signature_cache(&signature_cache),
          pTxLimitSigChecks(pTxLimitSigChecksIn),
          pBlockLimitSigChecks(pBlockLimitSigChecksIn),
          m_resolved_coins(std::move(resolvedCoinsIn)),
          m_sig_collector(sigCollectorIn) {}

    CScriptCheck(const CScriptCheck &) = delete;
    CScriptCheck &operator=(const CScriptCheck &) = delete;
    CScriptCheck(CScriptCheck &&) = default;
    CScriptCheck &operator=(CScriptCheck &&) = default;

    std::optional<std::pair<ScriptError, std::string>> operator()();

    void SetV2ChainId(const lotus::v2::ChainId &chain) { m_v2_chain_id = chain; }

    void SetV2Deferred(std::shared_ptr<V2DeferredTxChecks> deferred) {
        m_v2_deferred = std::move(deferred);
    }

    ScriptExecutionMetrics GetScriptExecutionMetrics() const { return metrics; }
};

// CScriptCheck is used a lot in std::vector, make sure that's efficient
static_assert(std::is_nothrow_move_assignable_v<CScriptCheck>);
static_assert(std::is_nothrow_move_constructible_v<CScriptCheck>);
static_assert(std::is_nothrow_destructible_v<CScriptCheck>);

/** Functions for validating blocks and updating the block tree */

/**
 * Context-independent validity checks.
 *
 * Returns true if the provided block is valid (has valid header,
 * transactions are valid, block is a valid size, etc.)
 */
bool CheckBlock(const CBlock &block, BlockValidationState &state,
                const Consensus::Params &params,
                BlockValidationOptions validationOptions);

/**
 * Check a block is completely valid from start to finish (only works on top of
 * our current best block)
 */
bool TestBlockValidity(
    BlockValidationState &state, const CChainParams &params,
    Chainstate &chainstate, const CBlock &block, CBlockIndex *pindexPrev,
    const std::function<NodeClock::time_point()> &adjusted_time_callback,
    BlockValidationOptions validationOptions) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * The checks of TestBlockValidity that read a block's header time and bits,
 * the size its header declares or its coinbase, for a block whose other
 * transactions, in order, are those of a block that passed TestBlockValidity
 * on the same tip with the same bits: their scripts, inputs and the state
 * root are not checked again. The rest is checked as TestBlockValidity
 * checks it: the header against its parent and the clock, the coinbase's
 * form, height commitment and outputs, the block's script budget, and the
 * claim against the fees of transactions (CheckV2BlockIssuance, with
 * tx_linear_costs in block order, the coinbase first).
 */
bool TestBlockHeaderAndCoinbase(
    BlockValidationState &state, const CChainParams &params,
    Chainstate &chainstate, const CBlock &block, CBlockIndex *pindexPrev,
    const std::function<NodeClock::time_point()> &adjusted_time_callback,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &transactions,
    const std::vector<std::optional<uint64_t>> &tx_linear_costs)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * Check with the proof of work on each blockheader matches the value in nBits
 */
bool HasValidProofOfWork(const std::vector<CBlockHeader> &headers,
                         const Consensus::Params &consensusParams);

/**
 * Check if a block has been mutated (with respect to its merkle root).
 */
bool IsBlockMutated(const CBlock &block);

//! Blocks with at least this many transactions have their Merkle root
//! computed on several threads (see ValidationBlockMerkleRoot). Measured
//! with bench_bitcoin MerkleRootThreads_*: threading loses at 1,000
//! transactions and wins about 2.5x at 2,500.
static constexpr size_t PARALLEL_MERKLE_MIN_TXS{2500};
//! Threads for a parallel Merkle root (the caller included); from
//! PARALLEL_MERKLE_LARGE_TXS on, PARALLEL_MERKLE_THREADS_LARGE (8 threads
//! wake slower than they pay off below about 10,000 transactions).
static constexpr size_t PARALLEL_MERKLE_THREADS{4};
static constexpr size_t PARALLEL_MERKLE_LARGE_TXS{10000};
static constexpr size_t PARALLEL_MERKLE_THREADS_LARGE{8};

/**
 * Run fn(0) ... fn(n_tasks - 1) on up to max_threads threads of the
 * validation worker pool (the calling thread included), or all on the
 * calling thread if the pool is busy. Returns when all tasks have returned.
 */
void RunOnValidationWorkers(size_t max_threads, size_t n_tasks,
                            const std::function<void(size_t)> &fn);

/**
 * The block's Merkle root and mutation flag, bit-identical to
 * BlockMerkleRoot: computed by BlockMerkleRoot below min_parallel_txs
 * transactions, else as subtrees on up to `threads` threads (0: by block
 * size, see PARALLEL_MERKLE_THREADS).
 */
uint256 ValidationBlockMerkleRoot(
    const CBlock &block, bool *mutated,
    size_t min_parallel_txs = PARALLEL_MERKLE_MIN_TXS, size_t threads = 0);

/**
 * Return the sum of the claimed work on a given set of headers. No verification
 * of PoW is done.
 */
arith_uint256
CalculateClaimedHeadersWork(const std::vector<CBlockHeader> &headers);

enum class VerifyDBResult {
    SUCCESS,
    CORRUPTED_BLOCK_DB,
    INTERRUPTED,
    SKIPPED_L3_CHECKS,
    SKIPPED_MISSING_BLOCKS,
};

/**
 * RAII wrapper for VerifyDB: Verify consistency of the block and coin
 * databases.
 */
class CVerifyDB {
private:
    kernel::Notifications &m_notifications;

public:
    CVerifyDB();

public:
    explicit CVerifyDB(kernel::Notifications &notifications);
    ~CVerifyDB();

    [[nodiscard]] VerifyDBResult VerifyDB(Chainstate &chainstate,
                                          CCoinsView &coinsview,
                                          int nCheckLevel, int nCheckDepth)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
};

/** @see Chainstate::FlushStateToDisk */
enum class FlushStateMode { NONE, IF_NEEDED, PERIODIC, ALWAYS };

/**
 * A convenience class for constructing the CCoinsView* hierarchy used
 * to facilitate access to the UTXO set.
 *
 * This class consists of an arrangement of layered CCoinsView objects,
 * preferring to store and retrieve coins in memory via `m_cacheview` but
 * ultimately falling back on cache misses to the canonical store of UTXOs on
 * disk, `m_dbview`.
 */
class CoinsViews {
public:
    //! Directory of the store that holds the UTXO tree of this chain state,
    //! inside the coins database directory, so that the two are moved and
    //! removed together. Empty for an in-memory chain state, which keeps
    //! its trees in memory. The store is open as long as these views exist.
    const std::string m_tree_store_dir;

    //! The lowest level of the CoinsViews cache hierarchy sits in a leveldb
    //! database on disk. All unspent coins reside in this store.
    CCoinsViewDB m_dbview GUARDED_BY(cs_main);

    //! This view wraps access to the leveldb instance and handles read errors
    //! gracefully.
    CCoinsViewErrorCatcher m_catcherview GUARDED_BY(cs_main);

    //! This is the top layer of the cache hierarchy - it keeps as many coins in
    //! memory as can fit per the dbcache setting.
    std::unique_ptr<CCoinsViewCache> m_cacheview GUARDED_BY(cs_main);

    //! Temporary CCoinsViewCache layered on top of m_cacheview and passed to
    //! ConnectBlock(). Reset between calls and flushed only on success, so
    //! invalid blocks don't pollute the underlying cache.
    std::unique_ptr<CCoinsViewCache> m_connect_block_view GUARDED_BY(cs_main);

    //! This constructor initializes CCoinsViewDB and CCoinsViewErrorCatcher
    //! instances, but it *does not* create a CCoinsViewCache instance by
    //! default. This is done separately because the presence of the cache has
    //! implications on whether or not we're allowed to flush the cache's state
    //! to disk, which should not be done until the health of the database is
    //! verified.
    //!
    //! All arguments forwarded onto CCoinsViewDB.
    CoinsViews(DBParams db_params, CoinsViewOptions options);
    ~CoinsViews();

    //! Initialize the CCoinsViewCache member.
    void InitCache() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

enum class CoinsCacheSizeState {
    //! The coins cache is in immediate need of a flush.
    CRITICAL = 2,
    //! The cache is at >= 90% capacity.
    LARGE = 1,
    OK = 0
};

/**
 * Chainstate stores and provides an API to update our local knowledge of the
 * current best chain.
 *
 * Eventually, the API here is targeted at being exposed externally as a
 * consumable libconsensus library, so any functions added must only call
 * other class member functions, pure functions in other parts of the consensus
 * library, callbacks via the validation interface, or read/write-to-disk
 * functions (eventually this will also be via callbacks).
 *
 * Anything that is contingent on the current tip of the chain is stored here,
 * whereas block information and metadata independent of the current tip is
 * kept in `BlockManager`.
 */
class Chainstate {
protected:
    /**
     * The ChainState Mutex.
     * A lock that must be held when modifying this ChainState.
     */
    Mutex m_chainstate_mutex;

    //! Optional mempool that is kept in sync with the chain.
    //! Only the active chainstate has a mempool.
    CTxMemPool *m_mempool;

    //! Manages the UTXO set, which is a reflection of the contents of
    //! `m_chain`.
    std::unique_ptr<CoinsViews> m_coins_views;

    //! This toggle exists for use when doing background validation for UTXO
    //! snapshots.
    //!
    //! In the expected case, it is set once the background validation chain
    //! reaches the same height as the base of the snapshot and its UTXO set is
    //! found to hash to the expected assumeutxo value. It signals that we
    //! should no longer connect blocks to the background chainstate. When set
    //! on the background validation chainstate, it signifies that we have fully
    //! validated the snapshot chainstate.
    //!
    //! In the unlikely case that the snapshot chainstate is found to be
    //! invalid, this is set to true on the snapshot chainstate.
    bool m_disabled GUARDED_BY(::cs_main){false};

    mutable Mutex cs_avalancheFinalizedBlockIndex;

    /**
     * The best block via avalanche voting.
     * This block cannot be reorged in any way except by explicit user action.
     */
    const CBlockIndex *m_avalancheFinalizedBlockIndex
        GUARDED_BY(cs_avalancheFinalizedBlockIndex) = nullptr;

    /**
     * A block voted final while it was not on the active chain. It is not
     * final yet and constrains nothing; it is marked final when it becomes
     * part of the active chain (ActivateBestChain). A vote is not kept
     * across a restart; the recorded finalized block is, when start-up finds
     * it off the active chain.
     */
    const CBlockIndex *m_avalanchePendingFinalizedBlockIndex
        GUARDED_BY(cs_avalancheFinalizedBlockIndex) = nullptr;

    //! Changes the finalized block: in memory, and in the record written
    //! with the block index.
    void SetAvalancheFinalizedBlock(const CBlockIndex *pindex, bool announce)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);
    void ApplyPendingAvalancheFinalization()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);

    /**
     * Filter to prevent parking a block due to block policies more than once.
     * After first application of block policies, Avalanche voting will
     * determine the final acceptance state. Rare false positives will be
     * reconciled by the network and should not have any negative impact.
     */
    CRollingBloomFilter m_filterParkingPoliciesApplied =
        CRollingBloomFilter{1000, 0.000001};

    CBlockIndex const *m_best_fork_tip = nullptr;
    CBlockIndex const *m_best_fork_base = nullptr;

    //! Cached result of LookupBlockIndex(*m_from_snapshot_blockhash)
    const CBlockIndex *m_cached_snapshot_base GUARDED_BY(::cs_main){nullptr};

    //! Base block index when a V2 fast-sync pivot is activated without full
    //! ancestor block execution.
    const CBlockIndex *m_fast_sync_pivot_base GUARDED_BY(::cs_main){nullptr};

    //! Earliest block height verified back toward genesis during V2 fast-sync
    //! reverse block peeling (Hole 16). 0 when fully verified back to genesis.
    int m_earliest_verified_height GUARDED_BY(::cs_main){0};

    //! True while V2 fast-sync reverse block peeling is active (i.e.
    //! m_earliest_verified_height > 0).
    std::optional<bool> m_snapsync_enabled_override GUARDED_BY(::cs_main);
    std::optional<bool> m_reversesync_enabled_override GUARDED_BY(::cs_main);
    bool m_fast_sync_active GUARDED_BY(::cs_main){false};

public:
    struct FastSyncPeelResult {
        BlockHash peeled_blockhash{};
        BlockHash parent_blockhash{};
        int parent_height{0};
        int earliest_verified_height{0};
        bool fast_sync_active{false};
        size_t intra_block_spends{0};
        size_t prior_spends_restored{0};
        size_t net_outputs_removed{0};
    };

    //! Reference to a BlockManager instance which itself is shared across all
    //! Chainstate instances.
    node::BlockManager &m_blockman;

    //! The chainstate manager that owns this chainstate. The reference is
    //! necessary so that this instance can check whether it is the active
    //! chainstate within deeply nested method calls.
    ChainstateManager &m_chainman;

    explicit Chainstate(
        CTxMemPool *mempool, node::BlockManager &blockman,
        ChainstateManager &chainman,
        std::optional<BlockHash> from_snapshot_blockhash = std::nullopt);

    //! Return the current role of the chainstate. See `ChainstateManager`
    //! documentation for a description of the different types of chainstates.
    //!
    //! @sa ChainstateRole
    ChainstateRole GetRole() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Initialize the CoinsViews UTXO set database management data structures.
     * The in-memory cache is initialized separately.
     *
     * All parameters forwarded to CoinsViews.
     */
    void InitCoinsDB(size_t cache_size_bytes, bool in_memory, bool should_wipe,
                     std::string leveldb_name = "chainstate");

    //! Initialize the in-memory coins cache (to be done after the health of the
    //! on-disk database is verified).
    void InitCoinsCache(size_t cache_size_bytes)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns whether or not the CoinsViews object has been fully initialized
    //! and we can
    //!          safely flush this object to disk.
    bool CanFlushToDisk() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return m_coins_views && m_coins_views->m_cacheview;
    }

    //! The current chain of blockheaders we consult and build on.
    //! @see CChain, CBlockIndex.
    CChain m_chain;

    //! The block ConnectTip last made the tip in the running tip section,
    //! which the section takes at its end and, if it did nothing else,
    //! reports to the mempool's policy
    std::shared_ptr<const CBlock> m_last_connected GUARDED_BY(::cs_main);

    //! Full header history commitment tree for the active chain. It is derived
    //! entirely from m_chain, so it is kept in memory and never written to disk.
    lotus::v2::HeaderHistoryTree m_header_history_tree GUARDED_BY(::cs_main);

    void SyncHeaderHistoryTreeToChain() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * The blockhash which is the base of the snapshot this chainstate was
     * created from.
     *
     * std::nullopt if this chainstate was not created from a snapshot.
     */
    const std::optional<BlockHash> m_from_snapshot_blockhash{};

    /**
     * The base of the snapshot this chainstate was created from.
     *
     * nullptr if this chainstate was not created from a snapshot.
     */
    const CBlockIndex *SnapshotBase() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    const CBlockIndex *FastSyncPivotBase() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return m_fast_sync_pivot_base;
    }

    int GetEarliestVerifiedHeight() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return m_earliest_verified_height;
    }

    bool IsFastSyncActive() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return m_fast_sync_active;
    }

    void ActivateFastSyncPivot(int pivot_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        m_earliest_verified_height = std::max(0, pivot_height);
        m_fast_sync_active = (m_earliest_verified_height > 0);
    }

    bool IsSnapSyncEnabled() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool IsReverseSyncEnabled() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void SetSnapSyncEnabled(std::optional<bool> enabled) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        m_snapsync_enabled_override = enabled;
    }
    void SetReverseSyncEnabled(std::optional<bool> enabled) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        m_reversesync_enabled_override = enabled;
    }
    /**
     * Whether a block may be the pivot this chainstate fast-syncs to: one
     * not marked invalid, with at least the work of the chain's tip, that
     * CheckFastSyncPivotEligibility accepts. Activating a pivot replaces
     * the coin set with the pivot's, and only the pivot's header vouches
     * for that coin set, so the header must be one the chain would move to
     * and one that is final or buried. `netgroups` is how many network
     * groups of outbound peers hold the pivot in their chain
     * (PeerManager::OutboundNetGroupsWithBlock). Everything that sets a
     * pivot asks this.
     */
    bool CheckFastSyncPivotChoice(const CBlockIndex *pivot, size_t netgroups,
                                  std::string &error) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);
    bool ActivateVerifiedFastSyncPivot(
        CBlockIndex *pindex_pivot,
        const std::vector<lotus::v2::Coin> &coins,
        const lotus::v2::MonetaryState &monetary_state, std::string &error,
        const CBlock *pivot_block = nullptr, size_t netgroups = 0)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);

    bool PeelFastSyncBlock(
        const BlockHash &block_hash,
        const lotus::v2::BlockUndoMessage &undo_msg,
        const CBlock *optional_block,
        FastSyncPeelResult &result_out,
        std::string &err_out)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    bool RecordReversePeeledBlock(int peeled_parent_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        if (!m_fast_sync_active ||
            peeled_parent_height != m_earliest_verified_height - 1) {
            return false;
        }
        m_earliest_verified_height = peeled_parent_height;
        if (m_earliest_verified_height == 0) {
            m_fast_sync_active = false;
        }
        return true;
    }


    /**
     * The set of all CBlockIndex entries that have as much work as our current
     * tip or more, and transaction data needed to be validated (with
     * BLOCK_VALID_TRANSACTIONS for each block and its parents back to the
     * genesis block or an assumeutxo snapshot block). Entries may be failed,
     * though, and pruning nodes may be missing the data for the block.
     */
    std::set<CBlockIndex *, CBlockIndexWorkComparator> setBlockIndexCandidates;

    //! @returns A reference to the in-memory cache of the UTXO set.
    CCoinsViewCache &CoinsTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        Assert(m_coins_views);
        return *Assert(m_coins_views->m_cacheview);
    }

    //! @returns A reference to the on-disk UTXO set database.
    CCoinsViewDB &CoinsDB() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_dbview;
    }

    //! @returns A pointer to the mempool.
    CTxMemPool *GetMempool() { return m_mempool; }

    //! @returns A reference to a wrapped view of the in-memory UTXO set that
    //!     handles disk read errors gracefully.
    CCoinsViewErrorCatcher &CoinsErrorCatcher()
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_catcherview;
    }

    //! Destructs all objects related to accessing the UTXO set.
    void ResetCoinsViews() { m_coins_views.reset(); }

    //! Does this chainstate have a UTXO set attached?
    bool HasCoinsViews() const { return (bool)m_coins_views; }

    //! Issue MDBX page hints while cs_main protects the coins-view lifetime.
    void PrefetchOutpointsLockFree(
        const std::vector<COutPoint> &outpoints) const EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (m_coins_views && outpoints.size() >= 16) {
            m_coins_views->m_dbview.PrefetchOutpointsAsync(outpoints);
        }
    }

    //! The cache size of the on-disk coins view.
    size_t m_coinsdb_cache_size_bytes{0};

    //! The cache size of the in-memory coins view.
    size_t m_coinstip_cache_size_bytes{0};

    //! Resize the CoinsViews caches dynamically and flush state to disk.
    //! @returns true unless an error occurred during the flush.
    bool ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Update the on-disk chain state.
     * The caches and indexes are flushed depending on the mode we're called
     * with if they're too large, if it's been a while since the last write, or
     * always and in all cases if we're in prune mode and are deleting files.
     *
     * If FlushStateMode::NONE is used, then FlushStateToDisk(...) won't do
     * anything besides checking if we need to prune.
     *
     * @returns true unless a system error occurred
     */
    bool FlushStateToDisk(BlockValidationState &state, FlushStateMode mode,
                          int nManualPruneHeight = 0);

    //! Unconditionally flush all changes to disk.
    void ForceFlushStateToDisk();

    //! Prune blockfiles from the disk if necessary and then flush chainstate
    //! changes if we pruned.
    void PruneAndFlush();

    /**
     * Find the best known block, and make it the tip of the block chain. The
     * result is either failure or an activated best chain. pblock is either
     * nullptr or a pointer to a block that is already loaded (to avoid loading
     * it again from disk).
     *
     * ActivateBestChain is split into steps (see ActivateBestChainStep) so that
     * we avoid holding cs_main for an extended period of time; the length of
     * this call may be quite long during reindexing or a substantial reorg.
     *
     * May not be called with cs_main held. May not be called in a
     * validationinterface callback.
     *
     * Note that if this is called while a snapshot chainstate is active, and if
     * it is called on a background chainstate whose tip has reached the base
     * block of the snapshot, its execution will take *MINUTES* while it hashes
     * the background UTXO set to verify the assumeutxo value the snapshot was
     * activated with. `cs_main` will be held during this time.
     * @returns true unless a system error occurred
     */
    bool ActivateBestChain(BlockValidationState &state,
                           std::shared_ptr<const CBlock> pblock = nullptr,
                           avalanche::Processor *const avalanche = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex,
                                 !cs_avalancheFinalizedBlockIndex)
            LOCKS_EXCLUDED(cs_main);

    // Block (dis)connection on a given view:
    DisconnectResult DisconnectBlock(const CBlock &block,
                                     const CBlockIndex *pindex,
                                     CCoinsViewCache &view)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool ConnectBlock(const CBlock &block, BlockValidationState &state,
                      CBlockIndex *pindex, CCoinsViewCache &view,
                      BlockValidationOptions options,
                      Amount *blockFees = nullptr, bool fJustCheck = false)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Apply the effects of a block disconnection on the UTXO set.
    bool DisconnectTip(BlockValidationState &state,
                       DisconnectedBlockTransactions *disconnectpool)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    // Manual block validity manipulation:
    /**
     * Mark a block as precious and reorganize.
     *
     * May not be called in a validationinterface callback.
     */
    bool PreciousBlock(BlockValidationState &state, CBlockIndex *pindex,
                       avalanche::Processor *const avalanche = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex,
                                 !cs_avalancheFinalizedBlockIndex)
            LOCKS_EXCLUDED(cs_main);
    /** Mark a block as invalid. */
    bool InvalidateBlock(BlockValidationState &state, CBlockIndex *pindex)
        LOCKS_EXCLUDED(cs_main)
            EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex,
                                     !cs_avalancheFinalizedBlockIndex);
    /** Park a block. */
    bool ParkBlock(BlockValidationState &state, CBlockIndex *pindex)
        LOCKS_EXCLUDED(cs_main)
            EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex,
                                     !cs_avalancheFinalizedBlockIndex);

    /**
     * Mark a block as finalized by avalanche. A block that is not on the
     * active chain is not marked: it is remembered, and marked when it
     * becomes active. Returns whether the block is final now.
     */
    bool AvalancheFinalizeBlock(CBlockIndex *pindex,
                                avalanche::Processor &avalanche)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);

    /**
     * Clear avalanche finalization.
     */
    void ClearAvalancheFinalizedBlock()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_avalancheFinalizedBlockIndex);

    /**
     * At start-up, once the active chain is loaded and before any chain is
     * selected: take the finalized block from the record kept with the
     * block index. If that block is unknown or not on the active chain, the
     * highest of its ancestors on the active chain is final instead.
     */
    void RestoreAvalancheFinalizedBlock()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_avalancheFinalizedBlockIndex);

    /**
     * Checks if a block is finalized by avalanche voting.
     */
    bool IsBlockAvalancheFinalized(const CBlockIndex *pindex) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_avalancheFinalizedBlockIndex);

    /** Set invalidity status to all descendants of a block */
    void SetBlockFailureFlags(CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Remove invalidity status from a block and its descendants. */
    void ResetBlockFailureFlags(CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    template <typename F>
    bool UpdateFlagsForBlock(CBlockIndex *pindexBase, CBlockIndex *pindex, F f)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    template <typename F, typename C, typename AC>
    void UpdateFlags(CBlockIndex *pindex, CBlockIndex *&pindexReset, F f,
                     C fChild, AC fAncestorWasChanged)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Remove parked status from a block and its descendants. */
    void UnparkBlockAndChildren(CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Remove parked status from a block. */
    void UnparkBlock(CBlockIndex *pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Replay blocks that aren't fully applied to the database. */
    bool ReplayBlocks();

    /**
     * Ensures we have a genesis block in the block tree, possibly writing one
     * to disk.
     */
    bool LoadGenesisBlock();

    void TryAddBlockIndexCandidate(CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void PruneBlockIndexCandidates();

    void ClearBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Find the last common block of this chain and a locator. */
    const CBlockIndex *FindForkInGlobalIndex(const CBlockLocator &locator) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Update the chain tip based on database information, i.e. CoinsTip()'s
     * best block.
     */
    bool LoadChainTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Whether the UTXO tree and monetary state this node holds in memory
     * for a block give the state root in the block's header. False when it
     * holds none.
     */
    bool NativeBlockStateMatchesHeader(const CBlockIndex *index) const;

    /**
     * Makes sure the state of `target` is in memory. When it is not, it is
     * derived from the nearest block whose state is (or from the block the
     * UTXO tree store was flushed at): back along that block's branch to
     * the fork with `target` by undoing blocks with their undo data, then
     * forward to `target` by applying blocks with the ordinary state
     * transition. Every state on the way is checked against its block's
     * header. Returns false, with a message naming the block that stopped
     * it, when a block or undo record needed is not on disk, when a block's
     * recorded monetary state is no longer kept, or when a derived state
     * does not match its header. Throws V2StateCacheError when the store
     * fails.
     */
    bool EnsureBlockState(const CBlockIndex *target, std::string &error)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Brings the UTXO tree to the tip after LoadChainTip: the store holds
     * the tree of the block it was last flushed at, and the coins database
     * may be ahead of it, or on another branch after an interrupted
     * reorganisation. Returns false, with a message for the operator, when
     * that is not possible; the node must not run then.
     */
    bool LoadNativeBlockStates(std::string &error)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Derives the state of a block from its parent's, which is in memory,
    //! by the ordinary state transition, and checks it against the header.
    bool DeriveBlockStateFromParent(const CBlockIndex *index,
                                    std::string &error)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! Derives the state of a block's parent from the block's own, which is
    //! in memory, with the block's undo data, and checks it against the
    //! parent's header.
    bool DeriveParentBlockState(const CBlockIndex *child, std::string &error)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Writes the UTXO tree of the coins database's best block to the tree
     * store, after the coins database itself was written. Throws
     * V2StateCacheError when the store fails.
     */
    void FlushBlockStateTree() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Dictates whether we need to flush the cache to disk or not.
    //!
    //! @return the state of the size of the coins cache.
    CoinsCacheSizeState GetCoinsCacheSizeState()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CoinsCacheSizeState
    GetCoinsCacheSizeState(size_t max_coins_cache_size_bytes,
                           size_t max_mempool_size_bytes)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    std::string ToString() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Indirection necessary to make lock annotations work with an optional
    //! mempool.
    RecursiveMutex *MempoolMutex() const LOCK_RETURNED(m_mempool->cs) {
        return m_mempool ? &m_mempool->cs : nullptr;
    }

private:
    bool ActivateBestChainStep(
        BlockValidationState &state, CBlockIndex *pindexMostWork,
        const std::shared_ptr<const CBlock> &pblock, bool &fInvalidFound,
        const avalanche::Processor *const avalanche = nullptr,
        ChainstateRole = ChainstateRole::NORMAL)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs,
                                 !cs_avalancheFinalizedBlockIndex);
    bool ConnectTip(BlockValidationState &state,
                    BlockPolicyValidationState &blockPolicyState,
                    CBlockIndex *pindexNew,
                    const std::shared_ptr<const CBlock> &pblock,
                    DisconnectedBlockTransactions &disconnectpool,
                    const avalanche::Processor *const avalanche = nullptr,
                    ChainstateRole chainstate_role = ChainstateRole::NORMAL)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs,
                                 !cs_avalancheFinalizedBlockIndex);
    void InvalidBlockFound(CBlockIndex *pindex,
                           const BlockValidationState &state)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, !cs_avalancheFinalizedBlockIndex);
    CBlockIndex *
    FindMostWorkChain(std::vector<const CBlockIndex *> &blocksToReconcile,
                      const avalanche::Processor *avalanche)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, !cs_avalancheFinalizedBlockIndex);

    bool RollforwardBlock(const CBlockIndex *pindex, CCoinsViewCache &inputs)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void UnparkBlockImpl(CBlockIndex *pindex, bool fClearChildren)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool UnwindBlock(BlockValidationState &state, CBlockIndex *pindex,
                     bool invalidate)
        EXCLUSIVE_LOCKS_REQUIRED(m_chainstate_mutex,
                                 !cs_avalancheFinalizedBlockIndex);

    void CheckForkWarningConditions() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void CheckForkWarningConditionsOnNewFork(CBlockIndex *pindexNewForkTip)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void InvalidChainFound(CBlockIndex *pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, !cs_avalancheFinalizedBlockIndex);

    const CBlockIndex *FindBlockToFinalize(CBlockIndex *pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Check warning conditions and do some notifications on new chain tip set.
     */
    void UpdateTip(const CBlockIndex *pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    NodeClock::time_point m_next_write{NodeClock::time_point::max()};

    /**
     * In case of an invalid snapshot, rename the coins leveldb directory so
     * that it can be examined for issue diagnosis.
     */
    [[nodiscard]] util::Result<void> InvalidateCoinsDBOnDisk()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    friend ChainstateManager;
};

enum class SnapshotCompletionResult {
    SUCCESS,
    SKIPPED,

    // Expected assumeutxo configuration data is not found for the height of the
    // base block.
    MISSING_CHAINPARAMS,

    // Failed to generate UTXO statistics (to check UTXO set hash) for the
    // background chainstate.
    STATS_FAILED,

    // The UTXO set hash of the background validation chainstate does not match
    // the one expected by assumeutxo chainparams.
    HASH_MISMATCH,

    // The blockhash of the current tip of the background validation chainstate
    // does not match the one expected by the snapshot chainstate.
    BASE_BLOCKHASH_MISMATCH,
};

/**
 * Provides an interface for creating and interacting with one or two
 * chainstates: an IBD chainstate generated by downloading blocks, and
 * an optional snapshot chainstate loaded from a UTXO snapshot. Managed
 * chainstates can be maintained at different heights simultaneously.
 *
 * This class provides abstractions that allow the retrieval of the current
 * most-work chainstate ("Active") as well as chainstates which may be in
 * background use to validate UTXO snapshots.
 *
 * Definitions:
 *
 * *IBD chainstate*: a chainstate whose current state has been "fully"
 *   validated by the initial block download process.
 *
 * *Snapshot chainstate*: a chainstate populated by loading in an
 *    assumeutxo UTXO snapshot.
 *
 * *Active chainstate*: the chainstate containing the current most-work
 *    chain. Consulted by most parts of the system (net_processing,
 *    wallet) as a reflection of the current chain and UTXO set.
 *    This may either be an IBD chainstate or a snapshot chainstate.
 *
 * *Background IBD chainstate*: an IBD chainstate for which the
 *    IBD process is happening in the background while use of the
 *    active (snapshot) chainstate allows the rest of the system to function.
 */
class ChainstateManager {
private:
    //! The chainstate used under normal operation (i.e. "regular" IBD) or, if
    //! a snapshot is in use, for background validation.
    //!
    //! Its contents (including on-disk data) will be deleted *upon shutdown*
    //! after background validation of the snapshot has completed. We do not
    //! free the chainstate contents immediately after it finishes validation
    //! to cautiously avoid a case where some other part of the system is still
    //! using this pointer (e.g. net_processing).
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    std::unique_ptr<Chainstate> m_ibd_chainstate GUARDED_BY(::cs_main);

    //! A chainstate initialized on the basis of a UTXO snapshot. If this is
    //! non-null, it is always our active chainstate.
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    std::unique_ptr<Chainstate> m_snapshot_chainstate GUARDED_BY(::cs_main);

    //! Points to either the ibd or snapshot chainstate; indicates our
    //! most-work chain.
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    Chainstate *m_active_chainstate GUARDED_BY(::cs_main){nullptr};

    CBlockIndex *m_best_invalid GUARDED_BY(::cs_main){nullptr};
    CBlockIndex *m_best_parked GUARDED_BY(::cs_main){nullptr};

    /** The last header for which a headerTip notification was issued. */
    CBlockIndex *m_last_notified_header GUARDED_BY(GetMutex()){nullptr};

    bool NotifyHeaderTip() LOCKS_EXCLUDED(GetMutex());

    //! Internal helper for ActivateSnapshot().
    //!
    //! De-serialization of a snapshot that is created with
    //! the dumptxoutset RPC.
    //! To reduce space the serialization format of the snapshot avoids
    //! duplication of tx hashes. The code takes advantage of the guarantee by
    //! leveldb that keys are lexicographically sorted.
    [[nodiscard]] bool
    PopulateAndValidateSnapshot(Chainstate &snapshot_chainstate,
                                AutoFile &coins_file,
                                const node::SnapshotMetadata &metadata);
    /**
     * If a block header hasn't already been seen, call CheckBlockHeader on it,
     * ensure that it doesn't descend from an invalid block, and then add it to
     * m_block_index.
     * Caller must set min_pow_checked=true in order to add a new header to the
     * block index (permanent memory storage), indicating that the header is
     * known to be part of a sufficiently high-work chain (anti-dos check).
     */
    bool AcceptBlockHeader(
        const CBlockHeader &block, BlockValidationState &state,
        CBlockIndex **ppindex, bool min_pow_checked,
        const std::optional<CCheckpointData> &test_checkpoints = std::nullopt)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend Chainstate;

    //! Return true if a chainstate is considered usable.
    //!
    //! This is false when a background validation chainstate has completed its
    //! validation of an assumed-valid chainstate, or when a snapshot
    //! chainstate has been found to be invalid.
    bool IsUsable(const Chainstate *const pchainstate) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return pchainstate && !pchainstate->m_disabled;
    }

    /** Most recent headers presync progress update, if any, for rate-limiting. */
    std::optional<SteadyMilliseconds>
        m_last_presync_update GUARDED_BY(::cs_main){};

    //! A queue for script verifications that have to be performed by worker
    //! threads.
    CCheckQueue<CScriptCheck> m_script_check_queue;

    //! Timers and counters used for benchmarking validation in both background
    //! and active chainstates.
    SteadyClock::duration GUARDED_BY(::cs_main) time_check{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_forks{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_verify{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_index{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_total{};
    int64_t GUARDED_BY(::cs_main) num_blocks_total{0};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect_total{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_flush{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_chainstate{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_post_connect{};

public:
    using Options = kernel::ChainstateManagerOpts;

    explicit ChainstateManager(const util::SignalInterrupt &interrupt,
                               Options options,
                               node::BlockManager::Options blockman_options);

    //! Function to restart active indexes; set dynamically to avoid a circular
    //! dependency on `base/index.cpp`.
    std::function<void()> snapshot_download_completed = std::function<void()>();

    const Config &GetConfig() const { return m_options.config; }

    const CChainParams &GetParams() const {
        return m_options.config.GetChainParams();
    }
    const Consensus::Params &GetConsensus() const {
        return m_options.config.GetChainParams().GetConsensus();
    }
    bool ShouldCheckBlockIndex() const;
    const arith_uint256 &MinimumChainWork() const {
        return *Assert(m_options.minimum_chain_work);
    }
    const BlockHash &AssumedValidBlock() const {
        return *Assert(m_options.assumed_valid_block);
    }
    kernel::Notifications &GetNotifications() const {
        return m_options.notifications;
    }

    /**
     * Make various assertions about the state of the block index.
     *
     * By default this only executes fully when using the Regtest chain;
     * see: m_options.check_block_index.
     */
    void CheckBlockIndex();

    /**
     * Alias for ::cs_main.
     * Should be used in new code to make it easier to make ::cs_main a member
     * of this class.
     * Generally, methods of this class should be annotated to require this
     * mutex. This will make calling code more verbose, but also help to:
     * - Clarify that the method will acquire a mutex that heavily affects
     *   overall performance.
     * - Force call sites to think how long they need to acquire the mutex to
     *   get consistent results.
     */
    RecursiveMutex &GetMutex() const LOCK_RETURNED(::cs_main) {
        return ::cs_main;
    }

    const util::SignalInterrupt &m_interrupt;
    const Options m_options;
    //! A single BlockManager instance is shared across each constructed
    //! chainstate to avoid duplicating block metadata.
    node::BlockManager m_blockman;

    ValidationCache m_validation_cache;

    /**
     * Whether initial block download has ended and IsInitialBlockDownload
     * should return false from now on.
     *
     * Mutable because we need to be able to mark IsInitialBlockDownload()
     * const, which latches this for caching purposes.
     */
    mutable std::atomic<bool> m_cached_finished_ibd{false};

    /**
     * Every received block is assigned a unique and increasing identifier, so
     * we know which one to give priority in case of a fork.
     * Blocks loaded from disk are assigned id 0, so start the counter at 1.
     */
    std::atomic<int32_t> nBlockSequenceId{1};

    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;
    /** chainwork for the last block that preciousblock has been applied to. */
    arith_uint256 nLastPreciousChainwork = 0;

    // Reset the memory-only sequence counters we use to track block arrival
    // (used by tests to reset state)
    void ResetBlockSequenceCounters() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        nBlockSequenceId = 1;
        nBlockReverseSequenceId = -1;
    }

    /**
     * In order to efficiently track invalidity of headers, we keep the set of
     * blocks which we tried to connect and found to be invalid here (ie which
     * were set to BLOCK_FAILED_VALID since the last restart). We can then
     * walk this set and check if a new header is a descendant of something in
     * this set, preventing us from having to walk m_block_index when we try
     * to connect a bad block and fail.
     *
     * While this is more complicated than marking everything which descends
     * from an invalid block as invalid at the time we discover it to be
     * invalid, doing so would require walking all of m_block_index to find all
     * descendants. Since this case should be very rare, keeping track of all
     * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
     * well.
     *
     * Because we already walk m_block_index in height-order at startup, we go
     * ahead and mark descendants of invalid blocks as FAILED_CHILD at that
     * time, instead of putting things in this set.
     */
    std::set<CBlockIndex *> m_failed_blocks;

    /**
     * Best header we've seen so far (used for getheaders queries' starting
     * points).
     */
    CBlockIndex *m_best_header GUARDED_BY(::cs_main){nullptr};

    //! The total number of bytes available for us to use across all in-memory
    //! coins caches. This will be split somehow across chainstates.
    size_t m_total_coinstip_cache{0};
    //
    //! The total number of bytes available for us to use across all leveldb
    //! coins databases. This will be split somehow across chainstates.
    size_t m_total_coinsdb_cache{0};

    //! Instantiate a new chainstate.
    //!
    //! @param[in] mempool              The mempool to pass to the chainstate
    //                                  constructor
    Chainstate &InitializeChainstate(CTxMemPool *mempool)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get all chainstates currently being used.
    std::vector<Chainstate *> GetAll();

    //! Construct and activate a Chainstate on the basis of UTXO snapshot data.
    //!
    //! Steps:
    //!
    //! - Initialize an unused Chainstate.
    //! - Load its `CoinsViews` contents from `coins_file`.
    //! - Verify that the hash of the resulting coinsdb matches the expected
    //!   hash per assumeutxo chain parameters.
    //! - Wait for our headers chain to include the base block of the snapshot.
    //! - "Fast forward" the tip of the new chainstate to the base of the
    //!   snapshot, faking nTx* block index data along the way.
    //! - Move the new chainstate to `m_snapshot_chainstate` and make it our
    //!   ActiveChainstate().
    [[nodiscard]] util::Result<CBlockIndex *>
    ActivateSnapshot(AutoFile &coins_file,
                     const node::SnapshotMetadata &metadata, bool in_memory);

    //! Once the background validation chainstate has reached the height which
    //! is the base of the UTXO snapshot in use, compare its coins to ensure
    //! they match those expected by the snapshot.
    //!
    //! If the coins match (expected), then mark the validation chainstate for
    //! deletion and continue using the snapshot chainstate as active.
    //! Otherwise, revert to using the ibd chainstate and shutdown.
    SnapshotCompletionResult MaybeCompleteSnapshotValidation()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Returns nullptr if no snapshot has been loaded.
    const CBlockIndex *GetSnapshotBaseBlock() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! The most-work chain.
    Chainstate &ActiveChainstate() const;
    CChain &ActiveChain() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return ActiveChainstate().m_chain;
    }
    int ActiveHeight() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return ActiveChain().Height();
    }
    CBlockIndex *ActiveTip() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return ActiveChain().Tip();
    }

    const CBlockIndex *GetAvalancheFinalizedTip() const;

    //! Protect both the active-chainstate pointer and its coins view during page hints.
    void PrefetchActiveOutpointsLockFree(
        const std::vector<COutPoint> &outpoints) const {
        LOCK(cs_main);
        if (m_active_chainstate) {
            m_active_chainstate->PrefetchOutpointsLockFree(outpoints);
        }
    }

    //! The state of a background sync (for net processing)
    bool BackgroundSyncInProgress() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return IsUsable(m_snapshot_chainstate.get()) &&
               IsUsable(m_ibd_chainstate.get());
    }

    //! The tip of the background sync chain
    const CBlockIndex *GetBackgroundSyncTip() const
        EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return BackgroundSyncInProgress() ? m_ibd_chainstate->m_chain.Tip()
                                          : nullptr;
    }

    node::BlockMap &BlockIndex() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        return m_blockman.m_block_index;
    }

    //! @returns true if a snapshot-based chainstate is in use. Also implies
    //!          that a background validation chainstate is also in use.
    bool IsSnapshotActive() const;

    std::optional<BlockHash> SnapshotBlockhash() const;

    //! Is there a snapshot in use and has it been fully validated?
    bool IsSnapshotValidated() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return m_snapshot_chainstate && m_ibd_chainstate &&
               m_ibd_chainstate->m_disabled;
    }

    /**
     * Check whether we are doing an initial block download (synchronizing from
     * disk or network)
     */
    bool IsInitialBlockDownload() const;

    /** Attempt one ordinary serving rebuild. Returns true on a retryable failure. */
    bool WarmDeferredFastSyncTree(const std::function<bool()> &stop);
    bool CanAdvertiseFastSyncService() const;

    /**
     * Import blocks from an external file
     *
     * During reindexing, this function is called for each block file
     * (datadir/blocks/blk?????.dat). It reads all blocks contained in the given
     * file and attempts to process them (add them to the block index). The
     * blocks may be out of order within each file and across files. Often this
     * function reads a block but finds that its parent hasn't been read yet, so
     * the block can't be processed yet. The function will add an entry to the
     * blocks_with_unknown_parent map (which is passed as an argument), so that
     * when the block's parent is later read and processed, this function can
     * re-read the child block from disk and process it.
     *
     * Because a block's parent may be in a later file, not just later in the
     * same file, the blocks_with_unknown_parent map must be passed in and out
     * with each call. It's a multimap, rather than just a map, because multiple
     * blocks may have the same parent (when chain splits or stale blocks
     * exist). It maps from parent-hash to child-disk-position.
     *
     * This function can also be used to read blocks from user-specified block
     * files using the -loadblock= option. There's no unknown-parent tracking,
     * so the last two arguments are omitted.
     *
     *
     * @param[in]     file_in File containing blocks to read
     * @param[in]     dbp     (optional) Disk block position (only for reindex)
     * @param[in,out] blocks_with_unknown_parent
     *                        (optional) Map of disk positions for blocks with
     *                        unknown parent, key is parent block hash
     *                        (only used for reindex)
     */
    void LoadExternalBlockFile(AutoFile &file_in, FlatFilePos *dbp = nullptr,
                               std::multimap<BlockHash, FlatFilePos>
                                   *blocks_with_unknown_parent = nullptr,
                               avalanche::Processor *const avalanche = nullptr);

    /**
     * Process an incoming block. This only returns after the best known valid
     * block is made active. Note that it does not, however, guarantee that the
     * specific block passed to it has been checked for validity!
     *
     * If you want to *possibly* get feedback on whether block is valid, you
     * must install a CValidationInterface (see validationinterface.h) - this
     * will have its BlockChecked method called whenever *any* block completes
     * validation.
     *
     * Note that we guarantee that either the proof-of-work is valid on block,
     * or (and possibly also) BlockChecked will have been called.
     *
     * May not be called in a validationinterface callback.
     *
     * @param[in]   block  The block we want to process.
     * @param[in]   force_processing Process this block even if unrequested;
     *                               used for non-network block sources.
     * @param[in]   min_pow_checked  True if proof-of-work anti-DoS checks have
     *                               been done by caller for headers chain
     *                               (note: only affects headers acceptance; if
     *                               block header is already present in block
     *                               index then this parameter has no effect)
     * @param[out]  new_block A boolean which is set to indicate if the block
     * was first received via this call.
     * @returns     If the block was processed, independently of block validity
     */
    bool ProcessNewBlock(const std::shared_ptr<const CBlock> &block,
                         bool force_processing, bool min_pow_checked,
                         bool *new_block,
                         avalanche::Processor *const avalanche = nullptr)
        LOCKS_EXCLUDED(cs_main);

    /**
     * Start reading the UTXO database pages of the coins this block spends
     * on background threads (see node::BlockPrefetcher), if the block is
     * large enough and its header has valid proof of work. Never affects
     * validation; costs a brief cs_main lock to find the coins database.
     * Called as soon as a block is received, and again (deduplicated) by
     * ProcessNewBlock.
     */
    void PrefetchBlockCoins(const std::shared_ptr<const CBlock> &block)
        EXCLUSIVE_LOCKS_REQUIRED(!::cs_main);
    //! As PrefetchBlockCoins, with cs_main already held by the caller.
    void PrefetchBlockCoinsLocked(const std::shared_ptr<const CBlock> &block)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! The background prefetcher (for tests and statistics).
    node::BlockPrefetcher &GetBlockPrefetcher() { return *m_block_prefetcher; }

    /**
     * Process incoming block headers.
     *
     * May not be called in a validationinterface callback.
     *
     * @param[in]  block         The block headers themselves.
     * @param[in]  min_pow_checked  True if proof-of-work anti-DoS checks have
     *                              been done by caller for headers chain
     * @param[out] state         This may be set to an Error state if any error
     *                           occurred processing them.
     * @param[out] ppindex       If set, the pointer will be set to point to the
     *                           last new block index object for the given
     * headers.
     * @return True if block headers were accepted as valid.
     */
    bool ProcessNewBlockHeaders(
        const std::vector<CBlockHeader> &block, bool min_pow_checked,
        BlockValidationState &state, const CBlockIndex **ppindex = nullptr,
        const std::optional<CCheckpointData> &test_checkpoints = std::nullopt)
        LOCKS_EXCLUDED(cs_main);

    /**
     * Sufficiently validate a block for disk storage (and store on disk).
     *
     * @param[in]   pblock          The block we want to process.
     * @param[in]   fRequested      Whether we requested this block from a
     *                              peer.
     * @param[in]   dbp             The location on disk, if we are importing
     *                              this block from prior storage.
     * @param[in]   min_pow_checked True if proof-of-work anti-DoS checks have
     *                              been done by caller for headers chain
     *
     * @param[out]  state       The state of the block validation.
     * @param[out]  fNewBlock   Optional return parameter to indicate if the
     *                          block is new to our storage.
     *
     * @returns   False if the block or header is invalid, or if saving to disk
     *            fails (likely a fatal error); true otherwise.
     */
    bool AcceptBlock(const std::shared_ptr<const CBlock> &pblock,
                     BlockValidationState &state, bool fRequested,
                     const FlatFilePos *dbp, bool *fNewBlock,
                     bool min_pow_checked,
                     const avalanche::Processor *avalanche = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void ReceivedBlockTransactions(const CBlock &block, CBlockIndex *pindexNew,
                                   const FlatFilePos &pos)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Try to add a transaction to the memory pool.
     *
     * @param[in]  tx              The transaction to submit for mempool
     *                             acceptance.
     * @param[in]  test_accept     When true, run validation checks but don't
     *                             submit to mempool.
     */
    [[nodiscard]] MempoolAcceptResult
    ProcessTransaction(const CTransactionRef &tx, bool test_accept = false,
                       const MempoolAdmissionLimits &limits = {},
                       const PrecomputedAdmissionChecks *precomputed = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Load the block tree and coins database from disk, initializing state if
    //! we're running with -reindex
    bool LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Check to see if caches are out of balance and if so, call
    //! ResizeCoinsCaches() as needed.
    void MaybeRebalanceCaches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * This is used by net_processing to report pre-synchronization progress of
     * headers, as headers are not yet fed to validation during that time, but
     * validation is (for now) responsible for logging and signalling through
     * NotifyHeaderTip, so it needs this information.
     */
    void ReportHeadersPresync(const arith_uint256 &work, int64_t height,
                              int64_t timestamp);

    //! When starting up, search the datadir for a chainstate based on a UTXO
    //! snapshot that is in the process of being validated.
    bool DetectSnapshotChainstate(CTxMemPool *mempool)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    void ResetChainstates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Remove the snapshot-based chainstate and all on-disk artifacts.
    //! Used when reindex{-chainstate} is called during snapshot use.
    [[nodiscard]] bool DeleteSnapshotChainstate()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Switch the active chainstate to one based on a UTXO snapshot that was
    //! loaded previously.
    Chainstate &ActivateExistingSnapshot(BlockHash base_blockhash)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! If we have validated a snapshot chain during this runtime, copy its
    //! chainstate directory over to the main `chainstate` location, completing
    //! validation of the snapshot.
    //!
    //! If the cleanup succeeds, the caller will need to ensure chainstates are
    //! reinitialized, since ResetChainstates() will be called before leveldb
    //! directories are moved or deleted.
    //!
    //! @sa node/chainstate:LoadChainstate()
    bool ValidatedSnapshotCleanup() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns the chainstate that indexes should consult when ensuring that
    //!   an index is synced with a chain where we can expect block index
    //!   entries to have BLOCK_HAVE_DATA beneath the tip.
    //!
    //!   In other words, give us the chainstate for which we can reasonably
    //!   expect that all blocks beneath the tip have been indexed. In practice
    //!   this means when using an assumed-valid chainstate based upon a
    //!   snapshot, return only the fully validated chain.
    Chainstate &GetChainstateForIndexing() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the [start, end] (inclusive) of block heights we can prune.
    //!
    //! start > end is possible, meaning no blocks can be pruned.
    std::pair<int, int> GetPruneRange(const Chainstate &chainstate,
                                      int last_height_can_prune)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the height of the base block of the snapshot in use, if one
    //! exists, else nullopt.
    std::optional<int> GetSnapshotBaseHeight() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CCheckQueue<CScriptCheck> &GetCheckQueue() { return m_script_check_queue; }

    //! If, due to invalidation / reconsideration of blocks, the previous
    //! best header is no longer valid / guaranteed to be the most-work
    //! header in our block-index not known to be invalid, recalculate it.
    void RecalculateBestHeader() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Dump the recent block headers reception time to a file. */
    bool DumpRecentHeadersTime(const fs::path &filePath) const
        EXCLUSIVE_LOCKS_REQUIRED(GetMutex());
    /** Load the recent block headers reception time from a file. */
    bool LoadRecentHeadersTime(const fs::path &filePath)
        EXCLUSIVE_LOCKS_REQUIRED(GetMutex());

private:
    //! Declared last, so destroyed (its threads joined) first.
    std::unique_ptr<node::BlockPrefetcher> m_block_prefetcher;
};

/** Deployment* info via ChainstateManager */
template <typename DEP>
bool DeploymentActiveAfter(const CBlockIndex *pindexPrev,
                           const ChainstateManager &chainman, DEP dep) {
    return DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), dep);
}

template <typename DEP>
bool DeploymentActiveAt(const CBlockIndex &index,
                        const ChainstateManager &chainman, DEP dep) {
    return DeploymentActiveAt(index, chainman.GetConsensus(), dep);
}

#endif // BITCOIN_VALIDATION_H
