// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2018 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <validation.h>

#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/coinstats.h>
#include <kernel/disconnected_transactions.h>
#include <kernel/mempool_entry.h>

#include <arith_uint256.h>
#include <avalanche/avalanche.h>
#include <avalanche/processor.h>
#include <blockvalidity.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <checkqueue.h>
#include <common/args.h>
#include <config.h>
#include <consensus/activation.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <hash.h>
#include <kernel/notifications_interface.h>
#include <limits>
#include <logging.h>
#include <logging/timer.h>
#include <logging/values.h>
#include <node/blockstorage.h>
#include <node/metrics.h>
#include <node/snapshot.h>
#include <node/utxo_snapshot.h>
#include <policy/block/parkingpolicy.h>
#include <policy/block/preconsensus.h>
#include <policy/block/rtt.h>
#include <policy/block/stakingrewards.h>
#include <policy/block/treasury.h>
#include <policy/policy.h>
#include <policy/reader_budget.h>
#include <policy/settings.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <lotus_v2/block_size_limit.h>
#include <lotus_v2/node_profile.h>
#include <lotus_v2/block_cost.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/output.h>
#include <lotus_v2/tagged_hash.h>
#include <lotus_v2/vm.h>
#include <random.h>
#include <reverse_iterator.h>
#include <rpc/async_waiter.h>
#include <script/script.h>
#include <script/bridge_checker.h>
#include <script/scriptcache.h>
#include <script/sigcache.h>
#include <tinyformat.h>
#include <txdb.h>
#include <txmempool.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/moneystr.h>
#include <util/parallel_range.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/trace.h>
#include <util/translation.h>
#include <validationinterface.h>
#include <warnings.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <string_view>
#include <condition_variable>
#include <deque>
#include <numeric>
#include <optional>
#include <string>
#include <thread>
#include <tuple>

using kernel::CCoinsStats;
using kernel::CoinStatsHashType;
using kernel::ComputeUTXOStats;
using kernel::Notifications;

using fsbridge::FopenFn;
using node::BlockManager;
using node::BlockMap;
using node::SnapshotMetadata;

namespace {
/**
 * The spent-coin record of a token mint input (flags 3). A mint input names
 * a token, not a coin: it resolves nothing, and disconnect restores nothing
 * for it. Every per-input vector (block undo, the spent coins script checks
 * read) still holds one record per input, so a mint input gets this
 * placeholder: an unspent, zero-value, empty-script coin, which the undo
 * codec can write.
 */
Coin MintInputCoin() {
    return Coin(CTxOut(Amount::zero(), CScript()), 1, false);
}

/**
 * The details of a failed witness program: which witness of the input, and
 * the VM's own error, as testvmtransaction reports it.
 */
std::string WitnessFailure(size_t witness,
                           const lotus::v2::VmChargedResult &result) {
    const std::string &error = result.invocation.error;
    return strprintf(", witness %u: %s", witness,
                     !error.empty() ? error
                     : !result.charged ? "invocation cost unavailable"
                                       : "failed");
}
} // namespace

/**
 * Time window to wait between writing blocks/block index and chainstate to
 * disk.
 * Randomize writing time inside the window to prevent a situation where the
 * network over time settles into a few cohorts of synchronized writers.
 */
static constexpr auto DATABASE_WRITE_INTERVAL_MIN{50min};
static constexpr auto DATABASE_WRITE_INTERVAL_MAX{70min};
const std::vector<std::string> CHECKLEVEL_DOC{
    "level 0 reads the blocks from disk",
    "level 1 verifies block validity",
    "level 2 verifies undo data",
    "level 3 checks disconnection of tip blocks",
    "level 4 tries to reconnect the blocks",
    "each level includes the checks of the previous levels",
};
/**
 * The number of blocks to keep below the deepest prune lock.
 * There is nothing special about this number. It is higher than what we
 * expect to see in regular mainnet reorgs, but not so high that it would
 * noticeably interfere with the pruning mechanism.
 * */
static constexpr int PRUNE_LOCK_BUFFER{10};

static constexpr uint64_t HEADERS_TIME_VERSION{1};

GlobalMutex g_best_block_mutex;
std::condition_variable g_best_block_cv;
const CBlockIndex *g_best_block;

/** The signature checks a block may do under a block size limit, as the
 * limiter counts them. */
static int64_t MaxBlockSigChecks(uint64_t block_size_limit) {
    return int64_t(std::min<uint64_t>(
        GetMaxBlockSigChecksCount(block_size_limit),
        uint64_t(std::numeric_limits<int64_t>::max())));
}

const CBlockIndex *
Chainstate::FindForkInGlobalIndex(const CBlockLocator &locator) const {
    AssertLockHeld(cs_main);

    // Find the latest block common to locator and chain - we expect that
    // locator.vHave is sorted descending by height.
    for (const BlockHash &hash : locator.vHave) {
        const CBlockIndex *pindex{m_blockman.LookupBlockIndex(hash)};
        if (pindex) {
            if (m_chain.Contains(pindex)) {
                return pindex;
            }
            if (pindex->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
                return m_chain.Tip();
            }
        }
    }
    return m_chain.Genesis();
}

static uint32_t GetNextBlockScriptFlags(const CBlockIndex *pindex,
                                        const ChainstateManager &chainman);

namespace {
/**
 * A helper which calculates heights of inputs of a given transaction.
 *
 * @param[in] tip    The current chain tip. If an input belongs to a mempool
 *                   transaction, we assume it will be confirmed in the next
 *                   block.
 * @param[in] coins  Any CCoinsView that provides access to the relevant coins.
 * @param[in] tx     The transaction being evaluated.
 *
 * @returns A vector of input heights or nullopt, in case of an error.
 */
std::optional<std::vector<int>> CalculatePrevHeights(const CBlockIndex &tip,
                                                     const CCoinsView &coins,
                                                     const CTransaction &tx) {
    std::vector<int> prev_heights;
    prev_heights.resize(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].nFlags == 3) {
            prev_heights[i] = 0;
            continue;
        }
        if (auto coin{coins.GetCoin(tx.vin[i].prevout)}) {
            // Assume all mempool transaction confirm in the next block.
            prev_heights[i] = coin->GetHeight() == MEMPOOL_HEIGHT
                                  ? tip.nHeight + 1
                                  : coin->GetHeight();
        } else {
            LogInfoEvent(
                BCLog::ALL, "transaction_input_missing",
                "ERROR: {source_function}: Missing input {input_index} in transaction '{tx_hash}'")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::InputIndex, i)
                .Field(BCLog::LogField::TxHash, tx.GetHash());
            return std::nullopt;
        }
    }
    return prev_heights;
}
} // namespace

std::optional<LockPoints> CalculateLockPointsAtTip(CBlockIndex *tip,
                                                   const CCoinsView &coins_view,
                                                   const CTransaction &tx) {
    assert(tip);
    auto prev_heights{CalculatePrevHeights(*tip, coins_view, tx)};
    if (!prev_heights.has_value()) {
        return std::nullopt;
    }

    CBlockIndex next_tip;
    next_tip.pprev = tip;
    // When SequenceLocks() is called within ConnectBlock(), the height
    // of the block *being* evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than
    // active_chainstate.m_chain.Height()
    next_tip.nHeight = tip->nHeight + 1;
    const auto [min_height, min_time] = CalculateSequenceLocks(
        tx, STANDARD_LOCKTIME_VERIFY_FLAGS, prev_heights.value(), next_tip);

    return LockPoints{min_height, min_time};
}

bool CheckSequenceLocksAtTip(CBlockIndex *tip, const LockPoints &lock_points) {
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocksAtTip() uses active_chainstate.m_chain.Height()+1 to
    // evaluate height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being* evaluated is what is
    // used. Thus if we want to know if a transaction can be part of the *next*
    // block, we need to use one more than active_chainstate.m_chain.Height()
    index.nHeight = tip->nHeight + 1;

    return EvaluateSequenceLocks(index, {lock_points.height, lock_points.time});
}

// Command-line argument "-replayprotectionactivationtime=<timestamp>" will
// cause the node to switch to replay protected SigHash ForkID value when the
// median timestamp of the previous 11 blocks is greater than or equal to
// <timestamp>. Defaults to the pre-defined timestamp when not set.
static bool
IsReplayProtectionEnabled(const Consensus::Params &params,
                          const CBlockIndex *pindexPrev,
                          const std::optional<int64_t> activation_time) {
    if (pindexPrev == nullptr) {
        return false;
    }

    return pindexPrev->GetMedianTimePast() >=
           activation_time.value_or(0xffffffff);
}

/** Request-local native success. Only Prepare can construct one; there is
 * no failure cache and no mutable deferred run escapes unlocked verification. */
class NativeAdmissionPreparation {
    struct Rules {
        const lotus::v2::TxProfile *transaction;
        const lotus::v2::VmProfile *vm;
        const lotus::v2::VmCostProfile *cost;
        const lotus::v2::DeferredCheckRegistry *deferred;
        bool operator==(const Rules &) const = default;
        static Rules Current() {
            // These exact process-local objects are immutable. Preparations
            // never survive the process or cross a rule-set replacement.
            return {&lotus::v2::DefaultTxProfile, &NodeV2VmProfile(),
                    &NodeV2VmCost(),
                    &lotus::v2::DeferredCheckRegistry::Consensus()};
        }
    };
    const TxHash m_txhash;
    const ChainstateManager *const m_chainman;
    const CTxMemPool *const m_pool;
    const BlockHash m_tip;
    const int m_height;
    const int64_t m_mtp;
    const uint32_t m_next_flags;
    const lotus::v2::ChainId m_chain_id;
    const Rules m_rules{Rules::Current()};
    const std::vector<Coin> m_coins;
    const Amount m_base_fee;
    int m_standard_sigchecks{0};
    int m_consensus_sigchecks{0};
    mutable bool m_reused GUARDED_BY(cs_main){false};

    static bool SameCoin(const Coin &current, const Coin &prepared) {
        return !current.IsSpent() && !prepared.IsSpent() &&
               current.GetTxOut() == prepared.GetTxOut() &&
               current.GetHeight() == prepared.GetHeight() &&
               current.IsCoinBase() == prepared.IsCoinBase() &&
               current.nFeePerOutput == prepared.nFeePerOutput &&
               current.nExpirationHeight == prepared.nExpirationHeight;
    }

    NativeAdmissionPreparation(const CTransaction &tx,
                              const node::ChainAndMempoolSnapshot &snapshot,
                              const lotus::v2::ChainId &chain,
                              std::vector<Coin> coins, Amount base_fee)
        : m_txhash(tx.GetHash()), m_chainman(snapshot.chainman_ptr),
          m_pool(snapshot.mempool_ptr), m_tip(snapshot.best_block_hash),
          m_height(snapshot.height), m_mtp(snapshot.mediantime),
          m_next_flags(*snapshot.next_script_flags), m_chain_id(chain),
          m_coins(std::move(coins)), m_base_fee(base_fee) {}

public:
    static std::shared_ptr<const NativeAdmissionPreparation> Prepare(
        const CTransaction &tx, const node::ChainAndMempoolSnapshot &snapshot,
        const lotus::v2::ChainId &chain, std::vector<Coin> coins,
        Amount base_fee, SignatureCache &signature_cache,
        lotus::v2::BatchSigCollector *sig_collector = nullptr)
        LOCKS_EXCLUDED(cs_main);
    const std::vector<Coin> &Coins() const noexcept { return m_coins; }
    Amount BaseFee() const noexcept { return m_base_fee; }
    int StandardSigChecks() const noexcept { return m_standard_sigchecks; }
    int ConsensusSigChecks() const noexcept { return m_consensus_sigchecks; }
    bool MatchesContext(const CTransaction &tx, const Chainstate &chainstate,
                        const CTxMemPool &pool, uint32_t next_flags) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        const auto *tip = chainstate.m_chain.Tip();
        return tx.nVersion == 7 && tx.GetHash() == m_txhash && tip &&
            &chainstate.m_chainman == m_chainman && &pool == m_pool &&
            tip->GetBlockHash() == m_tip && tip->nHeight == m_height &&
            tip->GetMedianTimePast() == m_mtp && next_flags == m_next_flags &&
            chainstate.m_chainman.GetParams().V2ChainId() == m_chain_id &&
            GetActiveV2ChainId() == m_chain_id && m_rules == Rules::Current();
    }
    /** The sigcheck count to reuse if `coins` are exactly the prepared coins. */
    std::optional<int> MatchResolved(const CTransaction &tx,
                                     const std::vector<Coin> &coins) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (coins.size() != m_coins.size() || coins.size() != tx.vin.size()) {
            return std::nullopt;
        }
        for (size_t i = 0; i < coins.size(); ++i) {
            if (tx.vin[i].nFlags != 1 || !SameCoin(coins[i], m_coins[i])) {
                return std::nullopt;
            }
        }
        return m_standard_sigchecks;
    }
    std::optional<int> Match(const CTransaction &tx,
                            const CCoinsViewCache &view, uint32_t flags) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (tx.nVersion != 7 || tx.GetHash() != m_txhash ||
            m_coins.size() != tx.vin.size() ||
            m_rules != Rules::Current() || GetActiveV2ChainId() != m_chain_id ||
            (flags != m_next_flags &&
             flags != (m_next_flags | STANDARD_SCRIPT_VERIFY_FLAGS))) {
            return std::nullopt;
        }
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            // Current preparation supports real native spends only. Mint
            // slots are not UTXOs and must never be looked up as if they were.
            if (tx.vin[i].nFlags != 1) return std::nullopt;
            if (!SameCoin(view.AccessCoin(tx.vin[i].prevout), m_coins[i])) {
                return std::nullopt;
            }
        }
        return flags == m_next_flags ? m_consensus_sigchecks
                                     : m_standard_sigchecks;
    }
    void MarkReused() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        m_reused = true;
    }
    bool WasReused() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return m_reused;
    }
};

namespace {
// Caller-local diagnostic; no contended global increment in the admission
// path. Staged admission samples the difference around its locked Phase C.
thread_local uint64_t g_native_input_checks{0};
bool CheckInputScriptsReusing(
    const CTransaction &tx, TxValidationState &state,
    const CCoinsViewCache &inputs, const uint32_t flags, bool sigCacheStore,
    bool scriptCacheStore, const PrecomputedAdmissionChecks *precomputed,
    const ScriptCheckOutcome *outcome, ValidationCache &validation_cache,
    int &nSigChecksOut) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
} // namespace

/**
 * Checks to avoid mempool polluting consensus critical paths since cached
 * signature and script validity results will be reused if we validate this
 * transaction again during block validation.
 */
static bool CheckInputsFromMempoolAndCache(
    const CTransaction &tx, TxValidationState &state,
    const CCoinsViewCache &view, const CTxMemPool &pool, const uint32_t flags,
    const PrecomputedTransactionData &txdata, ValidationCache &validation_cache,
    int &nSigChecksOut, CCoinsViewCache &coins_tip,
    const PrecomputedAdmissionChecks *precomputed)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs) {
    AssertLockHeld(cs_main);
    AssertLockHeld(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        const Coin &coin = view.AccessCoin(txin.prevout);

        // This coin was checked in PreChecks and MemPoolAccept
        // has been holding cs_main since then.
        Assume(!coin.IsSpent());
        if (coin.IsSpent()) {
            return false;
        }

        // If the Coin is available, there are 2 possibilities:
        // it is available in our current ChainstateActive UTXO set,
        // or it's a UTXO provided by a transaction in our mempool.
        // Ensure the scriptPubKeys in Coins from CoinsView are correct.
        const CTransactionRef &txFrom = pool.get(txin.prevout.GetTxId());
        if (txFrom) {
            assert(txFrom->GetId() == txin.prevout.GetTxId());
            assert(txFrom->vout.size() > txin.prevout.GetN());
            assert(txFrom->vout[txin.prevout.GetN()] == coin.GetTxOut());
        } else {
            const Coin &coinFromUTXOSet = coins_tip.AccessCoin(txin.prevout);
            assert(!coinFromUTXOSet.IsSpent());
            assert(coinFromUTXOSet.GetTxOut() == coin.GetTxOut());
        }
    }

    // Call CheckInputScripts() to cache signature and script validity against
    // current tip consensus rules.
    if (precomputed != nullptr) {
        return CheckInputScriptsReusing(
            tx, state, view, flags, /*sigCacheStore=*/true,
            /*scriptCacheStore=*/true, precomputed, &precomputed->consensus,
            validation_cache, nSigChecksOut);
    }
    return CheckInputScripts(tx, state, view, flags, /*sigCacheStore=*/true,
                             /*scriptCacheStore=*/true, txdata,
                             validation_cache, nSigChecksOut);
}

const lotus::v2::VmProfile &NodeV2VmProfile() {
    static constexpr lotus::v2::VmProfile profile{
        10000, 65535, 8192, 1000, 1000, 65536, 64, 1000000};
    return profile;
}

const lotus::v2::VmCostProfile &NodeV2VmCost() {
    // The approved opcode schedule. The per-invocation cap is this node's
    // own; the schedule does not fix one.
    static const lotus::v2::VmCostProfile schedule =
        lotus::v2::ApprovedVmCostProfile(1000000);
    return schedule;
}

namespace {
// L(tx) (see V2TransactionLinearCost), from the
// transaction alone. A transaction in the inherited serialization is priced
// by the bytes it actually travels in; it runs no VM script, and each coin it
// spends pays one signature check.
std::optional<uint64_t> LaunchLinearCost(const CTransaction &tx) {
    try {
        lotus::v2::VmCostUnits invocation = 0;
        if (tx.nVersion != 7) {
            if (!tx.IsCoinBase()) {
                invocation = lotus::v2::VmCostUnits(tx.vin.size()) *
                             NodeV2VmCost().opcode[0xbb].base;
            }
        } else {
            std::string error;
            if (!lotus::v2::TransactionStaticInvocationCost(
                    tx.ToV2Transaction(), lotus::v2::DefaultTxProfile,
                    NodeV2VmProfile(), NodeV2VmCost(), invocation, error)) {
                LogDebug(BCLog::VALIDATION, "transaction %s has no cost: %s\n",
                         tx.GetId().ToString(), error);
                return std::nullopt;
            }
        }
        return lotus::v2::TransactionLinearCost(::GetSerializeSize(tx),
                                                invocation);
    } catch (const std::invalid_argument &failure) {
        LogDebug(BCLog::VALIDATION, "transaction %s has no cost: %s\n",
                 tx.GetId().ToString(), failure.what());
        return std::nullopt;
    }
}
[[maybe_unused]] const bool g_v2_cost_function_registered =
    (SetV2TransactionCostFunction(&LaunchLinearCost), true);
} // namespace

namespace {

struct ParallelTxScriptError {
    TxValidationResult result{TxValidationResult::TX_CONSENSUS};
    ScriptError script_err{ScriptError::UNKNOWN};
    std::string reject_reason;
    std::string debug_message;
};

/**
 * Run every input script of tx against the outputs it spends, reporting a
 * failure exactly as CheckInputScripts does (including the mandatory-flags
 * recheck that distinguishes TX_NOT_STANDARD from TX_CONSENSUS). Takes no
 * locks. spent_output(i) returns the output spent by input i.
 */
template <typename SpentOutput>
std::optional<ParallelTxScriptError>
VerifyTxScriptsAgainst(const CTransaction &tx, SpentOutput &&spent_output,
                       const uint32_t flags, bool sigCacheStore,
                       const PrecomputedTransactionData &txdata,
                       SignatureCache &signature_cache, int &nSigChecksOut,
                       TxSigCheckLimiter &txLimitSigChecks,
                       CheckInputsLimiter *pBlockLimitSigChecks,
                       lotus::v2::BatchSigCollector *sig_collector) {
    assert(!tx.IsCoinBase());

    int nSigChecksTotal = 0;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const CTxOut &prev_txout = spent_output(i);

        CScriptCheck check(prev_txout, tx, signature_cache, i, flags,
                           sigCacheStore, txdata, &txLimitSigChecks,
                           pBlockLimitSigChecks, /*resolvedCoins=*/nullptr,
                           sig_collector);
        if (auto result = check(); result.has_value()) {
            uint32_t mandatoryFlags =
                flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
            if (flags != mandatoryFlags) {
                CScriptCheck check2(prev_txout, tx, signature_cache, i,
                                    mandatoryFlags, sigCacheStore, txdata,
                                    nullptr, nullptr, nullptr);
                auto mandatory_result = check2();
                if (!mandatory_result.has_value()) {
                    return ParallelTxScriptError{
                        TxValidationResult::TX_NOT_STANDARD, result->first,
                        strprintf("non-mandatory-script-verify-flag (%s)",
                                  ScriptErrorString(result->first)),
                        result->second};
                }
                result = mandatory_result;
            }
            return ParallelTxScriptError{
                TxValidationResult::TX_CONSENSUS, result->first,
                strprintf("mandatory-script-verify-flag-failed (%s)",
                          ScriptErrorString(result->first)),
                result->second};
        }
        nSigChecksTotal += check.GetScriptExecutionMetrics().nSigChecks;
    }
    nSigChecksOut = nSigChecksTotal;
    return std::nullopt;
}

ParallelTxScriptError V2DeferredFailure(const std::string &reason) {
    ParallelTxScriptError err;
    err.reject_reason = reason;
    err.debug_message = "deferred transaction check";
    return err;
}

/**
 * The shape of a V2 transaction whose every input spends a single-branch
 * coin with an OP_TRUE or a plain key-CHECKSIG leaf. Such scripts stage no
 * deferred records, so the transaction is verified without the VM.
 */
/**
 * The VM's resolved coins of a version 7 transaction: each input's coin (none
 * for a mint) and, when `resolved` also holds them, the read coins after.
 * Without them a read coin is unavailable to READCOIN.
 */
std::shared_ptr<CScriptCheck::V2ResolvedCoins>
MakeV2ResolvedCoins(const CTransaction &tx, const std::vector<Coin> &resolved) {
    const bool with_reads = !tx.vread.empty() &&
                            resolved.size() == tx.vin.size() + tx.vread.size();
    auto coins = std::make_shared<CScriptCheck::V2ResolvedCoins>(
        with_reads ? resolved.size() : tx.vin.size());
    for (size_t j = 0; j < coins->size(); ++j) {
        if (j < tx.vin.size() && tx.vin[j].nFlags == 3) {
            continue;
        }
        assert(!resolved[j].IsSpent());
        (*coins)[j] = resolved[j].GetTxOut().ToV2Output();
    }
    return coins;
}

struct V2FastPathShape {
    std::array<lotus::v2::Hash, 16> leaf_hashes{};
    std::array<bool, 16> is_schnorr_in{};
    std::array<uint8_t, 16> sig_modes{};
    bool has_schnorr{false};
    bool has_mode0{false};
    bool has_state_output{false};
};

std::optional<V2FastPathShape>
GetV2FastPathShape(const CTransaction &tx,
                   const std::vector<Coin> &resolved_inputs) {
    // The scripts below never read a read coin, and a mode 00 signature
    // covers the reads through the TxID; a transaction with reads signed in
    // mode 01 or 02 commits to ReadsRoot too and takes the VM path.
    if (tx.nVersion != 7 || tx.vin.empty() || tx.vin.size() > 16 ||
        tx.vout.empty()) {
        return std::nullopt;
    }
    static const lotus::v2::Hash kOpTrueBranchLeaf =
        lotus::v2::BranchLeaf(std::array<uint8_t, 1>{0x4e});
    V2FastPathShape shape;
    for (const CTxOut &out : tx.vout) {
        if (out.IsLegacy() || out.scriptPubKey.size() > 65535) {
            return std::nullopt;
        }
        if ((out.nFlags & 0x04U) != 0) {
            shape.has_state_output = true;
        }
    }
    auto &leaf_hashes = shape.leaf_hashes;
    auto &is_schnorr_in = shape.is_schnorr_in;
    bool &has_schnorr = shape.has_schnorr;
    bool fast_ok = true;
    {
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const CTxIn &in = tx.vin[i];
            if (in.nFlags != 1 || in.nPathIndex != 0 ||
                in.vWitnesses.size() != 1 ||
                !in.vWitnesses[0].siblings.empty() ||
                resolved_inputs[i].IsSpent()) {
                fast_ok = false;
                break;
            }
            const CTxOut &prev_out = resolved_inputs[i].GetTxOut();
            // A legacy coin can carry a look-alike script, but isn't spent this
            // way.
            if (prev_out.IsLegacy() || (prev_out.nFlags & 0x02U) != 0 ||
                prev_out.scriptPubKey.size() != 45 ||
                prev_out.scriptPubKey[0] != 0x00 ||
                prev_out.scriptPubKey[9] != 0x01 ||
                prev_out.scriptPubKey[42] != 0x01 ||
                prev_out.scriptPubKey[43] != 0x01 ||
                prev_out.scriptPubKey[44] != 0x00) {
                fast_ok = false;
                break;
            }
            const uint8_t *expected_branch = prev_out.scriptPubKey.data() + 10;
            const auto &w = in.vWitnesses[0];
            if (w.script.size() == 1 && w.script[0] == 0x4e &&
                w.arguments.empty()) {
                if (std::memcmp(expected_branch, kOpTrueBranchLeaf.data(),
                                32) != 0) {
                    fast_ok = false;
                    break;
                }
                leaf_hashes[i] = kOpTrueBranchLeaf;
                is_schnorr_in[i] = false;
            } else if (w.script.size() == 34 && w.script[0] == 0x20 &&
                       w.script[33] == 0xbb && w.arguments.size() == 1) {
                const auto &sig_arg = w.arguments[0];
                uint8_t mode = 0xff;
                if (sig_arg.size() == 64) {
                    mode = 0;
                    shape.has_mode0 = true;
                } else if (sig_arg.size() == 65 && sig_arg[64] == 1 &&
                           tx.vread.empty()) {
                    mode = 1;
                } else if (sig_arg.size() == 65 && sig_arg[64] == 2 &&
                           tx.vread.empty() &&
                           i < tx.vout.size() &&
                           (tx.vout[i].nFlags & 0x02U) == 0 &&
                           tx.vout[i].scriptPubKey.size() < 253) {
                    mode = 2;
                } else {
                    fast_ok = false;
                    break;
                }
                leaf_hashes[i] = lotus::v2::BranchLeaf(w.script);
                if (std::memcmp(expected_branch, leaf_hashes[i].data(), 32) !=
                    0) {
                    fast_ok = false;
                    break;
                }
                has_schnorr = true;
                is_schnorr_in[i] = true;
                shape.sig_modes[i] = mode;
            } else {
                fast_ok = false;
                break;
            }
        }
    }
    if (!fast_ok) {
        return std::nullopt;
    }
    return shape;
}

lotus::v2::Hash ComputeV2FastPathSighash(
    const CTransaction &tx, const std::vector<Coin> &resolved_inputs,
    const V2FastPathShape &shape, const lotus::v2::ChainId &chain_id,
    const lotus::v2::Hash &coins_root, size_t i) {
    const uint8_t mode = shape.sig_modes[i];
    if (mode == 0) {
        std::array<uint8_t, 138> preimage{};
        std::memcpy(preimage.data(), chain_id.data(), 32);
        preimage[32] = 0; // mode == 0
        std::memcpy(preimage.data() + 33, tx.GetId().begin(), 32);
        std::memcpy(preimage.data() + 65, coins_root.data(), 32);
        preimage[97] = 1; // invocation.kind == 1
        for (size_t b = 0; b < 4; ++b) {
            preimage[98 + b] = static_cast<uint8_t>(i >> (8 * b));
        }
        // preimage[102..105] = 0 (branch_index == 0)
        std::memcpy(preimage.data() + 106, shape.leaf_hashes[i].data(), 32);
        return lotus::v2::TaggedHash(lotus::v2::HashDomain::Sighash, preimage);
    }

    const CTxIn &in = tx.vin[i];
    const auto &w = in.vWitnesses[0];
    const CTxOut &prev_out = resolved_inputs[i].GetTxOut();
    std::array<uint8_t, 125> own_buf{};
    std::memcpy(own_buf.data(), in.prevout.GetTxId().begin(), 32);
    const uint32_t prev_n = in.prevout.GetN();
    for (size_t b = 0; b < 4; ++b) {
        own_buf[32 + b] = static_cast<uint8_t>(prev_n >> (8 * b));
    }
    const uint32_t seq = in.nSequence;
    for (size_t b = 0; b < 4; ++b) {
        own_buf[36 + b] = static_cast<uint8_t>(seq >> (8 * b));
    }
    own_buf[40] = 1;  // flags == 1
    own_buf[41] = 0;  // path_index == 0
    own_buf[42] = 1;  // witnesses.size() == 1
    own_buf[43] = 34; // w.script.size() == 34
    std::memcpy(own_buf.data() + 44, w.script.data(), 34);
    own_buf[78] = 0;  // siblings.size() == 0
    own_buf[79] = 45; // CompactSize(coin_wire.size()) == 45
    std::memcpy(own_buf.data() + 80, prev_out.scriptPubKey.data(), 45);
    const lotus::v2::Hash own_input_hash =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::OwnInput, own_buf);

    std::array<uint8_t, 150> preimage{};
    std::memcpy(preimage.data(), chain_id.data(), 32);
    preimage[32] = mode;
    preimage[33] = 7; // version == 7 LE (bytes 34..36 are 0)
    const uint64_t lock = tx.nV2Lock;
    for (size_t b = 0; b < 8; ++b) {
        preimage[37 + b] = static_cast<uint8_t>(lock >> (8 * b));
    }
    std::memcpy(preimage.data() + 45, own_input_hash.data(), 32);
    if (mode == 1) {
        std::memcpy(preimage.data() + 77, tx.GetOutputsHash().begin(), 32);
    } else {
        const auto &out_spk = tx.vout[i].scriptPubKey;
        const lotus::v2::Hash out_leaf = lotus::v2::OutputLeaf(
            std::span<const uint8_t>(out_spk.data(), out_spk.size()));
        std::memcpy(preimage.data() + 77, out_leaf.data(), 32);
    }
    preimage[109] = 1; // invocation.kind == 1
    for (size_t b = 0; b < 4; ++b) {
        preimage[110 + b] = static_cast<uint8_t>(i >> (8 * b));
    }
    // preimage[114..117] = 0 (branch_index == 0)
    std::memcpy(preimage.data() + 118, shape.leaf_hashes[i].data(), 32);
    return lotus::v2::TaggedHash(lotus::v2::HashDomain::Sighash, preimage);
}

std::optional<ParallelTxScriptError> VerifyTxScriptsFromResolvedCoins(
    const CTransaction &tx, const std::vector<Coin> &resolved_inputs,
    const uint32_t flags, bool sigCacheStore,
    const PrecomputedTransactionData &txdata, SignatureCache &signature_cache,
    int &nSigChecksOut, TxSigCheckLimiter &txLimitSigChecks,
    CheckInputsLimiter *pBlockLimitSigChecks,
    lotus::v2::BatchSigCollector *sig_collector,
    bool *produced_records = nullptr, bool consensus_only = false) {
    assert(!tx.IsCoinBase());
    assert(resolved_inputs.size() == tx.vin.size() ||
           resolved_inputs.size() == tx.vin.size() + tx.vread.size());
    if (produced_records) *produced_records = false;

    if (const auto shape = GetV2FastPathShape(tx, resolved_inputs)) {
        const auto &is_schnorr_in = shape->is_schnorr_in;
        const bool has_schnorr = shape->has_schnorr;
        {
            // Fast-path scripts stage no deferred records, but the deferred
            // final rules still apply (a HAS_STATE output is then
            // unauthorized). The run can be skipped only when no output has
            // HAS_STATE and every registered kind says empty records pass.
            if (shape->has_state_output ||
                !lotus::v2::DeferredCheckRegistry::Consensus()
                     .PassesWithoutRecordsOrState()) {
                V2DeferredTxChecks fast_deferred(tx);
                for (size_t i = 0; i < tx.vin.size(); ++i) {
                    if (auto reason = fast_deferred.CompleteInput(
                            uint32_t(i), true, lotus::v2::DeferredRecords{})) {
                        return V2DeferredFailure(*reason);
                    }
                }
            }
            if (!has_schnorr) {
                nSigChecksOut = 0;
                return std::nullopt;
            }
            lotus::v2::Hash coins_root{};
            if (shape->has_mode0) {
                std::array<lotus::v2::Hash, 16> coin_leaves{};
                for (size_t i = 0; i < tx.vin.size(); ++i) {
                    const CTxOut &prev_out = resolved_inputs[i].GetTxOut();
                    coin_leaves[i] = lotus::v2::CoinEntryLeaf(
                        std::span<const uint8_t>(prev_out.scriptPubKey.data(),
                                                 45));
                }
                coins_root = lotus::v2::IndexedTreeRoot(
                    std::span<const lotus::v2::Hash>(coin_leaves.data(),
                                                     tx.vin.size()));
            }
            const auto &chain_id = GetActiveV2ChainId();
            lotus::v2::BatchSigCollector staged_sigs;
            bool sigs_ok = true;
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                if (!is_schnorr_in[i]) {
                    continue;
                }
                const lotus::v2::Hash msg = ComputeV2FastPathSighash(
                    tx, resolved_inputs, *shape, chain_id, coins_root, i);
                const auto &w = tx.vin[i].vWitnesses[0];
                const std::span<const uint8_t> pubkey(w.script.data() + 1, 32);
                const std::span<const uint8_t> sig(w.arguments[0].data(),
                                                   w.arguments[0].size());
                if (sig_collector != nullptr) {
                    lotus::v2::BatchSigCollector *target =
                        (tx.vin.size() == 1) ? sig_collector : &staged_sigs;
                    if (!target->Add(pubkey, sig, msg)) {
                        sigs_ok = false;
                        break;
                    }
                } else {
                    if (lotus::v2::VerifyBip340Signature(
                            pubkey, sig, msg, false) !=
                        lotus::v2::SignatureStatus::Valid) {
                        sigs_ok = false;
                        break;
                    }
                }
            }
            if (sigs_ok) {
                if (sig_collector != nullptr && tx.vin.size() > 1) {
                    sig_collector->Merge(std::move(staged_sigs));
                }
                nSigChecksOut = 0;
                return std::nullopt;
            }
        }
    }

    const bool has_v2_input = std::any_of(
        tx.vin.begin(), tx.vin.end(),
        [](const CTxIn &in) { return in.nFlags == 1 || in.nFlags == 3; });
    std::shared_ptr<CScriptCheck::V2ResolvedCoins> v2_resolved_coins;
    if (has_v2_input) {
        v2_resolved_coins = MakeV2ResolvedCoins(tx, resolved_inputs);
    }

    static const CTxOut kEmptyTxOut{};
    int nSigChecksTotal = 0;
    // Phase 1 runs the inputs in ascending order and phase 2 runs in the
    // last completion: the canonical order of reject reasons.
    std::shared_ptr<V2DeferredTxChecks> deferred;
    if (tx.nVersion == 7) {
        deferred = std::make_shared<V2DeferredTxChecks>(tx);
    }
    for (size_t i = 0; i < tx.vin.size(); i++) {
        if (tx.vin[i].nFlags != 3) {
            assert(!resolved_inputs[i].IsSpent());
        }
        const CTxOut &prev_txout =
            (tx.vin[i].nFlags == 3 ||
             (v2_resolved_coins && tx.vin[i].nFlags == 1))
                ? kEmptyTxOut
                : resolved_inputs[i].GetTxOut();

        CScriptCheck check(prev_txout, tx, signature_cache, i, flags,
                           sigCacheStore, txdata, &txLimitSigChecks,
                           pBlockLimitSigChecks, v2_resolved_coins,
                           sig_collector);
        check.SetV2Deferred(deferred);
        if (auto result = check(); result.has_value()) {
            if (deferred) {
                if (auto reason = deferred->RuleFailure()) {
                    return V2DeferredFailure(*reason);
                }
            }
            uint32_t mandatoryFlags =
                flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
            // Block flags are consensus requirements. The policy fallback is
            // only meaningful for mempool checks that add standardness flags.
            if (!consensus_only && flags != mandatoryFlags) {
                CScriptCheck check2(prev_txout, tx, signature_cache, i,
                                    mandatoryFlags, sigCacheStore, txdata,
                                    nullptr, nullptr, v2_resolved_coins,
                                    nullptr);
                auto mandatory_result = check2();
                if (!mandatory_result.has_value()) {
                    return ParallelTxScriptError{
                        TxValidationResult::TX_NOT_STANDARD, result->first,
                        strprintf("non-mandatory-script-verify-flag (%s)",
                                  ScriptErrorString(result->first)),
                        result->second};
                }
                result = mandatory_result;
            }
            return ParallelTxScriptError{
                TxValidationResult::TX_CONSENSUS, result->first,
                strprintf("mandatory-script-verify-flag-failed (%s)",
                          ScriptErrorString(result->first)),
                result->second};
        }
        nSigChecksTotal += check.GetScriptExecutionMetrics().nSigChecks;
    }
    if (deferred && !deferred->Run().Accepted()) {
        return V2DeferredFailure("deferred-checks-incomplete");
    }
    if (produced_records && deferred) {
        *produced_records = deferred->Run().ProducedRecords();
    }
    nSigChecksOut = nSigChecksTotal;
    return std::nullopt;
}

struct PipelinedBlockScriptJob {
    CBlockIndex *pindex{nullptr};
    std::shared_ptr<const CBlock> block;
    std::shared_ptr<const CBlockUndo> undo;
    std::vector<size_t> pending_tx_indices;
    std::vector<TxSigCheckLimiter> tx_limiters;
    CheckInputsLimiter block_limiter;
    uint32_t flags{0};
    SignatureCache *signature_cache{nullptr};
    std::atomic<size_t> min_failed_k{std::numeric_limits<size_t>::max()};
    std::mutex error_mutex;
    std::optional<ParallelTxScriptError> first_error;

    explicit PipelinedBlockScriptJob(int64_t remaining_block_sigchecks)
        : block_limiter(remaining_block_sigchecks) {}
};

struct ScriptPipelineBatch {
    struct ConnectedBlock {
        CBlockIndex *pindex{nullptr};
        std::shared_ptr<const CBlock> block;
        std::shared_ptr<PipelinedBlockScriptJob> script_job;
    };
    std::shared_ptr<const CBlock> current_block;
    std::vector<ConnectedBlock> connected_blocks;
    std::shared_ptr<PipelinedBlockScriptJob> last_enqueued_job;
    size_t total_pending_txs{0};
    std::atomic<size_t> in_flight{0};
    std::mutex done_mutex;
    std::condition_variable done_cv;
};

class ScriptPipelinePool {
    struct Task {
        ScriptPipelineBatch *batch{nullptr};
        std::shared_ptr<PipelinedBlockScriptJob> job;
        size_t begin_k{0};
        size_t end_k{0};
    };

    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::deque<Task> m_queue;
    std::vector<std::thread> m_workers;
    bool m_stop{false};

    static void RunTask(const Task &task) {
        PipelinedBlockScriptJob &job = *task.job;
        lotus::v2::BatchSigCollector local_sigs;
        bool had_error = false;
        for (size_t k = task.begin_k; k < task.end_k; ++k) {
            if (k > job.min_failed_k.load(std::memory_order_relaxed)) {
                break;
            }
            const size_t t_idx = job.pending_tx_indices[k];
            const CTransaction &tx = *job.block->vtx[t_idx + 1];
            const std::vector<Coin> &resolved_inputs =
                job.undo->vtxundo[t_idx].vprevout;
            const PrecomputedTransactionData &txdata = tx.GetPrecomputedData();
            int tx_sigchecks = 0;
            auto err = VerifyTxScriptsFromResolvedCoins(
                tx, resolved_inputs, job.flags, /*sigCacheStore=*/false, txdata,
                *job.signature_cache, tx_sigchecks, job.tx_limiters[t_idx],
                &job.block_limiter, &local_sigs, /*produced_records=*/nullptr,
                /*consensus_only=*/true);
            if (err.has_value()) {
                had_error = true;
                std::lock_guard<std::mutex> lk(job.error_mutex);
                if (k < job.min_failed_k.load(std::memory_order_relaxed)) {
                    job.min_failed_k.store(k, std::memory_order_relaxed);
                    job.first_error = std::move(err);
                }
                break;
            }
        }
        if (!had_error && !local_sigs.Empty() && !local_sigs.VerifyAll()) {
            bool recorded = false;
            for (size_t k = task.begin_k; k < task.end_k; ++k) {
                const size_t t_idx = job.pending_tx_indices[k];
                const CTransaction &tx = *job.block->vtx[t_idx + 1];
                const std::vector<Coin> &resolved_inputs =
                    job.undo->vtxundo[t_idx].vprevout;
                const PrecomputedTransactionData &txdata =
                    tx.GetPrecomputedData();
                int dummy_sigchecks = 0;
                TxSigCheckLimiter dummy_tx = TxSigCheckLimiter::getDisabled();
                TxSigCheckLimiter dummy_blk = TxSigCheckLimiter::getDisabled();
                auto err = VerifyTxScriptsFromResolvedCoins(
                    tx, resolved_inputs, job.flags, /*sigCacheStore=*/false,
                    txdata, *job.signature_cache, dummy_sigchecks, dummy_tx,
                    &dummy_blk, /*sig_collector=*/nullptr,
                    /*produced_records=*/nullptr, /*consensus_only=*/true);
                if (err.has_value()) {
                    std::lock_guard<std::mutex> lk(job.error_mutex);
                    if (k < job.min_failed_k.load(std::memory_order_relaxed)) {
                        job.min_failed_k.store(k, std::memory_order_relaxed);
                        job.first_error = std::move(err);
                    }
                    recorded = true;
                    break;
                }
            }
            if (!recorded) {
                std::lock_guard<std::mutex> lk(job.error_mutex);
                if (task.begin_k <
                    job.min_failed_k.load(std::memory_order_relaxed)) {
                    job.min_failed_k.store(task.begin_k,
                                           std::memory_order_relaxed);
                    job.first_error = ParallelTxScriptError{
                        TxValidationResult::TX_CONSENSUS,
                        ScriptError::EVAL_FALSE, "",
                        "Batch signature verification failed"};
                }
            }
        }
        if (task.batch->in_flight.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            std::lock_guard<std::mutex> lk(task.batch->done_mutex);
            task.batch->done_cv.notify_one();
        }
    }

    void WorkerLoop() {
        for (;;) {
            Task task;
            {
                std::unique_lock<std::mutex> lk(m_mutex);
                m_cv.wait(lk, [this] { return m_stop || !m_queue.empty(); });
                if (m_stop && m_queue.empty()) return;
                task = std::move(m_queue.front());
                m_queue.pop_front();
            }
            RunTask(task);
        }
    }

public:
    ScriptPipelinePool() {
        const unsigned int hw = std::max(1u, std::thread::hardware_concurrency());
        const size_t num_workers = std::max<size_t>(1, hw > 1 ? hw - 1 : 1);
        m_workers.reserve(num_workers);
        for (size_t i = 0; i < num_workers; ++i) {
            m_workers.emplace_back([this] { WorkerLoop(); });
        }
    }

    ~ScriptPipelinePool() {
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            m_stop = true;
        }
        m_cv.notify_all();
        for (auto &w : m_workers) w.join();
    }

    static ScriptPipelinePool &Instance() {
        static ScriptPipelinePool pool;
        return pool;
    }

    void Enqueue(ScriptPipelineBatch &batch,
                 std::shared_ptr<PipelinedBlockScriptJob> job) {
        const size_t n = job->pending_tx_indices.size();
        if (n == 0) return;
        constexpr size_t CHUNK_SIZE = 16;
        const size_t num_tasks = (n + CHUNK_SIZE - 1) / CHUNK_SIZE;
        batch.in_flight.fetch_add(num_tasks, std::memory_order_relaxed);
        batch.total_pending_txs += n;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            for (size_t b = 0; b < n; b += CHUNK_SIZE) {
                m_queue.push_back(
                    Task{&batch, job, b, std::min(b + CHUNK_SIZE, n)});
            }
        }
        if (num_tasks == 1) {
            m_cv.notify_one();
        } else {
            m_cv.notify_all();
        }
    }

    template <typename OnQueueEmpty>
    void Drain(ScriptPipelineBatch &batch, OnQueueEmpty &&on_queue_empty) {
        // Help drain queued tasks on the calling thread so all cores work.
        for (;;) {
            Task task;
            {
                std::lock_guard<std::mutex> lk(m_mutex);
                if (m_queue.empty()) break;
                task = std::move(m_queue.front());
                m_queue.pop_front();
            }
            RunTask(task);
        }
        // Overlap caller work (e.g. prefetching the next IBD batch) with the
        // tail of in-flight script tasks before waiting for completion.
        on_queue_empty();
        if (batch.in_flight.load(std::memory_order_acquire) != 0) {
            std::unique_lock<std::mutex> lk(batch.done_mutex);
            batch.done_cv.wait(lk, [&] {
                return batch.in_flight.load(std::memory_order_acquire) == 0;
            });
        }
    }

    void Drain(ScriptPipelineBatch &batch) {
        Drain(batch, [] {});
    }
};

thread_local ScriptPipelineBatch *g_active_script_pipeline{nullptr};

/** Whether every input of tx spends, in view, exactly the given outputs. */
bool SpentOutputsMatch(const CTransaction &tx, const CCoinsViewCache &view,
                       const std::vector<CTxOut> &spent_outputs) {
    if (tx.nVersion == 7 || spent_outputs.size() != tx.vin.size()) {
        return false;
    }
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const Coin &coin = view.AccessCoin(tx.vin[i].prevout);
        if (coin.IsSpent() || !(coin.GetTxOut() == spent_outputs[i])) {
            return false;
        }
    }
    return true;
}

/**
 * CheckInputScripts, but when `outcome` was computed for these flags and for
 * exactly the outputs `inputs` provides, reuse it instead of executing the
 * scripts again. The script execution cache is consulted and updated exactly
 * as CheckInputScripts would, so the verdict, sigcheck count and cache state
 * are the same either way.
 */
bool CheckInputScriptsReusing(
    const CTransaction &tx, TxValidationState &state,
    const CCoinsViewCache &inputs, const uint32_t flags, bool sigCacheStore,
    bool scriptCacheStore, const PrecomputedAdmissionChecks *precomputed,
    const ScriptCheckOutcome *outcome, ValidationCache &validation_cache,
    int &nSigChecksOut) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    AssertLockHeld(cs_main);
    std::optional<int> native_sigchecks;
    if (tx.nVersion == 7 && precomputed && precomputed->native) {
        native_sigchecks = precomputed->native->Match(tx, inputs, flags);
    }
    if (!native_sigchecks &&
        (tx.nVersion == 7 || precomputed == nullptr || outcome == nullptr ||
         !outcome->ran || outcome->flags != flags ||
         !SpentOutputsMatch(tx, inputs, precomputed->spent_outputs))) {
        return CheckInputScripts(tx, state, inputs, flags, sigCacheStore,
                                 scriptCacheStore, tx.GetPrecomputedData(),
                                 validation_cache, nSigChecksOut);
    }
    ScriptCacheKey hashCacheEntry(
        tx, flags, validation_cache.ScriptExecutionCacheHasher());
    ScriptCacheElement elem(hashCacheEntry, 0);
    const bool found_in_cache = validation_cache.m_script_execution_cache.get(
        elem, /*erase=*/!scriptCacheStore);
    if (tx.nVersion == 7) {
        node::CountValidationCacheLookup(/*script_execution=*/true,
                                         found_in_cache);
    }
    nSigChecksOut = elem.nSigChecks;
    if (found_in_cache) {
        TxSigCheckLimiter txLimitSigChecks;
        if (!txLimitSigChecks.consume_and_check(nSigChecksOut)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "too-many-sigchecks");
        }
        return true;
    }
    if (native_sigchecks) {
        nSigChecksOut = *native_sigchecks;
        TxSigCheckLimiter limiter;
        if (!limiter.consume_and_check(nSigChecksOut)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "too-many-sigchecks");
        }
        precomputed->native->MarkReused();
    } else {
        if (outcome->error_result.has_value()) {
            return state.Invalid(*outcome->error_result, outcome->error_reason,
                                 outcome->error_debug);
        }
        nSigChecksOut = outcome->sigchecks;
    }
    if (scriptCacheStore) {
        validation_cache.m_script_execution_cache.insert(
            ScriptCacheElement{hashCacheEntry, nSigChecksOut});
    }
    return true;
}

/**
 * Phase 1 of a V2 transaction as one check per input, for a check queue.
 * `resolved_inputs` holds the inputs' coins and, when the transaction reads,
 * its read coins after them.
 * The checks share `deferred`: the one that completes the last input runs
 * the transaction's final rules. Each input stages its signatures in its
 * own collector of `collectors` (one per input, owned by the caller).
 */
std::vector<CScriptCheck> MakeV2InputChecks(
    const CTransaction &tx, const std::vector<Coin> &resolved_inputs,
    uint32_t flags, bool sigCacheStore,
    const PrecomputedTransactionData &txdata, SignatureCache &signature_cache,
    TxSigCheckLimiter *txLimitSigChecks,
    CheckInputsLimiter *pBlockLimitSigChecks,
    const std::shared_ptr<V2DeferredTxChecks> &deferred,
    std::span<lotus::v2::BatchSigCollector> collectors) {
    assert(collectors.size() == tx.vin.size());
    static const CTxOut kEmptyTxOut{};
    const bool has_v2_input = std::any_of(
        tx.vin.begin(), tx.vin.end(),
        [](const CTxIn &in) { return in.nFlags == 1 || in.nFlags == 3; });
    std::shared_ptr<CScriptCheck::V2ResolvedCoins> v2_resolved_coins;
    if (has_v2_input) {
        v2_resolved_coins = MakeV2ResolvedCoins(tx, resolved_inputs);
    }
    std::vector<CScriptCheck> checks;
    checks.reserve(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxOut &prev_txout =
            (tx.vin[i].nFlags == 3 ||
             (v2_resolved_coins && tx.vin[i].nFlags == 1))
                ? kEmptyTxOut
                : resolved_inputs[i].GetTxOut();
        checks.emplace_back(prev_txout, tx, signature_cache, i, flags,
                            sigCacheStore, txdata, txLimitSigChecks,
                            pBlockLimitSigChecks, v2_resolved_coins,
                            &collectors[i]);
        checks.back().SetV2Deferred(deferred);
    }
    return checks;
}

struct BatchTxIdIndexSlot {
    TxId txid;
    size_t index{0};
    bool occupied{false};
};

std::optional<LockPoints> CalculateLockPointsFromResolvedCoins(
    CBlockIndex *tip, const CTransaction &tx,
    const std::vector<Coin> &resolved_inputs) {
    assert(tip);
    std::vector<int> prev_heights(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].nFlags == 3) {
            prev_heights[i] = 0;
            continue;
        }
        if (resolved_inputs[i].IsSpent()) {
            return std::nullopt;
        }
        prev_heights[i] = resolved_inputs[i].GetHeight() == MEMPOOL_HEIGHT
                              ? tip->nHeight + 1
                              : resolved_inputs[i].GetHeight();
    }
    CBlockIndex next_tip;
    next_tip.pprev = tip;
    next_tip.nHeight = tip->nHeight + 1;
    const auto [min_height, min_time] = CalculateSequenceLocks(
        tx, STANDARD_LOCKTIME_VERIFY_FLAGS, prev_heights, next_tip);
    return LockPoints{min_height, min_time};
}

bool AreInputsStandardFromResolvedCoins(
    const CTransaction &tx, const std::vector<Coin> &resolved_inputs) {
    if (tx.IsCoinBase()) {
        return true;
    }
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].nFlags == 3) {
            continue;
        }
        const CTxOut &prev = resolved_inputs[i].GetTxOut();
        std::vector<std::vector<uint8_t>> vSolutions;
        if (Solver(prev.scriptPubKey, vSolutions) == TxoutType::NONSTANDARD) {
            return false;
        }
    }
    return true;
}

// Relay and mining policy for version 7 transactions (docs/lotus/scripts.md,
// "Relay of unassigned opcodes"): refuse a transaction any of whose revealed
// scripts reaches an unassigned success byte or `ff xx` pair in the success
// scan, skipped arms included. Such a script succeeds today whatever its
// arguments, and a later opcode assignment would give it a meaning its coin
// was never locked under. Blocks holding one stay valid. A coin with an
// inherited script is spent through the legacy bridge, which runs no VM
// script, so its input is not scanned. `prev(i)` is the coin input i spends.
template <typename PrevOut>
bool RevealsReservedOpcode(const CTransaction &tx, PrevOut &&prev) {
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn &in = tx.vin[i];
        if (in.nFlags == 1 && prev(i).IsLegacy()) continue;
        for (const auto &witness : in.vWitnesses) {
            if (lotus::v2::VmScriptRevealsReservedOpcode(witness.script))
                return true;
        }
    }
    return false;
}
constexpr const char *RESERVED_OPCODE_REJECT_REASON = "reserved-opcode";

class MemPoolAccept {
public:
    MemPoolAccept(CTxMemPool &mempool, Chainstate &active_chainstate)
        : m_pool(mempool), m_view(&m_dummy),
          m_viewmempool(&active_chainstate.CoinsTip(), m_pool),
          m_active_chainstate(active_chainstate) {}

    // We put the arguments we're handed into a struct, so we can pass them
    // around easier.
    struct ATMPArgs {
        const Config &m_config;
        const int64_t m_accept_time;
        const bool m_bypass_limits;
        /*
         * Return any outpoints which were not previously present in the coins
         * cache, but were added as a result of validating the tx for mempool
         * acceptance. This allows the caller to optionally remove the cache
         * additions if the associated transaction ends up being rejected by
         * the mempool.
         */
        std::vector<COutPoint> &m_coins_to_uncache;
        const bool m_test_accept;
        const unsigned int m_heightOverride;
        /**
         * The entry sequence used when m_bypass_limits is set. Bitcoin ABC
         * re-adds the whole mempool after a reorg, so the transactions that
         * were already in it keep their sequence; transactions from
         * disconnected blocks use 0.
         */
        uint64_t m_entry_sequence_override{0};
        /**
         * When true, the mempool will not be trimmed when any transactions are
         * submitted in Finalize(). Instead, limits should be enforced at the
         * end to ensure the package is not partially submitted.
         */
        const bool m_package_submission;
        /**
         * When true, use package feerates instead of individual transaction
         * feerates for fee-based policies such as mempool min fee and min relay
         * fee.
         */
        const bool m_package_feerates;
        MempoolAdmissionLimits m_limits{};
        /**
         * Set when validating a body outside the mempool: only the chain and
         * the body's given ancestors are seen, so its conflicts with the
         * mempool are the caller's concern, and it may have to pay for its
         * scripts first.
         */
        const OutsideMempoolArgs *m_outside{nullptr};

        /** Parameters for single transaction mempool validation. */
        static ATMPArgs SingleAccept(const Config &config, int64_t accept_time,
                                     bool bypass_limits,
                                     std::vector<COutPoint> &coins_to_uncache,
                                     bool test_accept,
                                     unsigned int heightOverride) {
            return ATMPArgs{
                config,
                accept_time,
                bypass_limits,
                coins_to_uncache,
                test_accept,
                heightOverride,
                /*package_submission=*/false,
                /*package_feerates=*/false,
            };
        }

        /**
         * Parameters for test package mempool validation through
         * testmempoolaccept.
         */
        static ATMPArgs
        PackageTestAccept(const Config &config, int64_t accept_time,
                          std::vector<COutPoint> &coins_to_uncache) {
            return ATMPArgs{
                config,
                accept_time,
                /*bypass_limits=*/false,
                coins_to_uncache,
                /*test_accept=*/true,
                /*height_override=*/0,
                // not submitting to mempool
                /*package_submission=*/false,
                /*package_feerates=*/false,
            };
        }

        /** Parameters for child-with-unconfirmed-parents package validation. */
        static ATMPArgs
        PackageChildWithParents(const Config &config, int64_t accept_time,
                                std::vector<COutPoint> &coins_to_uncache) {
            return ATMPArgs{
                config,
                accept_time,
                /*bypass_limits=*/false,
                coins_to_uncache,
                /*test_accept=*/false,
                /*height_override=*/0,
                /*package_submission=*/true,
                /*package_feerates=*/true,
            };
        }

        /** Parameters for all-or-nothing batch validation/submission (testrawtxbatch / submitrawtxbatch). */
        static ATMPArgs
        RawTxBatch(const Config &config, int64_t accept_time,
                   std::vector<COutPoint> &coins_to_uncache, bool test_accept) {
            return ATMPArgs{
                config,
                accept_time,
                /*bypass_limits=*/false,
                coins_to_uncache,
                /*test_accept=*/test_accept,
                /*height_override=*/0,
                /*package_submission=*/!test_accept,
                /*package_feerates=*/false,
            };
        }

        /** Parameters for a single transaction within a package. */
        static ATMPArgs SingleInPackageAccept(const ATMPArgs &package_args) {
            return ATMPArgs{
                /*config=*/package_args.m_config,
                /*accept_time=*/package_args.m_accept_time,
                /*bypass_limits=*/false,
                /*coins_to_uncache=*/package_args.m_coins_to_uncache,
                /*test_accept=*/package_args.m_test_accept,
                /*height_override=*/package_args.m_heightOverride,
                // do not LimitMempoolSize in Finalize()
                /*package_submission=*/true,
                // only 1 transaction
                /*package_feerates=*/false,
            };
        }

    private:
        // Private ctor to avoid exposing details to clients and allowing the
        // possibility of mixing up the order of the arguments. Use static
        // functions above instead.
        ATMPArgs(const Config &config, int64_t accept_time, bool bypass_limits,
                 std::vector<COutPoint> &coins_to_uncache, bool test_accept,
                 unsigned int height_override, bool package_submission,
                 bool package_feerates)
            : m_config{config}, m_accept_time{accept_time},
              m_bypass_limits{bypass_limits},
              m_coins_to_uncache{coins_to_uncache}, m_test_accept{test_accept},
              m_heightOverride{height_override},
              m_package_submission{package_submission},
              m_package_feerates(package_feerates) {}
    };

    // Single transaction acceptance
    /**
     * Validate a body against the chain's coins and its given ancestors'
     * outputs, adding it nowhere.
     */
    MempoolAcceptResult ValidateOutsideMempool(const CTransactionRef &ptx,
                                               ATMPArgs &args,
                                               const OutsideMempoolArgs &outside)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    MempoolAcceptResult AcceptSingleTransaction(
        const CTransactionRef &ptx, ATMPArgs &args,
        const PrecomputedAdmissionChecks *precomputed = nullptr,
        std::vector<ValidationSignals::MempoolAddedBatchItem> *batch_signals =
            nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Multiple transaction acceptance. Transactions may or may not be
     * interdependent, but must not conflict with each other, and the
     * transactions cannot already be in the mempool. Parents must come
     * before children if any dependencies exist.
     */
    PackageMempoolAcceptResult
    AcceptMultipleTransactions(const std::vector<CTransactionRef> &txns,
                               ATMPArgs &args)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * All-or-nothing batch validation and single-pass commit for
     * testrawtxbatch and submitrawtxbatch.
     */
    PackageMempoolAcceptResult
    AcceptRawTxBatch(
        const std::vector<CTransactionRef> &txns, ATMPArgs &args,
        const CFeeRate &max_raw_tx_fee_rate,
        const std::vector<PrecomputedBatchTxData> *precomputed_batch = nullptr,
        uint32_t max_indexed_fee_multiple = 0)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Submission of a subpackage.
     * If subpackage size == 1, calls AcceptSingleTransaction() with adjusted
     * ATMPArgs to avoid package policy restrictions like no CPFP carve out
     * (PackageMempoolChecks), and creates a PackageMempoolAcceptResult wrapping
     * the result.
     *
     * If subpackage size > 1, calls AcceptMultipleTransactions() with the
     * provided ATMPArgs.
     *
     * Also cleans up all non-chainstate coins from m_view at the end.
     */
    PackageMempoolAcceptResult
    AcceptSubPackage(const std::vector<CTransactionRef> &subpackage,
                     ATMPArgs &args)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    /**
     * Package (more specific than just multiple transactions) acceptance.
     * Package must be a child with all of its unconfirmed parents, and
     * topologically sorted.
     */
    PackageMempoolAcceptResult AcceptPackage(const Package &package,
                                             ATMPArgs &args)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    // All the intermediate state that gets passed between the various levels
    // of checking a given transaction.
    struct Workspace {
        Workspace(const CTransactionRef &ptx,
                  const uint32_t next_block_script_verify_flags)
            : m_ptx(ptx),
              m_next_block_script_verify_flags(next_block_script_verify_flags) {
        }
        /**
         * Mempool entry constructed for this transaction.
         * Constructed in PreChecks() but not inserted into the mempool until
         * Finalize().
         */
        std::unique_ptr<CTxMemPoolEntry> m_entry;

        /**
         * Virtual size of the transaction as used by the mempool, calculated
         * using serialized size of the transaction and sigchecks.
         */
        int64_t m_vsize;
        /**
         * Fees paid by this transaction: total input amounts subtracted by
         * total output amounts.
         */
        Amount m_base_fees;

        /**
         * Base fees + any fee delta set by the user with
         * prioritisetransaction.
         */
        Amount m_modified_fees;

        /**
         * If we're doing package validation (i.e. m_package_feerates=true), the
         * "effective" package feerate of this transaction is the total fees
         * divided by the total size of transactions (which may include its
         * ancestors and/or descendants).
         */
        CFeeRate m_package_feerate{Amount::zero()};

        const CTransactionRef &m_ptx;
        TxValidationState m_state;
        /**
         * A temporary cache containing serialized transaction data for
         * signature verification.
         * Reused across PreChecks and ConsensusScriptChecks.
         */
        bool m_regular_tx_checked{false};
        bool m_regular_tx_valid{false};
        TxValidationState m_regular_tx_state;

        // ABC specific flags that are used in both PreChecks and
        // ConsensusScriptChecks
        const uint32_t m_next_block_script_verify_flags;
        int m_sig_checks_standard{0};
        // Set when the V2 inputs staged deferred records: such a
        // transaction bypasses the script execution cache.
        bool m_v2_produced_records{false};

        // Pre-resolved input coins and lock points captured during Pass 1 of
        // batch validation so Pass 2 can validate scripts/signatures in parallel.
        std::vector<Coin> m_resolved_inputs;
        // The coins of the transaction's read inputs (tx.vread), in order.
        std::vector<Coin> m_read_coins;
        // m_resolved_inputs, then m_read_coins: the coins its scripts run
        // with (just m_resolved_inputs when it reads nothing).
        const std::vector<Coin> &ScriptCoins() {
            if (m_read_coins.empty()) return m_resolved_inputs;
            if (m_script_coins.empty()) {
                m_script_coins = m_resolved_inputs;
                m_script_coins.insert(m_script_coins.end(),
                                      m_read_coins.begin(),
                                      m_read_coins.end());
            }
            return m_script_coins;
        }
        std::vector<Coin> m_script_coins;
        // The fee the node requires of this transaction; set by
        // FinalizeDeferredPreChecks.
        Amount m_indexed_fee{Amount::zero()};
        std::vector<int32_t> m_batch_parent_indices;
        bool m_has_mempool_parents{true};
        std::optional<LockPoints> m_lock_points;

        // Legacy outcomes or exact-context, completed native success. Live
        // admission prechecks remain authoritative for both.
        const PrecomputedAdmissionChecks *m_precomputed{nullptr};
    };

    bool ReserveReaders(Workspace &ws, PackageReaderBudget &budget)
        EXCLUSIVE_LOCKS_REQUIRED(m_pool.cs) {
        for (const auto &coin : ws.m_ptx->vread) {
            if (!budget.Reserve(coin, m_pool.CountReaders(coin))) {
                return ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                                          "too-many-readers");
            }
        }
        return true;
    }

    // Run the policy checks on a given transaction, excluding any script
    // checks. Looks up inputs, calculates feerate, considers replacement,
    // evaluates package limits, etc. As this function can be invoked for "free"
    // by a peer, only tests that are fast should be done here (to avoid CPU
    // DoS).
    bool PreChecks(ATMPArgs &args, Workspace &ws,
                   bool defer_script_checks = false)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    bool PreChecksBatch(ATMPArgs &args, Workspace &ws, size_t ws_idx,
                        const std::vector<CTransactionRef> &txns,
                        const std::vector<BatchTxIdIndexSlot> &txid_table,
                        size_t txid_mask, bool mempool_nonempty)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    bool FinalizeDeferredPreChecks(ATMPArgs &args, Workspace &ws)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Re-run the script checks, using consensus flags, and try to cache the
    // result in the scriptcache. This should be done after
    // PolicyScriptChecks(). This requires that all inputs either be in our
    // utxo set or in the mempool.
    bool ConsensusScriptChecks(const ATMPArgs &args, Workspace &ws)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Try to add the transaction to the mempool, removing any conflicts first.
    // Returns true if the transaction is in the mempool after any size
    // limiting is performed, false otherwise.
    bool Finalize(const ATMPArgs &args, Workspace &ws,
                  std::vector<ValidationSignals::MempoolAddedBatchItem>
                      *batch_signals = nullptr,
                  const std::vector<CTxMemPool::txiter> *batch_iters = nullptr,
                  CTxMemPool::txiter *out_iter = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Submit all transactions to the mempool and call ConsensusScriptChecks to
    // add to the script cache - should only be called after successful
    // validation of all transactions in the package.
    // Does not call LimitMempoolSize(), so mempool max_size_bytes may be
    // temporarily exceeded.
    bool SubmitPackage(const ATMPArgs &args, std::vector<Workspace> &workspaces,
                       PackageValidationState &package_state,
                       std::map<TxId, MempoolAcceptResult> &results,
                       bool scripts_already_verified = false)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Compare a package's feerate against minimum allowed.
    bool CheckFeeRate(size_t package_size, size_t package_vsize,
                      Amount package_fee, TxValidationState &state)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs) {
        AssertLockHeld(::cs_main);
        AssertLockHeld(m_pool.cs);

        const Amount mempoolRejectFee =
            m_pool.GetMinFee().GetFee(package_vsize);

        if (mempoolRejectFee > Amount::zero() &&
            package_fee < mempoolRejectFee) {
            return state.Invalid(
                TxValidationResult::TX_PACKAGE_RECONSIDERABLE,
                "mempool min fee not met",
                strprintf("%d < %d", package_fee, mempoolRejectFee));
        }

        // Do not change this to use virtualsize without coordinating a network
        // policy upgrade.
        return true;
    }

public:
    /** Copy only advisory native input context; never export a verdict. */
    std::optional<std::vector<Coin>> PrepareNativeCrypto(
        const CTransactionRef &tx, std::vector<COutPoint> &fetched,
        uint32_t script_flags, const MempoolAdmissionLimits &limits)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    std::vector<bool>
    PrepareStaged(const std::vector<CTransactionRef> &txs,
                  std::vector<PrecomputedAdmissionChecks> &checks,
                  std::vector<std::vector<COutPoint>> &fetched,
                  uint32_t script_flags, const MempoolAdmissionLimits &limits)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    ValidationCache &GetValidationCache() {
        return m_active_chainstate.m_chainman.m_validation_cache;
    }

private:
    CTxMemPool &m_pool;
    CCoinsViewCache m_view;
    CCoinsViewMemPool m_viewmempool;
    //! Chain coins plus a body's given ancestors, while validating outside
    CCoinsView *m_outside_view{nullptr};
    CCoinsView m_dummy;

    Chainstate &m_active_chainstate;
};

bool MemPoolAccept::PreChecks(ATMPArgs &args, Workspace &ws,
                              bool defer_script_checks) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction &tx = *ws.m_ptx;
    const TxId &txid = ws.m_ptx->GetId();

    LogEvent(BCLog::TXPACKAGES, "tx_admission_precheck",
             "tx-admission-precheck txid={txid}")
        .Field(BCLog::LogField::TxId, txid);

    // Copy/alias what we need out of args
    std::vector<COutPoint> &coins_to_uncache = args.m_coins_to_uncache;

    // Alias what we need out of ws
    TxValidationState &state = ws.m_state;
    const CCoinsViewCache &coins_cache = m_active_chainstate.CoinsTip();

    if (!defer_script_checks && ws.m_precomputed && ws.m_precomputed->native &&
        tx.vread.empty()) {
        if (m_pool.exists(txid)) {
            return state.Invalid(TxValidationResult::TX_DUPLICATE,
                                 "txn-already-in-mempool");
        }
        for (const CTxIn &txin : tx.vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            if (const auto ptxConflicting = m_pool.GetConflictTx(txin.prevout)) {
                if (m_pool.isAvalancheFinalizedPreConsensus(
                        ptxConflicting->GetId())) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT,
                                         "finalized-tx-conflict");
                }
                return state.Invalid(
                    TxValidationResult::TX_AVALANCHE_RECONSIDERABLE,
                    "txn-mempool-conflict");
            }
        }
        const auto &native = *ws.m_precomputed->native;
        const auto &prepared_coins = native.Coins();
        bool all_matched = (prepared_coins.size() == tx.vin.size());
        bool has_mempool_parents = false;
        if (all_matched) {
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                const COutPoint &prevout = tx.vin[i].prevout;
                const Coin &prepared = prepared_coins[i];
                if (tx.vin[i].nFlags != 1 || prepared.IsSpent()) {
                    all_matched = false;
                    break;
                }
                if (const CTransactionRef ptx_parent =
                        m_pool.get(prevout.GetTxId())) {
                    const uint32_t n = prevout.GetN();
                    if (n >= ptx_parent->vout.size() ||
                        ptx_parent->vout[n].IsNull() ||
                        prepared.GetHeight() != MEMPOOL_HEIGHT ||
                        prepared.IsCoinBase() ||
                        prepared.nFeePerOutput != 0 ||
                        prepared.nExpirationHeight != 0 ||
                        prepared.GetTxOut() != ptx_parent->vout[n]) {
                        all_matched = false;
                        break;
                    }
                    has_mempool_parents = true;
                } else if (coins_cache.HaveCoinInCache(prevout)) {
                    const Coin &current = coins_cache.AccessCoin(prevout);
                    if (current.IsSpent() ||
                        current.GetTxOut() != prepared.GetTxOut() ||
                        current.GetHeight() != prepared.GetHeight() ||
                        current.IsCoinBase() != prepared.IsCoinBase() ||
                        current.nFeePerOutput != prepared.nFeePerOutput ||
                        current.nExpirationHeight !=
                            prepared.nExpirationHeight) {
                        all_matched = false;
                        break;
                    }
                } else {
                    all_matched = false;
                    break;
                }
            }
        }
        // The prepared path returns before the standardness checks below,
        // so it applies the reserved-opcode rule itself.
        if (all_matched && m_pool.m_opts.require_standard &&
            RevealsReservedOpcode(tx, [&](size_t i) -> const CTxOut & {
                return prepared_coins[i].GetTxOut();
            })) {
            return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                                 RESERVED_OPCODE_REJECT_REASON);
        }
        if (all_matched) {
            ws.m_has_mempool_parents = has_mempool_parents;
            ws.m_base_fees = native.BaseFee();
            ws.m_modified_fees = ws.m_base_fees;
            m_pool.ApplyDelta(txid, ws.m_modified_fees);
            ws.m_lock_points = LockPoints{};
            ws.m_sig_checks_standard = native.StandardSigChecks();
            TxSigCheckLimiter limiter;
            if (!limiter.consume_and_check(ws.m_sig_checks_standard)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     "too-many-sigchecks");
            }
            native.MarkReused();
            return FinalizeDeferredPreChecks(args, ws);
        }
    }

    // Coinbase is only valid in a block, not as a loose transaction.
    if (ws.m_regular_tx_checked) {
        if (!ws.m_regular_tx_valid) {
            state = ws.m_regular_tx_state;
            return false;
        }
    } else if (!CheckRegularTransaction(tx, state)) {
        // state filled in by CheckRegularTransaction.
        return false;
    }

    // The inherited standardness rules judge inherited script forms. A
    // version 7 transaction has none: its inputs are of the native kinds and
    // its limits are consensus rules. The version decides, not the presence
    // of a witness, which an expired spend does not carry.
    const bool is_v2_native_tx = tx.nVersion == 7;

    // Rather not work on nonstandard transactions (unless -testnet)
    std::string reason;
    if (m_pool.m_opts.require_standard && !is_v2_native_tx &&
        !IsStandardTx(tx, m_pool.m_opts.max_datacarrier_bytes,
                      m_pool.m_opts.permit_bare_multisig,
                      m_pool.m_opts.dust_relay_feerate, reason)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    TxValidationState ctxState;
    if (!ContextualCheckTransactionForCurrentBlock(
            *Assert(m_active_chainstate.m_chain.Tip()),
            args.m_config.GetChainParams().GetConsensus(), tx, ctxState)) {
        // We copy the state from a dummy to ensure we don't increase the
        // ban score of peer for transaction that could be valid in the future.
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                             ctxState.GetRejectReason(),
                             ctxState.GetDebugMessage());
    }

    // Is it already in the memory pool?
    if (!args.m_outside && m_pool.exists(txid)) {
        return state.Invalid(TxValidationResult::TX_DUPLICATE,
                             "txn-already-in-mempool");
    }

    // Check for conflicts with in-memory transactions
    // A body validated outside the mempool may conflict with it.
    if (!args.m_outside && !m_pool.mapNextTx.empty()) {
        for (const CTxIn &txin : tx.vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            if (const auto ptxConflicting = m_pool.GetConflictTx(txin.prevout)) {
                if (m_pool.isAvalancheFinalizedPreConsensus(
                        ptxConflicting->GetId())) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT,
                                         "finalized-tx-conflict");
                }

                return state.Invalid(
                    TxValidationResult::TX_AVALANCHE_RECONSIDERABLE,
                    "txn-mempool-conflict");
            }
        }
    }

    if (args.m_outside) {
        m_view.SetBackend(*Assert(m_outside_view));
    } else {
        m_view.SetBackend(m_viewmempool);
    }

    // Do all inputs exist?
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            continue;
        }
        if (!coins_cache.HaveCoinInCache(txin.prevout)) {
            coins_to_uncache.push_back(txin.prevout);
        }

        // Note: this call may add txin.prevout to the coins cache
        // (coins_cache.cacheCoins) by way of FetchCoin(). It should be
        // removed later (via coins_to_uncache) if this tx turns out to be
        // invalid.
        if (!m_view.HaveCoin(txin.prevout)) {
            // Are inputs missing because we already have the tx?
            for (size_t out = 0; out < tx.vout.size(); out++) {
                // Optimistically just do efficient check of cache for
                // outputs.
                if (coins_cache.HaveCoinInCache(COutPoint(txid, out))) {
                    return state.Invalid(TxValidationResult::TX_DUPLICATE,
                                         "txn-already-known");
                }
            }

            // Otherwise assume this might be an orphan tx for which we just
            // haven't seen parents yet.
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS,
                                 "bad-txns-inputs-missingorspent");
        }
    }

    // Read inputs name confirmed coins: a coin of a waiting transaction has
    // the mempool height, which the read rule refuses. A confirmed coin that
    // a waiting transaction spends may still be read; the reader is evicted
    // if a block spends it first (CTxMemPool::removeForBlock).
    for (const COutPoint &read : tx.vread) {
        if (!coins_cache.HaveCoinInCache(read)) {
            coins_to_uncache.push_back(read);
        }
        if (!Consensus::CheckReadCoin(
                read, m_view.AccessCoin(read),
                m_active_chainstate.m_chain.Height() + 1, state)) {
            return false;
        }
        if (m_pool.CountReaders(read) >= MAX_MEMPOOL_READERS_PER_COIN) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                                 "too-many-readers");
        }
    }

    // Bring the best block into scope.
    m_view.GetBestBlock();

    // we have all inputs cached now, so switch back to dummy (to protect
    // against bugs where we pull more inputs from disk that miss being
    // added to coins_to_uncache)
    m_view.SetBackend(m_dummy);

    assert(m_active_chainstate.m_blockman.LookupBlockIndex(
               m_view.GetBestBlock()) == m_active_chainstate.m_chain.Tip());

    // Only accept BIP68 sequence locked transactions that can be mined in
    // the next block; we don't want our mempool filled up with transactions
    // that can't be mined yet.
    // Pass in m_view which has all of the relevant inputs cached. Note that,
    // since m_view's backend was removed, it no longer pulls coins from the
    // mempool.
    const std::optional<LockPoints> lock_points{CalculateLockPointsAtTip(
        m_active_chainstate.m_chain.Tip(), m_view, tx)};
    if (!lock_points.has_value() ||
        !CheckSequenceLocksAtTip(m_active_chainstate.m_chain.Tip(),
                                 *lock_points)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                             "non-BIP68-final");
    }

    // The mempool holds txs for the next block, so pass height+1 to
    // CheckTxInputs
    if (!Consensus::CheckTxInputs(tx, state, m_view,
                                  m_active_chainstate.m_chain.Height() + 1,
                                  ws.m_base_fees)) {
        // state filled in by CheckTxInputs
        return false;
    }

    // Check for non-standard pay-to-script-hash in inputs
    if (m_pool.m_opts.require_standard && !is_v2_native_tx &&
        !AreInputsStandard(tx, m_view, ws.m_next_block_script_verify_flags)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD,
                             "bad-txns-nonstandard-inputs");
    }
    if (m_pool.m_opts.require_standard && is_v2_native_tx &&
        RevealsReservedOpcode(tx, [&](size_t i) -> const CTxOut & {
            return m_view.AccessCoin(tx.vin[i].prevout).GetTxOut();
        })) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                             RESERVED_OPCODE_REJECT_REASON);
    }

    // ws.m_modified_fess includes any fee deltas from PrioritiseTransaction
    ws.m_modified_fees = ws.m_base_fees;
    m_pool.ApplyDelta(txid, ws.m_modified_fees);
    ws.m_lock_points = lock_points;

    if (args.m_outside && args.m_outside->charge_scripts &&
        !args.m_outside->charge_scripts(ws.m_modified_fees, tx.GetTotalSize())) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             SCRIPT_CHARGE_REJECT_REASON);
    }

    if (defer_script_checks) {
        // The inputs' coins, and the read coins (checked above).
        ws.m_resolved_inputs.resize(tx.vin.size());
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            if (tx.vin[i].nFlags == 3) {
                ws.m_resolved_inputs[i] =
                    MintInputCoin();
            } else {
                ws.m_resolved_inputs[i] = m_view.AccessCoin(tx.vin[i].prevout);
            }
        }
        ws.m_read_coins.clear();
        for (const COutPoint &read : tx.vread) {
            ws.m_read_coins.push_back(m_view.AccessCoin(read));
        }
        return true;
    }

    // Validate input scripts against standard script flags.
    const uint32_t scriptVerifyFlags =
        ws.m_next_block_script_verify_flags | STANDARD_SCRIPT_VERIFY_FLAGS;
    if (!CheckInputScriptsReusing(
            tx, state, m_view, scriptVerifyFlags, /*sigCacheStore=*/true,
            /*scriptCacheStore=*/false, ws.m_precomputed,
            ws.m_precomputed ? &ws.m_precomputed->standard : nullptr,
            GetValidationCache(), ws.m_sig_checks_standard)) {
        // State filled in by CheckInputScripts
        return false;
    }

    return FinalizeDeferredPreChecks(args, ws);
}

bool MemPoolAccept::PreChecksBatch(
    ATMPArgs &args, Workspace &ws, size_t ws_idx,
    const std::vector<CTransactionRef> &txns,
    const std::vector<BatchTxIdIndexSlot> &txid_table, size_t txid_mask,
    bool mempool_nonempty) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction &tx = *ws.m_ptx;
    const TxId &txid = ws.m_ptx->GetId();
    std::vector<COutPoint> &coins_to_uncache = args.m_coins_to_uncache;
    TxValidationState &state = ws.m_state;

    if (ws.m_regular_tx_checked) {
        if (!ws.m_regular_tx_valid) {
            state = ws.m_regular_tx_state;
            return false;
        }
    } else if (!CheckRegularTransaction(tx, state)) {
        return false;
    }

    const bool is_v2_native_tx = tx.nVersion == 7;

    std::string reason;
    if (m_pool.m_opts.require_standard && !is_v2_native_tx &&
        !IsStandardTx(tx, m_pool.m_opts.max_datacarrier_bytes,
                      m_pool.m_opts.permit_bare_multisig,
                      m_pool.m_opts.dust_relay_feerate, reason)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    CBlockIndex *const tip = Assert(m_active_chainstate.m_chain.Tip());
    TxValidationState ctxState;
    if (!ContextualCheckTransactionForCurrentBlock(
            *tip, args.m_config.GetChainParams().GetConsensus(), tx,
            ctxState)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                             ctxState.GetRejectReason(),
                             ctxState.GetDebugMessage());
    }

    if (mempool_nonempty) {
        // One read section for these lookups, which each open their own and so
        // are safe without it. Coin lookups below can touch the disk, and stay
        // out of it so as not to hold up reclamation.
        RCULock rcu_lock;
        if (m_pool.exists(txid)) {
            return state.Invalid(TxValidationResult::TX_DUPLICATE,
                                 "txn-already-in-mempool");
        }
        for (const CTxIn &txin : tx.vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            if (const auto ptxConflicting =
                    m_pool.GetConflictTx(txin.prevout)) {
                if (m_pool.isAvalancheFinalizedPreConsensus(
                        ptxConflicting->GetId())) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT,
                                         "finalized-tx-conflict");
                }
                return state.Invalid(
                    TxValidationResult::TX_AVALANCHE_RECONSIDERABLE,
                    "txn-mempool-conflict");
            }
        }
    }

    ws.m_resolved_inputs.resize(tx.vin.size());
    ws.m_batch_parent_indices.assign(tx.vin.size(), -1);
    ws.m_has_mempool_parents = false;
    const CCoinsViewCache &coins_cache = m_active_chainstate.CoinsTip();

    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn &txin = tx.vin[i];
        if (txin.nFlags == 3) {
            ws.m_resolved_inputs[i] =
                MintInputCoin();
            continue;
        }
        bool resolved = false;
        if (!txid_table.empty()) {
            const TxId &prev_txid = txin.prevout.GetTxId();
            size_t tslot = prev_txid.GetUint64(0) & txid_mask;
            while (txid_table[tslot].occupied) {
                if (txid_table[tslot].txid == prev_txid) {
                    const size_t parent_idx = txid_table[tslot].index;
                    if (parent_idx < ws_idx) {
                        const CTransaction &parent_tx = *txns[parent_idx];
                        const uint32_t n = txin.prevout.GetN();
                        if (n < parent_tx.vout.size() &&
                            !parent_tx.vout[n].IsNull()) {
                            ws.m_resolved_inputs[i] =
                                Coin(parent_tx.vout[n], MEMPOOL_HEIGHT, false);
                            ws.m_batch_parent_indices[i] =
                                static_cast<int32_t>(parent_idx);
                            ws.m_has_mempool_parents = true;
                            resolved = true;
                        }
                    }
                    break;
                }
                tslot = (tslot + 1) & txid_mask;
            }
        }
        if (!resolved && mempool_nonempty) {
            m_pool.withEntry(txin.prevout.GetTxId(),
                             [&](const CTxMemPoolEntry &parent) {
                const CTransaction &ptx = parent.GetTx();
                const uint32_t n = txin.prevout.GetN();
                if (n < ptx.vout.size() && !ptx.vout[n].IsNull()) {
                    ws.m_resolved_inputs[i] =
                        Coin(ptx.vout[n], MEMPOOL_HEIGHT, false);
                    ws.m_has_mempool_parents = true;
                    resolved = true;
                }
            });
        }
        if (!resolved) {
            if (!coins_cache.HaveCoinInCache(txin.prevout)) {
                coins_to_uncache.push_back(txin.prevout);
            }
            const Coin &coin = coins_cache.AccessCoin(txin.prevout);
            if (!coin.IsSpent()) {
                ws.m_resolved_inputs[i] = coin;
                resolved = true;
            }
        }
        if (!resolved) {
            for (size_t out = 0; out < tx.vout.size(); out++) {
                if (coins_cache.HaveCoinInCache(COutPoint(txid, out))) {
                    return state.Invalid(TxValidationResult::TX_DUPLICATE,
                                         "txn-already-known");
                }
            }
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS,
                                 "bad-txns-inputs-missingorspent");
        }
    }
    // Read inputs name confirmed coins (see PreChecks).
    ws.m_read_coins.clear();
    for (const COutPoint &read : tx.vread) {
        if (!coins_cache.HaveCoinInCache(read)) {
            coins_to_uncache.push_back(read);
        }
        const Coin &coin = coins_cache.AccessCoin(read);
        if (!Consensus::CheckReadCoin(read, coin, tip->nHeight + 1, state)) {
            return false;
        }
        if (m_pool.CountReaders(read) >= MAX_MEMPOOL_READERS_PER_COIN) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                                 "too-many-readers");
        }
        ws.m_read_coins.push_back(coin);
    }

    const std::optional<LockPoints> lock_points{
        CalculateLockPointsFromResolvedCoins(tip, tx, ws.m_resolved_inputs)};
    if (!lock_points.has_value() ||
        !CheckSequenceLocksAtTip(tip, *lock_points)) {
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                             "non-BIP68-final");
    }

    if (!Consensus::CheckTxInputsFromSpentCoins(tx, ws.m_resolved_inputs, state,
                                                tip->nHeight + 1,
                                                ws.m_base_fees)) {
        return false;
    }

    if (m_pool.m_opts.require_standard && !is_v2_native_tx &&
        !AreInputsStandardFromResolvedCoins(tx, ws.m_resolved_inputs)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD,
                             "bad-txns-nonstandard-inputs");
    }
    if (m_pool.m_opts.require_standard && is_v2_native_tx &&
        RevealsReservedOpcode(tx, [&](size_t i) -> const CTxOut & {
            return ws.m_resolved_inputs[i].GetTxOut();
        })) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                             RESERVED_OPCODE_REJECT_REASON);
    }

    ws.m_modified_fees = ws.m_base_fees;
    if (!m_pool.mapDeltas.empty()) {
        m_pool.ApplyDelta(txid, ws.m_modified_fees);
    }
    ws.m_lock_points = lock_points;
    return true;
}

bool MemPoolAccept::FinalizeDeferredPreChecks(ATMPArgs &args, Workspace &ws) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransactionRef &ptx = ws.m_ptx;
    const CTransaction &tx = *ws.m_ptx;
    const int64_t nAcceptTime = args.m_accept_time;
    const bool bypass_limits = args.m_bypass_limits;
    const unsigned int heightOverride = args.m_heightOverride;
    TxValidationState &state = ws.m_state;
    const unsigned int nSize = tx.GetTotalSize();

    // Set entry_sequence to 0 when bypass_limits is used; this allows txs from
    // a block reorg to be marked earlier than any child txs that were already
    // in the mempool. Transactions that were in the mempool before the reorg
    // keep their sequence (m_entry_sequence_override).
    const uint64_t entry_sequence =
        bypass_limits ? args.m_entry_sequence_override : m_pool.GetSequence();

    ws.m_entry = std::make_unique<CTxMemPoolEntry>(
        ptx, ws.m_base_fees, nAcceptTime,
        heightOverride ? heightOverride : m_active_chainstate.m_chain.Height(),
        entry_sequence, ws.m_sig_checks_standard, ws.m_lock_points.value());

    ws.m_vsize = ws.m_entry->GetTxVirtualSize();

    // No individual transactions are allowed below the min relay feerate except
    // from disconnected blocks. This requirement, unlike CheckFeeRate, cannot
    // be bypassed using m_package_feerates because, while a tx could be package
    // CPFP'd when entering the mempool, we do not have a DoS-resistant method
    // of ensuring the tx remains bumped. For example, the fee-bumping child
    // could disappear due to a replacement.
    // On a profile whose relay fee follows the subsidy index, a transaction
    // must pay its token burn plus its cost at the lowest rate of the last
    // V2_INDEXED_FEE_WINDOW tips (GetV2IndexedFeeRate). This is relay
    // policy: four times the fee floor a block as full as recent blocks
    // would enforce. The floor a block does enforce is fixed by that block's
    // own transactions, and the block assembler selects for it.
    // Nothing bypasses it here: a transaction returned by a reorganisation
    // or reloaded from disk is priced the same way, and a fee delta does not
    // count toward it.
    try {
        const CBlockIndex *tip = m_active_chainstate.m_chain.Tip();
        ws.m_indexed_fee = V2IndexedRelayFee(*ws.m_ptx, tip);
        if (ws.m_base_fees < ws.m_indexed_fee) {
            return state.Invalid(
                TxValidationResult::TX_MEMPOOL_POLICY, "indexed-fee-too-low",
                strprintf("required=%d paid=%d rate=%d",
                          ws.m_indexed_fee / SATOSHI,
                          ws.m_base_fees / SATOSHI,
                          GetV2IndexedFeeRate(tip).accepted_atoms_per_kcu));
        }
    } catch (const V2StateCacheError &) {
        // This node's own storage failed; that says nothing about the
        // transaction. The thread that admits stops the node.
        throw;
    } catch (const std::runtime_error &failure) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "indexed fee floor unavailable", failure.what());
    }
    // No individual transactions are allowed below the mempool min feerate
    // except from disconnected blocks and transactions in a package. Package
    // transactions will be checked using package feerate later.
    // A body validated outside the mempool has the static floor above, so
    // that congestion of the mempool can't refuse it.
    if (!bypass_limits && !args.m_package_feerates && !args.m_outside &&
        !CheckFeeRate(nSize, ws.m_vsize, ws.m_modified_fees, state)) {
        return false;
    }

    return true;
}

bool MemPoolAccept::ConsensusScriptChecks(const ATMPArgs &args, Workspace &ws) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction &tx = *ws.m_ptx;
    const TxId &txid = tx.GetId();
    TxValidationState &state = ws.m_state;

    // Check again against the next block's script verification flags
    // to cache our script execution flags.
    //
    // This is also useful in case of bugs in the standard flags that cause
    // transactions to pass as valid when they're actually invalid. For
    // instance the STRICTENC flag was incorrectly allowing certain CHECKSIG
    // NOT scripts to pass, even though they were invalid.
    //
    // There is a similar check in CreateNewBlock() to prevent creating
    // invalid blocks (using TestBlockValidity), however allowing such
    // transactions into the mempool can be exploited as a DoS attack.
    int nSigChecksConsensus;
    if (ws.m_precomputed && ws.m_precomputed->native &&
        ws.m_precomputed->native->WasReused()) {
        nSigChecksConsensus = ws.m_precomputed->native->ConsensusSigChecks();
        TxSigCheckLimiter limiter;
        if (!limiter.consume_and_check(nSigChecksConsensus)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "too-many-sigchecks");
        }
        auto &validation_cache = GetValidationCache();
        ScriptCacheKey hashCacheEntry(
            tx, ws.m_next_block_script_verify_flags,
            validation_cache.ScriptExecutionCacheHasher());
        validation_cache.m_script_execution_cache.insert(
            ScriptCacheElement{hashCacheEntry, nSigChecksConsensus});
    } else if (args.m_outside) {
        // A given ancestor's outputs need be neither in the mempool nor in the
        // UTXO set, which is what the next call's assertions check.
        if (!CheckInputScripts(tx, state, m_view,
                               ws.m_next_block_script_verify_flags,
                               /*sigCacheStore=*/true,
                               /*scriptCacheStore=*/true,
                               tx.GetPrecomputedData(), GetValidationCache(),
                               nSigChecksConsensus)) {
            return false;
        }
    } else if (!CheckInputsFromMempoolAndCache(
            tx, state, m_view, m_pool, ws.m_next_block_script_verify_flags,
            tx.GetPrecomputedData(), GetValidationCache(), nSigChecksConsensus,
            m_active_chainstate.CoinsTip(), ws.m_precomputed)) {
        // This can occur under some circumstances, if the node receives an
        // unrequested tx which is invalid due to new consensus rules not
        // being activated yet (during IBD).
        LogInfoEvent(BCLog::ALL, "script_validation_flags_inconsistent",
                     "BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block but not STANDARD flags {txid}, {reason}")
            .Field(BCLog::LogField::TxId, txid)
            .Field(BCLog::LogField::Reason, state);
        return Assume(false);
    }

    if (ws.m_sig_checks_standard != nSigChecksConsensus) {
        // We can't accept this transaction as we've used the standard count
        // for the mempool/mining, but the consensus count will be enforced
        // in validation (we don't want to produce bad block templates).
        LogErrorEvent(
            BCLog::ALL, "script_sigchecks_inconsistent",
            "{source_function}: BUG! PLEASE REPORT THIS! SigChecks count differed between standard and consensus flags in {txid}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::TxId, txid);
        return false;
    }
    return true;
}

bool MemPoolAccept::Finalize(
    const ATMPArgs &args, Workspace &ws,
    std::vector<ValidationSignals::MempoolAddedBatchItem> *batch_signals,
    const std::vector<CTxMemPool::txiter> *batch_iters,
    CTxMemPool::txiter *out_iter) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const TxId &txid = ws.m_ptx->GetId();
    TxValidationState &state = ws.m_state;
    const bool bypass_limits = args.m_bypass_limits;

    // Store transaction in memory
    CTxMemPoolEntry *pentry = ws.m_entry.release();
    auto entry = CTxMemPoolEntryRef::acquire(pentry);
    CTxMemPool::txiter it = m_pool.addUnchecked(
        entry, ws.m_has_mempool_parents,
        ws.m_batch_parent_indices.empty() ? nullptr
                                          : &ws.m_batch_parent_indices,
        batch_iters);
    if (out_iter != nullptr) {
        *out_iter = it;
    }
    if (m_pool.m_opts.signals) {
        // Every subscriber gets the notification. Only the coins are optional.
        std::shared_ptr<const std::vector<Coin>> spent_coins_ptr;
        if (m_pool.m_opts.signals->HasSpentCoinsSubscribers()) {
            if (!ws.m_resolved_inputs.empty()) {
                spent_coins_ptr = std::make_shared<const std::vector<Coin>>(
                    std::move(ws.m_resolved_inputs));
            } else if (ws.m_precomputed && ws.m_precomputed->native &&
                       ws.m_precomputed->native->WasReused()) {
                spent_coins_ptr = std::shared_ptr<const std::vector<Coin>>(
                    ws.m_precomputed->native,
                    &ws.m_precomputed->native->Coins());
            } else {
                auto spentCoins = GetSpentCoins(ws.m_ptx, m_view);
                Assume(spentCoins.has_value());
                if (spentCoins.has_value()) {
                    spent_coins_ptr = std::make_shared<const std::vector<Coin>>(
                        std::move(*spentCoins));
                }
            }
        }
        const uint64_t seq = m_pool.GetAndIncrementSequence();
        if (batch_signals != nullptr) {
            batch_signals->push_back(ValidationSignals::MempoolAddedBatchItem{
                ws.m_ptx, std::move(spent_coins_ptr), seq});
        } else {
            m_pool.m_opts.signals->TransactionAddedToMempool(
                ws.m_ptx, std::move(spent_coins_ptr), seq, args.m_accept_time);
        }
    }

    // Trim mempool and check if tx was trimmed.
    // If we are validating a package, don't trim here because we could evict a
    // previous transaction in the package. LimitMempoolSize() should be called
    // at the very end to make sure the mempool is still within limits and
    // package submission happens atomically.
    if (!args.m_package_submission && !bypass_limits) {
        const size_t size_before_limit = m_pool.size();
        m_pool.LimitSize(m_active_chainstate.CoinsTip());
        if (m_pool.size() != size_before_limit && !m_pool.exists(txid)) {
            // The tx no longer meets our (new) mempool minimum feerate but
            // could be reconsidered in a package.
            return state.Invalid(TxValidationResult::TX_PACKAGE_RECONSIDERABLE,
                                 "mempool full");
        }
    }
    return true;
}

bool MemPoolAccept::SubmitPackage(
    const ATMPArgs &args, std::vector<Workspace> &workspaces,
    PackageValidationState &package_state,
    std::map<TxId, MempoolAcceptResult> &results,
    bool scripts_already_verified) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    CTxMemPool::ScopedSnapshotDefer snap_defer(m_pool);
    const CBlockIndex *tip = m_active_chainstate.m_chain.Tip();
    if (tip) {
        m_pool.SyncMerklixOverlayToTip(
            tip->GetBlockHash(), static_cast<uint64_t>(tip->nHeight + 1),
            static_cast<uint64_t>(tip->GetMedianTimePast()));
    }
    // Sanity check: none of the transactions should be in the mempool.
    assert(std::all_of(
        workspaces.cbegin(), workspaces.cend(),
        [this](const auto &ws) { return !m_pool.exists(ws.m_ptx->GetId()); }));

    bool all_submitted = true;
    std::vector<ValidationSignals::MempoolAddedBatchItem> batch_signals;
    if (m_pool.m_opts.signals && workspaces.size() > 1) {
        batch_signals.reserve(workspaces.size());
    }
    auto *batch_signals_ptr =
        (m_pool.m_opts.signals && workspaces.size() > 1) ? &batch_signals
                                                         : nullptr;
    std::vector<CTxMemPool::txiter> batch_iters(workspaces.size());
    // ConsensusScriptChecks adds to the script cache and is therefore
    // consensus-critical; CheckInputsFromMempoolAndCache asserts that
    // transactions only spend coins available from the mempool or UTXO set.
    // Submit each transaction to the mempool immediately after calling
    // ConsensusScriptChecks to make the outputs available for subsequent
    // transactions.
    for (size_t idx = 0; idx < workspaces.size(); ++idx) {
        Workspace &ws = workspaces[idx];
        if (!scripts_already_verified && !ConsensusScriptChecks(args, ws)) {
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            // Since PreChecks() passed, this should never fail.
            all_submitted = false;
            package_state.Invalid(
                PackageValidationResult::PCKG_MEMPOOL_ERROR,
                strprintf("BUG! PolicyScriptChecks succeeded but "
                          "ConsensusScriptChecks failed: %s",
                          ws.m_ptx->GetId().ToString()));
        }

        // If we call LimitMempoolSize() for each individual Finalize(), the
        // mempool will not take the transaction's descendant feerate into
        // account because it hasn't seen them yet. Also, we risk evicting a
        // transaction that a subsequent package transaction depends on.
        // Instead, allow the mempool to temporarily bypass limits, the maximum
        // package size) while submitting transactions individually and then
        // trim at the very end.
        if (!Finalize(args, ws, batch_signals_ptr, &batch_iters,
                      &batch_iters[idx])) {
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            // Since LimitMempoolSize() won't be called, this should never fail.
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Adding to mempool failed: %s",
                                            ws.m_ptx->GetId().ToString()));
        }
    }

    if (batch_signals_ptr != nullptr && !batch_signals.empty()) {
        m_pool.m_opts.signals->TransactionsAddedToMempoolBatch(
            std::move(batch_signals), args.m_accept_time);
    }

    // It may or may not be the case that all the transactions made it into the
    // mempool. Regardless, make sure we haven't exceeded max mempool size.
    m_pool.LimitSize(m_active_chainstate.CoinsTip());

    std::vector<TxId> all_package_txids;
    if (args.m_package_feerates) {
        all_package_txids.reserve(workspaces.size());
        std::transform(workspaces.cbegin(), workspaces.cend(),
                       std::back_inserter(all_package_txids),
                       [](const auto &ws) { return ws.m_ptx->GetId(); });
    }

    // Add successful results. The returned results may change later if
    // LimitMempoolSize() evicts them.
    for (Workspace &ws : workspaces) {
        const auto effective_feerate =
            args.m_package_feerates
                ? ws.m_package_feerate
                : CFeeRate{ws.m_modified_fees,
                           static_cast<int32_t>(ws.m_vsize)};
        const auto effective_feerate_txids =
            args.m_package_feerates ? all_package_txids
                                    : std::vector<TxId>({ws.m_ptx->GetId()});
        results.emplace(ws.m_ptx->GetId(),
                        MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees,
                                                     effective_feerate,
                                                     effective_feerate_txids));
    }
    return all_submitted;
}

namespace {
/**
 * The chain's coins plus the outputs of a body's given ancestors. An ancestor
 * counts only while it is unconfirmed and every coin it spends is still there:
 * a coin of the chain, an output of another ancestor that counts, or an output
 * of a live mempool entry, which the mempool keeps consistent with the chain.
 * A stale list, naming an ancestor since confirmed or double spent, then can't
 * make a coin the chain has spent look unspent.
 */
class AncestorCoinsView final : public CCoinsViewBacked {
    std::unordered_map<COutPoint, Coin, SaltedOutpointHasher> m_added;

    bool Confirmed(const CTransaction &tx) const {
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            if (base->HaveCoin(COutPoint(tx.GetId(), n))) return true;
        }
        return false;
    }

public:
    explicit AncestorCoinsView(CCoinsView *chain) : CCoinsViewBacked(chain) {}
    void Add(const std::vector<CTransactionRef> &ancestors,
             const CTxMemPool &pool) EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
        std::vector<const CTransaction *> pending;
        for (const CTransactionRef &ancestor : ancestors) {
            if (!Confirmed(*ancestor)) pending.push_back(ancestor.get());
        }
        const auto resolves{[&](const COutPoint &prevout)
                                EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
            if (m_added.count(prevout) || base->HaveCoin(prevout)) return true;
            const CTransactionRef live{pool.get(prevout.GetTxId())};
            return live && prevout.GetN() < live->vout.size();
        }};
        // In any order the caller gives: each pass adds what resolves now.
        for (bool progress{true}; progress;) {
            progress = false;
            for (auto it{pending.begin()}; it != pending.end();) {
                const CTransaction &tx{**it};
                if (HaveInputs(tx, resolves)) {
                    for (uint32_t n = 0; n < tx.vout.size(); ++n) {
                        m_added.emplace(COutPoint(tx.GetId(), n),
                                        Coin(tx.vout[n], MEMPOOL_HEIGHT, false));
                    }
                    it = pending.erase(it);
                    progress = true;
                } else {
                    ++it;
                }
            }
        }
    }
    std::optional<Coin> GetCoin(const COutPoint &outpoint) const override {
        if (auto it{m_added.find(outpoint)}; it != m_added.end()) {
            return it->second;
        }
        return base->GetCoin(outpoint);
    }
    bool HaveCoin(const COutPoint &outpoint) const override {
        return m_added.count(outpoint) || base->HaveCoin(outpoint);
    }
};
} // namespace

MempoolAcceptResult
MemPoolAccept::ValidateOutsideMempool(const CTransactionRef &ptx,
                                      ATMPArgs &args,
                                      const OutsideMempoolArgs &outside) {
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs);
    const CBlockIndex *tip = m_active_chainstate.m_chain.Tip();
    Workspace ws(ptx,
                 GetNextBlockScriptFlags(tip, m_active_chainstate.m_chainman));
    const std::vector<TxId> single_txid{ptx->GetId()};
    AncestorCoinsView ancestor_view{&m_active_chainstate.CoinsTip()};
    ancestor_view.Add(outside.ancestors, m_pool);
    m_outside_view = &ancestor_view;
    args.m_outside = &outside;
    if (!PreChecks(args, ws) || !ConsensusScriptChecks(args, ws)) {
        return MempoolAcceptResult::Failure(ws.m_state);
    }
    if (outside.sig_checks_out) {
        *outside.sig_checks_out = ws.m_sig_checks_standard;
    }
    return MempoolAcceptResult::Success(
        ws.m_vsize, ws.m_base_fees,
        CFeeRate(ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)),
        single_txid);
}

MempoolAcceptResult MemPoolAccept::AcceptSingleTransaction(
    const CTransactionRef &ptx, ATMPArgs &args,
    const PrecomputedAdmissionChecks *precomputed,
    std::vector<ValidationSignals::MempoolAddedBatchItem> *batch_signals) {
    AssertLockHeld(cs_main);
    // mempool "read lock" (held through
    // m_pool.m_opts.signals->TransactionAddedToMempool())
    LOCK(m_pool.cs);

    const CBlockIndex *tip = m_active_chainstate.m_chain.Tip();

    Workspace ws(ptx,
                 GetNextBlockScriptFlags(tip, m_active_chainstate.m_chainman));
    if (ptx->nVersion == 7) {
        // TxId omits native witnesses. Never import the legacy regular or
        // script fields for native transactions through its TxId-only guard.
        if (precomputed && precomputed->native &&
            precomputed->native->MatchesContext(
                *ptx, m_active_chainstate, m_pool,
                ws.m_next_block_script_verify_flags)) {
            ws.m_precomputed = precomputed;
        }
    } else if (precomputed != nullptr && precomputed->txid == ptx->GetId()) {
        ws.m_precomputed = precomputed;
        // CheckRegularTransaction is context-free: its result for this
        // transaction holds whenever it was computed.
        if (precomputed->regular_tx_checked) {
            ws.m_regular_tx_checked = true;
            ws.m_regular_tx_valid = precomputed->regular_tx_valid;
            ws.m_regular_tx_state = precomputed->regular_tx_state;
        }
    }

    const std::vector<TxId> single_txid{ws.m_ptx->GetId()};

    // Perform the inexpensive checks first and avoid hashing and signature
    // verification unless those checks pass, to mitigate CPU exhaustion
    // denial-of-service attacks.
    if (!PreChecks(args, ws)) {
        if (ws.m_state.GetResult() ==
            TxValidationResult::TX_PACKAGE_RECONSIDERABLE) {
            // Failed for fee reasons. Provide the effective feerate and which
            // tx was included.
            return MempoolAcceptResult::FeeFailure(
                ws.m_state, CFeeRate(ws.m_modified_fees, ws.m_vsize),
                single_txid);
        }
        return MempoolAcceptResult::Failure(ws.m_state);
    }

    if (ExceedsMaxAdmissionFee(args.m_limits, ws.m_base_fees,
                               ws.m_indexed_fee)) {
        ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "max-fee-exceeded");
        return MempoolAcceptResult::Failure(ws.m_state);
    }
    if (!ConsensusScriptChecks(args, ws)) {
        return MempoolAcceptResult::Failure(ws.m_state);
    }

    const TxId txid = ptx->GetId();

    // Mempool sanity check -- in our new mempool no tx can be added if its
    // outputs are already spent in the mempool (that is, no children before
    // parents allowed; the mempool must be consistent at all times).
    //
    // This means that on reorg, the disconnectpool *must* always import
    // the existing mempool tx's, clear the mempool, and then re-add
    // remaining tx's in topological order via this function. Our new mempool
    // has fast adds, so this is ok.
    bool has_spent_outputs = false;
    for (uint32_t n = 0; n < ptx->vout.size() && !has_spent_outputs; ++n) {
        has_spent_outputs = m_pool.mapNextTx.contains(COutPoint{txid, n});
    }
    if (has_spent_outputs) {
        LogInfoEvent(
            BCLog::ALL, "mempool_child_before_parent",
            "{source_function}: BUG! PLEASE REPORT THIS! Attempt to add txid {txid}, but its outputs are already spent in the mempool")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::TxId, txid);
        ws.m_state.Invalid(TxValidationResult::TX_CHILD_BEFORE_PARENT,
                           "txn-child-before-parent");
        return MempoolAcceptResult::Failure(ws.m_state);
    }

    const CFeeRate effective_feerate{ws.m_modified_fees,
                                     static_cast<int32_t>(ws.m_vsize)};
    // Tx was accepted, but not added
    if (args.m_test_accept) {
        return MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees,
                                            effective_feerate, single_txid);
    }

    if (tip) {
        m_pool.SyncMerklixOverlayToTip(
            tip->GetBlockHash(), static_cast<uint64_t>(tip->nHeight + 1),
            static_cast<uint64_t>(tip->GetMedianTimePast()));
    }

    if (!Finalize(args, ws, batch_signals)) {
        // The only possible failure reason is fee-related (mempool full).
        // Failed for fee reasons. Provide the effective feerate and which txns
        // were included.
        Assume(ws.m_state.GetResult() ==
               TxValidationResult::TX_PACKAGE_RECONSIDERABLE);
        return MempoolAcceptResult::FeeFailure(
            ws.m_state, CFeeRate(ws.m_modified_fees, ws.m_vsize), single_txid);
    }

    return MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees,
                                        effective_feerate, single_txid);
}

PackageMempoolAcceptResult MemPoolAccept::AcceptMultipleTransactions(
    const std::vector<CTransactionRef> &txns, ATMPArgs &args) {
    AssertLockHeld(cs_main);

    // These context-free package limits can be done before taking the mempool
    // lock.
    PackageValidationState package_state;
    if (!CheckPackage(txns, package_state)) {
        return PackageMempoolAcceptResult(package_state, {});
    }

    std::vector<Workspace> workspaces{};
    workspaces.reserve(txns.size());
    std::transform(
        txns.cbegin(), txns.cend(), std::back_inserter(workspaces),
        [this](const auto &tx) {
            return Workspace(
                tx, GetNextBlockScriptFlags(m_active_chainstate.m_chain.Tip(),
                                            m_active_chainstate.m_chainman));
        });
    std::map<TxId, MempoolAcceptResult> results;

    LOCK(m_pool.cs);

    // Do all PreChecks first and fail fast to avoid running expensive script
    // checks when unnecessary.
    std::vector<TxId> valid_txids;
    PackageReaderBudget readers;
    for (Workspace &ws : workspaces) {
        if (!PreChecks(args, ws) || !ReserveReaders(ws, readers)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            // Exit early to avoid doing pointless work. Update the failed tx
            // result; the rest are unfinished.
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }
        // The same fee cap a transaction submitted alone gets.
        if (ExceedsMaxAdmissionFee(args.m_limits, ws.m_base_fees,
                                   ws.m_indexed_fee)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                               "max-fee-exceeded");
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }
        // Make the coins created by this transaction available for subsequent
        // transactions in the package to spend.
        m_viewmempool.PackageAddTransaction(ws.m_ptx);
        valid_txids.push_back(ws.m_ptx->GetId());
    }

    // Transactions must meet two minimum feerates: the mempool minimum fee and
    // min relay fee. For transactions consisting of exactly one child and its
    // parents, it suffices to use the package feerate
    // (total modified fees / total size or vsize) to check this requirement.
    // Note that this is an aggregate feerate; this function has not checked
    // that there are transactions too low feerate to pay for themselves, or
    // that the child transactions are higher feerate than their parents. Using
    // aggregate feerate may allow "parents pay for child" behavior and permit
    // a child that is below mempool minimum feerate. To avoid these behaviors,
    // callers of AcceptMultipleTransactions need to restrict txns topology
    // (e.g. to ancestor sets) and check the feerates of individuals and
    // subsets.
    const auto m_total_size = std::accumulate(
        workspaces.cbegin(), workspaces.cend(), int64_t{0},
        [](int64_t sum, auto &ws) { return sum + ws.m_ptx->GetTotalSize(); });
    const auto m_total_vsize =
        std::accumulate(workspaces.cbegin(), workspaces.cend(), int64_t{0},
                        [](int64_t sum, auto &ws) { return sum + ws.m_vsize; });
    const auto m_total_modified_fees = std::accumulate(
        workspaces.cbegin(), workspaces.cend(), Amount::zero(),
        [](Amount sum, auto &ws) { return sum + ws.m_modified_fees; });
    const CFeeRate package_feerate(m_total_modified_fees, m_total_vsize);
    std::vector<TxId> all_package_txids;
    all_package_txids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(),
                   std::back_inserter(all_package_txids),
                   [](const auto &ws) { return ws.m_ptx->GetId(); });
    TxValidationState placeholder_state;
    if (args.m_package_feerates &&
        !CheckFeeRate(m_total_size, m_total_vsize, m_total_modified_fees,
                      placeholder_state)) {
        package_state.Invalid(PackageValidationResult::PCKG_TX,
                              "transaction failed");
        return PackageMempoolAcceptResult(
            package_state, {{workspaces.back().m_ptx->GetId(),
                             MempoolAcceptResult::FeeFailure(
                                 placeholder_state,
                                 CFeeRate(m_total_modified_fees, m_total_vsize),
                                 all_package_txids)}});
    }

    for (Workspace &ws : workspaces) {
        ws.m_package_feerate = package_feerate;
        const TxId &ws_txid = ws.m_ptx->GetId();
        if (args.m_test_accept &&
            std::find(valid_txids.begin(), valid_txids.end(), ws_txid) !=
                valid_txids.end()) {
            const auto effective_feerate =
                args.m_package_feerates
                    ? ws.m_package_feerate
                    : CFeeRate{ws.m_modified_fees,
                               static_cast<int32_t>(ws.m_vsize)};
            const auto effective_feerate_txids =
                args.m_package_feerates ? all_package_txids
                                        : std::vector<TxId>{ws.m_ptx->GetId()};
            // When test_accept=true, transactions that pass PreChecks
            // are valid because there are no further mempool checks (passing
            // PreChecks implies passing ConsensusScriptChecks).
            results.emplace(ws_txid,
                            MempoolAcceptResult::Success(
                                ws.m_vsize, ws.m_base_fees, effective_feerate,
                                effective_feerate_txids));
        }
    }

    if (args.m_test_accept) {
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    if (!SubmitPackage(args, workspaces, package_state, results)) {
        // PackageValidationState filled in by SubmitPackage().
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    return PackageMempoolAcceptResult(package_state, std::move(results));
}


PackageMempoolAcceptResult MemPoolAccept::AcceptRawTxBatch(
    const std::vector<CTransactionRef> &txns, ATMPArgs &args,
    const CFeeRate &max_raw_tx_fee_rate,
    const std::vector<PrecomputedBatchTxData> *precomputed_batch,
    uint32_t max_indexed_fee_multiple) {
    AssertLockHeld(cs_main);

    PackageValidationState package_state;
    const size_t batch_count = txns.size();
    if (batch_count > MAX_RAWTX_BATCH_COUNT) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY,
                              "package-too-many-transactions");
        return PackageMempoolAcceptResult(package_state, {});
    }

    std::vector<BatchTxIdIndexSlot> txid_table;
    size_t txid_mask = 0;

    if (batch_count > 1) {
        const int64_t total_size = std::accumulate(
            txns.cbegin(), txns.cend(), int64_t{0},
            [](int64_t sum, const auto &tx) {
                return sum + GetVirtualTransactionSize(*tx);
            });
        if (total_size > int64_t(MAX_RAWTX_BATCH_SIZE_KB) * 1000) {
            package_state.Invalid(PackageValidationResult::PCKG_POLICY,
                                  "package-too-large");
            return PackageMempoolAcceptResult(package_state, {});
        }

        size_t txid_cap = 16;
        while (txid_cap < batch_count * 2) {
            txid_cap <<= 1;
        }
        txid_mask = txid_cap - 1;
        txid_table.resize(txid_cap);
        size_t total_inputs = 0;
        for (size_t i = 0; i < batch_count; ++i) {
            const TxId &id = txns[i]->GetId();
            total_inputs += txns[i]->vin.size();
            size_t slot = id.GetUint64(0) & txid_mask;
            while (txid_table[slot].occupied) {
                if (txid_table[slot].txid == id) {
                    package_state.Invalid(PackageValidationResult::PCKG_POLICY,
                                          "package-contains-duplicates");
                    return PackageMempoolAcceptResult(package_state, {});
                }
                slot = (slot + 1) & txid_mask;
            }
            txid_table[slot].txid = id;
            txid_table[slot].index = i;
            txid_table[slot].occupied = true;
        }

        size_t in_cap = 16;
        while (in_cap < (total_inputs + 1) * 2) {
            in_cap <<= 1;
        }
        const size_t in_mask = in_cap - 1;
        struct OutpointSlot {
            COutPoint outpoint;
            bool occupied{false};
        };
        std::vector<OutpointSlot> inputs_seen(in_cap);
        for (size_t i = 0; i < batch_count; ++i) {
            const auto &tx = txns[i];
            for (const auto &input : tx->vin) {
                if (input.nFlags == 3) {
                    continue;
                }
                const TxId &prev_txid = input.prevout.GetTxId();
                size_t tslot = prev_txid.GetUint64(0) & txid_mask;
                while (txid_table[tslot].occupied) {
                    if (txid_table[tslot].txid == prev_txid) {
                        if (txid_table[tslot].index >= i) {
                            package_state.Invalid(
                                PackageValidationResult::PCKG_POLICY,
                                "package-not-sorted");
                            return PackageMempoolAcceptResult(package_state,
                                                              {});
                        }
                        break;
                    }
                    tslot = (tslot + 1) & txid_mask;
                }

                const uint64_t ohash =
                    prev_txid.GetUint64(0) ^
                    (static_cast<uint64_t>(input.prevout.GetN()) *
                     0x9e3779b97f4a7c15ULL);
                size_t islot = static_cast<size_t>(ohash) & in_mask;
                while (inputs_seen[islot].occupied) {
                    if (inputs_seen[islot].outpoint == input.prevout) {
                        package_state.Invalid(
                            PackageValidationResult::PCKG_POLICY,
                            "conflict-in-package");
                        return PackageMempoolAcceptResult(package_state, {});
                    }
                    islot = (islot + 1) & in_mask;
                }
                inputs_seen[islot].outpoint = input.prevout;
                inputs_seen[islot].occupied = true;
            }
        }
    }

    const uint32_t script_flags = GetNextBlockScriptFlags(
        m_active_chainstate.m_chain.Tip(), m_active_chainstate.m_chainman);
    std::vector<Workspace> workspaces;
    workspaces.reserve(txns.size());
    for (size_t i = 0; i < txns.size(); ++i) {
        Workspace &ws = workspaces.emplace_back(txns[i], script_flags);
        if (precomputed_batch != nullptr && i < precomputed_batch->size()) {
            const PrecomputedBatchTxData &pre = (*precomputed_batch)[i];
            if (pre.regular_tx_checked) {
                ws.m_regular_tx_checked = true;
                ws.m_regular_tx_valid = pre.regular_tx_valid;
                ws.m_regular_tx_state = pre.regular_tx_state;
            }
        }
    }

    std::map<TxId, MempoolAcceptResult> results;
    LOCK(m_pool.cs);
    CTxMemPool::ScopedSnapshotDefer snap_defer(m_pool);

    auto cleanup_views = []() {};

    // Prefetch only uncached disk UTXO pages in sorted key order before Pass 1.
    if (txns.size() >= 8) {
        CCoinsViewCache &coins_tip = m_active_chainstate.CoinsTip();
        std::vector<COutPoint> batch_outpoints;
        batch_outpoints.reserve(txns.size() * 2);
        for (const auto &tx : txns) {
            for (const auto &in : tx->vin) {
                if (in.nFlags != 3 && !coins_tip.HaveCoinInCache(in.prevout)) {
                    batch_outpoints.push_back(in.prevout);
                }
            }
        }
        if (!batch_outpoints.empty()) {
            coins_tip.PrefetchOutpointsAsync(batch_outpoints);
        }
    }

    const bool mempool_nonempty = !m_pool.mapTx.empty();

    // Pass 1: Single-wave UTXO dependency resolution & fast policy/input checks.
    PackageReaderBudget readers;
    for (size_t ws_idx = 0; ws_idx < workspaces.size(); ++ws_idx) {
        Workspace &ws = workspaces[ws_idx];
        if (!PreChecksBatch(args, ws, ws_idx, txns, txid_table, txid_mask,
                            mempool_nonempty) ||
            !ReserveReaders(ws, readers)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }
    }

    // Pass 2: Static UTXO Dependency-Graph Multi-Core Parallel Script & Batch
    // Signature Validation using the pre-resolved coins captured in Pass 1.
    ValidationCache &val_cache = GetValidationCache();
    std::vector<size_t> uncached_ws_indices;
    uncached_ws_indices.reserve(workspaces.size());
    for (size_t idx = 0; idx < workspaces.size(); ++idx) {
        Workspace &ws = workspaces[idx];
        const CTransaction &tx = *ws.m_ptx;
        const uint32_t scriptVerifyFlags =
            ws.m_next_block_script_verify_flags | STANDARD_SCRIPT_VERIFY_FLAGS;
        // Signatures verified before the lock count only if nothing they relied
        // on has changed: same tip, flags and chain, and identical coins.
        if (precomputed_batch != nullptr && idx < precomputed_batch->size()) {
            const auto &native = (*precomputed_batch)[idx].native;
            if (native &&
                native->MatchesContext(tx, m_active_chainstate, m_pool,
                                       ws.m_next_block_script_verify_flags)) {
                if (const auto sigchecks =
                        native->MatchResolved(tx, ws.m_resolved_inputs)) {
                    TxSigCheckLimiter limiter;
                    if (limiter.consume_and_check(*sigchecks)) {
                        ws.m_sig_checks_standard = *sigchecks;
                        native->MarkReused();
                        continue;
                    }
                }
            }
        }
        ScriptCacheKey hashCacheEntry(
            tx, scriptVerifyFlags, val_cache.ScriptExecutionCacheHasher());
        ScriptCacheElement elem(hashCacheEntry, 0);
        if (val_cache.m_script_execution_cache.get(elem, /*erase=*/true)) {
            TxSigCheckLimiter txLimiter;
            if (!txLimiter.consume_and_check(elem.nSigChecks)) {
                ws.m_state.Invalid(TxValidationResult::TX_CONSENSUS,
                                   "too-many-sigchecks");
                package_state.Invalid(PackageValidationResult::PCKG_TX,
                                      "transaction failed");
                results.emplace(ws.m_ptx->GetId(),
                                MempoolAcceptResult::Failure(ws.m_state));
                cleanup_views();
                return PackageMempoolAcceptResult(package_state,
                                                  std::move(results));
            }
            ws.m_sig_checks_standard = elem.nSigChecks;

        } else {
            uncached_ws_indices.push_back(idx);
        }
    }

    if (!uncached_ws_indices.empty()) {
        const size_t n_uncached = uncached_ws_indices.size();
        const unsigned int hw_threads =
            std::max(1u, std::thread::hardware_concurrency());
        const size_t num_workers =
            (n_uncached >= 2)
                ? std::min<size_t>(n_uncached, static_cast<size_t>(hw_threads))
                : 1;
        std::vector<std::optional<ParallelTxScriptError>> ws_errors(n_uncached);
        std::vector<lotus::v2::BatchSigCollector> worker_collectors(
            num_workers);
        std::atomic<size_t> next_k{0};
        std::atomic<size_t> min_failed_k{n_uncached};

        auto worker_fn = [&](size_t tid) {
            lotus::v2::BatchSigCollector &local_sigs = worker_collectors[tid];
            while (true) {
                const size_t k = next_k.fetch_add(1, std::memory_order_relaxed);
                if (k >= n_uncached ||
                    k > min_failed_k.load(std::memory_order_relaxed)) {
                    break;
                }
                Workspace &ws = workspaces[uncached_ws_indices[k]];
                const CTransaction &tx = *ws.m_ptx;
                const uint32_t scriptVerifyFlags =
                    ws.m_next_block_script_verify_flags |
                    STANDARD_SCRIPT_VERIFY_FLAGS;

                TxSigCheckLimiter txLimiter;
                auto err = VerifyTxScriptsFromResolvedCoins(
                    tx, ws.ScriptCoins(), scriptVerifyFlags,
                    /*sigCacheStore=*/true, tx.GetPrecomputedData(),
                    val_cache.m_signature_cache, ws.m_sig_checks_standard,
                    txLimiter, nullptr, &local_sigs,
                    &ws.m_v2_produced_records);
                if (err.has_value()) {
                    ws_errors[k] = std::move(err);
                    size_t prev = min_failed_k.load(std::memory_order_relaxed);
                    while (k < prev &&
                           !min_failed_k.compare_exchange_weak(
                               prev, k, std::memory_order_relaxed)) {
                    }
                }
            }
        };

        util::GetParallelRangeExecutor().Run(
            num_workers, 1, [&](size_t begin, size_t end) {
                for (size_t tid = begin; tid < end; ++tid) worker_fn(tid);
            });

        for (size_t k = 0; k < n_uncached; ++k) {
            if (ws_errors[k].has_value()) {
                Workspace &ws = workspaces[uncached_ws_indices[k]];
                ws.m_state.Invalid(ws_errors[k]->result,
                                   ws_errors[k]->reject_reason,
                                   ws_errors[k]->debug_message);
                package_state.Invalid(PackageValidationResult::PCKG_TX,
                                      "transaction failed");
                results.emplace(ws.m_ptx->GetId(),
                                MempoolAcceptResult::Failure(ws.m_state));
                cleanup_views();
                return PackageMempoolAcceptResult(package_state,
                                                  std::move(results));
            }
        }

        lotus::v2::BatchSigCollector combined_sigs;
        for (auto &wc : worker_collectors) {
            combined_sigs.Merge(std::move(wc));
        }
        if (!combined_sigs.Empty()) {
            if (!combined_sigs.VerifyAll()) {
                for (size_t k = 0; k < n_uncached; ++k) {
                    Workspace &ws = workspaces[uncached_ws_indices[k]];
                    const CTransaction &tx = *ws.m_ptx;
                    const uint32_t scriptVerifyFlags =
                        ws.m_next_block_script_verify_flags |
                        STANDARD_SCRIPT_VERIFY_FLAGS;
                    TxSigCheckLimiter txLimiter;
                    int dummy_sigchecks = 0;
                    auto err = VerifyTxScriptsFromResolvedCoins(
                        tx, ws.ScriptCoins(), scriptVerifyFlags,
                        /*sigCacheStore=*/false, tx.GetPrecomputedData(),
                        val_cache.m_signature_cache, dummy_sigchecks, txLimiter,
                        nullptr, nullptr);
                    if (err.has_value()) {
                        ws.m_state.Invalid(err->result, err->reject_reason,
                                           err->debug_message);
                        package_state.Invalid(PackageValidationResult::PCKG_TX,
                                              "transaction failed");
                        results.emplace(
                            ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
                        cleanup_views();
                        return PackageMempoolAcceptResult(package_state,
                                                          std::move(results));
                    }
                }
            } else {
                val_cache.m_signature_cache.SetBatch(combined_sigs);
            }
        }
    }

    for (Workspace &ws : workspaces) {
        if (!FinalizeDeferredPreChecks(args, ws)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            cleanup_views();
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }

        const MempoolAdmissionLimits fee_limits{
            max_raw_tx_fee_rate.GetFee(ws.m_vsize), max_indexed_fee_multiple};
        if (ExceedsMaxAdmissionFee(fee_limits, ws.m_base_fees,
                                   ws.m_indexed_fee)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "max-fee-exceeded");
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                               "max-fee-exceeded");
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            cleanup_views();
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }

        // Pure V7 inputs execute the same fixed VM profile under policy and
        // consensus flags. Legacy/mixed compatibility inputs must earn the
        // exact consensus-flags cache entry independently.
        const auto &tx = *ws.m_ptx;
        const bool native_only = tx.nVersion == 7 &&
            std::all_of(tx.vin.begin(), tx.vin.end(), [](const auto &in) {
                return in.nFlags == 1 || in.nFlags == 3;
            });
        if (!native_only) {
            TxSigCheckLimiter limiter;
            int consensus_sigchecks = 0;
            const auto error = VerifyTxScriptsFromResolvedCoins(tx, ws.ScriptCoins(),
                ws.m_next_block_script_verify_flags, true, tx.GetPrecomputedData(),
                val_cache.m_signature_cache, consensus_sigchecks, limiter, nullptr, nullptr);
            if (error || consensus_sigchecks != ws.m_sig_checks_standard) {
                ws.m_state.Invalid(TxValidationResult::TX_CONSENSUS,
                    error ? error->reject_reason : "inconsistent-consensus-sigchecks");
                package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
                results.emplace(tx.GetId(), MempoolAcceptResult::Failure(ws.m_state));
                cleanup_views();
                return PackageMempoolAcceptResult(package_state, std::move(results));
            }
        }
        if (!args.m_test_accept && !ws.m_v2_produced_records) {
            ScriptCacheKey consensusKey(
                *ws.m_ptx, ws.m_next_block_script_verify_flags,
                val_cache.ScriptExecutionCacheHasher());
            val_cache.m_script_execution_cache.insert(
                ScriptCacheElement{consensusKey, ws.m_sig_checks_standard});
        }
    }

    // Reserve the whole batch before SubmitPackage can insert entries and
    // subsequently trim individual members to satisfy the pool limit.
    std::vector<const CTxMemPoolEntry *> staged_entries;
    staged_entries.reserve(workspaces.size());
    for (const Workspace &ws : workspaces) {
        staged_entries.push_back(ws.m_entry.get());
    }
    if (!m_pool.CanFitRawTxBatch(staged_entries)) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY,
                              "mempool full");
        cleanup_views();
        return PackageMempoolAcceptResult(package_state, {});
    }

    if (args.m_test_accept) {
        for (Workspace &ws : workspaces) {
            const TxId &ws_txid = ws.m_ptx->GetId();
            const CFeeRate effective_feerate{
                ws.m_modified_fees, static_cast<int32_t>(ws.m_vsize)};
            results.emplace(ws_txid,
                            MempoolAcceptResult::Success(
                                ws.m_vsize, ws.m_base_fees, effective_feerate,
                                std::vector<TxId>{ws_txid}));
        }
        cleanup_views();
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    SubmitPackage(args, workspaces, package_state, results,
                  /*scripts_already_verified=*/true);
    // The capacity check above is an estimate: SubmitPackage trims the pool,
    // which may evict transactions of the batch.
    for (Workspace &ws : workspaces) {
        const TxId &txid = ws.m_ptx->GetId();
        const auto it = results.find(txid);
        if (it->second.m_result_type ==
                MempoolAcceptResult::ResultType::VALID &&
            !m_pool.exists(txid)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                               "mempool full");
            results.erase(it);
            results.emplace(txid, MempoolAcceptResult::Failure(ws.m_state));
        }
    }
    cleanup_views();
    return PackageMempoolAcceptResult(package_state, std::move(results));
}

PackageMempoolAcceptResult
MemPoolAccept::AcceptSubPackage(const std::vector<CTransactionRef> &subpackage,
                                ATMPArgs &args) {
    AssertLockHeld(::cs_main);
    AssertLockHeld(m_pool.cs);

    auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs) {
        if (subpackage.size() > 1) {
            return AcceptMultipleTransactions(subpackage, args);
        }
        const auto &tx = subpackage.front();
        ATMPArgs single_args = ATMPArgs::SingleInPackageAccept(args);
        const auto single_res = AcceptSingleTransaction(tx, single_args);
        PackageValidationState package_state_wrapped;
        if (single_res.m_result_type !=
            MempoolAcceptResult::ResultType::VALID) {
            package_state_wrapped.Invalid(PackageValidationResult::PCKG_TX,
                                          "transaction failed");
        }
        return PackageMempoolAcceptResult(package_state_wrapped,
                                          {{tx->GetId(), single_res}});
    }();

    // Clean up m_view and m_viewmempool so that other subpackage evaluations
    // don't have access to coins they shouldn't. Keep some coins in order to
    // minimize re-fetching coins from the UTXO set.
    //
    // There are 3 kinds of coins in m_view:
    // (1) Temporary coins from the transactions in subpackage, constructed by
    //     m_viewmempool.
    // (2) Mempool coins from transactions in the mempool, constructed by
    //     m_viewmempool.
    // (3) Confirmed coins fetched from our current UTXO set.
    //
    // (1) Temporary coins need to be removed, regardless of whether the
    // transaction was submitted. If the transaction was submitted to the
    // mempool, m_viewmempool will be able to fetch them from there. If it
    // wasn't submitted to mempool, it is incorrect to keep them - future calls
    // may try to spend those coins that don't actually exist.
    // (2) Mempool coins also need to be removed. If the mempool contents have
    // changed as a result of submitting or replacing transactions, coins
    // previously fetched from mempool may now be spent or nonexistent. Those
    // coins need to be deleted from m_view.
    // (3) Confirmed coins don't need to be removed. The chainstate has not
    // changed (we are holding cs_main and no blocks have been processed) so the
    // confirmed tx cannot disappear like a mempool tx can. The coin may now be
    // spent after we submitted a tx to mempool, but we have already checked
    // that the package does not have 2 transactions spending the same coin.
    // Keeping them in m_view is an optimization to not re-fetch confirmed coins
    // if we later look up inputs for this transaction again.
    for (const auto &outpoint : m_viewmempool.GetNonBaseCoins()) {
        // In addition to resetting m_viewmempool, we also need to manually
        // delete these coins from m_view because it caches copies of the coins
        // it fetched from m_viewmempool previously.
        m_view.Uncache(outpoint);
    }
    // This deletes the temporary and mempool coins.
    m_viewmempool.Reset();
    return result;
}

PackageMempoolAcceptResult MemPoolAccept::AcceptPackage(const Package &package,
                                                        ATMPArgs &args) {
    AssertLockHeld(cs_main);
    // Used if returning a PackageMempoolAcceptResult directly from this
    // function.
    PackageValidationState package_state_quit_early;

    // Check that the package is well-formed. If it isn't, we won't try to
    // validate any of the transactions and thus won't return any
    // MempoolAcceptResults, just a package-wide error.

    // Context-free package checks.
    if (!CheckPackage(package, package_state_quit_early)) {
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }

    // All transactions in the package must be a parent of the last transaction.
    // This is just an opportunity for us to fail fast on a context-free check
    // without taking the mempool lock.
    if (!IsChildWithParents(package)) {
        package_state_quit_early.Invalid(PackageValidationResult::PCKG_POLICY,
                                         "package-not-child-with-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }

    // IsChildWithParents() guarantees the package is > 1 transactions.
    assert(package.size() > 1);
    // The package must be 1 child with all of its unconfirmed parents. The
    // package is expected to be sorted, so the last transaction is the child.
    const auto &child = package.back();
    std::unordered_set<TxId, SaltedTxIdHasher> unconfirmed_parent_txids;
    std::transform(
        package.cbegin(), package.cend() - 1,
        std::inserter(unconfirmed_parent_txids, unconfirmed_parent_txids.end()),
        [](const auto &tx) { return tx->GetId(); });

    // All child inputs must refer to a preceding package transaction or a
    // confirmed UTXO. The only way to verify this is to look up the child's
    // inputs in our current coins view (not including mempool), and enforce
    // that all parents not present in the package be available at chain tip.
    // Since this check can bring new coins into the coins cache, keep track of
    // these coins and uncache them if we don't end up submitting this package
    // to the mempool.
    const CCoinsViewCache &coins_tip_cache = m_active_chainstate.CoinsTip();
    for (const auto &input : child->vin) {
        if (input.nFlags == 3) {
            continue;
        }
        if (!coins_tip_cache.HaveCoinInCache(input.prevout)) {
            args.m_coins_to_uncache.push_back(input.prevout);
        }
    }
    // Using the MemPoolAccept m_view cache allows us to look up these same
    // coins faster later. This should be connecting directly to CoinsTip, not
    // to m_viewmempool, because we specifically require inputs to be confirmed
    // if they aren't in the package.
    m_view.SetBackend(m_active_chainstate.CoinsTip());
    const auto package_or_confirmed = [this, &unconfirmed_parent_txids](
                                          const COutPoint &prevout) {
        return unconfirmed_parent_txids.count(prevout.GetTxId()) > 0 ||
               m_view.HaveCoin(prevout);
    };
    if (!HaveInputs(*child, package_or_confirmed)) {
        package_state_quit_early.Invalid(
            PackageValidationResult::PCKG_POLICY,
            "package-not-child-with-unconfirmed-parents");
        return PackageMempoolAcceptResult(package_state_quit_early, {});
    }
    // Protect against bugs where we pull more inputs from disk that miss being
    // added to coins_to_uncache. The backend will be connected again when
    // needed in PreChecks.
    m_view.SetBackend(m_dummy);

    LOCK(m_pool.cs);
    // Stores results from which we will create the returned
    // PackageMempoolAcceptResult. A result may be changed if a mempool
    // transaction is evicted later due to LimitMempoolSize().
    std::map<TxId, MempoolAcceptResult> results_final;
    // Results from individual validation which will be returned if no other
    // result is available for this transaction. "Nonfinal" because if a
    // transaction fails by itself but succeeds later (i.e. when evaluated with
    // a fee-bumping child), the result in this map may be discarded.
    std::map<TxId, MempoolAcceptResult> individual_results_nonfinal;
    bool quit_early{false};
    std::vector<CTransactionRef> txns_package_eval;
    for (const auto &tx : package) {
        const auto &txid = tx->GetId();
        // An already confirmed tx is treated as one not in mempool, because all
        // we know is that the inputs aren't available.
        if (m_pool.exists(txid)) {
            // Exact transaction already exists in the mempool.
            // Node operators are free to set their mempool policies however
            // they please, nodes may receive transactions in different orders,
            // and malicious counterparties may try to take advantage of policy
            // differences to pin or delay propagation of transactions. As such,
            // it's possible for some package transaction(s) to already be in
            // the mempool, and we don't want to reject the entire package in
            // that case (as that could be a censorship vector). De-duplicate
            // the transactions that are already in the mempool, and only call
            // AcceptMultipleTransactions() with the new transactions. This
            // ensures we don't double-count transaction counts and sizes when
            // checking ancestor/descendant limits, or double-count transaction
            // fees for fee-related policy.
            auto iter = m_pool.GetIter(txid);
            assert(iter != std::nullopt);
            results_final.emplace(txid, MempoolAcceptResult::MempoolTx(
                                            (*iter.value())->GetTxSize(),
                                            (*iter.value())->GetFee()));
        } else {
            // Transaction does not already exist in the mempool.
            // Try submitting the transaction on its own.
            const auto single_package_res = AcceptSubPackage({tx}, args);
            const auto &single_res = single_package_res.m_tx_results.at(txid);
            if (single_res.m_result_type ==
                MempoolAcceptResult::ResultType::VALID) {
                // The transaction succeeded on its own and is now in the
                // mempool. Don't include it in package validation, because its
                // fees should only be "used" once.
                assert(m_pool.exists(txid));
                results_final.emplace(txid, single_res);
            } else if (single_res.m_state.GetResult() !=
                           TxValidationResult::TX_PACKAGE_RECONSIDERABLE &&
                       single_res.m_state.GetResult() !=
                           TxValidationResult::TX_MISSING_INPUTS) {
                // Package validation policy only differs from individual policy
                // in its evaluation of feerate. For example, if a transaction
                // fails here due to violation of a consensus rule, the result
                // will not change when it is submitted as part of a package. To
                // minimize the amount of repeated work, unless the transaction
                // fails due to feerate or missing inputs (its parent is a
                // previous transaction in the package that failed due to
                // feerate), don't run package validation. Note that this
                // decision might not make sense if different types of packages
                // are allowed in the future.  Continue individually validating
                // the rest of the transactions, because some of them may still
                // be valid.
                quit_early = true;
                package_state_quit_early.Invalid(
                    PackageValidationResult::PCKG_TX, "transaction failed");
                individual_results_nonfinal.emplace(txid, single_res);
            } else {
                individual_results_nonfinal.emplace(txid, single_res);
                txns_package_eval.push_back(tx);
            }
        }
    }

    auto multi_submission_result =
        quit_early || txns_package_eval.empty()
            ? PackageMempoolAcceptResult(package_state_quit_early, {})
            : AcceptSubPackage(txns_package_eval, args);
    PackageValidationState &package_state_final =
        multi_submission_result.m_state;

    // Make sure we haven't exceeded max mempool size.
    // Package transactions that were submitted to mempool or already in mempool
    // may be evicted.
    m_pool.LimitSize(m_active_chainstate.CoinsTip());

    for (const auto &tx : package) {
        const auto &txid = tx->GetId();
        if (multi_submission_result.m_tx_results.count(txid) > 0) {
            // We shouldn't have re-submitted if the tx result was already in
            // results_final.
            Assume(results_final.count(txid) == 0);
            // If it was submitted, check to see if the tx is still in the
            // mempool. It could have been evicted due to LimitMempoolSize()
            // above.
            const auto &txresult =
                multi_submission_result.m_tx_results.at(txid);
            if (txresult.m_result_type ==
                    MempoolAcceptResult::ResultType::VALID &&
                !m_pool.exists(txid)) {
                package_state_final.Invalid(PackageValidationResult::PCKG_TX,
                                            "transaction failed");
                TxValidationState mempool_full_state;
                mempool_full_state.Invalid(
                    TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
                results_final.emplace(
                    txid, MempoolAcceptResult::Failure(mempool_full_state));
            } else {
                results_final.emplace(txid, txresult);
            }
        } else if (const auto final_it{results_final.find(txid)};
                   final_it != results_final.end()) {
            // Already-in-mempool transaction. Check to see if it's still there,
            // as it could have been evicted when LimitMempoolSize() was called.
            Assume(final_it->second.m_result_type !=
                   MempoolAcceptResult::ResultType::INVALID);
            Assume(individual_results_nonfinal.count(txid) == 0);
            if (!m_pool.exists(tx->GetId())) {
                package_state_final.Invalid(PackageValidationResult::PCKG_TX,
                                            "transaction failed");
                TxValidationState mempool_full_state;
                mempool_full_state.Invalid(
                    TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
                // Replace the previous result.
                results_final.erase(txid);
                results_final.emplace(
                    txid, MempoolAcceptResult::Failure(mempool_full_state));
            }
        } else if (const auto non_final_it{
                       individual_results_nonfinal.find(txid)};
                   non_final_it != individual_results_nonfinal.end()) {
            Assume(non_final_it->second.m_result_type ==
                   MempoolAcceptResult::ResultType::INVALID);
            // Interesting result from previous processing.
            results_final.emplace(txid, non_final_it->second);
        }
    }
    Assume(results_final.size() == package.size());
    return PackageMempoolAcceptResult(package_state_final,
                                      std::move(results_final));
}
} // namespace

namespace {
std::atomic<uint64_t> g_mempool_admission_attempts{0};

/** Count a final (not test) mempool admission result in the metrics */
void RecordMempoolAdmission(const MempoolAcceptResult &result) {
    auto *metrics{node::GetNodeMetrics()};
    if (!metrics) {
        return;
    }
    switch (result.m_result_type) {
        case MempoolAcceptResult::ResultType::VALID: {
            metrics->mempool_accepted.Inc();
            if (result.m_vsize && *result.m_vsize > 0 && result.m_base_fees) {
                const int64_t sats{*result.m_base_fees / SATOSHI};
                metrics->mempool_accepted_fee_rate.Record(
                    uint64_t(std::max<int64_t>(0, sats)) * 1000 /
                    uint64_t(*result.m_vsize));
            }
            break;
        }
        case MempoolAcceptResult::ResultType::MEMPOOL_ENTRY:
            metrics->mempool_rejected.Add(node::MempoolRejectSeries(
                int(TxValidationResult::TX_DUPLICATE)));
            break;
        case MempoolAcceptResult::ResultType::INVALID:
            metrics->mempool_rejected.Add(
                node::MempoolRejectSeries(int(result.m_state.GetResult())));
            break;
    }
}

void RecordMempoolAdmissions(const PackageMempoolAcceptResult &result) {
    if (!node::GetNodeMetrics()) {
        return;
    }
    for (const auto &[txid, tx_result] : result.m_tx_results) {
        RecordMempoolAdmission(tx_result);
    }
}
/**
 * Fee cap of the advisory pre-verification steps, which run before the
 * indexed fee of the transaction is known. Where the caller's cap is a
 * multiple of that fee, they apply none and leave it to the commit.
 */
bool ExceedsAbsoluteMaxFeeHint(const MempoolAdmissionLimits &limits,
                               Amount fee) {
    if (limits.max_indexed_fee_multiple != 0) {
        return false;
    }
    return ExceedsMaxAdmissionFee(limits, fee, std::nullopt);
}
} // namespace
uint64_t GetMempoolAdmissionAttempts() noexcept {
    return g_mempool_admission_attempts.load(std::memory_order_relaxed);
}

MempoolAcceptResult
AcceptToMemoryPool(Chainstate &active_chainstate, const CTransactionRef &tx,
                   int64_t accept_time, bool bypass_limits, bool test_accept,
                   unsigned int heightOverride,
                   const MempoolAdmissionLimits &limits,
                   const PrecomputedAdmissionChecks *precomputed,
                   uint64_t entrySequenceOverride) {
    AssertLockHeld(::cs_main);
    g_mempool_admission_attempts.fetch_add(1, std::memory_order_relaxed);
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool &pool{*active_chainstate.GetMempool()};

    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(
        active_chainstate.m_chainman.GetConfig(), accept_time, bypass_limits,
        coins_to_uncache, test_accept, heightOverride);
    args.m_limits = limits;
    args.m_entry_sequence_override = entrySequenceOverride;
    MempoolAcceptResult result = MemPoolAccept(pool, active_chainstate)
                                     .AcceptSingleTransaction(tx, args, precomputed);
    if (!test_accept) {
        RecordMempoolAdmission(result);
    }
    if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
        // Remove coins that were not present in the coins cache before calling
        // ATMPW; this is to prevent memory DoS in case we receive a large
        // number of invalid transactions that attempt to overrun the in-memory
        // coins cache
        // (`CCoinsViewCache::cacheCoins`).

        for (const COutPoint &outpoint : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(outpoint);
        }
    }

    // After we've (potentially) uncached entries, ensure our coins cache is
    // still within its size limits
    BlockValidationState stateDummy;
    active_chainstate.FlushStateToDisk(stateDummy, FlushStateMode::PERIODIC);
    return result;
}

MempoolAcceptResult ValidateOutsideMempool(Chainstate &active_chainstate,
                                           const CTransactionRef &tx,
                                           const OutsideMempoolArgs &outside) {
    AssertLockHeld(::cs_main);
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool &pool{*active_chainstate.GetMempool()};
    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(
        active_chainstate.m_chainman.GetConfig(), GetTime(),
        /*bypass_limits=*/false, coins_to_uncache, /*test_accept=*/true,
        /*heightOverride=*/0);
    MempoolAcceptResult result = MemPoolAccept(pool, active_chainstate)
                                     .ValidateOutsideMempool(tx, args, outside);
    // The body enters no pool, so nothing keeps these coins in use.
    for (const COutPoint &outpoint : coins_to_uncache) {
        active_chainstate.CoinsTip().Uncache(outpoint);
    }
    return result;
}

PackageMempoolAcceptResult
ProcessNewPackage(Chainstate &active_chainstate, CTxMemPool &pool,
                  const Package &package, bool test_accept,
                  const MempoolAdmissionLimits &limits) {
    AssertLockHeld(cs_main);
    assert(!package.empty());
    assert(std::all_of(package.cbegin(), package.cend(),
                       [](const auto &tx) { return tx != nullptr; }));

    const Config &config = active_chainstate.m_chainman.GetConfig();

    std::vector<COutPoint> coins_to_uncache;
    auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (test_accept) {
            auto args = MemPoolAccept::ATMPArgs::PackageTestAccept(
                config, GetTime(), coins_to_uncache);
            args.m_limits = limits;
            return MemPoolAccept(pool, active_chainstate)
                .AcceptMultipleTransactions(package, args);
        } else {
            auto args = MemPoolAccept::ATMPArgs::PackageChildWithParents(
                config, GetTime(), coins_to_uncache);
            return MemPoolAccept(pool, active_chainstate)
                .AcceptPackage(package, args);
        }
    }();
    if (!test_accept) {
        RecordMempoolAdmissions(result);
    }

    // Uncache coins pertaining to transactions that were not submitted to the
    // mempool.
    if (test_accept || result.m_state.IsInvalid()) {
        for (const COutPoint &hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
        }
    }
    // Ensure the coins cache is still within limits.
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

uint32_t GetMempoolScriptFlags(const Chainstate &active_chainstate) {
    AssertLockHeld(cs_main);
    return GetNextBlockScriptFlags(active_chainstate.m_chain.Tip(),
                                   active_chainstate.m_chainman);
}

void ComputeAdmissionChecks(const CTransaction &tx,
                            uint32_t next_block_script_flags,
                            ValidationCache &validation_cache,
                            PrecomputedAdmissionChecks &out) {
    out.standard = {};
    out.consensus = {};
    out.txid = tx.GetId();
    out.regular_tx_checked = true;
    out.regular_tx_valid = CheckRegularTransaction(tx, out.regular_tx_state);
    // Native deferred records and structural inputs require the existing
    // authoritative native verifier, not a legacy spent-output outcome.
    if (tx.nVersion == 7 || !out.regular_tx_valid || tx.IsCoinBase() ||
        out.spent_outputs.size() != tx.vin.size()) {
        return;
    }
    const PrecomputedTransactionData &txdata = tx.GetPrecomputedData();
    auto run = [&](ScriptCheckOutcome &outcome, uint32_t flags) {
        outcome.flags = flags;
        outcome.ran = true;
        TxSigCheckLimiter tx_limit_sigchecks;
        int sigchecks = 0;
        auto error = VerifyTxScriptsAgainst(
            tx,
            [&](size_t i) -> const CTxOut & { return out.spent_outputs[i]; },
            flags, /*sigCacheStore=*/true, txdata,
            validation_cache.m_signature_cache, sigchecks, tx_limit_sigchecks,
            /*pBlockLimitSigChecks=*/nullptr, /*sig_collector=*/nullptr);
        if (error.has_value()) {
            outcome.error_result = error->result;
            outcome.error_reason = std::move(error->reject_reason);
            outcome.error_debug = std::move(error->debug_message);
            outcome.sigchecks = 0;
        } else {
            outcome.sigchecks = sigchecks;
        }
    };
    // Same order as admission: policy flags first, consensus flags only for
    // a transaction that passes them.
    run(out.standard, next_block_script_flags | STANDARD_SCRIPT_VERIFY_FLAGS);
    if (!out.standard.error_result.has_value()) {
        run(out.consensus, next_block_script_flags);
    }
}

void PrecomputeSingleTxData(const CTransaction &tx,
                            PrecomputedBatchTxData &out) {
    out.regular_tx_checked = true;
    out.regular_tx_valid = CheckRegularTransaction(tx, out.regular_tx_state);
    if (out.regular_tx_valid) {
        (void)tx.GetPrecomputedData();
    }
}

PackageMempoolAcceptResult
ProcessRawTxBatch(
    Chainstate &active_chainstate, CTxMemPool &pool,
    const Package &package, bool test_accept,
    const CFeeRate &max_raw_tx_fee_rate,
    const std::vector<PrecomputedBatchTxData> *precomputed_batch,
    uint32_t max_indexed_fee_multiple) {
    AssertLockHeld(cs_main);
    assert(!package.empty());
    assert(std::all_of(package.cbegin(), package.cend(),
                       [](const auto &tx) { return tx != nullptr; }));

    const Config &config = active_chainstate.m_chainman.GetConfig();
    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::RawTxBatch(
        config, GetTime(), coins_to_uncache, test_accept);
    PackageMempoolAcceptResult result =
        MemPoolAccept(pool, active_chainstate)
            .AcceptRawTxBatch(package, args, max_raw_tx_fee_rate,
                              precomputed_batch, max_indexed_fee_multiple);
    if (!test_accept) {
        RecordMempoolAdmissions(result);
    }

    if (test_accept || result.m_state.IsInvalid()) {
        for (const COutPoint &hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
        }
    }
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

std::vector<bool>
MemPoolAccept::PrepareStaged(const std::vector<CTransactionRef> &txs,
                             std::vector<PrecomputedAdmissionChecks> &checks,
                             std::vector<std::vector<COutPoint>> &fetched,
                             uint32_t script_flags,
                             const MempoolAdmissionLimits &limits) {
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs);
    const size_t n = txs.size();
    std::vector<bool> verify(n, false);
    // Reuse the ordinary deferred PreChecks: reject cheap invalid
    // work before it consumes script workers. Phase C still repeats
    // every check and produces the authoritative verdict.
    size_t table_size = 1;
    while (table_size < n * 2) {
        table_size *= 2;
    }
    std::vector<BatchTxIdIndexSlot> table(table_size);
    for (size_t i = 0; i < n; ++i) {
        const auto &id = txs[i]->GetId();
        size_t slot = id.GetUint64(0) & (table_size - 1);
        while (table[slot].occupied && table[slot].txid != id) {
            slot = (slot + 1) & (table_size - 1);
        }
        if (!table[slot].occupied) {
            table[slot] = {id, i, true};
        }
    }
    std::unordered_set<COutPoint, SaltedOutpointHasher> claimed;
    for (size_t i = 0; i < n; ++i) {
        const auto &tx = txs[i];
        // Native deferred/structural inputs use authoritative Phase C only.
        if (tx->nVersion == 7) {
            continue;
        }
        if (std::any_of(tx->vin.begin(), tx->vin.end(), [&](const auto &input) {
                return !claimed.insert(input.prevout).second;
            })) {
            continue;
        }
        auto args =
            ATMPArgs::SingleAccept(m_active_chainstate.m_chainman.GetConfig(),
                                   GetTime(), false, fetched[i], false, 0);
        Workspace ws(tx, script_flags);
        if (!PreChecksBatch(args, ws, i, txs, table, table_size - 1,
                            /*mempool_nonempty=*/m_pool.size() != 0)) {
            continue;
        }
        // Serialized-size relay minimum is independent of script
        // sigchecks. The exact virtual-size minimum, fee limits and
        // package policy are evaluated again at commit time.
        try {
            const Amount indexed_fee =
                V2IndexedRelayFee(*tx, m_active_chainstate.m_chain.Tip());
            if (ws.m_base_fees < indexed_fee ||
                ExceedsMaxAdmissionFee(limits, ws.m_base_fees, indexed_fee)) {
                continue;
            }
        } catch (const V2StateCacheError &) {
            // The thread that admits stops the node.
            throw;
        } catch (const std::runtime_error &) {
            continue;
        }
        auto &spent = checks[i].spent_outputs;
        spent.reserve(ws.m_resolved_inputs.size());
        for (const auto &coin : ws.m_resolved_inputs) {
            spent.push_back(coin.GetTxOut());
        }
        verify[i] = true;
    }
    return verify;
}

std::optional<std::vector<Coin>> MemPoolAccept::PrepareNativeCrypto(
    const CTransactionRef &tx, std::vector<COutPoint> &fetched,
    uint32_t script_flags, const MempoolAdmissionLimits &limits) {
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs);
    assert(tx->nVersion == 7);
    auto args = ATMPArgs::SingleAccept(
        m_active_chainstate.m_chainman.GetConfig(), GetTime(), false,
        fetched, false, 0);
    Workspace ws(tx, script_flags);
    if (!PreChecks(args, ws, /*defer_script_checks=*/true) ||
        ExceedsAbsoluteMaxFeeHint(limits, ws.m_base_fees)) {
        return std::nullopt;
    }
    return std::move(ws.m_resolved_inputs);
}

namespace {
/**
 * Run the ordinary native script engine on owned, copied coins. Only its
 * independently synchronized signature cache is shared with admission. Never
 * cache a script verdict or pass a staged success/failure to the commit owner.
 * It re-resolves coins and derives every signing message again under cs_main;
 * changed coins/rules/context therefore hit only their own signature keys.
 */
void WarmNativeAdmissionSignatures(const CTransaction &tx,
                                  const std::vector<Coin> &coins,
                                  uint32_t flags,
                                  const lotus::v2::ChainId &chain_id,
                                  SignatureCache &signature_cache) {
    AssertLockNotHeld(cs_main);
    auto resolved = std::make_shared<CScriptCheck::V2ResolvedCoins>(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].nFlags != 3) {
            (*resolved)[i] = coins[i].GetTxOut().ToV2Output();
        }
    }
    auto deferred = std::make_shared<V2DeferredTxChecks>(tx);
    TxSigCheckLimiter limiter;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxOut empty;
        const auto &out = tx.vin[i].nFlags == 0 ? coins[i].GetTxOut() : empty;
        CScriptCheck check(out, tx, signature_cache, i, flags,
                           /*cacheIn=*/true, tx.GetPrecomputedData(), &limiter,
                           /*blockLimit=*/nullptr, resolved);
        check.SetV2Deferred(deferred);
        check.SetV2ChainId(chain_id);
        if (check().has_value()) return;
    }
}
/** Advisory tri-state: false requests the existing locked preparation;
 * true with no coins skips warming; true with coins warms primitives only.
 * Even a stale snapshot may supply facts: the commit independently resolves
 * current coins and derives the signature key again. No verdict escapes.
 */
bool PrepareNativeCryptoFromSnapshot(
    ChainstateManager &chainman, const CTransaction &tx,
    const CTxMemPool *expected_pool, const MempoolAdmissionLimits &limits,
    std::optional<std::vector<Coin>> &coins, uint32_t &flags,
    Amount &fee_out,
    const std::shared_ptr<const node::ChainAndMempoolSnapshot> &snapshot)
    LOCKS_EXCLUDED(cs_main) {
    if (!expected_pool || tx.nV2Lock != 0 ||
        std::any_of(tx.vin.begin(), tx.vin.end(), [](const CTxIn &in) {
            return in.nFlags != 1 || in.nSequence != CTxIn::SEQUENCE_FINAL;
        })) return false;
    if (!snapshot || snapshot->chainman_ptr != &chainman ||
        snapshot->mempool_ptr != expected_pool || !snapshot->chain_valid ||
        !snapshot->mempool_valid || !snapshot->has_utxo_snapshot ||
        !snapshot->entry_tree || !snapshot->consensus_params ||
        !snapshot->next_script_flags || snapshot->mempool_has_fee_deltas ||
        snapshot->height < 0 || snapshot->height == std::numeric_limits<int>::max()) {
        return false;
    }
    TxValidationState state;
    if (!CheckRegularTransaction(tx, state) ||
        !ContextualCheckTransaction(*snapshot->consensus_params, tx, state,
                                   snapshot->height + 1, snapshot->mediantime) ||
        snapshot->entry_tree->get(Uint256RadixKey(tx.GetId()))) return true;
    std::vector<Coin> resolved;
    resolved.reserve(tx.vin.size());
    for (const auto &in : tx.vin) {
        // This hint can suppress work, never authorize admission. A stale
        // negative only wastes verification; positives can include collisions.
        if (expected_pool->IsSpentFast(in.prevout)) return true;
        const auto parent = snapshot->entry_tree->get(
            Uint256RadixKey(in.prevout.GetTxId()));
        if (parent) {
            if (!parent->entry.tx || in.prevout.GetN() >= parent->entry.tx->vout.size())
                return false;
            const auto &out = parent->entry.tx->vout[in.prevout.GetN()];
            if (out.IsLegacy()) return false;
            resolved.emplace_back(out, MEMPOOL_HEIGHT, false);
        } else {
            lotus::v2::Outpoint outpoint{};
            std::copy_n(in.prevout.GetTxId().begin(), 32, outpoint.tx_id.begin());
            outpoint.index = in.prevout.GetN();
            decltype(lotus::v2::SmtFind(snapshot->tip_utxo_root,
                                        outpoint)) coin;
            try {
                coin = lotus::v2::SmtFind(snapshot->tip_utxo_root, outpoint);
            } catch (const lotus::v2::UtxoTreeStaleReadError &) {
                // The snapshot is older than the tree store keeps for it:
                // no hint, and admission reads the current coins.
                return false;
            }
            // Missing leaves may mean the publisher lags the authoritative
            // view. Explicit coverage also distinguishes an empty genesis root.
            if (!coin || coin->output.legacy_script ||
                coin->creation_height > uint64_t(std::numeric_limits<int>::max()))
                return false;
            resolved.emplace_back(CTxOut::FromV2Output(coin->output),
                uint32_t(coin->creation_height), coin->coinbase,
                coin->fee_per_output, coin->expiration_height);
        }
    }
    Amount fee{Amount::zero()};
    if (!Consensus::CheckTxInputsFromSpentCoins(
            tx, resolved, state, snapshot->height + 1, fee) ||
        fee < snapshot->mempool_min_fee.GetFee(tx.GetTotalSize()) ||
        ExceedsAbsoluteMaxFeeHint(limits, fee)) return true;
    flags = *snapshot->next_script_flags | STANDARD_SCRIPT_VERIFY_FLAGS;
    fee_out = fee;
    coins = std::move(resolved);
    return true;
}
} // namespace

std::shared_ptr<const NativeAdmissionPreparation>
NativeAdmissionPreparation::Prepare(
    const CTransaction &tx, const node::ChainAndMempoolSnapshot &snapshot,
    const lotus::v2::ChainId &chain, std::vector<Coin> coins,
    Amount base_fee, SignatureCache &signature_cache,
    lotus::v2::BatchSigCollector *sig_collector) {
    AssertLockNotHeld(cs_main);
    // A transaction with read inputs is admitted only by the ordinary path,
    // which checks its reads.
    if (!snapshot.next_script_flags || tx.nVersion != 7 || tx.IsCoinBase() ||
        !tx.vread.empty() || coins.size() != tx.vin.size()) return {};
    auto result = std::shared_ptr<NativeAdmissionPreparation>(
        new NativeAdmissionPreparation(tx, snapshot, chain, std::move(coins),
                                       base_fee));
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].nFlags != 1 || result->m_coins[i].IsSpent() ||
            result->m_coins[i].GetTxOut().IsLegacy()) {
            return {};
        }
    }
    if (const auto shape = GetV2FastPathShape(tx, result->m_coins)) {
        if (shape->has_state_output ||
            !lotus::v2::DeferredCheckRegistry::Consensus()
                 .PassesWithoutRecordsOrState()) {
            V2DeferredTxChecks fast_deferred(tx);
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                if (fast_deferred
                        .CompleteInput(uint32_t(i), true,
                                       lotus::v2::DeferredRecords{})
                        .has_value()) {
                    return {};
                }
            }
        }
        if (!shape->has_schnorr) {
            result->m_standard_sigchecks = 0;
            result->m_consensus_sigchecks = 0;
            return result;
        }
        lotus::v2::Hash coins_root{};
        if (shape->has_mode0) {
            std::array<lotus::v2::Hash, 16> coin_leaves{};
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                const CTxOut &prev_out = result->m_coins[i].GetTxOut();
                coin_leaves[i] = lotus::v2::CoinEntryLeaf(
                    std::span<const uint8_t>(prev_out.scriptPubKey.data(), 45));
            }
            coins_root = lotus::v2::IndexedTreeRoot(
                std::span<const lotus::v2::Hash>(coin_leaves.data(),
                                                 tx.vin.size()));
        }
        lotus::v2::BatchSigCollector staged_sigs;
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            if (!shape->is_schnorr_in[i]) {
                continue;
            }
            const lotus::v2::Hash msg = ComputeV2FastPathSighash(
                tx, result->m_coins, *shape, chain, coins_root, i);
            const auto &w = tx.vin[i].vWitnesses[0];
            const std::span<const uint8_t> pubkey(w.script.data() + 1, 32);
            const std::span<const uint8_t> sig(w.arguments[0].data(),
                                               w.arguments[0].size());
            uint256 sig_entry;
            signature_cache.ComputeBip340Entry(sig_entry, msg, sig, pubkey,
                                               false);
            if (!signature_cache.Get(sig_entry, /*erase=*/false)) {
                if (sig_collector != nullptr) {
                    lotus::v2::BatchSigCollector *target =
                        (tx.vin.size() == 1) ? sig_collector : &staged_sigs;
                    if (!target->Add(pubkey, sig, msg, sig_entry.begin(),
                                     /*store_in_cache=*/true)) {
                        return {};
                    }
                } else {
                    if (lotus::v2::VerifyBip340Signature(pubkey, sig, msg,
                                                         false) !=
                        lotus::v2::SignatureStatus::Valid) {
                        return {};
                    }
                    signature_cache.Set(sig_entry);
                }
            }
        }
        if (sig_collector != nullptr && tx.vin.size() > 1) {
            sig_collector->Merge(std::move(staged_sigs));
        }
        result->m_standard_sigchecks = 0;
        result->m_consensus_sigchecks = 0;
        return result;
    }
    auto resolved = std::make_shared<CScriptCheck::V2ResolvedCoins>(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        (*resolved)[i] = result->m_coins[i].GetTxOut().ToV2Output();
    }
    const uint32_t standard_flags = result->m_next_flags | STANDARD_SCRIPT_VERIFY_FLAGS;
    auto deferred = std::make_shared<V2DeferredTxChecks>(tx);
    TxSigCheckLimiter limiter;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxOut empty;
        CScriptCheck check(empty, tx, signature_cache,
            static_cast<unsigned int>(i), standard_flags, /*cacheIn=*/true,
            tx.GetPrecomputedData(), &limiter, nullptr, resolved,
            sig_collector);
        check.SetV2Deferred(deferred);
        check.SetV2ChainId(chain);
        if (check().has_value()) return {};
    }
    if (!deferred->Run().Accepted() || deferred->RuleFailure() ||
        deferred->Run().ProducedRecords()) return {};
    result->m_standard_sigchecks = deferred->SigChecks();
    result->m_consensus_sigchecks = result->m_standard_sigchecks;
    return result;
}

PrecomputedAdmissionChecks
PrecomputeMempoolAdmission(ChainstateManager &chainman,
                           const CTransactionRef &tx,
                           const MempoolAdmissionLimits &limits,
                           const CTxMemPool *expected_mempool) {
    AssertLockNotHeld(cs_main);
    if (tx->nVersion == 7 && tx->vread.empty()) {
        std::optional<std::vector<Coin>> coins;
        uint32_t flags{0};
        Amount fee{Amount::zero()};
        const auto chain_id = chainman.GetParams().V2ChainId();
        if (!PrepareNativeCryptoFromSnapshot(
                chainman, *tx, expected_mempool, limits, coins, flags, fee,
                node::GetGlobalSnapshotPublisher().Load())) {
            const auto waiting = SteadyClock::now();
            LOCK(cs_main);
            node::AdmissionLockTimer timer(waiting);
            auto &chainstate = chainman.ActiveChainstate();
            if (auto *pool = chainstate.GetMempool()) {
                std::vector<COutPoint> fetched;
                flags = GetMempoolScriptFlags(chainstate) |
                        STANDARD_SCRIPT_VERIFY_FLAGS;
                coins = MemPoolAccept(*pool, chainstate)
                            .PrepareNativeCrypto(tx, fetched, flags, limits);
                for (const auto &outpoint : fetched) {
                    chainstate.CoinsTip().Uncache(outpoint);
                }
            }
        }
        if (coins) {
            WarmNativeAdmissionSignatures(
                *tx, *coins, flags, chain_id,
                chainman.m_validation_cache.m_signature_cache);
        }
        // Native execution verdicts are intentionally never reused. Ordinary
        // authoritative checks still resolve all current coins and rules.
        PrecomputedAdmissionChecks checks;
        return checks;
    }
    std::vector<PrecomputedAdmissionChecks> checks(1);
    std::vector<std::vector<COutPoint>> fetched(1);
    bool verify = false;
    uint32_t flags = 0;
    {
        const auto waiting = SteadyClock::now();
        LOCK(cs_main);
        node::AdmissionLockTimer timer(waiting);
        auto &chainstate = chainman.ActiveChainstate();
        if (auto *pool = chainstate.GetMempool()) {
            flags = GetMempoolScriptFlags(chainstate);
            verify =
                MemPoolAccept(*pool, chainstate)
                    .PrepareStaged({tx}, checks, fetched, flags, limits)[0];
            // No admission owns these cache entries yet. Retain only copied
            // outputs across the unlocked phase, including for invalid work.
            for (const auto &outpoint : fetched[0]) {
                chainstate.CoinsTip().Uncache(outpoint);
            }
        }
    }
    if (verify) {
        const auto start = SteadyClock::now();
        ComputeAdmissionChecks(*tx, flags, chainman.m_validation_cache,
                               checks[0]);
        if (auto *metrics = node::GetNodeMetrics()) {
            metrics->mempool_admission_verify_seconds.RecordDuration(
                SteadyClock::now() - start);
        }
    }
    return std::move(checks[0]);
}

namespace {
/**
 * Verify the transactions' signatures as one batch. If that fails, halve the batch
 * until the failing transactions are found, so that one bad signature costs a peer
 * little more than a batch verification per halving, not a verification of each
 * signature in the batch. Failing transactions lose their preparation and get
 * their verdict from the authoritative path.
 */
void VerifyNativeSignatureBatch(
    std::span<const size_t> indices,
    const std::vector<lotus::v2::BatchSigCollector> &tx_sigs,
    std::vector<PrecomputedAdmissionChecks> &checks,
    SignatureCache &signature_cache) {
    lotus::v2::BatchSigCollector combined;
    for (const size_t i : indices) {
        // A transaction whose preparation failed may have left signatures.
        if (checks[i].native) {
            combined.Merge(tx_sigs[i]);
        }
    }
    if (combined.Empty()) {
        return;
    }
    if (combined.VerifyAll()) {
        signature_cache.SetBatch(combined);
        return;
    }
    if (indices.size() == 1) {
        checks[indices[0]].native.reset();
        return;
    }
    // Bisection needs the original collectors, but not the combined copy.
    combined = {};
    const size_t half{indices.size() / 2};
    VerifyNativeSignatureBatch(indices.first(half), tx_sigs, checks,
                               signature_cache);
    VerifyNativeSignatureBatch(indices.subspan(half), tx_sigs, checks,
                               signature_cache);
}
} // namespace

void PrepareNativeRawTxBatch(ChainstateManager &chainman,
                             const CTxMemPool &pool, const Package &txs,
                             std::vector<PrecomputedBatchTxData> &precomputed) {
    AssertLockNotHeld(cs_main);
    assert(precomputed.size() == txs.size());
    std::vector<size_t> work;
    work.reserve(txs.size());
    for (size_t i = 0; i < txs.size(); ++i) {
        if (txs[i]->nVersion == 7) work.push_back(i);
    }
    if (work.empty()) return;
    const auto snapshot = node::GetGlobalSnapshotPublisher().Load();
    ValidationCache &validation_cache = chainman.m_validation_cache;
    std::vector<PrecomputedAdmissionChecks> checks(txs.size());
    std::vector<lotus::v2::BatchSigCollector> tx_sigs(txs.size());
    std::atomic<size_t> next{0};
    const size_t threads = std::clamp<size_t>(
        std::thread::hardware_concurrency(), 1, work.size());
    util::GetParallelRangeExecutor().Run(threads, 1, [&](size_t, size_t) {
        for (size_t k = next.fetch_add(1, std::memory_order_relaxed);
             k < work.size();
             k = next.fetch_add(1, std::memory_order_relaxed)) {
            const size_t i = work[k];
            std::optional<std::vector<Coin>> coins;
            uint32_t flags{0};
            Amount fee{Amount::zero()};
            if (PrepareNativeCryptoFromSnapshot(chainman, *txs[i], &pool,
                                                MempoolAdmissionLimits{}, coins,
                                                flags, fee, snapshot) &&
                coins) {
                checks[i].native = NativeAdmissionPreparation::Prepare(
                    *txs[i], *snapshot, chainman.GetParams().V2ChainId(),
                    std::move(*coins), fee, validation_cache.m_signature_cache,
                    &tx_sigs[i]);
            }
        }
    });
    VerifyNativeSignatureBatch(work, tx_sigs, checks,
                               validation_cache.m_signature_cache);
    for (const size_t i : work) {
        precomputed[i].native = std::move(checks[i].native);
    }
}

bool NativeRawTxPreparationReused(const PrecomputedBatchTxData &precomputed) {
    AssertLockHeld(cs_main);
    return precomputed.native && precomputed.native->WasReused();
}

std::vector<std::optional<MempoolAcceptResult>> AcceptToMemoryPoolStaged(
    ChainstateManager &chainman, const std::vector<CTransactionRef> &txs,
    const StagedAdmissionOptions &options, StagedAdmissionStats *stats) {
    AssertLockNotHeld(cs_main);
    const size_t n = txs.size();
    std::vector<std::optional<MempoolAcceptResult>> results(n);
    if (n == 0) {
        return results;
    }
    StagedAdmissionStats local;
    std::vector<PrecomputedAdmissionChecks> checks(n);
    std::vector<bool> verify(n, false);
    // Coins phase A brought into the coins cache, per transaction, so they
    // can be evicted again if that transaction is not admitted (as
    // AcceptToMemoryPool does for the coins it fetches).
    std::vector<std::vector<COutPoint>> fetched(n);
    uint32_t script_flags = 0;
    const CTxMemPool *native_pool = options.expected_mempool;

    // Native successes use a distinct exact-context preparation; no native
    // failure or legacy CTxOut-only outcome authorizes Phase C.
    const bool has_legacy = std::any_of(txs.begin(), txs.end(),
        [](const auto &tx) { return tx->nVersion != 7; });
    // Native-only batches use the caller-owned pool identity and do not
    // enter cs_main until authoritative admission in Phase C.
    if (has_legacy) {
        const auto start = SteadyClock::now();
        LOCK(cs_main);
        const auto acquired = SteadyClock::now();
        local.lock_wait += acquired - start;
        Chainstate &chainstate = chainman.ActiveChainstate();
        CTxMemPool *pool = chainstate.GetMempool();
        native_pool = pool;
        if (pool != nullptr && has_legacy) {
            script_flags = GetMempoolScriptFlags(chainstate);
            verify = MemPoolAccept(*pool, chainstate)
                         .PrepareStaged(txs, checks, fetched, script_flags,
                                        options.limits);
        }
        local.resolve_locked = SteadyClock::now() - acquired;
    }

    // One generation for this call. Owned coin/context copies survive the
    // workers; release the old snapshot before authoritative admission.
    auto native_snapshot = node::GetGlobalSnapshotPublisher().Load();
    // Phase B: context-free and script checks, no locks held.
    std::vector<size_t> work;
    work.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (verify[i] || (native_pool && txs[i]->nVersion == 7)) {
            work.push_back(i);
        }
    }
    // Count reusable legacy verdicts, not native signature-only hints.
    local.precomputed = std::count(verify.begin(), verify.end(), true);
    if (!work.empty()) {
        const auto start = SteadyClock::now();
        ValidationCache &validation_cache = chainman.m_validation_cache;
        std::atomic<size_t> next{0};
        const size_t threads =
            std::clamp<size_t>(options.script_threads, 1, work.size());
        // Signatures per transaction: a failed batch can then be narrowed down
        // to the transactions responsible.
        std::vector<lotus::v2::BatchSigCollector> tx_sigs(n);
        util::GetParallelRangeExecutor().Run(
            threads, 1, [&](size_t, size_t) {
                for (size_t k = next.fetch_add(1, std::memory_order_relaxed);
                     k < work.size();
                     k = next.fetch_add(1, std::memory_order_relaxed)) {
                    const size_t i = work[k];
                    if (txs[i]->nVersion == 7) {
                        std::optional<std::vector<Coin>> coins;
                        uint32_t native_flags{0};
                        Amount fee{Amount::zero()};
                        // Snapshot-only: never take cs_main inside this pool.
                        // A locked batch caller can itself be waiting for the
                        // pool dispatcher. Missing coverage stays authoritative
                        // in Phase C instead of falling back to a lock here.
                        if (PrepareNativeCryptoFromSnapshot(
                                chainman, *txs[i], native_pool, options.limits,
                                coins, native_flags, fee, native_snapshot) &&
                            coins) {
                            checks[i].native =
                                NativeAdmissionPreparation::Prepare(
                                    *txs[i], *native_snapshot,
                                    chainman.GetParams().V2ChainId(),
                                    std::move(*coins), fee,
                                    validation_cache.m_signature_cache,
                                    &tx_sigs[i]);
                        }
                    } else {
                        ComputeAdmissionChecks(*txs[i], script_flags,
                                               validation_cache, checks[i]);
                    }
                }
            });
        VerifyNativeSignatureBatch(work, tx_sigs, checks,
                                   validation_cache.m_signature_cache);
        local.verify_unlocked = SteadyClock::now() - start;
    }

    local.native_prepared = static_cast<size_t>(
        std::count_if(checks.begin(), checks.end(),
            [](const auto &check) { return bool(check.native); }));
    native_snapshot.reset();
    if (options.test_between_phases) {
        options.test_between_phases();
    }

    // Phase C: ordinary admission, in order, reusing matching checks.
    {
        const auto start = SteadyClock::now();
        LOCK(cs_main);
        const auto acquired = SteadyClock::now();
        local.lock_wait += acquired - start;
        Chainstate &chainstate = chainman.ActiveChainstate();
        CTxMemPool *pool = chainstate.GetMempool();
        // Publish one mempool snapshot for the whole batch.
        std::optional<CTxMemPool::ScopedSnapshotDefer> defer;
        if (pool != nullptr) {
            LOCK(pool->cs);
            defer.emplace(*pool);
        }
        std::vector<ValidationSignals::MempoolAddedBatchItem> batch_signals;
        if (pool != nullptr && pool->m_opts.signals) {
            batch_signals.reserve(n);
        }
        const int64_t accept_time = GetTime();
        const Config &config = chainstate.m_chainman.GetConfig();
        std::vector<COutPoint> coins_to_uncache;
        const uint64_t native_checks_before = g_native_input_checks;
        for (size_t i = 0; i < n; ++i) {
            if (options.skip_at_commit && options.skip_at_commit(txs[i])) {
                continue;
            }
            if (pool == nullptr) {
                TxValidationState state;
                state.Invalid(TxValidationResult::TX_NO_MEMPOOL, "no-mempool");
                results[i].emplace(MempoolAcceptResult::Failure(state));
                continue;
            }
            g_mempool_admission_attempts.fetch_add(1,
                                                   std::memory_order_relaxed);
            coins_to_uncache.clear();
            auto args = MemPoolAccept::ATMPArgs::SingleAccept(
                config, accept_time, /*bypass_limits=*/false, coins_to_uncache,
                /*test_accept=*/false, /*height_override=*/0);
            args.m_limits = options.limits;
            MempoolAcceptResult result =
                MemPoolAccept(*pool, chainstate)
                    .AcceptSingleTransaction(
                        txs[i], args,
                        (verify[i] || checks[i].native) ? &checks[i] : nullptr,
                        pool->m_opts.signals ? &batch_signals : nullptr);
            RecordMempoolAdmission(result);
            if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                for (const COutPoint &outpoint : coins_to_uncache) {
                    chainstate.CoinsTip().Uncache(outpoint);
                }
            }
            results[i].emplace(std::move(result));
            if (checks[i].native && checks[i].native->WasReused()) {
                ++local.native_reused;
            }
        }
        local.native_inputs_checked = g_native_input_checks - native_checks_before;
        for (size_t i = 0; i < n; ++i) {
            if (!results[i] || results[i]->m_result_type !=
                                   MempoolAcceptResult::ResultType::VALID) {
                for (const COutPoint &outpoint : fetched[i]) {
                    chainstate.CoinsTip().Uncache(outpoint);
                }
            }
        }
        if (pool != nullptr) {
            BlockValidationState stateDummy;
            chainstate.FlushStateToDisk(stateDummy, FlushStateMode::PERIODIC);
            pool->check(chainstate.CoinsTip(), chainstate.m_chain.Height() + 1);
            if (pool->m_opts.signals && !batch_signals.empty()) {
                pool->m_opts.signals->TransactionsAddedToMempoolBatch(
                    std::move(batch_signals));
            }
            LOCK(pool->cs);
            defer.reset();
        }
        local.commit_locked = SteadyClock::now() - acquired;
    }
    if (auto *metrics = node::GetNodeMetrics()) {
        metrics->mempool_admission_lock_hold_seconds.RecordDuration(
            local.resolve_locked + local.commit_locked);
        metrics->mempool_admission_lock_wait_seconds.RecordDuration(
            local.lock_wait);
        metrics->mempool_admission_verify_seconds.RecordDuration(
            local.verify_unlocked);
    }
    if (stats != nullptr) {
        *stats = local;
    }
    return results;
}

Amount GetBlockSubsidy(const CBlockIndex *pindexPrev,
                       const Consensus::Params &consensusParams) {
    // The genesis block is fixed by the chain parameters and pays what they
    // say; no rule issues it.
    if (pindexPrev == nullptr) {
        return Amount::zero();
    }
    lotus::v2::MonetaryState parent;
    if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                     uint64_t(pindexPrev->nHeight), parent)) {
        return Amount::zero();
    }
    try {
        return int64_t(lotus::v2::SubsidyIndex(
                           lotus::v2::GetDefaultV2MonetaryProfile(), parent)
                           .subsidy) *
               SATOSHI;
    } catch (const std::invalid_argument &) {
        return Amount::zero();
    }
}

lotus::v2::MonetaryOrdinaryTx V2OrdinaryAccounting(const CTransaction &tx,
                                                   Amount txfee) {
    lotus::v2::MonetaryInteger outputs = 0, burn = 0;
    uint16_t token_outputs = 0;
    for (const CTxOut &out : tx.vout) {
        if ((out.nFlags & 0x01) != 0) {
            ++token_outputs;
            continue;
        }
        outputs += out.nValue / SATOSHI;
        if ((out.nFlags & 0x02) != 0) {
            burn += out.nValue / SATOSHI;
        }
    }
    return {outputs + txfee / SATOSHI, outputs, token_outputs, burn};
}

// The rent rate of the block at pindex: the one its parent's state fixes. The
// genesis block has no parent and creates only coinbase coins, which pay no
// rent.
static lotus::v2::RentRate RentRateOfBlock(const CBlockIndex *pindex) {
    if (pindex->pprev == nullptr) {
        return lotus::v2::LaunchRentRate(lotus::v2::UtxoLifespan());
    }
    return V2RentRateAfter(pindex->pprev->GetBlockHash(),
                           uint64_t(pindex->pprev->nHeight));
}

uint64_t V2RecentBlockCost(const CBlockIndex &index) {
    uint64_t bytes = 0;
    const CBlockIndex *block = &index;
    for (int i = 0; i < V2_RECENT_FULLNESS_BLOCKS && block != nullptr;
         ++i, block = block->pprev) {
        bytes += block->nSize;
    }
    return 2 * (bytes / V2_RECENT_FULLNESS_BLOCKS);
}

namespace {
/** What one block fixes for the transactions that would enter the next. */
struct BlockRelayRate {
    uint64_t rate;
    uint64_t floor;
    uint64_t recent_block_cost;
    uint64_t block_cost_capacity;
};
} // namespace

/**
 * The relay fee rate of one block: what a transaction entering the block
 * built on it would be asked if that block alone decided. Derived once per
 * block and remembered. Throws std::runtime_error when the node does not
 * hold the block's monetary state.
 */
static BlockRelayRate V2BlockIndexedFeeRate(const CBlockIndex &index) {
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    const lotus::v2::MonetaryNetwork network =
        lotus::v2::GetActiveMonetaryNetwork();
    static Mutex cache_mutex;
    static lotus::v2::MonetaryNetwork cache_network GUARDED_BY(cache_mutex){
        network};
    static std::map<BlockHash, BlockRelayRate> cache GUARDED_BY(cache_mutex);
    const BlockHash hash = index.GetBlockHash();
    {
        LOCK(cache_mutex);
        if (cache_network != network) {
            cache.clear();
            cache_network = network;
        }
        if (const auto found = cache.find(hash); found != cache.end()) {
            return found->second;
        }
    }
    lotus::v2::MonetaryState state;
    if (!GetV2CommittedMonetaryState(hash, uint64_t(index.nHeight), state)) {
        throw std::runtime_error("monetary state to price fees is unavailable");
    }
    // The size limit of the block built on this one, from the one rule
    // (BlockManager::NextBlockSizeLimit gives the same number).
    const uint64_t size_limit =
        lotus::v2::ComputeNextBlockSizeLimit(
            &index, Params().GetConsensus().blockSizeLimit)
            .limit;
    BlockRelayRate rate{0, 0, V2RecentBlockCost(index), 2 * size_limit};
    try {
        const lotus::v2::RelayRates rates = lotus::v2::IndexedRelayRates(
            profile, state, size_limit, rate.recent_block_cost);
        rate.rate = rates.rate_per_kcu;
        rate.floor = rates.floor_per_kcu;
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
    LOCK(cache_mutex);
    // A few windows' worth: competing branches near the tip stay priced.
    if (cache.size() >= 8 * size_t(V2_INDEXED_FEE_WINDOW)) {
        cache.clear();
    }
    cache.emplace(hash, rate);
    return rate;
}

V2IndexedFeeRate GetV2IndexedFeeRate(const CBlockIndex *tip) {
    if (tip == nullptr) {
        throw std::runtime_error("no chain tip to price fees from");
    }
    // The one rule for which rate applies: over the last
    // V2_INDEXED_FEE_WINDOW blocks ending at the tip, wallets are told the
    // highest rate and the node accepts the lowest. A fee computed from a
    // published rate therefore stays acceptable while the block it was
    // computed on is in the window, on this branch or one that forked from
    // it inside the window. The discount for coins removed runs the other
    // way, so it is selected the other way: wallets are told the tip's dust
    // limit and the node accepts the highest of the window.
    V2IndexedFeeRate rates;
    rates.height = tip->nHeight;
    const BlockRelayRate at_tip = V2BlockIndexedFeeRate(*tip);
    rates.atoms_per_kcu = at_tip.rate;
    rates.accepted_atoms_per_kcu = rates.atoms_per_kcu;
    rates.floor_atoms_per_kcu = at_tip.floor;
    rates.accepted_floor_atoms_per_kcu = at_tip.floor;
    rates.recent_block_cost = at_tip.recent_block_cost;
    rates.block_cost_capacity = at_tip.block_cost_capacity;
    rates.dust_limit_atoms =
        V2DustLimitAfter(tip->GetBlockHash(), uint64_t(tip->nHeight));
    rates.rent = V2RentRateAfter(tip->GetBlockHash(), uint64_t(tip->nHeight));
    rates.accepted_dust_limit_atoms = rates.dust_limit_atoms;
    const CBlockIndex *index = tip->pprev;
    for (int i = 1; i < V2_INDEXED_FEE_WINDOW && index != nullptr;
         ++i, index = index->pprev) {
        uint64_t rate, floor, dust;
        try {
            const BlockRelayRate at = V2BlockIndexedFeeRate(*index);
            rate = at.rate;
            floor = at.floor;
            dust = V2DustLimitAfter(index->GetBlockHash(),
                                    uint64_t(index->nHeight));
        } catch (const V2StateCacheError &) {
            // A state the node holds and cannot read: its own store failed.
            throw;
        } catch (const std::runtime_error &) {
            // No state this far back (a node that joined by fast sync): the
            // window is what the node holds.
            break;
        }
        rates.atoms_per_kcu = std::max(rates.atoms_per_kcu, rate);
        rates.accepted_atoms_per_kcu =
            std::min(rates.accepted_atoms_per_kcu, rate);
        rates.floor_atoms_per_kcu = std::max(rates.floor_atoms_per_kcu, floor);
        rates.accepted_floor_atoms_per_kcu =
            std::min(rates.accepted_floor_atoms_per_kcu, floor);
        rates.accepted_dust_limit_atoms =
            std::max(rates.accepted_dust_limit_atoms, dust);
    }
    return rates;
}

bool V2BlockScriptCostWithinBudget(const CBlock &block,
                                   uint64_t max_block_size) {
    const uint64_t budget = GetMaxBlockScriptCost(max_block_size);
    uint64_t total = 0;
    for (const CTransactionRef &tx : block.vtx) {
        // A transaction with no cost makes the block invalid where its
        // issuance is checked; it adds nothing here.
        const uint64_t cost = V2TransactionScriptCost(*tx).value_or(0);
        if (cost > budget - total) {
            return false;
        }
        total += cost;
    }
    return true;
}

/**
 * What the indexed fee reads from a transaction, and nothing else: its cost,
 * its token outputs and the coins it removes. Admission and the wallet both
 * price a transaction through this.
 */
template <typename FeeOf>
static Amount PriceTransaction(const CTransaction &tx, const CBlockIndex *tip,
                               FeeOf fee_of) {
    size_t token_outputs = 0;
    for (const CTxOut &out : tx.vout) {
        token_outputs += (out.nFlags & 0x01) != 0;
    }
    const std::optional<uint64_t> linear = V2TransactionLinearCost(tx);
    if (!linear) {
        throw std::runtime_error("the transaction cannot be priced");
    }
    return fee_of(*linear, token_outputs, CoinsRemoved(tx), tip);
}

Amount V2IndexedRelayFee(const CTransaction &tx, const CBlockIndex *tip) {
    return PriceTransaction(
        tx, tip,
        [](uint64_t cost, size_t tokens, size_t removed,
           const CBlockIndex *at) {
            return V2IndexedRelayFee(cost, tokens, removed, at);
        });
}

Amount V2IndexedFeeToPay(const CTransaction &tx, const CBlockIndex *tip) {
    return PriceTransaction(
        tx, tip,
        [](uint64_t cost, size_t tokens, size_t removed,
           const CBlockIndex *at) {
            return V2IndexedFeeToPay(cost, tokens, removed, at);
        });
}

/**
 * Fee of a transaction of this cost at this rate, with the token burn at one
 * dust limit and the discount at another, capped at MAX_MONEY.
 */
static Amount V2IndexedFeeAtRate(uint64_t linear_cost, size_t token_outputs,
                                 size_t coins_removed, uint64_t atoms_per_kcu,
                                 uint64_t floor_per_kcu,
                                 uint64_t burn_dust_limit,
                                 uint64_t discount_dust_limit) {
    try {
        const lotus::v2::MonetaryInteger fee = lotus::v2::IndexedRelayFee(
            linear_cost, atoms_per_kcu, floor_per_kcu,
            lotus::v2::TokenOutputBurn(burn_dust_limit, token_outputs),
            coins_removed, discount_dust_limit);
        if (fee > MAX_MONEY / SATOSHI) {
            return MAX_MONEY;
        }
        return fee.convert_to<int64_t>() * SATOSHI;
    } catch (const std::invalid_argument &failure) {
        throw std::runtime_error(failure.what());
    }
}

Amount V2IndexedRelayFee(uint64_t linear_cost, size_t token_outputs,
                         size_t coins_removed, const CBlockIndex *tip) {
    const V2IndexedFeeRate rate = GetV2IndexedFeeRate(tip);
    return V2IndexedFeeAtRate(linear_cost, token_outputs, coins_removed,
                              rate.accepted_atoms_per_kcu,
                              rate.accepted_floor_atoms_per_kcu,
                              rate.dust_limit_atoms,
                              rate.accepted_dust_limit_atoms);
}

Amount V2IndexedFeeToPay(uint64_t linear_cost, size_t token_outputs,
                         size_t coins_removed, const CBlockIndex *tip) {
    const V2IndexedFeeRate rate = GetV2IndexedFeeRate(tip);
    return V2IndexedFeeAtRate(linear_cost, token_outputs, coins_removed,
                              rate.atoms_per_kcu, rate.floor_atoms_per_kcu,
                              rate.dust_limit_atoms, rate.dust_limit_atoms);
}

std::optional<Amount>
MaxAdmissionFee(const MempoolAdmissionLimits &limits,
                const std::optional<Amount> &indexed_fee) {
    if (limits.max_indexed_fee_multiple != 0 && indexed_fee) {
        const int64_t required = *indexed_fee / SATOSHI;
        const int64_t ceiling = MAX_MONEY / SATOSHI;
        if (required > ceiling / int64_t(limits.max_indexed_fee_multiple)) {
            return MAX_MONEY;
        }
        return required * int64_t(limits.max_indexed_fee_multiple) * SATOSHI;
    }
    if (limits.max_fee > Amount::zero()) {
        return limits.max_fee;
    }
    return std::nullopt;
}

bool ExceedsMaxAdmissionFee(const MempoolAdmissionLimits &limits, Amount fee,
                            const std::optional<Amount> &indexed_fee) {
    const std::optional<Amount> maximum = MaxAdmissionFee(limits, indexed_fee);
    return maximum && fee > *maximum;
}

V2IssuanceResult CheckV2BlockIssuance(
    const CBlock &block, const CBlockIndex *pindexPrev,
    const lotus::v2::MonetaryState *known_parent,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &transactions,
    const std::vector<std::optional<uint64_t>> &tx_linear_costs,
    uint64_t block_size_limit) {
    V2IssuanceResult result;
    auto local_fault = [&](std::string why) {
        result.local_fault = true;
        result.debug = std::move(why);
        return result;
    };
    if (pindexPrev == nullptr || block.vtx.empty()) {
        return local_fault("block has no parent or no coinbase");
    }
    const lotus::v2::MonetaryProfile &profile =
        lotus::v2::GetDefaultV2MonetaryProfile();
    lotus::v2::MonetaryState parent;
    if (known_parent != nullptr) {
        parent = *known_parent;
    } else if (!GetV2CommittedMonetaryState(pindexPrev->GetBlockHash(),
                                            uint64_t(pindexPrev->nHeight),
                                            parent)) {
        return local_fault("parent monetary state is unavailable");
    }
    if (tx_linear_costs.size() != block.vtx.size() ||
        transactions.size() + 1 != block.vtx.size()) {
        return local_fault("block transactions were not all priced");
    }
    std::vector<uint64_t> linear;
    linear.reserve(tx_linear_costs.size());
    for (const std::optional<uint64_t> &cost : tx_linear_costs) {
        if (!cost) {
            result.invalid = true;
            result.reject_reason = "bad-txns-unpriceable";
            result.debug = "a transaction has no cost under the schedule";
            return result;
        }
        linear.push_back(*cost);
    }
    try {
        // What the fee floor is charged on: each transaction's own cost.
        std::vector<lotus::v2::MonetaryOrdinaryTx> priced = transactions;
        for (size_t i = 0; i < priced.size(); ++i) {
            priced[i].cost = linear[i + 1];
        }
        lotus::v2::MonetaryInteger claimed = 0, burned = 0;
        for (const CTxOut &out : block.vtx[0]->vout) {
            if ((out.nFlags & 0x01) != 0) {
                continue;
            }
            claimed += out.nValue / SATOSHI;
            if ((out.nFlags & 0x02) != 0) {
                burned += out.nValue / SATOSHI;
            }
        }
        const lotus::v2::MonetaryTransition transition =
            lotus::v2::AdvanceMonetary(
                profile, parent, V2WorkFromBits(block.nBits), priced,
                claimed, burned, ::GetSerializeSize(*block.vtx[0]),
                block_size_limit);
        result.subsidy = int64_t(transition.subsidy) * SATOSHI;
    } catch (const std::invalid_argument &failure) {
        const std::string why = failure.what();
        result.invalid = true;
        result.debug = why;
        if (why == "ordinary fee floor") {
            result.reject_reason = "bad-txns-fee-floor";
        } else if (why == "transaction fee below the floor") {
            result.reject_reason = "bad-txns-fee-below-floor";
        } else if (why == "coinbase size") {
            result.reject_reason = "bad-cb-size";
        } else if (why == "coinbase overclaim" ||
                   why == "insufficient entitlement" ||
                   why == "coinbase explicit burn exceeds outputs") {
            result.reject_reason = "bad-cb-amount";
        } else {
            result.reject_reason = "bad-blk-monetary";
        }
    }
    return result;
}

// Where the UTXO tree of the chain state in `db_params` is stored. A wiped
// chain state is rebuilt from genesis, and so is its tree.
static std::string PrepareTreeStoreDir(const DBParams &db_params) {
    if (db_params.memory_only) {
        return {};
    }
    const fs::path dir = db_params.path / "utxo_tree";
    if (db_params.wipe_data) {
        fs::remove_all(dir);
    }
    return fs::PathToString(dir);
}

CoinsViews::CoinsViews(DBParams db_params, CoinsViewOptions options)
    : m_tree_store_dir{PrepareTreeStoreDir(db_params)},
      m_dbview{std::move(db_params), std::move(options)},
      m_catcherview(&m_dbview) {
    if (!m_tree_store_dir.empty()) {
        OpenBlockStateStore(m_tree_store_dir);
        if (const auto older =
                GetBlockStateStoreInfo(m_tree_store_dir).replaced_schema) {
            LogPrintf("UTXO tree store: the store in %s was of an older "
                      "format (schema %d) and has been removed; the tree is "
                      "being rebuilt from the blocks on disk, each checked "
                      "against its header\n",
                      m_tree_store_dir, *older);
        }
    }
}

CoinsViews::~CoinsViews() {
    if (!m_tree_store_dir.empty()) {
        CloseBlockStateStore(m_tree_store_dir);
    }
}

void CoinsViews::InitCache() {
    AssertLockHeld(::cs_main);
    m_cacheview = std::make_unique<CCoinsViewCache>(&m_catcherview);
    if (auto *metrics{node::GetNodeMetrics()}) {
        m_cacheview->SetLookupMetric(&metrics->utxo_cache_lookups);
    }
    m_connect_block_view = std::make_unique<CCoinsViewCache>(&*m_cacheview);
}

Chainstate::Chainstate(CTxMemPool *mempool, BlockManager &blockman,
                       ChainstateManager &chainman,
                       std::optional<BlockHash> from_snapshot_blockhash)
    : m_mempool(mempool), m_blockman(blockman), m_chainman(chainman),
      m_from_snapshot_blockhash(from_snapshot_blockhash) {}

const CBlockIndex *Chainstate::SnapshotBase() {
    if (!m_from_snapshot_blockhash) {
        return m_fast_sync_pivot_base;
    }
    if (!m_cached_snapshot_base) {
        m_cached_snapshot_base = Assert(
            m_chainman.m_blockman.LookupBlockIndex(*m_from_snapshot_blockhash));
    }
    return m_cached_snapshot_base;
}

bool Chainstate::IsSnapSyncEnabled() const {
    AssertLockHeld(::cs_main);
    const bool snap =
        m_snapsync_enabled_override.value_or(gArgs.GetBoolArg("-snapsync", true));
    const bool rev = m_reversesync_enabled_override.value_or(
        gArgs.GetBoolArg("-reversesync", true));
    return snap && rev;
}

bool Chainstate::IsReverseSyncEnabled() const {
    AssertLockHeld(::cs_main);
    return IsSnapSyncEnabled();
}

static bool ContextualCheckBlock(const CBlock &block, BlockValidationState &state,
                                 const ChainstateManager &chainman,
                                 const CBlockIndex *pindexPrev);

/** The leaf a block is in the header history tree of its descendants. */
static bool AppendBlockToHistory(lotus::v2::HeaderHistoryFrontier &frontier,
                                 const CBlockIndex &block) {
    lotus::v2::Hash256 bh_v2{};
    const BlockHash bh = block.GetBlockHash();
    std::memcpy(bh_v2.data(), bh.begin(), 32);
    const auto next = lotus::v2::AppendHeaderToFrontier(
        GetActiveV2ChainId(), frontier, bh_v2, V2HistoryWorkOfBits(block.nBits),
        static_cast<uint64_t>(block.GetMedianTimePast()));
    if (!next) {
        return false;
    }
    frontier = *next;
    return true;
}

/**
 * The frontier of the history tree the block commits: every ancestor, from
 * the block index, which holds the hash, bits and time of each. Nothing when
 * the ancestors do not form a valid tree, which accepted headers always do.
 */
static std::optional<lotus::v2::HeaderHistoryFrontier>
BuildAncestorHistoryFrontier(const CBlockIndex *pindex) {
    lotus::v2::HeaderHistoryFrontier frontier{};
    if (!pindex || pindex->nHeight <= 0) {
        return frontier;
    }
    // Walk the ancestors from the oldest. GetAncestor from the top is a
    // skip-list lookup; collecting by pprev once is linear.
    std::vector<const CBlockIndex *> ancestors(pindex->nHeight);
    const CBlockIndex *anc = pindex->pprev;
    for (int h = pindex->nHeight - 1; h >= 0; --h) {
        // Every index entry links back to genesis, pruned or not.
        assert(anc != nullptr && anc->nHeight == h);
        ancestors[h] = anc;
        anc = anc->pprev;
    }
    for (const CBlockIndex *block : ancestors) {
        if (!AppendBlockToHistory(frontier, *block)) {
            return std::nullopt;
        }
    }
    return frontier;
}

bool Chainstate::CheckFastSyncPivotChoice(const CBlockIndex *pivot,
                                          size_t netgroups,
                                          std::string &error) const {
    AssertLockHeld(::cs_main);
    const CBlockIndex *best = m_chainman.m_best_header;
    if (!pivot || !best) {
        error = "Missing pivot";
        return false;
    }
    if (pivot->nStatus.isInvalid()) {
        error = "Pivot is marked invalid";
        return false;
    }
    const CBlockIndex *tip = m_chain.Tip();
    if (tip && pivot->nChainWork < tip->nChainWork) {
        error = "Pivot has less work than the chain's tip";
        return false;
    }
    lotus::v2::FastSyncPivotCandidate candidate;
    candidate.pivot_height = uint64_t(pivot->nHeight);
    candidate.best_header_height = uint64_t(best->nHeight);
    candidate.has_minimum_chain_work =
        best->nChainWork >= m_chainman.MinimumChainWork();
    // A regtest block costs no work, so the blocks above a pivot prove
    // nothing there, and its peers all share one network group.
    candidate.is_avalanche_finalized =
        m_chainman.GetParams().MineBlocksOnDemand() ||
        IsBlockAvalancheFinalized(pivot);
    candidate.buried_blocks = best->GetAncestor(pivot->nHeight) == pivot
                                  ? uint64_t(best->nHeight - pivot->nHeight)
                                  : 0;
    candidate.distinct_netgroup_confirmations = netgroups;
    return lotus::v2::CheckFastSyncPivotEligibility(candidate, error);
}

bool Chainstate::ActivateVerifiedFastSyncPivot(
    CBlockIndex *pindex_pivot,
    const std::vector<lotus::v2::Coin> &coins,
    const lotus::v2::MonetaryState &monetary_state,
    std::string &error,
    const CBlock *pivot_block, size_t netgroups) {
    AssertLockHeld(::cs_main);
    if (!IsSnapSyncEnabled()) { error = "snapsync disabled"; return false; }
    if (!pindex_pivot || !HasCoinsViews()) {
        error = "Missing pivot or coins view";
        return false;
    }
    if (!CheckFastSyncPivotChoice(pindex_pivot, netgroups, error)) {
        return false;
    }
    // The pivot block's own coinbase coins are not in its tree: they enter
    // the tree with its child. They exist all the same, and the block that
    // follows the pivot needs them, so the pivot block itself is required.
    // Its header's TxRoot authenticates its coinbase.
    CBlock stored_pivot;
    if (!pivot_block) {
        if (!pindex_pivot->nStatus.hasData() ||
            !m_blockman.ReadBlock(stored_pivot, *pindex_pivot)) {
            error = "Pivot block not available";
            return false;
        }
        pivot_block = &stored_pivot;
    }
    bool mutated = false;
    if (pivot_block->GetHash() != pindex_pivot->GetBlockHash() ||
        pivot_block->vtx.empty() || !pivot_block->vtx[0]->IsCoinBase() ||
        BlockMerkleRoot(*pivot_block, &mutated) !=
            pivot_block->hashMerkleRoot ||
        mutated) {
        error = "Pivot block does not match its header's TxRoot";
        return false;
    }
    const std::vector<lotus::v2::Coin> pivot_pending = V2PendingCoinbaseCoins(
        *pivot_block->vtx[0], uint64_t(pindex_pivot->nHeight),
        pindex_pivot->pprev
            ? uint64_t(pindex_pivot->pprev->GetMedianTimePast())
            : 0);
    lotus::v2::UtxoSet verified;
    std::vector<std::pair<COutPoint, ::Coin>> installed;
    installed.reserve(coins.size() + pivot_pending.size());
    const auto install = [&](const lotus::v2::Coin &coin) {
        uint256 txid;
        std::copy(coin.outpoint.tx_id.begin(), coin.outpoint.tx_id.end(), txid.begin());
        installed.emplace_back(COutPoint{TxId{txid}, coin.outpoint.index},
            ::Coin{CTxOut::FromV2Output(coin.output), uint32_t(coin.creation_height),
                   coin.coinbase, coin.fee_per_output, coin.expiration_height});
    };
    for (const auto &coin : coins) {
        // The pivot's tree holds no coin created above it and none of the
        // pivot block's own coinbase coins.
        if (coin.creation_height > static_cast<uint64_t>(pindex_pivot->nHeight) ||
            V2CoinIsPendingAt(coin, uint64_t(pindex_pivot->nHeight)) ||
            !verified.Insert(coin)) {
            error = "Invalid or duplicate pivot coin";
            return false;
        }
        install(coin);
    }
    // The coin view holds every coin that exists after the pivot block, the
    // pivot's coinbase coins among them.
    for (const auto &coin : pivot_pending) {
        install(coin);
    }
    const std::optional<lotus::v2::HeaderHistoryFrontier> pivot_frontier =
        BuildAncestorHistoryFrontier(pindex_pivot);
    // The history root, with the work and times it sums, is derived from
    // headers this node already holds, so a peer's or a header's value is
    // checked against it, never preferred over it. This also rejects a zero
    // root above genesis.
    if (!pivot_frontier ||
        monetary_state.history_root !=
            lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(),
                                         *pivot_frontier)) {
        error = "Pivot history commitment does not match the header chain";
        return false;
    }
    const auto root = lotus::v2::StateRoot(GetActiveV2ChainId(),
        pindex_pivot->nHeight, verified.Root(), monetary_state);
    if (root != pindex_pivot->GetBlockHeader().ToV2Header().state_root) {
        error = "Pivot state does not match authenticated header";
        return false;
    }
    const BlockHash pivot_hash = pindex_pivot->GetBlockHash();
    // Persist the authenticated native snapshot before publishing the atomic
    // chainstate marker. An interruption before the marker leaves an unused
    // snapshot; after it, startup can reconstruct provisional history.
    try {
        if (!ImportV2BlockStateCoinsAndMonetary(pivot_hash, coins,
                                                monetary_state, *pivot_frontier,
                                                pivot_pending,
                                                pindex_pivot->nBits, true)) {
            error = "Pivot header history is not one a chain could have";
            return false;
        }
        // The marker below names this state as the base of the chain, so
        // its tree has to be on disk first. Should the node stop between
        // the two, it starts again from the coins it had, and derives their
        // tree from the blocks.
        if (!m_coins_views->m_tree_store_dir.empty()) {
            FlushBlockStates(m_coins_views->m_tree_store_dir, pivot_hash,
                             uint64_t(pindex_pivot->nHeight), 0);
        }
    } catch (const V2StateCacheError &failure) {
        m_chainman.GetNotifications().fatalError(failure.what());
        error = "Failed to persist authenticated pivot state";
        return false;
    }
    // The marker also names the pivot block. A node that finds the marker
    // and not the block's header in its block index cannot start, so the
    // headers received so far go to disk first.
    m_blockman.WriteBlockIndexDB();
    uint256 marker_root;
    std::copy(root.begin(), root.end(), marker_root.begin());
    CoinsDB().InstallFastSyncSnapshot(pivot_hash, marker_root, installed);
    m_coins_views->InitCache();

    if (!pindex_pivot->IsValid(BlockValidity::SCRIPTS) ||
        !pindex_pivot->HaveNumChainTxs()) {
        m_fast_sync_pivot_base = pindex_pivot;
        if (!pindex_pivot->HaveNumChainTxs()) {
            pindex_pivot->m_chain_tx_count =
                static_cast<unsigned int>(pindex_pivot->nHeight + 1);
            m_blockman.m_dirty_blockindex.insert(pindex_pivot);
        }
    }

    if (m_chain.Tip() != pindex_pivot) {
        m_chain.SetTip(*pindex_pivot);
        SyncHeaderHistoryTreeToChain();
        setBlockIndexCandidates.insert(pindex_pivot);
        PruneBlockIndexCandidates();
        if (m_mempool) {
            LOCK(m_mempool->cs);
            m_mempool->ConnectBlockReset(
                pivot_hash, static_cast<uint64_t>(pindex_pivot->nHeight + 1),
                static_cast<uint64_t>(pindex_pivot->GetMedianTimePast()));
        }
        UpdateTip(pindex_pivot);
    } else {
        SyncHeaderHistoryTreeToChain();
        if (m_mempool) {
            LOCK(m_mempool->cs);
            m_mempool->ConnectBlockReset(
                pivot_hash, static_cast<uint64_t>(pindex_pivot->nHeight + 1),
                static_cast<uint64_t>(pindex_pivot->GetMedianTimePast()));
        }
    }

    ActivateFastSyncPivot(pindex_pivot->nHeight);
    node::PublishChainTipSnapshot(m_chainman, m_mempool);
    return true;
}

/**
 * Two rules every block of the chain meets that its own bytes do not decide
 * alone: what its scripts are charged in total stays within the budget of
 * the size limit that applies to it, and every spendable native output holds
 * at least the dust limit its parent's committed state fixes. ConnectBlock
 * and the reverse peel (PeelFastSyncBlock) both apply them through this.
 */
static bool CheckBlockScriptCostAndDust(const CBlock &block,
                                        uint64_t size_limit,
                                        uint64_t dust_limit,
                                        BlockValidationState &state) {
    // The charges are read from the transactions.
    if (!V2BlockScriptCostWithinBudget(block, size_limit)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-script-cost",
                             "the block's scripts cost more than a block may "
                             "hold");
    }
    for (const CTransactionRef &ptx : block.vtx) {
        TxValidationState tx_state;
        if (!CheckNativeOutputMinimum(*ptx, dust_limit, tx_state)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 tx_state.GetRejectReason(),
                                 strprintf("transaction %s",
                                           ptx->GetId().ToString()));
        }
    }
    return true;
}

/** Whether two lists hold the same coins, each exactly, in any order. */
static bool SameCoins(std::vector<lotus::v2::Coin> a,
                      std::vector<lotus::v2::Coin> b) {
    if (a.size() != b.size()) {
        return false;
    }
    const auto by_outpoint = [](const lotus::v2::Coin &x,
                                const lotus::v2::Coin &y) {
        return std::tie(x.outpoint.tx_id, x.outpoint.index) <
               std::tie(y.outpoint.tx_id, y.outpoint.index);
    };
    std::sort(a.begin(), a.end(), by_outpoint);
    std::sort(b.begin(), b.end(), by_outpoint);
    for (size_t i = 0; i < a.size(); ++i) {
        std::vector<uint8_t> x, y;
        if (!lotus::v2::EncodeCoin(a[i], x) ||
            !lotus::v2::EncodeCoin(b[i], y) || x != y) {
            return false;
        }
    }
    return true;
}

bool Chainstate::PeelFastSyncBlock(
    const BlockHash &block_hash,
    const lotus::v2::BlockUndoMessage &undo_msg,
    const CBlock *optional_block,
    FastSyncPeelResult &result_out,
    std::string &err_out) {
    AssertLockHeld(::cs_main);
    if (!IsReverseSyncEnabled()) { err_out = "reverse sync disabled"; return false; }
    if (!IsFastSyncActive()) {
        err_out = "Fast-sync reverse peeling is not active";
        return false;
    }

    CBlockIndex *pindex = m_blockman.LookupBlockIndex(block_hash);
    if (!pindex || pindex->nHeight <= 0 || !pindex->pprev) {
        err_out = "Valid non-genesis block not found";
        return false;
    }
    if (pindex->nHeight != GetEarliestVerifiedHeight()) {
        err_out = strprintf(
            "Block height %d does not match earliest_verified_height %d",
            pindex->nHeight, GetEarliestVerifiedHeight());
        return false;
    }

    lotus::v2::Hash expected_block_id{};
    std::memcpy(expected_block_id.data(), block_hash.begin(), 32);
    if (undo_msg.block_id != expected_block_id) {
        err_out = "BLOCKUNDO block_id mismatch";
        return false;
    }

    lotus::v2::MonetaryState parent_mon_state{};
    try {
        parent_mon_state = lotus::v2::DecodeMonetaryState(
            std::vector<uint8_t>(undo_msg.parent_monetary_state.begin(),
                                 undo_msg.parent_monetary_state.end()));
    } catch (const std::exception &e) {
        err_out = strprintf("Invalid parent_monetary_state: %s", e.what());
        return false;
    }

    CBlock disk_block;
    const CBlock *block_ptr = optional_block;
    if (block_ptr) {
        if (block_ptr->GetHash() != block_hash) {
            err_out = "Provided block hash does not match target block_hash";
            return false;
        }
    } else {
        if (!m_blockman.ReadBlock(disk_block, *pindex)) {
            err_out = "Failed to read block";
            return false;
        }
        block_ptr = &disk_block;
    }
    const CBlock &block = *block_ptr;
    BlockValidationState blk_state;
    if (!CheckBlock(*block_ptr, blk_state,
            m_chainman.GetConsensus(),
            BlockValidationOptions(m_chainman.GetConfig()))) {
        err_out = strprintf("Invalid block in reverse peel: %s",
                blk_state.ToString());
        return false;
    }

    BlockValidationState contextual_state;
    if (!ContextualCheckBlock(block, contextual_state, m_chainman, pindex->pprev)) {
        err_out = "Invalid peeled block context: " + contextual_state.ToString();
        return false;
    }

    // The tree of the block to peel. Its whole tree is taken into memory:
    // each step derives the next lower tree from it, and a flush of the
    // tree store, which follows the tip, must not take nodes away from it.
    try {
        std::string state_error;
        if (!EnsureBlockState(pindex, state_error)) {
            err_out = "The state of the block to peel cannot be derived: " +
                      state_error;
            return false;
        }
        DetachBlockState(block_hash);
        // The coins that wait with the block's state, to enter the tree
        // with its child, are its coinbase's spendable outputs: a node that
        // connects the block derives them from it, so they are checked
        // against it here. They came from the child's tree when the child
        // was peeled, or, for the pivot, from the pivot block.
        std::vector<lotus::v2::Coin> waiting;
        if (!GetV2BlockPendingCoinbase(block_hash, waiting) ||
            !SameCoins(waiting,
                       V2PendingCoinbaseCoins(
                           *block.vtx[0], uint64_t(pindex->nHeight),
                           uint64_t(pindex->pprev->GetMedianTimePast())))) {
            err_out = "The coinbase coins waiting with the state of block h "
                      "do not match its coinbase";
            return false;
        }
    } catch (const V2StateCacheError &failure) {
        m_chainman.GetNotifications().fatalError(failure.what());
        err_out = "Failed to read the state of the block to peel";
        return false;
    }

    std::vector<lotus::v2::Coin> current_coins;
    lotus::v2::MonetaryState current_mon_state{};
    if (!GetV2BlockStateCoinsAndMonetary(
            block_hash, static_cast<uint64_t>(pindex->nHeight), current_coins,
            current_mon_state)) {
        err_out = "Current block state not found";
        return false;
    }
    lotus::v2::UtxoSet current_utxo;
    for (const auto &c : current_coins) {
        if (!current_utxo.Insert(c)) {
            err_out = "Failed to populate current UTXO set";
            return false;
        }
    }

    const uint64_t height = static_cast<uint64_t>(pindex->nHeight);
    const uint64_t parent_mtp =
        static_cast<uint64_t>(pindex->pprev->GetMedianTimePast());

    struct V2OutpointLess {
        bool operator()(const lotus::v2::Outpoint &a,
                        const lotus::v2::Outpoint &b) const {
            if (a.tx_id != b.tx_id) {
                return a.tx_id < b.tx_id;
            }
            return a.index < b.index;
        }
    };

    // The block's coinbase coins enter the tree at h+1, so they are not in
    // UTXO_h and the block's transactions other than the coinbase created
    // what it added. Block h-1's coinbase coins entered at h: in UTXO_h they
    // are the coins V2CoinIsPendingAt(coin, h-1) names, and they leave the
    // tree going back to h-1, where they wait with its state again.
    std::map<lotus::v2::Outpoint, lotus::v2::Coin, V2OutpointLess>
        created_coins;
    std::map<lotus::v2::Outpoint, size_t, V2OutpointLess> created_tx_index;
    for (size_t tx_i = 1; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                const lotus::v2::Outpoint op{txid, static_cast<uint32_t>(j)};
                lotus::v2::Coin coin{op, v2out, height, parent_mtp,
                                     tx.IsCoinBase()};
                created_coins.emplace(op, std::move(coin));
                created_tx_index.emplace(op, tx_i);
            }
        }
    }

    std::set<lotus::v2::Outpoint, V2OutpointLess> all_spent;
    std::set<lotus::v2::Outpoint, V2OutpointLess> intra_spent;
    std::vector<lotus::v2::Outpoint> prior_spent_order;
    for (size_t tx_i = 0; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        if (tx.IsCoinBase()) {
            continue;
        }
        for (const auto &txin : tx.vin) {
            if (txin.nFlags == 3) {
                continue;
            }
            lotus::v2::Outpoint op{};
            std::memcpy(op.tx_id.data(), txin.prevout.GetTxId().begin(), 32);
            op.index = txin.prevout.GetN();
            if (!all_spent.insert(op).second) {
                err_out = "Duplicate input outpoint in block";
                return false;
            }
            auto it_created = created_tx_index.find(op);
            if (it_created != created_tx_index.end()) {
                if (it_created->second == tx_i) {
                    err_out = "Invalid intra-block self-spend";
                    return false;
                }
                intra_spent.insert(op);
            } else {
                prior_spent_order.push_back(op);
            }
        }
    }

    if (undo_msg.prior_spent_coins.size() != prior_spent_order.size()) {
        err_out =
            "BLOCKUNDO prior_spent_coins count does not match prior_spent";
        return false;
    }
    for (size_t i = 0; i < undo_msg.prior_spent_coins.size(); ++i) {
        const auto &coin = undo_msg.prior_spent_coins[i];
        std::vector<uint8_t> encoded_coin;
        if (!(coin.outpoint == prior_spent_order[i]) ||
            !lotus::v2::EncodeCoin(coin, encoded_coin) ||
            coin.output.IsBurn() || coin.creation_height >= height) {
            err_out = "Invalid coin in BLOCKUNDO prior_spent_coins";
            return false;
        }
    }

    // Reconstruct paid lifetime metadata from actual input values, including
    // intra-block parents that appear later in CTOR order.
    std::map<lotus::v2::Outpoint, const lotus::v2::Coin *, V2OutpointLess> prior_coins;
    for (const auto &coin : undo_msg.prior_spent_coins) prior_coins.emplace(coin.outpoint, &coin);
    for (const auto &transaction : block.vtx) {
        Amount input_value = Amount::zero();
        if (!transaction->IsCoinBase()) {
            for (const auto &input : transaction->vin) {
                if (input.nFlags == 3) continue;
                lotus::v2::Outpoint op{};
                std::copy_n(input.prevout.GetTxId().begin(), 32, op.tx_id.begin());
                op.index = input.prevout.GetN();
                const auto created = created_coins.find(op);
                const auto prior = prior_coins.find(op);
                const auto *coin = created != created_coins.end() ? &created->second :
                                   prior != prior_coins.end() ? prior->second : nullptr;
                if (!coin) { err_out = "Missing input for peeled fee metadata"; return false; }
                if (!coin->output.HasToken()) {
                    input_value += int64_t(coin->output.value) * SATOSHI;
                }
            }
        }
        const lotus::v2::CoinTerms terms = CoinTermsOf(
            *transaction, height,
            transaction->IsCoinBase()
                ? Amount::zero()
                : TransactionFee(*transaction, input_value),
            lotus::v2::IndexedRentPerBlock(parent_mon_state));
        lotus::v2::Hash id{};
        std::copy_n(transaction->GetId().begin(), 32, id.begin());
        for (size_t index = 0; index < transaction->vout.size(); ++index) {
            const auto created = created_coins.find({id, uint32_t(index)});
            if (created == created_coins.end()) continue;
            created->second.fee_per_output = terms.fee_per_output;
            created->second.expiration_height = terms.expiration_height;
        }
    }

    // Block h-1's coinbase coins as UTXO_h holds them. They wait with h-1's
    // state, and are checked against block h-1's coinbase when it is peeled.
    std::vector<lotus::v2::Coin> parent_pending;
    for (const auto &c : current_utxo.Coins()) {
        if (V2CoinIsPendingAt(c, height - 1)) {
            parent_pending.push_back(c);
        }
    }
    // None of the block's own coinbase coins may be in UTXO_h.
    for (const auto &c : current_utxo.Coins()) {
        if (V2CoinIsPendingAt(c, height)) {
            err_out = "Coinbase output of block h present in UTXO_h";
            return false;
        }
    }
    lotus::v2::UtxoSet parent_utxo = current_utxo;
    for (const auto &coin : parent_pending) {
        if (!parent_utxo.Erase(coin.outpoint)) {
            err_out = "Failed to remove block h-1's coinbase coins";
            return false;
        }
    }
    for (const auto &intra_op : intra_spent) {
        if (current_utxo.Find(intra_op)) {
            err_out = "Intra-block spent coin present in end-of-block UTXO";
            return false;
        }
    }
    size_t net_outputs_removed = 0;
    std::vector<lotus::v2::Outpoint> net_outputs;
    for (const auto &[op, expected_coin] : created_coins) {
        if (intra_spent.count(op) > 0) {
            continue;
        }
        net_outputs.push_back(op);
        const lotus::v2::Coin *actual = current_utxo.Find(op);
        std::vector<uint8_t> b1, b2;
        if (!actual || !lotus::v2::EncodeCoin(*actual, b1) ||
            !lotus::v2::EncodeCoin(expected_coin, b2) || b1 != b2) {
            err_out = "Net block output missing or mismatched in UTXO_h";
            return false;
        }
        if (!parent_utxo.Erase(op)) {
            err_out = "Failed to remove net block output";
            return false;
        }
        ++net_outputs_removed;
    }
    for (const auto &coin : undo_msg.prior_spent_coins) {
        if (current_utxo.Find(coin.outpoint) ||
            !parent_utxo.Insert(coin)) {
            err_out = "Failed to restore prior-block spent coin";
            return false;
        }
    }

    CBlockIndex *parent_index = pindex->pprev;
    const lotus::v2::Header parent_hdr =
        parent_index->GetBlockHeader().ToV2Header();
    // BLOCKUNDO carries the core monetary record only. The parent's history root
    // comes from local headers, and the header comparison below authenticates it.
    lotus::v2::Hash256 parent_block_hash_v2{};
    std::memcpy(parent_block_hash_v2.data(),
                parent_index->GetBlockHash().begin(), 32);
    lotus::v2::HeaderHistoryFrontier parent_frontier{};
    if (!m_chain.Contains(parent_index) ||
        m_header_history_tree.GetLeafBlockHash(parent_index->nHeight) !=
            parent_block_hash_v2 ||
        !m_header_history_tree.GetFrontierAt(parent_index->nHeight,
                                             parent_frontier)) {
        const auto rebuilt = BuildAncestorHistoryFrontier(parent_index);
        if (!rebuilt) {
            err_out = "Peeled parent has no valid header history";
            return false;
        }
        parent_frontier = *rebuilt;
    }
    lotus::v2::HeaderHistoryFrontier current_frontier = parent_frontier;
    const auto parent_history_root = lotus::v2::HeaderHistoryRoot(
        GetActiveV2ChainId(), parent_frontier);
    if (!parent_history_root ||
        !AppendBlockToHistory(current_frontier, *parent_index)) {
        err_out = "Peeled parent has no valid header history";
        return false;
    }
    parent_mon_state.history_root = *parent_history_root;
    const lotus::v2::Hash expected_parent_state_root = lotus::v2::StateRoot(
        GetActiveV2ChainId(), static_cast<uint64_t>(parent_index->nHeight),
        parent_utxo.Root(), parent_mon_state);
    if (expected_parent_state_root != parent_hdr.state_root) {
        err_out = "Peeled parent StateRoot mismatch against parent header";
        return false;
    }
    // The parent's monetary state is authenticated now, and with it the
    // block's dust limit.
    {
        uint64_t dust_limit;
        try {
            dust_limit = V2DustLimitOf(parent_mon_state);
        } catch (const std::runtime_error &failure) {
            err_out = strprintf("No dust limit for the peeled block: %s",
                                failure.what());
            return false;
        }
        BlockValidationState limits_state;
        if (!CheckBlockScriptCostAndDust(
                block, m_blockman.NextBlockSizeLimit(parent_index).limit,
                dust_limit, limits_state)) {
            err_out = "Invalid peeled block: " + limits_state.ToString();
            return false;
        }
    }

    std::vector<std::optional<uint64_t>> peeled_costs;
    for (const auto &ptx : block.vtx) {
        const std::optional<uint64_t> cost = V2TransactionLinearCost(*ptx);
        if (!cost) {
            err_out = "Peeled block holds a transaction that cannot be priced";
            return false;
        }
        peeled_costs.push_back(cost);
    }
    lotus::v2::MonetaryState expected_current_mon =
        AdvanceV2MonetaryStateForBlock(parent_mon_state, block.nBits);
    expected_current_mon.history_root =
        lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(), current_frontier)
            .value();
    if (expected_current_mon != current_mon_state) {
        err_out = "Forward monetary transition mismatch from parent state";
        return false;
    }

    // Forward-verify all transaction inputs, sequence locks, fees, scripts,
    // and locally construct CBlockUndo from the StateRoot-authenticated parent
    // coins before persisting rev*.dat.
    {
        CCoinsView coins_dummy;
        CCoinsViewCache parent_view(&coins_dummy);
        parent_view.SetBestBlock(parent_index->GetBlockHash());
        for (const auto &sc : undo_msg.prior_spent_coins) {
            const COutPoint outp(TxId(uint256(Span<const uint8_t>(
                                     sc.outpoint.tx_id.data(), 32))),
                                 sc.outpoint.index);
            parent_view.AddCoin(
                outp,
                Coin(CTxOut::FromV2Output(sc.output),
                     static_cast<uint32_t>(sc.creation_height), sc.coinbase,
                     sc.fee_per_output, sc.expiration_height),
                /*possible_overwrite=*/false);
        }
        try {
            for (const auto &ptx : block.vtx) {
                AddCoins(parent_view, *ptx, pindex->nHeight);
            }
        } catch (const std::logic_error &) {
            err_out = "Duplicate transaction output overwrite in peeled block";
            return false;
        }

        const Consensus::Params &consensusParams =
            m_chainman.GetParams().GetConsensus();
        int nLockTimeFlags = 0;
        if (DeploymentActiveAt(*pindex, consensusParams,
                               Consensus::DEPLOYMENT_CSV)) {
            nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
        }
        const uint32_t script_flags =
            GetNextBlockScriptFlags(parent_index, m_chainman);
        const bool fEnforceSigCheck =
            (script_flags & SCRIPT_ENFORCE_SIGCHECKS) != 0;
        // The same budget as ConnectBlock.
        CheckInputsLimiter sigchecks_block_limiter(MaxBlockSigChecks(
            m_blockman.NextBlockSizeLimit(parent_index).limit));

        CBlockUndo blockundo;
        if (!block.vtx.empty()) {
            blockundo.vtxundo.resize(block.vtx.size() - 1);
        }
        Amount nFees = Amount::zero();
        std::vector<lotus::v2::MonetaryOrdinaryTx> issuance_txs;
        std::vector<int> prevheights;
        size_t tx_undo_idx = 0;

        // Read inputs: each read coin stands in the parent's coin set,
        // which parent_utxo is: its root was checked against the parent
        // header's state root above. A read coin the block also spends is
        // there too (prior_spent_coins put it back).
        std::vector<std::vector<Coin>> peeled_reads(block.vtx.size());
        for (size_t t = 1; t < block.vtx.size(); ++t) {
            const CTransaction &tx = *block.vtx[t];
            for (const COutPoint &read : tx.vread) {
                lotus::v2::Outpoint op{};
                std::copy_n(read.GetTxId().begin(), 32, op.tx_id.begin());
                op.index = read.GetN();
                Coin coin;
                if (const lotus::v2::Coin *found = parent_utxo.Find(op)) {
                    coin = Coin(CTxOut::FromV2Output(found->output),
                                static_cast<uint32_t>(found->creation_height),
                                found->coinbase, found->fee_per_output,
                                found->expiration_height);
                }
                TxValidationState read_state;
                if (!Consensus::CheckReadCoin(read, coin, pindex->nHeight,
                                              read_state)) {
                    err_out = "Forward read check failed on peeled block: " +
                              read_state.ToString();
                    return false;
                }
                peeled_reads[t].push_back(std::move(coin));
            }
        }

        size_t peeled_tx = 0;
        for (const auto &ptx : block.vtx) {
            const CTransaction &tx = *ptx;
            const size_t t = peeled_tx++;
            if (tx.IsCoinBase()) {
                continue;
            }
            Amount txfee = Amount::zero();
            TxValidationState tx_state;
            if (!Consensus::CheckTxInputs(tx, tx_state, parent_view,
                                          pindex->nHeight, txfee)) {
                err_out = "Forward input check failed on peeled block: " +
                          tx_state.ToString();
                return false;
            }
            issuance_txs.push_back(V2OrdinaryAccounting(tx, txfee));
            // No range check: MAX_MONEY limits one transaction's totals,
            // not a block's (see the note in ConnectBlock).
            nFees += txfee;

            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); ++j) {
                prevheights[j] =
                    InputHasNoRelativeLock(tx, tx.vin[j])
                        ? 0
                        : parent_view.AccessCoin(tx.vin[j].prevout).GetHeight();
            }
            if (!SequenceLocks(tx, nLockTimeFlags, prevheights, *pindex)) {
                err_out = "Non-BIP68-final transaction in peeled block";
                return false;
            }

            PrecomputedTransactionData txdata(tx);
            TxSigCheckLimiter tx_sigcheck_limiter =
                fEnforceSigCheck ? TxSigCheckLimiter()
                                 : TxSigCheckLimiter::getDisabled();
            int nSigChecksTx = 0;
            if (!CheckInputScripts(tx, tx_state, parent_view, script_flags,
                                   /*cacheSigStore=*/false,
                                   /*cacheFullScriptStore=*/false, txdata,
                                   m_chainman.m_validation_cache, nSigChecksTx,
                                   tx_sigcheck_limiter, &sigchecks_block_limiter,
                                   /*pvChecks=*/nullptr, &peeled_reads[t])) {
                err_out = "Forward script verification failed on peeled block: " +
                          tx_state.ToString();
                return false;
            }

            SpendCoins(parent_view, tx, blockundo.vtxundo.at(tx_undo_idx),
                       pindex->nHeight);
            ++tx_undo_idx;
        }

        const V2IssuanceResult issuance = CheckV2BlockIssuance(
            block, pindex->pprev, &parent_mon_state, issuance_txs,
            peeled_costs, m_blockman.NextBlockSizeLimit(pindex->pprev).limit);
        if (issuance.local_fault || issuance.invalid) {
            err_out = "Issuance rules failed on peeled block: " +
                      issuance.debug;
            return false;
        }

        if (!pindex->nStatus.hasUndo()) {
            BlockValidationState undo_state;
            if (!m_blockman.WriteBlockUndo(blockundo, undo_state, *pindex)) {
                err_out = "Failed to write local CBlockUndo for peeled block";
                return false;
            }
        }
    }

    try {
        // The parent's tree is the peeled block's tree with the block
        // undone: the same derivation that steps a tree back over a block
        // with the node's own undo data.
        if (!RecordParentBlockState(
                block_hash, parent_index->GetBlockHash(),
                uint64_t(parent_index->nHeight), net_outputs,
                undo_msg.prior_spent_coins, parent_pending,
                parent_mon_state, parent_frontier, parent_index->nBits,
                &parent_hdr.state_root)) {
            err_out = "Peeled parent tree mismatch against parent header";
            return false;
        }
        // The progress marker written below names the parent. After a
        // restart its tree is derived again from the stored tree, block by
        // block down to it, and that takes the record of each of those
        // blocks: they have to be on disk first.
        if (!m_coins_views->m_tree_store_dir.empty()) {
            StoreBlockStateRecords(m_coins_views->m_tree_store_dir);
        }
    } catch (const V2StateCacheError &failure) {
        m_chainman.GetNotifications().fatalError(failure.what());
        err_out = "Failed to persist authenticated peeled parent state";
        return false;
    }
    // Update block storage and CBlockIndex accounting for the peeled block
    // and step m_fast_sync_pivot_base / m_chain_tx_count backwards.
    if (!pindex->nStatus.hasData()) {
        FlatFilePos blockPos = m_blockman.WriteBlock(block, pindex->nHeight);
        if (blockPos.IsNull()) {
            err_out = "Failed to store reverse-verified block";
            return false;
        }
        pindex->nFile = blockPos.nFile;
        pindex->nDataPos = blockPos.nPos;
        pindex->nSize = ::GetSerializeSize(block);
        pindex->nStatus = pindex->nStatus.withData();
    }
    if (pindex->nTx == 0) {
        pindex->nTx = block.vtx.size();
    }
    pindex->RaiseValidity(BlockValidity::TRANSACTIONS);
    // Parent commitments authenticate the reconstruction; complete execution
    // provenance is established only after peeling reaches genesis.
    m_blockman.m_dirty_blockindex.insert(pindex);
    // Until then this block has its data but no transaction count for its
    // chain, because blocks below it are still missing. The block index
    // records every such block in m_blocks_unlinked under its parent: that
    // is what loading the index from disk does for it after a restart, and
    // what CheckBlockIndex requires whenever it runs, which it does as soon
    // as another block is accepted.
    const auto unlinked_entry = [&](CBlockIndex *block_index) {
        auto range =
            m_blockman.m_blocks_unlinked.equal_range(block_index->pprev);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second == block_index) {
                return it;
            }
        }
        return m_blockman.m_blocks_unlinked.end();
    };
    if (!pindex->HaveNumChainTxs() &&
        unlinked_entry(pindex) == m_blockman.m_blocks_unlinked.end()) {
        m_blockman.m_blocks_unlinked.emplace(pindex->pprev, pindex);
    }
    // Publish progress only after the historical body/index and authenticated
    // predecessor snapshot exist. An interrupted earlier attempt can be replayed.
    if (!m_blockman.FlushBlockFile(pindex->nFile, false, false)) {
        err_out = "Failed to flush reverse-verified block";
        return false;
    }
    m_blockman.WriteBlockIndexDB();
    if (parent_index->nHeight > 0) {
        uint256 root;
        const auto parent_root = parent_index->GetBlockHeader().ToV2Header().state_root;
        std::copy(parent_root.begin(), parent_root.end(), root.begin());
        CoinsDB().SetFastSyncProgress(parent_index->GetBlockHash(), root);
    }
    if (!RecordReversePeeledBlock(parent_index->nHeight)) {
        err_out = "Failed to update earliest_verified_height";
        return false;
    }

    if (parent_index->nHeight == 0) {
        m_fast_sync_pivot_base = nullptr;
        for (int h_idx = 1; h_idx <= m_chain.Height(); ++h_idx) {
            CBlockIndex *blk = m_chain[h_idx];
            if (blk && blk->nTx > 0 && blk->pprev &&
                blk->pprev->m_chain_tx_count > 0) {
                blk->m_chain_tx_count =
                    blk->pprev->m_chain_tx_count + blk->nTx;
                blk->RaiseValidity(BlockValidity::SCRIPTS);
                m_blockman.m_dirty_blockindex.insert(blk);
                // The block is linked to genesis now.
                if (const auto entry = unlinked_entry(blk);
                    entry != m_blockman.m_blocks_unlinked.end()) {
                    m_blockman.m_blocks_unlinked.erase(entry);
                }
            }
        }
        m_blockman.WriteBlockIndexDB();
        CoinsDB().ClearFastSyncSnapshot();
    }

    node::PublishChainTipSnapshot(m_chainman, m_mempool);

    result_out.peeled_blockhash = block_hash;
    result_out.parent_blockhash = parent_index->GetBlockHash();
    result_out.parent_height = parent_index->nHeight;
    result_out.earliest_verified_height = GetEarliestVerifiedHeight();
    result_out.fast_sync_active = IsFastSyncActive();
    result_out.intra_block_spends = intra_spent.size();
    result_out.prior_spends_restored = undo_msg.prior_spent_coins.size();
    result_out.net_outputs_removed = net_outputs_removed;
    err_out.clear();
    return true;
}

void Chainstate::InitCoinsDB(size_t cache_size_bytes, bool in_memory,
                             bool should_wipe, std::string leveldb_name) {
    if (m_from_snapshot_blockhash) {
        leveldb_name += node::SNAPSHOT_CHAINSTATE_SUFFIX;
    }

    const CBlock &genesis = m_chainman.GetParams().GenesisBlock();
    RecordV2BlockState(genesis, genesis.GetHash(), BlockHash(), 0, 0);

    // Views opened before are closed first: they hold the tree store open.
    m_coins_views.reset();
    m_coins_views = std::make_unique<CoinsViews>(
        DBParams{.path = m_chainman.m_options.datadir / leveldb_name,
                 .cache_bytes = cache_size_bytes,
                 .memory_only = in_memory,
                 .wipe_data = should_wipe,
                 .obfuscate = true,
                 .options = m_chainman.m_options.coins_db},
        m_chainman.m_options.coins_view);
}

void Chainstate::SyncHeaderHistoryTreeToChain() {
    AssertLockHeld(::cs_main);
    const CBlockIndex *tip = m_chain.Tip();
    if (!tip || tip->nHeight < 0) {
        m_header_history_tree.Clear();
        return;
    }
    const uint64_t target_count = static_cast<uint64_t>(tip->nHeight) + 1;

    auto block_hash_v2 = [](const CBlockIndex *pindex) noexcept {
        lotus::v2::Hash256 out{};
        const BlockHash bh = pindex->GetBlockHash();
        std::memcpy(out.data(), bh.begin(), 32);
        return out;
    };

    // Drop everything above the fork with the active chain, then append what's
    // missing. On a normal tip change this touches one leaf. After startup the
    // tree is empty and is rebuilt here from m_chain, which holds an index entry
    // for every height whether block data was pruned or the chain started from
    // a snapshot, so no block data has to be read.
    while (m_header_history_tree.Count() > target_count) {
        m_header_history_tree.PopBack();
    }
    while (m_header_history_tree.Count() > 0) {
        const uint64_t h = m_header_history_tree.Count() - 1;
        if (m_header_history_tree.GetLeafBlockHash(h) ==
            block_hash_v2(m_chain[static_cast<int>(h)])) {
            break;
        }
        m_header_history_tree.PopBack();
    }
    const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
    while (m_header_history_tree.Count() < target_count) {
        const CBlockIndex *pindex =
            m_chain[static_cast<int>(m_header_history_tree.Count())];
        assert(pindex != nullptr);
        // The active chain's headers were accepted, so their times are in
        // order and their work is far below 2^256.
        const bool appended = m_header_history_tree.Append(
            chain_id, block_hash_v2(pindex), V2HistoryWorkOfBits(pindex->nBits),
            static_cast<uint64_t>(pindex->GetMedianTimePast()));
        assert(appended);
    }
}

void Chainstate::InitCoinsCache(size_t cache_size_bytes) {
    AssertLockHeld(::cs_main);
    assert(m_coins_views != nullptr);
    m_coinstip_cache_size_bytes = cache_size_bytes;
    m_coins_views->InitCache();
}

// Note that though this is marked const, we may end up modifying
// `m_cached_finished_ibd`, which is a performance-related implementation
// detail. This function must be marked `const` so that `CValidationInterface`
// clients (which are given a `const Chainstate*`) can call it.
//
bool ChainstateManager::IsInitialBlockDownload() const {
    // Optimization: pre-test latch before taking the lock.
    if (m_cached_finished_ibd.load(std::memory_order_relaxed)) {
        return false;
    }

    LOCK(cs_main);
    if (m_cached_finished_ibd.load(std::memory_order_relaxed)) {
        return false;
    }
    if (m_blockman.LoadingBlocks()) {
        return true;
    }
    CChain &chain{ActiveChain()};
    if (chain.Tip() == nullptr) {
        return true;
    }
    if (chain.Tip()->nChainWork < MinimumChainWork()) {
        return true;
    }
    // An old tip alone does not mean there is anything to download: a chain
    // that stopped for a day must be able to start again. The node is still
    // downloading only if it has nothing but the genesis block, or knows a
    // header chain with more work than its tip.
    if (chain.Tip()->Time() < Now<NodeSeconds>() - m_options.max_tip_age &&
        (chain.Tip()->pprev == nullptr ||
         (m_best_header != nullptr &&
          m_best_header->nChainWork > chain.Tip()->nChainWork))) {
        return true;
    }
    LogInfoEvent(BCLog::ALL, "initial_download_finished",
                 "Leaving InitialBlockDownload (latching to false)");
    m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    if (auto *metrics{node::GetNodeMetrics()}) {
        metrics->initial_block_download.Set(0);
    }
    return false;
}

void Chainstate::CheckForkWarningConditions() {
    AssertLockHeld(cs_main);

    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial
    // sync)
    // Also not applicable to the background chainstate
    if (m_chainman.IsInitialBlockDownload() ||
        this->GetRole() == ChainstateRole::BACKGROUND) {
        return;
    }

    // If our best fork is no longer within 72 blocks (+/- 12 hours if no one
    // mines it) of our head, or if it is back on the active chain, drop it
    if (m_best_fork_tip && (m_chain.Height() - m_best_fork_tip->nHeight >= 72 ||
                            m_chain.Contains(m_best_fork_tip))) {
        m_best_fork_tip = nullptr;
    }

    if (m_best_fork_tip ||
        (m_chainman.m_best_invalid &&
         m_chainman.m_best_invalid->nChainWork >
             m_chain.Tip()->nChainWork + (GetBlockProof(*m_chain.Tip()) * 6))) {
        if (!GetfLargeWorkForkFound() && m_best_fork_base) {
            std::string warning =
                std::string("'Warning: Large-work fork detected, forking after "
                            "block ") +
                m_best_fork_base->phashBlock->ToString() + std::string("'");
            m_chainman.GetNotifications().warning(warning);
        }

        if (m_best_fork_tip && m_best_fork_base) {
            LogInfoEvent(BCLog::ALL, "chain_large_fork_detected",
                     "{source_function}: Warning: Large fork found\n  forking the chain at height {fork_base_height} ({fork_base_hash})\n  lasting to height {fork_tip_height} ({fork_tip_hash}).\nChain state database corruption likely.")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::ForkBaseHeight, m_best_fork_base->nHeight)
            .Field(BCLog::LogField::ForkBaseHash, m_best_fork_base->GetBlockHash())
            .Field(BCLog::LogField::ForkTipHeight, m_best_fork_tip->nHeight)
            .Field(BCLog::LogField::ForkTipHash, m_best_fork_tip->GetBlockHash());
            SetfLargeWorkForkFound(true);
        } else {
            LogInfoEvent(BCLog::ALL, "chain_large_invalid_fork_detected",
                     "{source_function}: Warning: Found invalid chain at least ~6 blocks longer than our best chain.\nChain state database corruption likely.")
            .Field(BCLog::LogField::SourceFunction, __func__);
            SetfLargeWorkInvalidChainFound(true);
        }
    } else {
        SetfLargeWorkForkFound(false);
        SetfLargeWorkInvalidChainFound(false);
    }
}

void Chainstate::CheckForkWarningConditionsOnNewFork(
    CBlockIndex *pindexNewForkTip) {
    AssertLockHeld(cs_main);

    // If we are on a fork that is sufficiently large, set a warning flag.
    const CBlockIndex *pfork = m_chain.FindFork(pindexNewForkTip);

    // We define a condition where we should warn the user about as a fork of at
    // least 7 blocks with a tip within 72 blocks (+/- 12 hours if no one mines
    // it) of ours. We use 7 blocks rather arbitrarily as it represents just
    // under 10% of sustained network hash rate operating on the fork, or a
    // chain that is entirely longer than ours and invalid (note that this
    // should be detected by both). We define it this way because it allows us
    // to only store the highest fork tip (+ base) which meets the 7-block
    // condition and from this always have the most-likely-to-cause-warning fork
    if (pfork &&
        (!m_best_fork_tip ||
         pindexNewForkTip->nHeight > m_best_fork_tip->nHeight) &&
        pindexNewForkTip->nChainWork - pfork->nChainWork >
            (GetBlockProof(*pfork) * 7) &&
        m_chain.Height() - pindexNewForkTip->nHeight < 72) {
        m_best_fork_tip = pindexNewForkTip;
        m_best_fork_base = pfork;
    }

    CheckForkWarningConditions();
}

// Called both upon regular invalid block discovery *and* InvalidateBlock
void Chainstate::InvalidChainFound(CBlockIndex *pindexNew) {
    AssertLockHeld(cs_main);
    if (!m_chainman.m_best_invalid ||
        pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork) {
        m_chainman.m_best_invalid = pindexNew;
    }
    SetBlockFailureFlags(pindexNew);
    if (m_chainman.m_best_header != nullptr &&
        m_chainman.m_best_header->GetAncestor(pindexNew->nHeight) ==
            pindexNew) {
        m_chainman.RecalculateBestHeader();
    }

    // If the invalid chain found is supposed to be finalized, we need to move
    // back the finalization point.
    if (IsBlockAvalancheFinalized(pindexNew)) {
        // Publish the new boundary with the active chain's view: no tip
        // change follows that would, when the invalid block never became
        // the tip.
        SetAvalancheFinalizedBlock(
            pindexNew->pprev,
            /*announce=*/this == &m_chainman.ActiveChainstate());
    }
    {
        // A block voted final that this block would have to precede can no
        // longer become active.
        LOCK(cs_avalancheFinalizedBlockIndex);
        if (m_avalanchePendingFinalizedBlockIndex &&
            m_avalanchePendingFinalizedBlockIndex->GetAncestor(
                pindexNew->nHeight) == pindexNew) {
            m_avalanchePendingFinalizedBlockIndex = nullptr;
        }
    }

    LogInfoEvent(BCLog::ALL, "chain_invalid_block",
                     "{source_function}: invalid block={block_hash}  height={height}  log2_work={log2_work:f}  date={block_time}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::BlockHash, pindexNew->GetBlockHash())
            .Field(BCLog::LogField::Height, pindexNew->nHeight)
            .Field(BCLog::LogField::Log2Work, log(pindexNew->nChainWork.getdouble()) / log(2.0))
            .Field(BCLog::LogField::BlockTime, FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert(tip);
    LogInfoEvent(BCLog::ALL, "chain_invalid_current_best",
                     "{source_function}:  current best={block_hash}  height={height}  log2_work={log2_work:f}  date={block_time}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::BlockHash, tip->GetBlockHash())
            .Field(BCLog::LogField::Height, m_chain.Height())
            .Field(BCLog::LogField::Log2Work, log(tip->nChainWork.getdouble()) / log(2.0))
            .Field(BCLog::LogField::BlockTime, FormatISO8601DateTime(tip->GetBlockTime()));
}

// Same as InvalidChainFound, above, except not called directly from
// InvalidateBlock, which does its own setBlockIndexCandidates management.
void Chainstate::InvalidBlockFound(CBlockIndex *pindex,
                                   const BlockValidationState &state) {
    AssertLockHeld(cs_main);
    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
        if (auto *metrics{node::GetNodeMetrics()}) {
            metrics->blocks_invalid.Add(/*validation=*/0);
        }
        pindex->nStatus = pindex->nStatus.withFailed();
        m_chainman.m_failed_blocks.insert(pindex);
        m_blockman.m_dirty_blockindex.insert(pindex);
        InvalidChainFound(pindex);
    }
}

void SpendCoins(CCoinsViewCache &view, const CTransaction &tx, CTxUndo &txundo,
                int nHeight) {
    // Mark inputs spent.
    if (tx.IsCoinBase()) {
        return;
    }

    txundo.vprevout.reserve(tx.vin.size());
    for (const CTxIn &txin : tx.vin) {
        if (txin.nFlags == 3) {
            txundo.vprevout.push_back(MintInputCoin());
            continue;
        }
        txundo.vprevout.emplace_back();
        bool is_spent = view.SpendCoin(txin.prevout, &txundo.vprevout.back());
        assert(is_spent);
    }
}

void UpdateCoins(CCoinsViewCache &view, const CTransaction &tx, CTxUndo &txundo,
                 int nHeight) {
    SpendCoins(view, tx, txundo, nHeight);
    AddCoins(view, tx, nHeight);
}

std::optional<std::vector<Coin>>
GetSpentCoins(const CTransactionRef &ptx, const CCoinsViewCache &coins_view) {
    std::vector<Coin> spent_coins;
    spent_coins.reserve(ptx->vin.size());
    for (const CTxIn &input : ptx->vin) {
        if (input.nFlags == 3) {
            spent_coins.push_back(MintInputCoin());
            continue;
        }
        auto coin{coins_view.GetCoin(input.prevout)};
        if (!coin.has_value()) {
            return std::nullopt;
        }
        spent_coins.push_back(std::move(*coin));
    }
    return spent_coins;
}

V2DeferredTxChecks::V2DeferredTxChecks(const CTransaction &tx)
    : m_outputs([&] {
          std::vector<lotus::v2::Output> outputs;
          outputs.reserve(tx.vout.size());
          for (const CTxOut &out : tx.vout) outputs.push_back(out.ToV2Output());
          return outputs;
      }()),
      m_run(lotus::v2::DeferredCheckRegistry::Consensus(),
            lotus::v2::DeferredTxView{m_outputs, tx.vin.size()}) {}

std::optional<std::string>
V2DeferredTxChecks::CompleteInput(uint32_t input, bool succeeded,
                                  lotus::v2::DeferredRecords &&records) {
    std::string error;
    const auto outcome =
        m_run.CompleteInput(input, succeeded, std::move(records), error);
    if (outcome != lotus::v2::DeferredOutcome::Failed || !succeeded) {
        return std::nullopt;
    }
    LOCK(m_mutex);
    if (!m_rule_failure) m_rule_failure = error;
    return error;
}

std::optional<std::string> V2DeferredTxChecks::RuleFailure() const {
    LOCK(m_mutex);
    return m_rule_failure;
}

std::optional<std::pair<ScriptError, std::string>> CScriptCheck::operator()() {
    if (ptxTo->nVersion == 7) ++g_native_input_checks;
    lotus::v2::DeferredRecords records;
    auto result = CheckInput(records);
    if (!m_v2_deferred) return result;
    m_v2_deferred->AddSigChecks(metrics.nSigChecks);
    // Phase 1 is done for this input: hand its records to the deferred
    // check kinds. The completion that finishes the transaction also runs
    // its final rules here, so no barrier across the block is needed.
    if (auto reason = m_v2_deferred->CompleteInput(
            nIn, !result.has_value(), std::move(records))) {
        return std::make_pair(ScriptError::UNKNOWN,
                              strprintf("deferred check failed (%s) in %s",
                                        *reason, ptxTo->GetId().ToString()));
    }
    return result;
}

// A v7 input spending a legacy P2PKH or P2SH coin (the legacy bridge).
// P2PKH: CheckTxInputs
// has checked the witness shape ([sig, compressed pubkey], no script) and
// that the pubkey hashes to the coin's key hash. The signature is a V2
// BIP340 signature by the pubkey's x-only key over the V2 signing message of
// invocation (input, witness 0), whose selector leaf is the legacy bridge
// leaf (LegacyBridgeLeaf), in the mode its encoding names.
std::optional<std::pair<ScriptError, std::string>>
CScriptCheck::CheckLegacyBridgeInput(
    const lotus::v2::PreparedSigningContext &signing, const CTxOut &coin,
    const std::function<std::string()> &make_debug_str) {
    const auto &witness = ptxTo->vin[nIn].vWitnesses[0];
    if (coin.scriptPubKey.IsPayToScriptHash()) {
        // P2SH: the unchanged legacy interpreter runs the coin's script with
        // the scriptSig a legacy spend would have, under the same flags;
        // only the signature messages are V2 ones.
        const CachingTransactionSignatureChecker verifier(
            ptxTo, nIn, coin.nValue, cacheStore, *m_signature_cache,
            txdata,
            ((nFlags & SCRIPT_VERIFY_NULLFAIL) != 0) ? m_sig_collector
                                                     : nullptr);
        const LegacyBridgeSignatureChecker checker(*ptxTo, nIn, signing,
                                                   verifier);
        return RunLegacyScript(
            LegacyBridgeScriptSig(witness.arguments, witness.script),
            coin.scriptPubKey, checker, make_debug_str);
    }
    if (witness.arguments.size() != 2 ||
        witness.arguments[1].size() != CPubKey::COMPRESSED_SIZE) {
        return std::make_pair(ScriptError::EVAL_FALSE, make_debug_str());
    }
    const std::vector<uint8_t> &sig = witness.arguments[0];
    const uint8_t mode = sig.size() == 65 ? sig[64] : 0;
    if ((sig.size() != 64 && sig.size() != 65) ||
        (sig.size() == 65 && (mode == 0 || mode > 2)) ||
        (mode == 2 && nIn >= ptxTo->vout.size())) {
        return std::make_pair(ScriptError::SIG_BADLENGTH, make_debug_str());
    }
    lotus::v2::Hash message;
    std::string error;
    if (!lotus::v2::SigningMessage(signing, nIn, 0, mode, std::nullopt,
                                   message, error)) {
        return std::make_pair(ScriptError::EVAL_FALSE, make_debug_str());
    }
    const std::span<const uint8_t> xonly(witness.arguments[1].data() + 1, 32);
    if (m_sig_collector) {
        if (!m_sig_collector->Add(xonly, sig, message)) {
            return std::make_pair(ScriptError::SIG_NONSCHNORR,
                                  make_debug_str());
        }
        return std::nullopt;
    }
    switch (lotus::v2::VerifyBip340Signature(xonly, sig, message, false)) {
        case lotus::v2::SignatureStatus::Valid:
            return std::nullopt;
        case lotus::v2::SignatureStatus::InvalidSignature:
            return std::make_pair(ScriptError::SIG_NULLFAIL, make_debug_str());
        default:
            return std::make_pair(ScriptError::SIG_NONSCHNORR,
                                  make_debug_str());
    }
}

std::optional<std::pair<ScriptError, std::string>>
CScriptCheck::CheckInput(lotus::v2::DeferredRecords &records) {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    auto make_debug_str = [&]() {
        return strprintf("input %i of %s, spending %s:%i", nIn,
                         ptxTo->GetId().ToString(),
                         ptxTo->vin[nIn].prevout.GetTxId().ToString(),
                         ptxTo->vin[nIn].prevout.GetN());
    };
    // An expired spend runs no script: that the coin's expiry height has
    // passed is all that authorizes it, and CheckTxInputs has checked that.
    if (ptxTo->vin[nIn].IsExpiredSpend()) {
        return std::nullopt;
    }
    if (ptxTo->vin[nIn].nFlags == 1 || ptxTo->vin[nIn].nFlags == 3) {
        if (ptxTo->vin[nIn].vWitnesses.empty()) {
            return std::make_pair(ScriptError::EVAL_FALSE, make_debug_str());
        }
        if (!m_resolved_coins && ptxTo->nVersion == 7 &&
            ptxTo->vin[nIn].nFlags == 1 && ptxTo->vin[nIn].nPathIndex == 0 &&
            ptxTo->vin[nIn].vWitnesses.size() == 1 &&
            ptxTo->vin[nIn].vWitnesses[0].siblings.empty() &&
            ptxTo->vin[nIn].vWitnesses[0].script.size() == 1 &&
            ptxTo->vin[nIn].vWitnesses[0].script[0] == 0x4e &&
            ptxTo->vin[nIn].vWitnesses[0].arguments.empty() &&
            (m_tx_out.nFlags & 0x02U) == 0) {
            static const lotus::v2::Hash kOpTrueBranchLeaf =
                lotus::v2::BranchLeaf(std::array<uint8_t, 1>{0x4e});
            if (m_tx_out.nFlags == 0 && m_tx_out.vBranches.size() == 1 &&
                m_tx_out.vPaths.size() == 1 &&
                m_tx_out.vPaths[0].size() == 1 &&
                m_tx_out.vPaths[0][0] == 0 &&
                m_tx_out.vBranches[0] == kOpTrueBranchLeaf) {
                return std::nullopt;
            }
        }

        const lotus::v2::VmProfile &kDefaultVmProfile = NodeV2VmProfile();
        const lotus::v2::VmCostProfile &kDefaultVmCost = NodeV2VmCost();

        struct CachedPreparedVm {
            const CTransaction *tx_ptr{nullptr};
            TxHash tx_hash{};
            lotus::v2::ChainId chain{};
            std::weak_ptr<const V2ResolvedCoins> resolved_wp;
            lotus::v2::PreparedVmTransaction prepared_vm;
            lotus::v2::SigningPreparationStatus status{
                lotus::v2::SigningPreparationStatus::InvalidWitness};
        };
        thread_local CachedPreparedVm tl_cache;

        lotus::v2::ResolvedCoins fallback_resolved;
        const lotus::v2::Transaction *v2tx_ptr = nullptr;
        lotus::v2::PreparedVmTransaction *prepared_vm_ptr = nullptr;
        lotus::v2::PreparedVmTransaction local_prepared_vm;

        auto extract_known_v2_ids = [&](lotus::v2::IdentityDigests &ids) {
            std::memcpy(ids.txid.data(), ptxTo->GetId().begin(), 32);
            std::memcpy(ids.txhash.data(), ptxTo->GetHash().begin(), 32);
            std::memcpy(ids.outputs_root.data(),
                        ptxTo->GetOutputsHash().begin(), 32);
        };

        if (m_resolved_coins) {
            const auto &chain = m_v2_chain_id ? *m_v2_chain_id : GetActiveV2ChainId();
            if (tl_cache.tx_ptr != ptxTo ||
                tl_cache.tx_hash != ptxTo->GetHash() ||
                tl_cache.chain != chain ||
                tl_cache.resolved_wp.lock() != m_resolved_coins) {
                lotus::v2::IdentityDigests precomputed_ids{};
                extract_known_v2_ids(precomputed_ids);
                // Policy and consensus checks have different execution flags,
                // but prepare the same immutable transaction/coin snapshot.
                // A new wrapper alone must not force another whole-tx prepare.
                // Compare every coin field; never trust tx-pointer reuse or a
                // transaction ID alone to bind the spent-output context.
                const bool reusable = tl_cache.tx_ptr == ptxTo &&
                    tl_cache.status ==
                        lotus::v2::SigningPreparationStatus::Ready &&
                    tl_cache.prepared_vm.MatchesIdentityAndCoins(
                        precomputed_ids.txhash, chain, *m_resolved_coins);
                tl_cache.tx_ptr = ptxTo;
                tl_cache.tx_hash = ptxTo->GetHash();
                tl_cache.chain = chain;
                tl_cache.resolved_wp = m_resolved_coins;
                if (!reusable) {
                    std::string prep_err;
                    tl_cache.status = tl_cache.prepared_vm.PrepareChecked(
                        ptxTo->ToV2Transaction(), lotus::v2::DefaultTxProfile,
                        chain, *m_resolved_coins, kDefaultVmCost,
                        prep_err, &precomputed_ids);
                }
            }
            if (tl_cache.status != lotus::v2::SigningPreparationStatus::Ready) {
                return std::make_pair(ScriptError::EVAL_FALSE,
                                      make_debug_str());
            }
            v2tx_ptr = &tl_cache.prepared_vm.Invocation(0, 0).tx;
            prepared_vm_ptr = &tl_cache.prepared_vm;
        } else {
            fallback_resolved.resize(ptxTo->vin.size());
            if (ptxTo->vin[nIn].nFlags == 1 && nIn < fallback_resolved.size()) {
                fallback_resolved[nIn] = m_tx_out.ToV2Output();
            }
            lotus::v2::IdentityDigests precomputed_ids{};
            extract_known_v2_ids(precomputed_ids);
            std::string prep_err;
            if (local_prepared_vm.PrepareChecked(
                    ptxTo->ToV2Transaction(), lotus::v2::DefaultTxProfile,
                    (m_v2_chain_id ? *m_v2_chain_id : GetActiveV2ChainId()),
                    fallback_resolved, kDefaultVmCost,
                    prep_err, &precomputed_ids) !=
                lotus::v2::SigningPreparationStatus::Ready) {
                return std::make_pair(ScriptError::EVAL_FALSE,
                                      make_debug_str());
            }
            v2tx_ptr = &local_prepared_vm.Invocation(0, 0).tx;
            prepared_vm_ptr = &local_prepared_vm;
        }

        struct NativeSignatureCacheContext {
            SignatureCache &cache;
            bool store;
        } signature_cache_context{*m_signature_cache, cacheStore};
        [[maybe_unused]] const lotus::v2::VmSignatureVerifier signature_verifier{
            &signature_cache_context,
            [](void *opaque, std::span<const uint8_t> key,
               std::span<const uint8_t> signature,
               const lotus::v2::Hash &message, bool mint) {
                using lotus::v2::SignatureStatus;
                // Preserve precise encoding failures before consulting a cache.
                if (key.size() != 32 ||
                    !(signature.size() == 64 ||
                      (signature.size() == 65 && !mint &&
                       (signature[64] == 1 || signature[64] == 2)))) {
                    return lotus::v2::VerifyBip340Signature(
                        key, signature, message, mint);
                }
                auto &context = *static_cast<NativeSignatureCacheContext *>(opaque);
                uint256 entry;
                context.cache.ComputeBip340Entry(entry, message, signature,
                                                 key, mint);
                if (context.cache.Get(entry, !context.store)) {
                    return SignatureStatus::Valid;
                }
                const auto status = lotus::v2::VerifyBip340Signature(
                    key, signature, message, mint);
                if (status == SignatureStatus::Valid && context.store) {
                    context.cache.Set(entry);
                }
                return status;
            }};

        const lotus::v2::Transaction &v2tx = *v2tx_ptr;
        lotus::v2::PreparedVmTransaction &prepared_vm = *prepared_vm_ptr;
        const lotus::v2::ResolvedCoins &resolved =
            m_resolved_coins ? *m_resolved_coins : fallback_resolved;

        if (ptxTo->vin[nIn].nFlags == 1) {
            if (nIn >= resolved.size() || !resolved[nIn].has_value()) {
                return std::make_pair(ScriptError::EVAL_FALSE,
                                      make_debug_str());
            }
            const lotus::v2::Output &v2out = *resolved[nIn];
            if (v2out.legacy_script) {
                return CheckLegacyBridgeInput(prepared_vm.Signing(),
                                              CTxOut::FromV2Output(v2out),
                                              make_debug_str);
            }
            if (ptxTo->vin[nIn].nPathIndex >= v2out.paths.size()) {
                return std::make_pair(ScriptError::EVAL_FALSE,
                                      make_debug_str());
            }
            const auto &path = v2out.paths[ptxTo->vin[nIn].nPathIndex];
            if (path.size() != ptxTo->vin[nIn].vWitnesses.size()) {
                return std::make_pair(ScriptError::EVAL_FALSE,
                                      make_debug_str());
            }
            for (size_t j = 0; j < path.size(); ++j) {
                const auto &w = ptxTo->vin[nIn].vWitnesses[j];
                auto ctx = prepared_vm.Invocation(nIn, j, {}, m_sig_collector);
                ctx.effects = &records;
                ctx.signature_verifier = &signature_verifier;
                const lotus::v2::VmChargedResult vm_res =
                    lotus::v2::EvaluateVmCharged(
                        w.script, w.arguments, kDefaultVmProfile,
                        prepared_vm.Cost(),
                        static_cast<uint16_t>(v2tx.inputs.size()),
                        static_cast<uint16_t>(v2tx.outputs.size()), &ctx);
                if ((vm_res.invocation.status != lotus::v2::VmStatus::Success &&
                     vm_res.invocation.status !=
                         lotus::v2::VmStatus::AutomaticSuccess) ||
                    !vm_res.charged) {
                    return std::make_pair(ScriptError::WITNESS_FAILED,
                                          make_debug_str() +
                                              WitnessFailure(j, vm_res));
                }
            }
            return std::nullopt;
        }

        // Mint input (nFlags == 3)
        if (ptxTo->vin[nIn].vWitnesses.size() != 1) {
            return std::make_pair(ScriptError::EVAL_FALSE, make_debug_str());
        }
        const lotus::v2::Hash32 &token_id = v2tx.inputs[nIn].prev_txid;
        __uint128_t in_tokens = 0;
        __uint128_t out_tokens = 0;
        // The read coins after the inputs' coins are not spent: they take no
        // part in the mint.
        for (const auto &rc :
             std::span(resolved).first(
                 std::min(resolved.size(), v2tx.inputs.size()))) {
            if (rc.has_value() && rc->HasToken() && rc->token_id == token_id) {
                in_tokens += rc->value;
            }
        }
        for (const auto &out : v2tx.outputs) {
            if (out.HasToken() && out.token_id == token_id) {
                out_tokens += out.value;
            }
        }
        if (out_tokens <= in_tokens) {
            return std::make_pair(ScriptError::EVAL_FALSE, make_debug_str());
        }
        const __uint128_t amount = out_tokens - in_tokens;
        lotus::v2::PositiveDelta delta{};
        for (size_t b = 0; b < delta.size(); ++b) {
            delta[b] = static_cast<uint8_t>(amount >> (8 * b));
        }
        const auto &w = ptxTo->vin[nIn].vWitnesses[0];
        auto ctx = prepared_vm.Invocation(nIn, 0, delta, m_sig_collector);
        ctx.effects = &records;
        ctx.signature_verifier = &signature_verifier;
        const lotus::v2::VmChargedResult vm_res =
            lotus::v2::EvaluateVmCharged(
                w.script, w.arguments, kDefaultVmProfile, prepared_vm.Cost(),
                static_cast<uint16_t>(v2tx.inputs.size()),
                static_cast<uint16_t>(v2tx.outputs.size()), &ctx);
        if ((vm_res.invocation.status != lotus::v2::VmStatus::Success &&
             vm_res.invocation.status !=
                 lotus::v2::VmStatus::AutomaticSuccess) ||
            !vm_res.charged) {
            return std::make_pair(ScriptError::WITNESS_FAILED,
                                  make_debug_str() +
                                      WitnessFailure(0, vm_res));
        }
        return std::nullopt;
    }
    const CachingTransactionSignatureChecker checker(
        ptxTo, nIn, m_tx_out.nValue, cacheStore, *m_signature_cache, txdata,
        ((nFlags & SCRIPT_VERIFY_NULLFAIL) != 0) ? m_sig_collector : nullptr);
    return RunLegacyScript(scriptSig, m_tx_out.scriptPubKey, checker,
                           make_debug_str);
}

// The legacy interpreter run of an input: a legacy input, or a v7 input
// spending a legacy P2SH coin (with the bridge's scriptSig and checker).
// Its sigchecks count toward the transaction and block limits alike.
std::optional<std::pair<ScriptError, std::string>>
CScriptCheck::RunLegacyScript(
    const CScript &scriptSig, const CScript &scriptPubKey,
    const BaseSignatureChecker &checker,
    const std::function<std::string()> &make_debug_str) {
    ScriptError error{ScriptError::UNKNOWN};
    if (!VerifyScript(scriptSig, scriptPubKey, nFlags, checker,
                      metrics, &error)) {
        return std::make_pair(error, make_debug_str());
    }
    if ((pTxLimitSigChecks &&
         !pTxLimitSigChecks->consume_and_check(metrics.nSigChecks)) ||
        (pBlockLimitSigChecks &&
         !pBlockLimitSigChecks->consume_and_check(metrics.nSigChecks))) {
        // we can't assign a meaningful script error (since the script
        // succeeded), but remove the ScriptError::OK which could be
        // misinterpreted.
        return std::make_pair(ScriptError::SIGCHECKS_LIMIT_EXCEEDED,
                              make_debug_str());
    }
    return std::nullopt;
}

ValidationCache::ValidationCache(const size_t script_execution_cache_bytes,
                                 const size_t signature_cache_bytes)
    : m_signature_cache{signature_cache_bytes} {
    // Setup the salted hasher
    uint256 nonce = GetRandHash();
    // We want the nonce to be 64 bytes long to force the hasher to process
    // this chunk, which makes later hash computations more efficient. We
    // just write our 32-byte entropy twice to fill the 64 bytes.
    m_script_execution_cache_hasher.Write(nonce.begin(), 32);
    m_script_execution_cache_hasher.Write(nonce.begin(), 32);

    const auto [num_elems, approx_size_bytes] =
        m_script_execution_cache.setup_bytes(script_execution_cache_bytes);
    LogInfoEvent(
        BCLog::ALL, "script_execution_cache_initialized",
        "Using {cache_allocated_mib} MiB out of {cache_requested_mib} MiB requested for script execution cache, able to store {cache_capacity} elements")
        .Field(BCLog::LogField::CacheAllocatedMiB, approx_size_bytes >> 20)
        .Field(BCLog::LogField::CacheRequestedMiB,
               script_execution_cache_bytes >> 20)
        .Field(BCLog::LogField::CacheCapacity, num_elems);
}

bool CheckInputScripts(const CTransaction &tx, TxValidationState &state,
                       const CCoinsViewCache &inputs, const uint32_t flags,
                       bool sigCacheStore, bool scriptCacheStore,
                       const PrecomputedTransactionData &txdata,
                       ValidationCache &validation_cache, int &nSigChecksOut,
                       TxSigCheckLimiter &txLimitSigChecks,
                       CheckInputsLimiter *pBlockLimitSigChecks,
                       std::vector<CScriptCheck> *pvChecks,
                       const std::vector<Coin> *read_coins) {
    AssertLockHeld(cs_main);
    assert(!tx.IsCoinBase());
    assert(!read_coins || read_coins->size() == tx.vread.size());

    if (pvChecks) {
        pvChecks->reserve(tx.vin.size());
    }

    // First check if script executions have been cached with the same flags.
    // Note that this assumes that the inputs provided are correct (ie that the
    // transaction hash which is in tx's prevouts properly commits to the
    // scriptPubKey in the inputs view of that transaction).
    ScriptCacheKey hashCacheEntry(
        tx, flags, validation_cache.ScriptExecutionCacheHasher());
    ScriptCacheElement elem(hashCacheEntry, 0);
    bool found_in_cache = validation_cache.m_script_execution_cache.get(
        elem, /*erase=*/!scriptCacheStore);
    node::CountValidationCacheLookup(/*script_execution=*/true, found_in_cache);
    nSigChecksOut = elem.nSigChecks;
    if (found_in_cache) {
        if (!txLimitSigChecks.consume_and_check(nSigChecksOut) ||
            (pBlockLimitSigChecks &&
             !pBlockLimitSigChecks->consume_and_check(nSigChecksOut))) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "too-many-sigchecks");
        }
        return true;
    }

    int nSigChecksTotal = 0;
    std::shared_ptr<V2DeferredTxChecks> deferred;
    if (tx.nVersion == 7) {
        deferred = std::make_shared<V2DeferredTxChecks>(tx);
    }

    const bool has_v2_input = std::any_of(
        tx.vin.begin(), tx.vin.end(),
        [](const CTxIn &in) { return in.nFlags == 1 || in.nFlags == 3; });
    std::shared_ptr<CScriptCheck::V2ResolvedCoins> resolved_coins;
    if (has_v2_input) {
        resolved_coins =
            std::make_shared<CScriptCheck::V2ResolvedCoins>(tx.vin.size());
        for (size_t j = 0; j < tx.vin.size(); ++j) {
            if (tx.vin[j].nFlags == 3) {
                (*resolved_coins)[j] = std::nullopt;
                continue;
            }
            const Coin &c = inputs.AccessCoin(tx.vin[j].prevout);
            assert(!c.IsSpent());
            (*resolved_coins)[j] = c.GetTxOut().ToV2Output();
        }
        // The read coins follow the inputs' coins. The caller checked each
        // with Consensus::CheckReadCoin, in `read_coins` or in this view.
        for (size_t r = 0; r < tx.vread.size(); ++r) {
            const Coin &c =
                read_coins ? (*read_coins)[r] : inputs.AccessCoin(tx.vread[r]);
            if (c.IsSpent()) {
                return state.Invalid(TxValidationResult::TX_MISSING_INPUTS,
                                     "bad-txns-read-missing");
            }
            resolved_coins->push_back(c.GetTxOut().ToV2Output());
        }
    }

    for (size_t i = 0; i < tx.vin.size(); i++) {
        CTxOut prev_txout;
        if (tx.vin[i].nFlags != 3) {
            const COutPoint &prevout = tx.vin[i].prevout;
            const Coin &coin = inputs.AccessCoin(prevout);
            assert(!coin.IsSpent());
            prev_txout = coin.GetTxOut();
        }

        // We very carefully only pass in things to CScriptCheck which are
        // clearly committed to by tx's hash. This provides a sanity
        // check that our caching is not introducing consensus failures through
        // additional data in, eg, the coins being spent being checked as a part
        // of CScriptCheck.

        // Verify signature
        CScriptCheck check(prev_txout, tx, validation_cache.m_signature_cache,
                           i, flags, sigCacheStore, txdata, &txLimitSigChecks,
                           pBlockLimitSigChecks, resolved_coins);
        check.SetV2Deferred(deferred);

        // If pvChecks is not null, defer the check execution to the caller.
        // The checks of a V2 transaction share its deferred checks: the one
        // that completes the last input runs the transaction's final rules,
        // so the caller may run them in any order and on any thread.
        if (pvChecks) {
            pvChecks->push_back(std::move(check));
            continue;
        }

        if (auto result = check(); result.has_value()) {
            // A failed deferred rule is a transaction-level consensus
            // failure, not a script error of this input.
            if (deferred) {
                if (auto reason = deferred->RuleFailure()) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                         *reason);
                }
            }
            // Compute flags without the optional standardness flags.
            // This differs from MANDATORY_SCRIPT_VERIFY_FLAGS as it contains
            // additional upgrade flags (see AcceptToMemoryPoolWorker variable
            // extraFlags).
            uint32_t mandatoryFlags =
                flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
            if (flags != mandatoryFlags) {
                // Check whether the failure was caused by a non-mandatory
                // script verification check. If so, ensure we return
                // NOT_STANDARD instead of CONSENSUS to avoid downstream users
                // splitting the network between upgraded and non-upgraded nodes
                // by banning CONSENSUS-failing data providers.
                CScriptCheck check2(prev_txout, tx,
                                    validation_cache.m_signature_cache, i,
                                    mandatoryFlags, sigCacheStore, txdata,
                                    nullptr, nullptr, resolved_coins);
                auto mandatory_result = check2();
                if (!mandatory_result.has_value()) {
                    return state.Invalid(
                        TxValidationResult::TX_NOT_STANDARD,
                        strprintf("non-mandatory-script-verify-flag (%s)",
                                  ScriptErrorString(result->first)),
                        result->second);
                }
                // If the second check failed, it failed due to a mandatory
                // script verification flag, but the first check might have
                // failed on a non-mandatory script verification flag.
                //
                // Avoid reporting a mandatory script check failure with a
                // non-mandatory error string by reporting the error from the
                // second check.
                result = mandatory_result;
            }

            // MANDATORY flag failures correspond to
            // TxValidationResult::TX_CONSENSUS.
            return state.Invalid(
                TxValidationResult::TX_CONSENSUS,
                strprintf("mandatory-script-verify-flag-failed (%s)",
                          ScriptErrorString(result->first)),
                result->second);
        }

        nSigChecksTotal += check.GetScriptExecutionMetrics().nSigChecks;
    }

    if (deferred && !pvChecks && !deferred->Run().Accepted()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             "deferred-checks-incomplete");
    }

    nSigChecksOut = nSigChecksTotal;

    // A transaction whose inputs staged deferred records is never cached:
    // its validity is only known with those records in hand, which a cache
    // hit would skip.
    const bool produced_records = deferred && deferred->Run().ProducedRecords();
    if (scriptCacheStore && !pvChecks && !produced_records) {
        // We executed all of the provided scripts, and were told to cache the
        // result. Do so now.
        validation_cache.m_script_execution_cache.insert(
            ScriptCacheElement{hashCacheEntry, nSigChecksTotal});
    }

    return true;
}

bool FatalError(Notifications &notifications, BlockValidationState &state,
                const std::string &strMessage,
                const bilingual_str &userMessage) {
    notifications.fatalError(strMessage, userMessage);
    return state.Error(strMessage);
}

void StopOnTreeStoreFailure(Notifications &notifications,
                            const V2StateCacheError &failure) {
    notifications.fatalError(failure.what());
}

/** Restore the UTXO in a Coin at a given COutPoint. */
DisconnectResult UndoCoinSpend(Coin &&undo, CCoinsViewCache &view,
                               const COutPoint &out) {
    bool fClean = true;

    if (view.HaveCoin(out)) {
        // Overwriting transaction output.
        fClean = false;
    }

    if (undo.GetHeight() == 0) {
        // Missing undo metadata (height and coinbase). Older versions included
        // this information only in undo records for the last spend of a
        // transactions' outputs. This implies that it must be present for some
        // other output of the same tx.
        const Coin &alternate = AccessByTxid(view, out.GetTxId());
        if (alternate.IsSpent()) {
            // Adding output for transaction without known metadata
            return DisconnectResult::FAILED;
        }

        // This is somewhat ugly, but hopefully utility is limited. This is only
        // useful when working from legacy on disck data. In any case, putting
        // the correct information in there doesn't hurt.
        const_cast<Coin &>(undo) = Coin(undo.GetTxOut(), alternate.GetHeight(),
                                        alternate.IsCoinBase());
    }

    // If the coin already exists as an unspent coin in the cache, then the
    // possible_overwrite parameter to AddCoin must be set to true. We have
    // already checked whether an unspent coin exists above using HaveCoin, so
    // we don't need to guess. When fClean is false, an unspent coin already
    // existed and it is an overwrite.
    view.AddCoin(out, std::move(undo), !fClean);

    return fClean ? DisconnectResult::OK : DisconnectResult::UNCLEAN;
}

/**
 * Undo the effects of this block (with given index) on the UTXO set represented
 * by coins. When FAILED is returned, view is left in an indeterminate state.
 */
DisconnectResult Chainstate::DisconnectBlock(const CBlock &block,
                                             const CBlockIndex *pindex,
                                             CCoinsViewCache &view) {
    AssertLockHeld(::cs_main);
    CBlockUndo blockUndo;
    if (!m_blockman.ReadBlockUndo(blockUndo, *pindex)) {
        LogErrorEvent(BCLog::ALL, "disconnect_undo_read_failed",
                      "DisconnectBlock(): failure reading undo data");
        return DisconnectResult::FAILED;
    }

    return ApplyBlockUndo(std::move(blockUndo), block, pindex, view);
}

DisconnectResult ApplyBlockUndo(CBlockUndo &&blockUndo, const CBlock &block,
                                const CBlockIndex *pindex,
                                CCoinsViewCache &view) {
    bool fClean = true;

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        LogErrorEvent(BCLog::ALL, "disconnect_block_undo_inconsistent",
                      "DisconnectBlock(): block and undo data inconsistent");
        return DisconnectResult::FAILED;
    }

    // First, restore inputs.
    for (size_t i = 1; i < block.vtx.size(); i++) {
        const CTransaction &tx = *(block.vtx[i]);
        CTxUndo &txundo = blockUndo.vtxundo[i - 1];
        if (txundo.vprevout.size() != tx.vin.size()) {
            LogErrorEvent(
                BCLog::ALL, "disconnect_transaction_undo_inconsistent",
                "DisconnectBlock(): transaction and undo data inconsistent");
            return DisconnectResult::FAILED;
        }

        for (size_t j = 0; j < tx.vin.size(); j++) {
            if (tx.vin[j].nFlags == 3) {
                continue;
            }
            const COutPoint &out = tx.vin[j].prevout;
            DisconnectResult res =
                UndoCoinSpend(std::move(txundo.vprevout[j]), view, out);
            if (res == DisconnectResult::FAILED) {
                return DisconnectResult::FAILED;
            }
            fClean = fClean && res != DisconnectResult::UNCLEAN;
        }
        // At this point, all of txundo.vprevout should have been moved out.
    }

    // Second, revert created outputs.
    for (const auto &ptx : block.vtx) {
        const CTransaction &tx = *ptx;
        const TxId &txid = tx.GetId();
        const bool is_coinbase = tx.IsCoinBase();

        // Check that all outputs are available and match the outputs in the
        // block itself exactly.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if (tx.vout[o].scriptPubKey.IsUnspendable()) {
                continue;
            }

            COutPoint out(txid, o);
            Coin coin;
            bool is_spent = view.SpendCoin(out, &coin);
            if (!is_spent || tx.vout[o] != coin.GetTxOut() ||
                uint32_t(pindex->nHeight) != coin.GetHeight() ||
                is_coinbase != coin.IsCoinBase()) {
                // transaction output mismatch
                fClean = false;
            }
        }
    }

    // Move best block pointer to previous block.
    view.SetBestBlock(block.hashPrevBlock);

    return fClean ? DisconnectResult::OK : DisconnectResult::UNCLEAN;
}

// Returns the script flags which should be checked for the block after
// the given block.
static uint32_t GetNextBlockScriptFlags(const CBlockIndex *pindex,
                                        const ChainstateManager &chainman) {
    const Consensus::Params &consensusparams = chainman.GetConsensus();

    uint32_t flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG |
                     SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                     SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
                     SCRIPT_VERIFY_STRICTENC | SCRIPT_ENABLE_SIGHASH_FORKID |
                     SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_NULLFAIL |
                     SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_CLEANSTACK |
                     SCRIPT_ENABLE_SCHNORR_MULTISIG |
                     SCRIPT_VERIFY_MINIMALDATA | SCRIPT_ENFORCE_SIGCHECKS;

    // We make sure this node will have replay protection during the next hard
    // fork.
    if (IsReplayProtectionEnabled(
            consensusparams, pindex,
            chainman.m_options.replay_protection_activation_time)) {
        flags |= SCRIPT_ENABLE_REPLAY_PROTECTION;
    }

    return flags;
}

static bool IsBIP30Repeat(const CBlockIndex &index) {
    return (index.nHeight == 91842 &&
            index.GetBlockHash() ==
                uint256S("0x00000000000a4d0a398161ffc163c503763"
                         "b1f4360639393e0e4c8e300e0caec")) ||
           (index.nHeight == 91880 &&
            index.GetBlockHash() ==
                uint256S("0x00000000000743f190a18c5577a3c2d2a1f"
                         "610ae9601ac046a38084ccb7cd721"));
}

/**
 * Apply the effects of this block (with given index) on the UTXO set
 * represented by coins. Validity checks that depend on the UTXO set are also
 * done; ConnectBlock() can fail if those validity checks fail (among other
 * reasons).
 */
bool Chainstate::ConnectBlock(const CBlock &block, BlockValidationState &state,
                              CBlockIndex *pindex, CCoinsViewCache &view,
                              BlockValidationOptions options, Amount *blockFees,
                              bool fJustCheck) {
    AssertLockHeld(cs_main);
    assert(pindex);

    const BlockHash block_hash{block.GetHash()};
    assert(*pindex->phashBlock == block_hash);

    const auto time_start{SteadyClock::now()};

    const CChainParams &params{m_chainman.GetParams()};
    const Consensus::Params &consensusParams = params.GetConsensus();

    // Check it again in case a previous version let a bad block in
    // NOTE: We don't currently (re-)invoke ContextualCheckBlock() or
    // ContextualCheckBlockHeader() here. This means that if we add a new
    // consensus rule that is enforced in one of those two functions, then we
    // may have let in a block that violates the rule prior to updating the
    // software, and we would NOT be enforcing the rule here. Fully solving
    // upgrade from one software version to the next after a consensus rule
    // change is potentially tricky and issue-specific.
    // Also, currently the rule against blocks more than 2 hours in the future
    // is enforced in ContextualCheckBlockHeader(); we wouldn't want to
    // re-enforce that rule here (at least until we make it impossible for
    // m_adjusted_time_callback() to go backward).
    if (!CheckBlock(block, state, consensusParams,
                    options.withCheckPoW(!fJustCheck)
                        .withCheckMerkleRoot(!fJustCheck))) {
        if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
            // We don't write down blocks to disk if they may have been
            // corrupted, so this should be impossible unless we're having
            // hardware problems.
            return FatalError(m_chainman.GetNotifications(), state,
                              "Corrupt block found indicating potential "
                              "hardware failure; shutting down");
        }
        LogErrorEvent(BCLog::ALL, "chain_check_block_failed",
                      "{source_function}: Consensus::CheckBlock: {reason}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
        return false;
    }

    // Verify that the view's current state corresponds to the previous block
    BlockHash hashPrevBlock =
        pindex->pprev == nullptr ? BlockHash() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());

    m_chainman.num_blocks_total++;

    // Special case for the genesis block, skipping connection of its
    // transactions (its coinbase is unspendable)
    if (block_hash == consensusParams.hashGenesisBlock) {
        RecordV2BlockState(block, block_hash, BlockHash(), 0, 0);
        if (!fJustCheck) {
            view.SetBestBlock(pindex->GetBlockHash());
        }

        return true;
    }

    bool fScriptChecks = true;
    if (!m_chainman.AssumedValidBlock().IsNull()) {
        // We've been configured with the hash of a block which has been
        // externally verified to have a valid history. A suitable default value
        // is included with the software and updated from time to time. Because
        // validity relative to a piece of software is an objective fact these
        // defaults can be easily reviewed. This setting doesn't force the
        // selection of any particular chain but makes validating some faster by
        // effectively caching the result of part of the verification.
        BlockMap::const_iterator it{
            m_blockman.m_block_index.find(m_chainman.AssumedValidBlock())};
        if (it != m_blockman.m_block_index.end()) {
            if (it->second.GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.m_best_header->GetAncestor(pindex->nHeight) ==
                    pindex &&
                m_chainman.m_best_header->nChainWork >=
                    m_chainman.MinimumChainWork()) {
                // This block is a member of the assumed verified chain and an
                // ancestor of the best header.
                // Script verification is skipped when connecting blocks under
                // the assumevalid block. Assuming the assumevalid block is
                // valid this is safe because block merkle hashes are still
                // computed and checked, Of course, if an assumed valid block is
                // invalid due to false scriptSigs this optimization would allow
                // an invalid chain to be accepted.
                // The equivalent time check discourages hash power from
                // extorting the network via DOS attack into accepting an
                // invalid block through telling users they must manually set
                // assumevalid. Requiring a software change or burying the
                // invalid block, regardless of the setting, makes it hard to
                // hide the implication of the demand. This also avoids having
                // release candidates that are hardly doing any signature
                // verification at all in testing without having to artificially
                // set the default assumed verified block further back. The test
                // against the minimum chain work prevents the skipping when
                // denied access to any chain at least as good as the expected
                // chain.
                fScriptChecks = (GetBlockProofEquivalentTime(
                                     *m_chainman.m_best_header, *pindex,
                                     *m_chainman.m_best_header,
                                     consensusParams) <= 60 * 60 * 24 * 5);
            }
        }
    }

    const auto time_1{SteadyClock::now()};
    m_chainman.time_check += time_1 - time_start;
    LogEvent(
        BCLog::BENCH, "validation_bench_sanity_checks",
        "    - Sanity checks: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_1 - time_start))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_check))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_check) /
                   m_chainman.num_blocks_total);

    // Do not allow blocks that contain transactions which 'overwrite' older
    // transactions, unless those are already completely spent. If such
    // overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance --
    // even after being sent to another address.
    // See BIP30, CVE-2012-1909, and http://r6.ca/blog/20120206T005236Z.html
    // for more information. This rule was originally applied to all blocks
    // with a timestamp after March 15, 2012, 0:00 UTC. Now that the whole
    // chain is irreversibly beyond that time it is applied to all blocks
    // except the two in the chain that violate it. This prevents exploiting
    // the issue against nodes during their initial block download.
    bool fEnforceBIP30 = !IsBIP30Repeat(*pindex);

    // Once BIP34 activated it was not possible to create new duplicate
    // coinbases and thus other than starting with the 2 existing duplicate
    // coinbase pairs, not possible to create overwriting txs. But by the time
    // BIP34 activated, in each of the existing pairs the duplicate coinbase had
    // overwritten the first before the first had been spent. Since those
    // coinbases are sufficiently buried it's no longer possible to create
    // further duplicate transactions descending from the known pairs either. If
    // we're on the known chain at height greater than where BIP34 activated, we
    // can save the db accesses needed for the BIP30 check.

    // BIP34 requires that a block at height X (block X) has its coinbase
    // scriptSig start with a CScriptNum of X (indicated height X).  The above
    // logic of no longer requiring BIP30 once BIP34 activates is flawed in the
    // case that there is a block X before the BIP34 height of 227,931 which has
    // an indicated height Y where Y is greater than X.  The coinbase for block
    // X would also be a valid coinbase for block Y, which could be a BIP30
    // violation.  An exhaustive search of all mainnet coinbases before the
    // BIP34 height which have an indicated height greater than the block height
    // reveals many occurrences. The 3 lowest indicated heights found are
    // 209,921, 490,897, and 1,983,702 and thus coinbases for blocks at these 3
    // heights would be the first opportunity for BIP30 to be violated.

    // The search reveals a great many blocks which have an indicated height
    // greater than 1,983,702, so we simply remove the optimization to skip
    // BIP30 checking for blocks at height 1,983,702 or higher.  Before we reach
    // that block in another 25 years or so, we should take advantage of a
    // future consensus change to do a new and improved version of BIP34 that
    // will actually prevent ever creating any duplicate coinbases in the
    // future.
    static constexpr int BIP34_IMPLIES_BIP30_LIMIT = 1983702;

    // There is no potential to create a duplicate coinbase at block 209,921
    // because this is still before the BIP34 height and so explicit BIP30
    // checking is still active.

    // The final case is block 176,684 which has an indicated height of
    // 490,897. Unfortunately, this issue was not discovered until about 2 weeks
    // before block 490,897 so there was not much opportunity to address this
    // case other than to carefully analyze it and determine it would not be a
    // problem. Block 490,897 was, in fact, mined with a different coinbase than
    // block 176,684, but it is important to note that even if it hadn't been or
    // is remined on an alternate fork with a duplicate coinbase, we would still
    // not run into a BIP30 violation.  This is because the coinbase for 176,684
    // is spent in block 185,956 in transaction
    // d4f7fbbf92f4a3014a230b2dc70b8058d02eb36ac06b4a0736d9d60eaa9e8781.  This
    // spending transaction can't be duplicated because it also spends coinbase
    // 0328dd85c331237f18e781d692c92de57649529bd5edf1d01036daea32ffde29.  This
    // coinbase has an indicated height of over 4.2 billion, and wouldn't be
    // duplicatable until that height, and it's currently impossible to create a
    // chain that long. Nevertheless we may wish to consider a future soft fork
    // which retroactively prevents block 490,897 from creating a duplicate
    // coinbase. The two historical BIP30 violations often provide a confusing
    // edge case when manipulating the UTXO and it would be simpler not to have
    // another edge case to deal with.

    // testnet3 has no blocks before the BIP34 height with indicated heights
    // post BIP34 before approximately height 486,000,000 and presumably will
    // be reset before it reaches block 1,983,702 and starts doing unnecessary
    // BIP30 checking again.
    assert(pindex->pprev);
    CBlockIndex *pindexBIP34height =
        pindex->pprev->GetAncestor(consensusParams.BIP34Height);
    // Only continue to enforce if we're below BIP34 activation height or the
    // block hash at that height doesn't correspond.
    fEnforceBIP30 =
        fEnforceBIP30 &&
        (!pindexBIP34height ||
         !(pindexBIP34height->GetBlockHash() == consensusParams.BIP34Hash));

    // Lotus V2 coinbases (nVersion == 7, nFlags == 2) commit to
    // COutPoint(TxId(hashPrevBlock), pindex->nHeight) in vin[0].prevout from
    // height 1, guaranteeing unique coinbase TxIDs without LevelDB cache-miss
    // lookups on every output. AddCoins below still enforces !possible_overwrite.
    const bool fV2UniqueCoinbase =
        !block.vtx.empty() && block.vtx[0]->nVersion == 7 &&
        !block.vtx[0]->vin.empty() && block.vtx[0]->vin[0].nFlags == 2 &&
        block.vtx[0]->vin[0].prevout ==
            COutPoint(TxId(hashPrevBlock),
                      static_cast<uint32_t>(pindex->nHeight));

    // TODO: Remove BIP30 checking from block height 1,983,702 on, once we have
    // a consensus change that ensures coinbases at those heights can not
    // duplicate earlier coinbases.
    if (!fV2UniqueCoinbase &&
        (fEnforceBIP30 || pindex->nHeight >= BIP34_IMPLIES_BIP30_LIMIT)) {
        const bool direct_tip =
            (m_coins_views &&
             (&view == &CoinsTip() ||
              (&view == m_coins_views->m_connect_block_view.get() &&
               view.GetCacheSize() == 0)));
        const bool db_empty = direct_tip && CoinsDB().IsKnownEmpty();
        const CCoinsViewCache &tip_view = CoinsTip();
        for (const auto &tx : block.vtx) {
            const TxId &txid = tx->GetId();
            for (size_t o = 0; o < tx->vout.size(); o++) {
                const COutPoint outpoint(txid, o);
                const bool exists =
                    db_empty ? tip_view.HaveCoinInCache(outpoint)
                             : (direct_tip ? tip_view.HaveCoin(outpoint)
                                           : view.HaveCoin(outpoint));
                if (exists) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                         "bad-txns-BIP30",
                                         "tried to overwrite transaction");
                }
            }
        }
    }

    // Enforce BIP68 (sequence locks).
    int nLockTimeFlags = 0;
    if (DeploymentActiveAt(*pindex, consensusParams,
                           Consensus::DEPLOYMENT_CSV)) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    const uint32_t flags = GetNextBlockScriptFlags(pindex->pprev, m_chainman);

    const auto time_2{SteadyClock::now()};
    m_chainman.time_forks += time_2 - time_1;
    LogEvent(
        BCLog::BENCH, "validation_bench_fork_checks",
        "    - Fork checks: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_2 - time_1))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_forks))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_forks) /
                   m_chainman.num_blocks_total);

    // Deterministic process-crash coverage pauses inside the real connection,
    // rather than inferring an in-flight operation from asynchronous logs.
    // Parameter interaction rejects this hidden option outside regtest.
    if (!fJustCheck && params.GetChainType() == ChainType::REGTEST &&
        gArgs.GetIntArg("-testblockconnectpauseheight", -1) == pindex->nHeight) {
        LogInfoEvent(BCLog::ALL, "validation_block_connect_test_paused",
                     "Pausing block connection at test height {height}")
            .Field(BCLog::LogField::Height, pindex->nHeight);
        LogInstance().Flush();
        while (!m_chainman.m_interrupt) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
        return state.Error("Block connection interrupted during test pause");
    }

    std::vector<int> prevheights;
    Amount nFees = Amount::zero();
    std::vector<lotus::v2::MonetaryOrdinaryTx> issuance_txs;
    // Linear cost of each transaction in block order.
    std::vector<std::optional<uint64_t>> issuance_costs;
    issuance_costs.reserve(block.vtx.size());
    for (const CTransactionRef &ptx : block.vtx) {
        issuance_costs.push_back(V2TransactionLinearCost(*ptx));
    }
    // The block's rules and its state are derived from its parent's state,
    // which is in memory unless the UTXO tree was flushed at another block
    // since.
    try {
        std::string state_error;
        if (!EnsureBlockState(pindex->pprev, state_error)) {
            return FatalError(
                m_chainman.GetNotifications(), state,
                strprintf("Block %s cannot be connected: the UTXO tree "
                          "state of its parent cannot be derived. %s",
                          pindex->GetBlockHash().ToString(), state_error));
        }
    } catch (const V2StateCacheError &error) {
        return FatalError(m_chainman.GetNotifications(), state, error.what());
    }
    // The script budget and the dust limit, before a coin is read or a
    // script runs. The parent's committed state fixes the dust limit.
    {
        uint64_t dust_limit;
        try {
            dust_limit = V2DustLimitAfter(pindex->pprev->GetBlockHash(),
                                          uint64_t(pindex->pprev->nHeight));
        } catch (const V2StateCacheError &failure) {
            return FatalError(m_chainman.GetNotifications(), state,
                              failure.what());
        } catch (const std::runtime_error &failure) {
            return state.Error(failure.what());
        }
        if (!CheckBlockScriptCostAndDust(
                block, m_blockman.NextBlockSizeLimit(pindex->pprev).limit,
                dust_limit, state)) {
            return false;
        }
    }
    int nInputs = 0;

    // A block may do one signature check for every 141 bytes of the block
    // size limit that applies to it, whatever its own size. The limit comes
    // from the block's own earlier blocks, so every node computes the same
    // budget. The per-block script budget hangs here too: it is 2 cost
    // units for each byte of this same limit.
    CheckInputsLimiter nSigChecksBlockLimiter(MaxBlockSigChecks(
        m_blockman.NextBlockSizeLimit(pindex->pprev).limit));

    std::vector<TxSigCheckLimiter> nSigChecksTxLimiters;
    nSigChecksTxLimiters.resize(block.vtx.size() - 1);

    const bool use_async_script_pipeline =
        (g_active_script_pipeline != nullptr && !fJustCheck &&
         g_active_script_pipeline->current_block != nullptr);
    CBlockUndo blockundo_local;
    std::shared_ptr<CBlockUndo> blockundo_shared;
    if (use_async_script_pipeline) {
        blockundo_shared = std::make_shared<CBlockUndo>();
    }
    CBlockUndo &blockundo =
        blockundo_shared ? *blockundo_shared : blockundo_local;
    blockundo.vtxundo.resize(block.vtx.size() - 1);

    view.Reserve(view.GetCacheSize() + block.vtx.size() * 2 + 16);

    const bool direct_coinstip = (m_coins_views && &view == &CoinsTip());
    size_t added_tx_count = 0;
    size_t added_partial_out_count = 0;
    size_t spent_tx_count = 0;
    size_t spent_partial_in_count = 0;
    bool commit_direct_tip = false;

    // When mutating CoinsTip() directly (bypassing m_connect_block_view), any
    // failure path must restore CoinsTip() to its exact pre-block state
    // (including FRESH/DIRTY invariants and BestBlock) in reverse order of
    // mutation.
    struct DirectTipRollbackGuard {
        bool enabled;
        bool &committed;
        CCoinsViewCache &view;
        const CBlock &block;
        const CBlockUndo &blockundo;
        const BlockHash &hashPrevBlock;
        size_t &added_tx_count;
        size_t &added_partial_out_count;
        size_t &spent_tx_count;
        size_t &spent_partial_in_count;

        ~DirectTipRollbackGuard() {
            if (!enabled || committed) {
                return;
            }
            // 1. Restore all inputs spent so far. Copy coins (do not move) so
            // any shared blockundo handed to an async pipeline remains valid.
            for (size_t i = 0; i < spent_tx_count; ++i) {
                const CTransaction &tx = *block.vtx[i + 1];
                const CTxUndo &txundo = blockundo.vtxundo[i];
                for (size_t j = 0; j < tx.vin.size(); ++j) {
                    if (tx.vin[j].nFlags == 3 || txundo.vprevout[j].IsSpent()) {
                        continue;
                    }
                    view.AddCoin(tx.vin[j].prevout, Coin(txundo.vprevout[j]),
                                 /*possible_overwrite=*/false);
                }
            }
            if (spent_partial_in_count > 0) {
                const CTransaction &tx = *block.vtx[spent_tx_count + 1];
                const CTxUndo &txundo = blockundo.vtxundo[spent_tx_count];
                for (size_t j = 0; j < spent_partial_in_count; ++j) {
                    if (tx.vin[j].nFlags == 3 || txundo.vprevout[j].IsSpent()) {
                        continue;
                    }
                    view.AddCoin(tx.vin[j].prevout, Coin(txundo.vprevout[j]),
                                 /*possible_overwrite=*/false);
                }
            }
            // 2. Remove all outputs added so far.
            for (size_t i = 0; i < added_tx_count; ++i) {
                const CTransaction &tx = *block.vtx[i];
                const TxId &txid = tx.GetId();
                for (size_t o = 0; o < tx.vout.size(); ++o) {
                    if (tx.vout[o].IsNull() ||
                        tx.vout[o].scriptPubKey.IsUnspendable()) {
                        continue;
                    }
                    const bool ok = view.SpendCoin(COutPoint(txid, o));
                    Assume(ok);
                }
            }
            if (added_partial_out_count > 0) {
                const CTransaction &tx = *block.vtx[added_tx_count];
                const TxId &txid = tx.GetId();
                for (size_t o = 0; o < added_partial_out_count; ++o) {
                    if (tx.vout[o].IsNull() ||
                        tx.vout[o].scriptPubKey.IsUnspendable()) {
                        continue;
                    }
                    const bool ok = view.SpendCoin(COutPoint(txid, o));
                    Assume(ok);
                }
            }
            view.SetBestBlock(hashPrevBlock);
        }
    } direct_tip_rollback{direct_coinstip,        commit_direct_tip,
                          view,                   block,
                          blockundo,              hashPrevBlock,
                          added_tx_count,         added_partial_out_count,
                          spent_tx_count,         spent_partial_in_count};

    // What a fee buys in this block: fixed by the parent's committed state.
    lotus::v2::RentRate rent{};
    try {
        rent = RentRateOfBlock(pindex);
    } catch (const V2StateCacheError &failure) {
        return FatalError(m_chainman.GetNotifications(), state, failure.what());
    } catch (const std::runtime_error &failure) {
        return state.Error(failure.what());
    }
    // Add all outputs
    try {
        for (; added_tx_count < block.vtx.size(); ++added_tx_count) {
            const CTransaction &tx = *block.vtx[added_tx_count];
            const bool fCoinbase = tx.IsCoinBase();
            const TxId &txid = tx.GetId();
            // The fee is known once the inputs are spent, below; a coin
            // starts with the terms of a transaction that paid none.
            const lotus::v2::CoinTerms unpaid = CoinTermsOf(
                tx, static_cast<uint64_t>(std::max(0, pindex->nHeight)),
                Amount::zero(), rent);
            added_partial_out_count = 0;
            for (; added_partial_out_count < tx.vout.size();
                 ++added_partial_out_count) {
                view.AddCoin(
                    COutPoint(txid, added_partial_out_count),
                    Coin(tx.vout[added_partial_out_count], pindex->nHeight,
                         fCoinbase, unpaid.fee_per_output,
                         unpaid.expiration_height),
                    fCoinbase);
            }
        }
        added_partial_out_count = 0;
    } catch (const std::logic_error &e) {
        // This error will be thrown from AddCoin if we try to connect a block
        // containing duplicate transactions. Such a thing should normally be
        // caught early nowadays (due to ContextualCheckBlock's CTOR
        // enforcement) however some edge cases can escape that:
        // - ContextualCheckBlock does not get re-run after saving the block to
        // disk, and older versions may have saved a weird block.
        // - its checks are not applied to pre-CTOR chains, which we might visit
        // with checkpointing off.
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "tx-duplicate", "tried to overwrite transaction");
    }

    if (block.vtx.size() > 8 && (!m_coins_views || !CoinsDB().IsKnownEmpty())) {
        std::vector<COutPoint> block_spent_outpoints;
        block_spent_outpoints.reserve(block.vtx.size() * 2);
        for (size_t i = 1; i < block.vtx.size(); ++i) {
            for (const auto &in : block.vtx[i]->vin) {
                if (in.nFlags != 3 && !view.HaveCoinInCache(in.prevout)) {
                    block_spent_outpoints.push_back(in.prevout);
                }
            }
            for (const auto &read : block.vtx[i]->vread) {
                if (!view.HaveCoinInCache(read)) {
                    block_spent_outpoints.push_back(read);
                }
            }
        }
        if (!block_spent_outpoints.empty()) {
            view.PrefetchOutpointsAsync(block_spent_outpoints);
        }
    }

    struct PendingBlockTxCheck {
        size_t tx_index;
        ScriptCacheKey cache_key;
    };
    std::vector<PendingBlockTxCheck> pending_script_txs;
    std::vector<int> prevalidated_overlay_sigchecks;
    // When the block is exactly the mempool's overlay, the node has already
    // applied every one of its transactions, one at a time as each arrived,
    // with the code that applies a block's. The block's tree is then the
    // overlay's (the block's coinbase coins enter with its child, not with
    // it), and each transaction's sigcheck count is read from the overlay
    // while the script cache still holds the transaction under this block's
    // flags.
    V2PreparedBlockState prepared_state;
    bool state_from_overlay = false;
    if (m_mempool && !block.vtx.empty() && pindex->pprev != nullptr) {
        TRY_LOCK(m_mempool->cs, lock_mempool);
        if (lock_mempool) {
            lotus::v2::Hash prev_id{};
            std::memcpy(prev_id.data(), hashPrevBlock.begin(), 32);
            const auto &mgr = m_mempool->GetMerklixOverlay();
            const auto &spec = mgr.GetSpeculativeOverlay();
            std::shared_ptr<const lotus::v2::SmtNode> base_utxo;
            lotus::v2::MonetaryState base_mon{};
            // What the block is built on: its parent's tree with the
            // parent's coinbase coins.
            bool has_snap = false;
            try {
                has_snap =
                    GetV2ChildBaseState(hashPrevBlock, base_utxo, base_mon);
            } catch (const V2StateCacheError &error) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  error.what());
            }
            if (mgr.IsAnchoredAt(
                    prev_id, uint64_t(pindex->nHeight),
                    uint64_t(pindex->pprev->GetMedianTimePast())) &&
                has_snap &&
                // The same tree, not the same object: a state read back
                // from the store is another object for the same tree.
                lotus::v2::SmtRoot(spec.GetBaseUtxoRoot()) ==
                    lotus::v2::SmtRoot(base_utxo) &&
                block.vtx.size() == spec.GetTxCount() + 1 &&
                !block.hashMerkleRoot.IsNull() &&
                block.hashMerkleRoot ==
                    ComputeV2TxRootFromSubtreeA(*block.vtx[0],
                                                spec.GetSubtreeARoot())) {
                try {
                    prepared_state = PrepareV2BlockState(
                        V2TemplateBaseStateOfOverlay(spec), *block.vtx[0],
                        block.nBits);
                    state_from_overlay = true;
                } catch (const V2StateCacheError &error) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      error.what());
                }

                if (!fJustCheck && fScriptChecks && block.vtx.size() > 1 &&
                    pindex->pprev->pprev != nullptr &&
                    GetNextBlockScriptFlags(pindex->pprev, m_chainman) ==
                        GetNextBlockScriptFlags(pindex->pprev->pprev,
                                                m_chainman)) {
                    const auto &ordered = spec.GetOrderedTxs();
                    if (ordered.size() == block.vtx.size() - 1) {
                        std::vector<int> sigchecks;
                        sigchecks.reserve(ordered.size());
                        size_t idx = 1;
                        bool all_match = true;
                        for (const auto &[_, oentry] : ordered) {
                            if (block.vtx[idx].get() != oentry.tx_ref.get() ||
                                oentry.sigchecks < 0) {
                                all_match = false;
                                break;
                            }
                            const auto entry = m_mempool->mapTx.find(block.vtx[idx]->GetId());
                            ScriptCacheKey cached_key(*block.vtx[idx], flags,
                                m_chainman.m_validation_cache.ScriptExecutionCacheHasher());
                            ScriptCacheElement cached(cached_key, 0);
                            if (entry == m_mempool->mapTx.end() ||
                                (*entry)->GetSharedTx().get() != block.vtx[idx].get() ||
                                !m_chainman.m_validation_cache.m_script_execution_cache.get(cached, false) ||
                                cached.nSigChecks != oentry.sigchecks) {
                                all_match = false;
                                break;
                            }
                            sigchecks.push_back(int(oentry.sigchecks));
                            ++idx;
                        }
                        if (all_match) {
                            prevalidated_overlay_sigchecks =
                                std::move(sigchecks);
                        }
                    }
                }
            }
        }
    }
    if (fScriptChecks && block.vtx.size() > 1 &&
        prevalidated_overlay_sigchecks.empty()) {
        pending_script_txs.reserve(block.vtx.size() - 1);
    }

    size_t txIndex = 0;
    // nSigChecksRet may be accurate (found in cache) or 0 (checks were
    // deferred into Pass 2).
    int nSigChecksRet = 0;
    const bool fCacheResults = fJustCheck;
    const bool fEnforceSigCheck = flags & SCRIPT_ENFORCE_SIGCHECKS;
    const bool skip_empty_script_cache =
        !fCacheResults &&
        !m_chainman.m_validation_cache.HasScriptCacheEntries();
    // Read inputs: each read coin is found in the parent's coin set, so
    // before any of this block's spends (and among coins created below this
    // block). A transaction that reads has its scripts run with its inputs'
    // coins followed by its read coins (read_resolved, by tx index); one
    // that does not keeps its undo coins.
    std::vector<std::vector<Coin>> read_resolved;
    for (size_t t = 1; t < block.vtx.size() && state.IsValid(); ++t) {
        const CTransaction &tx = *block.vtx[t];
        if (tx.vread.empty()) {
            continue;
        }
        if (read_resolved.empty()) {
            read_resolved.resize(block.vtx.size() - 1);
        }
        std::vector<Coin> &coins = read_resolved[t - 1];
        coins.reserve(tx.vin.size() + tx.vread.size());
        coins.resize(tx.vin.size());
        for (const COutPoint &read : tx.vread) {
            const Coin &coin = view.AccessCoin(read);
            TxValidationState tx_state;
            if (!Consensus::CheckReadCoin(read, coin, pindex->nHeight,
                                          tx_state)) {
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              tx_state.GetRejectReason(),
                              tx_state.GetDebugMessage() + " in transaction " +
                                  tx.GetId().ToString());
                break;
            }
            coins.push_back(coin);
        }
    }
    // Filled in after the spends below; read only from then on.
    auto script_coins = [&](size_t t_idx) -> const std::vector<Coin> & {
        if (read_resolved.empty() || read_resolved[t_idx].empty()) {
            return blockundo.vtxundo[t_idx].vprevout;
        }
        return read_resolved[t_idx];
    };
    for (const auto &ptx : block.vtx) {
        if (!state.IsValid()) {
            break;
        }
        const CTransaction &tx = *ptx;
        const bool isCoinBase = tx.IsCoinBase();
        nInputs += tx.vin.size();

        // The following checks do not apply to the coinbase.
        if (isCoinBase) {
            continue;
        }

        // Spend inputs in a single CCoinsViewCache lookup per input, capturing
        // the spent Coin into blockundo.vtxundo[txIndex].vprevout for
        // CheckTxInputsFromSpentCoins, BIP68 prevheights, and Pass 2 parallel
        // script verification.
        CTxUndo &txundo = blockundo.vtxundo.at(txIndex);
        txundo.vprevout.resize(tx.vin.size());
        prevheights.resize(tx.vin.size());
        bool inputs_ok = true;
        for (size_t j = 0; j < tx.vin.size(); j++) {
            if (tx.vin[j].nFlags == 3) {
                txundo.vprevout[j] = MintInputCoin();
                prevheights[j] = 0;
                continue;
            }
            if (!view.SpendCoin(tx.vin[j].prevout, &txundo.vprevout[j])) {
                spent_partial_in_count = j;
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              "bad-txns-inputs-missingorspent",
                              "CheckTxInputs: inputs missing/spent in "
                              "transaction " +
                                  tx.GetId().ToString());
                inputs_ok = false;
                break;
            }
            prevheights[j] = InputHasNoRelativeLock(tx, tx.vin[j])
                                 ? 0
                                 : txundo.vprevout[j].GetHeight();
        }
        if (!inputs_ok) {
            break;
        }
        spent_tx_count = txIndex + 1;
        spent_partial_in_count = 0;

        {
            Amount txfee = Amount::zero();
            TxValidationState tx_state;
            if (!Consensus::CheckTxInputsFromSpentCoins(
                    tx, txundo.vprevout, tx_state, pindex->nHeight, txfee)) {
                // Any transaction validation failure in ConnectBlock is a block
                // consensus failure.
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              tx_state.GetRejectReason(),
                              tx_state.GetDebugMessage() + " in transaction " +
                                  tx.GetId().ToString());
                break;
            }
            const lotus::v2::CoinTerms terms = CoinTermsOf(
                tx, static_cast<uint64_t>(std::max(0, pindex->nHeight)),
                txfee, rent);
            if (terms.fee_per_output != 0) {
                const TxId txid = tx.GetId();
                for (size_t o = 0; o < tx.vout.size(); ++o) {
                    view.UpdateCoinFeeLifespan(COutPoint(txid, o),
                                               terms.fee_per_output,
                                               terms.expiration_height);
                }
            }
            if (!isCoinBase) {
                issuance_txs.push_back(V2OrdinaryAccounting(tx, txfee));
            }
            nFees += txfee;
        }

        // The fees of a block are not limited by MAX_MONEY: that limit is
        // on the totals of one transaction. The issuance rules sum
        // the fees in a wide integer (CheckV2BlockIssuance). nFees is an
        // Amount, whose sums stay pinned at 2^63 - 1 atoms instead of
        // wrapping. It is compared only with amounts of at most MAX_MONEY
        // (a coinbase's outputs), so a pinned total
        // decides every such comparison as the true total would.

        // Check that transaction is BIP68 final. BIP68 lock checks (as
        // opposed to nLockTime checks) must be in ConnectBlock because they
        // require the UTXO set.
        if (!SequenceLocks(tx, nLockTimeFlags, prevheights, *pindex)) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                          "bad-txns-nonfinal",
                          "contains a non-BIP68-final transaction " +
                              tx.GetHash().ToString());
            break;
        }

        if (!fEnforceSigCheck) {
            // Historically, there has been transactions with a very high
            // sigcheck count, so we need to disable this check for such
            // transactions.
            nSigChecksTxLimiters[txIndex] = TxSigCheckLimiter::getDisabled();
        }

        if (fScriptChecks) {
            if (!prevalidated_overlay_sigchecks.empty()) {
                nSigChecksRet = prevalidated_overlay_sigchecks[txIndex];
                if (!nSigChecksTxLimiters[txIndex].consume_and_check(
                        nSigChecksRet) ||
                    !nSigChecksBlockLimiter.consume_and_check(nSigChecksRet)) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                  "too-many-sigchecks", "");
                    break;
                }
            } else if (skip_empty_script_cache) {
                node::CountValidationCacheLookup(/*script_execution=*/true,
                                                 false);
                nSigChecksRet = 0;
                pending_script_txs.push_back({txIndex, {}});
            } else {
                ScriptCacheKey hashCacheEntry(
                    tx, flags,
                    m_chainman.m_validation_cache.ScriptExecutionCacheHasher());
                ScriptCacheElement elem(hashCacheEntry, 0);
                const bool script_cache_hit{
                    m_chainman.m_validation_cache.m_script_execution_cache.get(
                        elem, /*erase=*/!fCacheResults)};
                node::CountValidationCacheLookup(/*script_execution=*/true,
                                                 script_cache_hit);
                if (script_cache_hit) {
                    nSigChecksRet = elem.nSigChecks;
                    if (!nSigChecksTxLimiters[txIndex].consume_and_check(
                            nSigChecksRet) ||
                        !nSigChecksBlockLimiter.consume_and_check(
                            nSigChecksRet)) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                      "too-many-sigchecks", "");
                        break;
                    }
                } else {
                    nSigChecksRet = 0;
                    pending_script_txs.push_back({txIndex, hashCacheEntry});
                }
            }
        }

        txIndex++;
    }
    if (!read_resolved.empty() && state.IsValid()) {
        for (size_t t_idx = 0; t_idx < read_resolved.size(); ++t_idx) {
            if (read_resolved[t_idx].empty()) continue;
            const auto &spent = blockundo.vtxundo[t_idx].vprevout;
            std::copy(spent.begin(), spent.end(),
                      read_resolved[t_idx].begin());
        }
    }
    const auto time_3{SteadyClock::now()};
    m_chainman.time_connect += time_3 - time_2;
    LogEvent(
        BCLog::BENCH, "validation_bench_connect_txs",
        "      - Connect {count} transactions: {elapsed_ms:.2f}ms ({avg_ms_per_tx:.3f}ms/tx, {avg_ms_per_txin:.3f}ms/txin) [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::Count, block.vtx.size())
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_3 - time_2))
        .Field(BCLog::LogField::AvgMsPerTx,
               Ticks<MillisecondsDouble>(time_3 - time_2) / block.vtx.size())
        .Field(BCLog::LogField::AvgMsPerTxin,
               nInputs <= 1 ? 0.0
                            : Ticks<MillisecondsDouble>(time_3 - time_2) /
                                  (nInputs - 1))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_connect))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_connect) /
                   m_chainman.num_blocks_total);

    if (state.IsValid()) {
        // The claim and the burn of half the fees are checked against the
        // parent's committed monetary state. That needs no other state, so a
        // node that joined from a snapshot checks the blocks above its pivot
        // in full.
        const V2IssuanceResult issuance = CheckV2BlockIssuance(
            block, pindex->pprev, nullptr, issuance_txs, issuance_costs,
            m_blockman.NextBlockSizeLimit(pindex->pprev).limit);
        if (issuance.local_fault) {
            return state.Error(issuance.debug);
        }
        if (issuance.invalid) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                          issuance.reject_reason, issuance.debug);
        }
    }

    if (blockFees) {
        *blockFees = nFees;
    }

    // Private replay experiment. Serial measures the same preparation cost
    // without overlap. Capture the value once before dispatching workers.
    static const std::string_view undo_mode = [] {
        const char *mode = std::getenv("LOTUS_BENCH_UNDO_PREPARE");
        if (mode && std::string_view{mode} == "overlap") {
            return std::string_view{"overlap"};
        }
        if (mode && std::string_view{mode} == "serial") {
            return std::string_view{"serial"};
        }
        if (mode && std::string_view{mode} == "baseline") {
            return std::string_view{"baseline"};
        }
        return std::string_view{};
    }();
    std::optional<node::PreparedBlockUndo> prepared_undo;
    SteadyClock::duration undo_prepare_time{}, dispatch_time{};
    SteadyClock::duration executor_tail{};
    bool timed_parallel_join = false;
    bool attempted_prepare = false;
    // Pass 2: Static UTXO Dependency-Graph Multi-Core Parallel Script &
    // Batch Schnorr Signature Verification using blockundo.vtxundo[txIndex].
    //
    // A V2 transaction that needs the VM runs as one check per input on the
    // script check queue (phase 1 of its deferred checks); the check that
    // completes its last input runs its final rules (phase 2), so there is
    // no barrier across the block. Other transactions are verified whole by
    // the worker pool, concurrently with the queue. On any failure the
    // reported reason is the canonical one: that of the first failing
    // transaction in block order, as a sequential check reports it.
    if (fScriptChecks && state.IsValid() && !pending_script_txs.empty()) {
        CCheckQueueControl<CScriptCheck> control(m_chainman.GetCheckQueue());
        const size_t n_pending = pending_script_txs.size();
        // Per pending transaction: its deferred checks when it runs on the
        // queue, and one signature collector per input. Sized once, so the
        // checks may keep pointers to the collectors.
        std::vector<std::shared_ptr<V2DeferredTxChecks>> queued(n_pending);
        std::vector<std::vector<lotus::v2::BatchSigCollector>>
            queued_collectors(n_pending);
        std::vector<size_t> pool_ks;
        pool_ks.reserve(n_pending);
        for (size_t k = 0; k < n_pending; ++k) {
            const size_t t_idx = pending_script_txs[k].tx_index;
            const CTransaction &tx = *block.vtx[t_idx + 1];
            const std::vector<Coin> &resolved_inputs = script_coins(t_idx);
            if (tx.nVersion != 7 || tx.vin.empty() ||
                GetV2FastPathShape(tx, resolved_inputs)) {
                pool_ks.push_back(k);
                continue;
            }
            queued[k] = std::make_shared<V2DeferredTxChecks>(tx);
            queued_collectors[k].resize(tx.vin.size());
            control.Add(MakeV2InputChecks(
                tx, resolved_inputs, flags, fCacheResults,
                tx.GetPrecomputedData(),
                m_chainman.m_validation_cache.m_signature_cache,
                &nSigChecksTxLimiters[t_idx], &nSigChecksBlockLimiter,
                queued[k], queued_collectors[k]));
        }

        const size_t n_pool = pool_ks.size();
        const unsigned int hw_threads =
            std::max(1u, std::thread::hardware_concurrency());
        const size_t num_workers =
            (n_pool >= 2)
                ? std::min<size_t>(n_pool, static_cast<size_t>(hw_threads))
                : 1;
        std::vector<std::optional<ParallelTxScriptError>> tx_errors(n_pending);
        std::vector<int> tx_sigchecks(n_pending, 0);
        std::unique_ptr<bool[]> tx_produced(new bool[n_pending]());
        std::vector<lotus::v2::BatchSigCollector> worker_collectors(
            num_workers);
        std::atomic<size_t> next_p{0};
        std::atomic<size_t> min_failed_p{n_pool};

        auto worker_fn = [&](size_t tid) {
            lotus::v2::BatchSigCollector &local_sigs = worker_collectors[tid];
            while (true) {
                const size_t p = next_p.fetch_add(1, std::memory_order_relaxed);
                if (p >= n_pool ||
                    p > min_failed_p.load(std::memory_order_relaxed)) {
                    break;
                }
                const size_t k = pool_ks[p];
                const size_t t_idx = pending_script_txs[k].tx_index;
                const CTransaction &tx = *block.vtx[t_idx + 1];
                const std::vector<Coin> &resolved_inputs =
                    script_coins(t_idx);
                const PrecomputedTransactionData &txdata = tx.GetPrecomputedData();
                auto err = VerifyTxScriptsFromResolvedCoins(
                    tx, resolved_inputs, flags, fCacheResults, txdata,
                    m_chainman.m_validation_cache.m_signature_cache,
                    tx_sigchecks[k], nSigChecksTxLimiters[t_idx],
                    &nSigChecksBlockLimiter, &local_sigs, &tx_produced[k],
                    /*consensus_only=*/true);
                if (err.has_value()) {
                    tx_errors[k] = std::move(err);
                    size_t prev = min_failed_p.load(std::memory_order_relaxed);
                    while (p < prev &&
                           !min_failed_p.compare_exchange_weak(
                               prev, p, std::memory_order_relaxed)) {
                    }
                }
            }
        };

        if (auto *metrics{node::GetNodeMetrics()}; metrics && !fJustCheck) {
            metrics->script_check_transactions.Record(n_pending);
            metrics->script_check_workers.Record(num_workers);
        }
        if (n_pool > 0) {
            util::GetParallelRangeExecutor().Run(
                num_workers, 1, [&](size_t begin, size_t end) {
                    for (size_t tid = begin; tid < end; ++tid) worker_fn(tid);
                });
        }
        // Joins the queue: every queued check has run (or was skipped after
        // a failure) and its results are visible here.
        const auto queue_error = control.Complete();

        auto reject = [&](const ParallelTxScriptError &err) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                          err.reject_reason, err.debug_message);
        };
        // The canonical reason of a failed transaction: a sequential check,
        // with a fresh per-transaction sigcheck limit and without the block
        // limit (which depends on the order inputs ran in).
        auto sequential_error =
            [&](size_t k) -> std::optional<ParallelTxScriptError> {
            const size_t t_idx = pending_script_txs[k].tx_index;
            const CTransaction &tx = *block.vtx[t_idx + 1];
            int dummy_sigchecks = 0;
            TxSigCheckLimiter dummy_tx_limiter =
                fEnforceSigCheck ? TxSigCheckLimiter{}
                                 : TxSigCheckLimiter::getDisabled();
            TxSigCheckLimiter dummy_block_limiter =
                TxSigCheckLimiter::getDisabled();
            return VerifyTxScriptsFromResolvedCoins(
                tx, script_coins(t_idx), flags,
                /*cache_results=*/false, tx.GetPrecomputedData(),
                m_chainman.m_validation_cache.m_signature_cache,
                dummy_sigchecks, dummy_tx_limiter, &dummy_block_limiter,
                /*sig_collector=*/nullptr, /*produced_records=*/nullptr,
                /*consensus_only=*/true);
        };

        const bool pool_failed = min_failed_p.load() < n_pool;
        if (queue_error.has_value() || pool_failed) {
            // Pool transactions below the first pool failure all ran and
            // passed. A queued transaction that was not accepted failed, or
            // was skipped once the queue saw a failure: check it again.
            for (size_t k = 0; k < n_pending && state.IsValid(); ++k) {
                if (!queued[k]) {
                    if (tx_errors[k].has_value()) reject(*tx_errors[k]);
                    continue;
                }
                if (queued[k]->Run().Accepted()) {
                    continue;
                }
                if (auto err = sequential_error(k)) reject(*err);
            }
            if (state.IsValid() && queue_error.has_value()) {
                // Only the block sigcheck limit failed.
                state.Invalid(
                    BlockValidationResult::BLOCK_CONSENSUS,
                    strprintf("mandatory-script-verify-flag-failed (%s)",
                              ScriptErrorString(queue_error->first)),
                    queue_error->second);
            }
        }

        if (state.IsValid()) {
            // Optional block-scoped rules over the deferred records of the
            // block's V2 transactions, in block order. Only queued
            // transactions can carry records: fast-path scripts stage none
            // and transactions with records are never cached.
            std::vector<const lotus::v2::DeferredTxRun *> runs;
            for (const auto &d : queued) {
                if (d) runs.push_back(&d->Run());
            }
            std::string hook_error;
            if (!lotus::v2::RunDeferredBlockChecks(
                    lotus::v2::DeferredCheckRegistry::Consensus(), runs,
                    hook_error)) {
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              hook_error, "deferred block check");
            }
        }

        if (state.IsValid()) {
            lotus::v2::BatchSigCollector combined_sigs;
            for (auto &wc : worker_collectors) {
                combined_sigs.Merge(std::move(wc));
            }
            for (auto &per_tx : queued_collectors) {
                for (auto &c : per_tx) {
                    combined_sigs.Merge(std::move(c));
                }
            }
            if (!combined_sigs.Empty() && !combined_sigs.VerifyAll()) {
                for (size_t k = 0; k < n_pending && state.IsValid(); ++k) {
                    if (auto err = sequential_error(k)) reject(*err);
                }
                if (state.IsValid()) {
                    state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        strprintf("mandatory-script-verify-flag-failed (%s)",
                                  ScriptErrorString(ScriptError::EVAL_FALSE)),
                        "batch signature verification failed");
                }
            } else if (fCacheResults) {
                for (const auto &litem : combined_sigs.LegacyItems()) {
                    if (litem.store_in_cache) {
                        uint256 entry;
                        std::memcpy(entry.begin(), litem.cache_entry.data(), 32);
                        m_chainman.m_validation_cache.m_signature_cache.Set(
                            entry);
                    }
                }
            }
        }

        if (state.IsValid() && fCacheResults) {
            for (size_t k = 0; k < n_pending; ++k) {
                // Transactions that staged deferred records bypass the
                // script execution cache.
                const bool produced = queued[k]
                                          ? queued[k]->Run().ProducedRecords()
                                          : tx_produced[k];
                if (produced) continue;
                const int sigchecks =
                    queued[k] ? queued[k]->SigChecks() : tx_sigchecks[k];
                m_chainman.m_validation_cache.m_script_execution_cache.insert(
                    ScriptCacheElement{pending_script_txs[k].cache_key,
                                       sigchecks});
            }
        }
    }
    if (!state.IsValid()) {
        LogInfoEvent(BCLog::ALL, "block_validation_error",
                     "Block validation error: {reason}")
            .Field(BCLog::LogField::Reason, state);
        return false;
    }
    const auto time_4{SteadyClock::now()};
    m_chainman.time_verify += time_4 - time_2;
    LogEvent(
        BCLog::BENCH, "validation_bench_verify_txins",
        "    - Verify {count} txins: {elapsed_ms:.2f}ms ({avg_ms_per_txin:.3f}ms/txin) [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::Count, uint64_t(nInputs - 1))
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_4 - time_2))
        .Field(BCLog::LogField::AvgMsPerTxin,
               nInputs <= 1 ? 0.0
                            : Ticks<MillisecondsDouble>(time_4 - time_2) /
                                  (nInputs - 1))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_verify))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_verify) /
                   m_chainman.num_blocks_total);

    // The block's state is built once: here, unless the overlay had it. Its
    // root is checked against the header and the same state is committed
    // below.
    // The overlay is a local cache of the state the mempool's transactions
    // reach. A root from it that disagrees with the block's is a fault of
    // this node (an entry kept under a fee that is not the transaction's
    // gives a coin another lifespan, for one), not evidence against the
    // block: the state is then built again from the parent's state and the
    // block's transactions, and only that result decides. Where the block
    // index is checked the two are always compared.
    if (state_from_overlay &&
        (prepared_state.StateRoot() != block.hashStateRoot ||
         m_chainman.ShouldCheckBlockIndex())) {
        try {
            V2PreparedBlockState derived = PrepareV2BlockState(
                block, hashPrevBlock, uint64_t(pindex->nHeight),
                uint64_t(pindex->pprev->GetMedianTimePast()));
            if (derived.StateRoot() != prepared_state.StateRoot()) {
                LogPrintf("Local fault: the mempool overlay gives state root "
                          "%s for block %s, the block's transactions give "
                          "%s; using the latter\n",
                          prepared_state.StateRoot().ToString(),
                          pindex->GetBlockHash().ToString(),
                          derived.StateRoot().ToString());
                prepared_state = std::move(derived);
                state_from_overlay = false;
            }
        } catch (const V2StateCacheError &error) {
            return FatalError(m_chainman.GetNotifications(), state,
                              error.what());
        }
    }
    LogDebug(BCLog::BENCH, "    - State root from %s\n",
             state_from_overlay ? "the mempool overlay"
                                : "the block's transactions");
    if (!prepared_state) {
        try {
            prepared_state = PrepareV2BlockState(
                block, hashPrevBlock, uint64_t(pindex->nHeight),
                uint64_t(pindex->pprev->GetMedianTimePast()));
        } catch (const V2StateCacheError &error) {
            return FatalError(m_chainman.GetNotifications(), state,
                              error.what());
        }
    }
    const uint256 expectedStateRoot = prepared_state.StateRoot();
    // A null root means this node does not have the state of the parent
    // block, though it was there when this function began. That is a fault
    // of this node, not of the block, and the node cannot extend a block
    // whose state it does not have.
    if (expectedStateRoot.IsNull()) {
        return FatalError(
            m_chainman.GetNotifications(), state,
            strprintf("The UTXO tree state of block %s (height %d) is not "
                      "in memory, so block %s cannot be connected to it.",
                      hashPrevBlock.ToString(), pindex->nHeight - 1,
                      pindex->GetBlockHash().ToString()));
    }
    const bool requireStateRoot =
        !block.hashStateRoot.IsNull() ||
        !consensusParams.allowNullStateRoot ||
        gArgs.GetBoolArg("-strictstateroot", false);
    if (block.nHeaderVersion == lotus::v2::kHeaderVersion &&
        requireStateRoot &&
        block.hashStateRoot != expectedStateRoot) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-stateroot", "hashStateRoot mismatch");
    }

    if (fJustCheck) {
        return true;
    }

    try {
        prepared_state.Commit(pindex->GetBlockHash());
    } catch (const V2StateCacheError &error) {
        return FatalError(m_chainman.GetNotifications(), state, error.what());
    }

    const auto append_begin = undo_mode.empty() ? SteadyClock::time_point{}
                                               : SteadyClock::now();
    if (!m_blockman.WriteBlockUndo(blockundo, state, *pindex,
                                   prepared_undo ? &*prepared_undo : nullptr)) {
        return false;
    }
    if (!undo_mode.empty()) {
        const auto write_time = SteadyClock::now() - append_begin;
        LogEvent(
            BCLog::BENCH, "validation_bench_undo_prepare",
            "undo_prepare height={height} attempted={attempted} bytes={bytes} prep_ms={prep_ms:.6f} dispatch_including_prep_ms={dispatch_ms:.6f} parallel_join={parallel_join} caller_return_tail_ms={tail_ms:.6f} write_ms={write_ms:.6f}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::Attempted, attempted_prepare)
            .Field(BCLog::LogField::Bytes,
                   prepared_undo ? prepared_undo->payload.size() : size_t{0})
            .Field(BCLog::LogField::PrepMs,
                   Ticks<MillisecondsDouble>(undo_prepare_time))
            .Field(BCLog::LogField::DispatchMs,
                   Ticks<MillisecondsDouble>(dispatch_time))
            .Field(BCLog::LogField::ParallelJoin, timed_parallel_join)
            .Field(BCLog::LogField::TailMs,
                   Ticks<MillisecondsDouble>(executor_tail))
            .Field(BCLog::LogField::WriteMs,
                   Ticks<MillisecondsDouble>(write_time));
    }

    if (!use_async_script_pipeline && !pindex->IsValid(BlockValidity::SCRIPTS)) {
        pindex->RaiseValidity(BlockValidity::SCRIPTS);
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());
    commit_direct_tip = true;

    const auto time_5{SteadyClock::now()};
    m_chainman.time_index += time_5 - time_4;
    node::RecordBlockStage(node::BlockStage::CHECK, time_1 - time_start);
    node::RecordBlockStage(node::BlockStage::FORKS, time_2 - time_1);
    node::RecordBlockStage(node::BlockStage::CONNECT, time_3 - time_2);
    node::RecordBlockStage(node::BlockStage::VERIFY, time_4 - time_3);
    node::RecordBlockStage(node::BlockStage::INDEX, time_5 - time_4);
    LogEvent(
        BCLog::BENCH, "validation_bench_index_writing",
        "    - Index writing: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_5 - time_4))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_index))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_index) /
                   m_chainman.num_blocks_total);

    TRACE6(validation, block_connected, block_hash.data(), pindex->nHeight,
           block.vtx.size(), nInputs, nSigChecksRet,
           // in microseconds (µs)
           time_5 - time_start);

    return true;
}

CoinsCacheSizeState Chainstate::GetCoinsCacheSizeState() {
    AssertLockHeld(::cs_main);
    return this->GetCoinsCacheSizeState(
        m_coinstip_cache_size_bytes,
        m_mempool ? m_mempool->m_opts.max_size_bytes : 0);
}

CoinsCacheSizeState
Chainstate::GetCoinsCacheSizeState(size_t max_coins_cache_size_bytes,
                                   size_t max_mempool_size_bytes) {
    AssertLockHeld(::cs_main);
    // The held set, and what the policy keeps for it, share the mempool's
    // budget, so they take from the slack too.
    int64_t nMempoolUsage{0};
    if (m_mempool) {
        LOCK(m_mempool->cs);
        nMempoolUsage = m_mempool->DynamicMemoryUsageLocked() + m_mempool->HeldUsage() +
                        m_mempool->Policy().HeldRecordUsage();
    }
    // The tree nodes created since the UTXO tree was last flushed are
    // written, and let go, by the same flush as the coins.
    int64_t cacheSize =
        CoinsTip().DynamicMemoryUsage() +
        (m_coins_views->m_tree_store_dir.empty()
             ? 0
             : int64_t(GetBlockStateStoreInfo(m_coins_views->m_tree_store_dir)
                           .unflushed_bytes));
    int64_t nTotalSpace =
        max_coins_cache_size_bytes +
        std::max<int64_t>(int64_t(max_mempool_size_bytes) - nMempoolUsage, 0);

    //! No need to periodic flush if at least this much space still available.
    static constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES =
        10 * 1024 * 1024; // 10MB
    int64_t large_threshold = std::max(
        (9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE_BYTES);

    if (cacheSize > nTotalSpace) {
        LogInfoEvent(
            BCLog::ALL, "coins_cache_budget_exceeded",
            "Cache size ({cache_size_bytes}) exceeds total space ({cache_budget_bytes})")
            .Field(BCLog::LogField::CacheSizeBytes, cacheSize)
            .Field(BCLog::LogField::CacheBudgetBytes, nTotalSpace);
        return CoinsCacheSizeState::CRITICAL;
    } else if (cacheSize > large_threshold) {
        return CoinsCacheSizeState::LARGE;
    }
    return CoinsCacheSizeState::OK;
}

bool Chainstate::FlushStateToDisk(BlockValidationState &state,
                                  FlushStateMode mode, int nManualPruneHeight) {
    LOCK(cs_main);
    assert(this->CanFlushToDisk());
    std::set<int> setFilesToPrune;
    bool full_flush_completed = false;

    [[maybe_unused]] const size_t coins_count{CoinsTip().GetCacheSize()};
    [[maybe_unused]] const size_t coins_mem_usage{
        CoinsTip().DynamicMemoryUsage()};
    auto *const metrics{node::GetNodeMetrics()};
    if (metrics && this == &m_chainman.ActiveChainstate()) {
        metrics->utxo_cache_entries.Set(double(coins_count));
        metrics->utxo_cache_bytes.Set(double(coins_mem_usage));
    }

    try {
        {
            bool fFlushForPrune = false;

            CoinsCacheSizeState cache_state = GetCoinsCacheSizeState();
            LOCK(m_blockman.cs_LastBlockFile);
            if (m_blockman.IsPruneMode() &&
                (m_blockman.m_check_for_pruning || nManualPruneHeight > 0) &&
                m_chainman.m_blockman.m_blockfiles_indexed) {
                // Make sure we don't prune any of the prune locks bestblocks.
                // Pruning is height-based.
                int last_prune{m_chain.Height()};
                // prune lock that actually was the limiting factor, only used
                // for logging
                std::optional<std::string> limiting_lock;

                for (const auto &prune_lock : m_blockman.m_prune_locks) {
                    if (prune_lock.second.height_first ==
                        std::numeric_limits<int>::max()) {
                        continue;
                    }
                    // Remove the buffer and one additional block here to get
                    // actual height that is outside of the buffer
                    const int lock_height{prune_lock.second.height_first -
                                          PRUNE_LOCK_BUFFER - 1};
                    last_prune = std::max(1, std::min(last_prune, lock_height));
                    if (last_prune == lock_height) {
                        limiting_lock = prune_lock.first;
                    }
                }

                if (limiting_lock) {
                    LogEvent(BCLog::PRUNE, "prune_limited_by_lock",
                             "{name} limited pruning to height {height}")
                        .Field(BCLog::LogField::Name, limiting_lock.value())
                        .Field(BCLog::LogField::Height, last_prune);
                }

                if (nManualPruneHeight > 0) {
                    LOG_TIME_MILLIS_WITH_CATEGORY(
                        "find files to prune (manual)", BCLog::BENCH);
                    m_blockman.FindFilesToPruneManual(
                        setFilesToPrune,
                        std::min(last_prune, nManualPruneHeight), *this,
                        m_chainman);
                } else {
                    LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune",
                                                  BCLog::BENCH);
                    m_blockman.FindFilesToPrune(setFilesToPrune, last_prune,
                                                *this, m_chainman);
                    m_blockman.m_check_for_pruning = false;
                }
                if (!setFilesToPrune.empty()) {
                    fFlushForPrune = true;
                    if (!m_blockman.m_have_pruned) {
                        m_blockman.m_block_tree_db->WriteFlag(
                            "prunedblockfiles", true);
                        m_blockman.m_have_pruned = true;
                    }
                }
            }
            const auto nNow{NodeClock::now()};
            // The cache is large and we're within 10% and 10 MiB of the limit,
            // but we have time now (not in the middle of a block processing).
            bool fCacheLarge = mode == FlushStateMode::PERIODIC &&
                               cache_state >= CoinsCacheSizeState::LARGE;
            // The cache is over the limit, we have to write now.
            bool fCacheCritical = mode == FlushStateMode::IF_NEEDED &&
                                  cache_state >= CoinsCacheSizeState::CRITICAL;
            // It's been a while since we wrote the block index  and chain
            // state to disk. Do this frequently, so we don't need to
            // redownload or reindex after a crash.
            bool fPeriodicWrite =
                mode == FlushStateMode::PERIODIC && nNow >= m_next_write;
            // Combine all conditions that result in a write to disk.
            bool should_write = (mode == FlushStateMode::ALWAYS) ||
                                fCacheLarge || fCacheCritical ||
                                fPeriodicWrite || fFlushForPrune;
            // Write blocks, block index and best chain related state to disk.
            if (should_write) {
                // Ensure we can write block index
                if (!CheckDiskSpace(m_blockman.m_opts.blocks_dir)) {
                    return FatalError(m_chainman.GetNotifications(), state,
                                      "Disk space is too low!",
                                      _("Disk space is too low!"));
                }

                {
                    LOG_TIME_MILLIS_WITH_CATEGORY(
                        "write block and undo data to disk", BCLog::BENCH);

                    // First make sure all block and undo data is flushed to
                    // disk.
                    if (!m_blockman.FlushChainstateBlockFile(
                            m_chain.Height())) {
                        return FatalError(m_chainman.GetNotifications(), state,
                                          "Failed to flush block file",
                                          _("Failed to flush block file"));
                    }
                }
                // Then update all block file information (which may refer to
                // block and undo files).
                {
                    LOG_TIME_MILLIS_WITH_CATEGORY("write block index to disk",
                                                  BCLog::BENCH);

                    m_blockman.WriteBlockIndexDB();
                }

                if (!CoinsTip().GetBestBlock().IsNull()) {
                    // Typical Coin structures on disk are around 48 bytes in
                    // size. Pushing a new one to the database can cause it to
                    // be written twice (once in the log, and once in the
                    // tables). This is already an overestimation, as most will
                    // delete an existing entry or overwrite one. Still, use a
                    // conservative safety factor of 2.
                    if (!CheckDiskSpace(m_chainman.m_options.datadir,
                                        48 * 2 * 2 *
                                            CoinsTip().GetDirtyCount())) {
                        return FatalError(m_chainman.GetNotifications(), state,
                                          "Disk space is too low!",
                                          _("Disk space is too low!"));
                    }

                    // Flush the chainstate (which may refer to block index
                    // entries).
                    const auto empty_cache{(mode == FlushStateMode::ALWAYS) ||
                                           fCacheLarge || fCacheCritical};
                    const auto flush_start{SteadyClock::now()};
                    empty_cache ? CoinsTip().Flush() : CoinsTip().Sync();
                    // The coins first, then the tree of the block they are
                    // at. A node that stops between the two starts with a
                    // tree older than its coins and brings it forward from
                    // the blocks. A failure here fails the flush.
                    FlushBlockStateTree();
                    full_flush_completed = true;
                    if (metrics) {
                        metrics->utxo_flush_seconds.RecordDuration(
                            SteadyClock::now() - flush_start,
                            empty_cache ? 0 : 1);
                    }
                    TRACE5(utxocache, flush,
                           int64_t{Ticks<std::chrono::microseconds>(
                               SteadyClock::now() - nNow)},
                           uint32_t(mode), coins_count,
                           uint64_t(coins_mem_usage), fFlushForPrune);
                }

                // Finally remove any pruned files: after the coins and the
                // tree were written, so that neither is left at a block
                // whose successors were just removed.
                if (fFlushForPrune) {
                    LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files",
                                                  BCLog::BENCH);

                    m_blockman.UnlinkPrunedFiles(setFilesToPrune);
                    node::PublishChainTipSnapshot(m_chainman, m_mempool);
                }
            }

            if (should_write || m_next_write == NodeClock::time_point::max()) {
                constexpr auto range{DATABASE_WRITE_INTERVAL_MAX -
                                     DATABASE_WRITE_INTERVAL_MIN};
                m_next_write = FastRandomContext().rand_uniform_delay(
                    NodeClock::now() + DATABASE_WRITE_INTERVAL_MIN, range);
            }
        }

        if (full_flush_completed && m_chainman.m_options.signals) {
            // Update best block in wallet (so we can detect restored wallets).
            m_chainman.m_options.signals->ChainStateFlushed(
                this->GetRole(), m_chain.GetLocator());
        }
    } catch (const V2StateCacheError &e) {
        // Also at shutdown, where nothing above this catches it.
        return FatalError(m_chainman.GetNotifications(), state,
                          std::string("System error while flushing: ") +
                              e.what());
    } catch (const std::runtime_error &e) {
        return FatalError(m_chainman.GetNotifications(), state,
                          std::string("System error while flushing: ") +
                              e.what());
    }
    return true;
}

void Chainstate::ForceFlushStateToDisk() {
    BlockValidationState state;
    if (!this->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
        LogInfoEvent(BCLog::ALL, "chainstate_flush_failed",
                     "{source_function}: failed to flush state ({reason})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
    }
}

void Chainstate::PruneAndFlush() {
    BlockValidationState state;
    m_blockman.m_check_for_pruning = true;
    if (!this->FlushStateToDisk(state, FlushStateMode::NONE)) {
        LogInfoEvent(BCLog::ALL, "chainstate_flush_failed",
                     "{source_function}: failed to flush state ({reason})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
    }
}

static void UpdateTipLog(const CCoinsViewCache &coins_tip,
                         const CBlockIndex *tip, const CChainParams &params,
                         const std::string &func_name,
                         const std::string &prefix)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    AssertLockHeld(::cs_main);

    // Preserve unrestricted progress reporting during IBD; ring-full policy
    // remains the same as other Info events.
    LogInfoEventNoRateLimit(
        BCLog::LogFlags::ALL, "chain_tip_updated",
        "{log_prefix}{source_function}: new best={block_hash} height={height} "
        "version=0x{version:08x} log2_work={log2_work:f} tx={chain_tx_count} "
        "date='{block_time}' progress={verification_progress:f} "
        "cache={utxo_cache_mib:.1f}MiB({utxo_cache_coins}txo)")
        .Field(BCLog::LogField::LogPrefix, prefix)
        .Field(BCLog::LogField::SourceFunction, func_name)
        .Field(BCLog::LogField::BlockHash, tip->GetBlockHash())
        .Field(BCLog::LogField::Height, tip->nHeight)
        .Field(BCLog::LogField::Version, uint32_t(tip->nHeaderVersion))
        .Field(BCLog::LogField::Log2Work,
               log(tip->nChainWork.getdouble()) / log(2.0))
        .Field(BCLog::LogField::ChainTxCount, tip->GetChainTxCount())
        .Field(BCLog::LogField::BlockTime,
               FormatISO8601DateTime(tip->GetBlockTime()))
        .Field(BCLog::LogField::VerificationProgress,
               GuessVerificationProgress(params.TxData(), tip))
        .Field(BCLog::LogField::UTXOCacheMiB,
               coins_tip.DynamicMemoryUsage() * (1.0 / (1 << 20)))
        .Field(BCLog::LogField::UTXOCacheCoins, coins_tip.GetCacheSize())
        .Field(BCLog::LogField::UTXOCacheBytes, coins_tip.DynamicMemoryUsage())
        .Field(BCLog::LogField::BlockTimeSeconds, tip->GetBlockTime())
        .Field(BCLog::LogField::ChainstateRole,
               prefix.empty() ? BCLog::LogStatic("active")
                              : BCLog::LogStatic("background"));
}

void Chainstate::UpdateTip(const CBlockIndex *pindexNew) {
    AssertLockHeld(::cs_main);
    const auto &coins_tip = CoinsTip();

    const CChainParams &params{m_chainman.GetParams()};

    // The remainder of the function isn't relevant if we are not acting on
    // the active chainstate, so return if need be.
    if (this != &m_chainman.ActiveChainstate()) {
        // Only log every so often so that we don't bury log messages at the
        // tip.
        constexpr int BACKGROUND_LOG_INTERVAL = 2000;
        if (pindexNew->nHeight % BACKGROUND_LOG_INTERVAL == 0) {
            UpdateTipLog(coins_tip, pindexNew, params, __func__,
                         "[background validation] ");
        }
        return;
    }

    // New best block
    if (m_mempool) {
        m_mempool->AddTransactionsUpdated(1);
        m_mempool->SetBlockSizeLimit(
            m_blockman.NextBlockSizeLimit(pindexNew).limit);
    }

    {
        LOCK(g_best_block_mutex);
        g_best_block = pindexNew;
        g_best_block_cv.notify_all();
    }
    const lotus::v2::BlockSizeLimitInfo next_size_limit{
        m_blockman.NextBlockSizeLimit(pindexNew)};
    node::SetTipMetrics(pindexNew->nHeight, pindexNew->GetBlockTime(),
                        next_size_limit.limit, next_size_limit.median);

    node::PublishChainTipSnapshot(m_chainman, m_mempool);
    GetRPCBlockChangeWaiter().NotifyAll();

    UpdateTipLog(coins_tip, pindexNew, params, __func__, "");
}

/**
 * Disconnect m_chain's tip.
 * After calling, the mempool will be in an inconsistent state, with
 * transactions from disconnected blocks being added to disconnectpool. You
 * should make the mempool consistent again by calling updateMempoolForReorg.
 * with cs_main held.
 *
 * If disconnectpool is nullptr, then no disconnected transactions are added to
 * disconnectpool (note that the caller is responsible for mempool consistency
 * in any case).
 */
bool Chainstate::DisconnectTip(
    BlockValidationState &state,
    DisconnectedBlockTransactions *disconnectpool) try {
    AssertLockHeld(cs_main);
    if (m_mempool) {
        AssertLockHeld(m_mempool->cs);
    }

    CBlockIndex *pindexDelete = m_chain.Tip();

    assert(pindexDelete);
    assert(pindexDelete->pprev);

    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock &block = *pblock;
    if (!m_blockman.ReadBlock(block, *pindexDelete)) {
        LogErrorEvent(BCLog::ALL, "disconnect_tip_read_failed",
                      "DisconnectTip(): Failed to read block");
        return false;
    }

    // Apply the block atomically to the chain state.
    const auto time_start{SteadyClock::now()};
    {
        CCoinsViewCache view(&CoinsTip());
        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        if (DisconnectBlock(block, pindexDelete, view) !=
            DisconnectResult::OK) {
            LogErrorEvent(
                BCLog::ALL, "chain_disconnect_block_failed",
                "DisconnectTip(): DisconnectBlock {block_hash} failed")
                .Field(BCLog::LogField::BlockHash,
                       pindexDelete->GetBlockHash());
            return false;
        }

        // local CCoinsViewCache goes out of scope
        view.Flush(/*reallocate_cache=*/false);
    }
    LogEvent(BCLog::BENCH, "validation_bench_disconnect_block",
             "- Disconnect block: {elapsed_ms:.2f}ms")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(SteadyClock::now() - time_start));

    {
        // Prune locks that began at or after the tip should be moved backward
        // so they get a chance to reorg
        const int max_height_first{pindexDelete->nHeight - 1};
        for (auto &prune_lock : m_blockman.m_prune_locks) {
            if (prune_lock.second.height_first <= max_height_first) {
                continue;
            }

            prune_lock.second.height_first = max_height_first;
            LogEvent(BCLog::PRUNE, "prune_lock_moved_back",
                     "{name} prune lock moved back to {height}")
                .Field(BCLog::LogField::Name, prune_lock.first)
                .Field(BCLog::LogField::Height, max_height_first);
        }
    }

    // The parent is the tip now: its UTXO tree is the block's with the block
    // undone.
    {
        std::string state_error;
        if (!EnsureBlockState(pindexDelete->pprev, state_error)) {
            return FatalError(
                m_chainman.GetNotifications(), state,
                strprintf("Block %s cannot be disconnected: the UTXO tree "
                          "state of its parent cannot be derived. %s",
                          pindexDelete->GetBlockHash().ToString(),
                          state_error));
        }
    }

    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }

    if (m_mempool) {
        CTxMemPool::ScopedSnapshotDefer snap_defer(*m_mempool);
        // If this block is deactivating a fork, we move all mempool
        // transactions in front of disconnectpool for reprocessing in a future
        // updateMempoolForReorg call
        if (pindexDelete->pprev != nullptr &&
            GetNextBlockScriptFlags(pindexDelete, m_chainman) !=
                GetNextBlockScriptFlags(pindexDelete->pprev, m_chainman)) {
            LogEvent(BCLog::MEMPOOL, "mempool_upgrade_rewind",
                     "Disconnecting mempool due to rewind of upgrade block");
            if (disconnectpool) {
                disconnectpool->importMempool(*m_mempool);
            }
            m_mempool->clear();
        }

        if (disconnectpool) {
            disconnectpool->addForBlock(block.vtx, *m_mempool);
        }
        m_mempool->ConnectBlockReset(
            pindexDelete->pprev->GetBlockHash(),
            static_cast<uint64_t>(pindexDelete->pprev->nHeight + 1),
            static_cast<uint64_t>(pindexDelete->pprev->GetMedianTimePast()));
        snap_defer.CancelFlush();
    }

    m_chain.SetTip(*pindexDelete->pprev);
    SyncHeaderHistoryTreeToChain();

    UpdateTip(pindexDelete->pprev);
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockDisconnected(pblock, pindexDelete);
    }
    return true;
} catch (const V2StateCacheError &failure) {
    // Whatever read or wrote a block state on the way: this node's storage
    // failed, and that is never a property of the block.
    return FatalError(m_chainman.GetNotifications(), state, failure.what());
}

/**
 * Connect a new block to m_chain. pblock is either nullptr or a pointer to
 * a CBlock corresponding to pindexNew, to bypass loading it again from disk.
 */
bool Chainstate::ConnectTip(BlockValidationState &state,
                            BlockPolicyValidationState &blockPolicyState,
                            CBlockIndex *pindexNew,
                            const std::shared_ptr<const CBlock> &pblock,
                            DisconnectedBlockTransactions &disconnectpool,
                            const avalanche::Processor *const avalanche,
                            const ChainstateRole chainstate_role) try {
    AssertLockHeld(cs_main);
    if (m_mempool) {
        AssertLockHeld(m_mempool->cs);
    }

    const Consensus::Params &consensusParams = m_chainman.GetConsensus();

    assert(pindexNew->pprev == m_chain.Tip());
    // Read block from disk.
    const auto time_1{SteadyClock::now()};
    std::shared_ptr<const CBlock> pthisBlock;
    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!m_blockman.ReadBlock(*pblockNew, *pindexNew)) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "Failed to read block");
        }
        pthisBlock = pblockNew;
    } else {
        pthisBlock = pblock;
    }

    const CBlock &blockConnecting = *pthisBlock;

    // Apply the block atomically to the chain state.
    const auto time_2{SteadyClock::now()};
    SteadyClock::time_point time_3;
    // When adding aggregate statistics in the future, keep in mind that
    // num_blocks_total may be zero until the ConnectBlock() call below.
    LogEvent(BCLog::BENCH, "validation_bench_load_block",
             "  - Load block from disk: {elapsed_ms:.2f}ms")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_2 - time_1));
    {
        Amount blockFees{Amount::zero()};
        const auto coinbase_overwrites_cached =
            [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            if (blockConnecting.vtx.empty()) {
                return false;
            }
            const CTransaction &cb = *blockConnecting.vtx[0];
            const TxId &cb_txid = cb.GetId();
            const CCoinsViewCache &tip = CoinsTip();
            for (size_t o = 0; o < cb.vout.size(); ++o) {
                if (!cb.vout[o].scriptPubKey.IsUnspendable() &&
                    tip.HaveCoinInCache(COutPoint(cb_txid, o))) {
                    return true;
                }
            }
            return false;
        };
        const bool use_direct_tip = (pindexNew->pprev != nullptr) &&
                                    !IsBIP30Repeat(*pindexNew) &&
                                    !coinbase_overwrites_cached();
        CCoinsViewCache &view{
            use_direct_tip ? CoinsTip() : *m_coins_views->m_connect_block_view};
        const auto reset_guard{
            m_coins_views->m_connect_block_view->CreateResetGuard()};
        const bool pipelined = (g_active_script_pipeline != nullptr);
        if (pipelined) {
            g_active_script_pipeline->current_block = pthisBlock;
            g_active_script_pipeline->last_enqueued_job.reset();
        }
        bool rv = ConnectBlock(blockConnecting, state, pindexNew, view,
                               BlockValidationOptions(m_chainman.GetConfig()),
                               &blockFees);
        if (pipelined) {
            g_active_script_pipeline->current_block.reset();
        }
        if (auto *metrics{node::GetNodeMetrics()}; metrics && rv) {
            metrics->block_connect_seconds.RecordDuration(SteadyClock::now() -
                                                          time_2);
        }
        if (m_chainman.m_options.signals && (!pipelined || !rv)) {
            m_chainman.m_options.signals->BlockChecked(blockConnecting, state);
        }
        if (!rv) {
            if (state.IsInvalid()) {
                InvalidBlockFound(pindexNew, state);
            }

            LogErrorEvent(
                BCLog::ALL, "chain_connect_block_failed",
                "{source_function}: ConnectBlock {block_hash} failed, {reason}")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::BlockHash, pindexNew->GetBlockHash())
                .Field(BCLog::LogField::Reason, state);
            return false;
        }

        /**
         * The block is valid by consensus rules so now we check if the block
         * passes all block policy checks. If not, then park the block and bail.
         *
         * On the direct-CoinsTip path, if a parking policy rejects the block we
         * roll back CoinsTip() via DisconnectBlock before returning false.
         *
         * Only check block parking policies the first time the block is
         * connected. Avalanche voting can override the parking decision made by
         * these policies.
         */
        const BlockHash blockhash = pindexNew->GetBlockHash();
        if (!m_chainman.IsInitialBlockDownload() &&
            !m_filterParkingPoliciesApplied.contains(blockhash)) {
            m_filterParkingPoliciesApplied.insert(blockhash);

            // The staker and the treasury each get a quarter of what the
            // coinbase claims.
            const Amount coinbaseClaim = blockConnecting.vtx[0]->GetValueOut();

            std::vector<std::unique_ptr<ParkingPolicy>> parkingPolicies;

            if (avalanche) {
                // Only enable the RTT policy if the node already finalized a
                // block. This is because it's very possible that new blocks
                // will be parked after a node restart (but after IBD) if the
                // node is behind by a few blocks. We want to make sure that the
                // node will be able to switch back to the right tip in this
                // case.
                if (avalanche->hasFinalizedTip()) {
                    // The policy itself leaves alone a block that the
                    // minimum difficulty rule exempts
                    // (GetRTTWorkRequiredForBlock).
                    parkingPolicies.emplace_back(std::make_unique<RTTPolicy>(
                        consensusParams, *pindexNew));
                }

                // Avalanche enforces the coinbase split, so nothing is
                // enforced before this node has a quorum: it cannot yet know
                // what the network voted. Miners pay the treasury's default
                // slate in the meantime, and keep the stakers' share.
                if (avalanche->isQuorumEstablished()) {
                    if (IsTreasuryActivated(consensusParams,
                                            pindexNew->pprev)) {
                        parkingPolicies.emplace_back(
                            std::make_unique<TreasuryPolicy>(
                                *avalanche, consensusParams, *pindexNew,
                                blockConnecting));
                    }

                    parkingPolicies.emplace_back(
                        std::make_unique<StakingRewardsPolicy>(
                            *avalanche, consensusParams, *pindexNew,
                            blockConnecting, coinbaseClaim));

                    if (m_mempool) {
                        parkingPolicies.emplace_back(
                            std::make_unique<PreConsensusPolicy>(
                                *avalanche, *pindexNew, blockConnecting,
                                m_mempool, &disconnectpool));
                    }
                }
            }

            // If any block policy is violated, bail on the first one found
            if (std::find_if_not(parkingPolicies.begin(), parkingPolicies.end(),
                                 [&](const auto &policy) {
                                     bool ret = (*policy)(blockPolicyState);
                                     if (!ret) {
                                         LogInfoEvent(
                                             BCLog::ALL, "block_parked_policy",
                                             "Park block because it violated a block policy: {reason}")
                                             .Field(
                                                 BCLog::LogField::Reason,
                                                 blockPolicyState.ToString());
                                     }
                                     return ret;
                                 }) != parkingPolicies.end()) {
                if (use_direct_tip) {
                    if (DisconnectBlock(blockConnecting, pindexNew,
                                        CoinsTip()) != DisconnectResult::OK) {
                        return FatalError(
                            m_chainman.GetNotifications(), state,
                            "ConnectTip(): failed to roll back parked block");
                    }
                }
                node::CountParkedBlock(node::BlockParkReason::POLICY);
                pindexNew->nStatus = pindexNew->nStatus.withParked();
                pindexNew->m_preconsensus_policy_parked =
                    blockPolicyState.GetRejectReason() == "finalized-batch-mismatch";
                m_blockman.m_dirty_blockindex.insert(pindexNew);
                return false;
            }
        }

        time_3 = SteadyClock::now();
        m_chainman.time_connect_total += time_3 - time_2;
        assert(m_chainman.num_blocks_total > 0);
        LogEvent(
            BCLog::BENCH, "validation_bench_connect_total",
            "  - Connect total: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
            .Field(BCLog::LogField::ElapsedMs,
                   Ticks<MillisecondsDouble>(time_3 - time_2))
            .Field(BCLog::LogField::TotalSeconds,
                   Ticks<SecondsDouble>(m_chainman.time_connect_total))
            .Field(BCLog::LogField::AvgMsPerBlock,
                   Ticks<MillisecondsDouble>(m_chainman.time_connect_total) /
                       m_chainman.num_blocks_total);
        if (!use_direct_tip) {
            // No need to reallocate since it only has capacity for 1 block
            view.Flush(/*reallocate_cache=*/false);
        }
    }

    const auto time_4{SteadyClock::now()};
    m_chainman.time_flush += time_4 - time_3;
    LogEvent(
        BCLog::BENCH, "validation_bench_flush",
        "  - Flush: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_4 - time_3))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_flush))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_flush) /
                   m_chainman.num_blocks_total);

    if (g_active_script_pipeline != nullptr) {
        m_chain.SetTip(*pindexNew);
        m_last_connected = pthisBlock;
        g_active_script_pipeline->connected_blocks.push_back(
            ScriptPipelineBatch::ConnectedBlock{
                pindexNew, pthisBlock,
                std::move(g_active_script_pipeline->last_enqueued_job)});
        m_chainman.time_total += time_4 - time_1;
        return true;
    }
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }
    const auto time_5{SteadyClock::now()};
    m_chainman.time_chainstate += time_5 - time_4;
    LogEvent(
        BCLog::BENCH, "validation_bench_write_chainstate",
        "  - Writing chainstate: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_5 - time_4))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_chainstate))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_chainstate) /
                   m_chainman.num_blocks_total);
    // Remove conflicting transactions from the mempool.
    if (m_mempool) {
        CTxMemPool::ScopedSnapshotDefer snap_defer(*m_mempool);
        disconnectpool.removeForBlock(blockConnecting.vtx, *m_mempool);

        // If this block is activating a fork, we move all mempool transactions
        // in front of disconnectpool for reprocessing in a future
        // updateMempoolForReorg call
        if (pindexNew->pprev != nullptr &&
            GetNextBlockScriptFlags(pindexNew, m_chainman) !=
                GetNextBlockScriptFlags(pindexNew->pprev, m_chainman)) {
            LogEvent(
                BCLog::MEMPOOL, "mempool_upgrade_accepted",
                "Disconnecting mempool due to acceptance of upgrade block");
            disconnectpool.importMempool(*m_mempool);
        }
        m_mempool->ConnectBlockReset(
            pindexNew->GetBlockHash(),
            static_cast<uint64_t>(pindexNew->nHeight + 1),
            static_cast<uint64_t>(pindexNew->GetMedianTimePast()));
        snap_defer.CancelFlush();
    }

    // Update m_chain & related variables.
    m_chain.SetTip(*pindexNew);
    m_last_connected = pthisBlock;
    SyncHeaderHistoryTreeToChain();
    UpdateTip(pindexNew);

    const auto time_6{SteadyClock::now()};
    m_chainman.time_post_connect += time_6 - time_5;
    node::RecordBlockStage(node::BlockStage::LOAD, time_2 - time_1);
    node::RecordBlockStage(node::BlockStage::FLUSH, time_4 - time_3);
    node::RecordBlockStage(node::BlockStage::CHAINSTATE, time_5 - time_4);
    node::RecordBlockStage(node::BlockStage::POST_CONNECT, time_6 - time_5);
    m_chainman.time_total += time_6 - time_1;
    LogEvent(
        BCLog::BENCH, "validation_bench_connect_postprocess",
        "  - Connect postprocess: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_6 - time_5))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_post_connect))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_post_connect) /
                   m_chainman.num_blocks_total);
    LogEvent(
        BCLog::BENCH, "validation_bench_connect_block",
        "- Connect block: {elapsed_ms:.2f}ms [{total_seconds:.2f}s ({avg_ms_per_block:.2f}ms/blk)]")
        .Field(BCLog::LogField::ElapsedMs,
               Ticks<MillisecondsDouble>(time_6 - time_1))
        .Field(BCLog::LogField::TotalSeconds,
               Ticks<SecondsDouble>(m_chainman.time_total))
        .Field(BCLog::LogField::AvgMsPerBlock,
               Ticks<MillisecondsDouble>(m_chainman.time_total) /
                   m_chainman.num_blocks_total);

    // If we are the background validation chainstate, check to see if we are
    // done validating the snapshot (i.e. our tip has reached the snapshot's
    // base block).
    if (this != &m_chainman.ActiveChainstate()) {
        // This call may set `m_disabled`, which is referenced immediately
        // afterwards in ActivateBestChain, so that we stop connecting blocks
        // past the snapshot base.
        m_chainman.MaybeCompleteSnapshotValidation();
    }

#if ENABLE_CHRONIK
    if (m_chainman.m_options.signals &&
        this == &m_chainman.ActiveChainstate() &&
        gArgs.GetBoolArg("-chronik", false)) {
        // Chronik may persist this block before the coins cache reaches disk.
        // Keep its rewind inputs durable even if the persisted tip stays behind.
        LOG_TIME_MILLIS_WITH_CATEGORY("persist Chronik rewind inputs",
                                      BCLog::BENCH);
        try {
            LOCK(m_blockman.cs_LastBlockFile);
            const auto &cursor = m_blockman.m_blockfile_cursors[
                m_blockman.BlockfileTypeForHeight(pindexNew->nHeight)];
            if (!m_blockman.FlushBlockFile(pindexNew->nFile, false, false) ||
                (cursor && cursor->file_num != pindexNew->nFile &&
                 !m_blockman.FlushChainstateBlockFile(pindexNew->nHeight))) {
                return FatalError(m_chainman.GetNotifications(), state,
                                  "Failed to flush Chronik rewind data",
                                  _("Failed to flush Chronik rewind data"));
            }
            m_blockman.WriteBlockIndexDB();
        } catch (const std::runtime_error &error) {
            return FatalError(m_chainman.GetNotifications(), state,
                              "System error persisting Chronik rewind data",
                              Untranslated(error.what()));
        }
    }
#endif
    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockConnected(chainstate_role,
                                                     pthisBlock, pindexNew);
    }
    return true;
} catch (const V2StateCacheError &failure) {
    return FatalError(m_chainman.GetNotifications(), state, failure.what());
}

/**
 * Return the tip of the chain with the most work in it, that isn't known to be
 * invalid (it's however far from certain to be valid).
 */
CBlockIndex *Chainstate::FindMostWorkChain(
    std::vector<const CBlockIndex *> &blocksToReconcile,
    const avalanche::Processor *avalanche) {
    AssertLockHeld(::cs_main);
    // Who releases a parked chain depends on one thing, whether this node has
    // an established Avalanche quorum right now. With one, parked chains are
    // the quorum's to decide: only a vote or the operator (unparkblock)
    // releases them, whatever work they gather. Without one nobody can vote,
    // so enough work releases them (the rule below) and the node follows the
    // valid chain with the most work. AcceptBlock decides the same way
    // whether to park a deep reorganisation.
    const bool fQuorumEstablished =
        avalanche && std::as_const(*avalanche).isQuorumEstablished();
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header.
        {
            std::set<CBlockIndex *, CBlockIndexWorkComparator>::reverse_iterator
                it = setBlockIndexCandidates.rbegin();
            if (it == setBlockIndexCandidates.rend()) {
                return nullptr;
            }
            pindexNew = *it;
        }

        // Work-based retry is only for soft policy parks. It must never
        // override Avalanche-finalized ancestry, regardless of chain work.
        bool conflictsFinalizedAncestry = false;
        // If this block will cause an avalanche finalized block to be reorged,
        // then we park it.
        {
            LOCK(cs_avalancheFinalizedBlockIndex);
            if (m_avalancheFinalizedBlockIndex &&
                !AreOnTheSameFork(pindexNew, m_avalancheFinalizedBlockIndex)) {
                conflictsFinalizedAncestry = true;
                LogInfoEvent(
                    BCLog::ALL, "block_parked_before_finalized_tip",
                    "Park block {block_hash} because it forks prior to the avalanche finalized chaintip.")
                    .Field(BCLog::LogField::BlockHash,
                           pindexNew->GetBlockHash());
                node::CountParkedBlock(
                    node::BlockParkReason::FINALIZATION_CONFLICT);
                pindexNew->nStatus = pindexNew->nStatus.withParked();
                m_blockman.m_dirty_blockindex.insert(pindexNew);
            }
        }

        const CBlockIndex *pindexFork = m_chain.FindFork(pindexNew);

        // A finalized-batch mismatch is a temporary work penalty: such a park
        // is retried by work with or without a quorum, and even when the
        // parked block builds on the active tip. It only applies when every
        // park on the candidate's path is such a park.
        bool fBatchRetryOnly = false;
        {
            bool sawBatchPark = false;
            bool sawOtherPark = false;
            for (const CBlockIndex *p = pindexNew; p && p != pindexFork;
                 p = p->pprev) {
                if (p->nStatus.isParked()) {
                    if (p->m_preconsensus_policy_parked) {
                        sawBatchPark = true;
                    } else {
                        sawOtherPark = true;
                    }
                }
            }
            fBatchRetryOnly = sawBatchPark && !sawOtherPark;
        }

        // Check whether all blocks on the path between the currently active
        // chain and the candidate are valid. Just going until the active chain
        // is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool hasValidAncestor = true;
        while (hasValidAncestor && pindexTest && pindexTest != pindexFork) {
            assert(pindexTest->HaveNumChainTxs() || pindexTest->nHeight == 0);

            // If this is a parked chain, but it has enough PoW, clear the park
            // state.
            bool fParkedChain = pindexTest->nStatus.isOnParkedChain();
            //
            // This is the one rule for releasing a park by work. It applies
            // only while there is no established quorum (see above). Two
            // things are outside it even then. A chain that leaves out an
            // Avalanche finalized block is never released by work. And the
            // rule compares the parked chain with the active blocks it would
            // replace, so a parked chain that builds on the active tip, which
            // would replace nothing and so would be asked for no work, stays
            // parked until the operator releases it or the active chain
            // moves on and it becomes a competing chain. Without this a
            // parkblock on a node with no quorum would be undone at once.
            const CBlockIndex *pindexTip = m_chain.Tip();
            const bool fCompetesWithTip =
                !pindexTip || !pindexFork || pindexFork != pindexTip;
            const bool fReleaseByWork = !fQuorumEstablished && fCompetesWithTip;
            if ((fReleaseByWork || fBatchRetryOnly) && fParkedChain &&
                !conflictsFinalizedAncestry) {
                // During initialization, pindexTip and/or pindexFork may be
                // null. In this case, we just ignore the fact that the chain is
                // parked.
                if (!pindexTip || !pindexFork) {
                    UnparkBlock(pindexTest);
                    continue;
                }

                // A parked chain can be unparked if it has twice as much PoW
                // accumulated as the main chain has since the fork block.
                CBlockIndex const *pindexExtraPow = pindexTip;
                arith_uint256 requiredWork = pindexTip->nChainWork;
                switch (pindexTip->nHeight - pindexFork->nHeight) {
                    // Limit the penality for depth 1, 2 and 3 to half a block
                    // worth of work to ensure we don't fork accidentally.
                    case 3:
                    case 2:
                        pindexExtraPow = pindexExtraPow->pprev;
                    // FALLTHROUGH
                    case 1: {
                        const arith_uint256 deltaWork =
                            pindexExtraPow->nChainWork - pindexFork->nChainWork;
                        requiredWork += (deltaWork >> 1);
                        break;
                    }
                    default:
                        requiredWork +=
                            pindexExtraPow->nChainWork - pindexFork->nChainWork;
                        break;
                }

                // A batch-mismatching head needs one more block of work;
                // otherwise fork==tip would undo the policy in this same call.
                if (pindexTest->m_preconsensus_policy_parked) {
                    requiredWork = std::max(requiredWork, pindexTest->nChainWork);
                }
                if (pindexNew->nChainWork > requiredWork) {
                    // We have enough, clear the parked state.
                    LogInfoEvent(
                        BCLog::ALL, "chain_unparked_by_work",
                        "Unpark chain up to block {block_hash} as it has accumulated enough PoW.")
                        .Field(BCLog::LogField::BlockHash,
                               pindexNew->GetBlockHash());
                    fParkedChain = false;
                    UnparkBlock(pindexTest);
                }
            }

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted. Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fInvalidChain = pindexTest->nStatus.isInvalid();
            bool fMissingData = !pindexTest->nStatus.hasData();
            if (!(fInvalidChain || fParkedChain || fMissingData)) {
                // The current block is acceptable, move to the parent, up to
                // the fork point.
                pindexTest = pindexTest->pprev;
                continue;
            }

            // Candidate chain is not usable (either invalid or parked or
            // missing data)
            hasValidAncestor = false;
            setBlockIndexCandidates.erase(pindexTest);

            if (fInvalidChain && (m_chainman.m_best_invalid == nullptr ||
                                  pindexNew->nChainWork >
                                      m_chainman.m_best_invalid->nChainWork)) {
                m_chainman.m_best_invalid = pindexNew;
            }

            if (fParkedChain && (m_chainman.m_best_parked == nullptr ||
                                 pindexNew->nChainWork >
                                     m_chainman.m_best_parked->nChainWork)) {
                m_chainman.m_best_parked = pindexNew;
            }

            LogInfoEvent(
                BCLog::ALL, "validation_better_tip_rejected",
                "Considered switching to better tip {block_hash} but that chain contains a{reason} block.")
                .Field(BCLog::LogField::BlockHash, pindexNew->GetBlockHash())
                .Field(BCLog::LogField::InvalidChain, fInvalidChain)
                .Field(BCLog::LogField::ParkedChain, fParkedChain)
                .Field(BCLog::LogField::MissingData, fMissingData)
                .Field(BCLog::LogField::Reason,
                       strprintf("%s%s%s", fInvalidChain ? "n invalid" : "",
                                 fParkedChain ? " parked" : "",
                                 fMissingData ? " missing-data" : ""));

            CBlockIndex *pindexFailed = pindexNew;
            // Remove the entire chain from the set.
            while (pindexTest != pindexFailed) {
                if (fInvalidChain || fParkedChain) {
                    pindexFailed->nStatus =
                        pindexFailed->nStatus.withFailedParent(fInvalidChain)
                            .withParkedParent(fParkedChain);
                    m_blockman.m_dirty_blockindex.insert(pindexFailed);
                } else if (fMissingData) {
                    // If we're missing data, then add back to
                    // m_blocks_unlinked, so that if the block arrives in the
                    // future we can try adding to setBlockIndexCandidates
                    // again.
                    m_blockman.m_blocks_unlinked.insert(
                        std::make_pair(pindexFailed->pprev, pindexFailed));
                }
                setBlockIndexCandidates.erase(pindexFailed);
                pindexFailed = pindexFailed->pprev;
            }

            if (fInvalidChain || fParkedChain) {
                // We discovered a new chain tip that is either parked or
                // invalid, we may want to warn.
                CheckForkWarningConditionsOnNewFork(pindexNew);
            }
        }

        blocksToReconcile.push_back(pindexNew);

        // We found a candidate that has valid ancestors. This is our guy.
        if (hasValidAncestor) {
            return pindexNew;
        }
    } while (true);
}

/**
 * Delete all entries in setBlockIndexCandidates that are worse than the current
 * tip.
 */
void Chainstate::PruneBlockIndexCandidates() {
    // Note that we can't delete the current block itself, as we may need to
    // return to it later in case a reorganization to a better block fails.
    auto it = setBlockIndexCandidates.begin();
    while (it != setBlockIndexCandidates.end() &&
           setBlockIndexCandidates.value_comp()(*it, m_chain.Tip())) {
        setBlockIndexCandidates.erase(it++);
    }

    // Either the current tip or a successor of it we're working towards is left
    // in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

namespace {
/**
 * Reports a critical section that may change the tip to the mempool's policy,
 * on every way out of the scope. Destroyed after any re-admission and
 * post-reorg trim in the scope, and before the mempool lock is released.
 */
class MempoolTipSection {
public:
    explicit MempoolTipSection(Chainstate &chainstate)
        NO_THREAD_SAFETY_ANALYSIS : m_chainstate(chainstate),
                                    m_pool(chainstate.GetMempool()) {
        if (!m_pool) return;
        AssertLockHeld(m_pool->cs);
        m_pool->Policy().BeginTipSection();
        m_start = chainstate.m_chain.Tip();
        m_start_changes = chainstate.m_chain.Changes();
    }
    ~MempoolTipSection() NO_THREAD_SAFETY_ANALYSIS {
        // Every ConnectTip is in a section, and the section's end takes the
        // block it left, so the chainstate holds no block between sections,
        // with a mempool or without one.
        const std::shared_ptr<const CBlock> last{
            std::exchange(m_chainstate.m_last_connected, nullptr)};
        if (!m_pool) return;
        const CBlockIndex *tip{m_chainstate.m_chain.Tip()};
        // The section did nothing but connect the tip on the start: the tip
        // was set once, to a child of the start, by ConnectTip.
        const bool one_block{
            tip && m_start && tip->pprev == m_start &&
            m_chainstate.m_chain.Changes() == m_start_changes + 1 && last &&
            last->GetHash() == tip->GetBlockHash()};
        m_pool->Policy().EndTipSection(
            tip != m_start, tip ? tip->GetBlockHash() : BlockHash{},
            tip ? tip->nHeight : -1, one_block ? last : nullptr);
    }

private:
    Chainstate &m_chainstate;
    CTxMemPool *m_pool{nullptr};
    const CBlockIndex *m_start{nullptr};
    uint64_t m_start_changes{0};
};
} // namespace

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to
 * pindexMostWork.
 *
 * @returns true unless a system error occurred
 */
bool Chainstate::ActivateBestChainStep(
    BlockValidationState &state, CBlockIndex *pindexMostWork,
    const std::shared_ptr<const CBlock> &pblock, bool &fInvalidFound,
    const avalanche::Processor *const avalanche,
    const ChainstateRole chainstate_role) {
    AssertLockHeld(cs_main);
    if (m_mempool) {
        AssertLockHeld(m_mempool->cs);
    }

    const CBlockIndex *pindexOldTip = m_chain.Tip();
    const CBlockIndex *pindexFork = m_chain.FindFork(pindexMostWork);

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool;
    while (m_chain.Tip() && m_chain.Tip() != pindexFork) {
        if (m_mempool && !fBlocksDisconnected) {
            // Import and clear mempool; we must do this to preserve
            // topological ordering in the mempool index. This is ok since
            // inserts into the mempool are very fast now in our new
            // implementation.
            disconnectpool.importMempool(*m_mempool);
        }

        if (!DisconnectTip(state, &disconnectpool)) {
            // This is likely a fatal error, but keep the mempool consistent,
            // just in case. Only remove from the mempool in this case.
            if (m_mempool) {
                disconnectpool.updateMempoolForReorg(*this, false, *m_mempool);
            }

            // If we're unable to disconnect a block during normal operation,
            // then that is a failure of our local system -- we should abort
            // rather than stay on a less work chain.
            FatalError(m_chainman.GetNotifications(), state,
                       "Failed to disconnect block; see debug.log for details");
            return false;
        }

        fBlocksDisconnected = true;
    }
    if (fBlocksDisconnected && pindexOldTip) {
        if (auto *metrics{node::GetNodeMetrics()}) {
            metrics->chain_reorgs.Inc();
            metrics->chain_reorg_depth.Record(
                uint64_t(pindexOldTip->nHeight -
                         (pindexFork ? pindexFork->nHeight : -1)));
        }
    }

    // Build list of new blocks to connect.
    std::vector<CBlockIndex *> vpindexToConnect;
    bool fContinue = true;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    const bool allow_ibd_pipeline =
        m_chainman.IsInitialBlockDownload() && !fBlocksDisconnected &&
        disconnectpool.isEmpty() && (!m_mempool || m_mempool->size() == 0) &&
        this == &m_chainman.ActiveChainstate();
    const int stop_at_height =
        static_cast<int>(gArgs.GetIntArg("-stopatheight", 0));

    if (allow_ibd_pipeline && nHeight < pindexMostWork->nHeight) {
        const int effective_max_height =
            (stop_at_height > 0 && nHeight < stop_at_height)
                ? std::min(pindexMostWork->nHeight, stop_at_height)
                : pindexMostWork->nHeight;
        if (effective_max_height - nHeight >= 2) {
            constexpr int IBD_BATCH_SPAN = 128;
            constexpr uint64_t IBD_BATCH_MAX_TXS = 8192;
            constexpr int MAX_IBD_BATCHES_PER_STEP = 8;

            struct PrefetchedBatch {
                std::vector<CBlockIndex *> indices; // ascending height order
                std::vector<FlatFilePos> pos;
                std::vector<BlockHash> hash;
                std::vector<std::shared_ptr<const CBlock>> blocks;
                uint64_t total_txs{0};
                int end_height{0};
            };

            const Consensus::Params &consensus_params =
                m_chainman.GetConsensus();
            const BlockValidationOptions check_options =
                BlockValidationOptions(m_chainman.GetConfig())
                    .withCheckPoW(true)
                    .withCheckMerkleRoot(true);

            auto prepare_batch = [&](int from_height)
                EXCLUSIVE_LOCKS_REQUIRED(::cs_main) -> PrefetchedBatch {
                PrefetchedBatch out;
                const int target_height = std::min(
                    from_height + IBD_BATCH_SPAN, effective_max_height);
                if (target_height <= from_height) {
                    out.end_height = from_height;
                    return out;
                }
                const size_t span =
                    static_cast<size_t>(target_height - from_height);
                out.indices.resize(span);
                CBlockIndex *piter = pindexMostWork->GetAncestor(target_height);
                for (size_t idx = span; idx > 0 && piter; --idx) {
                    out.indices[idx - 1] = piter;
                    piter = piter->pprev;
                }
                // Trim to IBD_BATCH_MAX_TXS (always keeping at least 1 block)
                // so we never read blocks that won't be connected in this batch.
                uint64_t txs = 0;
                size_t keep = 0;
                for (; keep < span; ++keep) {
                    const uint64_t blk_txs = out.indices[keep]->nTx;
                    if (keep > 0 && txs + blk_txs > IBD_BATCH_MAX_TXS) {
                        break;
                    }
                    txs += blk_txs;
                }
                out.indices.resize(keep);
                out.total_txs = txs;
                out.end_height = from_height + static_cast<int>(keep);
                out.blocks.resize(keep);
                if (txs >= 256) {
                    out.pos.resize(keep);
                    out.hash.resize(keep);
                    for (size_t i = 0; i < keep; ++i) {
                        CBlockIndex *pidx = out.indices[i];
                        if (pidx == pindexMostWork && pblock) {
                            out.blocks[i] = pblock;
                        } else {
                            out.pos[i] = pidx->GetBlockPos();
                            out.hash[i] = pidx->GetBlockHash();
                        }
                    }
                } else {
                    for (size_t i = 0; i < keep; ++i) {
                        CBlockIndex *pidx = out.indices[i];
                        if (pidx == pindexMostWork && pblock) {
                            out.blocks[i] = pblock;
                        }
                    }
                }
                return out;
            };

            auto run_prefetch = [&](PrefetchedBatch &b) {
                const size_t n = b.indices.size();
                if (n == 0 || b.total_txs < 256) {
                    return;
                }
                util::GetParallelRangeExecutor().Run(
                    n, 1, [&](size_t begin, size_t end) {
                        for (size_t i = begin; i < end; ++i) {
                            if (b.blocks[i]) continue;
                            auto blk = std::make_shared<CBlock>();
                            if (m_blockman.ReadBlock(*blk, b.pos[i]) &&
                                blk->GetHash() == b.hash[i]) {
                                // Pre-run context-free CheckBlock in parallel;
                                // if it succeeds, blk->fChecked is cached so
                                // ConnectBlock skips it. If it fails, fChecked
                                // stays false and ConnectBlock re-runs it
                                // deterministically on the main thread.
                                BlockValidationState check_state;
                                CheckBlock(*blk, check_state, consensus_params,
                                           check_options);
                                b.blocks[i] = std::move(blk);
                            }
                        }
                    });
            };

            PrefetchedBatch cur = prepare_batch(nHeight);
            run_prefetch(cur);

            for (int batch_iter = 0;
                 batch_iter < MAX_IBD_BATCHES_PER_STEP && !cur.indices.empty();
                 ++batch_iter) {
                const size_t n_batch = cur.indices.size();
                ScriptPipelineBatch batch;
                batch.connected_blocks.reserve(n_batch);
                struct PipelineScopeGuard {
                    explicit PipelineScopeGuard(ScriptPipelineBatch *b) {
                        g_active_script_pipeline = b;
                    }
                    ~PipelineScopeGuard() {
                        g_active_script_pipeline = nullptr;
                    }
                } pipeline_guard(&batch);

                bool connect_failed = false;
                bool system_error = false;
                bool hit_cache_limit = false;
                BlockPolicyValidationState failed_policy_state;
                CBlockIndex *failed_connect_pindex = nullptr;

                for (size_t i = 0; i < n_batch; ++i) {
                    CBlockIndex *pindexConnect = cur.indices[i];
                    BlockPolicyValidationState blockPolicyState;
                    if (!ConnectTip(state, blockPolicyState, pindexConnect,
                                    cur.blocks[i], disconnectpool, avalanche,
                                    chainstate_role)) {
                        connect_failed = true;
                        failed_policy_state = blockPolicyState;
                        failed_connect_pindex = pindexConnect;
                        if (!state.IsInvalid() &&
                            !blockPolicyState.IsInvalid()) {
                            system_error = true;
                        }
                        break;
                    }
                    if (GetCoinsCacheSizeState() != CoinsCacheSizeState::OK) {
                        hit_cache_limit = true;
                        break;
                    }
                    if (batch.total_pending_txs >= IBD_BATCH_MAX_TXS) {
                        break;
                    }
                }

                // Clear thread_local before Drain/DisconnectTip/UpdateTip.
                g_active_script_pipeline = nullptr;

                const bool want_next_batch =
                    !connect_failed && !hit_cache_limit && !m_disabled &&
                    !m_chainman.m_interrupt &&
                    batch.connected_blocks.size() == n_batch &&
                    batch_iter + 1 < MAX_IBD_BATCHES_PER_STEP &&
                    cur.end_height < effective_max_height &&
                    m_chainman.IsInitialBlockDownload();

                PrefetchedBatch next;
                if (want_next_batch) {
                    next = prepare_batch(cur.end_height);
                }

                // Overlap prefetching batch N+1 with the tail of batch N's
                // script verification drain.
                ScriptPipelinePool::Instance().Drain(batch, [&] {
                    if (want_next_batch) {
                        run_prefetch(next);
                    }
                });

                // Check if any pipelined block failed script verification.
                size_t valid_count = batch.connected_blocks.size();
                for (size_t idx = 0; idx < batch.connected_blocks.size();
                     ++idx) {
                    const auto &cb = batch.connected_blocks[idx];
                    if (cb.script_job && cb.script_job->first_error.has_value()) {
                        valid_count = idx;
                        break;
                    }
                }

                bool script_failed = false;
                if (valid_count < batch.connected_blocks.size()) {
                    script_failed = true;
                    // Roll back from the current tip down to valid_count.
                    for (size_t idx = batch.connected_blocks.size();
                         idx > valid_count; --idx) {
                        BlockValidationState disc_state;
                        if (!DisconnectTip(disc_state, &disconnectpool)) {
                            FatalError(m_chainman.GetNotifications(),
                                       disc_state,
                                       "Failed to disconnect pipelined block "
                                       "after script failure");
                            return false;
                        }
                    }
                    const auto &bad = batch.connected_blocks[valid_count];
                    const auto &err = *bad.script_job->first_error;
                    BlockValidationState bad_state;
                    if (err.script_err ==
                        ScriptError::SIGCHECKS_LIMIT_EXCEEDED) {
                        bad_state.Invalid(
                            BlockValidationResult::BLOCK_CONSENSUS,
                            "too-many-sigchecks", err.debug_message);
                    } else {
                        bad_state.Invalid(
                            BlockValidationResult::BLOCK_CONSENSUS,
                            strprintf("mandatory-script-verify-flag-failed (%s)",
                                      ScriptErrorString(err.script_err)),
                            err.debug_message);
                    }
                    InvalidBlockFound(bad.pindex, bad_state);
                    InvalidChainFound(cur.indices.back());
                    if (m_chainman.m_options.signals) {
                        m_chainman.m_options.signals->BlockChecked(*bad.block,
                                                                   bad_state);
                    }
                    fInvalidFound = true;
                    connect_failed = false;
                    system_error = false;
                    state = BlockValidationState();
                    batch.connected_blocks.resize(valid_count);
                }

                // Finalize all verified blocks in order.
                for (size_t idx = 0; idx < batch.connected_blocks.size();
                     ++idx) {
                    const auto &cb = batch.connected_blocks[idx];
                    if (!cb.pindex->IsValid(BlockValidity::SCRIPTS)) {
                        cb.pindex->RaiseValidity(BlockValidity::SCRIPTS);
                        m_blockman.m_dirty_blockindex.insert(cb.pindex);
                    }
                    UpdateTip(cb.pindex);
                    if (m_chainman.m_options.signals) {
                        BlockValidationState ok_state;
                        m_chainman.m_options.signals->BlockChecked(*cb.block,
                                                                   ok_state);
                        m_chainman.m_options.signals->BlockConnected(
                            chainstate_role, cb.block, cb.pindex);
                    }
                }

                if (!batch.connected_blocks.empty()) {
                    const CBlockIndex *final_tip =
                        batch.connected_blocks.back().pindex;
                    if (m_mempool) {
                        m_mempool->ConnectBlockReset(
                            final_tip->GetBlockHash(),
                            static_cast<uint64_t>(final_tip->nHeight + 1),
                            static_cast<uint64_t>(
                                final_tip->GetMedianTimePast()));
                    }
                    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
                        return false;
                    }
                    PruneBlockIndexCandidates();
                }

                if (connect_failed) {
                    if (state.IsInvalid()) {
                        if (state.GetResult() !=
                            BlockValidationResult::BLOCK_MUTATED) {
                            InvalidChainFound(cur.indices.back());
                        }
                        state = BlockValidationState();
                        fInvalidFound = true;
                    } else if (failed_policy_state.IsInvalid() &&
                               failed_connect_pindex) {
                        CBlockIndex *pindexParkedDescendant = pindexMostWork;
                        while (pindexParkedDescendant &&
                               pindexParkedDescendant != failed_connect_pindex) {
                            pindexParkedDescendant->nStatus =
                                pindexParkedDescendant->nStatus
                                    .withParkedParent();
                            m_blockman.m_dirty_blockindex.insert(
                                pindexParkedDescendant);
                            setBlockIndexCandidates.erase(
                                pindexParkedDescendant);
                            pindexParkedDescendant =
                                pindexParkedDescendant->pprev;
                        }
                        if (failed_connect_pindex
                                ->m_preconsensus_policy_parked &&
                            pindexMostWork != failed_connect_pindex) {
                            TryAddBlockIndexCandidate(pindexMostWork);
                        }
                    } else if (system_error) {
                        return false;
                    }
                    break;
                }

                if (script_failed || !want_next_batch) {
                    break;
                }
                cur = std::move(next);
            }

            fContinue = false;
        }
    }

    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the
        // best tip, as we likely only need a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex *pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }

        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex *pindexConnect : reverse_iterate(vpindexToConnect)) {
            BlockPolicyValidationState blockPolicyState;
            if (!ConnectTip(state, blockPolicyState, pindexConnect,
                            pindexConnect == pindexMostWork
                                ? pblock
                                : std::shared_ptr<const CBlock>(),
                            disconnectpool, avalanche, chainstate_role)) {
                if (state.IsInvalid()) {
                    // The block violates a consensus rule.
                    if (state.GetResult() !=
                        BlockValidationResult::BLOCK_MUTATED) {
                        InvalidChainFound(vpindexToConnect.front());
                    }
                    state = BlockValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                }

                if (blockPolicyState.IsInvalid()) {
                    // The block violates a policy rule.
                    CBlockIndex *pindexParkedDescendant = pindexMostWork;
                    while (pindexParkedDescendant &&
                           pindexParkedDescendant != pindexConnect) {
                        pindexParkedDescendant->nStatus =
                            pindexParkedDescendant->nStatus.withParkedParent();
                        m_blockman.m_dirty_blockindex.insert(
                            pindexParkedDescendant);
                        setBlockIndexCandidates.erase(pindexParkedDescendant);
                        pindexParkedDescendant = pindexParkedDescendant->pprev;
                    }
                    // A descendant may already supply the batch-policy grace
                    // work when its ancestor is parked for the first time.
                    // Let FindMostWorkChain apply the ordinary work/finality
                    // checks instead of losing that candidate until new data.
                    if (pindexConnect->m_preconsensus_policy_parked &&
                        pindexMostWork != pindexConnect) {
                        TryAddBlockIndexCandidate(pindexMostWork);
                    }
                    fContinue = false;
                    break;
                }

                // A system error occurred (disk space, database error, ...).
                // Make the mempool consistent with the current tip, just in
                // case any observers try to use it before shutdown.
                if (m_mempool) {
                    disconnectpool.updateMempoolForReorg(*this, false,
                                                         *m_mempool);
                }
                return false;
            } else {
                PruneBlockIndexCandidates();
                if (!pindexOldTip ||
                    m_chain.Tip()->nChainWork > pindexOldTip->nChainWork) {
                    // We're in a better position than we were. Return
                    // temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
    }

    if (m_mempool) {
        if (fBlocksDisconnected || !disconnectpool.isEmpty()) {
            // If any blocks were disconnected, we need to update the mempool
            // even if disconnectpool is empty. The disconnectpool may also be
            // non-empty if the mempool was imported due to new validation rules
            // being in effect.
            LogEvent(BCLog::MEMPOOL, "mempool_reorg_update",
                     "Updating mempool due to reorganization or rules "
                     "upgrade/downgrade");
            disconnectpool.updateMempoolForReorg(*this, true, *m_mempool);
        }

        m_mempool->check(this->CoinsTip(), this->m_chain.Height() + 1);
    }

    // Callbacks/notifications for a new best chain.
    if (fInvalidFound) {
        CheckForkWarningConditionsOnNewFork(pindexMostWork);
    } else {
        CheckForkWarningConditions();
    }

    return true;
}

static SynchronizationState GetSynchronizationState(bool init,
                                                    bool blockfiles_indexed) {
    if (!init) {
        return SynchronizationState::POST_INIT;
    }
    if (!blockfiles_indexed) {
        return SynchronizationState::INIT_REINDEX;
    }
    return SynchronizationState::INIT_DOWNLOAD;
}

bool ChainstateManager::NotifyHeaderTip() {
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    CBlockIndex *pindexHeader = nullptr;
    {
        LOCK(GetMutex());
        pindexHeader = m_best_header;

        if (pindexHeader != m_last_notified_header) {
            fNotify = true;
            fInitialBlockDownload = IsInitialBlockDownload();
            m_last_notified_header = pindexHeader;
        }
    }

    // Send block tip changed notifications without the lock held
    if (fNotify) {
        GetNotifications().headerTip(
            GetSynchronizationState(fInitialBlockDownload,
                                    m_blockman.m_blockfiles_indexed),
            pindexHeader->nHeight, pindexHeader->nTime, false);
    }
    return fNotify;
}

static void LimitValidationInterfaceQueue(ValidationSignals &signals)
    LOCKS_EXCLUDED(cs_main) {
    AssertLockNotHeld(cs_main);

    if (signals.CallbacksPending() > 10) {
        signals.SyncWithValidationInterfaceQueue();
    }
}

bool Chainstate::ActivateBestChain(BlockValidationState &state,
                                   std::shared_ptr<const CBlock> pblock,
                                   avalanche::Processor *const avalanche) {
    AssertLockNotHeld(m_chainstate_mutex);

    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!
    AssertLockNotHeld(::cs_main);

    // ABC maintains a fair degree of expensive-to-calculate internal state
    // because this function periodically releases cs_main so that it does not
    // lock up other threads for too long during large connects - and to allow
    // for e.g. the callback queue to drain we use m_chainstate_mutex to enforce
    // mutual exclusion so that only one caller may execute this function at a
    // time
    LOCK(m_chainstate_mutex);

    // Belt-and-suspenders check that we aren't attempting to advance the
    // background chainstate past the snapshot base block.
    if (WITH_LOCK(::cs_main, return m_disabled)) {
        LogInfoEvent(
            BCLog::ALL, "disabled_chainstate_advance_refused",
            "m_disabled is set - this chainstate should not be in operation. Please report this as a bug. {bug_report_url}")
            .Field(BCLog::LogField::BugReportURL, PACKAGE_BUGREPORT);
        return false;
    }

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    bool exited_ibd{false};
    do {
        // Block until the validation queue drains. This should largely
        // never happen in normal operation, however may happen during
        // reindex, causing memory blowup if we run too far ahead.
        // Note that if a validationinterface callback ends up calling
        // ActivateBestChain this may lead to a deadlock! We should
        // probably have a DEBUG_LOCKORDER test for this in the future.
        if (m_chainman.m_options.signals) {
            LimitValidationInterfaceQueue(*m_chainman.m_options.signals);
        }

        std::vector<const CBlockIndex *> blocksToReconcile;
        bool blocks_connected = false;

        {
            LOCK(cs_main);
            // Lock transaction pool for at least as long as it takes for
            // updateMempoolForReorg to be executed if needed
            LOCK(MempoolMutex());
            MempoolTipSection tip_section{*this};
            const bool was_in_ibd = m_chainman.IsInitialBlockDownload();
            CBlockIndex *starting_tip = m_chain.Tip();
            do {
                // We absolutely may not unlock cs_main until we've made forward
                // progress (with the exception of shutdown due to hardware
                // issues, low disk space, etc).

                if (pindexMostWork == nullptr) {
                    pindexMostWork =
                        FindMostWorkChain(blocksToReconcile, avalanche);
                }

                // Whether we have anything to do at all.
                if (pindexMostWork == nullptr ||
                    pindexMostWork == m_chain.Tip()) {
                    break;
                }

                bool fInvalidFound = false;
                std::shared_ptr<const CBlock> nullBlockPtr;
                // BlockConnected signals must be sent for the original role;
                // in case snapshot validation is completed during
                // ActivateBestChainStep, the result of GetRole() changes from
                // BACKGROUND to NORMAL.
                const ChainstateRole chainstate_role{this->GetRole()};
                if (!ActivateBestChainStep(
                        state, pindexMostWork,
                        pblock && pblock->GetHash() ==
                                      pindexMostWork->GetBlockHash()
                            ? pblock
                            : nullBlockPtr,
                        fInvalidFound, avalanche, chainstate_role)) {
                    // A system error occurred
                    return false;
                }
                blocks_connected = true;

                if (fInvalidFound ||
                    (pindexMostWork &&
                     pindexMostWork->nStatus.isOnParkedChain())) {
                    // Wipe cache, we may need another branch now.
                    pindexMostWork = nullptr;
                }

                pindexNewTip = m_chain.Tip();

                // This will have been toggled in
                // ActivateBestChainStep -> ConnectTip ->
                // MaybeCompleteSnapshotValidation, if at all, so we should
                // catch it here.
                //
                // Break this do-while to ensure we don't advance past the base
                // snapshot.
                if (m_disabled) {
                    break;
                }
            } while (!m_chain.Tip() ||
                     (starting_tip && CBlockIndexWorkComparator()(
                                          m_chain.Tip(), starting_tip)));

            // Check the index once we're done with the above loop, since
            // we're going to release cs_main soon. If the index is in a bad
            // state now, then it's better to know immediately rather than
            // randomly have it cause a problem in a race.
            m_chainman.CheckBlockIndex();
            SyncHeaderHistoryTreeToChain();
            ApplyPendingAvalancheFinalization();

            if (blocks_connected) {
                const CBlockIndex *pindexFork = m_chain.FindFork(starting_tip);
                bool still_in_ibd = m_chainman.IsInitialBlockDownload();

                if (was_in_ibd && !still_in_ibd) {
                    // Active chainstate has exited IBD
                    exited_ibd = true;
                }

                // Notify external listeners about the new tip.
                // Enqueue while holding cs_main to ensure that UpdatedBlockTip
                // is called in the order in which blocks are connected
                if (this == &m_chainman.ActiveChainstate() &&
                    pindexFork != pindexNewTip) {
                    // Notify ValidationInterface subscribers
                    if (m_chainman.m_options.signals) {
                        m_chainman.m_options.signals->UpdatedBlockTip(
                            pindexNewTip, pindexFork, still_in_ibd);
                    }

                    // Always notify the UI if a new block tip was connected
                    if (kernel::IsInterrupted(
                            m_chainman.GetNotifications().blockTip(
                                GetSynchronizationState(
                                    still_in_ibd,
                                    m_chainman.m_blockman.m_blockfiles_indexed),
                                *pindexNewTip))) {
                        // Just breaking and returning success for now. This
                        // could be changed to bubble up the kernel::Interrupted
                        // value to the caller so the caller could distinguish
                        // between completed and interrupted operations.
                        break;
                    }
                }
            }
        } // release cs_main and MempoolMutex
        // Notify external listeners about the new tip, even if pindexFork
        // == pindexNewTip.
        if (blocks_connected && m_chainman.m_options.signals &&
            this == &m_chainman.ActiveChainstate()) {
            m_chainman.m_options.signals->ActiveTipChange(
                *Assert(pindexNewTip), m_chainman.IsInitialBlockDownload());
        }
        // When we reach this point, we switched to a new tip (stored in
        // pindexNewTip).
        if (avalanche) {
            const CBlockIndex *pfinalized =
                WITH_LOCK(cs_avalancheFinalizedBlockIndex,
                          return m_avalancheFinalizedBlockIndex);
            for (const CBlockIndex *pindex : blocksToReconcile) {
                avalanche->addToReconcile(pindex);

                // Compute staking rewards for all blocks with more chainwork to
                // just after the finalized block. We could stop at the fork
                // point, but this is more robust.
                if (blocks_connected) {
                    const CBlockIndex *pindexTest = pindex;
                    while (pindexTest && pindexTest != pfinalized) {
                        if (pindexTest->nHeight < pindex->nHeight - 3) {
                            // Only compute up to some max depth
                            break;
                        }
                        avalanche->computeStakingReward(pindexTest);
                        pindexTest = pindexTest->pprev;
                    }
                }
            }
        }

        if (!blocks_connected) {
            return true;
        }

        if (exited_ibd) {
            // If a background chainstate is in use, we may need to rebalance
            // our allocation of caches once a chainstate exits initial block
            // download.
            LOCK(::cs_main);
            m_chainman.MaybeRebalanceCaches();
        }

        if (WITH_LOCK(::cs_main, return m_disabled)) {
            // Background chainstate has reached the snapshot base block, so
            // exit.

            // Restart indexes to resume indexing for all blocks unique to the
            // snapshot chain. This resumes indexing "in order" from where the
            // indexing on the background validation chain left off.
            //
            // This cannot be done while holding cs_main (within
            // MaybeCompleteSnapshotValidation) or a cs_main deadlock will
            // occur.
            if (m_chainman.snapshot_download_completed) {
                m_chainman.snapshot_download_completed();
            }
            break;
        }

        // We check interrupt only after giving ActivateBestChainStep a chance
        // to run once so that we never interrupt before connecting the genesis
        // block during LoadChainTip(). Previously this caused an assert()
        // failure during interrupt in such cases as the UTXO DB flushing checks
        // that the best block hash is non-null.
        if (m_chainman.m_interrupt) {
            break;
        }
    } while (pindexNewTip != pindexMostWork);

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(state, FlushStateMode::PERIODIC)) {
        return false;
    }

    return true;
}

bool Chainstate::PreciousBlock(BlockValidationState &state, CBlockIndex *pindex,
                               avalanche::Processor *const avalanche) {
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);
    {
        LOCK(cs_main);
        if (pindex->nChainWork < m_chain.Tip()->nChainWork) {
            // Nothing to do, this block is not at the tip.
            return true;
        }

        if (m_chain.Tip()->nChainWork > m_chainman.nLastPreciousChainwork) {
            // The chain has been extended since the last call, reset the
            // counter.
            m_chainman.nBlockReverseSequenceId = -1;
        }

        m_chainman.nLastPreciousChainwork = m_chain.Tip()->nChainWork;
        setBlockIndexCandidates.erase(pindex);
        pindex->nSequenceId = m_chainman.nBlockReverseSequenceId;
        if (m_chainman.nBlockReverseSequenceId >
            std::numeric_limits<int32_t>::min()) {
            // We can't keep reducing the counter if somebody really wants to
            // call preciousblock 2**31-1 times on the same set of tips...
            m_chainman.nBlockReverseSequenceId--;
        }

        // In case this was parked, unpark it.
        UnparkBlock(pindex);

        // Make sure it is added to the candidate list if appropriate.
        if (pindex->IsValid(BlockValidity::TRANSACTIONS) &&
            pindex->HaveNumChainTxs()) {
            setBlockIndexCandidates.insert(pindex);
            PruneBlockIndexCandidates();
        }
    }

    return ActivateBestChain(state, /*pblock=*/nullptr, avalanche);
}

namespace {
// Leverage RAII to run a functor at scope end
template <typename Func> struct Defer {
    Func func;
    Defer(Func &&f) : func(std::move(f)) {}
    ~Defer() { func(); }
};
} // namespace

bool Chainstate::UnwindBlock(BlockValidationState &state, CBlockIndex *pindex,
                             bool invalidate) {
    // Genesis block can't be invalidated or parked
    assert(pindex);
    if (pindex->nHeight == 0) {
        return false;
    }

    CBlockIndex *to_mark_failed_or_parked = pindex;
    bool pindex_was_in_chain = false;
    int disconnected = 0;

    // We do not allow ActivateBestChain() to run while UnwindBlock() is
    // running, as that could cause the tip to change while we disconnect
    // blocks. (Note for backport of Core PR16849: we acquire
    // LOCK(m_chainstate_mutex) in the Park, Invalidate and FinalizeBlock
    // functions due to differences in our code)
    AssertLockHeld(m_chainstate_mutex);

    // We'll be acquiring and releasing cs_main below, to allow the validation
    // callbacks to run. However, we should keep the block index in a
    // consistent state as we disconnect blocks -- in particular we need to
    // add equal-work blocks to setBlockIndexCandidates as we disconnect.
    // To avoid walking the block index repeatedly in search of candidates,
    // build a map once so that we can look up candidate blocks by chain
    // work as we go.
    std::multimap<const arith_uint256, CBlockIndex *> candidate_blocks_by_work;

    {
        LOCK(cs_main);
        for (auto &entry : m_blockman.m_block_index) {
            CBlockIndex *candidate = &entry.second;
            // We don't need to put anything in our active chain into the
            // multimap, because those candidates will be found and considered
            // as we disconnect.
            // Instead, consider only non-active-chain blocks that have at
            // least as much work as where we expect the new tip to end up.
            if (!m_chain.Contains(candidate) &&
                !CBlockIndexWorkComparator()(candidate, pindex->pprev) &&
                candidate->IsValid(BlockValidity::TRANSACTIONS) &&
                candidate->HaveNumChainTxs()) {
                candidate_blocks_by_work.insert(
                    std::make_pair(candidate->nChainWork, candidate));
            }
        }
    }

    {
        LOCK(cs_main);
        // Lock for as long as disconnectpool is in scope to make sure
        // UpdateMempoolForReorg is called after DisconnectTip without unlocking
        // in between
        LOCK(MempoolMutex());
        // Declared before `deferred`, so that it ends after the re-admissions.
        MempoolTipSection tip_section{*this};

        constexpr int maxDisconnectPoolBlocks = 10;
        bool ret = false;
        DisconnectedBlockTransactions disconnectpool;
        // After 10 blocks this becomes nullptr, so that DisconnectTip will
        // stop giving us unwound block txs if we are doing a deep unwind.
        DisconnectedBlockTransactions *optDisconnectPool = &disconnectpool;

        // Disable thread safety analysis because we can't require m_mempool->cs
        // as m_mempool can be null. We keep the runtime analysis though.
        Defer deferred([&]() NO_THREAD_SAFETY_ANALYSIS {
            AssertLockHeld(cs_main);
            if (m_mempool && !disconnectpool.isEmpty()) {
                AssertLockHeld(m_mempool->cs);
                // DisconnectTip will add transactions to disconnectpool.
                // When all unwinding is done and we are on a new tip, we must
                // add all transactions back to the mempool against the new tip.
                disconnectpool.updateMempoolForReorg(*this,
                                                     /* fAddToMempool = */ ret,
                                                     *m_mempool);
            }
        });

        // Disconnect (descendants of) pindex, and mark them invalid.
        while (true) {
            if (m_chainman.m_interrupt) {
                break;
            }

            // Make sure the queue of validation callbacks doesn't grow
            // unboundedly.
            // FIXME this commented code is a regression and could cause OOM if
            // a very old block is invalidated via the invalidateblock RPC.
            // This can be uncommented if the main signals are moved away from
            // cs_main or this code is refactored so that cs_main can be
            // released at this point.
            //
            // LimitValidationInterfaceQueue();

            if (!m_chain.Contains(pindex)) {
                break;
            }

            if (m_mempool && disconnected == 0) {
                // On first iteration, we grab all the mempool txs to preserve
                // topological ordering. This has the side-effect of temporarily
                // clearing the mempool, but we will re-add later in
                // updateMempoolForReorg() (above). This technique guarantees
                // mempool consistency as well as ensures that our topological
                // entry_id index is always correct.
                disconnectpool.importMempool(*m_mempool);
            }

            pindex_was_in_chain = true;
            CBlockIndex *invalid_walk_tip = m_chain.Tip();

            // ActivateBestChain considers blocks already in m_chain
            // unconditionally valid already, so force disconnect away from it.

            ret = DisconnectTip(state, optDisconnectPool);
            ++disconnected;

            if (optDisconnectPool && disconnected > maxDisconnectPoolBlocks) {
                // Stop using the disconnect pool after 10 blocks. After 10
                // blocks we no longer add block tx's to the disconnectpool.
                // However, when this scope ends we will reconcile what's
                // in the pool with the new tip (in the deferred d'tor above).
                optDisconnectPool = nullptr;
            }

            if (!ret) {
                return false;
            }

            assert(invalid_walk_tip->pprev == m_chain.Tip());

            // We immediately mark the disconnected blocks as invalid.
            // This prevents a case where pruned nodes may fail to
            // invalidateblock and be left unable to start as they have no tip
            // candidates (as there are no blocks that meet the "have data and
            // are not invalid per nStatus" criteria for inclusion in
            // setBlockIndexCandidates).

            invalid_walk_tip->nStatus =
                invalidate ? invalid_walk_tip->nStatus.withFailed()
                           : invalid_walk_tip->nStatus.withParked();

            m_blockman.m_dirty_blockindex.insert(invalid_walk_tip);
            setBlockIndexCandidates.insert(invalid_walk_tip->pprev);

            if (invalid_walk_tip == to_mark_failed_or_parked->pprev &&
                (invalidate ? to_mark_failed_or_parked->nStatus.hasFailed()
                            : to_mark_failed_or_parked->nStatus.isParked())) {
                // We only want to mark the last disconnected block as
                // Failed (or Parked); its children need to be FailedParent (or
                // ParkedParent) instead.
                to_mark_failed_or_parked->nStatus =
                    (invalidate
                         ? to_mark_failed_or_parked->nStatus.withFailed(false)
                               .withFailedParent()
                         : to_mark_failed_or_parked->nStatus.withParked(false)
                               .withParkedParent());

                m_blockman.m_dirty_blockindex.insert(to_mark_failed_or_parked);
            }

            // Add any equal or more work headers to setBlockIndexCandidates
            auto candidate_it = candidate_blocks_by_work.lower_bound(
                invalid_walk_tip->pprev->nChainWork);
            while (candidate_it != candidate_blocks_by_work.end()) {
                if (!CBlockIndexWorkComparator()(candidate_it->second,
                                                 invalid_walk_tip->pprev)) {
                    setBlockIndexCandidates.insert(candidate_it->second);
                    candidate_it = candidate_blocks_by_work.erase(candidate_it);
                } else {
                    ++candidate_it;
                }
            }

            // Track the last disconnected block, so we can correct its
            // FailedParent (or ParkedParent) status in future iterations, or,
            // if it's the last one, call InvalidChainFound on it.
            to_mark_failed_or_parked = invalid_walk_tip;
        }
    }

    m_chainman.CheckBlockIndex();
    CBlockIndex *new_tip;

    {
        LOCK(cs_main);
        if (m_chain.Contains(to_mark_failed_or_parked)) {
            // If the to-be-marked invalid block is in the active chain,
            // something is interfering and we can't proceed.
            return false;
        }

        // Mark pindex (or the last disconnected block) as invalid (or parked),
        // even when it never was in the main chain.
        to_mark_failed_or_parked->nStatus =
            invalidate ? to_mark_failed_or_parked->nStatus.withFailed()
                       : to_mark_failed_or_parked->nStatus.withParked();
        m_blockman.m_dirty_blockindex.insert(to_mark_failed_or_parked);
        if (invalidate) {
            m_chainman.m_failed_blocks.insert(to_mark_failed_or_parked);
        }

        // If any new blocks somehow arrived while we were disconnecting
        // (above), then the pre-calculation of what should go into
        // setBlockIndexCandidates may have missed entries. This would
        // technically be an inconsistency in the block index, but if we clean
        // it up here, this should be an essentially unobservable error.
        // Loop back over all block index entries and add any missing entries
        // to setBlockIndexCandidates.
        for (auto &[_, block_index] : m_blockman.m_block_index) {
            if (block_index.IsValid(BlockValidity::TRANSACTIONS) &&
                block_index.HaveNumChainTxs() &&
                !setBlockIndexCandidates.value_comp()(&block_index,
                                                      m_chain.Tip())) {
                setBlockIndexCandidates.insert(&block_index);
            }
        }

        if (invalidate) {
            InvalidChainFound(to_mark_failed_or_parked);
        }
        // Fetch the tip while still holding cs_main, to be used later for the
        // ActiveTipChange signal.
        new_tip = m_chain.Tip();
    }

    // Only notify about a new block tip if the active chain was modified.
    if (pindex_was_in_chain) {
        // Ignoring return value for now, this could be changed to bubble up
        // kernel::Interrupted value to the caller so the caller could
        // distinguish between completed and interrupted operations. It might
        // also make sense for the blockTip notification to have an enum
        // parameter indicating the source of the tip change so hooks can
        // distinguish user-initiated invalidateblock changes from other
        // changes.
        (void)m_chainman.GetNotifications().blockTip(
            GetSynchronizationState(m_chainman.IsInitialBlockDownload(),
                                    m_chainman.m_blockman.m_blockfiles_indexed),
            *to_mark_failed_or_parked->pprev);

        // Fire ActiveTipChange now for the current chain tip to make sure
        // clients are notified. ActivateBestChain may call this as well, but
        // not necessarily.
        if (m_chainman.m_options.signals) {
            m_chainman.m_options.signals->ActiveTipChange(
                *Assert(new_tip), m_chainman.IsInitialBlockDownload());
        }
    }
    return true;
}

bool Chainstate::InvalidateBlock(BlockValidationState &state,
                                 CBlockIndex *pindex) {
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);
    // See 'Note for backport of Core PR16849' in Chainstate::UnwindBlock
    LOCK(m_chainstate_mutex);

    if (auto *metrics{node::GetNodeMetrics()}) {
        metrics->blocks_invalid.Add(/*invalidateblock=*/1);
    }
    return UnwindBlock(state, pindex, true);
}

bool Chainstate::ParkBlock(BlockValidationState &state, CBlockIndex *pindex) {
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);
    // See 'Note for backport of Core PR16849' in Chainstate::UnwindBlock
    LOCK(m_chainstate_mutex);

    node::CountParkedBlock(node::BlockParkReason::REQUESTED);
    return UnwindBlock(state, pindex, false);
}

template <typename F>
bool Chainstate::UpdateFlagsForBlock(CBlockIndex *pindexBase,
                                     CBlockIndex *pindex, F f) {
    BlockStatus newStatus = f(pindex->nStatus);
    if (pindex->nStatus != newStatus &&
        (!pindexBase ||
         pindex->GetAncestor(pindexBase->nHeight) == pindexBase)) {
        pindex->nStatus = newStatus;
        if (!newStatus.isOnParkedChain()) {
            pindex->m_preconsensus_policy_parked = false;
        }
        m_blockman.m_dirty_blockindex.insert(pindex);
        // Every block in m_failed_blocks is marked failed: AcceptBlockHeader
        // relies on it. Asking isValid() here instead would keep a block
        // whose mark was just cleared in the set whenever the node has only
        // its header, which is never valid up to its transactions.
        if (!newStatus.hasFailed()) {
            m_chainman.m_failed_blocks.erase(pindex);
        }

        if (pindex->IsValid(BlockValidity::TRANSACTIONS) &&
            pindex->HaveNumChainTxs() &&
            setBlockIndexCandidates.value_comp()(m_chain.Tip(), pindex)) {
            setBlockIndexCandidates.insert(pindex);
        }
        return true;
    }
    return false;
}

template <typename F, typename C, typename AC>
void Chainstate::UpdateFlags(CBlockIndex *pindex, CBlockIndex *&pindexReset,
                             F f, C fChild, AC fAncestorWasChanged) {
    AssertLockHeld(cs_main);

    // Update the current block and ancestors; while we're doing this, identify
    // which was the deepest ancestor we changed.
    CBlockIndex *pindexDeepestChanged = pindex;
    for (auto pindexAncestor = pindex; pindexAncestor != nullptr;
         pindexAncestor = pindexAncestor->pprev) {
        if (UpdateFlagsForBlock(nullptr, pindexAncestor, f)) {
            pindexDeepestChanged = pindexAncestor;
        }
    }

    if (pindexReset &&
        pindexReset->GetAncestor(pindexDeepestChanged->nHeight) ==
            pindexDeepestChanged) {
        // reset pindexReset if it had a modified ancestor.
        pindexReset = nullptr;
    }

    // Update all blocks under modified blocks.
    for (auto &[_, block_index] : m_blockman.m_block_index) {
        UpdateFlagsForBlock(pindex, &block_index, fChild);
        UpdateFlagsForBlock(pindexDeepestChanged, &block_index,
                            fAncestorWasChanged);
    }
}

void Chainstate::SetBlockFailureFlags(CBlockIndex *invalid_block) {
    AssertLockHeld(cs_main);

    for (auto &[_, block_index] : m_blockman.m_block_index) {
        if (block_index.GetAncestor(invalid_block->nHeight) == invalid_block &&
            !block_index.nStatus.isInvalid()) {
            block_index.nStatus = block_index.nStatus.withFailedParent();
        }
    }
}

void Chainstate::ResetBlockFailureFlags(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);

    UpdateFlags(
        pindex, m_chainman.m_best_invalid,
        [](const BlockStatus status) {
            return status.withClearedFailureFlags();
        },
        [](const BlockStatus status) {
            return status.withClearedFailureFlags();
        },
        [](const BlockStatus status) {
            return status.withFailedParent(false);
        });
}

void Chainstate::TryAddBlockIndexCandidate(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);
    // The block only is a candidate for the most-work-chain if it has the same
    // or more work than our current tip.
    if (m_chain.Tip() != nullptr &&
        setBlockIndexCandidates.value_comp()(pindex, m_chain.Tip())) {
        return;
    }

    bool is_active_chainstate = this == &m_chainman.ActiveChainstate();
    if (is_active_chainstate) {
        // The active chainstate should always add entries that have more
        // work than the tip.
        setBlockIndexCandidates.insert(pindex);
    } else if (!m_disabled) {
        // For the background chainstate, we only consider connecting blocks
        // towards the snapshot base (which can't be nullptr or else we'll
        // never make progress).
        const CBlockIndex *snapshot_base{
            Assert(m_chainman.GetSnapshotBaseBlock())};
        if (snapshot_base->GetAncestor(pindex->nHeight) == pindex) {
            setBlockIndexCandidates.insert(pindex);
        }
    }
}

void Chainstate::UnparkBlockImpl(CBlockIndex *pindex, bool fClearChildren) {
    AssertLockHeld(cs_main);
    pindex->m_preconsensus_policy_parked = false;

    UpdateFlags(
        pindex, m_chainman.m_best_parked,
        [](const BlockStatus status) {
            return status.withClearedParkedFlags();
        },
        [fClearChildren](const BlockStatus status) {
            return fClearChildren ? status.withClearedParkedFlags()
                                  : status.withParkedParent(false);
        },
        [](const BlockStatus status) {
            return status.withParkedParent(false);
        });
}

void Chainstate::UnparkBlockAndChildren(CBlockIndex *pindex) {
    return UnparkBlockImpl(pindex, true);
}

void Chainstate::UnparkBlock(CBlockIndex *pindex) {
    return UnparkBlockImpl(pindex, false);
}

void Chainstate::SetAvalancheFinalizedBlock(const CBlockIndex *pindex,
                                            bool announce) {
    AssertLockHeld(::cs_main);
    AssertLockNotHeld(cs_avalancheFinalizedBlockIndex);
    {
        LOCK(cs_avalancheFinalizedBlockIndex);
        m_avalancheFinalizedBlockIndex = pindex;
        // A remembered block that is final now is no longer waiting, and
        // clearing finality forgets it.
        if (m_avalanchePendingFinalizedBlockIndex &&
            (!pindex ||
             pindex->GetAncestor(
                 m_avalanchePendingFinalizedBlockIndex->nHeight) ==
                 m_avalanchePendingFinalizedBlockIndex)) {
            m_avalanchePendingFinalizedBlockIndex = nullptr;
        }
    }
    // Only the active chainstate's finality is kept: it is written with the
    // next block index flush.
    if (this == &m_chainman.ActiveChainstate()) {
        m_blockman.SetFinalizedBlock(
            pindex ? std::optional<BlockHash>{pindex->GetBlockHash()}
                   : std::nullopt);
    }
    if (announce) {
        node::PublishChainTipSnapshot(m_chainman, m_mempool);
    }
}

bool Chainstate::AvalancheFinalizeBlock(CBlockIndex *pindex,
                                        avalanche::Processor &avalanche) {
    AssertLockHeld(::cs_main);
    AssertLockNotHeld(cs_avalancheFinalizedBlockIndex);

    if (!pindex) {
        return false;
    }

    if (!m_chain.Contains(pindex)) {
        // The vote does not move this node to another chain. It is kept so
        // that the block is final as soon as the node's own chain selection
        // makes it active; the block is not polled again.
        if (!pindex->nStatus.isInvalid()) {
            LOCK(cs_avalancheFinalizedBlockIndex);
            // A vote for a block below the one remembered adds nothing.
            if (!m_avalanchePendingFinalizedBlockIndex ||
                m_avalanchePendingFinalizedBlockIndex->GetAncestor(
                    pindex->nHeight) != pindex) {
                m_avalanchePendingFinalizedBlockIndex = pindex;
            }
        }
        LogEvent(
            BCLog::AVALANCHE, "avalanche_finalized_block_not_active",
            "The block to mark finalized by avalanche is not on the active chain: {block_hash}")
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
        return false;
    }

    if (IsBlockAvalancheFinalized(pindex)) {
        return true;
    }

    SetAvalancheFinalizedBlock(pindex, /*announce=*/true);

    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockFinalized(pindex);
    }

    return true;
}

void Chainstate::ApplyPendingAvalancheFinalization() {
    AssertLockHeld(::cs_main);
    const CBlockIndex *pending =
        WITH_LOCK(cs_avalancheFinalizedBlockIndex,
                  return m_avalanchePendingFinalizedBlockIndex);
    if (!pending || !m_chain.Contains(pending)) {
        return;
    }
    if (!IsBlockAvalancheFinalized(pending)) {
        LogInfoEvent(
            BCLog::ALL, "avalanche_finalized_block_now_active",
            "Block {block_hash} was voted final before it was on the active chain and is marked final now.")
            .Field(BCLog::LogField::BlockHash, pending->GetBlockHash());
        SetAvalancheFinalizedBlock(pending, /*announce=*/true);
        if (m_chainman.m_options.signals) {
            m_chainman.m_options.signals->BlockFinalized(pending);
        }
    }
    LOCK(cs_avalancheFinalizedBlockIndex);
    m_avalanchePendingFinalizedBlockIndex = nullptr;
}

void Chainstate::ClearAvalancheFinalizedBlock() {
    LOCK(::cs_main);
    // Also forgets a block that was waiting to become final.
    SetAvalancheFinalizedBlock(nullptr, /*announce=*/true);
}

void Chainstate::RestoreAvalancheFinalizedBlock() {
    AssertLockHeld(::cs_main);
    const std::optional<BlockHash> stored = m_blockman.GetFinalizedBlock();
    if (!stored) {
        return;
    }
    // The record is written with the block index, which can be ahead of the
    // chainstate after an unclean stop, and an operator can rebuild either.
    // Whatever is found, finality is only ever claimed for a block of the
    // active chain, and never for more than the record said.
    const CBlockIndex *pindex = m_blockman.LookupBlockIndex(*stored);
    const CBlockIndex *final_block =
        pindex && m_chain.Tip() ? m_chain.FindFork(pindex) : nullptr;
    if (final_block && final_block->nHeight == 0) {
        final_block = nullptr;
    }
    if (final_block == pindex) {
        LogInfoEvent(BCLog::ALL, "avalanche_finalized_block_restored",
                     "Restored finalized block {block_hash}.")
            .Field(BCLog::LogField::BlockHash, *stored);
    } else {
        LogInfoEvent(
            BCLog::ALL, "avalanche_finalized_block_restore_fallback",
            "The recorded finalized block {block_hash} is not on the active chain; finality resumes from {reason}.")
            .Field(BCLog::LogField::BlockHash, *stored)
            .Field(BCLog::LogField::Reason,
                   final_block ? final_block->GetBlockHash().ToString()
                               : std::string("nothing"));
    }
    // The record itself is left as it is: the recorded block is final again
    // once it is back on the active chain, in this run or a later one.
    LOCK(cs_avalancheFinalizedBlockIndex);
    m_avalancheFinalizedBlockIndex = final_block;
    m_avalanchePendingFinalizedBlockIndex =
        pindex && final_block != pindex && !pindex->nStatus.isInvalid()
            ? pindex
            : nullptr;
}

bool Chainstate::IsBlockAvalancheFinalized(const CBlockIndex *pindex) const {
    LOCK(cs_avalancheFinalizedBlockIndex);
    return pindex && m_avalancheFinalizedBlockIndex &&
           m_avalancheFinalizedBlockIndex->GetAncestor(pindex->nHeight) ==
               pindex;
}

/**
 * Mark a block as having its data received and checked (up to
 * BLOCK_VALID_TRANSACTIONS).
 */
void ChainstateManager::ReceivedBlockTransactions(const CBlock &block,
                                                  CBlockIndex *pindexNew,
                                                  const FlatFilePos &pos) {
    pindexNew->nTx = block.vtx.size();
    // Typically nChainTX will be 0 at this point, but it can be nonzero if this
    // is a pruned block which is being downloaded again, or if this is an
    // assumeutxo snapshot block which has a hardcoded m_chain_tx_count value
    // from the snapshot metadata. If the pindex is not the snapshot block and
    // the m_chain_tx_count value is not zero, assert that value is actually
    // correct.
    auto prev_tx_sum = [](CBlockIndex &block) {
        return block.nTx + (block.pprev ? block.pprev->m_chain_tx_count : 0);
    };
    if (!Assume(pindexNew->m_chain_tx_count == 0 ||
                pindexNew->m_chain_tx_count == prev_tx_sum(*pindexNew) ||
                pindexNew == GetSnapshotBaseBlock())) {
        LogInfoEvent(
            BCLog::ALL, "block_chain_tx_count_unexpected",
            "Internal bug detected: block {height} has unexpected m_chain_tx_count {chain_tx_count} that should be {expected_chain_tx_count}. Please report this issue here: {bug_report_url}")
            .Field(BCLog::LogField::Height, pindexNew->nHeight)
            .Field(BCLog::LogField::ChainTxCount, pindexNew->m_chain_tx_count)
            .Field(BCLog::LogField::ExpectedChainTxCount,
                   prev_tx_sum(*pindexNew))
            .Field(BCLog::LogField::BugReportURL, PACKAGE_BUGREPORT);
        pindexNew->m_chain_tx_count = 0;
    }
    pindexNew->nSize = ::GetSerializeSize(block);
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus = pindexNew->nStatus.withData();
    pindexNew->RaiseValidity(BlockValidity::TRANSACTIONS);
    m_blockman.m_dirty_blockindex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->HaveNumChainTxs()) {
        // If pindexNew is the genesis block or all parents are
        // BLOCK_VALID_TRANSACTIONS.
        std::deque<CBlockIndex *> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to
        // be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            // Before setting m_chain_tx_count, assert that it is 0 or already
            // set to the correct value. This assert will fail after receiving
            // the assumeutxo snapshot block if assumeutxo snapshot metadata has
            // an incorrect hardcoded AssumeutxoData::m_chain_tx_count value.
            if (!Assume(pindex->m_chain_tx_count == 0 ||
                        pindex->m_chain_tx_count == prev_tx_sum(*pindex) ||
                        pindex == GetSnapshotBaseBlock())) {
                LogInfoEvent(
                    BCLog::ALL, "block_chain_tx_count_unexpected",
                    "Internal bug detected: block {height} has unexpected m_chain_tx_count {chain_tx_count} that should be {expected_chain_tx_count}. Please report this issue here: {bug_report_url}")
                    .Field(BCLog::LogField::Height, pindex->nHeight)
                    .Field(BCLog::LogField::ChainTxCount,
                           pindex->m_chain_tx_count)
                    .Field(BCLog::LogField::ExpectedChainTxCount,
                           prev_tx_sum(*pindex))
                    .Field(BCLog::LogField::BugReportURL, PACKAGE_BUGREPORT);
            }
            const bool was_fast_sync_base =
                (m_active_chainstate &&
                 pindex == m_active_chainstate->FastSyncPivotBase());
            pindex->m_chain_tx_count = prev_tx_sum(*pindex);
            if (was_fast_sync_base) {
                for (int h = pindex->nHeight + 1; h <= ActiveChain().Height();
                     ++h) {
                    CBlockIndex *desc = ActiveChain()[h];
                    if (desc && desc->nTx > 0 && desc->pprev) {
                        desc->m_chain_tx_count =
                            desc->nTx + desc->pprev->m_chain_tx_count;
                        m_blockman.m_dirty_blockindex.insert(desc);
                    }
                }
            }
            if (pindex->nSequenceId == 0) {
                // We assign a sequence is when transaction are received to
                // prevent a miner from being able to broadcast a block but not
                // its content. However, a sequence id may have been set
                // manually, for instance via PreciousBlock, in which case, we
                // don't need to assign one.
                pindex->nSequenceId = nBlockSequenceId++;
            }
            for (Chainstate *c : GetAll()) {
                c->TryAddBlockIndexCandidate(pindex);
            }

            std::pair<std::multimap<CBlockIndex *, CBlockIndex *>::iterator,
                      std::multimap<CBlockIndex *, CBlockIndex *>::iterator>
                range = m_blockman.m_blocks_unlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex *, CBlockIndex *>::iterator it =
                    range.first;
                queue.push_back(it->second);
                range.first++;
                m_blockman.m_blocks_unlinked.erase(it);
            }
        }
    } else if (pindexNew->pprev &&
               pindexNew->pprev->IsValid(BlockValidity::TREE)) {
        m_blockman.m_blocks_unlinked.insert(
            std::make_pair(pindexNew->pprev, pindexNew));
    }
}

/**
 * Return true if the provided block header is valid.
 * Only verify PoW if blockValidationOptions is configured to do so.
 * This allows validation of headers on which the PoW hasn't been done.
 * For example: to validate template handed to mining software.
 * Do not call this for any check that depends on the context.
 * For context-dependent calls, see ContextualCheckBlockHeader.
 */
static bool CheckBlockHeader(const CBlockHeader &block,
                             BlockValidationState &state,
                             const Consensus::Params &params,
                             BlockValidationOptions validationOptions) {
    // Check proof of work matches claimed amount
    if (validationOptions.shouldValidatePoW() &&
        !CheckProofOfWork(block.GetHash(), block.nBits, params)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "high-hash", "proof of work failed");
    }

    if (block.nHeaderVersion != lotus::v2::kHeaderVersion) {
        LogPrintf("ERROR: expected block version %u but got %u\n",
                  lotus::v2::kHeaderVersion, block.nHeaderVersion);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "bad-blk-version", "block version must be 2");
    }

    // The size the header declares is checked against the block size limit
    // in ContextualCheckBlockHeader: the limit depends on the earlier blocks
    // of the header's own chain.

    return true;
}

void RunOnValidationWorkers(size_t max_threads, size_t n_tasks,
                            const std::function<void(size_t)> &fn) {
    std::atomic<size_t> next{0};
    auto work = [&](size_t, size_t) {
        for (size_t i;
             (i = next.fetch_add(1, std::memory_order_relaxed)) < n_tasks;) {
            fn(i);
        }
    };
    const size_t threads{std::min(max_threads, n_tasks)};
    // Never wait for the pool: while ConnectBlock (or a mempool batch) uses
    // it, do the work on this thread, as before.
    if (!util::GetParallelRangeExecutor().TryRun(
            std::max<size_t>(threads, 1), 1, work)) {
        work(0, 1);
    }
}

uint256 ValidationBlockMerkleRoot(const CBlock &block, bool *mutated,
                                  size_t /*min_parallel_txs*/, size_t /*threads*/) {
    // Preserve native TransactionRoot and duplicate-TxId detection. Parallel
    // native hashing is a separate optimization, not SHA256D chunk reuse.
    return BlockMerkleRoot(block, mutated);
}

static bool CheckMerkleRoot(const CBlock &block, BlockValidationState &state) {
    if (block.m_checked_merkle_root) {
        return true;
    }

    bool mutated;
    uint256 merkle_root = BlockMerkleRoot(block, &mutated);

    // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
    // of transactions in a block without affecting the merkle root of a block,
    // while still invalidating it.
    if (mutated) {
        return state.Invalid(
            /*result=*/BlockValidationResult::BLOCK_MUTATED,
            /*reject_reason=*/"bad-txns-duplicate",
            /*debug_message=*/"duplicate transaction");
    }

    if (block.hashMerkleRoot != merkle_root) {
        return state.Invalid(
            /*result=*/BlockValidationResult::BLOCK_MUTATED,
            /*reject_reason=*/"bad-txnmrklroot",
            /*debug_message=*/"hashMerkleRoot mismatch");
    }

    block.m_checked_merkle_root = true;
    return true;
}

bool CheckBlock(const CBlock &block, BlockValidationState &state,
                const Consensus::Params &params,
                BlockValidationOptions validationOptions) {
    // These are checks that are independent of context.
    if (block.fChecked) {
        return true;
    }

    // Check that the header is valid (particularly PoW).  This is mostly
    // redundant with the call in AcceptBlockHeader.
    if (!CheckBlockHeader(block, state, params, validationOptions)) {
        return false;
    }

    // Check the merkle root.
    if (validationOptions.shouldValidateMerkleRoot() &&
        !CheckMerkleRoot(block, state)) {
        return false;
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.

    // First transaction must be coinbase.
    if (block.vtx.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-cb-missing", "first tx is not coinbase");
    }

    // Bail early if the block cannot have the size its header claims. There
    // is no other size limit: see CheckBlockHeader.
    if ((block.vtx.size() * MIN_TRANSACTION_SIZE) > block.GetSize()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-size-mismatch", "size limits failed");
    }

    auto currentBlockSize = ::GetSerializeSize(block);
    if (currentBlockSize != block.GetSize()) {
        LogPrintf("ERROR: block size mismatch: claims to have size %u, but "
                  "has %u\n",
                  block.GetSize(), currentBlockSize);
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-size-mismatch",
                             "block does not have the size it claims to have");
    }

    // And a valid coinbase.
    TxValidationState tx_state;
    if (!CheckCoinbase(*block.vtx[0], tx_state)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             tx_state.GetRejectReason(),
                             strprintf("Coinbase check failed (txid %s) %s",
                                       block.vtx[0]->GetId().ToString(),
                                       tx_state.GetDebugMessage()));
    }

    // Check transactions for regularity, skipping the first. Note that this
    // is the first time we check that all after the first are !IsCoinBase.
    if (block.vtx.size() >= 256) {
        const size_t n_regular = block.vtx.size() - 1;
        std::atomic<size_t> first_fail{n_regular};
        std::mutex err_mutex;
        TxValidationState first_tx_state;
        util::GetParallelRangeExecutor().Run(
            n_regular, 64, [&](size_t begin, size_t end) {
                TxValidationState local_state;
                for (size_t idx = begin; idx < end; ++idx) {
                    if (idx >= first_fail.load(std::memory_order_relaxed)) {
                        break;
                    }
                    if (!CheckRegularTransaction(*block.vtx[idx + 1],
                                                 local_state)) {
                        std::lock_guard<std::mutex> lk(err_mutex);
                        if (idx < first_fail.load(std::memory_order_relaxed)) {
                            first_fail.store(idx, std::memory_order_relaxed);
                            first_tx_state = local_state;
                        }
                        break;
                    }
                }
            });
        const size_t failed_idx = first_fail.load(std::memory_order_relaxed);
        if (failed_idx < n_regular) {
            const auto *tx = block.vtx[failed_idx + 1].get();
            return state.Invalid(
                BlockValidationResult::BLOCK_CONSENSUS,
                first_tx_state.GetRejectReason(),
                strprintf("Transaction check failed (txid %s) %s",
                          tx->GetId().ToString(),
                          first_tx_state.GetDebugMessage()));
        }
    } else {
        for (size_t i = 1; i < block.vtx.size(); i++) {
            auto *tx = block.vtx[i].get();
            if (!CheckRegularTransaction(*tx, tx_state)) {
                return state.Invalid(
                    BlockValidationResult::BLOCK_CONSENSUS,
                    tx_state.GetRejectReason(),
                    strprintf("Transaction check failed (txid %s) %s",
                              tx->GetId().ToString(),
                              tx_state.GetDebugMessage()));
            }
        }
    }

    if (validationOptions.shouldValidatePoW() &&
        validationOptions.shouldValidateMerkleRoot()) {
        block.fChecked = true;
    }

    return true;
}

bool HasValidProofOfWork(const std::vector<CBlockHeader> &headers,
                         const Consensus::Params &consensusParams) {
    return std::all_of(headers.cbegin(), headers.cend(),
                       [&](const auto &header) {
                           return CheckProofOfWork(
                               header.GetHash(), header.nBits, consensusParams);
                       });
}

bool IsBlockMutated(const CBlock &block) {
    BlockValidationState state;
    if (!CheckMerkleRoot(block, state)) {
        LogEvent(BCLog::VALIDATION, "validation_block_mutated",
                 "Block mutated: {error}")
            .Field(BCLog::LogField::Error, state.ToString());
        return true;
    }

    // The transaction root is the same for any order of the transactions
    // after the coinbase, and only the canonical order is valid: another
    // order is a mutation of the same block.
    for (size_t i = 2; i < block.vtx.size(); ++i) {
        if (!(block.vtx[i - 1]->GetId() < block.vtx[i]->GetId())) {
            LogPrintLevel(BCLog::VALIDATION, BCLog::Level::Debug,
                          "Block mutated: transactions out of order\n");
            return true;
        }
    }

    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase()) {
        // Consider the block mutated if any transaction is 64 bytes in size
        // (see 3.1 in "Weaknesses in Bitcoin’s Merkle Root Construction":
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/attachments/20190225/a27d8837/attachment-0001.pdf).
        //
        // Note: This is not a consensus change as this only applies to blocks
        // that don't have a coinbase transaction and would therefore already be
        // invalid.
        return std::any_of(block.vtx.begin(), block.vtx.end(),
                           [](auto &tx) { return GetSerializeSize(tx) == 64; });
    } else {
        // Theoretically it is still possible for a block with a 64 byte
        // coinbase transaction to be mutated but we neglect that possibility
        // here as it requires at least 224 bits of work.
    }

    return false;
}

arith_uint256
CalculateClaimedHeadersWork(const std::vector<CBlockHeader> &headers) {
    arith_uint256 total_work{0};
    for (const CBlockHeader &header : headers) {
        CBlockIndex dummy(header);
        total_work += GetBlockProof(dummy);
    }
    return total_work;
}

/**
 * Context-dependent validity checks.
 * By "context", we mean only the previous block headers, but not the UTXO
 * set; UTXO-related validity checks are done in ConnectBlock().
 * NOTE: This function is not currently invoked by ConnectBlock(), so we
 * should consider upgrade issues if we change which consensus rules are
 * enforced in this function (eg by adding a new consensus rule). See comment
 * in ConnectBlock().
 * Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlockHeader(
    const CBlockHeader &block, BlockValidationState &state,
    BlockManager &blockman, ChainstateManager &chainman,
    const CBlockIndex *pindexPrev, NodeClock::time_point now,
    const std::optional<CCheckpointData> &test_checkpoints = std::nullopt)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    AssertLockHeld(::cs_main);
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;

    const CChainParams &params = chainman.GetParams();

    // Check proof of work
    if (block.nBits != GetNextWorkRequired(pindexPrev, &block, params)) {
        LogInfoEvent(BCLog::ALL, "validation_bad_bits",
                     "bad bits after height: {height}")
            .Field(BCLog::LogField::Height, pindexPrev->nHeight);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "bad-diffbits", "incorrect proof of work");
    }

    // Check against checkpoints
    if (chainman.m_options.checkpoints_enabled) {
        const CCheckpointData &checkpoints =
            test_checkpoints ? test_checkpoints.value() : params.Checkpoints();

        // Check that the block chain matches the known block chain up to a
        // checkpoint.
        if (!Checkpoints::CheckBlock(checkpoints, nHeight, block.GetHash())) {
            LogEvent(
                BCLog::VALIDATION, "validation_checkpoint_rejected",
                "ERROR: {source_function}: rejected by checkpoint lock-in at {height}")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::Height, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT,
                                 "checkpoint mismatch");
        }

        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's
        // in our BlockIndex().

        const CBlockIndex *pcheckpoint =
            blockman.GetLastCheckpoint(checkpoints);
        if (pcheckpoint && nHeight < pcheckpoint->nHeight) {
            LogEvent(
                BCLog::VALIDATION, "validation_fork_before_checkpoint",
                "ERROR: {source_function}: forked chain older than last checkpoint (height {height})")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::Height, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT,
                                 "bad-fork-prior-to-checkpoint");
        }
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast()) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "time-too-old", "block's timestamp is too early");
    }

    if (block.nHeight != uint64_t(pindexPrev->nHeight + 1)) {
        LogPrintf("ERROR: expected block height %d but got %u\n",
                  pindexPrev->nHeight + 1, block.nHeight);
        return state.Invalid(
            BlockValidationResult::BLOCK_INVALID_HEADER, "bad-blk-height",
            "block height is not one higher than previous block");
    }

    // Check timestamp
    if (block.Time() > now + std::chrono::seconds{MAX_FUTURE_BLOCK_TIME}) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE,
                             "time-too-new",
                             "block timestamp too far in the future");
    }

    // The block size rule. The header declares the block's size and
    // CheckBlock requires the block to have exactly that size, so a block
    // over the limit is refused here, before any of it is fetched.
    const lotus::v2::BlockSizeLimitInfo size_limit{
        blockman.NextBlockSizeLimit(pindexPrev)};
    if (block.GetSize() > size_limit.limit) {
        const Consensus::BlockSizeLimitParams &rule{
            params.GetConsensus().blockSizeLimit};
        LogPrintf("Refused header %s at height %d: it declares a block of %u "
                  "bytes and the block size limit at that height is %u bytes "
                  "(the larger of %u and %u times the median, %u bytes, of "
                  "the previous %u blocks)\n",
                  block.GetHash().ToString(), nHeight, block.GetSize(),
                  size_limit.limit, rule.floor, rule.multiplier,
                  size_limit.median, size_limit.window_blocks);
        return state.Invalid(
            BlockValidationResult::BLOCK_INVALID_HEADER, "bad-blk-size",
            strprintf("declared size %u is over the block size limit %u",
                      block.GetSize(), size_limit.limit));
    }

    return true;
}

/**
 * The rule the coinbase version selects, for a block at a height of at least
 * 1. A V2 coinbase (version 7) commits to the parent block and height in its
 * input. A legacy coinbase (version 1 or 2) carries the BIP34 height in its
 * scriptSig and is valid only where the network allows it (regtest).
 */
static bool ContextualCheckCoinbase(const CTransaction &coinbase,
                                    BlockValidationState &state,
                                    const Consensus::Params &params,
                                    const CBlockIndex *pindexPrev,
                                    int nHeight) {
    if (coinbase.nVersion == 7) {
        if (pindexPrev == nullptr) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height", "missing parent block");
        }
        lotus::v2::Hash32 parent_id{};
        std::memcpy(parent_id.data(), pindexPrev->GetBlockHash().begin(), 32);
        std::string cb_err;
        if (!lotus::v2::CheckCoinbaseContext(coinbase.ToV2Transaction(),
                                             parent_id, uint64_t(nHeight),
                                             cb_err)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height", cb_err);
        }
    } else if ((coinbase.nVersion == 1 || coinbase.nVersion == 2) &&
               params.allowLegacyTransactions) {
        CScript expect = CScript() << nHeight;
        if (coinbase.vin[0].scriptSig.size() < expect.size() ||
            !std::equal(expect.begin(), expect.end(),
                        coinbase.vin[0].scriptSig.begin())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }
    } else {
        return state.Invalid(
            BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-version",
            strprintf("coinbase version %u is not allowed on this network",
                      uint32_t(coinbase.nVersion)));
    }
    return true;
}

/**
 * NOTE: This function is not currently invoked by ConnectBlock(), so we
 * should consider upgrade issues if we change which consensus rules are
 * enforced in this function (eg by adding a new consensus rule). See comment
 * in ConnectBlock().
 * Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlock(const CBlock &block,
                                 BlockValidationState &state,
                                 const ChainstateManager &chainman,
                                 const CBlockIndex *pindexPrev) {
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    // Always enforce BIP113 (Median Time Past) from genesis.
    const int64_t nMedianTimePast =
        pindexPrev == nullptr ? 0 : pindexPrev->GetMedianTimePast();

    const int64_t nLockTimeCutoff = nMedianTimePast;

    Consensus::Params params = chainman.GetConsensus();
    // The configured genesis commits to a symbolic version 1 transaction
    // on mainnet. Retain finality and size checks during reindex and import.
    if (!pindexPrev && block.GetHash() == params.hashGenesisBlock) {
        params.allowLegacyTransactions = true;
    }

    // Check transactions:
    // - canonical ordering
    // - ensure they are finalized
    // - check they have the minimum size
    const CTransaction *prevTx = nullptr;
    for (const auto &ptx : block.vtx) {
        const CTransaction &tx = *ptx;
        if (prevTx && (tx.GetId() <= prevTx->GetId())) {
            if (tx.GetId() == prevTx->GetId()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                     "tx-duplicate",
                                     strprintf("Duplicated transaction %s",
                                               tx.GetId().ToString()));
            }

            // The transaction root commits to the set of transactions, not
            // to their order, so anyone can reorder a valid block's
            // transactions without changing its hash. That makes this copy
            // of the block unusable, not the block the header names.
            return state.Invalid(
                BlockValidationResult::BLOCK_MUTATED, "tx-ordering",
                strprintf("Transaction order is invalid (%s < %s)",
                          tx.GetId().ToString(),
                          prevTx->GetId().ToString()));
        }

        if (prevTx || !tx.IsCoinBase()) {
            prevTx = &tx;
        }

        TxValidationState tx_state;
        if (!ContextualCheckTransaction(params, tx, tx_state, nHeight,
                                        nLockTimeCutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 tx_state.GetRejectReason(),
                                 tx_state.GetDebugMessage());
        }
    }

    if (nHeight >= 1 &&
        !ContextualCheckCoinbase(*block.vtx[0], state, params, pindexPrev,
                                 nHeight)) {
        return false;
    }

    return true;
}

/**
 * If the provided block header is valid, add it to the block index.
 *
 * Returns true if the block is successfully added to the block index.
 */
bool ChainstateManager::AcceptBlockHeader(
    const CBlockHeader &block, BlockValidationState &state,
    CBlockIndex **ppindex, bool min_pow_checked,
    const std::optional<CCheckpointData> &test_checkpoints) {
    AssertLockHeld(cs_main);
    const Config &config = this->GetConfig();
    const CChainParams &chainparams = config.GetChainParams();

    // Check for duplicate
    BlockHash hash = block.GetHash();
    BlockMap::iterator miSelf{m_blockman.m_block_index.find(hash)};
    if (hash != chainparams.GetConsensus().hashGenesisBlock) {
        if (miSelf != m_blockman.m_block_index.end()) {
            // Block header is already known.
            CBlockIndex *pindex = &(miSelf->second);
            if (ppindex) {
                *ppindex = pindex;
            }

            if (pindex->nStatus.isInvalid()) {
                LogEvent(BCLog::VALIDATION, "validation_header_cached_invalid",
                         "{source_function}: block {block_hash} is marked invalid")
                    .Field(BCLog::LogField::SourceFunction, __func__)
                    .Field(BCLog::LogField::BlockHash, hash);
                return state.Invalid(
                    BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate");
            }

            return true;
        }

        if (!CheckBlockHeader(block, state, chainparams.GetConsensus(),
                              BlockValidationOptions(config))) {
            LogEvent(BCLog::VALIDATION, "validation_header_check_failed",
                     "{source_function}: Consensus::CheckBlockHeader: {block_hash}, {error}")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::BlockHash, hash)
                .Field(BCLog::LogField::Error, state.ToString());
            return false;
        }

        // Get prev block index
        BlockMap::iterator mi{
            m_blockman.m_block_index.find(block.hashPrevBlock)};
        if (mi == m_blockman.m_block_index.end()) {
            LogEvent(
                BCLog::VALIDATION, "validation_header_prev_missing",
                "header {block_hash} has prev block not found: {prev_block_hash}")
                .Field(BCLog::LogField::BlockHash, hash)
                .Field(BCLog::LogField::PrevBlockHash, block.hashPrevBlock);
            return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV,
                                 "prev-blk-not-found");
        }

        CBlockIndex *pindexPrev = &((*mi).second);
        assert(pindexPrev);
        if (pindexPrev->nStatus.isInvalid()) {
            LogEvent(
                BCLog::VALIDATION, "validation_header_prev_invalid",
                "header {block_hash} has prev block invalid: {prev_block_hash}")
                .Field(BCLog::LogField::BlockHash, hash)
                .Field(BCLog::LogField::PrevBlockHash, block.hashPrevBlock);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV,
                                 "bad-prevblk");
        }

        if (!ContextualCheckBlockHeader(
                block, state, m_blockman, *this, pindexPrev,
                m_options.adjusted_time_callback(), test_checkpoints)) {
            LogEvent(
                BCLog::VALIDATION, "validation_header_contextual_check_failed",
                "{source_function}: Consensus::ContextualCheckBlockHeader: {block_hash}, {error}")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::BlockHash, hash)
                .Field(BCLog::LogField::Error, state.ToString());
            return false;
        }

        /* Determine if this block descends from any block which has been found
         * invalid (m_failed_blocks), then mark pindexPrev and any blocks
         * between them as failed. For example:
         *
         *                D3
         *              /
         *      B2 - C2
         *    /         \
         *  A             D2 - E2 - F2
         *    \
         *      B1 - C1 - D1 - E1
         *
         * In the case that we attempted to reorg from E1 to F2, only to find
         * C2 to be invalid, we would mark D2, E2, and F2 as BLOCK_FAILED_CHILD
         * but NOT D3 (it was not in any of our candidate sets at the time).
         *
         * In any case D3 will also be marked as BLOCK_FAILED_CHILD at restart
         * in LoadBlockIndex.
         */
        if (!pindexPrev->IsValid(BlockValidity::SCRIPTS)) {
            // The above does not mean "invalid": it checks if the previous
            // block hasn't been validated up to BlockValidity::SCRIPTS. This is
            // a performance optimization, in the common case of adding a new
            // block to the tip, we don't need to iterate over the failed blocks
            // list.
            for (const CBlockIndex *failedit : m_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus.hasFailed());
                    CBlockIndex *invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        invalid_walk->nStatus =
                            invalid_walk->nStatus.withFailedParent();
                        m_blockman.m_dirty_blockindex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    LogEvent(
                        BCLog::VALIDATION, "validation_header_prev_invalid",
                        "header {block_hash} has prev block invalid: {prev_block_hash}")
                        .Field(BCLog::LogField::BlockHash, hash)
                        .Field(BCLog::LogField::PrevBlockHash,
                               block.hashPrevBlock);
                    return state.Invalid(
                        BlockValidationResult::BLOCK_INVALID_PREV,
                        "bad-prevblk");
                }
            }
        }
    }
    if (!min_pow_checked) {
        LogEvent(
            BCLog::VALIDATION, "validation_header_low_work",
            "{source_function}: not adding new block header {block_hash}, missing anti-dos proof-of-work validation")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::BlockHash, hash);
        return state.Invalid(BlockValidationResult::BLOCK_HEADER_LOW_WORK,
                             "too-little-chainwork");
    }
    const CBlockIndex *prev_best_header = m_best_header;
    CBlockIndex *pindex{m_blockman.AddToBlockIndex(block, m_best_header)};
    if (m_best_header != prev_best_header && m_active_chainstate) {
        node::PublishChainTipSnapshot(*this, m_active_chainstate->GetMempool());
    }

    if (ppindex) {
        *ppindex = pindex;
    }

    // Since this is the earliest point at which we have determined that a
    // header is both new and valid, log here.
    //
    // These messages are valuable for detecting potential selfish mining
    // behavior; if multiple displacing headers are seen near simultaneously
    // across many nodes in the network, this might be an indication of selfish
    // mining. Having this log by default when not in IBD ensures broad
    // availability of this data in case investigation is merited.
    if (IsInitialBlockDownload()) {
        LogEvent(BCLog::VALIDATION, "validation_header_seen",
                 "Saw new header hash={block_hash} height={height}")
            .Field(BCLog::LogField::BlockHash, hash)
            .Field(BCLog::LogField::Height, pindex->nHeight);
    } else {
        LogInfoEvent(BCLog::ALL, "validation_header_seen",
                     "Saw new header hash={block_hash} height={height}")
            .Field(BCLog::LogField::BlockHash, hash)
            .Field(BCLog::LogField::Height, pindex->nHeight);
    }

    return true;
}

// Exposed wrapper for AcceptBlockHeader
bool ChainstateManager::ProcessNewBlockHeaders(
    const std::vector<CBlockHeader> &headers, bool min_pow_checked,
    BlockValidationState &state, const CBlockIndex **ppindex,
    const std::optional<CCheckpointData> &test_checkpoints) {
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        for (const CBlockHeader &header : headers) {
            // Use a temp pindex instead of ppindex to avoid a const_cast
            CBlockIndex *pindex = nullptr;
            bool accepted = AcceptBlockHeader(
                header, state, &pindex, min_pow_checked, test_checkpoints);
            CheckBlockIndex();

            if (!accepted) {
                return false;
            }

            if (ppindex) {
                *ppindex = pindex;
            }
        }
    }

    if (NotifyHeaderTip()) {
        if (IsInitialBlockDownload() && ppindex && *ppindex) {
            const CBlockIndex &last_accepted{**ppindex};
            int64_t blocks_left{(NodeClock::now() - last_accepted.Time()) /
                                GetConsensus().PowTargetSpacing()};
            blocks_left = std::max<int64_t>(0, blocks_left);
            const double progress{100.0 * last_accepted.nHeight /
                                  (last_accepted.nHeight + blocks_left)};
            LogInfoEvent(BCLog::ALL, "chain_headers_sync_progress",
                     "Synchronizing blockheaders, height: {height} (~{header_progress_percent:.2f}%)")
            .Field(BCLog::LogField::Height, last_accepted.nHeight)
            .Field(BCLog::LogField::HeaderProgressPercent, progress);
        }
    }
    return true;
}

void ChainstateManager::ReportHeadersPresync(const arith_uint256 &work,
                                             int64_t height,
                                             int64_t timestamp) {
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        // Don't report headers presync progress if we already have a
        // post-minchainwork header chain.
        // This means we lose reporting for potentially legimate, but unlikely,
        // deep reorgs, but prevent attackers that spam low-work headers from
        // filling our logs.
        if (m_best_header->nChainWork >=
            UintToArith256(GetConsensus().nMinimumChainWork)) {
            return;
        }
        // Rate limit headers presync updates to 4 per second, as these are not
        // subject to DoS protection.
        auto now = Now<SteadyMilliseconds>();
        if (m_last_presync_update && now < *m_last_presync_update + 250ms) {
            return;
        }
        m_last_presync_update = now;
    }
    bool initial_download = IsInitialBlockDownload();
    GetNotifications().headerTip(
        GetSynchronizationState(initial_download,
                                m_blockman.m_blockfiles_indexed),
        height, timestamp, /*presync=*/true);
    if (initial_download) {
        int64_t blocks_left{
            (NodeClock::now() - NodeSeconds{std::chrono::seconds{timestamp}}) /
            GetConsensus().PowTargetSpacing()};
        blocks_left = std::max<int64_t>(0, blocks_left);
        const double progress{100.0 * height / (height + blocks_left)};
        LogInfoEvent(BCLog::ALL, "chain_headers_presync_progress",
                     "Pre-synchronizing blockheaders, height: {height} (~{header_progress_percent:.2f}%)")
            .Field(BCLog::LogField::Height, height)
            .Field(BCLog::LogField::HeaderProgressPercent, progress);
    }
}

bool ChainstateManager::AcceptBlock(const std::shared_ptr<const CBlock> &pblock,
                                    BlockValidationState &state,
                                    bool fRequested, const FlatFilePos *dbp,
                                    bool *fNewBlock, bool min_pow_checked,
                                    const avalanche::Processor *avalanche) {
    AssertLockHeld(cs_main);

    const CBlock &block = *pblock;
    if (fNewBlock) {
        *fNewBlock = false;
    }

    CBlockIndex *pindex = nullptr;

    bool accepted_header{
        AcceptBlockHeader(block, state, &pindex, min_pow_checked)};
    CheckBlockIndex();

    if (!accepted_header) {
        return false;
    }

    // Check all requested blocks that we do not already have for validity and
    // save them to disk. Skip processing of unrequested blocks as an anti-DoS
    // measure, unless the blocks have more work than the active chain tip, and
    // aren't too far ahead of it, so are likely to be attached soon.
    bool fAlreadyHave = pindex->nStatus.hasData();

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) {
        return true;
    }

    // Compare block header timestamps and received times of the block and the
    // chaintip.  If they have the same chain height, use these diffs as a
    // tie-breaker, attempting to pick the more honestly-mined block.
    int64_t newBlockTimeDiff = std::llabs(pindex->GetReceivedTimeDiff());
    int64_t chainTipTimeDiff =
        ActiveTip() ? std::llabs(ActiveTip()->GetReceivedTimeDiff()) : 0;

    bool isSameHeight =
        ActiveTip() && (pindex->nChainWork == ActiveTip()->nChainWork);
    if (isSameHeight) {
        LogInfoEvent(BCLog::ALL, "chain_tip_received_time_difference",
                     "Chain tip timestamp-to-received-time difference: hash={block_hash}, diff={received_time_difference_seconds}")
            .Field(BCLog::LogField::BlockHash, ActiveTip()->GetBlockHash())
            .Field(BCLog::LogField::ReceivedTimeDifferenceSeconds, chainTipTimeDiff);
        LogInfoEvent(BCLog::ALL, "chain_block_received_time_difference",
                     "New block timestamp-to-received-time difference: hash={block_hash}, diff={received_time_difference_seconds}")
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
            .Field(BCLog::LogField::ReceivedTimeDifferenceSeconds, newBlockTimeDiff);
    }

    bool fHasMoreOrSameWork =
        (ActiveTip() ? pindex->nChainWork >= ActiveTip()->nChainWork : true);

    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead{pindex->nHeight >
                      ActiveHeight() + int(MIN_BLOCKS_TO_KEEP)};

    // TODO: Decouple this function from the block download logic by removing
    // fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.
    // Note that this would break the getblockfrompeer RPC

    // If we didn't ask for it:
    if (!fRequested) {
        // This is a previously-processed block that was pruned.
        if (pindex->nTx != 0) {
            return true;
        }

        // Don't process less-work chains.
        if (!fHasMoreOrSameWork) {
            return true;
        }

        // Block height is too high.
        if (fTooFarAhead) {
            return true;
        }

        // Protect against DoS attacks from low-work chains.
        // If our tip is behind, a peer could try to send us
        // low-work blocks on a fake chain that we would never
        // request; don't process these.
        if (pindex->nChainWork < MinimumChainWork()) {
            return true;
        }
    }

    if (!CheckBlock(block, state,
                    m_options.config.GetChainParams().GetConsensus(),
                    BlockValidationOptions(m_options.config)) ||
        !ContextualCheckBlock(block, state, *this, pindex->pprev)) {
        if (state.IsInvalid() &&
            state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
            pindex->nStatus = pindex->nStatus.withFailed();
            m_blockman.m_dirty_blockindex.insert(pindex);
        }

        LogErrorEvent(BCLog::ALL, "chain_contextual_block_failed",
                      "{source_function}: {reason} (block {block_hash})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state)
            .Field(BCLog::LogField::BlockHash, block.GetHash());
        return false;
    }

    // If connecting the new block would require rewinding more than one block
    // from the active chain (i.e., a "deep reorg"), then mark the new block as
    // parked, which asks the Avalanche quorum to vote on it. This is the one
    // place that decides it: with no quorum nobody can vote the block back,
    // so it is not parked and the node follows the most-work valid chain. We
    // mark the block as parked at the very last minute so we can make sure
    // everything is ready to be reorged if needed.
    if (m_options.park_deep_reorg && avalanche &&
        std::as_const(*avalanche).isQuorumEstablished()) {
        // Blocks that are below the snapshot height can't cause reorgs, as the
        // active tip is at least thousands of blocks higher. Don't park them,
        // they will most likely connect on the tip of the background chain.
        std::optional<int> snapshot_base_height = GetSnapshotBaseHeight();
        const bool is_background_block =
            ActiveChain().Contains(pindex) ||
            (snapshot_base_height && BackgroundSyncInProgress() &&
             pindex->nHeight <= snapshot_base_height);
        const CBlockIndex *pindexFork = ActiveChain().FindFork(pindex);
        if (!is_background_block && pindexFork &&
            pindexFork->nHeight + 1 < ActiveHeight()) {
            LogInfoEvent(
                BCLog::ALL, "block_parked_deep_reorg",
                "Park block {block_hash} as it would cause a deep reorg.")
                .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
            node::CountParkedBlock(node::BlockParkReason::DEEP_REORG);
            pindex->nStatus = pindex->nStatus.withParked();
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
    }

    // Header is valid/has work and the merkle tree is good.
    // Relay now, but if it does not build on our best tip, let the
    // SendMessages loop relay it.
    if (!IsInitialBlockDownload() && ActiveTip() == pindex->pprev &&
        m_options.signals) {
        m_options.signals->NewPoWValidBlock(pindex, pblock);
    }

    // Write block to history file
    if (fNewBlock) {
        *fNewBlock = true;
    }
    try {
        FlatFilePos blockPos{};
        if (dbp) {
            blockPos = *dbp;
            m_blockman.UpdateBlockInfo(block, pindex->nHeight, blockPos);
        } else {
            blockPos = m_blockman.WriteBlock(block, pindex->nHeight);
            if (blockPos.IsNull()) {
                state.Error(strprintf(
                    "%s: Failed to find position to write new block to disk",
                    __func__));
                return false;
            }
        }
        ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error &e) {
        return FatalError(GetNotifications(), state,
                          std::string("System error: ") + e.what());
    }

    // TODO: FlushStateToDisk() handles flushing of both block and chainstate
    // data, so we should move this to ChainstateManager so that we can be more
    // intelligent about how we flush.
    // For now, since FlushStateMode::NONE is used, all that can happen is that
    // the block files may be pruned, so we can just call this on one
    // chainstate (particularly if we haven't implemented pruning with
    // background validation yet).
    ActiveChainstate().FlushStateToDisk(state, FlushStateMode::NONE);

    CheckBlockIndex();

    return true;
}

bool ChainstateManager::ProcessNewBlock(
    const std::shared_ptr<const CBlock> &block, bool force_processing,
    bool min_pow_checked, bool *new_block,
    avalanche::Processor *const avalanche) {
    AssertLockNotHeld(cs_main);

    {
        if (new_block) {
            *new_block = false;
        }

        BlockValidationState state;

        // CheckBlock() does not support multi-threaded block validation
        // because CBlock::fChecked can cause data race.
        // Therefore, the following critical section must include the
        // CheckBlock() call as well.
        LOCK(cs_main);

        // Usually already started when the block arrived (net_processing);
        // this covers the other sources (RPC, -loadblock). Deduplicated.
        PrefetchBlockCoinsLocked(block);

        // Skipping AcceptBlock() for CheckBlock() failures means that we will
        // never mark a block as invalid if CheckBlock() fails.  This is
        // protective against consensus failure if there are any unknown form
        // s of block malleability that cause CheckBlock() to fail; see e.g.
        // CVE-2012-2459 and
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2019-February/016697.html.
        // Because CheckBlock() is not very expensive, the anti-DoS benefits of
        // caching failure (of a definitely-invalid block) are not substantial.
        bool ret = CheckBlock(*block, state, this->GetConsensus(),
                              BlockValidationOptions(this->GetConfig()));
        if (ret) {
            // Store to disk
            ret = AcceptBlock(block, state, force_processing, nullptr,
                              new_block, min_pow_checked, avalanche);
        }

        if (!ret) {
            if (m_options.signals) {
                m_options.signals->BlockChecked(*block, state);
            }
            LogErrorEvent(BCLog::ALL, "chain_accept_block_failed",
                          "{source_function}: AcceptBlock FAILED ({reason})")
                .Field(BCLog::LogField::SourceFunction, __func__)
                .Field(BCLog::LogField::Reason, state);
            return false;
        }
    }

    NotifyHeaderTip();

    // Only used to report errors, not invalidity - ignore it
    BlockValidationState state;
    if (!ActiveChainstate().ActivateBestChain(state, block, avalanche)) {
        LogErrorEvent(BCLog::ALL, "chain_activate_best_failed",
                      "{source_function}: ActivateBestChain failed ({reason})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
        return false;
    }

    Chainstate *bg_chain{WITH_LOCK(cs_main, return BackgroundSyncInProgress()
                                                       ? m_ibd_chainstate.get()
                                                       : nullptr)};
    BlockValidationState bg_state;
    if (bg_chain && !bg_chain->ActivateBestChain(bg_state, block)) {
        LogErrorEvent(
            BCLog::ALL, "chain_background_activate_best_failed",
            "{source_function}: [background] ActivateBestChain failed ({reason})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, bg_state);
        return false;
    }

    return true;
}

MempoolAcceptResult ChainstateManager::ProcessTransaction(
    const CTransactionRef &tx, bool test_accept,
    const MempoolAdmissionLimits &limits,
    const PrecomputedAdmissionChecks *precomputed) {
    AssertLockHeld(cs_main);
    Chainstate &active_chainstate = ActiveChainstate();
    if (!active_chainstate.GetMempool()) {
        TxValidationState state;
        state.Invalid(TxValidationResult::TX_NO_MEMPOOL, "no-mempool");
        return MempoolAcceptResult::Failure(state);
    }
    auto result = AcceptToMemoryPool(active_chainstate, tx, GetTime(),
                                     /*bypass_limits=*/false, test_accept, 0,
                                     limits, precomputed);
    active_chainstate.GetMempool()->check(
        active_chainstate.CoinsTip(), active_chainstate.m_chain.Height() + 1);
    return result;
}

bool TestBlockValidity(
    BlockValidationState &state, const CChainParams &params,
    Chainstate &chainstate, const CBlock &block, CBlockIndex *pindexPrev,
    const std::function<NodeClock::time_point()> &adjusted_time_callback,
    BlockValidationOptions validationOptions) {
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainstate.m_chain.Tip());
    CCoinsViewCache viewNew(&chainstate.CoinsTip());
    BlockHash block_hash(block.GetHash());
    CBlockIndex indexDummy(block);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = pindexPrev->nHeight + 1;
    indexDummy.phashBlock = &block_hash;

    // NOTE: CheckBlockHeader is called by CheckBlock
    if (!ContextualCheckBlockHeader(block, state, chainstate.m_blockman,
                                    chainstate.m_chainman, pindexPrev,
                                    adjusted_time_callback())) {
        LogErrorEvent(
            BCLog::ALL, "chain_contextual_header_check_failed",
            "{source_function}: Consensus::ContextualCheckBlockHeader: {reason}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
        return false;
    }

    if (!CheckBlock(block, state, params.GetConsensus(), validationOptions)) {
        LogErrorEvent(BCLog::ALL, "chain_check_block_failed",
                      "{source_function}: Consensus::CheckBlock: {reason}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
        return false;
    }

    if (!ContextualCheckBlock(block, state, chainstate.m_chainman,
                              pindexPrev)) {
        LogErrorEvent(
            BCLog::ALL, "chain_contextual_block_check_failed",
            "{source_function}: Consensus::ContextualCheckBlock: {reason}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
        return false;
    }

    if (!chainstate.ConnectBlock(block, state, &indexDummy, viewNew,
                                 validationOptions, nullptr, true)) {
        return false;
    }

    assert(state.IsValid());
    return true;
}

bool TestBlockHeaderAndCoinbase(
    BlockValidationState &state, const CChainParams &params,
    Chainstate &chainstate, const CBlock &block, CBlockIndex *pindexPrev,
    const std::function<NodeClock::time_point()> &adjusted_time_callback,
    const std::vector<lotus::v2::MonetaryOrdinaryTx> &transactions,
    const std::vector<std::optional<uint64_t>> &tx_linear_costs) {
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainstate.m_chain.Tip());
    if (block.vtx.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-cb-missing", "first tx is not coinbase");
    }
    // The header's time and bits, its height and the size it declares.
    if (!ContextualCheckBlockHeader(block, state, chainstate.m_blockman,
                                    chainstate.m_chainman, pindexPrev,
                                    adjusted_time_callback())) {
        return false;
    }
    const CTransaction &coinbase = *block.vtx[0];
    const Consensus::Params &consensus = params.GetConsensus();
    const int nHeight = pindexPrev->nHeight + 1;
    TxValidationState tx_state;
    if (!CheckCoinbase(coinbase, tx_state) ||
        !ContextualCheckTransaction(consensus, coinbase, tx_state, nHeight,
                                    pindexPrev->GetMedianTimePast())) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             tx_state.GetRejectReason(),
                             tx_state.GetDebugMessage());
    }
    if (!ContextualCheckCoinbase(coinbase, state, consensus, pindexPrev,
                                 nHeight)) {
        return false;
    }
    uint64_t dust_limit;
    try {
        dust_limit = V2DustLimitAfter(pindexPrev->GetBlockHash(),
                                      uint64_t(pindexPrev->nHeight));
    } catch (const std::runtime_error &failure) {
        return state.Error(failure.what());
    }
    if (!CheckNativeOutputMinimum(coinbase, dust_limit, tx_state)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             tx_state.GetRejectReason(),
                             strprintf("transaction %s",
                                       coinbase.GetId().ToString()));
    }
    const uint64_t size_limit{
        chainstate.m_blockman.NextBlockSizeLimit(pindexPrev).limit};
    if (!V2BlockScriptCostWithinBudget(block, size_limit)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-script-cost",
                             "the block's scripts cost more than a block may "
                             "hold");
    }
    // The claim, the coinbase's size and the fee floor.
    const V2IssuanceResult issuance = CheckV2BlockIssuance(
        block, pindexPrev, nullptr, transactions, tx_linear_costs, size_limit);
    if (issuance.local_fault) {
        return state.Error(issuance.debug);
    }
    if (issuance.invalid) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             issuance.reject_reason, issuance.debug);
    }
    return true;
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(Chainstate &active_chainstate,
                           int nManualPruneHeight) {
    BlockValidationState state;
    if (active_chainstate.FlushStateToDisk(state, FlushStateMode::NONE,
                                           nManualPruneHeight)) {
        LogInfoEvent(BCLog::ALL, "chainstate_flush_failed",
                     "{source_function}: failed to flush state ({reason})")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Reason, state);
    }
}

bool Chainstate::NativeBlockStateMatchesHeader(const CBlockIndex *index) const {
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateSnapshot(index->GetBlockHash(), utxo_root, monetary)) {
        return false;
    }
    if (index->nHeight == 0) {
        // The genesis state comes from the chain parameters, not the store.
        return true;
    }
    const CBlockHeader header = index->GetBlockHeader();
    if (header.hashStateRoot.IsNull() &&
        m_chainman.GetConsensus().allowNullStateRoot &&
        !gArgs.GetBoolArg("-strictstateroot", false)) {
        // A header that commits to no state has nothing to compare with.
        return true;
    }
    return lotus::v2::StateRoot(GetActiveV2ChainId(), uint64_t(index->nHeight),
                                lotus::v2::SmtRoot(utxo_root), monetary) ==
           header.ToV2Header().state_root;
}

namespace {
bool HaveBlockState(const CBlockIndex *index) {
    std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
    lotus::v2::MonetaryState monetary;
    return GetV2BlockStateSnapshot(index->GetBlockHash(), utxo_root, monetary);
}

std::string BlockName(const CBlockIndex *index) {
    return strprintf("block %s (height %d)", index->GetBlockHash().ToString(),
                     index->nHeight);
}
} // namespace

bool Chainstate::DeriveBlockStateFromParent(const CBlockIndex *index,
                                            std::string &error) {
    CBlock block;
    if (!index->nStatus.hasData() || !m_blockman.ReadBlock(block, *index)) {
        error = BlockName(index) +
                " is not on disk to derive its UTXO tree state from.";
        return false;
    }
    const bool require_state_root =
        !block.hashStateRoot.IsNull() ||
        !m_chainman.GetConsensus().allowNullStateRoot ||
        gArgs.GetBoolArg("-strictstateroot", false);
    try {
        RecordV2BlockState(block, index->GetBlockHash(),
                           index->pprev->GetBlockHash(),
                           uint64_t(index->nHeight),
                           uint64_t(index->pprev->GetMedianTimePast()),
                           !require_state_root);
    } catch (const std::invalid_argument &) {
        error = "The UTXO tree state derived for " + BlockName(index) +
                " does not match the block's header.";
        return false;
    }
    if (!NativeBlockStateMatchesHeader(index)) {
        error = "The UTXO tree state derived for " + BlockName(index) +
                " does not match the block's header.";
        return false;
    }
    return true;
}

bool Chainstate::DeriveParentBlockState(const CBlockIndex *child,
                                        std::string &error) {
    const CBlockIndex *parent = child->pprev;
    CBlock block;
    CBlockUndo undo;
    if (!child->nStatus.hasData() || !child->nStatus.hasUndo() ||
        !m_blockman.ReadBlock(block, *child) ||
        !m_blockman.ReadBlockUndo(undo, *child)) {
        error = BlockName(child) +
                " or its undo data is not on disk to derive its parent's "
                "UTXO tree state from.";
        return false;
    }
    lotus::v2::MonetaryState parent_monetary;
    lotus::v2::HeaderHistoryFrontier parent_frontier;
    if (!GetRecordedBlockState(parent->GetBlockHash(), parent_monetary,
                               parent_frontier)) {
        error = "The monetary state of " + BlockName(parent) +
                " is no longer recorded, so its UTXO tree state cannot be "
                "derived from its child's.";
        return false;
    }

    // The coins of the parent's coinbase entered the tree with this block
    // and leave it again. They are kept with the parent's record.
    std::vector<lotus::v2::Coin> parent_pending;
    if (!GetV2BlockPendingCoinbase(parent->GetBlockHash(), parent_pending)) {
        error = "The coinbase coins of " + BlockName(parent) +
                " are no longer recorded, so its UTXO tree state cannot be "
                "derived from its child's.";
        return false;
    }

    // The coins the block's transactions added to the tree. One that the
    // block itself spent again is in neither tree, and removing it changes
    // nothing. The block's own coinbase coins are not in its tree.
    std::set<TxId> block_txids;
    std::vector<lotus::v2::Outpoint> created;
    for (const CTransactionRef &tx : block.vtx) {
        block_txids.insert(tx->GetId());
        if (tx->IsCoinBase()) {
            continue;
        }
        lotus::v2::Outpoint outpoint{};
        std::memcpy(outpoint.tx_id.data(), tx->GetId().begin(), 32);
        for (size_t n = 0; n < tx->vout.size(); ++n) {
            if (!tx->vout[n].CreatesCoin()) {
                continue;
            }
            outpoint.index = uint32_t(n);
            created.push_back(outpoint);
        }
    }

    // The coins the block removed from the tree, as the undo data has
    // them: those of earlier blocks that its inputs spent, expired or not.
    std::vector<lotus::v2::Coin> restored;
    const auto restore = [&](const COutPoint &outpoint, const Coin &coin) {
        const CBlockIndex *creation = parent->GetAncestor(coin.GetHeight());
        if (!creation) {
            return false;
        }
        lotus::v2::Outpoint native_outpoint{};
        std::memcpy(native_outpoint.tx_id.data(), outpoint.GetTxId().begin(),
                    32);
        native_outpoint.index = outpoint.GetN();
        restored.push_back(lotus::v2::Coin{
            native_outpoint, coin.GetTxOut().ToV2Output(), coin.GetHeight(),
            creation->pprev ? uint64_t(creation->pprev->GetMedianTimePast())
                            : 0,
            coin.IsCoinBase(), coin.GetFeePerOutput(),
            coin.GetExpirationHeight()});
        return true;
    };
    bool undo_fits = undo.vtxundo.size() + 1 == block.vtx.size();
    for (size_t i = 1; undo_fits && i < block.vtx.size(); ++i) {
        const CTransaction &tx = *block.vtx[i];
        const CTxUndo &tx_undo = undo.vtxundo[i - 1];
        undo_fits = tx_undo.vprevout.size() == tx.vin.size();
        for (size_t n = 0; undo_fits && n < tx.vin.size(); ++n) {
            if (tx.vin[n].nFlags == 3 ||
                block_txids.count(tx.vin[n].prevout.GetTxId()) > 0) {
                continue;
            }
            undo_fits = restore(tx.vin[n].prevout, tx_undo.vprevout[n]);
        }
    }
    const CBlockHeader parent_header = parent->GetBlockHeader();
    const bool committed =
        !parent_header.hashStateRoot.IsNull() ||
        !m_chainman.GetConsensus().allowNullStateRoot ||
        gArgs.GetBoolArg("-strictstateroot", false);
    const lotus::v2::Hash committed_root =
        parent_header.ToV2Header().state_root;
    if (!undo_fits ||
        !RecordParentBlockState(child->GetBlockHash(), parent->GetBlockHash(),
                                uint64_t(parent->nHeight), created, restored,
                                parent_pending, parent_monetary,
                                parent_frontier,
                                parent->nBits,
                                committed ? &committed_root : nullptr)) {
        error = "The UTXO tree state derived for " + BlockName(parent) +
                " from the undo data of its child does not match the "
                "block's header.";
        return false;
    }
    return true;
}

bool Chainstate::EnsureBlockState(const CBlockIndex *target,
                                  std::string &error) {
    AssertLockHeld(cs_main);
    if (HaveBlockState(target)) {
        return true;
    }
    const std::string &dir = m_coins_views->m_tree_store_dir;
    const auto nearest_ancestor = [&] {
        const CBlockIndex *index = target;
        // The genesis block's state is always there.
        while (!HaveBlockState(index)) {
            index = index->pprev;
        }
        return index;
    };

    // The blocks to start from: the nearest ancestor whose state is in
    // memory (nullptr below), the nearest block above the target on the
    // active chain whose state is (so that the states of old blocks asked
    // for one below the other are derived a step each, not each from the
    // tip again), the tip of the chain, and the block the tree store was
    // flushed at. The last two can be on another branch than the
    // target, or above it: the way then leads back to the fork first. The
    // shortest way is tried first, and the next when a block, its undo data
    // or a record it takes is not there.
    std::vector<std::pair<int, const CBlockIndex *>> ways;
    ways.emplace_back(target->nHeight - nearest_ancestor()->nHeight, nullptr);
    const auto add_way = [&](const CBlockIndex *source) {
        if (!source || !HaveBlockState(source)) {
            return;
        }
        const CBlockIndex *fork = LastCommonAncestor(source, target);
        ways.emplace_back((source->nHeight - fork->nHeight) +
                              (target->nHeight - fork->nHeight),
                          source);
    };
    if (m_chain.Contains(target)) {
        for (int height = target->nHeight + 1; height < m_chain.Height();
             ++height) {
            if (HaveBlockState(m_chain[height])) {
                add_way(m_chain[height]);
                break;
            }
        }
    }
    add_way(m_chain.Tip());
    if (!dir.empty()) {
        const BlockStateStoreInfo store = GetBlockStateStoreInfo(dir);
        if (!store.flushed_block.IsNull()) {
            add_way(m_blockman.LookupBlockIndex(store.flushed_block));
        }
    }
    std::stable_sort(ways.begin(), ways.end(),
                     [](const auto &a, const auto &b) {
                         return a.first < b.first;
                     });

    // When the node starts with a tree far behind its coins, what is
    // derived on the way is written out as it fills the cache.
    const bool to_coins_tip =
        !dir.empty() && CanFlushToDisk() &&
        target->GetBlockHash() == CoinsTip().GetBestBlock();
    // Called below, in this function, which holds cs_main.
    const auto follow = [&](const CBlockIndex *source)
                            EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (source) {
            // Back to the fork, one block at a time.
            const CBlockIndex *index = source;
            while (target->GetAncestor(index->nHeight) != index) {
                if (!HaveBlockState(index->pprev) &&
                    !DeriveParentBlockState(index, error)) {
                    return false;
                }
                index = index->pprev;
            }
        }
        // Forward to the target.
        const CBlockIndex *from = nearest_ancestor();
        for (int height = from->nHeight + 1; height <= target->nHeight;
             ++height) {
            const CBlockIndex *index = target->GetAncestor(height);
            if (!HaveBlockState(index) &&
                !DeriveBlockStateFromParent(index, error)) {
                return false;
            }
            if (to_coins_tip && height < target->nHeight &&
                GetCoinsCacheSizeState() >= CoinsCacheSizeState::CRITICAL) {
                FlushBlockStates(dir, index->GetBlockHash(), uint64_t(height),
                                 0);
            }
        }
        return true;
    };
    for (size_t way = 0; way < ways.size(); ++way) {
        if (follow(ways[way].second)) {
            return true;
        }
        if (way + 1 < ways.size()) {
            const CBlockIndex *next = ways[way + 1].second;
            LogPrintf("UTXO tree: %s Deriving the state of %s from %s "
                      "instead.\n",
                      error, BlockName(target),
                      next ? BlockName(next) : "the blocks below it");
        }
    }
    return false;
}

void Chainstate::FlushBlockStateTree() {
    AssertLockHeld(cs_main);
    const std::string &dir = m_coins_views->m_tree_store_dir;
    const BlockHash best = CoinsTip().GetBestBlock();
    if (dir.empty() || best.IsNull()) {
        return;
    }
    const CBlockIndex *index = m_blockman.LookupBlockIndex(best);
    if (!index) {
        throw V2StateCacheError("the coins database is at block " +
                                best.ToString() +
                                ", which is not in the block index");
    }
    std::string error;
    if (!EnsureBlockState(index, error)) {
        throw V2StateCacheError(
            "the UTXO tree cannot be written at the block the coins "
            "database is at. " + error);
    }
    // Older records are only needed to reorganise. A second chainstate, or
    // an unfinished fast sync, still needs those of its own, lower, blocks.
    uint64_t prune_below = 0;
    if (m_chainman.GetAll().size() == 1 && !CoinsDB().GetFastSyncSnapshot() &&
        uint64_t(index->nHeight) > BLOCK_STATE_RETENTION) {
        prune_below = uint64_t(index->nHeight) - BLOCK_STATE_RETENTION;
    }
    const auto start{SteadyClock::now()};
    const BlockStateFlushResult flushed =
        FlushBlockStates(dir, best, uint64_t(index->nHeight), prune_below);
    LogDebug(BCLog::COINDB,
             "UTXO tree store: flushed at %s: %d nodes written (%d bytes), "
             "%d deleted, %d block states written, those below height %d "
             "dropped, %.2fms\n",
             BlockName(index), flushed.nodes_written, flushed.bytes_written,
             flushed.nodes_deleted, flushed.states_written, prune_below,
             Ticks<MillisecondsDouble>(SteadyClock::now() - start));
}

bool Chainstate::LoadNativeBlockStates(std::string &error) {
    AssertLockHeld(cs_main);
    const CBlockIndex *tip = m_chain.Tip();
    if (!tip) {
        return true;
    }
    const std::string remedy =
        " Restart with -reindex to rebuild the chain state from the blocks "
        "on disk, or remove the data directory and synchronise again.";
    // The tree the next block is built on is the tip's with the tip's
    // coinbase coins. Every reader of the tip's coins uses it from the first
    // moment, so a store that cannot give it is refused here, at startup,
    // and not on whichever thread asks first.
    const auto read_child_base = [&] {
        std::shared_ptr<const lotus::v2::SmtNode> base;
        lotus::v2::MonetaryState monetary{};
        GetV2ChildBaseState(tip->GetBlockHash(), base, monetary);
    };
    try {
        const std::string &dir = m_coins_views->m_tree_store_dir;
        const BlockStateStoreInfo before =
            dir.empty() ? BlockStateStoreInfo{} : GetBlockStateStoreInfo(dir);
        if (before.open && before.flushed_block == tip->GetBlockHash()) {
            // The usual case: the tree was flushed at the tip. Only its
            // root is read, so this does not depend on the size of the tree
            // or the length of the chain.
            if (!NativeBlockStateMatchesHeader(tip)) {
                error = "The UTXO tree store holds a state for " +
                        BlockName(tip) +
                        " that does not match the block's header." + remedy;
                return false;
            }
            read_child_base();
            LogPrintf("UTXO tree store: tree of tip %s loaded; %d block "
                      "states, %d tree nodes stored\n",
                      BlockName(tip), before.states, before.nodes);
            return true;
        }
        // The node stopped after its coins were written and before the
        // tree was, or the store is new. Bring the tree to the tip from the
        // block it was flushed at, each step checked against its header.
        if (before.open && !before.flushed_block.IsNull()) {
            LogPrintf("UTXO tree store: tree is at block %s (height %d), "
                      "the coins at %s; deriving the tree of the tip\n",
                      before.flushed_block.ToString(), before.flushed_height,
                      BlockName(tip));
        } else {
            LogPrintf("UTXO tree store: no stored tree; deriving the tree "
                      "of tip %s from the blocks\n",
                      BlockName(tip));
        }
        if (!EnsureBlockState(tip, error)) {
            if (before.replaced_schema) {
                // The tree can only be rebuilt from blocks that are valid
                // under this version's rules.
                error += " The tree store was of an older format (schema " +
                         std::to_string(*before.replaced_schema) +
                         ") and has been rebuilt from the blocks on disk; if "
                         "those blocks were made by an older version under "
                         "older rules, the chain on disk cannot be used by "
                         "this version.";
            }
            error += remedy;
            return false;
        }
        if (!NativeBlockStateMatchesHeader(tip)) {
            error = "The UTXO tree state of " + BlockName(tip) +
                    " does not match the block's header." + remedy;
            return false;
        }
        if (before.open) {
            FlushBlockStateTree();
            const BlockStateStoreInfo after = GetBlockStateStoreInfo(dir);
            LogPrintf("UTXO tree store: tree brought to tip %s; %d block "
                      "states, %d tree nodes stored\n",
                      BlockName(tip), after.states, after.nodes);
        }
        read_child_base();
        return true;
    } catch (const V2StateCacheError &failure) {
        error = std::string("The UTXO tree store cannot be used: ") +
                failure.what() + "." + remedy;
        return false;
    }
}

bool Chainstate::LoadChainTip() {
    AssertLockHeld(cs_main);
    const CCoinsViewCache &coins_cache = CoinsTip();
    // Never called when the coins view is empty
    assert(!coins_cache.GetBestBlock().IsNull());
    if (const auto marker = CoinsDB().GetFastSyncSnapshot()) {
        auto *pivot = m_blockman.LookupBlockIndex(marker->first);
        if (!pivot) return false;
        const auto root = pivot->GetBlockHeader().ToV2Header().state_root;
        if (!std::equal(root.begin(), root.end(), marker->second.begin())) return false;
        CBlockIndex *live_tip =
            m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
        if (!live_tip || live_tip->GetAncestor(pivot->nHeight) != pivot) return false;
        const auto progress = CoinsDB().GetFastSyncProgress();
        if (!progress) return false;
        CBlockIndex *frontier = m_blockman.LookupBlockIndex(progress->first);
        if (!frontier || frontier->nHeight <= 0 ||
            frontier->nHeight > pivot->nHeight ||
            pivot->GetAncestor(frontier->nHeight) != frontier) return false;
        const auto frontier_root = frontier->GetBlockHeader().ToV2Header().state_root;
        if (!std::equal(frontier_root.begin(), frontier_root.end(), progress->second.begin()))
            return false;
        m_fast_sync_pivot_base = pivot;
        ActivateFastSyncPivot(frontier->nHeight);
        // Block-index loading cannot derive transaction counts through missing
        // pre-pivot bodies. Restore the same provisional estimate installed at
        // activation, then link downloaded descendants for normal validation.
        if (!pivot->HaveNumChainTxs()) pivot->m_chain_tx_count = pivot->nHeight + 1;
        // A process interruption can leave durable block/index descendants
        // ahead of the last UTXO flush. Rebuild candidates for all downloaded
        // descendants of the authenticated pivot so ActivateBestChain can
        // reconnect them using normal validation, rather than losing that work.
        auto descendants = m_blockman.GetAllBlockIndices();
        std::sort(descendants.begin(), descendants.end(),
                  CBlockIndexHeightOnlyComparator());
        for (CBlockIndex *descendant : descendants) {
            if (descendant->nHeight < pivot->nHeight ||
                descendant->GetAncestor(pivot->nHeight) != pivot) continue;
            if (descendant != pivot) {
                if (!descendant->nTx || !descendant->IsValid(BlockValidity::TRANSACTIONS) ||
                    !descendant->pprev->HaveNumChainTxs()) continue;
                descendant->m_chain_tx_count = descendant->pprev->m_chain_tx_count + descendant->nTx;
            }
            auto range = m_blockman.m_blocks_unlinked.equal_range(descendant->pprev);
            for (auto it = range.first; it != range.second;) {
                if (it->second == descendant) it = m_blockman.m_blocks_unlinked.erase(it);
                else ++it;
            }
            TryAddBlockIndexCandidate(descendant);
        }
        if (!live_tip->HaveNumChainTxs() ||
            (live_tip != pivot && !live_tip->IsValid(BlockValidity::SCRIPTS))) return false;
        setBlockIndexCandidates.insert(live_tip);
    }
    const CBlockIndex *tip = m_chain.Tip();

    if (tip && tip->GetBlockHash() == coins_cache.GetBestBlock()) {
        SyncHeaderHistoryTreeToChain();
        return true;
    }

    // Load pointer to end of best chain
    CBlockIndex *pindex =
        m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
    if (!pindex) {
        return false;
    }
    m_chain.SetTip(*pindex);
    SyncHeaderHistoryTreeToChain();
    PruneBlockIndexCandidates();

    tip = m_chain.Tip();
    LogInfoEvent(
        BCLog::ALL, "chainstate_best_chain_loaded",
        "Loaded best chain: hashBestChain={block_hash} height={height} date={block_time} progress={verification_progress:f}")
        .Field(BCLog::LogField::BlockHash, tip->GetBlockHash())
        .Field(BCLog::LogField::Height, m_chain.Height())
        .Field(BCLog::LogField::BlockTime,
               FormatISO8601DateTime(tip->GetBlockTime()))
        .Field(BCLog::LogField::VerificationProgress,
               GuessVerificationProgress(m_chainman.GetParams().TxData(), tip));
    return true;
}

CVerifyDB::CVerifyDB(Notifications &notifications)
    : m_notifications{notifications} {
    m_notifications.progress(_("Verifying blocks…"), 0, false);
}

CVerifyDB::~CVerifyDB() {
    m_notifications.progress(bilingual_str{}, 100, false);
}

VerifyDBResult CVerifyDB::VerifyDB(Chainstate &chainstate,
                                   CCoinsView &coinsview, int nCheckLevel,
                                   int nCheckDepth) {
    AssertLockHeld(cs_main);

    const Config &config = chainstate.m_chainman.GetConfig();
    const CChainParams &params = config.GetChainParams();
    const Consensus::Params &consensusParams = params.GetConsensus();

    if (chainstate.m_chain.Tip() == nullptr ||
        chainstate.m_chain.Tip()->pprev == nullptr) {
        return VerifyDBResult::SUCCESS;
    }

    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainstate.m_chain.Height()) {
        nCheckDepth = chainstate.m_chain.Height();
    }

    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    LogInfoEvent(BCLog::ALL, "chain_verification_parameters",
                     "Verifying last {verification_depth} blocks at level {verification_level}")
            .Field(BCLog::LogField::VerificationDepth, nCheckDepth)
            .Field(BCLog::LogField::VerificationLevel, nCheckLevel);

    CCoinsViewCache coins(&coinsview);
    CBlockIndex *pindex;
    CBlockIndex *pindexFailure = nullptr;
    int nGoodTransactions = 0;
    BlockValidationState state;
    int reportDone = 0;
    bool skipped_no_block_data{false};
    bool skipped_l3_checks{false};
    LogInfoEvent(BCLog::ALL, "chain_verification_started",
                 "Verification progress: 0%");

    const bool is_snapshot_cs{chainstate.m_from_snapshot_blockhash.has_value() ||
                              chainstate.FastSyncPivotBase() != nullptr};

    for (pindex = chainstate.m_chain.Tip(); pindex && pindex->pprev;
         pindex = pindex->pprev) {
        const int percentageDone = std::max(
            1, std::min(99, (int)(((double)(chainstate.m_chain.Height() -
                                            pindex->nHeight)) /
                                  (double)nCheckDepth *
                                  (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone / 10) {
            // report every 10% step
            LogInfoEvent(BCLog::ALL, "chain_verification_progress",
                     "Verification progress: {progress_percent}%")
            .Field(BCLog::LogField::ProgressPercent, percentageDone);
            reportDone = percentageDone / 10;
        }

        m_notifications.progress(_("Verifying blocks…"), percentageDone, false);
        if (pindex->nHeight <= chainstate.m_chain.Height() - nCheckDepth) {
            break;
        }

        if ((chainstate.m_blockman.IsPruneMode() || is_snapshot_cs) &&
            (!pindex->nStatus.hasData() ||
             (chainstate.FastSyncPivotBase() != nullptr &&
              pindex->nHeight <= chainstate.FastSyncPivotBase()->nHeight))) {
            // If pruning or running under an assumeutxo snapshot or fast-sync
            // pivot, only go back as far as we have connected block/undo data.
            LogInfoEvent(BCLog::ALL, "chain_verification_no_data",
                     "VerifyDB(): block verification stopping at height {height} (no data). This could be due to pruning or use of an assumeutxo snapshot.")
            .Field(BCLog::LogField::Height, pindex->nHeight);
            skipped_no_block_data = true;
            break;
        }

        CBlock block;

        // check level 0: read from disk
        if (!chainstate.m_blockman.ReadBlock(block, *pindex)) {
            LogInfoEvent(BCLog::ALL, "chain_verification_read_failed",
                     "Verification error: ReadBlock failed at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }

        // check level 1: verify block validity
        if (nCheckLevel >= 1 && !CheckBlock(block, state, consensusParams,
                                            BlockValidationOptions(config))) {
            LogInfoEvent(BCLog::ALL, "chain_verification_bad_block",
                     "Verification error: found bad block at {height}, hash={block_hash} ({reason})")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
            .Field(BCLog::LogField::Reason, state);
            return VerifyDBResult::CORRUPTED_BLOCK_DB;
        }

        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            if (!pindex->GetUndoPos().IsNull()) {
                if (!chainstate.m_blockman.ReadBlockUndo(undo, *pindex)) {
                    LogInfoEvent(BCLog::ALL, "chain_verification_undo_failed",
                     "Verification error: found bad undo data at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
            }
        }
        // check level 3: check for inconsistencies during memory-only
        // disconnect of tip blocks
        size_t curr_coins_usage = coins.DynamicMemoryUsage() +
                                  chainstate.CoinsTip().DynamicMemoryUsage();

        if (nCheckLevel >= 3) {
            if (curr_coins_usage <= chainstate.m_coinstip_cache_size_bytes) {
                assert(coins.GetBestBlock() == pindex->GetBlockHash());
                DisconnectResult res =
                    chainstate.DisconnectBlock(block, pindex, coins);
                if (res == DisconnectResult::FAILED) {
                    LogInfoEvent(BCLog::ALL, "chain_verification_disconnect_failed",
                     "Verification error: irrecoverable inconsistency in block data at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                    return VerifyDBResult::CORRUPTED_BLOCK_DB;
                }
                if (res == DisconnectResult::UNCLEAN) {
                    nGoodTransactions = 0;
                    pindexFailure = pindex;
                } else {
                    nGoodTransactions += block.vtx.size();
                }
            } else {
                skipped_l3_checks = true;
            }
        }

        if (chainstate.m_chainman.m_interrupt) {
            return VerifyDBResult::INTERRUPTED;
        }
    }

    if (pindexFailure) {
        LogInfoEvent(BCLog::ALL, "chain_verification_inconsistent_coins",
                     "Verification error: coin database inconsistencies found (last {verification_depth} blocks, {count} good transactions before that)")
            .Field(BCLog::LogField::VerificationDepth, chainstate.m_chain.Height() - pindexFailure->nHeight + 1)
            .Field(BCLog::LogField::Count, nGoodTransactions);
        return VerifyDBResult::CORRUPTED_BLOCK_DB;
    }
    if (skipped_l3_checks) {
        LogInfoEvent(BCLog::ALL, "chain_verification_cache_limited",
                     "Skipped verification of level >=3 (insufficient database "
                     "cache size). Consider increasing -dbcache.");
    }

    // store block count as we move pindex at check level >= 4
    int block_count = chainstate.m_chain.Height() - pindex->nHeight;

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4 && !skipped_l3_checks) {
        while (pindex != chainstate.m_chain.Tip()) {
            const int percentageDone = std::max(
                1, std::min(99, 100 - int(double(chainstate.m_chain.Height() -
                                                 pindex->nHeight) /
                                          double(nCheckDepth) * 50)));
            if (reportDone < percentageDone / 10) {
                // report every 10% step
                LogInfoEvent(BCLog::ALL, "chain_verification_progress",
                     "Verification progress: {progress_percent}%")
            .Field(BCLog::LogField::ProgressPercent, percentageDone);
                reportDone = percentageDone / 10;
            }
            m_notifications.progress(_("Verifying blocks…"), percentageDone,
                                     false);
            pindex = chainstate.m_chain.Next(pindex);
            CBlock block;
            if (!chainstate.m_blockman.ReadBlock(block, *pindex)) {
                LogInfoEvent(BCLog::ALL, "chain_verification_reconnect_read_failed",
                     "Verification error: ReadBlock failed at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            if (!chainstate.ConnectBlock(block, state, pindex, coins,
                                         BlockValidationOptions(config))) {
                LogInfoEvent(BCLog::ALL, "chain_verification_unconnectable_block",
                     "Verification error: found unconnectable block at {height}, hash={block_hash} ({reason})")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
            .Field(BCLog::LogField::Reason, state);
                return VerifyDBResult::CORRUPTED_BLOCK_DB;
            }
            if (chainstate.m_chainman.m_interrupt) {
                return VerifyDBResult::INTERRUPTED;
            }
        }
    }

    LogInfoEvent(BCLog::ALL, "chain_verification_completed",
                     "Verification: No coin database inconsistencies in last {verification_depth} blocks ({count} transactions)")
            .Field(BCLog::LogField::VerificationDepth, block_count)
            .Field(BCLog::LogField::Count, nGoodTransactions);

    if (skipped_l3_checks) {
        return VerifyDBResult::SKIPPED_L3_CHECKS;
    }
    if (skipped_no_block_data) {
        return VerifyDBResult::SKIPPED_MISSING_BLOCKS;
    }
    return VerifyDBResult::SUCCESS;
}

/**
 * Apply the effects of a block on the utxo cache, ignoring that it may already
 * have been applied.
 */
bool Chainstate::RollforwardBlock(const CBlockIndex *pindex,
                                  CCoinsViewCache &view) {
    AssertLockHeld(cs_main);
    // TODO: merge with ConnectBlock
    CBlock block;
    if (!m_blockman.ReadBlock(block, *pindex)) {
        LogErrorEvent(BCLog::ALL, "chain_replay_read_failed",
            "ReplayBlock(): ReadBlock failed at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
        return false;
    }

    // A partially flushed coins view cannot supply authoritative input values:
    // some inputs may already be spent, including inputs created in this block.
    // The durable undo record preserves the accepted block's original inputs.
    CBlockUndo undo;
    if (!m_blockman.ReadBlockUndo(undo, *pindex) || block.vtx.empty() ||
        undo.vtxundo.size() != block.vtx.size() - 1) {
        LogErrorEvent(BCLog::ALL, "chain_replay_undo_inconsistent",
            "ReplayBlock(): missing or inconsistent undo at {height}, hash={block_hash}")
            .Field(BCLog::LogField::Height, pindex->nHeight)
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
        return false;
    }
    lotus::v2::RentRate rent{};
    try {
        rent = RentRateOfBlock(pindex);
    } catch (const std::runtime_error &failure) {
        LogPrintf("ReplayBlock(): %s at height %d\n", failure.what(),
                  pindex->nHeight);
        return false;
    }
    std::vector<lotus::v2::CoinTerms> coin_terms(block.vtx.size());
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const CTransaction &tx = *block.vtx[i];
        const auto &spent = undo.vtxundo[i - 1].vprevout;
        Amount fee = Amount::zero();
        TxValidationState state;
        if (spent.size() != tx.vin.size() ||
            !Consensus::CheckTxInputsFromSpentCoins(
                tx, spent, state, pindex->nHeight, fee)) {
            LogErrorEvent(BCLog::ALL, "chain_replay_transaction_undo_inconsistent",
                "ReplayBlock(): inconsistent transaction undo at {height}, hash={block_hash}, tx={txid}")
                .Field(BCLog::LogField::Height, pindex->nHeight)
                .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
                .Field(BCLog::LogField::TxId, tx.GetId());
            return false;
        }
        coin_terms[i] = CoinTermsOf(
            tx, static_cast<uint64_t>(pindex->nHeight), fee, rent);
    }

    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const CTransaction &tx = *block.vtx[i];
        // Reapply full Coin metadata as well as output values. Both operations
        // are idempotent, regardless of which entries reached disk before crash.
        AddCoins(view, tx, pindex->nHeight, /*check=*/true);
        if (coin_terms[i].fee_per_output != 0) {
            const TxId txid = tx.GetId();
            for (size_t output = 0; output < tx.vout.size(); ++output) {
                view.UpdateCoinFeeLifespan(COutPoint(txid, output),
                                           coin_terms[i].fee_per_output,
                                           coin_terms[i].expiration_height);
            }
        }
    }

    for (const CTransactionRef &tx : block.vtx) {
        if (tx->IsCoinBase()) {
            continue;
        }
        for (const CTxIn &txin : tx->vin) {
            if (txin.nFlags != 3) {
                view.SpendCoin(txin.prevout);
            }
        }
    }
    return true;
}

bool Chainstate::ReplayBlocks() {
    LOCK(cs_main);

    CCoinsView &db = this->CoinsDB();
    CCoinsViewCache cache(&db);

    std::vector<BlockHash> hashHeads = db.GetHeadBlocks();
    if (hashHeads.empty()) {
        // We're already in a consistent state.
        return true;
    }
    if (hashHeads.size() != 2) {
        LogErrorEvent(BCLog::ALL, "replay_state_unknown",
                      "ReplayBlocks(): unknown inconsistent state");
        return false;
    }

    m_chainman.GetNotifications().progress(_("Replaying blocks…"), 0, false);
    LogInfoEvent(BCLog::ALL, "chain_replay_started", "Replaying blocks");

    // Old tip during the interrupted flush.
    const CBlockIndex *pindexOld = nullptr;
    // New tip during the interrupted flush.
    const CBlockIndex *pindexNew;
    // Latest block common to both the old and the new tip.
    const CBlockIndex *pindexFork = nullptr;

    if (m_blockman.m_block_index.count(hashHeads[0]) == 0) {
        LogErrorEvent(
            BCLog::ALL, "replay_target_unknown",
            "ReplayBlocks(): reorganization to unknown block requested");
        return false;
    }

    pindexNew = &(m_blockman.m_block_index[hashHeads[0]]);

    if (!hashHeads[1].IsNull()) {
        // The old tip is allowed to be 0, indicating it's the first flush.
        if (m_blockman.m_block_index.count(hashHeads[1]) == 0) {
            LogErrorEvent(
                BCLog::ALL, "replay_source_unknown",
                "ReplayBlocks(): reorganization from unknown block requested");
            return false;
        }

        pindexOld = &(m_blockman.m_block_index[hashHeads[1]]);
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
    }

    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) {
            // Never disconnect the genesis block.
            CBlock block;
            if (!m_blockman.ReadBlock(block, *pindexOld)) {
                LogErrorEvent(BCLog::ALL, "chain_rollback_read_failed",
                    "RollbackBlock(): ReadBlock() failed at {height}, hash={block_hash}")
                    .Field(BCLog::LogField::Height, pindexOld->nHeight)
                    .Field(BCLog::LogField::BlockHash, pindexOld->GetBlockHash());
                return false;
            }

            LogInfoEvent(BCLog::ALL, "chain_replay_rolling_back",
                "Rolling back {block_hash} ({height})")
                .Field(BCLog::LogField::BlockHash, pindexOld->GetBlockHash())
                .Field(BCLog::LogField::Height, pindexOld->nHeight);
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache);
            if (res == DisconnectResult::FAILED) {
                LogErrorEvent(BCLog::ALL, "chain_rollback_disconnect_failed",
                    "RollbackBlock(): DisconnectBlock failed at {height}, hash={block_hash}")
                    .Field(BCLog::LogField::Height, pindexOld->nHeight)
                    .Field(BCLog::LogField::BlockHash, pindexOld->GetBlockHash());
                return false;
            }

            // If DisconnectResult::UNCLEAN is returned, it means a non-existing
            // UTXO was deleted, or an existing UTXO was overwritten. It
            // corresponds to cases where the block-to-be-disconnect never had
            // all its operations applied to the UTXO set. However, as both
            // writing a UTXO and deleting a UTXO are idempotent operations, the
            // result is still a version of the UTXO set with the effects of
            // that block undone.
        }
        pindexOld = pindexOld->pprev;
    }

    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight;
         ++nHeight) {
        const CBlockIndex &pindex{*Assert(pindexNew->GetAncestor(nHeight))};
        LogInfoEvent(BCLog::ALL, "chain_replay_rolling_forward",
            "Rolling forward {block_hash} ({height})")
            .Field(BCLog::LogField::BlockHash, pindex.GetBlockHash())
            .Field(BCLog::LogField::Height, nHeight);
        m_chainman.GetNotifications().progress(
            _("Replaying blocks…"),
            (int)((nHeight - nForkHeight) * 100.0 /
                  (pindexNew->nHeight - nForkHeight)),
            false);
        // The block's rules read its parent's state (the rent rate). The
        // UTXO tree was last written with the coins that are being
        // replayed from, so the states of the blocks after them are not
        // stored: each is derived here from the one before it.
        try {
            std::string state_error;
            if (!EnsureBlockState(pindex.pprev, state_error)) {
                LogPrintf("ReplayBlocks(): %s\n", state_error);
                return false;
            }
        } catch (const std::exception &failure) {
            LogPrintf("ReplayBlocks(): %s\n", failure.what());
            return false;
        }
        if (!RollforwardBlock(&pindex, cache)) {
            return false;
        }
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    // local CCoinsViewCache goes out of scope
    cache.Flush(/*reallocate_cache=*/false);
    SyncHeaderHistoryTreeToChain();
    m_chainman.GetNotifications().progress(bilingual_str{}, 100, false);
    return true;
}

// May NOT be used after any connections are up as much of the peer-processing
// logic assumes a consistent block index state
void Chainstate::ClearBlockIndexCandidates() {
    AssertLockHeld(::cs_main);
    m_best_fork_tip = nullptr;
    m_best_fork_base = nullptr;
    setBlockIndexCandidates.clear();
}

bool ChainstateManager::DumpRecentHeadersTime(const fs::path &filePath) const {
    AssertLockHeld(cs_main);

    if (!m_options.store_recent_headers_time) {
        return false;
    }

    // Dump enough headers for RTT computation, with a few extras in case a
    // reorg occurs.
    const uint64_t numHeaders{20};

    try {
        const fs::path filePathTmp = filePath + ".new";
        FILE *filestr = fsbridge::fopen(filePathTmp, "wb");
        if (!filestr) {
            return false;
        }

        AutoFile file{filestr};
        file << HEADERS_TIME_VERSION;
        file << numHeaders;

        const CBlockIndex *index = ActiveTip();
        bool missingIndex{false};
        for (uint64_t i = 0; i < numHeaders; i++) {
            if (!index) {
                LogInfoEvent(
                    BCLog::ALL, "header_times_dump_index_missing",
                    "Missing block index, stopping the headers time dumping after {count} blocks.")
                    .Field(BCLog::LogField::Count, i);
                missingIndex = true;
                break;
            }

            file << index->GetBlockHash();
            file << index->GetHeaderReceivedTime();

            index = index->pprev;
        }

        if (!FileCommit(file.Get())) {
            throw std::runtime_error(strprintf("Failed to commit to file %s",
                                               PathToString(filePathTmp)));
        }
        file.fclose();

        if (missingIndex) {
            fs::remove(filePathTmp);
            return false;
        }

        if (!RenameOver(filePathTmp, filePath)) {
            throw std::runtime_error(strprintf("Rename failed from %s to %s",
                                               PathToString(filePathTmp),
                                               PathToString(filePath)));
        }
    } catch (const std::exception &e) {
        LogInfoEvent(BCLog::ALL, "header_times_dump_failed",
                     "Failed to dump the headers time: {error}.")
            .Field(BCLog::LogField::Error, e.what());
        return false;
    }

    LogInfoEvent(BCLog::ALL, "header_times_dumped",
                 "Successfully dumped the last {count} headers time to {path}.")
        .Field(BCLog::LogField::Count, numHeaders)
        .Field(BCLog::LogField::Path, PathToString(filePath));

    return true;
}

bool ChainstateManager::LoadRecentHeadersTime(const fs::path &filePath) {
    AssertLockHeld(cs_main);

    if (!m_options.store_recent_headers_time) {
        return false;
    }

    FILE *filestr = fsbridge::fopen(filePath, "rb");
    AutoFile file{filestr};
    if (file.IsNull()) {
        LogInfoEvent(BCLog::ALL, "header_times_read_failed",
                     "Failed to open header times from disk, skipping.");
        return false;
    }

    try {
        uint64_t version;
        file >> version;

        if (version != HEADERS_TIME_VERSION) {
            LogInfoEvent(BCLog::ALL, "header_times_version_unsupported",
                         "Unsupported header times file version, skipping.");
            return false;
        }

        uint64_t numBlocks;
        file >> numBlocks;

        for (uint64_t i = 0; i < numBlocks; i++) {
            BlockHash blockHash;
            int64_t receiveTime;

            file >> blockHash;
            file >> receiveTime;

            CBlockIndex *index = m_blockman.LookupBlockIndex(blockHash);
            if (!index) {
                LogInfoEvent(
                    BCLog::ALL, "header_times_load_index_missing",
                    "Missing index for block {block_hash}, stopping the headers time loading after {count} blocks.")
                    .Field(BCLog::LogField::BlockHash, blockHash)
                    .Field(BCLog::LogField::Count, i);
                return false;
            }

            index->nTimeReceived = receiveTime;
        }
    } catch (const std::exception &e) {
        LogInfoEvent(
            BCLog::ALL, "header_times_load_failed",
            "Failed to read the headers time file data on disk: {error}.")
            .Field(BCLog::LogField::Error, e.what());
        return false;
    }

    return true;
}

bool ChainstateManager::LoadBlockIndex() {
    AssertLockHeld(cs_main);
    // Load block index from databases
    if (m_blockman.m_blockfiles_indexed) {
        bool ret{m_blockman.LoadBlockIndexDB(SnapshotBlockhash())};
        if (!ret) {
            return false;
        }

        m_blockman.ScanAndUnlinkAlreadyPrunedFiles();

        std::vector<CBlockIndex *> vSortedByHeight{
            m_blockman.GetAllBlockIndices()};
        std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
                  CBlockIndexHeightOnlyComparator());

        for (CBlockIndex *pindex : vSortedByHeight) {
            if (m_interrupt) {
                return false;
            }
            // If we have an assumeutxo-based chainstate, then the snapshot
            // block will be a candidate for the tip, but it may not be
            // VALID_TRANSACTIONS (eg if we haven't yet downloaded the block),
            // so we special-case the snapshot block as a potential candidate
            // here.
            if (pindex == GetSnapshotBaseBlock() ||
                (pindex->IsValid(BlockValidity::TRANSACTIONS) &&
                 (pindex->HaveNumChainTxs() || pindex->pprev == nullptr))) {
                for (Chainstate *chainstate : GetAll()) {
                    chainstate->TryAddBlockIndexCandidate(pindex);
                }
            }

            if (pindex->nStatus.isInvalid() &&
                (!m_best_invalid ||
                 pindex->nChainWork > m_best_invalid->nChainWork)) {
                m_best_invalid = pindex;
            }

            if (pindex->nStatus.isOnParkedChain() &&
                (!m_best_parked ||
                 pindex->nChainWork > m_best_parked->nChainWork)) {
                m_best_parked = pindex;
            }

            if (pindex->IsValid(BlockValidity::TREE) &&
                (m_best_header == nullptr ||
                 CBlockIndexWorkComparator()(m_best_header, pindex))) {
                m_best_header = pindex;
            }
        }
    }
    if (m_active_chainstate) {
        node::PublishChainTipSnapshot(*this, m_active_chainstate->GetMempool());
    }
    return true;
}

bool Chainstate::LoadGenesisBlock() {
    LOCK(cs_main);

    const CChainParams &params{m_chainman.GetParams()};

    // Check whether we're already initialized by checking for genesis in
    // m_blockman.m_block_index. Note that we can't use m_chain here, since it
    // is set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (m_blockman.m_block_index.count(params.GenesisBlock().GetHash())) {
        return true;
    }

    try {
        const CBlock &block = params.GenesisBlock();
        FlatFilePos blockPos{m_blockman.WriteBlock(block, 0)};
        if (blockPos.IsNull()) {
            LogErrorEvent(BCLog::ALL, "genesis_block_write_failed",
                          "{source_function}: writing genesis block to disk failed")
                .Field(BCLog::LogField::SourceFunction, __func__);
            return false;
        }
        CBlockIndex *pindex =
            m_blockman.AddToBlockIndex(block, m_chainman.m_best_header);
        m_chainman.ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error &e) {
        LogErrorEvent(BCLog::ALL, "genesis_block_write_exception",
                      "{source_function}: failed to write genesis block: {error}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::Error, e.what());
        return false;
    }

    SyncHeaderHistoryTreeToChain();
    return true;
}

void ChainstateManager::LoadExternalBlockFile(
    AutoFile &file_in, FlatFilePos *dbp,
    std::multimap<BlockHash, FlatFilePos> *blocks_with_unknown_parent,
    avalanche::Processor *const avalanche) {
    // Either both should be specified (-reindex), or neither (-loadblock).
    assert(!dbp == !blocks_with_unknown_parent);

    int64_t nStart = GetTimeMillis();
    const CChainParams &params{GetParams()};

    int nLoaded = 0;
    try {
        // The buffer is read-ahead only. A block, and a transaction in it,
        // may be larger: the reader refills the buffer as it goes. The one
        // step back the scan takes is from the end of a block's header to
        // the block's start, so that much must stay buffered.
        BufferedFile blkdat{file_in, BLOCK_FILE_SCAN_BUFFER,
                            BLOCK_FILE_SCAN_REWIND};
        // nRewind indicates where to resume scanning in case something goes
        // wrong, such as a block fails to deserialize.
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            if (m_interrupt) {
                return;
            }

            blkdat.SetPos(nRewind);
            // Start one byte further next time, in case of failure.
            nRewind++;
            // Remove former limit.
            blkdat.SetLimit();
            // The record length is a u64 (see BLOCK_SERIALIZATION_HEADER_SIZE).
            uint64_t nSize = 0;
            try {
                // Locate a header.
                uint8_t buf[CMessageHeader::MESSAGE_START_SIZE];
                blkdat.FindByte(std::byte(params.DiskMagic()[0]));
                nRewind = blkdat.GetPos() + 1;
                blkdat >> buf;
                if (memcmp(buf, params.DiskMagic().data(),
                           CMessageHeader::MESSAGE_START_SIZE)) {
                    continue;
                }

                // Read size.
                blkdat >> nSize;
                if (nSize < lotus::v2::HEADER_SIZE ||
                    nSize > std::numeric_limits<uint64_t>::max() -
                                blkdat.GetPos()) {
                    continue;
                }
            } catch (const std::exception &) {
                // No valid block header found; don't complain.
                // (this happens at the end of every blk.dat file)
                break;
            }

            try {
                // read block header
                const uint64_t nBlockPos{blkdat.GetPos()};
                if (dbp) {
                    dbp->nPos = nBlockPos;
                }
                blkdat.SetLimit(nBlockPos + nSize);
                CBlockHeader header;
                blkdat >> header;
                const BlockHash hash{header.GetHash()};
                // The marker before the next block. A block may be larger
                // than the buffer, so the decision to read it is made while
                // its start is still buffered; otherwise it is skipped
                // (which may read from disk into memory).
                nRewind = nBlockPos + nSize;

                // needs to remain available after the cs_main lock is released
                // to avoid duplicate reads from disk
                std::shared_ptr<CBlock> pblock{};

                {
                    LOCK(cs_main);
                    // detect out of order blocks, and store them for later
                    if (hash != params.GetConsensus().hashGenesisBlock &&
                        !m_blockman.LookupBlockIndex(header.hashPrevBlock)) {
                        LogEvent(
                            BCLog::REINDEX, "block_import_out_of_order_block",
                            "{source_function}: Out of order block {block_hash}, parent {prev_block_hash} not known")
                            .Field(BCLog::LogField::SourceFunction, __func__)
                            .Field(BCLog::LogField::BlockHash, hash)
                            .Field(BCLog::LogField::PrevBlockHash,
                                   header.hashPrevBlock);
                        if (dbp && blocks_with_unknown_parent) {
                            blocks_with_unknown_parent->emplace(
                                header.hashPrevBlock, *dbp);
                        }
                        blkdat.SkipTo(nRewind);
                        continue;
                    }

                    // process in case the block isn't known yet
                    const CBlockIndex *pindex =
                        m_blockman.LookupBlockIndex(hash);
                    if (!pindex || !pindex->nStatus.hasData()) {
                        // This block can be processed immediately; rewind to
                        // its start (only its header has been read past it),
                        // read and deserialize it.
                        if (!blkdat.SetPos(nBlockPos)) {
                            LogError("%s: cannot rewind to block %s at %u\n",
                                     __func__, hash.ToString(), nBlockPos);
                            blkdat.SkipTo(nRewind);
                            continue;
                        }
                        pblock = std::make_shared<CBlock>();
                        blkdat >> *pblock;
                        nRewind = blkdat.GetPos();

                        BlockValidationState state;
                        if (AcceptBlock(pblock, state, true, dbp, nullptr,
                                        true)) {
                            nLoaded++;
                        }
                        if (state.IsError()) {
                            break;
                        }
                    } else {
                        if (hash != params.GetConsensus().hashGenesisBlock &&
                            pindex->nHeight % 1000 == 0) {
                            LogEvent(
                                BCLog::REINDEX,
                                "block_import_already_had_block",
                                "Block Import: already had block {block_hash} at height {height}")
                                .Field(BCLog::LogField::BlockHash, hash)
                                .Field(BCLog::LogField::Height,
                                       pindex->nHeight);
                        }
                        blkdat.SkipTo(nRewind);
                    }
                }

                // Activate the genesis block so normal node progress can
                // continue. During first -reindex, this will only connect
                // Genesis since ActivateBestChain only connects blocks which
                // are in the block tree db, which only contains blocks whose
                // parents are in it.
                // But do this only if genesis isn't activated yet, to avoid
                // connecting many blocks without assumevalid in the case of a
                // continuation of a reindex that was interrupted by the user.
                if (hash == params.GetConsensus().hashGenesisBlock &&
                    WITH_LOCK(::cs_main, return ActiveHeight()) == -1) {
                    BlockValidationState state;
                    if (!ActiveChainstate().ActivateBestChain(state, nullptr,
                                                              avalanche)) {
                        break;
                    }
                }

                if (m_blockman.IsPruneMode() &&
                    m_blockman.m_blockfiles_indexed && pblock) {
                    // Must update the tip for pruning to work while importing
                    // with -loadblock. This is a tradeoff to conserve disk
                    // space at the expense of time spent updating the tip to be
                    // able to prune. Otherwise, ActivateBestChain won't be
                    // called by the import process until after all of the block
                    // files are loaded. ActivateBestChain can be called by
                    // concurrent network message processing, but that is not
                    // reliable for the purpose of pruning while importing.
                    bool activation_failure = false;
                    for (auto c : GetAll()) {
                        BlockValidationState state;
                        if (!c->ActivateBestChain(state, pblock, avalanche)) {
                            LogEvent(BCLog::REINDEX,
                                     "block_import_activate_chain_failed",
                                     "failed to activate chain ({error})")
                                .Field(BCLog::LogField::Error,
                                       state.ToString());
                            activation_failure = true;
                            break;
                        }
                    }
                    if (activation_failure) {
                        break;
                    }
                }

                NotifyHeaderTip();

                if (!blocks_with_unknown_parent) {
                    continue;
                }

                // Recursively process earlier encountered successors of this
                // block
                std::deque<BlockHash> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    BlockHash head = queue.front();
                    queue.pop_front();
                    auto range = blocks_with_unknown_parent->equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<BlockHash, FlatFilePos>::iterator it =
                            range.first;
                        std::shared_ptr<CBlock> pblockrecursive =
                            std::make_shared<CBlock>();
                        if (m_blockman.ReadBlock(*pblockrecursive,
                                                 it->second)) {
                            LogEvent(
                                BCLog::REINDEX,
                                "block_import_out_of_order_child",
                                "{source_function}: Processing out of order child {block_hash} of {prev_block_hash}")
                                .Field(BCLog::LogField::SourceFunction, __func__)
                                .Field(BCLog::LogField::BlockHash,
                                       pblockrecursive->GetHash())
                                .Field(BCLog::LogField::PrevBlockHash, head);
                            LOCK(cs_main);
                            BlockValidationState dummy;
                            if (AcceptBlock(pblockrecursive, dummy, true,
                                            &it->second, nullptr, true)) {
                                nLoaded++;
                                queue.push_back(pblockrecursive->GetHash());
                            }
                        }
                        range.first++;
                        blocks_with_unknown_parent->erase(it);
                        NotifyHeaderTip();
                    }
                }
            } catch (const V2StateCacheError &) {
                // This node's storage failed; the block file is not at fault.
                throw;
            } catch (const std::exception &e) {
                // Historical bugs added extra data to the block files that does
                // not deserialize cleanly. Commonly this data is between
                // readable blocks, but it does not really matter. Such data is
                // not fatal to the import process. The code that reads the
                // block files deals with invalid data by simply ignoring it. It
                // continues to search for the next {4 byte magic message start
                // bytes + 4 byte length + block} that does deserialize cleanly
                // and passes all of the other block validation checks dealing
                // with POW and the merkle root, etc... We merely note with this
                // informational log message when unexpected data is
                // encountered. We could also be experiencing a storage system
                // read error, or a read of a previous bad write. These are
                // possible, but less likely scenarios. We don't have enough
                // information to tell a difference here. The reindex process is
                // not the place to attempt to clean and/or compact the block
                // files. If so desired, a studious node operator may use
                // knowledge of the fact that the block files are not entirely
                // pristine in order to prepare a set of pristine, and perhaps
                // ordered, block files for later reindexing.
                LogEvent(
                    BCLog::REINDEX, "block_import_unexpected_data",
                    "{source_function}: unexpected data at file offset 0x{file_offset:x} - {error}. continuing")
                    .Field(BCLog::LogField::SourceFunction, __func__)
                    .Field(BCLog::LogField::FileOffset, uint64_t(nRewind - 1))
                    .Field(BCLog::LogField::Error, e.what());
            }
        }
    } catch (const std::runtime_error &e) {
        GetNotifications().fatalError(std::string("System error: ") + e.what());
    }

    LogInfoEvent(
        BCLog::ALL, "block_file_external_import_completed",
        "Loaded {imported_block_count} blocks from external file in {elapsed_milliseconds}ms")
        .Field(BCLog::LogField::ImportedBlockCount, nLoaded)
        .Field(BCLog::LogField::ElapsedMilliseconds, GetTimeMillis() - nStart);
}

bool ChainstateManager::ShouldCheckBlockIndex() const {
    // Assert to verify Flatten() has been called.
    if (!*Assert(m_options.check_block_index)) {
        return false;
    }
    if (FastRandomContext().randrange(*m_options.check_block_index) >= 1) {
        return false;
    }
    return true;
}

void ChainstateManager::CheckBlockIndex() {
    if (!ShouldCheckBlockIndex()) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex
    // before ActivateBestChain, so we have the genesis block in
    // m_blockman.m_block_index but no active chain. (A few of the tests when
    // iterating the block tree require that m_chain has been initialized.)
    if (ActiveChain().Height() < 0) {
        assert(m_blockman.m_block_index.size() <= 1);
        return;
    }

    // Build forward-pointing data structure for the entire block tree.
    // For performance reasons, indexes of the best header chain are stored in
    // a vector (within CChain).
    // All remaining blocks are stored in a multimap.
    // The best header chain can differ from the active chain: E.g. its entries
    // may belong to blocks that are not yet validated.
    CChain best_hdr_chain;
    // A block is in the failed set only while it is marked failed.
    for (const CBlockIndex *failed : m_failed_blocks) {
        assert(failed->nStatus.hasFailed());
    }

    assert(m_best_header);
    best_hdr_chain.SetTip(*m_best_header);

    std::multimap<CBlockIndex *, CBlockIndex *> forward;
    for (auto &[_, block_index] : m_blockman.m_block_index) {
        // Only save indexes in forward that are not part of the best header
        // chain.
        if (!best_hdr_chain.Contains(&block_index)) {
            // Only genesis, which must be part of the best header chain,
            // can have a nullptr parent.
            assert(block_index.pprev);
            forward.emplace(block_index.pprev, &block_index);
        }
    }
    assert(forward.size() + best_hdr_chain.Height() + 1 ==
           m_blockman.m_block_index.size());

    CBlockIndex *pindex = best_hdr_chain[0];
    assert(pindex);
    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    // Oldest ancestor of pindex which is invalid.
    CBlockIndex *pindexFirstInvalid = nullptr;
    // Oldest ancestor of pindex which is parked.
    CBlockIndex *pindexFirstParked = nullptr;
    // Oldest ancestor of pindex which does not have data available, since
    // assumeutxo snapshot if used.
    CBlockIndex *pindexFirstMissing = nullptr;
    // Oldest ancestor of pindex for which nTx == 0, since assumeutxo snapshot
    // if used..
    CBlockIndex *pindexFirstNeverProcessed = nullptr;
    // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE
    // (regardless of being valid or not).
    CBlockIndex *pindexFirstNotTreeValid = nullptr;
    // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS
    // (regardless of being valid or not), since assumeutxo snapshot if used.
    CBlockIndex *pindexFirstNotTransactionsValid = nullptr;
    // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN
    // (regardless of being valid or not), since assumeutxo snapshot if used.
    CBlockIndex *pindexFirstNotChainValid = nullptr;
    // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS
    // (regardless of being valid or not), since assumeutxo snapshot if used.
    CBlockIndex *pindexFirstNotScriptsValid = nullptr;

    // After checking an assumeutxo snapshot block, reset pindexFirst pointers
    // to earlier blocks that have not been downloaded or validated yet, so
    // checks for later blocks can assume the earlier blocks were validated and
    // be stricter, testing for more requirements.
    const CBlockIndex *snap_base{GetSnapshotBaseBlock()};
    CBlockIndex *snap_first_missing{}, *snap_first_notx{}, *snap_first_notv{},
        *snap_first_nocv{}, *snap_first_nosv{};
    auto snap_update_firsts = [&] {
        if (pindex == snap_base) {
            std::swap(snap_first_missing, pindexFirstMissing);
            std::swap(snap_first_notx, pindexFirstNeverProcessed);
            std::swap(snap_first_notv, pindexFirstNotTransactionsValid);
            std::swap(snap_first_nocv, pindexFirstNotChainValid);
            std::swap(snap_first_nosv, pindexFirstNotScriptsValid);
        }
    };

    while (pindex != nullptr) {
        nNodes++;
        if (pindexFirstInvalid == nullptr && pindex->nStatus.hasFailed()) {
            pindexFirstInvalid = pindex;
        }
        if (pindexFirstParked == nullptr && pindex->nStatus.isParked()) {
            pindexFirstParked = pindex;
        }
        if (pindexFirstMissing == nullptr && !pindex->nStatus.hasData()) {
            pindexFirstMissing = pindex;
        }
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) {
            pindexFirstNeverProcessed = pindex;
        }
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr &&
            pindex->nStatus.getValidity() < BlockValidity::TREE) {
            pindexFirstNotTreeValid = pindex;
        }
        if (pindex->pprev != nullptr) {
            if (pindexFirstNotTransactionsValid == nullptr &&
                pindex->nStatus.getValidity() < BlockValidity::TRANSACTIONS) {
                pindexFirstNotTransactionsValid = pindex;
            }
            if (pindexFirstNotChainValid == nullptr &&
                pindex->nStatus.getValidity() < BlockValidity::CHAIN) {
                pindexFirstNotChainValid = pindex;
            }
            if (pindexFirstNotScriptsValid == nullptr &&
                pindex->nStatus.getValidity() < BlockValidity::SCRIPTS) {
                pindexFirstNotScriptsValid = pindex;
            }
        }

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            // Genesis block's hash must match.
            assert(pindex->GetBlockHash() == GetConsensus().hashGenesisBlock);
            for (auto c : GetAll()) {
                if (c->m_chain.Genesis() != nullptr) {
                    // The chain's genesis block must be this block.
                    assert(pindex == c->m_chain.Genesis());
                }
            }
        }
        if (!pindex->HaveNumChainTxs()) {
            // nSequenceId can't be set positive for blocks that aren't linked
            // (negative is used for preciousblock)
            assert(pindex->nSequenceId <= 0);
        }
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or
        // not pruning has occurred). HAVE_DATA is only equivalent to nTx > 0
        // (or VALID_TRANSACTIONS) if no pruning has occurred.
        if (!m_blockman.m_have_pruned) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx
            // > 0
            assert(pindex->nStatus.hasData() == (pindex->nTx > 0));
            assert(pindexFirstMissing == pindexFirstNeverProcessed);
        } else if (pindex->nStatus.hasData()) {
            // If we have pruned, then we can only say that HAVE_DATA implies
            // nTx > 0
            assert(pindex->nTx > 0);
        }
        if (pindex->nStatus.hasUndo()) {
            assert(pindex->nStatus.hasData());
        }
        if (snap_base && snap_base->GetAncestor(pindex->nHeight) == pindex) {
            // Assumed-valid blocks should connect to the main chain.
            assert(pindex->nStatus.getValidity() >= BlockValidity::TREE);
        }
        // There should only be an nTx value if we have
        // actually seen a block's transactions.
        // This is pruning-independent.
        assert((pindex->nStatus.getValidity() >= BlockValidity::TRANSACTIONS) ==
               (pindex->nTx > 0));
        // All parents having had data (at some point) is equivalent to all
        // parents being VALID_TRANSACTIONS, which is equivalent to
        // HaveNumChainTxs().
        assert((pindexFirstNeverProcessed == nullptr || pindex == snap_base) ==
               (pindex->HaveNumChainTxs()));
        assert((pindexFirstNotTransactionsValid == nullptr ||
                pindex == snap_base) == (pindex->HaveNumChainTxs()));
        // nHeight must be consistent.
        assert(pindex->nHeight == nHeight);
        // For every block except the genesis block, the chainwork must be
        // larger than the parent's.
        assert(pindex->pprev == nullptr ||
               pindex->nChainWork >= pindex->pprev->nChainWork);
        // The pskip pointer must point back for all but the first 2 blocks.
        assert(nHeight < 2 ||
               (pindex->pskip && (pindex->pskip->nHeight < nHeight)));
        // All m_blockman.m_block_index entries must at least be TREE valid
        assert(pindexFirstNotTreeValid == nullptr);
        if (pindex->nStatus.getValidity() >= BlockValidity::TREE) {
            // TREE valid implies all parents are TREE valid
            assert(pindexFirstNotTreeValid == nullptr);
        }
        if (pindex->nStatus.getValidity() >= BlockValidity::CHAIN) {
            // CHAIN valid implies all parents are CHAIN valid
            assert(pindexFirstNotChainValid == nullptr);
        }
        if (pindex->nStatus.getValidity() >= BlockValidity::SCRIPTS) {
            // SCRIPTS valid implies all parents are SCRIPTS valid
            assert(pindexFirstNotScriptsValid == nullptr);
        }
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            // The failed mask cannot be set for blocks without invalid parents.
            assert(!pindex->nStatus.isInvalid());
        }
        if (pindexFirstParked == nullptr) {
            // Checks for not-parked blocks.
            // The parked mask cannot be set for blocks without parked parents.
            // (i.e., hasParkedParent only if an ancestor is properly parked).
            assert(!pindex->nStatus.isOnParkedChain());
        }
        // Make sure m_chain_tx_count sum is correctly computed.
        if (!pindex->pprev) {
            // If no previous block, nTx and m_chain_tx_count must be the same.
            assert(pindex->m_chain_tx_count == pindex->nTx);
        } else if (pindex->pprev->m_chain_tx_count > 0 && pindex->nTx > 0) {
            // If previous m_chain_tx_count is set and number of transactions in
            // block is known, sum must be set.
            assert(pindex->m_chain_tx_count ==
                   pindex->nTx + pindex->pprev->m_chain_tx_count);
        } else {
            // Otherwise m_chain_tx_count should only be set if this is a
            // snapshot block, and must be set if it is.
            assert((pindex->m_chain_tx_count != 0) == (pindex == snap_base));
        }

        // Chainstate-specific checks on setBlockIndexCandidates
        for (auto c : GetAll()) {
            if (c->m_chain.Tip() == nullptr) {
                continue;
            }
            // Two main factors determine whether pindex is a candidate in
            // setBlockIndexCandidates:
            //
            // - If pindex has less work than the chain tip, it should not be a
            //   candidate, and this will be asserted below. Otherwise it is a
            //   potential candidate.
            //
            // - If pindex or one of its parent blocks back to the genesis block
            //   or an assumeutxo snapshot never downloaded transactions
            //   (pindexFirstNeverProcessed is non-null), it should not be a
            //   candidate, and this will be asserted below. The only exception
            //   is if pindex itself is an assumeutxo snapshot block. Then it is
            //   also a potential candidate.
            if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) &&
                (pindexFirstNeverProcessed == nullptr || pindex == snap_base)) {
                // If pindex was detected as invalid (pindexFirstInvalid is
                // non-null), it is not required to be in
                // setBlockIndexCandidates.
                if (pindexFirstInvalid == nullptr) {
                    // If this chainstate is the active chainstate, pindex
                    // must be in setBlockIndexCandidates. Otherwise, this
                    // chainstate is a background validation chainstate, and
                    // pindex only needs to be added if it is an ancestor of
                    // the snapshot that is being validated.
                    if (c == &ActiveChainstate() ||
                        GetSnapshotBaseBlock()->GetAncestor(pindex->nHeight) ==
                            pindex) {
                        // If pindex and all its parents back to the genesis
                        // block or an assumeutxo snapshot block downloaded
                        // transactions, transactions, and the transactions were
                        // not pruned (pindexFirstMissing is null), it is a
                        // potential candidate or was parked. The check excludes
                        // pruned blocks, because if any blocks were pruned
                        // between pindex the current chain tip, pindex will
                        // only temporarily be added to setBlockIndexCandidates,
                        // before being moved to m_blocks_unlinked. This check
                        // could be improved to verify that if all blocks
                        // between the chain tip and pindex have data, pindex
                        // must be a candidate.
                        if (pindexFirstMissing == nullptr) {
                            assert(pindex->nStatus.isOnParkedChain() ||
                                   c->setBlockIndexCandidates.count(pindex));
                        }
                        // If pindex is the chain tip, it also is a potential
                        // candidate.
                        //
                        // If the chainstate was loaded from a snapshot and
                        // pindex is the base of the snapshot, pindex is also a
                        // potential candidate.
                        if (pindex == c->m_chain.Tip() ||
                            pindex == c->SnapshotBase()) {
                            assert(c->setBlockIndexCandidates.count(pindex));
                        }
                    }
                    // If some parent is missing, then it could be that this
                    // block was in setBlockIndexCandidates but had to be
                    // removed because of the missing data. In this case it must
                    // be in m_blocks_unlinked -- see test below.
                }
            } else {
                // If this block sorts worse than the current tip or some
                // ancestor's block has never been seen, it cannot be in
                // setBlockIndexCandidates.
                assert(c->setBlockIndexCandidates.count(pindex) == 0);
            }
        }
        // Check whether this block is in m_blocks_unlinked.
        std::pair<std::multimap<CBlockIndex *, CBlockIndex *>::iterator,
                  std::multimap<CBlockIndex *, CBlockIndex *>::iterator>
            rangeUnlinked =
                m_blockman.m_blocks_unlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && pindex->nStatus.hasData() &&
            pindex != snap_base &&
            pindexFirstNeverProcessed != nullptr &&
            pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never
            // received, and has no invalid parents, it must be in
            // m_blocks_unlinked.
            assert(foundInUnlinked);
        }
        if (!pindex->nStatus.hasData()) {
            // Can't be in m_blocks_unlinked if we don't HAVE_DATA
            assert(!foundInUnlinked);
        }
        if (pindexFirstMissing == nullptr) {
            // We aren't missing data for any parent -- cannot be in
            // m_blocks_unlinked.
            assert(!foundInUnlinked);
        }
        if (pindex->pprev && pindex->nStatus.hasData() &&
            pindexFirstNeverProcessed == nullptr &&
            pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents
            // at some point, but we're currently missing data for some parent.
            assert(m_blockman.m_have_pruned);
            // This block may have entered m_blocks_unlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between m_chain and the
            //    tip.
            // So if this block is itself better than any m_chain.Tip() and it
            // wasn't in setBlockIndexCandidates, then it must be in
            // m_blocks_unlinked.
            for (auto c : GetAll()) {
                const bool is_active = c == &ActiveChainstate();
                if (!CBlockIndexWorkComparator()(pindex, c->m_chain.Tip()) &&
                    c->setBlockIndexCandidates.count(pindex) == 0) {
                    if (pindexFirstInvalid == nullptr) {
                        if (is_active ||
                            snap_base->GetAncestor(pindex->nHeight) == pindex) {
                            assert(foundInUnlinked);
                        }
                    }
                }
            }
        }
        // Perhaps too slow
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash());
        // End: actual consistency checks.

        // Try descending into the first subnode. Always process forks first and
        // the best header chain after.
        snap_update_firsts();
        std::pair<std::multimap<CBlockIndex *, CBlockIndex *>::iterator,
                  std::multimap<CBlockIndex *, CBlockIndex *>::iterator>
            range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode not part of the best header chain was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        } else if (best_hdr_chain.Contains(pindex)) {
            // Descend further into best header chain.
            nHeight++;
            pindex = best_hdr_chain[nHeight];
            if (!pindex) {
                // we are finished, since the best header chain is always
                // processed last
                break;
            }
            continue;
        }
        // This is a leaf node. Move upwards until we reach a node of which we
        // have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            snap_update_firsts();
            // If pindex was the first with a certain property, unset the
            // corresponding variable.
            if (pindex == pindexFirstInvalid) {
                pindexFirstInvalid = nullptr;
            }
            if (pindex == pindexFirstParked) {
                pindexFirstParked = nullptr;
            }
            if (pindex == pindexFirstMissing) {
                pindexFirstMissing = nullptr;
            }
            if (pindex == pindexFirstNeverProcessed) {
                pindexFirstNeverProcessed = nullptr;
            }
            if (pindex == pindexFirstNotTreeValid) {
                pindexFirstNotTreeValid = nullptr;
            }
            if (pindex == pindexFirstNotTransactionsValid) {
                pindexFirstNotTransactionsValid = nullptr;
            }
            if (pindex == pindexFirstNotChainValid) {
                pindexFirstNotChainValid = nullptr;
            }
            if (pindex == pindexFirstNotScriptsValid) {
                pindexFirstNotScriptsValid = nullptr;
            }
            // Find our parent.
            CBlockIndex *pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex *, CBlockIndex *>::iterator,
                      std::multimap<CBlockIndex *, CBlockIndex *>::iterator>
                rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                // Our parent must have at least the node we're coming from as
                // child.
                assert(rangePar.first != rangePar.second);
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to a sibling not part of the best header chain.
                pindex = rangePar.first->second;
                break;
            } else if (pindexPar == best_hdr_chain[nHeight - 1]) {
                // Move to pindex's sibling on the best-chain, if it has one.
                pindex = best_hdr_chain[nHeight];
                // There will not be a next block if (and only if) parent block
                // is the best header.
                assert((pindex == nullptr) ==
                       (pindexPar == best_hdr_chain.Tip()));
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire block index.
    assert(nNodes == forward.size() + best_hdr_chain.Height() + 1);
}

std::string Chainstate::ToString() {
    AssertLockHeld(::cs_main);
    CBlockIndex *tip = m_chain.Tip();
    return strprintf("Chainstate [%s] @ height %d (%s)",
                     m_from_snapshot_blockhash ? "snapshot" : "ibd",
                     tip ? tip->nHeight : -1,
                     tip ? tip->GetBlockHash().ToString() : "null");
}

bool Chainstate::ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size) {
    AssertLockHeld(::cs_main);
    if (coinstip_size == m_coinstip_cache_size_bytes &&
        coinsdb_size == m_coinsdb_cache_size_bytes) {
        // Cache sizes are unchanged, no need to continue.
        return true;
    }
    size_t old_coinstip_size = m_coinstip_cache_size_bytes;
    m_coinstip_cache_size_bytes = coinstip_size;
    m_coinsdb_cache_size_bytes = coinsdb_size;
    CoinsDB().ResizeCache(coinsdb_size);

    LogInfoEvent(
        BCLog::ALL, "coins_database_cache_resized",
        "[{chainstate_description}] resized coinsdb cache to {database_cache_mib:.1f} MiB")
        .Field(BCLog::LogField::ChainstateDescription, this->ToString())
        .Field(BCLog::LogField::DatabaseCacheMiB,
               coinsdb_size * (1.0 / 1024 / 1024));
    LogInfoEvent(
        BCLog::ALL, "coins_tip_cache_resized",
        "[{chainstate_description}] resized coinstip cache to {coins_tip_cache_budget_mib:.1f} MiB")
        .Field(BCLog::LogField::ChainstateDescription, this->ToString())
        .Field(BCLog::LogField::CoinsTipCacheBudgetMiB,
               coinstip_size * (1.0 / 1024 / 1024));

    BlockValidationState state;
    bool ret;

    if (coinstip_size > old_coinstip_size) {
        // Likely no need to flush if cache sizes have grown.
        ret = FlushStateToDisk(state, FlushStateMode::IF_NEEDED);
    } else {
        // Otherwise, flush state to disk and deallocate the in-memory coins
        // map.
        ret = FlushStateToDisk(state, FlushStateMode::ALWAYS);
    }
    return ret;
}

//! Guess how far we are in the verification process at the given block index
//! require cs_main if pindex has not been validated yet (because the chain's
//! transaction count might be unset) This conditional lock requirement might be
//! confusing, see: https://github.com/bitcoin/bitcoin/issues/15994
double GuessVerificationProgress(const ChainTxData &data,
                                 const CBlockIndex *pindex) {
    if (pindex == nullptr) {
        return 0.0;
    }
    if (pindex->m_chain_tx_count == 0) {
        LogEvent(
            BCLog::VALIDATION, "validation_tx_count_unset",
            "Block {height} has unset m_chain_tx_count. Unable to estimate verification progress.")
            .Field(BCLog::LogField::Height, pindex->nHeight);
        return 0.0;
    }

    int64_t nNow = time(nullptr);

    double fTxTotal;
    if (pindex->GetChainTxCount() <= data.tx_count) {
        fTxTotal = data.tx_count + (nNow - data.nTime) * data.dTxRate;
    } else {
        fTxTotal = pindex->GetChainTxCount() +
                   (nNow - pindex->GetBlockTime()) * data.dTxRate;
    }

    return std::min<double>(pindex->GetChainTxCount() / fTxTotal, 1.0);
}

std::optional<BlockHash> ChainstateManager::SnapshotBlockhash() const {
    LOCK(::cs_main);
    if (m_active_chainstate && m_active_chainstate->m_from_snapshot_blockhash) {
        // If a snapshot chainstate exists, it will always be our active.
        return m_active_chainstate->m_from_snapshot_blockhash;
    }
    return std::nullopt;
}

std::vector<Chainstate *> ChainstateManager::GetAll() {
    LOCK(::cs_main);
    std::vector<Chainstate *> out;

    for (Chainstate *pchainstate :
         {m_ibd_chainstate.get(), m_snapshot_chainstate.get()}) {
        if (this->IsUsable(pchainstate)) {
            out.push_back(pchainstate);
        }
    }

    return out;
}

// Startup/reset switches can select a chainstate before it has a loaded tip.
// Retire its previous RPC generation rather than publishing an unready view.
static void InvalidateChainstateRpcSnapshot(const ChainstateManager &chainman) {
    auto &publisher = node::GetGlobalSnapshotPublisher();
    const auto current = publisher.Load();
    if (current && current->chainman_ptr == &chainman) {
        publisher.Publish(std::make_shared<const node::ChainAndMempoolSnapshot>());
    }
}

Chainstate &ChainstateManager::InitializeChainstate(CTxMemPool *mempool) {
    AssertLockHeld(::cs_main);
    assert(!m_ibd_chainstate);
    assert(!m_active_chainstate);

    m_ibd_chainstate = std::make_unique<Chainstate>(mempool, m_blockman, *this);
    m_active_chainstate = m_ibd_chainstate.get();
    InvalidateChainstateRpcSnapshot(*this);
    return *m_active_chainstate;
}

[[nodiscard]] static bool DeleteCoinsDBFromDisk(const fs::path &db_path,
                                                bool is_snapshot)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    AssertLockHeld(::cs_main);

    if (is_snapshot) {
        fs::path base_blockhash_path =
            db_path / node::SNAPSHOT_BLOCKHASH_FILENAME;

        try {
            const bool existed{fs::remove(base_blockhash_path)};
            if (!existed) {
                LogInfoEvent(
                    BCLog::ALL, "snapshot_cleanup_base_hash_missing",
                    "[snapshot] snapshot chainstate dir being removed lacks {path} file")
                    .Field(BCLog::LogField::Path,
                           fs::PathToString(node::SNAPSHOT_BLOCKHASH_FILENAME));
            }
        } catch (const fs::filesystem_error &e) {
            LogWarningEvent(
                BCLog::ALL, "snapshot_base_blockhash_remove_failed",
                "[snapshot] failed to remove file {path}: {error}")
                .Field(BCLog::LogField::Path,
                       fs::PathToString(base_blockhash_path))
                .Field(BCLog::LogField::Error, e.code().message());
        }
    }

    std::string path_str = fs::PathToString(db_path);
    LogInfoEvent(BCLog::ALL, "snapshot_database_directory_removing",
                 "Removing chainstate database at {directory}")
        .Field(BCLog::LogField::Directory, path_str);

    // The UTXO tree store of the chain state is inside its directory.
    std::error_code tree_error;
    fs::remove_all(db_path / "utxo_tree", tree_error);

    // Close the database before removing its files.
    const bool destroyed = dbwrapper::DestroyDB(path_str).ok();

    if (!destroyed) {
        LogInfoEvent(BCLog::ALL, "snapshot_database_directory_removal_failed",
                     "error: chainstate database removal failed on {directory}")
            .Field(BCLog::LogField::Directory, path_str);
    }

    // Datadir should be removed from filesystem; otherwise initialization may
    // detect it on subsequent statups and get confused.
    //
    // If the base_blockhash_path removal above fails in the case of snapshot
    // chainstates, this will return false since leveldb won't remove a
    // non-empty directory.
    return destroyed && !fs::exists(db_path);
}

util::Result<CBlockIndex *> ChainstateManager::ActivateSnapshot(
    AutoFile &coins_file, const SnapshotMetadata &metadata, bool in_memory) {
    BlockHash base_blockhash = metadata.m_base_blockhash;

    if (this->SnapshotBlockhash()) {
        return util::Error{Untranslated(
            "Can't activate a snapshot-based chainstate more than once")};
    }

    CBlockIndex *snapshot_start_block{};

    {
        LOCK(::cs_main);

        if (!GetParams().AssumeutxoForBlockhash(base_blockhash).has_value()) {
            auto available_heights = GetParams().GetAvailableSnapshotHeights();
            std::string heights_formatted =
                util::Join(available_heights, ", ",
                           [&](const auto &i) { return util::ToString(i); });
            return util::Error{strprintf(
                Untranslated("assumeutxo block hash in snapshot metadata not "
                             "recognized (hash: %s). The following "
                             "snapshot heights are available: %s."),
                base_blockhash.ToString(), heights_formatted)};
        }

        snapshot_start_block = m_blockman.LookupBlockIndex(base_blockhash);
        if (!snapshot_start_block) {
            return util::Error{strprintf(
                Untranslated("The base block header (%s) must appear in the "
                             "headers chain. Make sure all headers are "
                             "syncing, and call loadtxoutset again."),
                base_blockhash.ToString())};
        }

        if (snapshot_start_block->nStatus.isInvalid()) {
            return util::Error{strprintf(
                Untranslated(
                    "The base block header (%s) is part of an invalid chain"),
                base_blockhash.ToString())};
        }

        if (!m_best_header ||
            m_best_header->GetAncestor(snapshot_start_block->nHeight) !=
                snapshot_start_block) {
            return util::Error{Untranslated(
                "A forked headers-chain with more work than the chain with the "
                "snapshot base block header exists. Please proceed to sync "
                "without AssumeUtxo.")};
        }

        auto mempool{m_active_chainstate->GetMempool()};
        if (mempool && mempool->size() > 0) {
            return util::Error{Untranslated(
                "Can't activate a snapshot when mempool not empty.")};
        }
    }

    int64_t current_coinsdb_cache_size{0};
    int64_t current_coinstip_cache_size{0};

    // Cache percentages to allocate to each chainstate.
    //
    // These particular percentages don't matter so much since they will only be
    // relevant during snapshot activation; caches are rebalanced at the
    // conclusion of this function. We want to give (essentially) all available
    // cache capacity to the snapshot to aid the bulk load later in this
    // function.
    static constexpr double IBD_CACHE_PERC = 0.01;
    static constexpr double SNAPSHOT_CACHE_PERC = 0.99;

    {
        LOCK(::cs_main);
        // Resize the coins caches to ensure we're not exceeding memory limits.
        //
        // Allocate the majority of the cache to the incoming snapshot
        // chainstate, since (optimistically) getting to its tip will be the top
        // priority. We'll need to call `MaybeRebalanceCaches()` once we're done
        // with this function to ensure the right allocation (including the
        // possibility that no snapshot was activated and that we should restore
        // the active chainstate caches to their original size).
        //
        current_coinsdb_cache_size =
            this->ActiveChainstate().m_coinsdb_cache_size_bytes;
        current_coinstip_cache_size =
            this->ActiveChainstate().m_coinstip_cache_size_bytes;

        // Temporarily resize the active coins cache to make room for the
        // newly-created snapshot chain.
        this->ActiveChainstate().ResizeCoinsCaches(
            static_cast<size_t>(current_coinstip_cache_size * IBD_CACHE_PERC),
            static_cast<size_t>(current_coinsdb_cache_size * IBD_CACHE_PERC));
    }

    auto snapshot_chainstate =
        WITH_LOCK(::cs_main, return std::make_unique<Chainstate>(
                                 /* mempool */ nullptr, m_blockman, *this,
                                 base_blockhash));

    {
        LOCK(::cs_main);
        snapshot_chainstate->InitCoinsDB(
            static_cast<size_t>(current_coinsdb_cache_size *
                                SNAPSHOT_CACHE_PERC),
            in_memory, false, "chainstate");
        snapshot_chainstate->InitCoinsCache(static_cast<size_t>(
            current_coinstip_cache_size * SNAPSHOT_CACHE_PERC));
    }

    auto cleanup_bad_snapshot =
        [&](bilingual_str &&reason) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            this->MaybeRebalanceCaches();

            // PopulateAndValidateSnapshot can return (in error) before the
            // leveldb datadir has been created, so only attempt removal if we
            // got that far.
            if (auto snapshot_datadir =
                    node::FindSnapshotChainstateDir(m_options.datadir)) {
                // We have to destruct leveldb::DB in order to release the db
                // lock, otherwise DestroyDB() (in DeleteCoinsDBFromDisk()) will
                // fail. See `leveldb::~DBImpl()`. Destructing the chainstate
                // (and so resetting the coinsviews object) does this.
                snapshot_chainstate.reset();
                bool removed = DeleteCoinsDBFromDisk(*snapshot_datadir,
                                                     /*is_snapshot=*/true);
                if (!removed) {
                    GetNotifications().fatalError(strprintf(
                        "Failed to remove snapshot chainstate dir (%s). "
                        "Manually remove it before restarting.\n",
                        fs::PathToString(*snapshot_datadir)));
                }
            }
            return util::Error{std::move(reason)};
        };

    // Whatever the snapshot does to its loading, its directory goes with it.
    bool populated = false;
    std::string population_error;
    try {
        populated = this->PopulateAndValidateSnapshot(*snapshot_chainstate,
                                                      coins_file, metadata);
    } catch (const V2StateCacheError &) {
        // The node's own tree store failed, not the snapshot.
        throw;
    } catch (const std::exception &e) {
        population_error = e.what();
    }
    if (!populated) {
        LOCK(::cs_main);
        return cleanup_bad_snapshot(Untranslated(
            population_error.empty() ? "population failed"
                                     : "population failed: " +
                                           population_error));
    }

    // cs_main required for rest of snapshot activation.
    LOCK(::cs_main);

    // Do a final check to ensure that the snapshot chainstate is actually a
    // more work chain than the active chainstate; a user could have loaded a
    // snapshot very late in the IBD process, and we wouldn't want to load a
    // useless chainstate.
    if (!CBlockIndexWorkComparator()(ActiveTip(),
                                     snapshot_chainstate->m_chain.Tip())) {
        return cleanup_bad_snapshot(
            Untranslated("work does not exceed active chainstate"));
    }
    // If not in-memory, persist the base blockhash for use during subsequent
    // initialization.
    if (!in_memory) {
        if (!node::WriteSnapshotBaseBlockhash(*snapshot_chainstate)) {
            return cleanup_bad_snapshot(
                Untranslated("could not write base blockhash"));
        }
    }

    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate.swap(snapshot_chainstate);
    const bool chaintip_loaded = m_snapshot_chainstate->LoadChainTip();
    assert(chaintip_loaded);

    // Transfer possession of the mempool to the snapshot chainstate.
    // Mempool is empty at this point because we're still in IBD.
    Assert(!m_active_chainstate->m_mempool ||
           m_active_chainstate->m_mempool->size() == 0);
    Assert(!m_snapshot_chainstate->m_mempool);
    m_snapshot_chainstate->m_mempool = m_active_chainstate->m_mempool;
    m_active_chainstate->m_mempool = nullptr;
    m_active_chainstate = m_snapshot_chainstate.get();
    m_blockman.m_snapshot_height = this->GetSnapshotBaseHeight();

    LogInfoEvent(BCLog::ALL, "snapshot_activated",
                 "[snapshot] successfully activated snapshot {block_hash}")
        .Field(BCLog::LogField::BlockHash, base_blockhash);
    LogInfoEvent(BCLog::ALL, "snapshot_activated_cache",
                 "[snapshot] ({snapshot_cache_mb:.2f} MB)")
        .Field(BCLog::LogField::SnapshotCacheMB,
               m_snapshot_chainstate->CoinsTip().DynamicMemoryUsage() /
                   (1000 * 1000));

    this->MaybeRebalanceCaches();
    if (CTxMemPool *pool{m_active_chainstate->m_mempool}) {
        LOCK(pool->cs);
        const CBlockIndex *tip{m_active_chainstate->m_chain.Tip()};
        // The pool now follows another chainstate: one section, begun and
        // ended here, marks it.
        pool->Policy().BeginTipSection();
        pool->Policy().EndTipSection(/*changed=*/true,
                                     tip ? tip->GetBlockHash() : BlockHash{},
                                     tip ? tip->nHeight : -1,
                                     /*connected=*/nullptr);
    }
    // The manager identity is unchanged, but RPC readers must observe the
    // newly active snapshot before loadtxoutset returns.
    node::PublishChainTipSnapshot(*this, m_active_chainstate->m_mempool);
    return snapshot_start_block;
}

static void FlushSnapshotToDisk(CCoinsViewCache &coins_cache,
                                bool snapshot_loaded) {
    LOG_TIME_MILLIS_WITH_CATEGORY_MSG_ONCE(
        strprintf("%s (%.2f MB)",
                  snapshot_loaded ? "saving snapshot chainstate"
                                  : "flushing coins cache",
                  coins_cache.DynamicMemoryUsage() / (1000 * 1000)),
        BCLog::LogFlags::ALL);

    coins_cache.Flush();
}

struct StopHashingException : public std::exception {
    const char *what() const noexcept override {
        return "ComputeUTXOStats interrupted by shutdown.";
    }
};

static void SnapshotUTXOHashBreakpoint(const util::SignalInterrupt &interrupt) {
    if (interrupt) {
        throw StopHashingException();
    }
}

bool ChainstateManager::PopulateAndValidateSnapshot(
    Chainstate &snapshot_chainstate, AutoFile &coins_file,
    const SnapshotMetadata &metadata) {
    // It's okay to release cs_main before we're done using `coins_cache`
    // because we know that nothing else will be referencing the newly created
    // snapshot_chainstate yet.
    CCoinsViewCache &coins_cache =
        *WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsTip());

    BlockHash base_blockhash = metadata.m_base_blockhash;

    CBlockIndex *snapshot_start_block = WITH_LOCK(
        ::cs_main, return m_blockman.LookupBlockIndex(base_blockhash));

    if (!snapshot_start_block) {
        // Needed for ComputeUTXOStats to determine the
        // height and to avoid a crash when base_blockhash.IsNull()
        LogInfoEvent(
            BCLog::ALL, "snapshot_start_header_missing",
            "[snapshot] Did not find snapshot start blockheader {block_hash}")
            .Field(BCLog::LogField::BlockHash, base_blockhash);
        return false;
    }

    int base_height = snapshot_start_block->nHeight;
    const auto &maybe_au_data = GetParams().AssumeutxoForHeight(base_height);

    if (!maybe_au_data) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_load_height_unrecognized",
            "[snapshot] assumeutxo height in snapshot metadata not recognized ({height}) - refusing to load snapshot")
            .Field(BCLog::LogField::Height, base_height);
        return false;
    }

    const AssumeutxoData &au_data = *maybe_au_data;

    // This work comparison is a duplicate check with the one performed later in
    // ActivateSnapshot(), but is done so that we avoid doing the long work of
    // staging a snapshot that isn't actually usable.
    if (WITH_LOCK(::cs_main, return !CBlockIndexWorkComparator()(
                                 ActiveTip(), snapshot_start_block))) {
        LogInfoEvent(BCLog::ALL, "snapshot_activation_insufficient_work",
                     "[snapshot] activation failed - work does not exceed "
                     "active chainstate");
        return false;
    }

    const uint64_t coins_count = metadata.m_coins_count;
    uint64_t coins_left = metadata.m_coins_count;

    LogInfoEvent(BCLog::ALL, "snapshot_coins_loading",
                 "[snapshot] loading {count} coins from snapshot {block_hash}")
        .Field(BCLog::LogField::Count, coins_left)
        .Field(BCLog::LogField::BlockHash, base_blockhash);
    int64_t coins_processed{0};

    while (coins_left > 0) {
        try {
            TxId txid;
            coins_file >> txid;
            size_t coins_per_txid{0};
            coins_per_txid = ReadCompactSize(coins_file);

            if (coins_per_txid > coins_left) {
                LogInfoEvent(BCLog::ALL, "snapshot_coins_count_mismatch",
                             "[snapshot] mismatch in coins count in snapshot "
                             "metadata and actual snapshot data");
                return false;
            }

            for (size_t i = 0; i < coins_per_txid; i++) {
                Coin coin;
                COutPoint outpoint{
                    txid, static_cast<uint32_t>(ReadCompactSize(coins_file))};
                coins_file >> coin;
                // Avoid integer wrap-around in coinstats.cpp:ApplyHash
                if (coin.GetHeight() > uint32_t(base_height) ||
                    outpoint.GetN() >=
                        std::numeric_limits<decltype(outpoint.GetN())>::max()) {
                    LogInfoEvent(
                        BCLog::ALL, "snapshot_coin_bounds_invalid",
                        "[snapshot] bad snapshot data after deserializing {count} coins")
                        .Field(BCLog::LogField::Count,
                               coins_count - coins_left);
                    return false;
                }
                if (!MoneyRange(coin.GetTxOut().nValue)) {
                    LogInfoEvent(
                        BCLog::ALL, "snapshot_coin_value_invalid",
                        "[snapshot] bad snapshot data after deserializing {count} coins - bad tx out value")
                        .Field(BCLog::LogField::Count,
                               coins_count - coins_left);
                    return false;
                }
                // Every output a transaction can create has a coin encoding,
                // which the snapshot's hash commits to.
                {
                    std::vector<uint8_t> encoded;
                    std::string encode_error;
                    if (!lotus::v2::EncodeCoinOutput(
                            coin.GetTxOut().ToV2Output(), encoded,
                            encode_error)) {
                        LogInfoEvent(
                            BCLog::ALL, "snapshot_coin_output_invalid",
                            "[snapshot] bad snapshot data after deserializing {count} coins - bad tx out")
                            .Field(BCLog::LogField::Count,
                                   coins_count - coins_left);
                        return false;
                    }
                }
                coins_cache.EmplaceCoinInternalDANGER(std::move(outpoint),
                                                      std::move(coin));

                --coins_left;
                ++coins_processed;

                if (coins_processed % 1000000 == 0) {
                    LogInfoEvent(
                        BCLog::ALL, "snapshot_coins_load_progress",
                        "[snapshot] {snapshot_coins_processed} coins loaded ({snapshot_progress_percent:.2f}%, {snapshot_cache_mb:.2f} MB)")
                        .Field(BCLog::LogField::SnapshotCoinsProcessed,
                               coins_processed)
                        .Field(BCLog::LogField::SnapshotProgressPercent,
                               static_cast<float>(coins_processed) * 100 /
                                   static_cast<float>(coins_count))
                        .Field(BCLog::LogField::SnapshotCacheMB,
                               coins_cache.DynamicMemoryUsage() /
                                   (1000 * 1000));
                }

                // Batch write and flush (if we need to) every so often.
                //
                // If our average Coin size is roughly 41 bytes, checking every
                // 120,000 coins means <5MB of memory imprecision.
                if (coins_processed % 120000 == 0) {
                    if (m_interrupt) {
                        return false;
                    }

                    const auto snapshot_cache_state = WITH_LOCK(
                        ::cs_main,
                        return snapshot_chainstate.GetCoinsCacheSizeState());

                    if (snapshot_cache_state >= CoinsCacheSizeState::CRITICAL) {
                        // This is a hack - we don't know what the actual best
                        // block is, but that doesn't matter for the purposes of
                        // flushing the cache here. We'll set this to its
                        // correct value (`base_blockhash`) below after the
                        // coins are loaded.
                        coins_cache.SetBestBlock(BlockHash{GetRandHash()});

                        // No need to acquire cs_main since this chainstate
                        // isn't being used yet.
                        FlushSnapshotToDisk(coins_cache,
                                            /*snapshot_loaded=*/false);
                    }
                }
            }
        } catch (const std::ios_base::failure &) {
            LogInfoEvent(
                BCLog::ALL, "snapshot_coin_stream_invalid",
                "[snapshot] bad snapshot format or truncated snapshot after deserializing {snapshot_coins_processed} coins")
                .Field(BCLog::LogField::SnapshotCoinsProcessed,
                       coins_processed);
            return false;
        }
    }

    // Important that we set this. This and the coins_cache accesses above are
    // sort of a layer violation, but either we reach into the innards of
    // CCoinsViewCache here or we have to invert some of the Chainstate to
    // embed them in a snapshot-activation-specific CCoinsViewCache bulk load
    // method.
    coins_cache.SetBestBlock(base_blockhash);

    bool out_of_coins{false};
    try {
        std::byte left_over_byte;
        coins_file >> left_over_byte;
    } catch (const std::ios_base::failure &) {
        // We expect an exception since we should be out of coins.
        out_of_coins = true;
    }
    if (!out_of_coins) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_coins_remaining",
            "[snapshot] bad snapshot - coins left over after deserializing {count} coins")
            .Field(BCLog::LogField::Count, coins_count);
        return false;
    }

    LogInfoEvent(
        BCLog::ALL, "snapshot_coins_loaded",
        "[snapshot] loaded {count} ({snapshot_cache_mb:.2f} MB) coins from snapshot {block_hash}")
        .Field(BCLog::LogField::Count, coins_count)
        .Field(BCLog::LogField::SnapshotCacheMB,
               coins_cache.DynamicMemoryUsage() / (1000 * 1000))
        .Field(BCLog::LogField::BlockHash, base_blockhash);

    // No need to acquire cs_main since this chainstate isn't being used yet.
    FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/true);

    assert(coins_cache.GetBestBlock() == base_blockhash);

    // As above, okay to immediately release cs_main here since no other context
    // knows about the snapshot_chainstate.
    CCoinsViewDB *snapshot_coinsdb =
        WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsDB());

    std::optional<CCoinsStats> maybe_stats;

    try {
        maybe_stats = ComputeUTXOStats(
            CoinStatsHashType::HASH_SERIALIZED, snapshot_coinsdb, m_blockman,
            [&interrupt = m_interrupt] {
                SnapshotUTXOHashBreakpoint(interrupt);
            });
    } catch (StopHashingException const &) {
        return false;
    }
    if (!maybe_stats.has_value()) {
        LogInfoEvent(BCLog::ALL, "snapshot_coins_stats_failed",
                     "[snapshot] failed to generate coins stats");
        return false;
    }

    // Assert that the deserialized chainstate contents match the expected
    // assumeutxo value.
    if (AssumeutxoHash{maybe_stats->hashSerialized} !=
        au_data.hash_serialized) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_content_hash_mismatch",
            "[snapshot] bad snapshot content hash: expected {expected_snapshot_hash}, got {snapshot_hash}")
            .Field(BCLog::LogField::ExpectedSnapshotHash,
                   uint256{Span{au_data.hash_serialized.data(),
                                au_data.hash_serialized.size()}})
            .Field(BCLog::LogField::SnapshotHash, maybe_stats->hashSerialized);
        return false;
    }

    // The verified legacy coin set alone is not enough to execute a native
    // successor: native SMT leaves also bind creation MTP, and monetary history
    // is not carried in the legacy snapshot file. Authenticate both against the
    // already trusted anchor header before publishing any native state.
    if (!au_data.native_monetary_state) {
        LogPrintf("[snapshot] missing native monetary anchor state\n");
        return false;
    }
    // The coins database holds every coin that exists after the base block,
    // its coinbase coins among them, as the snapshot file does. The base
    // block's tree does not hold those yet: they enter with its child and
    // are kept beside the tree until then. The snapshot's content hash,
    // checked above, authenticates them; the header's state root
    // authenticates the rest.
    std::vector<lotus::v2::Coin> native_coins, base_pending;
    native_coins.reserve(maybe_stats->coins_count);
    lotus::v2::UtxoSet verified_native;
    std::unique_ptr<CCoinsViewCursor> cursor{snapshot_coinsdb->Cursor()};
    while (cursor->Valid()) {
        COutPoint outpoint;
        Coin coin;
        if (!cursor->GetKey(outpoint) || !cursor->GetValue(coin)) {
            LogPrintf("[snapshot] unable to read native anchor coins\n");
            return false;
        }
        const CBlockIndex *creation =
            snapshot_start_block->GetAncestor(coin.GetHeight());
        if (!creation) {
            LogPrintf("[snapshot] missing creation header for native coin\n");
            return false;
        }
        lotus::v2::Outpoint native_outpoint{};
        std::copy_n(outpoint.GetTxId().begin(), 32, native_outpoint.tx_id.begin());
        native_outpoint.index = outpoint.GetN();
        lotus::v2::Coin native_coin{
            native_outpoint, coin.GetTxOut().ToV2Output(), coin.GetHeight(),
            creation->pprev ? uint64_t(creation->pprev->GetMedianTimePast()) : 0,
            coin.IsCoinBase(), coin.GetFeePerOutput(), coin.GetExpirationHeight()};
        if (V2CoinIsPendingAt(native_coin, uint64_t(base_height))) {
            base_pending.push_back(std::move(native_coin));
            cursor->Next();
            continue;
        }
        if (!verified_native.Insert(native_coin)) {
            LogPrintf("[snapshot] invalid native anchor coin\n");
            return false;
        }
        native_coins.push_back(std::move(native_coin));
        cursor->Next();
    }
    const std::optional<lotus::v2::HeaderHistoryFrontier> base_frontier =
        WITH_LOCK(::cs_main,
                  return BuildAncestorHistoryFrontier(snapshot_start_block));
    const std::optional<lotus::v2::Hash> base_history_root =
        base_frontier ? lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(),
                                                     *base_frontier)
                      : std::nullopt;
    if (!base_history_root) {
        LogPrintf("[snapshot] the snapshot base has no valid header history\n");
        return false;
    }
    // The compiled-in anchor holds the core monetary record. Its history root is
    // derived from the snapshot base's headers and checked by the header below.
    lotus::v2::MonetaryState anchor_monetary = *au_data.native_monetary_state;
    anchor_monetary.history_root = *base_history_root;
    const auto native_root = lotus::v2::StateRoot(
        GetActiveV2ChainId(), base_height, verified_native.Root(),
        anchor_monetary);
    if (native_root != snapshot_start_block->GetBlockHeader().ToV2Header().state_root) {
        LogPrintf("[snapshot] native anchor state does not match header\n");
        return false;
    }
    try {
        if (!ImportV2BlockStateCoinsAndMonetary(
                base_blockhash, native_coins, anchor_monetary, *base_frontier,
                base_pending, snapshot_start_block->nBits, true)) {
            LogPrintf("[snapshot] the snapshot base has no valid header history\n");
            return false;
        }
        // The snapshot's coins database already names this block.
        const std::string &tree_dir =
            snapshot_chainstate.m_coins_views->m_tree_store_dir;
        if (!tree_dir.empty()) {
            FlushBlockStates(tree_dir, base_blockhash, base_height, 0);
        }
    } catch (const V2StateCacheError &failure) {
        GetNotifications().fatalError(failure.what());
        return false;
    }

    snapshot_chainstate.m_chain.SetTip(*snapshot_start_block);

    // The remainder of this function requires modifying data protected by
    // cs_main.
    LOCK(::cs_main);
    snapshot_chainstate.SyncHeaderHistoryTreeToChain();

    // Fake various pieces of CBlockIndex state:
    CBlockIndex *index = nullptr;

    // Don't make any modifications to the genesis block since it shouldn't be
    // necessary, and since the genesis block doesn't have normal flags like
    // BLOCK_VALID_SCRIPTS set.
    constexpr int AFTER_GENESIS_START{1};

    for (int i = AFTER_GENESIS_START; i <= snapshot_chainstate.m_chain.Height();
         ++i) {
        index = snapshot_chainstate.m_chain[i];

        m_blockman.m_dirty_blockindex.insert(index);
        // Changes to the block index will be flushed to disk after this call
        // returns in `ActivateSnapshot()`, when `MaybeRebalanceCaches()` is
        // called, since we've added a snapshot chainstate and therefore will
        // have to downsize the IBD chainstate, which will result in a call to
        // `FlushStateToDisk(ALWAYS)`.
    }

    assert(index);
    assert(index == snapshot_start_block);
    index->m_chain_tx_count = au_data.m_chain_tx_count;
    snapshot_chainstate.setBlockIndexCandidates.insert(snapshot_start_block);

    LogInfoEvent(BCLog::ALL, "snapshot_cache_validated",
                 "[snapshot] validated snapshot ({snapshot_cache_mb:.2f} MB)")
        .Field(BCLog::LogField::SnapshotCacheMB,
               coins_cache.DynamicMemoryUsage() / (1000 * 1000));
    return true;
}

// Currently, this function holds cs_main for its duration, which could be for
// multiple minutes due to the ComputeUTXOStats call. This hold is necessary
// because we need to avoid advancing the background validation chainstate
// farther than the snapshot base block - and this function is also invoked
// from within ConnectTip, i.e. from within ActivateBestChain, so cs_main is
// held anyway.
//
// Eventually (TODO), we could somehow separate this function's runtime from
// maintenance of the active chain, but that will either require
//
//  (i) setting `m_disabled` immediately and ensuring all chainstate accesses go
//      through IsUsable() checks, or
//
//  (ii) giving each chainstate its own lock instead of using cs_main for
//  everything.
SnapshotCompletionResult ChainstateManager::MaybeCompleteSnapshotValidation() {
    AssertLockHeld(cs_main);
    if (m_ibd_chainstate.get() == &this->ActiveChainstate() ||
        !this->IsUsable(m_snapshot_chainstate.get()) ||
        !this->IsUsable(m_ibd_chainstate.get()) ||
        !m_ibd_chainstate->m_chain.Tip()) {
        // Nothing to do - this function only applies to the background
        // validation chainstate.
        return SnapshotCompletionResult::SKIPPED;
    }
    const int snapshot_tip_height = this->ActiveHeight();
    const int snapshot_base_height = *Assert(this->GetSnapshotBaseHeight());
    const CBlockIndex &index_new = *Assert(m_ibd_chainstate->m_chain.Tip());

    if (index_new.nHeight < snapshot_base_height) {
        // Background IBD not complete yet.
        return SnapshotCompletionResult::SKIPPED;
    }

    assert(SnapshotBlockhash());
    BlockHash snapshot_blockhash = *Assert(SnapshotBlockhash());

    auto handle_invalid_snapshot = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        bilingual_str user_error = strprintf(
            _("%s failed to validate the -assumeutxo snapshot state. "
              "This indicates a hardware problem, or a bug in the software, or "
              "a bad software modification that allowed an invalid snapshot to "
              "be loaded. As a result of this, the node will shut down and "
              "stop using any state that was built on the snapshot, resetting "
              "the chain height from %d to %d. On the next restart, the node "
              "will resume syncing from %d without using any snapshot data. "
              "Please report this incident to %s, including how you obtained "
              "the snapshot. The invalid snapshot chainstate will be left on "
              "disk in case it is helpful in diagnosing the issue that caused "
              "this error."),
            PACKAGE_NAME, snapshot_tip_height, snapshot_base_height,
            snapshot_base_height, PACKAGE_BUGREPORT);

        LogInfoEvent(BCLog::ALL, "snapshot_validation_error",
                     "[snapshot] !!! {error}")
            .Field(BCLog::LogField::Error, user_error.original);
        LogInfoEvent(BCLog::ALL, "snapshot_validation_reverting",
                     "[snapshot] deleting snapshot, reverting to validated "
                     "chain, and stopping node");

        m_active_chainstate = m_ibd_chainstate.get();
        InvalidateChainstateRpcSnapshot(*this);
        m_snapshot_chainstate->m_disabled = true;
        assert(!this->IsUsable(m_snapshot_chainstate.get()));
        assert(this->IsUsable(m_ibd_chainstate.get()));

        auto rename_result = m_snapshot_chainstate->InvalidateCoinsDBOnDisk();
        if (!rename_result) {
            user_error = strprintf(Untranslated("%s\n%s"), user_error,
                                   util::ErrorString(rename_result));
        }

        GetNotifications().fatalError(user_error.original, user_error);
    };

    if (index_new.GetBlockHash() != snapshot_blockhash) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_base_block_mismatch",
            "[snapshot] supposed base block {block_index_description} does not match the snapshot base block {expected_block_hash} (height {height}). Snapshot is not valid.")
            .Field(BCLog::LogField::BlockIndexDescription, index_new.ToString())
            .Field(BCLog::LogField::ExpectedBlockHash, snapshot_blockhash)
            .Field(BCLog::LogField::Height, snapshot_base_height)
            .Field(BCLog::LogField::BlockHash, index_new.GetBlockHash());
        handle_invalid_snapshot();
        return SnapshotCompletionResult::BASE_BLOCKHASH_MISMATCH;
    }

    assert(index_new.nHeight == snapshot_base_height);

    int curr_height = m_ibd_chainstate->m_chain.Height();

    assert(snapshot_base_height == curr_height);
    assert(snapshot_base_height == index_new.nHeight);
    assert(this->IsUsable(m_snapshot_chainstate.get()));
    assert(this->GetAll().size() == 2);

    CCoinsViewDB &ibd_coins_db = m_ibd_chainstate->CoinsDB();
    m_ibd_chainstate->ForceFlushStateToDisk();

    const auto &maybe_au_data =
        this->GetParams().AssumeutxoForHeight(curr_height);
    if (!maybe_au_data) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_validation_height_unrecognized",
            "[snapshot] assumeutxo data not found for height ({height}) - refusing to validate snapshot")
            .Field(BCLog::LogField::Height, curr_height);
        handle_invalid_snapshot();
        return SnapshotCompletionResult::MISSING_CHAINPARAMS;
    }

    const AssumeutxoData &au_data = *maybe_au_data;
    std::optional<CCoinsStats> maybe_ibd_stats;
    LogInfoEvent(BCLog::ALL, "snapshot_background_stats_started",
                 "[snapshot] computing UTXO stats for background chainstate to "
                 "validate snapshot - this could take a few minutes");
    try {
        maybe_ibd_stats =
            ComputeUTXOStats(CoinStatsHashType::HASH_SERIALIZED, &ibd_coins_db,
                             m_blockman, [&interrupt = m_interrupt] {
                                 SnapshotUTXOHashBreakpoint(interrupt);
                             });
    } catch (StopHashingException const &) {
        return SnapshotCompletionResult::STATS_FAILED;
    }

    if (!maybe_ibd_stats) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_validation_stats_failed",
            "[snapshot] failed to generate stats for validation coins db");
        // While this isn't a problem with the snapshot per se, this condition
        // prevents us from validating the snapshot, so we should shut down and
        // let the user handle the issue manually.
        handle_invalid_snapshot();
        return SnapshotCompletionResult::STATS_FAILED;
    }
    const auto &ibd_stats = *maybe_ibd_stats;

    // Compare the background validation chainstate's UTXO set hash against the
    // hard-coded assumeutxo hash we expect.
    //
    // TODO: For belt-and-suspenders, we could cache the UTXO set
    // hash for the snapshot when it's loaded in its chainstate's leveldb. We
    // could then reference that here for an additional check.
    if (AssumeutxoHash{ibd_stats.hashSerialized} != au_data.hash_serialized) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_validation_hash_mismatch",
            "[snapshot] hash mismatch: actual={snapshot_hash}, expected={expected_snapshot_hash}")
            .Field(BCLog::LogField::SnapshotHash, ibd_stats.hashSerialized)
            .Field(BCLog::LogField::ExpectedSnapshotHash,
                   uint256{Span{au_data.hash_serialized.data(),
                                au_data.hash_serialized.size()}});
        handle_invalid_snapshot();
        return SnapshotCompletionResult::HASH_MISMATCH;
    }

    LogInfoEvent(
        BCLog::ALL, "snapshot_fully_validated",
        "[snapshot] snapshot beginning at {block_hash} has been fully validated")
        .Field(BCLog::LogField::BlockHash, snapshot_blockhash);

    m_ibd_chainstate->m_disabled = true;
    this->MaybeRebalanceCaches();

    return SnapshotCompletionResult::SUCCESS;
}

Chainstate &ChainstateManager::ActiveChainstate() const {
    LOCK(::cs_main);
    assert(m_active_chainstate);
    return *m_active_chainstate;
}

const CBlockIndex *ChainstateManager::GetAvalancheFinalizedTip() const {
    auto &active_chainstate = ActiveChainstate();
    LOCK(active_chainstate.cs_avalancheFinalizedBlockIndex);
    return active_chainstate.m_avalancheFinalizedBlockIndex;
}

bool ChainstateManager::IsSnapshotActive() const {
    LOCK(::cs_main);
    return m_snapshot_chainstate &&
           m_active_chainstate == m_snapshot_chainstate.get();
}
void ChainstateManager::MaybeRebalanceCaches() {
    AssertLockHeld(::cs_main);
    bool ibd_usable = this->IsUsable(m_ibd_chainstate.get());
    bool snapshot_usable = this->IsUsable(m_snapshot_chainstate.get());
    assert(ibd_usable || snapshot_usable);

    if (ibd_usable && !snapshot_usable) {
        // Allocate everything to the IBD chainstate. This will always happen
        // when we are not using a snapshot.
        m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache,
                                            m_total_coinsdb_cache);
    } else if (snapshot_usable && !ibd_usable) {
        // If background validation has completed and snapshot is our active
        // chain...
        LogInfoEvent(
            BCLog::ALL, "snapshot_cache_allocated",
            "[snapshot] allocating all cache to the snapshot chainstate");
        // Allocate everything to the snapshot chainstate.
        m_snapshot_chainstate->ResizeCoinsCaches(m_total_coinstip_cache,
                                                 m_total_coinsdb_cache);
    } else if (ibd_usable && snapshot_usable) {
        // If both chainstates exist, determine who needs more cache based on
        // IBD status.
        //
        // Note: shrink caches first so that we don't inadvertently overwhelm
        // available memory.
        if (IsInitialBlockDownload()) {
            m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache * 0.05,
                                                m_total_coinsdb_cache * 0.05);
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        } else {
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache * 0.95,
                                                m_total_coinsdb_cache * 0.95);
        }
    }
}

void ChainstateManager::ResetChainstates() {
    InvalidateChainstateRpcSnapshot(*this);
    m_ibd_chainstate.reset();
    m_snapshot_chainstate.reset();
    m_active_chainstate = nullptr;
}

/**
 * Apply default chain params to nullopt members.
 * This helps to avoid coding errors around the accidental use of the compare
 * operators that accept nullopt, thus ignoring the intended default value.
 */
static ChainstateManager::Options &&Flatten(ChainstateManager::Options &&opts) {
    if (!opts.check_block_index.has_value()) {
        opts.check_block_index =
            opts.config.GetChainParams().DefaultConsistencyChecks();
    }

    if (!opts.minimum_chain_work.has_value()) {
        opts.minimum_chain_work = UintToArith256(
            opts.config.GetChainParams().GetConsensus().nMinimumChainWork);
    }
    if (!opts.assumed_valid_block.has_value()) {
        opts.assumed_valid_block =
            opts.config.GetChainParams().GetConsensus().defaultAssumeValid;
    }
    Assert(opts.adjusted_time_callback);
    return std::move(opts);
}

ChainstateManager::ChainstateManager(
    const util::SignalInterrupt &interrupt, Options options,
    node::BlockManager::Options blockman_options)
    : m_script_check_queue{
          /*batch_size=*/128,
          std::clamp(options.worker_threads_num, 0, MAX_SCRIPTCHECK_THREADS)},
      m_interrupt{interrupt}, m_options{Flatten(std::move(options))},
      m_blockman{interrupt, std::move(blockman_options)},
      m_validation_cache{m_options.script_execution_cache_bytes,
                         m_options.signature_cache_bytes},
      m_block_prefetcher{std::make_unique<node::BlockPrefetcher>(
          node::BlockPrefetcher::Options{
              .threads = size_t(std::clamp(m_options.block_prefetch_threads, 0,
                                           node::MAX_BLOCK_PREFETCH_THREADS)),
          })} {}

void ChainstateManager::PrefetchBlockCoins(
    const std::shared_ptr<const CBlock> &block) {
    if (!m_block_prefetcher->Enabled() || !block ||
        block->vtx.size() < m_block_prefetcher->GetOptions().min_txs) {
        return;
    }
    LOCK(::cs_main);
    PrefetchBlockCoinsLocked(block);
}

void ChainstateManager::PrefetchBlockCoinsLocked(
    const std::shared_ptr<const CBlock> &block) {
    AssertLockHeld(::cs_main);
    if (!m_block_prefetcher->Enabled() || !block ||
        block->vtx.size() < m_block_prefetcher->GetOptions().min_txs) {
        return;
    }
    // Reading coins costs disk I/O: only for blocks whose header has real
    // proof of work (which also makes a junk block expensive to send).
    if (!CheckProofOfWork(block->GetHash(), block->nBits, GetConsensus())) {
        return;
    }
    Chainstate *chainstate{m_active_chainstate};
    if (!chainstate || !chainstate->HasCoinsViews()) {
        return;
    }
    m_block_prefetcher->Start(block,
                              chainstate->CoinsDB().GetBackgroundHandle());
}

bool ChainstateManager::DetectSnapshotChainstate(CTxMemPool *mempool) {
    assert(!m_snapshot_chainstate);
    std::optional<fs::path> path =
        node::FindSnapshotChainstateDir(m_options.datadir);
    if (!path) {
        return false;
    }
    std::optional<BlockHash> base_blockhash =
        node::ReadSnapshotBaseBlockhash(*path);
    if (!base_blockhash) {
        return false;
    }
    LogInfoEvent(
        BCLog::ALL, "snapshot_chainstate_detected",
        "[snapshot] detected active snapshot chainstate ({directory}) - loading")
        .Field(BCLog::LogField::Directory, fs::PathToString(*path));

    this->ActivateExistingSnapshot(*base_blockhash);
    return true;
}

Chainstate &
ChainstateManager::ActivateExistingSnapshot(BlockHash base_blockhash) {
    assert(!m_snapshot_chainstate);
    m_snapshot_chainstate = std::make_unique<Chainstate>(nullptr, m_blockman,
                                                         *this, base_blockhash);
    LogInfoEvent(
        BCLog::ALL, "snapshot_active_chainstate_switching",
        "[snapshot] switching active chainstate to {chainstate_description}")
        .Field(BCLog::LogField::ChainstateDescription,
               m_snapshot_chainstate->ToString());

    // Mempool is empty at this point because we're still in IBD.
    Assert(m_active_chainstate->m_mempool->size() == 0);
    Assert(!m_snapshot_chainstate->m_mempool);
    m_snapshot_chainstate->m_mempool = m_active_chainstate->m_mempool;
    m_active_chainstate->m_mempool = nullptr;
    m_active_chainstate = m_snapshot_chainstate.get();
    InvalidateChainstateRpcSnapshot(*this);
    return *m_snapshot_chainstate;
}

static fs::path GetSnapshotCoinsDBPath(Chainstate &cs)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    AssertLockHeld(::cs_main);
    // Should never be called on a non-snapshot chainstate.
    assert(cs.m_from_snapshot_blockhash);
    auto storage_path_maybe = cs.CoinsDB().StoragePath();
    // Should never be called with a non-existent storage path.
    assert(storage_path_maybe);
    return *storage_path_maybe;
}

util::Result<void> Chainstate::InvalidateCoinsDBOnDisk() {
    fs::path snapshot_datadir = GetSnapshotCoinsDBPath(*this);

    // Coins views no longer usable.
    m_coins_views.reset();

    auto invalid_path = snapshot_datadir + "_INVALID";
    std::string dbpath = fs::PathToString(snapshot_datadir);
    std::string target = fs::PathToString(invalid_path);
    LogInfoEvent(
        BCLog::ALL, "snapshot_invalid_directory_renaming",
        "[snapshot] renaming snapshot datadir {source_path} to {destination_path}")
        .Field(BCLog::LogField::SourcePath, dbpath)
        .Field(BCLog::LogField::DestinationPath, target);

    // The invalid snapshot datadir is simply moved and not deleted because we
    // may want to do forensics later during issue investigation. The user is
    // instructed accordingly in MaybeCompleteSnapshotValidation().
    try {
        fs::rename(snapshot_datadir, invalid_path);
    } catch (const fs::filesystem_error &e) {
        auto src_str = fs::PathToString(snapshot_datadir);
        auto dest_str = fs::PathToString(invalid_path);

        LogInfoEvent(
            BCLog::ALL, "snapshot_invalid_directory_rename_failed",
            "{source_function}: error renaming file '{source_path}' -> '{destination_path}': {error}")
            .Field(BCLog::LogField::SourceFunction, __func__)
            .Field(BCLog::LogField::SourcePath, src_str)
            .Field(BCLog::LogField::DestinationPath, dest_str)
            .Field(BCLog::LogField::Error, e.what());
        return util::Error{strprintf(_("Rename of '%s' -> '%s' failed. "
                                       "You should resolve this by manually "
                                       "moving or deleting the invalid "
                                       "snapshot directory %s, otherwise you "
                                       "will encounter the same error again "
                                       "on the next startup."),
                                     src_str, dest_str, src_str)};
    }
    return {};
}

bool ChainstateManager::DeleteSnapshotChainstate() {
    AssertLockHeld(::cs_main);
    Assert(m_snapshot_chainstate);
    Assert(m_ibd_chainstate);

    fs::path snapshot_datadir =
        Assert(node::FindSnapshotChainstateDir(m_options.datadir)).value();
    if (!DeleteCoinsDBFromDisk(snapshot_datadir, /*is_snapshot=*/true)) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_directory_removal_required",
            "Deletion of {directory} failed. Please remove it manually to continue reindexing.")
            .Field(BCLog::LogField::Directory,
                   fs::PathToString(snapshot_datadir));
        return false;
    }
    m_active_chainstate = m_ibd_chainstate.get();
    m_active_chainstate->m_mempool = m_snapshot_chainstate->m_mempool;
    m_snapshot_chainstate.reset();
    node::PublishChainTipSnapshot(*this, m_active_chainstate->m_mempool);
    return true;
}

ChainstateRole Chainstate::GetRole() const {
    if (m_chainman.GetAll().size() <= 1) {
        return ChainstateRole::NORMAL;
    }
    return (this != &m_chainman.ActiveChainstate())
               ? ChainstateRole::BACKGROUND
               : ChainstateRole::ASSUMEDVALID;
}
const CBlockIndex *ChainstateManager::GetSnapshotBaseBlock() const {
    return m_active_chainstate ? m_active_chainstate->SnapshotBase() : nullptr;
}

std::optional<int> ChainstateManager::GetSnapshotBaseHeight() const {
    const CBlockIndex *base = this->GetSnapshotBaseBlock();
    return base ? std::make_optional(base->nHeight) : std::nullopt;
}

void ChainstateManager::RecalculateBestHeader() {
    AssertLockHeld(cs_main);
    const CBlockIndex *prev_best_header = m_best_header;
    m_best_header = ActiveChain().Tip();
    for (auto &entry : m_blockman.m_block_index) {
        if (!(entry.second.nStatus.isInvalid()) &&
            m_best_header->nChainWork < entry.second.nChainWork) {
            m_best_header = &entry.second;
        }
    }
    if (m_best_header != prev_best_header && m_active_chainstate) {
        node::PublishChainTipSnapshot(*this, m_active_chainstate->GetMempool());
    }
}

bool ChainstateManager::CanAdvertiseFastSyncService() const {
    LOCK(cs_main);
    return m_active_chainstate != nullptr;
}

bool ChainstateManager::WarmDeferredFastSyncTree(
    const std::function<bool()> &) {
    // Lotus V2 maintains the UTXO commitment tree inline on every block.
    return true;
}

bool ChainstateManager::ValidatedSnapshotCleanup() {
    AssertLockHeld(::cs_main);
    auto get_storage_path = [](auto &chainstate) EXCLUSIVE_LOCKS_REQUIRED(
                                ::cs_main) -> std::optional<fs::path> {
        if (!(chainstate && chainstate->HasCoinsViews())) {
            return {};
        }
        return chainstate->CoinsDB().StoragePath();
    };
    std::optional<fs::path> ibd_chainstate_path_maybe =
        get_storage_path(m_ibd_chainstate);
    std::optional<fs::path> snapshot_chainstate_path_maybe =
        get_storage_path(m_snapshot_chainstate);

    if (!this->IsSnapshotValidated()) {
        // No need to clean up.
        return false;
    }
    // If either path doesn't exist, that means at least one of the chainstates
    // is in-memory, in which case we can't do on-disk cleanup. You'd better be
    // in a unittest!
    if (!ibd_chainstate_path_maybe || !snapshot_chainstate_path_maybe) {
        LogInfoEvent(BCLog::ALL, "snapshot_cleanup_in_memory",
                     "[snapshot] snapshot chainstate cleanup cannot happen "
                     "with in-memory chainstates. You are testing, right?");
        return false;
    }

    const auto &snapshot_chainstate_path = *snapshot_chainstate_path_maybe;
    const auto &ibd_chainstate_path = *ibd_chainstate_path_maybe;

    // Since we're going to be moving around the underlying leveldb filesystem
    // content for each chainstate, make sure that the chainstates (and their
    // constituent CoinsViews members) have been destructed first.
    //
    // The caller of this method will be responsible for reinitializing
    // chainstates if they want to continue operation.
    this->ResetChainstates();

    // No chainstates should be considered usable.
    assert(this->GetAll().size() == 0);

    LogInfoEvent(
        BCLog::ALL, "snapshot_background_directory_deleting",
        "[snapshot] deleting background chainstate directory (now unnecessary) ({directory})")
        .Field(BCLog::LogField::Directory,
               fs::PathToString(ibd_chainstate_path));

    fs::path tmp_old{ibd_chainstate_path + "_todelete"};

    auto rename_failed_abort = [this](fs::path p_old, fs::path p_new,
                                      const fs::filesystem_error &err) {
        LogInfoEvent(
            BCLog::ALL, "snapshot_background_directory_rename_failed",
            "Error renaming path ({source_path}) -> ({destination_path}): {error}")
            .Field(BCLog::LogField::SourcePath, fs::PathToString(p_old))
            .Field(BCLog::LogField::DestinationPath, fs::PathToString(p_new))
            .Field(BCLog::LogField::Error, err.what());
        GetNotifications().fatalError(strprintf(
            "Rename of '%s' -> '%s' failed. "
            "Cannot clean up the background chainstate leveldb directory.",
            fs::PathToString(p_old), fs::PathToString(p_new)));
    };

    try {
        fs::rename(ibd_chainstate_path, tmp_old);
    } catch (const fs::filesystem_error &e) {
        rename_failed_abort(ibd_chainstate_path, tmp_old, e);
        throw;
    }

    LogInfoEvent(
        BCLog::ALL, "snapshot_directory_promoting",
        "[snapshot] moving snapshot chainstate ({source_path}) to default chainstate directory ({destination_path})")
        .Field(BCLog::LogField::SourcePath,
               fs::PathToString(snapshot_chainstate_path))
        .Field(BCLog::LogField::DestinationPath,
               fs::PathToString(ibd_chainstate_path));

    try {
        fs::rename(snapshot_chainstate_path, ibd_chainstate_path);
    } catch (const fs::filesystem_error &e) {
        rename_failed_abort(snapshot_chainstate_path, ibd_chainstate_path, e);
        throw;
    }

    if (!DeleteCoinsDBFromDisk(tmp_old, /*is_snapshot=*/false)) {
        // No need to FatalError because once the unneeded bg chainstate data is
        // moved, it will not interfere with subsequent initialization.
        LogInfoEvent(
            BCLog::ALL, "snapshot_background_directory_removal_required",
            "Deletion of {directory} failed. Please remove it manually, as the directory is now unnecessary.")
            .Field(BCLog::LogField::Directory, fs::PathToString(tmp_old));
    } else {
        LogInfoEvent(
            BCLog::ALL, "snapshot_background_directory_deleted",
            "[snapshot] deleted background chainstate directory ({directory})")
            .Field(BCLog::LogField::Directory,
                   fs::PathToString(ibd_chainstate_path));
    }
    return true;
}

Chainstate &ChainstateManager::GetChainstateForIndexing() {
    // We can't always return `m_ibd_chainstate` because after background
    // validation has completed,
    // `m_snapshot_chainstate == m_active_chainstate`, but it can be indexed.
    return (this->GetAll().size() > 1) ? *m_ibd_chainstate
                                       : *m_active_chainstate;
}

std::pair<int, int>
ChainstateManager::GetPruneRange(const Chainstate &chainstate,
                                 int last_height_can_prune) {
    if (chainstate.m_chain.Height() <= 0) {
        return {0, 0};
    }
    int prune_start{0};

    if (this->GetAll().size() > 1 &&
        m_snapshot_chainstate.get() == &chainstate) {
        // Leave the blocks in the background IBD chain alone if we're pruning
        // the snapshot chain.
        prune_start = *Assert(GetSnapshotBaseHeight()) + 1;
    }

    int max_prune = std::max<int>(0, chainstate.m_chain.Height() -
                                         static_cast<int>(MIN_BLOCKS_TO_KEEP));

    // last block to prune is the lesser of (caller-specified height,
    // MIN_BLOCKS_TO_KEEP from the tip)
    //
    // While you might be tempted to prune the background chainstate more
    // aggressively (i.e. fewer MIN_BLOCKS_TO_KEEP), this won't work with index
    // building - specifically blockfilterindex requires undo data, and if
    // we don't maintain this trailing window, we hit indexing failures.
    int prune_end = std::min(last_height_can_prune, max_prune);

    return {prune_start, prune_end};
}
