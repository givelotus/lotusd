#include <common/args.h>
#include <lotus_v2/legacy_coin.h>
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
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <hash.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <logging/timer.h>
#include <lotus_v2/fee_hysteresis.h>
#include <lotus_v2/signing.h>
#include <logging/values.h>
#include <minerfund.h>
#include <node/blockstorage.h>
#include <node/metrics.h>
#include <node/snapshot.h>
#include <node/utxo_snapshot.h>
#include <policy/block/minerfund.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/scriptcache.h>
#include <script/sigcache.h>
#include <script/taproot.h>
#include <tinyformat.h>
#include <txdb.h>
#include <txmempool.h>
#include <undo.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/intmath.h>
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
#include <functional>
#include <mutex>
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
bool fRequireStandardConsensus = true;

BlockValidationOptions::BlockValidationOptions(const Config &config)
    : excessiveBlockSize(config.GetMaxBlockSize()), checkPoW(true),
      checkMerkleRoot(true), enableMinerFund(config.EnableMinerFund()) {}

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
           activation_time.value_or(params.secondKingsActivationTime);
}

namespace {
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

namespace {

/**
 * Lotus signature hashes commit to the outputs every input spends, which the
 * midstate cached in a CTransaction does not carry. Return txdata when it
 * already has them, otherwise build complete data in storage from
 * spent_output(i).
 */
template <typename SpentOutput>
const PrecomputedTransactionData &
WithSpentOutputs(const CTransaction &tx,
                 const PrecomputedTransactionData &txdata,
                 SpentOutput &&spent_output,
                 std::optional<PrecomputedTransactionData> &storage) {
    if (txdata.m_spent_outputs.size() == tx.vin.size()) {
        return txdata;
    }
    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(tx.vin.size());
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        spent_outputs.push_back(spent_output(i));
    }
    return storage.emplace(tx, std::move(spent_outputs));
}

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
                       const PrecomputedTransactionData &midstate,
                       SignatureCache &signature_cache, int &nSigChecksOut,
                       TxSigCheckLimiter &txLimitSigChecks,
                       CheckInputsLimiter *pBlockLimitSigChecks,
                       lotus::v2::BatchSigCollector *sig_collector,
                       bool consensus_only = false) {
    assert(!tx.IsCoinBase());
    std::optional<PrecomputedTransactionData> full_txdata;
    const PrecomputedTransactionData &txdata =
        WithSpentOutputs(tx, midstate, spent_output, full_txdata);

    int nSigChecksTotal = 0;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const CTxOut &prev_txout = spent_output(i);

        CScriptCheck check(prev_txout, tx, signature_cache, i, flags,
                           sigCacheStore, txdata, &txLimitSigChecks,
                           pBlockLimitSigChecks, sig_collector);
        if (auto result = check(); result.has_value()) {
            uint32_t mandatoryFlags =
                flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
            // Block flags are consensus requirements. The policy fallback is
            // only meaningful for mempool checks that add standardness flags.
            if (!consensus_only && flags != mandatoryFlags) {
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

std::optional<ParallelTxScriptError> VerifyTxScriptsFromResolvedCoins(
    const CTransaction &tx, const std::vector<Coin> &resolved_inputs,
    const uint32_t flags, bool sigCacheStore,
    const PrecomputedTransactionData &txdata, SignatureCache &signature_cache,
    int &nSigChecksOut, TxSigCheckLimiter &txLimitSigChecks,
    CheckInputsLimiter *pBlockLimitSigChecks,
    lotus::v2::BatchSigCollector *sig_collector,
    bool consensus_only = false) {
    assert(resolved_inputs.size() == tx.vin.size());
    return VerifyTxScriptsAgainst(
        tx,
        [&](size_t i) -> const CTxOut & {
            assert(!resolved_inputs[i].IsSpent());
            return resolved_inputs[i].GetTxOut();
        },
        flags, sigCacheStore, txdata, signature_cache, nSigChecksOut,
        txLimitSigChecks, pBlockLimitSigChecks, sig_collector, consensus_only);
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
                &job.block_limiter, &local_sigs, /*consensus_only=*/true);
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
                    /*consensus_only=*/true);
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
    if (spent_outputs.size() != tx.vin.size()) {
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
    if (precomputed == nullptr || outcome == nullptr || !outcome->ran ||
        outcome->flags != flags ||
        !SpentOutputsMatch(tx, inputs, precomputed->spent_outputs)) {
        return CheckInputScripts(tx, state, inputs, flags, sigCacheStore,
                                 scriptCacheStore, tx.GetPrecomputedData(),
                                 validation_cache, nSigChecksOut);
    }
    ScriptCacheKey hashCacheEntry(
        tx, flags, validation_cache.ScriptExecutionCacheHasher());
    ScriptCacheElement elem(hashCacheEntry, 0);
    const bool found_in_cache = validation_cache.m_script_execution_cache.get(
        elem, /*erase=*/!scriptCacheStore);
    nSigChecksOut = elem.nSigChecks;
    if (found_in_cache) {
        TxSigCheckLimiter txLimitSigChecks;
        if (!txLimitSigChecks.consume_and_check(nSigChecksOut)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "too-many-sigchecks");
        }
        return true;
    }
    if (outcome->error_result.has_value()) {
        return state.Invalid(*outcome->error_result, outcome->error_reason,
                             outcome->error_debug);
    }
    nSigChecksOut = outcome->sigchecks;
    if (scriptCacheStore) {
        validation_cache.m_script_execution_cache.insert(
            ScriptCacheElement{hashCacheEntry, outcome->sigchecks});
    }
    return true;
}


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
        const PrecomputedAdmissionChecks *precomputed = nullptr)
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
public:
    PackageMempoolAcceptResult AcceptRawTxBatch(
        const std::vector<CTransactionRef> &txns, ATMPArgs &args,
        const CFeeRate &max_raw_tx_fee_rate,
        const std::vector<PrecomputedBatchTxData> *precomputed_batch = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
private:
    using PendingMempoolNotification = ValidationSignals::MempoolAddedBatchItem;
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

        // Pre-resolved input coins and lock points captured during Pass 1 of
        // batch validation so Pass 2 can validate scripts/signatures in parallel.
        std::vector<Coin> m_resolved_inputs;
        std::optional<LockPoints> m_lock_points;
        std::vector<uint32_t> m_batch_parent_indices;
        std::vector<CTxMemPool::txiter> m_mempool_parent_iters;
        bool m_has_mempool_parents{false};
        bool m_inputs_pre_resolved{false};

        // Checks done outside the locks, reused where they match.
        const PrecomputedAdmissionChecks *m_precomputed{nullptr};
    };

    struct TxIdIndexSlot {
        TxId txid;
        size_t index{0};
        bool occupied{false};
    };

    struct BatchLookupContext {
        const std::vector<CTransactionRef> &txns;
        const std::vector<TxIdIndexSlot> &txid_table;
        size_t txid_mask{0};
        size_t current_tx_idx{0};
        mutable bool prefetched_cold_utxos{false};
    };

    // Run the policy checks on a given transaction, excluding any script
    // checks. Looks up inputs, calculates feerate, considers replacement,
    // evaluates package limits, etc. As this function can be invoked for "free"
    // by a peer, only tests that are fast should be done here (to avoid CPU
    // DoS).
    bool PreChecks(ATMPArgs &args, Workspace &ws,
                   bool defer_script_checks = false,
                   const BatchLookupContext *batch_ctx = nullptr)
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
        std::vector<PendingMempoolNotification> *deferred_notifications = nullptr,
        std::span<const CTxMemPool::txiter> batch_parent_iters = {},
        CTxMemPool::txiter *out_iter = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Submit all transactions to the mempool and call ConsensusScriptChecks to
    // add to the script cache - should only be called after successful
    // validation of all transactions in the package.
    // Does not call LimitMempoolSize(), so mempool max_size_bytes may be
    // temporarily exceeded.
    bool SubmitPackage(const ATMPArgs &args, std::vector<Workspace> &workspaces,
                       PackageValidationState &package_state,
                       std::map<TxId, MempoolAcceptResult> &results)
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
        if (package_fee <
            m_pool.m_opts.min_relay_feerate.GetFee(package_size)) {
            return state.Invalid(
                TxValidationResult::TX_PACKAGE_RECONSIDERABLE,
                "min relay fee not met",
                strprintf(
                    "%d < %d", package_fee,
                    m_pool.m_opts.min_relay_feerate.GetFee(package_size)));
        }

        return true;
    }

public:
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
                              bool defer_script_checks,
                              const BatchLookupContext *batch_ctx) {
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

    // Rather not work on nonstandard transactions
    std::string reason;
    if (m_pool.m_opts.require_standard &&
        !IsStandardTx(tx, m_pool.m_opts.max_datacarrier_bytes,
                      m_pool.m_opts.permit_bare_multisig,
                      m_pool.m_opts.dust_relay_feerate, reason)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);
    }

    // Taproot is phased out until Second Samuel activation
    if (m_pool.m_opts.require_standard &&
        !IsSecondSamuelEnabled(args.m_config.GetChainParams().GetConsensus(),
                               m_active_chainstate.m_chain.Tip())) {
        if (TxHasPayToTaproot(tx)) {
            return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                                 "bad-taproot-phased-out");
        }
    }

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    CBlockIndex *const tip = Assert(m_active_chainstate.m_chain.Tip());
    TxValidationState ctxState;
    if (!ContextualCheckTransactionForCurrentBlock(
            *tip, args.m_config.GetChainParams().GetConsensus(), tx,
            ctxState)) {
        // We copy the state from a dummy to ensure we don't increase the
        // ban score of peer for transaction that could be valid in the future.
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                             ctxState.GetRejectReason(),
                             ctxState.GetDebugMessage());
    }

    // Is it already in the memory pool?
    if (!args.m_outside && !m_pool.mapTx.empty() &&
        m_pool.mapTx.count(txid) != 0) {
        return state.Invalid(TxValidationResult::TX_DUPLICATE,
                             "txn-already-in-mempool");
    }

    // Check for conflicts with in-memory transactions
    // A body validated outside the mempool may conflict with it.
    if (!args.m_outside && !m_pool.mapNextTx.empty()) {
        for (const CTxIn &txin : tx.vin) {
            if (const auto ptxConflicting = m_pool.GetConflictTx(txin.prevout)) {
                return state.Invalid(
                    TxValidationResult::TX_AVALANCHE_RECONSIDERABLE,
                    "txn-mempool-conflict");
            }
        }
    }

    const CCoinsViewCache &coins_cache = m_active_chainstate.CoinsTip();

    if (defer_script_checks) {
        const bool pool_has_txs = !m_pool.mapTx.empty();

        ws.m_resolved_inputs.resize(tx.vin.size());
        ws.m_batch_parent_indices.clear();
        ws.m_mempool_parent_iters.clear();
        ws.m_has_mempool_parents = false;

        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const COutPoint &prevout = tx.vin[i].prevout;
            const TxId &prev_txid = prevout.GetTxId();
            const uint32_t prev_n = prevout.GetN();
            bool found_input = false;
            bool in_batch_or_mempool_tx = false;

            // 1. O(1) lookup in flat intra-batch parent table (zero map churn)
            if (batch_ctx != nullptr && !batch_ctx->txid_table.empty()) {
                size_t tslot = prev_txid.GetUint64(0) & batch_ctx->txid_mask;
                while (batch_ctx->txid_table[tslot].occupied) {
                    if (batch_ctx->txid_table[tslot].txid == prev_txid) {
                        const size_t parent_idx =
                            batch_ctx->txid_table[tslot].index;
                        if (parent_idx < batch_ctx->current_tx_idx) {
                            in_batch_or_mempool_tx = true;
                            const CTransaction &parent_tx =
                                *batch_ctx->txns[parent_idx];
                            if (prev_n < parent_tx.vout.size() &&
                                !parent_tx.vout[prev_n].IsNull()) {
                                ws.m_resolved_inputs[i] = Coin(
                                    parent_tx.vout[prev_n], MEMPOOL_HEIGHT,
                                    false);
                                ws.m_has_mempool_parents = true;
                                const uint32_t pidx =
                                    static_cast<uint32_t>(parent_idx);
                                if (std::find(
                                        ws.m_batch_parent_indices.begin(),
                                        ws.m_batch_parent_indices.end(),
                                        pidx) ==
                                    ws.m_batch_parent_indices.end()) {
                                    ws.m_batch_parent_indices.push_back(pidx);
                                }
                                found_input = true;
                            }
                        }
                        break;
                    }
                    tslot = (tslot + 1) & batch_ctx->txid_mask;
                }
            }

            // 2. Single-probe lookup in confirmed CoinsTip() RAM cache
            // (checked before mapTx.find so confirmed inputs skip mempool index
            // lookups even when the mempool is non-empty).
            if (!found_input && !in_batch_or_mempool_tx) {
                if (const Coin *cached_coin = coins_cache.PeekCoin(prevout)) {
                    ws.m_resolved_inputs[i] = *cached_coin;
                    found_input = true;
                }
            }

            // 3. Check existing mempool transactions if not in batch or CoinsTip() cache
            if (!found_input && !in_batch_or_mempool_tx && pool_has_txs) {
                auto pit = m_pool.mapTx.find(prev_txid);
                if (pit != m_pool.mapTx.end()) {
                    in_batch_or_mempool_tx = true;
                    const CTransaction &parent_tx = (*pit)->GetTx();
                    if (prev_n < parent_tx.vout.size() &&
                        !parent_tx.vout[prev_n].IsNull()) {
                        ws.m_resolved_inputs[i] = Coin(
                            parent_tx.vout[prev_n], MEMPOOL_HEIGHT, false);
                        ws.m_has_mempool_parents = true;
                        if (std::find(ws.m_mempool_parent_iters.begin(),
                                      ws.m_mempool_parent_iters.end(),
                                      pit) ==
                            ws.m_mempool_parent_iters.end()) {
                            ws.m_mempool_parent_iters.push_back(pit);
                        }
                        found_input = true;
                    }
                }
            }

            // 4. Cold disk UTXO fallback (lazily triggers one-time batch readahead)
            if (!found_input && !in_batch_or_mempool_tx) {
                if (batch_ctx != nullptr && !batch_ctx->prefetched_cold_utxos &&
                    batch_ctx->txns.size() >= 8) {
                    batch_ctx->prefetched_cold_utxos = true;
                    std::vector<COutPoint> cold_outpoints;
                    for (size_t k = batch_ctx->current_tx_idx;
                         k < batch_ctx->txns.size(); ++k) {
                        for (const auto &in : batch_ctx->txns[k]->vin) {
                            const TxId &ptxid = in.prevout.GetTxId();
                            bool in_b = false;
                            if (!batch_ctx->txid_table.empty()) {
                                size_t ts =
                                    ptxid.GetUint64(0) & batch_ctx->txid_mask;
                                while (batch_ctx->txid_table[ts].occupied) {
                                    if (batch_ctx->txid_table[ts].txid ==
                                        ptxid) {
                                        in_b = true;
                                        break;
                                    }
                                    ts = (ts + 1) & batch_ctx->txid_mask;
                                }
                            }
                            if (!in_b &&
                                !coins_cache.HaveCoinInCache(in.prevout) &&
                                (!pool_has_txs ||
                                 m_pool.mapTx.count(ptxid) == 0)) {
                                cold_outpoints.push_back(in.prevout);
                            }
                        }
                    }
                    if (cold_outpoints.size() >= 8) {
                        m_active_chainstate.CoinsDB().PrefetchOutpointsAsync(
                            cold_outpoints);
                    }
                }
                coins_to_uncache.push_back(prevout);
                const Coin &coin = coins_cache.AccessCoin(prevout);
                if (!coin.IsSpent()) {
                    ws.m_resolved_inputs[i] = coin;
                    found_input = true;
                }
            }

            if (!found_input) {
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

        // Evaluate BIP68 sequence locks directly from pre-resolved inputs
        LockPoints lock_points{-1, -1};
        if (tx.nVersion >= 2) {
            std::vector<int> prev_heights(tx.vin.size());
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                const uint32_t h = ws.m_resolved_inputs[i].GetHeight();
                prev_heights[i] = (h == MEMPOOL_HEIGHT)
                                      ? (tip->nHeight + 1)
                                      : static_cast<int>(h);
            }
            CBlockIndex next_tip;
            next_tip.pprev = tip;
            next_tip.nHeight = tip->nHeight + 1;
            const auto [min_height, min_time] = CalculateSequenceLocks(
                tx, STANDARD_LOCKTIME_VERIFY_FLAGS, prev_heights, next_tip);
            lock_points = LockPoints{min_height, min_time};
            if (!EvaluateSequenceLocks(
                    next_tip, {lock_points.height, lock_points.time})) {
                return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND,
                                     "non-BIP68-final");
            }
        }

        // Evaluate CheckTxInputs directly over pre-resolved inputs
        const int nSpendHeight = tip->nHeight + 1;
        Amount nValueIn = Amount::zero();
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const Coin &coin = ws.m_resolved_inputs[i];
            assert(!coin.IsSpent());
            if (coin.IsCoinBase() &&
                nSpendHeight - static_cast<int>(coin.GetHeight()) <
                    COINBASE_MATURITY) {
                return state.Invalid(
                    TxValidationResult::TX_PREMATURE_SPEND,
                    "bad-txns-premature-spend-of-coinbase",
                    strprintf("tried to spend coinbase at depth %d",
                              nSpendHeight -
                                  static_cast<int>(coin.GetHeight())));
            }
            const CTxOut &prev_out = coin.GetTxOut();
            nValueIn += prev_out.nValue;
            if (!MoneyRange(prev_out.nValue) || !MoneyRange(nValueIn)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     "bad-txns-inputvalues-outofrange");
            }
        }

        const Amount value_out = tx.GetValueOut();
        if (nValueIn < value_out) {
            return state.Invalid(
                TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout",
                strprintf("value in (%s) < value out (%s)",
                          FormatMoney(nValueIn), FormatMoney(value_out)));
        }

        const Amount txfee_aux = nValueIn - value_out;
        if (!MoneyRange(txfee_aux)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 "bad-txns-fee-outofrange");
        }
        ws.m_base_fees = txfee_aux;

        // Evaluate AreInputsStandard directly over pre-resolved inputs
        if (m_pool.m_opts.require_standard) {
            std::vector<std::vector<uint8_t>> vSolutions;
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                vSolutions.clear();
                const CTxOut &prev = ws.m_resolved_inputs[i].GetTxOut();
                if (Solver(prev.scriptPubKey, vSolutions) ==
                    TxoutType::NONSTANDARD) {
                    return state.Invalid(
                        TxValidationResult::TX_INPUTS_NOT_STANDARD,
                        "bad-txns-nonstandard-inputs");
                }
            }
        }

        ws.m_modified_fees = ws.m_base_fees;
        if (!m_pool.mapDeltas.empty()) {
            m_pool.ApplyDelta(txid, ws.m_modified_fees);
        }
        ws.m_lock_points = lock_points;
        ws.m_inputs_pre_resolved = true;
        return true;
    }

    if (args.m_outside) {
        m_view.SetBackend(*Assert(m_outside_view));
    } else {
        m_view.SetBackend(m_viewmempool);
    }

    // Do all inputs exist?
    for (const CTxIn &txin : tx.vin) {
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

    // Are the actual inputs available?
    if (!m_view.HaveInputs(tx)) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "bad-txns-inputs-spent");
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
    if (m_pool.m_opts.require_standard &&
        !AreInputsStandard(tx, m_view, ws.m_next_block_script_verify_flags)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD,
                             "bad-txns-nonstandard-inputs");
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

    uint32_t extraFlags = m_pool.m_opts.require_standard
                              ? STANDARD_SCRIPT_VERIFY_FLAGS
                              : MANDATORY_SCRIPT_VERIFY_FLAGS;

    // After Second Samuel, we enable Taproot and SIGHASH_LOTUS
    if (m_pool.m_opts.require_standard &&
        IsSecondSamuelEnabled(args.m_config.GetChainParams().GetConsensus(),
                              m_active_chainstate.m_chain.Tip())) {
        extraFlags &= ~SCRIPT_DISABLE_TAPROOT_SIGHASH_LOTUS;
    }

    // Validate input scripts against standard script flags.
    const uint32_t scriptVerifyFlags =
        ws.m_next_block_script_verify_flags | extraFlags;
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

    ws.m_entry = std::make_unique<CTxMemPoolEntry>(
        ptx, ws.m_base_fees, nAcceptTime,
        heightOverride ? heightOverride : m_active_chainstate.m_chain.Height(),
        ws.m_sig_checks_standard, ws.m_lock_points.value());

    ws.m_vsize = ws.m_entry->GetTxVirtualSize();

    // No individual transactions are allowed below the min relay feerate except
    // from disconnected blocks. This requirement, unlike CheckFeeRate, cannot
    // be bypassed using m_package_feerates because, while a tx could be package
    // CPFP'd when entering the mempool, we do not have a DoS-resistant method
    // of ensuring the tx remains bumped. For example, the fee-bumping child
    // could disappear due to a replacement.
    if (!bypass_limits &&
        ws.m_modified_fees <
            m_pool.m_opts.min_relay_feerate.GetFee(ws.m_ptx->GetTotalSize())) {
        // Even though this is a fee-related failure, this result is
        // TX_MEMPOOL_POLICY, not TX_PACKAGE_RECONSIDERABLE, because it cannot
        // be bypassed using package validation.
        return state.Invalid(
            TxValidationResult::TX_MEMPOOL_POLICY, "min relay fee not met",
            strprintf("%d < %d", ws.m_modified_fees,
                      m_pool.m_opts.min_relay_feerate.GetFee(nSize)));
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
    if (args.m_outside) {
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

bool MemPoolAccept::Finalize(const ATMPArgs &args, Workspace &ws,
    std::vector<PendingMempoolNotification> *deferred_notifications,
    std::span<const CTxMemPool::txiter> batch_parent_iters,
    CTxMemPool::txiter *out_iter) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const TxId &txid = ws.m_ptx->GetId();
    TxValidationState &state = ws.m_state;
    const bool bypass_limits = args.m_bypass_limits;

    // Store transaction in memory
    CTxMemPoolEntry *pentry = ws.m_entry.release();
    auto entry = CTxMemPoolEntryRef::acquire(pentry);
    const auto newit = m_pool.addUnchecked(entry, !ws.m_inputs_pre_resolved,
                                         batch_parent_iters);
    if (out_iter) *out_iter = newit;

    if (m_pool.m_opts.signals) {
        // Every subscriber gets the notification. Only the coins are optional.
        std::shared_ptr<const std::vector<Coin>> coins;
        if (m_pool.m_opts.signals->HasSpentCoinsSubscribers()) {
            auto spentCoins = ws.m_resolved_inputs.empty()
                ? GetSpentCoins(ws.m_ptx, m_view)
                : std::optional<std::vector<Coin>>(
                      std::move(ws.m_resolved_inputs));
            Assume(spentCoins.has_value());
            if (spentCoins.has_value()) {
                coins = std::make_shared<const std::vector<Coin>>(
                    std::move(*spentCoins));
            }
        }
        const auto seq = m_pool.GetAndIncrementSequence();
        if (deferred_notifications) {
            deferred_notifications->push_back({ws.m_ptx, std::move(coins), seq});
        } else {
            m_pool.m_opts.signals->TransactionAddedToMempool(
                ws.m_ptx, std::move(coins), seq, args.m_accept_time);
        }
    }

    // Trim mempool and check if tx was trimmed.
    // If we are validating a package, don't trim here because we could evict a
    // previous transaction in the package. LimitMempoolSize() should be called
    // at the very end to make sure the mempool is still within limits and
    // package submission happens atomically.
    if (!args.m_package_submission && !bypass_limits) {
        m_pool.LimitSize(m_active_chainstate.CoinsTip());
        if (!m_pool.exists(txid)) {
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
    std::map<TxId, MempoolAcceptResult> &results) {
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    // Sanity check: none of the transactions should be in the mempool.
    assert(std::all_of(
        workspaces.cbegin(), workspaces.cend(),
        [this](const auto &ws) { return !m_pool.exists(ws.m_ptx->GetId()); }));

    bool all_submitted = true;
    // ConsensusScriptChecks adds to the script cache and is therefore
    // consensus-critical; CheckInputsFromMempoolAndCache asserts that
    // transactions only spend coins available from the mempool or UTXO set.
    // Submit each transaction to the mempool immediately after calling
    // ConsensusScriptChecks to make the outputs available for subsequent
    // transactions.
    for (Workspace &ws : workspaces) {
        if (!ConsensusScriptChecks(args, ws)) {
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
        if (!Finalize(args, ws)) {
            results.emplace(ws.m_ptx->GetId(),
                            MempoolAcceptResult::Failure(ws.m_state));
            // Since LimitMempoolSize() won't be called, this should never fail.
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Adding to mempool failed: %s",
                                            ws.m_ptx->GetId().ToString()));
        }
    }

    // It may or may not be the case that all the transactions made it into the
    // mempool. Regardless, make sure we haven't exceeded max mempool size.
    m_pool.LimitSize(m_active_chainstate.CoinsTip());

    std::vector<TxId> all_package_txids;
    all_package_txids.reserve(workspaces.size());
    std::transform(workspaces.cbegin(), workspaces.cend(),
                   std::back_inserter(all_package_txids),
                   [](const auto &ws) { return ws.m_ptx->GetId(); });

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
                if (std::all_of(tx.vin.begin(), tx.vin.end(),
                                [&](const CTxIn &in) EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
                                    return resolves(in.prevout);
                                })) {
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
    const PrecomputedAdmissionChecks *precomputed) {
    AssertLockHeld(cs_main);
    // mempool "read lock" (held through
    // m_pool.m_opts.signals->TransactionAddedToMempool())
    LOCK(m_pool.cs);

    const CBlockIndex *tip = m_active_chainstate.m_chain.Tip();

    Workspace ws(ptx,
                 GetNextBlockScriptFlags(tip, m_active_chainstate.m_chainman));
    if (precomputed != nullptr && precomputed->txid == ptx->GetId()) {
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

    if (args.m_limits.max_fee > Amount::zero() && ws.m_base_fees > args.m_limits.max_fee) {
        ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "max-fee-exceeded");
        return MempoolAcceptResult::Failure(ws.m_state);
    }
    if (args.m_limits.rpc_fee_hysteresis) {
        const auto now = TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
        const auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
        const uint64_t rate = controller.GetRpcAdmissionRatePerKCu(now);
        const uint64_t required = lotus::v2::FeeHysteresisController::ComputeFeeForCu(ws.m_vsize, rate);
        if (rate > controller.GetConsensusFloorPerKCu() &&
            uint64_t(std::max<int64_t>(0, ws.m_base_fees / SATOSHI)) < required) {
            // Only rejection diagnostics need the wider coherent policy view.
            const auto info = controller.GetFeeRateInfo(now);
            const uint64_t recommended = std::max(required,
                lotus::v2::FeeHysteresisController::ComputeFeeForCu(
                    ws.m_vsize, info.recommended_sdk_feerate_per_kcu));
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                "rpc-fee-hysteresis-insufficient",
                strprintf("required_fee_sats=%u, required_rate_per_kcu=%u, "
                          "recommended_sdk_feerate_per_kcu=%u, recommended_sdk_fee_sats=%u",
                          required, rate, info.recommended_sdk_feerate_per_kcu,
                          recommended));
            return MempoolAcceptResult::Failure(ws.m_state);
        }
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

    if (!Finalize(args, ws)) {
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
    for (Workspace &ws : workspaces) {
        if (!PreChecks(args, ws)) {
            package_state.Invalid(PackageValidationResult::PCKG_TX,
                                  "transaction failed");
            // Exit early to avoid doing pointless work. Update the failed tx
            // result; the rest are unfinished.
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
    const std::vector<PrecomputedBatchTxData> *precomputed_batch) {
    AssertLockHeld(cs_main);

    PackageValidationState package_state;
    const size_t batch_count = txns.size();
    if (batch_count > MAX_RAWTX_BATCH_COUNT) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY,
                              "package-too-many-transactions");
        return PackageMempoolAcceptResult(package_state, {});
    }

    std::vector<TxIdIndexSlot> txid_table;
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
    std::vector<PendingMempoolNotification> deferred_notifications;
    if (!args.m_test_accept && m_pool.m_opts.signals) {
        deferred_notifications.reserve(workspaces.size());
    }

    {
        LOCK(m_pool.cs);
        CTxMemPool::ScopedSnapshotDefer snap_defer(m_pool);

        // Pass 1: Sequential UTXO dependency resolution & fast policy/input checks.
        BatchLookupContext batch_ctx{txns, txid_table, txid_mask, 0, false};
        for (size_t idx = 0; idx < workspaces.size(); ++idx) {
            batch_ctx.current_tx_idx = idx;
            Workspace &ws = workspaces[idx];
            if (!PreChecks(args, ws, /*defer_script_checks=*/true,
                           &batch_ctx)) {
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
                ws.m_next_block_script_verify_flags |
                STANDARD_SCRIPT_VERIFY_FLAGS;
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
                    ? std::min<size_t>(n_uncached,
                                       static_cast<size_t>(hw_threads))
                    : 1;
            std::vector<std::optional<ParallelTxScriptError>> ws_errors(
                n_uncached);
            std::vector<lotus::v2::BatchSigCollector> worker_collectors(
                num_workers);
            std::atomic<size_t> next_k{0};
            std::atomic<size_t> min_failed_k{n_uncached};

            auto worker_fn = [&](size_t tid) {
                lotus::v2::BatchSigCollector &local_sigs =
                    worker_collectors[tid];
                while (true) {
                    const size_t k =
                        next_k.fetch_add(1, std::memory_order_relaxed);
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
                        tx, ws.m_resolved_inputs, scriptVerifyFlags,
                        /*sigCacheStore=*/true, ws.m_ptx->GetPrecomputedData(),
                        val_cache.m_signature_cache, ws.m_sig_checks_standard,
                        txLimiter, nullptr, &local_sigs);
                    if (err.has_value()) {
                        ws_errors[k] = std::move(err);
                        size_t prev =
                            min_failed_k.load(std::memory_order_relaxed);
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
                            tx, ws.m_resolved_inputs, scriptVerifyFlags,
                            /*sigCacheStore=*/false, ws.m_ptx->GetPrecomputedData(),
                            val_cache.m_signature_cache, dummy_sigchecks,
                            txLimiter, nullptr, nullptr);
                        if (err.has_value()) {
                            ws.m_state.Invalid(err->result, err->reject_reason,
                                               err->debug_message);
                            package_state.Invalid(
                                PackageValidationResult::PCKG_TX,
                                "transaction failed");
                            results.emplace(
                                ws.m_ptx->GetId(),
                                MempoolAcceptResult::Failure(ws.m_state));
                            return PackageMempoolAcceptResult(
                                package_state, std::move(results));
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
                return PackageMempoolAcceptResult(package_state,
                                                  std::move(results));
            }

            const Amount max_raw_tx_fee =
                max_raw_tx_fee_rate.GetFee(ws.m_vsize);
            if (max_raw_tx_fee != Amount::zero() &&
                ws.m_base_fees > max_raw_tx_fee) {
                package_state.Invalid(PackageValidationResult::PCKG_TX,
                                      "max-fee-exceeded");
                ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                                   "max-fee-exceeded");
                results.emplace(ws.m_ptx->GetId(),
                                MempoolAcceptResult::Failure(ws.m_state));
                return PackageMempoolAcceptResult(package_state,
                                                  std::move(results));
            }

            // A successful standard-flags batch is not itself proof of
            // identical consensus sigcheck accounting. Verify the actual
            // next-block flags before committing or caching those results.
            int consensus_sigchecks = 0;
            CCoinsViewCache resolved_view(&m_dummy);
            for (size_t input_idx = 0; input_idx < ws.m_ptx->vin.size(); ++input_idx) {
                resolved_view.AddCoin(ws.m_ptx->vin[input_idx].prevout,
                    Coin(ws.m_resolved_inputs[input_idx]), false);
            }
            if (!CheckInputScripts(*ws.m_ptx, ws.m_state, resolved_view,
                    ws.m_next_block_script_verify_flags, true, true,
                    ws.m_ptx->GetPrecomputedData(), GetValidationCache(), consensus_sigchecks) ||
                consensus_sigchecks != ws.m_sig_checks_standard) {
                if (ws.m_state.IsValid()) {
                    ws.m_state.Invalid(TxValidationResult::TX_CONSENSUS, "inconsistent-sigchecks");
                }
                package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
                results.emplace(ws.m_ptx->GetId(), MempoolAcceptResult::Failure(ws.m_state));
                return PackageMempoolAcceptResult(package_state, std::move(results));
            }
        }

        std::vector<const CTxMemPoolEntry *> staged_entries;
        for (const auto &ws : workspaces) staged_entries.push_back(ws.m_entry.get());
        if (!m_pool.CanFitRawTxBatch(staged_entries)) {
            package_state.Invalid(PackageValidationResult::PCKG_POLICY, "mempool full");
            return PackageMempoolAcceptResult(package_state, {});
        }

        if (args.m_test_accept) {
            for (Workspace &ws : workspaces) {
                const TxId &ws_txid = ws.m_ptx->GetId();
                const CFeeRate effective_feerate(
                    ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize));
                results.emplace(ws_txid,
                                MempoolAcceptResult::Success(
                                    ws.m_vsize, ws.m_base_fees,
                                    effective_feerate,
                                    std::vector<TxId>{ws_txid}));
            }
            return PackageMempoolAcceptResult(package_state,
                                              std::move(results));
        }

        // No size trimming or script execution can partially accept a batch:
        // both were completed under the same chain/pool locks above.
        std::vector<CTxMemPool::txiter> batch_iters(workspaces.size());
        std::vector<CTxMemPool::txiter> parent_iters;
        for (size_t idx = 0; idx < workspaces.size(); ++idx) {
            Workspace &ws = workspaces[idx];
            parent_iters.assign(ws.m_mempool_parent_iters.begin(),
                                ws.m_mempool_parent_iters.end());
            for (uint32_t parent_idx : ws.m_batch_parent_indices) {
                assert(parent_idx < idx);
                parent_iters.push_back(batch_iters[parent_idx]);
            }
            const bool inserted = Finalize(args, ws, &deferred_notifications,
                                           parent_iters, &batch_iters[idx]);
            assert(inserted);
            const TxId &id = ws.m_ptx->GetId();
            results.emplace(id, MempoolAcceptResult::Success(ws.m_vsize, ws.m_base_fees,
                CFeeRate(ws.m_modified_fees, static_cast<uint32_t>(ws.m_vsize)), {id}));
        }
        assert(m_pool.DynamicMemoryUsage() <=
               static_cast<size_t>(m_pool.m_opts.max_size_bytes));
    } // release m_pool.cs before dispatching ValidationInterface notifications

    if (m_pool.m_opts.signals && !deferred_notifications.empty()) {
        m_pool.m_opts.signals->TransactionsAddedToMempoolBatch(
            std::move(deferred_notifications), args.m_accept_time);
    }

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
                                          const auto &input) {
        return unconfirmed_parent_txids.count(input.prevout.GetTxId()) > 0 ||
               m_view.HaveCoin(input.prevout);
    };
    if (!std::all_of(child->vin.begin(), child->vin.end(),
                     package_or_confirmed)) {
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
} // namespace
uint64_t GetMempoolAdmissionAttempts() noexcept {
    return g_mempool_admission_attempts.load(std::memory_order_relaxed);
}

MempoolAcceptResult
AcceptToMemoryPool(Chainstate &active_chainstate, const CTransactionRef &tx,
                   int64_t accept_time, bool bypass_limits, bool test_accept,
                   unsigned int heightOverride,
                   const MempoolAdmissionLimits &limits,
                   const PrecomputedAdmissionChecks *precomputed) {
    AssertLockHeld(::cs_main);
    g_mempool_admission_attempts.fetch_add(1, std::memory_order_relaxed);
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool &pool{*active_chainstate.GetMempool()};

    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(
        active_chainstate.m_chainman.GetConfig(), accept_time, bypass_limits,
        coins_to_uncache, test_accept, heightOverride);
    args.m_limits = limits;
    MempoolAcceptResult result =
        MemPoolAccept(pool, active_chainstate)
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

PackageMempoolAcceptResult ProcessNewPackage(Chainstate &active_chainstate,
                                             CTxMemPool &pool,
                                             const Package &package,
                                             bool test_accept) {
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
    out.txid = tx.GetId();
    out.regular_tx_checked = true;
    out.regular_tx_valid = CheckRegularTransaction(tx, out.regular_tx_state);
    if (!out.regular_tx_valid || tx.IsCoinBase() ||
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
        // Populate the transaction-owned cache before cs_main. Every later
        // batch/block script check binds this same storage by reference.
        (void)tx.GetPrecomputedData();
    }
}


PackageMempoolAcceptResult
ProcessRawTxBatch(
    Chainstate &active_chainstate, CTxMemPool &pool,
    const Package &package, bool test_accept,
    const CFeeRate &max_raw_tx_fee_rate,
    const std::vector<PrecomputedBatchTxData> *precomputed_batch) {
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
                              precomputed_batch);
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
    std::vector<TxIdIndexSlot> table(table_size);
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
    BatchLookupContext context{txs, table, table_size - 1};
    std::unordered_set<COutPoint, SaltedOutpointHasher> claimed;
    for (size_t i = 0; i < n; ++i) {
        const auto &tx = txs[i];
        if (std::any_of(tx->vin.begin(), tx->vin.end(), [&](const auto &input) {
                return !claimed.insert(input.prevout).second;
            })) {
            continue;
        }
        context.current_tx_idx = i;
        auto args =
            ATMPArgs::SingleAccept(m_active_chainstate.m_chainman.GetConfig(),
                                   GetTime(), false, fetched[i], false, 0);
        Workspace ws(tx, script_flags);
        if (!PreChecks(args, ws, /*defer_script_checks=*/true, &context)) {
            continue;
        }
        // Serialized-size relay minimum is independent of script
        // sigchecks. The exact virtual-size minimum, fee limits and
        // package policy are evaluated again at commit time.
        if (ws.m_modified_fees <
                m_pool.m_opts.min_relay_feerate.GetFee(tx->GetTotalSize()) ||
            (limits.max_fee > Amount::zero() &&
             ws.m_base_fees > limits.max_fee)) {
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

PrecomputedAdmissionChecks
PrecomputeMempoolAdmission(ChainstateManager &chainman,
                           const CTransactionRef &tx,
                           const MempoolAdmissionLimits &limits) {
    AssertLockNotHeld(cs_main);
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

    // Phase A: resolve spent outputs under the locks.
    {
        const auto start = SteadyClock::now();
        LOCK(cs_main);
        const auto acquired = SteadyClock::now();
        local.lock_wait += acquired - start;
        Chainstate &chainstate = chainman.ActiveChainstate();
        CTxMemPool *pool = chainstate.GetMempool();
        if (pool != nullptr) {
            script_flags = GetMempoolScriptFlags(chainstate);
            verify = MemPoolAccept(*pool, chainstate)
                         .PrepareStaged(txs, checks, fetched, script_flags,
                                        options.limits);
        }
        local.resolve_locked = SteadyClock::now() - acquired;
    }

    // Phase B: context-free and script checks, no locks held.
    std::vector<size_t> work;
    work.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (verify[i]) {
            work.push_back(i);
        }
    }
    local.precomputed = work.size();
    if (!work.empty()) {
        const auto start = SteadyClock::now();
        ValidationCache &validation_cache = chainman.m_validation_cache;
        std::atomic<size_t> next{0};
        const size_t threads =
            std::clamp<size_t>(options.script_threads, 1, work.size());
        util::GetParallelRangeExecutor().Run(threads, 1, [&](size_t, size_t) {
            for (size_t k = next.fetch_add(1, std::memory_order_relaxed);
                 k < work.size();
                 k = next.fetch_add(1, std::memory_order_relaxed)) {
                const size_t i = work[k];
                ComputeAdmissionChecks(*txs[i], script_flags, validation_cache,
                                       checks[i]);
            }
        });
        local.verify_unlocked = SteadyClock::now() - start;
    }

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
        for (size_t i = 0; i < n; ++i) {
            if (options.skip_at_commit && options.skip_at_commit(txs[i])) {
                continue;
            }
            results[i].emplace(chainman.ProcessTransaction(
                txs[i], /*test_accept=*/false, options.limits,
                verify[i] ? &checks[i] : nullptr));
        }
        for (size_t i = 0; i < n; ++i) {
            if (!results[i] || results[i]->m_result_type !=
                                   MempoolAcceptResult::ResultType::VALID) {
                for (const COutPoint &outpoint : fetched[i]) {
                    chainstate.CoinsTip().Uncache(outpoint);
                }
            }
        }
        if (pool != nullptr) {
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

Amount GetBlockSubsidy(uint32_t nBits,
                       const Consensus::Params &consensusParams) {
    static constexpr int64_t SUBSIDY_INT = SUBSIDY / SATOSHI;
    // Always cap on regtest, and sometimes we need to cap on testnet.
    if (!consensusParams.enableDifficultyBasedSubsidy || nBits > 0x1c100000) {
        return SUBSIDY;
    }
    // We define:
    // R: Reward
    // D: Difficulty
    // T: Target
    // Tm: Max Target
    // a: Base subsidy

    // In Lotus, the reward R = a*log(D)
    // R = a*log(Tm / T) = a*log(Tm) - a*log(T)

    // We get the target by decomposing nBits:
    // T = mantissa * 2^(exp - 3)

    // The log of that cancels out the 2^x
    // log(T) = log(mantissa) + exp - 3

    // We can approximate log(x) using Log2FixedPoint.
    // log(x) = Log2FixedPoint(2^b * x) / 2^b, where b is the precision.
    // We use 27 bits for the precision, as this results in the higest accuracy.
    static constexpr int64_t PRECISION_BITS = 27;

    static constexpr int64_t LOG_MAX_TARGET = 220;
    const int64_t exp = nBits >> 24;
    const uint32_t mantissa = (nBits & 0x007fffff);
    // First check in ContextualCheckBlockHeader ensures this (since nBits have
    // to match exactly, enforcing canonical encoding)
    assert(mantissa >= 0x8000);

    // Compute a*log(nMantissa)
    // We re-interpret mantissa as fixed point number with 27 bits in the
    // fractional part, this is like dividing mantissa by 2^27.
    // We correct for this later.
    const int64_t logMantissaFixedPoint =
        Log2FixedPoint(mantissa, PRECISION_BITS);

    // Multiply by SUBSIDY before going back from fixed point to keep the
    // precision. Otherwise, we only increase in SUBSIDY steps.
    const int64_t aLogMantissaUncorrected =
        (SUBSIDY_INT * logMantissaFixedPoint) >> PRECISION_BITS;

    // We need to add a * PRECISION_BITS here because we implicitly divided
    // mantissa by 2^27 before and correct for that here.
    const int64_t aLogMantissa =
        aLogMantissaUncorrected + SUBSIDY_INT * PRECISION_BITS;

    // Compute a*log(2^(8 * (exp - 3))), which can be simplified to
    // a*(8 * (exp - 3)).
    const int64_t aLogExponent = SUBSIDY_INT * 8 * (exp - 3);
    const int64_t aLogTarget = aLogMantissa + aLogExponent;
    // R = a*log(D) = a*log(Tm / T) = a*log(Tm) - a*log(T)
    int64_t blockSubsidy = SUBSIDY_INT * LOG_MAX_TARGET - aLogTarget;

    // We want difficulty 1 to result in SUBSIDY, but log(1) = 0, so we add
    // SUBSIDY here.
    blockSubsidy += SUBSIDY_INT;

    // Sanity check
    assert(blockSubsidy >= SUBSIDY_INT && blockSubsidy <= 221 * SUBSIDY_INT);

    return blockSubsidy * SATOSHI;
}

CoinsViews::CoinsViews(DBParams db_params, CoinsViewOptions options)
    : m_dbview{std::move(db_params), std::move(options)},
      m_catcherview(&m_dbview) {}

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

void Chainstate::InitCoinsDB(size_t cache_size_bytes, bool in_memory,
                             bool should_wipe, std::string leveldb_name) {
    if (m_from_snapshot_blockhash) {
        leveldb_name += node::SNAPSHOT_CHAINSTATE_SUFFIX;
    }

    m_coins_views = std::make_unique<CoinsViews>(
        DBParams{.path = m_chainman.m_options.datadir / leveldb_name,
                 .cache_bytes = cache_size_bytes,
                 .memory_only = in_memory,
                 .wipe_data = should_wipe,
                 .obfuscate = true,
                 .options = m_chainman.m_options.coins_db},
        m_chainman.m_options.coins_view);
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
    if (chain.Tip()->Time() < Now<NodeSeconds>() - m_options.max_tip_age) {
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
        LOCK(cs_avalancheFinalizedBlockIndex);
        m_avalancheFinalizedBlockIndex = pindexNew->pprev;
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
        auto coin{coins_view.GetCoin(input.prevout)};
        if (!coin.has_value()) {
            return std::nullopt;
        }
        spent_coins.push_back(std::move(*coin));
    }
    return spent_coins;
}

std::optional<std::pair<ScriptError, std::string>> CScriptCheck::operator()() {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    ScriptError error{ScriptError::UNKNOWN};
    auto debug_str = strprintf("input %i of %s, spending %s:%i", nIn,
                               ptxTo->GetId().ToString(),
                               ptxTo->vin[nIn].prevout.GetTxId().ToString(),
                               ptxTo->vin[nIn].prevout.GetN());
    if (!VerifyScript(scriptSig, m_tx_out.scriptPubKey, nFlags,
                      CachingTransactionSignatureChecker(
                          ptxTo, nIn, m_tx_out.nValue, cacheStore,
                          // Deferred batch verification relies on NULLFAIL,
                          // which Lotus enforces at every height.
                          *m_signature_cache, txdata, m_sig_collector),
                      metrics, &error)) {
        return std::make_pair(error, std::move(debug_str));
    }
    if ((pTxLimitSigChecks &&
         !pTxLimitSigChecks->consume_and_check(metrics.nSigChecks)) ||
        (pBlockLimitSigChecks &&
         !pBlockLimitSigChecks->consume_and_check(metrics.nSigChecks))) {
        // we can't assign a meaningful script error (since the script
        // succeeded), but remove the ScriptError::OK which could be
        // misinterpreted.
        return std::make_pair(ScriptError::SIGCHECKS_LIMIT_EXCEEDED,
                              std::move(debug_str));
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
                       const PrecomputedTransactionData &midstate,
                       ValidationCache &validation_cache, int &nSigChecksOut,
                       TxSigCheckLimiter &txLimitSigChecks,
                       CheckInputsLimiter *pBlockLimitSigChecks,
                       std::vector<CScriptCheck> *pvChecks) {
    AssertLockHeld(cs_main);
    assert(!tx.IsCoinBase());
    // Deferred checks keep a pointer to the data, so their caller must supply
    // the spent outputs itself.
    assert(!pvChecks || midstate.m_spent_outputs.size() == tx.vin.size());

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

    std::optional<PrecomputedTransactionData> full_txdata;
    const PrecomputedTransactionData &txdata = WithSpentOutputs(
        tx, midstate,
        [&](size_t i) -> const CTxOut & {
            return inputs.AccessCoin(tx.vin[i].prevout).GetTxOut();
        },
        full_txdata);

    int nSigChecksTotal = 0;

    for (size_t i = 0; i < tx.vin.size(); i++) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin &coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // We very carefully only pass in things to CScriptCheck which are
        // clearly committed to by tx's hash. This provides a sanity
        // check that our caching is not introducing consensus failures through
        // additional data in, eg, the coins being spent being checked as a part
        // of CScriptCheck.

        // Verify signature
        CScriptCheck check(
            coin.GetTxOut(), tx, validation_cache.m_signature_cache, i, flags,
            sigCacheStore, txdata, &txLimitSigChecks, pBlockLimitSigChecks);

        // If pvChecks is not null, defer the check execution to the caller.
        if (pvChecks) {
            pvChecks->push_back(std::move(check));
            continue;
        }

        if (auto result = check(); result.has_value()) {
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
                CScriptCheck check2(coin.GetTxOut(), tx,
                                    validation_cache.m_signature_cache, i,
                                    mandatoryFlags, sigCacheStore, txdata);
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

    nSigChecksOut = nSigChecksTotal;

    if (scriptCacheStore && !pvChecks) {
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

    uint32_t flags = SCRIPT_VERIFY_NONE;

    // Always enforce CLEANSTACK
    flags |= SCRIPT_VERIFY_CLEANSTACK;

    // Always enforce SIGHASH_FORKID
    flags |= SCRIPT_ENABLE_SIGHASH_FORKID;

    // We make sure this node will have replay protection during the next hard
    // fork.
    if (IsReplayProtectionEnabled(
            consensusparams, pindex,
            chainman.m_options.replay_protection_activation_time)) {
        flags |= SCRIPT_ENABLE_REPLAY_PROTECTION;
    }

    if (IsNumbersEnabled(consensusparams, pindex) &&
        !IsSecondSamuelEnabled(consensusparams, pindex)) {
        flags |= SCRIPT_DISABLE_TAPROOT_SIGHASH_LOTUS;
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
                              bool fJustCheck, bool force_script_checks) {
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
        if (!fJustCheck) {
            view.SetBestBlock(pindex->GetBlockHash());
            UpdateConnectedBlockSmtState(block, pindex);
        }

        return true;
    }

    bool fScriptChecks = true;
    if (!force_script_checks && !m_chainman.AssumedValidBlock().IsNull()) {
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

    // Enforce BIP68 (sequence locks).
    int nLockTimeFlags = 0;

    // Additional flags if standardness is enforced on consensus.
    int extraFlags = 0;
    if (fRequireStandardConsensus) {
        extraFlags = STANDARD_SCRIPT_VERIFY_FLAGS;

        // Before Numbers or after Second Samuel, we enable Taproot and SIGHASH_LOTUS
        if (!IsNumbersEnabled(consensusParams, pindex->pprev) ||
            IsSecondSamuelEnabled(consensusParams, pindex->pprev)) {
            extraFlags &= ~SCRIPT_DISABLE_TAPROOT_SIGHASH_LOTUS;
        }
    }

    const uint32_t flags =
        GetNextBlockScriptFlags(pindex->pprev, m_chainman) |
        static_cast<uint32_t>(extraFlags);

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
    int nInputs = 0;

    // Limit the total executed signature operations in the block, a consensus
    // rule. Tracking during the CPU-consuming part (validation of uncached
    // inputs) is per-input atomic and validation in each thread stops very
    // quickly after the limit is exceeded, so an adversary cannot cause us to
    // exceed the limit by much at all.
    const int64_t max_block_sigchecks =
        GetMaxBlockSigChecksCount(options.getExcessiveBlockSize());
    CheckInputsLimiter nSigChecksBlockLimiter(max_block_sigchecks);
    int64_t cached_block_sigchecks_used = 0;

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
                    view.AddCoin(tx.vin[j].prevout, Coin(txundo.vprevout[j]),
                                 /*possible_overwrite=*/false);
                }
            }
            if (spent_partial_in_count > 0) {
                const CTransaction &tx = *block.vtx[spent_tx_count + 1];
                const CTxUndo &txundo = blockundo.vtxundo[spent_tx_count];
                for (size_t j = 0; j < spent_partial_in_count; ++j) {
                    view.AddCoin(tx.vin[j].prevout, Coin(txundo.vprevout[j]),
                                 /*possible_overwrite=*/false);
                }
            }
            // 2. Remove all outputs added so far.
            for (size_t i = 0; i < added_tx_count; ++i) {
                const CTransaction &tx = *block.vtx[i];
                const TxId &txid = tx.GetId();
                for (size_t o = 0; o < tx.vout.size(); ++o) {
                    if (tx.vout[o].scriptPubKey.IsUnspendable()) {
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
                    if (tx.vout[o].scriptPubKey.IsUnspendable()) {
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

    // Add all outputs
    try {
        for (; added_tx_count < block.vtx.size(); ++added_tx_count) {
            const CTransaction &tx = *block.vtx[added_tx_count];
            const bool fCoinbase = tx.IsCoinBase();
            const TxId &txid = tx.GetId();
            added_partial_out_count = 0;
            for (; added_partial_out_count < tx.vout.size();
                 ++added_partial_out_count) {
                view.AddCoin(COutPoint(txid, added_partial_out_count),
                             Coin(tx.vout[added_partial_out_count],
                                  pindex->nHeight, fCoinbase),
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
                if (!view.HaveCoinInCache(in.prevout)) {
                    block_spent_outpoints.push_back(in.prevout);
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
    if (!fJustCheck && fScriptChecks && m_mempool && block.vtx.size() > 1 &&
        pindex->pprev != nullptr && pindex->pprev->pprev != nullptr &&
        GetNextBlockScriptFlags(pindex->pprev, m_chainman) ==
            GetNextBlockScriptFlags(pindex->pprev->pprev, m_chainman)) {
        TRY_LOCK(m_mempool->cs, lock_mempool);
        if (lock_mempool) {
            const auto &spec =
                m_mempool->GetMerklixOverlay().GetSpeculativeOverlay();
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
                    prevalidated_overlay_sigchecks = std::move(sigchecks);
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
    const bool skip_empty_script_cache =
        !fCacheResults &&
        !m_chainman.m_validation_cache.HasScriptCacheEntries();
    for (const auto &ptx : block.vtx) {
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
            prevheights[j] =
                (tx.vin[j].nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG)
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
            nFees += txfee;
        }

        // Enforce standardness on all txs.
        if (fRequireStandardConsensus) {
            std::string reason;
            if (!IsStandardTx(tx, MAX_OP_RETURN_RELAY, DEFAULT_PERMIT_BAREMULTISIG,
                               CFeeRate(Amount::zero()), reason)) {
                LogPrintf("ERROR: %s: contains a non-standard transaction "
                          "(and fRequireStandardConsensus is true)\n",
                          __func__);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, reason);
                break;
            }
            // Taproot is phased out between Numbers and Second Samuel
            if (IsNumbersEnabled(consensusParams, pindex->pprev) &&
                !IsSecondSamuelEnabled(consensusParams, pindex->pprev)) {
                if (TxHasPayToTaproot(tx)) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                  "bad-taproot-phased-out");
                    break;
                }
            }
        }

        if (!MoneyRange(nFees)) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                          "bad-txns-accumulated-fee-outofrange",
                          "accumulated fee in the block out of range");
            break;
        }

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
                    cached_block_sigchecks_used += nSigChecksRet;
                } else {
                    nSigChecksRet = 0;
                    pending_script_txs.push_back({txIndex, hashCacheEntry});
                }
            }
        }

        txIndex++;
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

    // 50% of fees get burned.
    Amount amountFeeReward = nFees / 2;
    const Amount blockReward =
        amountFeeReward + GetBlockSubsidy(block.nBits, consensusParams);
    if (block.vtx[0]->GetValueOut() > blockReward && state.IsValid()) {
        state.Invalid(
            BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-amount",
            strprintf("coinbase pays too much (actual=%d vs limit=%d)",
                      block.vtx[0]->GetValueOut(), blockReward));
    }

    const std::vector<CTxOut> requiredOutputs = GetMinerFundRequiredOutputs(
        consensusParams, options.shouldValidateMinerFund(), pindex->pprev,
        blockReward);

    if (!requiredOutputs.empty() && state.IsValid()) {
        auto nextRequiredOutput = requiredOutputs.begin();
        // Miner fund outputs must appear in order.
        // Can be separated by non-miner fund outputs.
        for (const CTxOut &o : block.vtx[0]->vout) {
            // Must match next required output exactly.
            if (o == *nextRequiredOutput) {
                nextRequiredOutput++;
                // Found all outputs.
                if (nextRequiredOutput == requiredOutputs.end()) {
                    goto MinerFundSuccess;
                }
            }
        }

        // We did not find all required miner fund outputs.
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                      "bad-cb-minerfund");
    }
MinerFundSuccess:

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
    if (use_async_script_pipeline && fScriptChecks && state.IsValid() &&
        !pending_script_txs.empty()) {
        auto job = std::make_shared<PipelinedBlockScriptJob>(
            max_block_sigchecks - cached_block_sigchecks_used);
        job->pindex = pindex;
        job->block = g_active_script_pipeline->current_block;
        job->undo = blockundo_shared;
        job->pending_tx_indices.reserve(pending_script_txs.size());
        for (const auto &pt : pending_script_txs) {
            job->pending_tx_indices.push_back(pt.tx_index);
        }
        job->tx_limiters = std::move(nSigChecksTxLimiters);
        job->flags = flags;
        job->signature_cache = &m_chainman.m_validation_cache.m_signature_cache;
        g_active_script_pipeline->last_enqueued_job = job;
        ScriptPipelinePool::Instance().Enqueue(*g_active_script_pipeline,
                                               std::move(job));
    } else if (fScriptChecks && state.IsValid() && !pending_script_txs.empty()) {
        const size_t n_pending = pending_script_txs.size();
        const unsigned int hw_threads =
            std::max(1u, std::thread::hardware_concurrency());
        const size_t num_workers =
            (n_pending >= 2)
                ? std::min<size_t>(n_pending, static_cast<size_t>(hw_threads))
                : 1;
        std::vector<std::optional<ParallelTxScriptError>> tx_errors(n_pending);
        std::vector<int> tx_sigchecks(n_pending, 0);
        std::vector<lotus::v2::BatchSigCollector> worker_collectors(
            num_workers);
        std::atomic<size_t> next_k{0};
        std::atomic<size_t> min_failed_k{n_pending};

        auto worker_fn = [&](size_t tid) {
            lotus::v2::BatchSigCollector &local_sigs = worker_collectors[tid];
            while (true) {
                const size_t k = next_k.fetch_add(1, std::memory_order_relaxed);
                if (k >= n_pending ||
                    k > min_failed_k.load(std::memory_order_relaxed)) {
                    break;
                }
                const size_t t_idx = pending_script_txs[k].tx_index;
                const CTransaction &tx = *block.vtx[t_idx + 1];
                const std::vector<Coin> &resolved_inputs =
                    blockundo.vtxundo[t_idx].vprevout;
                const PrecomputedTransactionData &txdata = tx.GetPrecomputedData();
                auto err = VerifyTxScriptsFromResolvedCoins(
                    tx, resolved_inputs, flags, fCacheResults, txdata,
                    m_chainman.m_validation_cache.m_signature_cache,
                    tx_sigchecks[k], nSigChecksTxLimiters[t_idx],
                    &nSigChecksBlockLimiter, &local_sigs, /*consensus_only=*/true);
                if (err.has_value()) {
                    tx_errors[k] = std::move(err);
                    size_t prev = min_failed_k.load(std::memory_order_relaxed);
                    while (k < prev &&
                           !min_failed_k.compare_exchange_weak(
                               prev, k, std::memory_order_relaxed)) {
                    }
                }
            }
        };

        if (auto *metrics{node::GetNodeMetrics()}; metrics && !fJustCheck) {
            metrics->script_check_transactions.Record(n_pending);
            metrics->script_check_workers.Record(num_workers);
        }
        const bool prepare = (undo_mode == "overlap" || undo_mode == "serial") &&
                             !fJustCheck &&
                             num_workers > 1 && pindex->GetUndoPos().IsNull();
        auto prepare_undo = [&] {
            attempted_prepare = true;
            const auto begin = SteadyClock::now();
            prepared_undo = node::PrepareBoundedBlockUndo(
                blockundo, pindex->pprev->GetBlockHash());
            undo_prepare_time = SteadyClock::now() - begin;
        };
        SteadyClock::time_point caller_finished;
        auto run_scripts = [&](size_t begin, size_t end) {
            for (size_t tid = begin; tid < end; ++tid) worker_fn(tid);
            if (!undo_mode.empty() && begin == 0 && end < num_workers) {
                // Only the caller owns the first range. A partitioned range
                // excludes both single-participant and inline fallback paths.
                caller_finished = SteadyClock::now();
                timed_parallel_join = true;
            }
        };
        auto &executor = util::GetParallelRangeExecutor();
        const auto dispatch_begin = undo_mode.empty() ? SteadyClock::time_point{}
                                                    : SteadyClock::now();
        if (prepare && undo_mode == "overlap") {
            // Range zero executes on the caller. Other participants can
            // verify scripts while it prepares the immutable undo record.
            if (!executor.TryRun(num_workers, 1, [&](size_t begin, size_t end) {
                    if (begin == 0) prepare_undo();
                    run_scripts(begin, end);
                })) {
                run_scripts(0, num_workers);
            }
        } else {
            if (prepare) prepare_undo();
            executor.Run(num_workers, 1, run_scripts);
        }
        if (!undo_mode.empty()) {
            const auto finished = SteadyClock::now();
            dispatch_time = finished - dispatch_begin;
            if (timed_parallel_join) executor_tail = finished - caller_finished;
        }

        for (size_t k = 0; k < n_pending; ++k) {
            if (tx_errors[k].has_value()) {
                if (tx_errors[k]->script_err ==
                    ScriptError::SIGCHECKS_LIMIT_EXCEEDED) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                  "too-many-sigchecks",
                                  tx_errors[k]->debug_message);
                } else {
                    state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        strprintf("mandatory-script-verify-flag-failed (%s)",
                                  ScriptErrorString(tx_errors[k]->script_err)),
                        tx_errors[k]->debug_message);
                }
                break;
            }
        }

        if (state.IsValid()) {
            lotus::v2::BatchSigCollector combined_sigs;
            for (const auto &wc : worker_collectors) {
                combined_sigs.Merge(wc);
            }
            if (!combined_sigs.Empty() && !combined_sigs.VerifyAll()) {
                for (size_t k = 0; k < n_pending; ++k) {
                    const size_t t_idx = pending_script_txs[k].tx_index;
                    const CTransaction &tx = *block.vtx[t_idx + 1];
                    const std::vector<Coin> &resolved_inputs =
                        blockundo.vtxundo[t_idx].vprevout;
                    const PrecomputedTransactionData &txdata = tx.GetPrecomputedData();
                    int dummy_sigchecks = 0;
                    TxSigCheckLimiter dummy_tx_limiter =
                        TxSigCheckLimiter::getDisabled();
                    TxSigCheckLimiter dummy_block_limiter =
                        TxSigCheckLimiter::getDisabled();
                    auto err = VerifyTxScriptsFromResolvedCoins(
                        tx, resolved_inputs, flags, /*cache_results=*/false,
                        txdata,
                        m_chainman.m_validation_cache.m_signature_cache,
                        dummy_sigchecks, dummy_tx_limiter,
                        &dummy_block_limiter, /*sig_collector=*/nullptr,
                        /*consensus_only=*/true);
                    if (err.has_value()) {
                        state.Invalid(
                            BlockValidationResult::BLOCK_CONSENSUS,
                            strprintf(
                                "mandatory-script-verify-flag-failed (%s)",
                                ScriptErrorString(err->script_err)),
                            err->debug_message);
                        break;
                    }
                }
                if (state.IsValid()) {
                    state.Invalid(
                        BlockValidationResult::BLOCK_CONSENSUS,
                        strprintf("mandatory-script-verify-flag-failed (%s)",
                                  ScriptErrorString(ScriptError::EVAL_FALSE)),
                        "Batch signature verification failed");
                }
            } else if (fCacheResults) {
                m_chainman.m_validation_cache.m_signature_cache.SetBatch(
                    combined_sigs);
            }
        }

        if (state.IsValid() && fCacheResults) {
            for (size_t k = 0; k < n_pending; ++k) {
                m_chainman.m_validation_cache.m_script_execution_cache.insert(
                    ScriptCacheElement{pending_script_txs[k].cache_key,
                                       tx_sigchecks[k]});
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

    if (fJustCheck) {
        return true;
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
    UpdateConnectedBlockSmtState(block, pindex);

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
    int64_t cacheSize = CoinsTip().DynamicMemoryUsage();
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

                // Finally remove any pruned files
                if (fFlushForPrune) {
                    LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files",
                                                  BCLog::BENCH);

                    m_blockman.UnlinkPrunedFiles(setFilesToPrune);
                    node::PublishChainTipSnapshot(m_chainman, m_mempool);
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

static void SyncAdaptiveCapacityTip(const CBlockIndex *tip)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    const bool available = controller.HasCompleteAdaptiveHistory();
    controller.SyncActiveTip(tip, TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));
    if (available && !controller.HasCompleteAdaptiveHistory()) {
        LogWarningEvent(
            BCLog::ALL, "validation_adaptive_capacity_history_unavailable",
            "Adaptive capacity history unavailable (missing ancestor block size); using configured baseline capacity. Complete ancestry and restart to reconstruct.");
    }
}

void Chainstate::UpdateTip(const CBlockIndex *pindexNew,
                           bool sync_fee_hysteresis) {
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

    if (sync_fee_hysteresis) {
        SyncAdaptiveCapacityTip(pindexNew);
    }

    // New best block
    if (m_mempool) {
        m_mempool->AddTransactionsUpdated(1);
    }

    {
        LOCK(g_best_block_mutex);
        g_best_block = pindexNew;
        g_best_block_cv.notify_all();
    }
    node::SetTipMetrics(pindexNew->nHeight, pindexNew->GetBlockTime());

    node::PublishChainTipSnapshot(m_chainman, m_mempool);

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
bool Chainstate::DisconnectTip(BlockValidationState &state,
                               DisconnectedBlockTransactions *disconnectpool) {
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

    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }

    if (m_mempool) {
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
    }

    m_chain.SetTip(*pindexDelete->pprev);

    UpdateTip(pindexDelete->pprev);
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockDisconnected(pblock, pindexDelete);
    }
    return true;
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
                            const ChainstateRole chainstate_role) {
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

            const Amount blockReward =
                blockFees +
                GetBlockSubsidy(pindexNew->nBits, consensusParams);

            std::vector<std::unique_ptr<ParkingPolicy>> parkingPolicies;
            parkingPolicies.emplace_back(std::make_unique<MinerFundPolicy>(
                consensusParams, *pindexNew, blockConnecting, blockReward));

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
    }

    // Update m_chain & related variables.
    m_chain.SetTip(*pindexNew);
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

    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockConnected(chainstate_role,
                                                     pthisBlock, pindexNew);
    }
    return true;
}

/**
 * Return the tip of the chain with the most work in it, that isn't known to be
 * invalid (it's however far from certain to be valid).
 */
CBlockIndex *Chainstate::FindMostWorkChain(
    std::vector<const CBlockIndex *> &blocksToReconcile, bool fAutoUnpark) {
    AssertLockHeld(::cs_main);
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

        const CBlockIndex *pindexFork = m_chain.FindFork(pindexNew);

        // A finalized-batch mismatch is a temporary work penalty, even when
        // general automatic unparking is off (the Avalanche default). It only
        // applies when every park on the candidate's path is such a park, so
        // Avalanche rejections and other parks stay parked as upstream.
        bool fBatchRetryOnly = false;
        if (!fAutoUnpark) {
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
            if ((fAutoUnpark || fBatchRetryOnly) && fParkedChain) {
                const CBlockIndex *pindexTip = m_chain.Tip();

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
    }
    ~MempoolTipSection() NO_THREAD_SAFETY_ANALYSIS {
        if (!m_pool) return;
        const CBlockIndex *tip{m_chainstate.m_chain.Tip()};
        m_pool->Policy().EndTipSection(tip != m_start,
                                       tip ? tip->GetBlockHash() : BlockHash{},
                                       tip ? tip->nHeight : -1);
    }

private:
    Chainstate &m_chainstate;
    CTxMemPool *m_pool{nullptr};
    const CBlockIndex *m_start{nullptr};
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

    node::ScopedChainSnapshotDefer snapshot_defer(m_chainman, m_mempool);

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
                    UpdateTip(cb.pindex,
                              /*sync_fee_hysteresis=*/(
                                  idx + 1 == batch.connected_blocks.size()));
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
            node::PublishBestHeaderSnapshot(*this);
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
                    pindexMostWork = FindMostWorkChain(
                        blocksToReconcile,
                        m_chainman.m_options.automatic_unparking);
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

        node::ScopedChainSnapshotDefer snapshot_defer(m_chainman, m_mempool);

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
        if (newStatus.isValid()) {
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

bool Chainstate::AvalancheFinalizeBlock(CBlockIndex *pindex,
                                        avalanche::Processor &avalanche) {
    AssertLockHeld(::cs_main);
    AssertLockNotHeld(cs_avalancheFinalizedBlockIndex);

    if (!pindex) {
        return false;
    }

    if (!m_chain.Contains(pindex)) {
        LogEvent(
            BCLog::AVALANCHE, "avalanche_finalized_block_not_active",
            "The block to mark finalized by avalanche is not on the active chain: {block_hash}")
            .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
        return false;
    }

    if (IsBlockAvalancheFinalized(pindex)) {
        return true;
    }

    {
        LOCK(cs_avalancheFinalizedBlockIndex);
        m_avalancheFinalizedBlockIndex = pindex;
    }

    node::PublishChainTipSnapshot(m_chainman, m_mempool);

    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->BlockFinalized(pindex);
    }

    return true;
}

void Chainstate::ClearAvalancheFinalizedBlock() {
    LOCK(cs_avalancheFinalizedBlockIndex);
    m_avalancheFinalizedBlockIndex = nullptr;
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
            pindex->m_chain_tx_count = prev_tx_sum(*pindex);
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

    if (block.nReserved != 0) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "bad-blk-reserved",
                             "block's reserved field must be 0");
    }

    if (block.nHeaderVersion != 1) {
        LogPrintf("ERROR: expected block version 1 but got %d\n",
                  block.nHeaderVersion);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "bad-blk-version", "block version must be 1");
    }

    // Check if claimed size is excessive
    if (block.GetSize() > validationOptions.getExcessiveBlockSize()) {
        LogPrintf(
            "ERROR: block has excessive size %u, which is above the limit %u\n",
            block.GetSize(), validationOptions.getExcessiveBlockSize());
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-blk-size",
                             "block header has excessive claimed size");
    }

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
                                  size_t min_parallel_txs, size_t threads) {
    if (threads == 0) {
        threads = block.vtx.size() >= PARALLEL_MERKLE_LARGE_TXS
                      ? PARALLEL_MERKLE_THREADS_LARGE
                      : PARALLEL_MERKLE_THREADS;
    }
    threads = std::min<size_t>(
        threads, std::max(1u, std::thread::hardware_concurrency()));
    if (block.vtx.size() < min_parallel_txs || threads <= 1) {
        // Padding an odd level with a null hash leaves no duplicated subtree.
        if (mutated) {
            *mutated = false;
        }
        return BlockMerkleRoot(block);
    }
    // Two subtrees per thread, handed out dynamically, absorb uneven speed.
    return BlockMerkleRootParallel(
        block, mutated, 2 * threads,
        [threads](size_t n_tasks, const std::function<void(size_t)> &fn) {
            RunOnValidationWorkers(threads, n_tasks, fn);
        });
}

static bool CheckMerkleRoot(const CBlock &block, BlockValidationState &state) {
    if (block.m_checked_merkle_root) {
        return true;
    }

    uint256 merkle_root = ValidationBlockMerkleRoot(block, /*mutated=*/nullptr);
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

    const uint256 hashActualMetadata = SerializeHash(block.vMetadata);
    if (hashActualMetadata != block.hashExtendedMetadata) {
        LogPrintf(
            "ERROR: extended metadata mismatch: expected %s, but got %s\n",
            hashActualMetadata.ToString(),
            block.hashExtendedMetadata.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED,
                             "bad-metadata-hash",
                             "hashExtendedMetadata mismatch");
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions or metadata for it.

    // Metadata must be empty (for now)
    if (!block.vMetadata.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-metadata",
                             "forbidden extended metadata field");
    }

    // First transaction must be coinbase.
    if (block.vtx.empty()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-cb-missing", "first tx is not coinbase");
    }

    // Size limits.
    auto nMaxBlockSize = validationOptions.getExcessiveBlockSize();


    // Bail early if there is no way this block is of reasonable size.
    // Since we checked for excessive size already, this will always mean we
    // have a size mismatch.
    if ((block.vtx.size() * MIN_TRANSACTION_SIZE) > nMaxBlockSize) {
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
        LogPrintf(
            "ERROR: block too early: block's time is %d, but minimum is %d\n",
            block.GetBlockTime(), pindexPrev->GetMedianTimePast());
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "time-too-old", "block's timestamp is too early");
    }

    if (block.nHeight != pindexPrev->nHeight + 1) {
        LogPrintf("ERROR: expected block height %d but got %d\n",
                  pindexPrev->nHeight + 1, block.nHeight);
        return state.Invalid(
            BlockValidationResult::BLOCK_INVALID_HEADER, "bad-blk-height",
            "block height is not one higher than previous block");
    }

    uint256 expectedEpochHash;
    if (block.nHeight % EPOCH_NUM_BLOCKS == 0) { // new epoch started
        expectedEpochHash = block.hashPrevBlock;
    } else {
        expectedEpochHash = pindexPrev->hashEpochBlock;
    }

    if (expectedEpochHash != block.hashEpochBlock) {
        LogPrintf("ERROR: expected epoch hash %s but got %s",
                  expectedEpochHash.ToString(),
                  block.hashEpochBlock.ToString());
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER,
                             "bad-blk-epoch", "block epoch block hash invalid");
    }

    // Check timestamp
    if (block.Time() > now + std::chrono::seconds{MAX_FUTURE_BLOCK_TIME}) {
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE,
                             "time-too-new",
                             "block timestamp too far in the future");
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

    const Consensus::Params params = chainman.GetConsensus();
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

            return state.Invalid(
                BlockValidationResult::BLOCK_CONSENSUS, "tx-ordering",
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

    // Enforce rule that the coinbase transaction's first output must contain an OP_RETURN
    // followed by a prefix and the serialized block height.
    // This rule applies to all blocks except the genesis block (height 0).
    // Note: This rule was added after some blocks were already mined, so we need
    // to be flexible with validation for older blocks.
    if (nHeight > 0) {
        // Get the coinbase transaction's first output scriptPubKey
        const CScript &scriptPubKey = block.vtx[0]->vout[0].scriptPubKey;

        // Early blocks may not follow the height encoding rule
        // Define a height after which we strictly enforce the rule
        const int HEIGHT_ENCODING_ENFORCED_AFTER = 20000;
        bool strictChecking = (nHeight >= HEIGHT_ENCODING_ENFORCED_AFTER);
        const int SHAME_PREFIX_ENFORCED_BEFORE = 1018000;
        bool strictCheckingCoinbaseShame = (nHeight < SHAME_PREFIX_ENFORCED_BEFORE);

        // Empty script
        if (scriptPubKey.empty()) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        // Check for OP_RETURN
        if (scriptPubKey[0] != 0x6a) { // 0x6a is OP_RETURN
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        // Position after OP_RETURN
        size_t pos = 1;
        if (pos >= scriptPubKey.size()) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        // Parse prefix length and data
        uint8_t prefixLen = scriptPubKey[pos++];
        if (pos + prefixLen > scriptPubKey.size()) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        std::vector<uint8_t> prefixData(scriptPubKey.begin() + pos,
                                        scriptPubKey.begin() + pos + prefixLen);

        // NOTE: v8.3.4 (patch 207) accidentally returned `true` early from
        // ContextualCheckBlock whenever `prefixData != COINBASE_PREFIX` at
        // `nHeight >= 1018000` (`!strictCheckingCoinbaseShame`), skipping the
        // subsequent `<nHeight>` check for non-"logos" coinbases. We preserve
        // that early `return true` for `nHeight >= 1018000` to avoid a chain
        // split against LotusiaStewardship/lotusd nodes, while properly calling
        // `state.Invalid(...)` on failures when `nHeight < 1018000`.
        if (prefixLen != COINBASE_PREFIX.size() || prefixData != COINBASE_PREFIX) {
            if (!strictCheckingCoinbaseShame) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        // Move position past prefix data
        pos += prefixLen;

        // Parse height length and data
        if (pos >= scriptPubKey.size()) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        uint8_t heightLen = scriptPubKey[pos++];
        if (pos + heightLen > scriptPubKey.size() || heightLen > 3) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }

        std::vector<uint8_t> heightData(scriptPubKey.begin() + pos,
                                        scriptPubKey.begin() + pos + heightLen);

        // Convert the little-endian bytes to an integer
        int nHeight_coinbase = 0;
        for (size_t i = 0; i < heightData.size(); i++) {
            nHeight_coinbase |= static_cast<int>(heightData[i]) << (8 * i);
        }

        // Verify the height matches
        if (nHeight_coinbase != nHeight) {
            if (!strictChecking) {
                return true;
            }
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                 "bad-cb-height",
                                 "block height mismatch in coinbase");
        }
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
    CBlockIndex *pindex{m_blockman.AddToBlockIndex(block, m_best_header)};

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
        if (now < m_last_presync_update + 250ms) {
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
                                    bool *fNewBlock, bool min_pow_checked) {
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
    // parked. If it has enough work then it will be automatically unparked
    // later, during FindMostWorkChain. We mark the block as parked at the very
    // last minute so we can make sure everything is ready to be reorged if
    // needed.
    if (m_options.park_deep_reorg) {
        // Blocks that are below the snapshot height can't cause reorgs, as the
        // active tip is at least thousands of blocks higher. Don't park them,
        // they will most likely connect on the tip of the background chain.
        std::optional<int> snapshot_base_height = GetSnapshotBaseHeight();
        const bool is_background_block =
            snapshot_base_height && BackgroundSyncInProgress() &&
            pindex->nHeight <= snapshot_base_height;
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
                              new_block, min_pow_checked);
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

bool Chainstate::LoadChainTip() {
    AssertLockHeld(cs_main);
    const CCoinsViewCache &coins_cache = CoinsTip();
    // Never called when the coins view is empty
    assert(!coins_cache.GetBestBlock().IsNull());
    const CBlockIndex *tip = m_chain.Tip();

    if (tip && tip->GetBlockHash() == coins_cache.GetBestBlock()) {
        return true;
    }

    // Load pointer to end of best chain
    CBlockIndex *pindex =
        m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
    if (!pindex) {
        return false;
    }
    m_chain.SetTip(*pindex);
    if (auto saved = CoinsDB().GetFastSyncSnapshot()) {
        auto *pivot = m_blockman.LookupBlockIndex(saved->first);
        if (!pivot || !m_chain.Contains(pivot) || !IsSnapSyncEnabled()) {
            LogErrorEvent(
                BCLog::ALL, "snapsync_provisional_pivot_resume_unavailable",
                "Cannot resume provisional SnapSync pivot; enable -snapsync and -reversesync or reindex");
            return false;
        }
        FastSyncBlockState state;
        std::string error;
        if (!ExportV2BlockStateCoinsAndMonetary(pivot, state, error)) {
            LogErrorEvent(BCLog::ALL, "snapsync_restart_state_reconstruct_failed",
                          "Cannot reconstruct SnapSync restart state: {error}")
                .Field(BCLog::LogField::Error, error);
            return false;
        }
        uint256 root;
        std::copy(state.utxo_root.begin(), state.utxo_root.end(), root.begin());
        if (root != saved->second) {
            LogErrorEvent(
                BCLog::ALL, "snapsync_restart_state_root_mismatch",
                "SnapSync restart state does not match authenticated pivot root");
            return false;
        }
        SetFastSyncStateAnchor(saved->first, state.utxo_root);
        ++m_deferred_fast_sync_generation;
        m_deferred_fast_sync_published = false;
        m_reverse_peel_smt_root = state.smt_root;
        m_reverse_peel_utxo = std::move(state.utxo);
        m_earliest_verified_block = pivot;
        m_earliest_verified_height = pivot->nHeight;
        m_fast_sync_pivot_height = pivot->nHeight;
        m_peeled_blocks_count = 0;
        m_pending_undo_coin_checks.clear();
        m_reverse_checked_blocks.clear();
        m_fast_sync_active = pivot->nHeight > 0;
        UpdateFastSyncPivotBase(pivot);
    }
    PruneBlockIndexCandidates();

    tip = m_chain.Tip();
    if (this == &m_chainman.ActiveChainstate()) {
        SyncAdaptiveCapacityTip(tip);
    }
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

    const bool is_snapshot_cs{chainstate.m_from_snapshot_blockhash};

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

        if (!chainstate.m_from_snapshot_blockhash && chainstate.SnapshotBase() &&
            pindex->nHeight <= chainstate.SnapshotBase()->nHeight) {
            // A provisional quorum-anchored snapshot is not a claim that its
            // history has been checked. Reverse verification owns this range.
            skipped_no_block_data = true;
            break;
        }
        if ((chainstate.m_blockman.IsPruneMode() || is_snapshot_cs) &&
            !pindex->nStatus.hasData()) {
            // If pruning or running under an assumeutxo snapshot, only go
            // back as far as we have data.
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

    for (const CTransactionRef &tx : block.vtx) {
        // Pass check = true as every addition may be an overwrite.
        AddCoins(view, *tx, pindex->nHeight, true);
    }

    for (const CTransactionRef &tx : block.vtx) {
        if (tx->IsCoinBase()) {
            continue;
        }

        for (const CTxIn &txin : tx->vin) {
            view.SpendCoin(txin.prevout);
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
        if (!RollforwardBlock(&pindex, cache)) {
            return false;
        }
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    // local CCoinsViewCache goes out of scope
    cache.Flush(/*reallocate_cache=*/false);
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
        // Make sure we have at least 2*MAX_TX_SIZE space in the buffer
        // so any transaction can fit in there.
        BufferedFile blkdat{file_in, 2 * MAX_TX_SIZE, MAX_TX_SIZE + 8};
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
            unsigned int nSize = 0;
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
                if (nSize < 160) {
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
                // Skip the rest of this block (this may read from disk
                // into memory); position to the marker before the next block,
                // but it's still possible to rewind to the start of the
                // current block (without a disk read).
                nRewind = nBlockPos + nSize;
                blkdat.SkipTo(nRewind);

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
                        continue;
                    }

                    // process in case the block isn't known yet
                    const CBlockIndex *pindex =
                        m_blockman.LookupBlockIndex(hash);
                    if (!pindex || !pindex->nStatus.hasData()) {
                        // This block can be processed immediately; rewind to
                        // its start, read and deserialize it.
                        blkdat.SetPos(nBlockPos);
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
                    } else if (hash != params.GetConsensus().hashGenesisBlock &&
                               pindex->nHeight % 1000 == 0) {
                        LogEvent(
                            BCLog::REINDEX, "block_import_already_had_block",
                            "Block Import: already had block {block_hash} at height {height}")
                            .Field(BCLog::LogField::BlockHash, hash)
                            .Field(BCLog::LogField::Height, pindex->nHeight);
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

    if (!this->PopulateAndValidateSnapshot(*snapshot_chainstate, coins_file,
                                           metadata)) {
        LOCK(::cs_main);
        return cleanup_bad_snapshot(Untranslated("population failed"));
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
                                     tip ? tip->nHeight : -1);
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

    snapshot_chainstate.m_chain.SetTip(*snapshot_start_block);

    // The remainder of this function requires modifying data protected by
    // cs_main.
    LOCK(::cs_main);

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
    m_best_header = ActiveChain().Tip();
    for (auto &entry : m_blockman.m_block_index) {
        if (!(entry.second.nStatus.isInvalid()) &&
            m_best_header->nChainWork < entry.second.nChainWork) {
            m_best_header = &entry.second;
        }
    }
    node::PublishBestHeaderSnapshot(*this);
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

namespace {

lotus::v2::Hash BlockHashToV2Hash(const BlockHash &block_hash) {
    lotus::v2::Hash out{};
    std::copy_n(block_hash.begin(), 32, out.begin());
    return out;
}

lotus::v2::Outpoint OutPointToV2Outpoint(const COutPoint &outpoint) {
    lotus::v2::Outpoint out{};
    std::copy_n(outpoint.GetTxId().begin(), 32, out.tx_id.begin());
    out.index = outpoint.GetN();
    return out;
}

COutPoint V2OutpointToOutPoint(const lotus::v2::Outpoint &outpoint) {
    uint256 txid_u256;
    std::copy_n(outpoint.tx_id.begin(), 32, txid_u256.begin());
    return COutPoint(TxId(txid_u256), outpoint.index);
}

lotus::v2::Coin LegacyCoinToV2Coin(const COutPoint &outpoint,
                                   const ::Coin &coin) {
    lotus::v2::Coin v2_coin{};
    v2_coin.outpoint = OutPointToV2Outpoint(outpoint);
    v2_coin.creation_height = static_cast<uint64_t>(coin.GetHeight());
    v2_coin.coinbase = coin.IsCoinBase();
    v2_coin.creation_parent_mtp = 0;
    v2_coin.output = lotus::v2::LegacyStateOutput(coin.GetTxOut());
    return v2_coin;
}

lotus::v2::MonetaryState ComputeMonetaryStateFromSmt(
    const std::shared_ptr<const lotus::v2::SmtNode> &smt_root,
    uint64_t height) {
    lotus::v2::MonetaryState mon{};
    mon.bootstrap_reserve = smt_root ? smt_root->total_value : 0;
    mon.tail_subsidy = height;
    mon.prev_work[0] = 1;
    return mon;
}

void PopulateUtxoSetFromSmt(
    const std::shared_ptr<const lotus::v2::SmtNode> &node,
    lotus::v2::UtxoSet &utxo_set) {
    if (!node || node->count == 0) {
        return;
    }
    if (node->IsLeaf()) {
        if (node->coin) {
            utxo_set.Insert(*node->coin);
        }
        return;
    }
    if (node->child[0]) {
        PopulateUtxoSetFromSmt(node->child[0], utxo_set);
    }
    if (node->child[1]) {
        PopulateUtxoSetFromSmt(node->child[1], utxo_set);
    }
}

lotus::v2::Hash ComputeGenesisUtxoRoot(const CBlock &) {
    return lotus::v2::EmptyUtxoRoot();
}

void ApplyCompatibilitySmtDelta(
    std::shared_ptr<const lotus::v2::SmtNode> &smt_root,
    const CBlock &block, uint64_t height) {
    std::unordered_map<COutPoint, lotus::v2::Coin, SaltedOutpointHasher>
        created_in_block;
    std::vector<COutPoint> created_order;
    std::unordered_set<COutPoint, SaltedOutpointHasher> spent_in_block;
    std::vector<lotus::v2::Outpoint> net_erased;

    for (size_t tx_i = 0; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        const TxId txid = tx.GetId();
        for (size_t out_i = 0; out_i < tx.vout.size(); ++out_i) {
            if (tx.vout[out_i].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const COutPoint outpoint(txid, static_cast<uint32_t>(out_i));
            lotus::v2::Coin v2_c{};
            v2_c.outpoint = OutPointToV2Outpoint(outpoint);
            v2_c.creation_height = height;
            v2_c.coinbase = tx.IsCoinBase();
            v2_c.creation_parent_mtp = 0;
            v2_c.output = lotus::v2::LegacyStateOutput(tx.vout[out_i]);
            created_in_block.emplace(outpoint, std::move(v2_c));
            created_order.push_back(outpoint);
        }
    }

    for (size_t tx_i = 1; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        for (const CTxIn &txin : tx.vin) {
            spent_in_block.insert(txin.prevout);
            if (created_in_block.find(txin.prevout) == created_in_block.end()) {
                net_erased.push_back(OutPointToV2Outpoint(txin.prevout));
            }
        }
    }

    std::vector<lotus::v2::Coin> net_inserted;
    net_inserted.reserve(created_order.size());
    for (const COutPoint &outpoint : created_order) {
        if (spent_in_block.find(outpoint) == spent_in_block.end()) {
            auto it = created_in_block.find(outpoint);
            if (it != created_in_block.end()) {
                net_inserted.push_back(std::move(it->second));
            }
        }
    }

    lotus::v2::SmtBatchUpdateParallel(smt_root, net_erased, net_inserted);
}

/** Private Coins view for canonical ABC undo against an immutable SMT root. */
class CompatibilityUndoView final : public CCoinsView {
public:
    CompatibilityUndoView(std::shared_ptr<const lotus::v2::SmtNode> &root,
                          const BlockHash &block, uint32_t parent_height)
        : m_root(root), m_block(block), m_parent_height(parent_height) {}

    std::optional<Coin> GetCoin(const COutPoint &outpoint) const override {
        const auto coin = lotus::v2::SmtFind(m_root, OutPointToV2Outpoint(outpoint));
        if (!coin) {
            return std::nullopt;
        }
        return Coin(lotus::v2::LegacyTxOutput(coin->output),
                    static_cast<uint32_t>(coin->creation_height), coin->coinbase);
    }

    BlockHash GetBestBlock() const override { return m_block; }

    void BatchWrite(CoinsViewCacheCursor &cursor, const BlockHash &block) override {
        std::vector<lotus::v2::Outpoint> erased;
        std::vector<lotus::v2::Coin> inserted;
        for (auto *entry = cursor.Begin(); entry != cursor.End();
             entry = cursor.NextAndMaybeErase(*entry)) {
            if (!entry->second.IsDirty()) {
                continue;
            }
            const auto &coin = entry->second.coin;
            if (coin.IsSpent()) {
                erased.push_back(OutPointToV2Outpoint(entry->first));
            } else {
                auto converted = LegacyCoinToV2Coin(entry->first, coin);
                lotus::v2::Hash leaf;
                if (coin.GetHeight() == 0 || coin.GetHeight() > m_parent_height ||
                    !lotus::v2::UtxoLeaf(converted, leaf)) {
                    throw std::invalid_argument("invalid compatibility undo coin");
                }
                inserted.push_back(std::move(converted));
            }
        }
        lotus::v2::SmtBatchUpdateParallel(m_root, erased, inserted);
        m_block = block;
    }

private:
    std::shared_ptr<const lotus::v2::SmtNode> &m_root;
    BlockHash m_block;
    const uint32_t m_parent_height;
};

bool ReadCompatibilityCheckpointBlock(const node::BlockManager &blockman,
                                      const CBlockIndex &index, CBlock &block) {
    if (!blockman.ReadBlock(block, index) || block.vtx.empty()) {
        return false;
    }
    return BlockMerkleRoot(block) == block.hashMerkleRoot;
}

} // namespace

bool Chainstate::IsSnapSyncEnabled() const {
    AssertLockHeld(::cs_main);
    const bool snap =
        m_snapsync_enabled_override.value_or(gArgs.GetBoolArg("-snapsync", DEFAULT_SNAPSYNC));
    const bool rev = m_reversesync_enabled_override.value_or(
        gArgs.GetBoolArg("-reversesync", DEFAULT_REVERSESYNC));
    return snap && rev;
}

bool Chainstate::IsReverseSyncEnabled() const {
    AssertLockHeld(::cs_main);
    return IsSnapSyncEnabled();
}

int Chainstate::GetFastSyncMaxPeelBlocks() const {
    AssertLockHeld(::cs_main);
    if (m_max_peel_blocks_override.has_value()) {
        return std::max(0, *m_max_peel_blocks_override);
    }
    return std::max<int>(
        0, gArgs.GetIntArg("-reversesynchorizon", kDefaultFastSyncUndoHorizon));
}

void Chainstate::CacheFastSyncBlockState(
    const BlockHash &block_hash,
    std::shared_ptr<const lotus::v2::SmtNode> smt_root,
    const lotus::v2::MonetaryState &monetary, const lotus::v2::Hash &utxo_root,
    uint64_t height, bool authenticated_anchor) {
    AssertLockHeld(::cs_main);
    FastSyncBlockState cached_state;
    cached_state.smt_root = std::move(smt_root);
    cached_state.monetary = monetary;
    cached_state.utxo_root = utxo_root;
    cached_state.height = height;
    cached_state.authenticated_anchor = authenticated_anchor;

    const bool already_present =
        m_fast_sync_block_states.find(block_hash) !=
        m_fast_sync_block_states.end();
    m_fast_sync_block_states[block_hash] = std::move(cached_state);
    if (authenticated_anchor) m_fast_sync_state_anchors[block_hash] = utxo_root;

    if (!already_present) {
        m_fast_sync_state_fifo.push_back(block_hash);
        const size_t capacity = MAX_CACHED_FAST_SYNC_STATES + UsesDeferredFastSyncTree();
        while (m_fast_sync_state_fifo.size() > capacity) {
            const BlockHash oldest = m_fast_sync_state_fifo.front();
            m_fast_sync_state_fifo.pop_front();
            if (oldest != m_tip_smt_blockhash) {
                m_fast_sync_block_states.erase(oldest);
            }
        }
    }
}

bool Chainstate::UsesDeferredFastSyncTree() const {
    AssertLockHeld(cs_main);
    return m_chainman.m_options.defer_snapsync_tree && !m_from_snapshot_blockhash &&
           !m_fast_sync_active && !m_fast_sync_pivot_base &&
           this == &m_chainman.ActiveChainstate();
}

bool Chainstate::DeferredFastSyncTreeReady() const {
    AssertLockHeld(cs_main);
    const auto *index = m_chain.Tip();
    if (!m_deferred_fast_sync_published || !index ||
        m_tip_smt_blockhash != index->GetBlockHash()) {
        return false;
    }
    for (size_t depth = 0; index && depth <= MAX_CACHED_FAST_SYNC_STATES;
         ++depth, index = index->pprev) {
        if (!m_fast_sync_block_states.contains(index->GetBlockHash())) {
            return false;
        }
    }
    return true;
}

bool Chainstate::ExportServableFastSyncBlockState(
    const CBlockIndex *pindex, FastSyncBlockState &out_state, std::string &error) {
    AssertLockHeld(cs_main);
    if (!UsesDeferredFastSyncTree()) {
        return ExportV2BlockStateCoinsAndMonetary(
            pindex, out_state, error, /*populate_utxo_set=*/false);
    }
    if (!pindex || !m_chain.Contains(pindex) || !DeferredFastSyncTreeReady()) {
        error = "deferred SnapSync tree is warming up";
        return false;
    }
    const auto *cached = GetFastSyncBlockState(pindex->GetBlockHash());
    if (!cached ||
        m_chain.Height() - pindex->nHeight > int(MAX_CACHED_FAST_SYNC_STATES)) {
        error = "requested block is outside deferred SnapSync history";
        return false;
    }
    out_state = *cached;
    error.clear();
    return true;
}

void Chainstate::UpdateConnectedBlockSmtState(const CBlock &block,
                                              const CBlockIndex *pindex) {
    AssertLockHeld(::cs_main);
    if (!pindex) {
        return;
    }
    if (UsesDeferredFastSyncTree()) {
        // VerifyDB also calls ConnectBlock using a temporary Coins view.
        if (!m_deferred_fast_sync_published || pindex->pprev != m_chain.Tip()) {
            return;
        }
    } else if (!IsSnapSyncEnabled()) {
        return;
    }

    std::shared_ptr<const lotus::v2::SmtNode> smt_root;
    if (pindex->nHeight == 0) {
        m_tip_smt_root.reset();
        m_tip_smt_blockhash = pindex->GetBlockHash();
        CacheFastSyncBlockState(pindex->GetBlockHash(), nullptr,
            ComputeMonetaryStateFromSmt(nullptr, 0), lotus::v2::EmptyUtxoRoot(), 0);
        return;
    } else if (pindex->pprev) {
        const BlockHash parent_hash = pindex->pprev->GetBlockHash();
        if (m_tip_smt_blockhash == parent_hash) {
            smt_root = m_tip_smt_root;
        } else {
            auto parent_it = m_fast_sync_block_states.find(parent_hash);
            if (parent_it == m_fast_sync_block_states.end()) {
                return;
            }
            smt_root = parent_it->second.smt_root;
        }
    } else {
        return;
    }

    ApplyCompatibilitySmtDelta(smt_root, block, pindex->nHeight);
    const uint64_t height = static_cast<uint64_t>(pindex->nHeight);
    const lotus::v2::Hash utxo_root = lotus::v2::SmtRoot(smt_root);
    const lotus::v2::MonetaryState monetary =
        ComputeMonetaryStateFromSmt(smt_root, height);

    m_tip_smt_root = smt_root;
    m_tip_smt_blockhash = pindex->GetBlockHash();
    CacheFastSyncBlockState(pindex->GetBlockHash(), std::move(smt_root),
                            monetary, utxo_root, height);
}

bool Chainstate::BuildFastSyncCheckpoint(
    DBBackgroundHandle &handle, const node::BlockManager &blockman,
    const CBlockIndex &checkpoint, const CBlockIndex &target,
    const std::function<bool()> &stop,
    std::vector<std::pair<BlockHash, FastSyncBlockState>> &states,
    std::string &error,
    const std::function<const CBlockIndex *()> &select_target,
    FastSyncBuildTimings *timings) {
    AssertLockNotHeld(cs_main);
    constexpr size_t COIN_BATCH_SIZE{4096};
    const auto in_range = [&](const CBlockIndex &tip) {
        const int64_t distance = int64_t(tip.nHeight) - checkpoint.nHeight;
        return checkpoint.nHeight >= 0 && distance >= 0 &&
               distance <= int(MAX_CACHED_FAST_SYNC_STATES) &&
               tip.GetAncestor(checkpoint.nHeight) == &checkpoint;
    };
    if (!in_range(target)) {
        error = "checkpoint is not within the catch-up range";
        return false;
    }

    std::vector<std::pair<BlockHash, FastSyncBlockState>> staged;
    staged.reserve(MAX_CACHED_FAST_SYNC_STATES + 1);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    try {
        std::vector<lotus::v2::Coin> batch;
        batch.reserve(COIN_BATCH_SIZE);
        FastSyncBuildTimings measured;
        const auto flush_batch = [&] {
            const auto started = SteadyClock::now();
            const size_t before = root ? root->count : 0;
            lotus::v2::SmtBatchUpdateParallel(root, {}, batch);
            const size_t after = root ? root->count : 0;
            if (after != before + batch.size()) {
                throw std::invalid_argument("invalid or duplicate checkpoint coin");
            }
            batch.clear();
            measured.build += SteadyClock::now() - started;
        };
        const auto scan_started = SteadyClock::now();
        if (stop() || !CCoinsViewDB::ScanCheckpoint(
                handle, checkpoint.GetBlockHash(),
                [&](const COutPoint &outpoint, const Coin &coin) {
                    if (batch.empty() && stop()) {
                        return false;
                    }
                    if (coin.GetHeight() == 0 ||
                        coin.GetHeight() > uint32_t(checkpoint.nHeight)) {
                        throw std::invalid_argument("invalid checkpoint coin height");
                    }
                    batch.push_back(LegacyCoinToV2Coin(outpoint, coin));
                    if (batch.size() == COIN_BATCH_SIZE) {
                        flush_batch();
                    }
                    return true;
                })) {
            error = "checkpoint is stale, unavailable or interrupted";
            return false;
        }
        flush_batch();
        measured.scan = SteadyClock::now() - scan_started - measured.build;
        const auto checkpoint_root = lotus::v2::SmtRoot(root);
        const auto *replay_tip = select_target ? select_target() : &target;
        if (!replay_tip || !in_range(*replay_tip) ||
            replay_tip->GetAncestor(target.nHeight) != &target) {
            error = "active tip moved beyond checkpoint catch-up range";
            return false;
        }
        const auto forward_started = SteadyClock::now();
        const int distance = replay_tip->nHeight - checkpoint.nHeight;
        for (int offset = 1; offset <= distance; ++offset) {
            const auto *index = replay_tip->GetAncestor(checkpoint.nHeight + offset);
            CBlock block;
            if (stop() || !ReadCompatibilityCheckpointBlock(blockman, *index, block)) {
                error = "failed reading checkpoint catch-up block";
                return false;
            }
            ApplyCompatibilitySmtDelta(root, block, index->nHeight);
        }

        measured.forward = SteadyClock::now() - forward_started;

        const auto reverse_started = SteadyClock::now();
        CBlock block;
        const auto *index = replay_tip;
        for (size_t depth = 0; depth <= MAX_CACHED_FAST_SYNC_STATES; ++depth) {
            if (stop()) {
                error = "checkpoint reconstruction interrupted";
                return false;
            }
            const uint64_t height = index->nHeight;
            const auto hash = lotus::v2::SmtRoot(root);
            if (index == &checkpoint && hash != checkpoint_root) {
                error = "checkpoint root changed after catch-up and unwind";
                return false;
            }
            FastSyncBlockState state;
            state.smt_root = root;
            state.utxo_root = hash;
            state.monetary = ComputeMonetaryStateFromSmt(root, height);
            state.height = height;
            staged.emplace_back(index->GetBlockHash(), std::move(state));

            if (!index->pprev || depth == MAX_CACHED_FAST_SYNC_STATES) {
                break;
            }
            CBlockUndo undo;
            if (IsBIP30Repeat(*index) ||
                !ReadCompatibilityCheckpointBlock(blockman, *index, block) ||
                !blockman.ReadBlockUndo(undo, *index)) {
                error = "checkpoint undo unavailable at " +
                        index->GetBlockHash().ToString();
                return false;
            }
            CompatibilityUndoView base(root, index->GetBlockHash(), index->pprev->nHeight);
            CCoinsViewCache view(&base);
            if (ApplyBlockUndo(std::move(undo), block, index, view) !=
                DisconnectResult::OK) {
                error = "checkpoint undo inconsistent at " +
                        index->GetBlockHash().ToString();
                return false;
            }
            view.Flush(/*reallocate_cache=*/false);
            index = index->pprev;
        }
        measured.reverse = SteadyClock::now() - reverse_started;
        if (timings) {
            *timings = measured;
        }
    } catch (const std::exception &e) {
        error = e.what();
        return false;
    }

    states = std::move(staged);
    error.clear();
    return true;
}

bool ChainstateManager::CanAdvertiseFastSyncService() const {
    LOCK(cs_main);
    const auto *chainstate = m_active_chainstate;
    return chainstate && (!chainstate->UsesDeferredFastSyncTree() ||
                          chainstate->DeferredFastSyncTreeReady());
}

bool ChainstateManager::WarmDeferredFastSyncTree(const std::function<bool()> &stop) {
    AssertLockNotHeld(cs_main);
    struct HistoryProtection {
        node::BlockManager &blockman;
        bool active{false};
        ~HistoryProtection() {
            if (active) {
                LOCK(cs_main);
                blockman.m_prune_locks.erase("deferred-snapsync");
            }
        }
    } history{m_blockman};
    Chainstate *original;
    uint64_t generation;
    const CBlockIndex *checkpoint;
    const CBlockIndex *target;
    std::shared_ptr<DBBackgroundHandle> handle;
    const auto started = SteadyClock::now();
    SteadyClock::duration flush{};
    SteadyClock::duration capture_hold{};
    {
        LOCK(cs_main);
        const auto capture_started = SteadyClock::now();
        original = m_active_chainstate;
        if (stop() || !original || !original->UsesDeferredFastSyncTree() ||
            m_blockman.LoadingBlocks() || IsInitialBlockDownload() ||
            !original->CanFlushToDisk() || original->DeferredFastSyncTreeReady()) {
            return false;
        }
        target = original->m_chain.Tip();
        if (!target || (target->nHeight > 0 && !target->IsValid(BlockValidity::SCRIPTS))) {
            return false;
        }

        const int earliest = std::max(
            1, target->nHeight - int(Chainstate::MAX_CACHED_FAST_SYNC_STATES) + 1);
        for (const auto *index = target; index->nHeight >= earliest; index = index->pprev) {
            if (!index->nStatus.hasData() || !index->nStatus.hasUndo()) {
                LogWarningEvent(BCLog::ALL,
                                "deferred_snapsync_history_unavailable",
                                "Deferred SnapSync history unavailable at {height}")
                    .Field(BCLog::LogField::Height, index->nHeight);
                return true;
            }
        }
        m_blockman.UpdatePruneLock("deferred-snapsync", {.height_first = earliest});
        history.active = true;
        LogInfoEvent(BCLog::ALL, "deferred_snapsync_validated_tip",
                     "Reconstructing SnapSync state after ordinary initial download")
            .Field(BCLog::LogField::BlockHash, target->GetBlockHash())
            .Field(BCLog::LogField::Height, target->nHeight);
        checkpoint = m_blockman.LookupBlockIndex(original->CoinsDB().GetBestBlock());
        if (!checkpoint || !original->m_chain.Contains(checkpoint) ||
            target->nHeight - checkpoint->nHeight > int(Chainstate::MAX_CACHED_FAST_SYNC_STATES)) {
            BlockValidationState state;
            const auto flush_started = SteadyClock::now();
            if (!original->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
                LogWarningEvent(BCLog::ALL,
                                "deferred_snapsync_checkpoint_flush_failed",
                                "Deferred SnapSync checkpoint flush failed: {error}")
                    .Field(BCLog::LogField::Error, state.ToString());
                return true;
            }
            flush = SteadyClock::now() - flush_started;
            if (original->CoinsDB().GetBestBlock() != target->GetBlockHash()) {
                LogWarningEvent(
                    BCLog::ALL, "deferred_snapsync_checkpoint_stale_tip",
                    "Deferred SnapSync checkpoint flush left a stale tip");
                return true;
            }
            checkpoint = target;
        }
        generation = original->m_deferred_fast_sync_generation;
        handle = original->CoinsDB().GetBackgroundHandle();
        capture_hold = SteadyClock::now() - capture_started;
    }

    // An MDBX reader prevents old pages from being reused. Bound its lifetime,
    // and allow a DB resize/close to detach without waiting for a full scan.
    constexpr auto MAX_BUILD_TIME = std::chrono::minutes{10};
    const auto cancelled = [&] {
        return stop() || !handle->IsOpen() || SteadyClock::now() - started >= MAX_BUILD_TIME;
    };
    const auto current_tip = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
        -> const CBlockIndex * {
        AssertLockHeld(cs_main);
        if (m_active_chainstate != original || !original->UsesDeferredFastSyncTree() ||
            m_blockman.LoadingBlocks() || !original->CanFlushToDisk() ||
            original->m_deferred_fast_sync_generation != generation ||
            original->CoinsDB().GetBackgroundHandle() != handle) {
            return nullptr;
        }
        return original->m_chain.Tip();
    };
    const auto select_target = [&] {
        LOCK(cs_main);
        return current_tip();
    };

    std::vector<std::pair<BlockHash, Chainstate::FastSyncBlockState>> states;
    Chainstate::FastSyncBuildTimings timings;
    std::string error;
    if (!Chainstate::BuildFastSyncCheckpoint(
            *handle, m_blockman, *checkpoint, *target, cancelled, states, error,
            select_target, &timings)) {
        if (!stop()) {
            LogWarningEvent(
                BCLog::ALL, "deferred_snapsync_reconstruction_retry",
                "Deferred SnapSync reconstruction will retry: {error}")
                .Field(BCLog::LogField::Error, error);
        }
        return true;
    }

    decltype(Chainstate::m_fast_sync_block_states) replacement;
    decltype(replacement) retired;
    replacement.reserve(states.size());
    std::deque<BlockHash> recent;
    for (auto it = states.rbegin(); it != states.rend(); ++it) {
        recent.push_back(it->first);
        replacement.emplace(it->first, std::move(it->second));
    }
    const BlockHash &built_hash = states.front().first;
    const auto publish_started = SteadyClock::now();
    SteadyClock::duration publish_wait{};
    SteadyClock::duration publish_hold{};
    const CBlockIndex *published;
    {
        LOCK(cs_main);
        const auto publish_acquired = SteadyClock::now();
        publish_wait = publish_acquired - publish_started;
        published = current_tip();
        if (cancelled() || !published || published->GetBlockHash() != built_hash) {
            LogWarningEvent(
                BCLog::ALL, "deferred_snapsync_tip_changed",
                "Deferred SnapSync tip changed before publication");
            return true;
        }
        const auto &built_root = replacement.at(built_hash).smt_root;
        auto &live_states = original->m_fast_sync_block_states;
        // Keep each map's hasher salt and retire old nodes outside cs_main.
        // Reserve both destinations before transferring any nodes.
        retired.reserve(live_states.size());
        live_states.reserve(replacement.size());
        while (!live_states.empty()) {
            retired.insert(live_states.extract(live_states.begin()));
        }
        while (!replacement.empty()) {
            live_states.insert(replacement.extract(replacement.begin()));
        }
        original->m_tip_smt_root = built_root;
        original->m_tip_smt_blockhash = built_hash;
        original->m_fast_sync_state_fifo.swap(recent);
        original->m_deferred_fast_sync_published = true;
        publish_hold = SteadyClock::now() - publish_acquired;
    }

    const auto milliseconds = [](auto duration) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
    };
    LogInfoEvent(BCLog::ALL, "deferred_snapsync_serving_ready",
                 "SnapSync recent state is ready to serve")
        .Field(BCLog::LogField::BlockHash, built_hash)
        .Field(BCLog::LogField::Height, published->nHeight)
        .Field(BCLog::LogField::CheckpointHeight, checkpoint->nHeight)
        .Field(BCLog::LogField::Roots, states.size())
        .Field(BCLog::LogField::CaptureHoldMs, milliseconds(capture_hold))
        .Field(BCLog::LogField::FlushMs, milliseconds(flush))
        .Field(BCLog::LogField::ScanMs, milliseconds(timings.scan))
        .Field(BCLog::LogField::TreeMs, milliseconds(timings.build))
        .Field(BCLog::LogField::ForwardMs, milliseconds(timings.forward))
        .Field(BCLog::LogField::UndoMs, milliseconds(timings.reverse))
        .Field(BCLog::LogField::PublishWaitMs, milliseconds(publish_wait))
        .Field(BCLog::LogField::PublishHoldMs, milliseconds(publish_hold))
        .Field(BCLog::LogField::TotalMs, milliseconds(SteadyClock::now() - started));
    return false;
}

void Chainstate::UpdateFastSyncPivotBase(CBlockIndex *new_base) {
    AssertLockHeld(::cs_main);
    if (!new_base || new_base->nHeight <= 0) {
        m_fast_sync_pivot_base = nullptr;
        for (int h = 0; h <= m_chain.Height(); ++h) {
            CBlockIndex *idx = m_chain[h];
            if (!idx) {
                continue;
            }
            if (h == 0) {
                idx->m_chain_tx_count = idx->nTx;
            } else if (idx->pprev && idx->pprev->m_chain_tx_count > 0 &&
                       idx->nTx > 0) {
                idx->m_chain_tx_count = idx->pprev->m_chain_tx_count + idx->nTx;
            }
            if (idx->pprev) {
                auto range =
                    m_blockman.m_blocks_unlinked.equal_range(idx->pprev);
                for (auto it = range.first; it != range.second;) {
                    if (it->second == idx) {
                        it = m_blockman.m_blocks_unlinked.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            m_blockman.m_dirty_blockindex.insert(idx);
        }
        if (m_chain.Tip()) {
            setBlockIndexCandidates.insert(m_chain.Tip());
            PruneBlockIndexCandidates();
        }
        return;
    }

    m_fast_sync_pivot_base = new_base;
    if (new_base->pprev && new_base->pprev->m_chain_tx_count > 0 &&
        new_base->nTx > 0) {
        new_base->m_chain_tx_count =
            new_base->pprev->m_chain_tx_count + new_base->nTx;
    } else if (new_base->m_chain_tx_count == 0) {
        new_base->m_chain_tx_count = std::max<unsigned int>(
            static_cast<unsigned int>(new_base->nHeight + 1), new_base->nTx);
    }
    m_blockman.m_dirty_blockindex.insert(new_base);

    for (int h = new_base->nHeight + 1; h <= m_chain.Height(); ++h) {
        CBlockIndex *idx = m_chain[h];
        if (!idx || !idx->pprev) {
            continue;
        }
        if (idx->nTx > 0 && idx->pprev->m_chain_tx_count > 0) {
            idx->m_chain_tx_count = idx->pprev->m_chain_tx_count + idx->nTx;
        }
        auto range = m_blockman.m_blocks_unlinked.equal_range(idx->pprev);
        for (auto it = range.first; it != range.second;) {
            if (it->second == idx) {
                it = m_blockman.m_blocks_unlinked.erase(it);
            } else {
                ++it;
            }
        }
        m_blockman.m_dirty_blockindex.insert(idx);
    }

    if (m_chain.Tip()) {
        setBlockIndexCandidates.insert(m_chain.Tip());
        PruneBlockIndexCandidates();
    }
}

void Chainstate::SetFastSyncStateAnchor(const BlockHash &block_hash,
                                        const lotus::v2::Hash &utxo_root) {
    AssertLockHeld(::cs_main);
    m_fast_sync_state_anchors[block_hash] = utxo_root;
}

std::optional<lotus::v2::Hash>
Chainstate::GetFastSyncStateAnchor(const BlockHash &block_hash) const {
    AssertLockHeld(::cs_main);
    auto it = m_fast_sync_state_anchors.find(block_hash);
    if (it != m_fast_sync_state_anchors.end()) {
        return it->second;
    }
    auto state_it = m_fast_sync_block_states.find(block_hash);
    if (state_it != m_fast_sync_block_states.end() && state_it->second.authenticated_anchor) {
        return state_it->second.utxo_root;
    }
    return std::nullopt;
}

const Chainstate::FastSyncBlockState *
Chainstate::GetFastSyncBlockState(const BlockHash &block_hash) const {
    AssertLockHeld(::cs_main);
    auto it = m_fast_sync_block_states.find(block_hash);
    if (it == m_fast_sync_block_states.end()) {
        return nullptr;
    }
    return &it->second;
}

bool Chainstate::ExportV2BlockStateCoinsAndMonetary(
    const CBlockIndex *pindex, FastSyncBlockState &out_state,
    std::string &error, bool populate_utxo_set) {
    AssertLockHeld(::cs_main);
    if (!pindex) {
        error = "null block index";
        return false;
    }
    auto cached_it = m_fast_sync_block_states.find(pindex->GetBlockHash());
    if (cached_it != m_fast_sync_block_states.end()) {
        out_state = cached_it->second;
        if (populate_utxo_set && out_state.utxo.Coins().empty() &&
            out_state.smt_root) {
            PopulateUtxoSetFromSmt(out_state.smt_root, out_state.utxo);
        }
        error.clear();
        return true;
    }
    if (!m_chain.Contains(pindex) || !m_chain.Tip()) {
        error = "requested block is not on the active chain";
        return false;
    }

    std::shared_ptr<const lotus::v2::SmtNode> smt_root;
    const CBlockIndex *tip = m_chain.Tip();
    if (m_tip_smt_blockhash == tip->GetBlockHash()) {
        smt_root = m_tip_smt_root;
    } else {
        auto tip_it = m_fast_sync_block_states.find(tip->GetBlockHash());
        if (tip_it != m_fast_sync_block_states.end()) {
            smt_root = tip_it->second.smt_root;
            m_tip_smt_root = smt_root;
            m_tip_smt_blockhash = tip->GetBlockHash();
        } else {
            if (!CanFlushToDisk()) {
                error = "failed flushing CoinsTip before UTXO export";
                return false;
            }
            CoinsTip().Flush();

            std::vector<lotus::v2::Coin> initial_coins;
            std::unique_ptr<CCoinsViewCursor> pcursor(CoinsDB().Cursor());
            if (!pcursor) {
                error = "failed opening CoinsDB cursor";
                return false;
            }
            while (pcursor->Valid()) {
                COutPoint key;
                ::Coin coin;
                if (pcursor->GetKey(key) && pcursor->GetValue(coin)) {
                    if (!coin.IsSpent() &&
                        !coin.GetTxOut().scriptPubKey.IsUnspendable()) {
                        initial_coins.push_back(LegacyCoinToV2Coin(key, coin));
                    }
                }
                pcursor->Next();
            }
            lotus::v2::SmtBatchUpdateParallel(smt_root, {}, initial_coins);
            m_tip_smt_root = smt_root;
            m_tip_smt_blockhash = tip->GetBlockHash();
            const uint64_t tip_height = static_cast<uint64_t>(tip->nHeight);
            const lotus::v2::Hash tip_root = lotus::v2::SmtRoot(smt_root);
            const lotus::v2::MonetaryState tip_monetary =
                ComputeMonetaryStateFromSmt(smt_root, tip_height);
            CacheFastSyncBlockState(tip->GetBlockHash(), smt_root, tip_monetary,
                                    tip_root, tip_height);
        }
    }

    // If pindex is an ancestor of the active tip, unwind blocks from Tip() down
    // to pindex using ReadBlock + ReadBlockUndo and SmtBatchUpdateParallel.
    const CBlockIndex *cur = tip;
    while (cur && cur != pindex) {
        if (cur->pprev) {
            auto parent_it =
                m_fast_sync_block_states.find(cur->pprev->GetBlockHash());
            if (parent_it != m_fast_sync_block_states.end()) {
                smt_root = parent_it->second.smt_root;
                cur = cur->pprev;
                continue;
            }
        }

        CBlock block;
        if (!m_blockman.ReadBlock(block, *cur)) {
            error = "failed reading block " + cur->GetBlockHash().ToString() +
                    " while unwinding UTXO state";
            return false;
        }
        CBlockUndo block_undo;
        if (cur->nHeight > 0 && !m_blockman.ReadBlockUndo(block_undo, *cur)) {
            error = "failed reading block undo " +
                    cur->GetBlockHash().ToString() +
                    " while unwinding UTXO state";
            return false;
        }
        if (cur->nHeight > 0 &&
            block_undo.vtxundo.size() + 1 != block.vtx.size()) {
            error = "inconsistent block undo size at " +
                    cur->GetBlockHash().ToString();
            return false;
        }

        std::unordered_set<COutPoint, SaltedOutpointHasher> created_in_block;
        std::vector<lotus::v2::Outpoint> unwind_erased;
        std::vector<lotus::v2::Coin> unwind_inserted;

        for (size_t tx_i = 0; tx_i < block.vtx.size(); ++tx_i) {
            const CTransaction &tx = *block.vtx[tx_i];
            const TxId txid = tx.GetId();
            for (size_t out_i = 0; out_i < tx.vout.size(); ++out_i) {
                if (tx.vout[out_i].scriptPubKey.IsUnspendable()) {
                    continue;
                }
                const COutPoint outpoint(txid, static_cast<uint32_t>(out_i));
                created_in_block.insert(outpoint);
                unwind_erased.push_back(OutPointToV2Outpoint(outpoint));
            }
        }

        for (size_t tx_i = 1; tx_i < block.vtx.size(); ++tx_i) {
            const CTransaction &tx = *block.vtx[tx_i];
            const CTxUndo &tx_undo = block_undo.vtxundo[tx_i - 1];
            if (tx_undo.vprevout.size() != tx.vin.size()) {
                error = "inconsistent tx undo input count";
                return false;
            }
            for (size_t in_i = 0; in_i < tx.vin.size(); ++in_i) {
                if (created_in_block.find(tx.vin[in_i].prevout) !=
                    created_in_block.end()) {
                    continue;
                }
                const ::Coin &spent = tx_undo.vprevout[in_i];
                if (spent.IsSpent() ||
                    spent.GetTxOut().scriptPubKey.IsUnspendable()) {
                    continue;
                }
                unwind_inserted.push_back(
                    LegacyCoinToV2Coin(tx.vin[in_i].prevout, spent));
            }
        }

        lotus::v2::SmtBatchUpdateParallel(smt_root, unwind_erased,
                                          unwind_inserted);
        cur = cur->pprev;
    }

    FastSyncBlockState state;
    state.smt_root = smt_root;
    state.height = static_cast<uint64_t>(pindex->nHeight);
    state.utxo_root = lotus::v2::SmtRoot(smt_root);
    state.monetary = ComputeMonetaryStateFromSmt(smt_root, state.height);

    state.authenticated_anchor = pindex->IsValid(BlockValidity::SCRIPTS) ||
        (m_fast_sync_pivot_base && pindex == m_fast_sync_pivot_base);
    CacheFastSyncBlockState(pindex->GetBlockHash(), smt_root, state.monetary,
                            state.utxo_root, state.height, state.authenticated_anchor);
    if (populate_utxo_set && smt_root) {
        PopulateUtxoSetFromSmt(smt_root, state.utxo);
    }
    out_state = std::move(state);
    error.clear();
    return true;
}

bool Chainstate::ActivateVerifiedFastSyncPivot(
    CBlockIndex *pivot_index, const lotus::v2::UtxoRootsMessage &roots_msg,
    const std::vector<lotus::v2::UtxoShardMessage> &shards,
    std::string &error) {
    AssertLockHeld(::cs_main);
    if (!IsSnapSyncEnabled()) {
        error = "snapsync / reverse sync is disabled (-snapsync=0 or -reversesync=0); using traditional sync";
        return false;
    }
    if (!pivot_index) {
        error = "null pivot block index";
        return false;
    }
    if (pivot_index->nStatus.isInvalid() ||
        (m_chain.Tip() && pivot_index->nChainWork < m_chain.Tip()->nChainWork)) {
        error = "invalid or lower-work snapshot pivot";
        return false;
    }
    if (m_mempool) {
        LOCK(m_mempool->cs);
        if (m_mempool->size() != 0) {
            error = "snapshot activation requires an empty mempool";
            return false;
        }
    }
    if (!CanFlushToDisk()) {
        error = "chainstate coins views not initialized";
        return false;
    }

    const lotus::v2::Hash expected_pivot_id =
        BlockHashToV2Hash(pivot_index->GetBlockHash());
    const std::optional<lotus::v2::Hash> expected_anchor =
        GetFastSyncStateAnchor(pivot_index->GetBlockHash());

    lotus::v2::UtxoSet verified_utxo;
    lotus::v2::MonetaryState verified_monetary;
    if (!lotus::v2::AssembleAndVerifyFastSyncPivot(
            expected_pivot_id, static_cast<uint64_t>(pivot_index->nHeight),
            expected_anchor, roots_msg, shards, verified_utxo,
            verified_monetary, error)) {
        return false;
    }

    // Validate the entire legacy representation before touching persistent state.
    try {
        for (const auto &c : verified_utxo.Coins()) {
            auto out = lotus::v2::LegacyTxOutput(c.output);
            if (c.creation_height == 0 || c.creation_height > uint64_t(pivot_index->nHeight) ||
                c.creation_parent_mtp != 0 || out.scriptPubKey.IsUnspendable()) {
                error = "invalid legacy pivot coin";
                return false;
            }
        }
    } catch (const std::exception &e) { error = e.what(); return false; }

    std::vector<std::pair<COutPoint, ::Coin>> replacement;
    replacement.reserve(verified_utxo.Coins().size());
    for (const auto &c : verified_utxo.Coins()) {
        replacement.emplace_back(V2OutpointToOutPoint(c.outpoint),
            ::Coin(lotus::v2::LegacyTxOutput(c.output), int32_t(c.creation_height), c.coinbase));
    }
    // Persist header identities first; one MDBX commit then installs coins,
    // best-block identity and a restart marker together. Never use partial
    // forward-connect batches to replace an unrelated snapshot state.
    CoinsTip().Flush();
    m_blockman.WriteBlockIndexDB();
    uint256 root_id;
    const auto verified_root = verified_utxo.Root();
    std::copy(verified_root.begin(), verified_root.end(), root_id.begin());
    CoinsDB().InstallFastSyncSnapshot(pivot_index->GetBlockHash(), root_id, replacement);
    ++m_deferred_fast_sync_generation;
    m_deferred_fast_sync_published = false;
    { auto reset = CoinsTip().CreateResetGuard(); }
    CoinsTip().SetBestBlock(pivot_index->GetBlockHash());

    m_chain.SetTip(*pivot_index);
    if (m_mempool) {
        LOCK(m_mempool->cs);
        // The pool was empty, so the tip move is all a policy is told: one
        // section, begun and ended here, marks it.
        m_mempool->Policy().BeginTipSection();
        m_mempool->Policy().EndTipSection(/*changed=*/true,
                                          pivot_index->GetBlockHash(),
                                          pivot_index->nHeight);
    }
    UpdateFastSyncPivotBase(pivot_index);
    m_chainman.RecalculateBestHeader();

    std::shared_ptr<const lotus::v2::SmtNode> pivot_smt;
    lotus::v2::SmtBatchUpdateParallel(pivot_smt, {}, verified_utxo.Coins());
    const uint64_t pivot_height = static_cast<uint64_t>(pivot_index->nHeight);
    const lotus::v2::Hash pivot_utxo_root = lotus::v2::SmtRoot(pivot_smt);

    m_tip_smt_root = pivot_smt;
    m_tip_smt_blockhash = pivot_index->GetBlockHash();
    m_reverse_peel_smt_root = pivot_smt;
    CacheFastSyncBlockState(pivot_index->GetBlockHash(), std::move(pivot_smt),
                            verified_monetary, pivot_utxo_root, pivot_height);

    m_reverse_peel_utxo = std::move(verified_utxo);
    m_earliest_verified_block = pivot_index;
    m_earliest_verified_height = pivot_index->nHeight;
    m_fast_sync_pivot_height = pivot_index->nHeight;
    m_peeled_blocks_count = 0;
    m_pending_undo_coin_checks.clear();
    m_reverse_checked_blocks.clear();
    m_fast_sync_active = (pivot_index->nHeight > 0);

    BlockValidationState flush_state;
    if (!FlushStateToDisk(flush_state, FlushStateMode::ALWAYS)) {
        error = flush_state.ToString(); return false;
    }
    node::PublishChainTipSnapshot(m_chainman, m_mempool);
    error.clear();
    return true;
}

bool Chainstate::PeelFastSyncBlock(
    const CBlock &block, CBlockIndex *pindex,
    const std::vector<lotus::v2::Coin> &spent_coins, std::string &error) {
    AssertLockHeld(::cs_main);
    if (!IsReverseSyncEnabled()) {
        error = "reverse sync is disabled (-reversesync=0 or -snapsync=0); using traditional sync";
        return false;
    }
    if (!m_fast_sync_active || !m_reverse_peel_utxo.has_value()) {
        error = "fast sync reverse peeling is not active";
        return false;
    }
    if (!pindex || pindex != m_earliest_verified_block ||
        pindex->nHeight != m_earliest_verified_height) {
        error = "block index does not match earliest_verified_height";
        return false;
    }
    if (pindex->nHeight <= 0 || !pindex->pprev) {
        error = "cannot reverse-peel genesis block";
        return false;
    }
    if (block.GetHash() != pindex->GetBlockHash()) {
        error = "block hash mismatch against pindex";
        return false;
    }

    BlockValidationState block_state;
    if (!CheckBlock(block, block_state, m_chainman.GetConsensus(),
                    BlockValidationOptions(m_chainman.GetConfig())
                        .withCheckPoW(true)
                        .withCheckMerkleRoot(true)) ||
        !ContextualCheckBlockHeader(block, block_state, m_blockman, m_chainman,
                                    pindex->pprev, pindex->Time()) ||
        !ContextualCheckBlock(block, block_state, m_chainman, pindex->pprev)) {
        error = "historical block validation failed: " + block_state.ToString();
        return false;
    }

    try {
        for (const auto &c : spent_coins) {
            auto out = lotus::v2::LegacyTxOutput(c.output);
            if (c.creation_height == 0 || c.creation_height > uint64_t(pindex->nHeight) ||
                c.creation_parent_mtp != 0 || out.scriptPubKey.IsUnspendable()) {
                error = "invalid legacy undo coin";
                return false;
            }
        }
    } catch (const std::exception &e) { error = e.what(); return false; }

    std::vector<lotus::v2::BlockCreatedOutput> block_outputs;
    std::vector<lotus::v2::Outpoint> block_spent_outpoints;
    std::vector<lotus::v2::Outpoint> smt_erased_outputs;
    std::set<COutPoint> created_in_block;
    std::unordered_map<COutPoint, lotus::v2::BlockCreatedOutput,
                       SaltedOutpointHasher>
        created_output_map;
    for (size_t tx_i = 0; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        const TxId txid = tx.GetId();
        for (size_t out_i = 0; out_i < tx.vout.size(); ++out_i) {
            if (tx.vout[out_i].scriptPubKey.IsUnspendable()) continue;
            const COutPoint outpoint(txid, static_cast<uint32_t>(out_i));
            lotus::v2::BlockCreatedOutput created{};
            created.outpoint = OutPointToV2Outpoint(outpoint);
            created.output = lotus::v2::LegacyStateOutput(tx.vout[out_i]);
            created.is_coinbase = tx.IsCoinBase();
            block_outputs.push_back(created);
            if (!tx.vout[out_i].scriptPubKey.IsUnspendable()) {
                created_in_block.insert(outpoint);
                smt_erased_outputs.push_back(created.outpoint);
                created_output_map.emplace(outpoint, std::move(created));
            }
        }
    }

    // Verify any pending cross-block undo coin checks scheduled for this block
    // height by higher peeled blocks before mutating any state.
    const uint64_t current_height_u64 = static_cast<uint64_t>(pindex->nHeight);
    auto pending_it = m_pending_undo_coin_checks.find(current_height_u64);
    if (pending_it != m_pending_undo_coin_checks.end()) {
        for (const lotus::v2::Coin &expected_coin : pending_it->second) {
            const COutPoint expected_outpoint =
                V2OutpointToOutPoint(expected_coin.outpoint);
            auto found_it = created_output_map.find(expected_outpoint);
            if (found_it == created_output_map.end() ||
                !(found_it->second.output == expected_coin.output) ||
                found_it->second.is_coinbase != expected_coin.coinbase) {
                error =
                    "cross-block undo coin creation_height/output mismatch against creating block";
                return false;
            }
        }
    }

    std::vector<COutPoint> all_inputs;
    std::vector<COutPoint> prior_inputs;
    for (size_t tx_i = 1; tx_i < block.vtx.size(); ++tx_i) {
        const CTransaction &tx = *block.vtx[tx_i];
        for (const CTxIn &txin : tx.vin) {
            all_inputs.push_back(txin.prevout);
            block_spent_outpoints.push_back(OutPointToV2Outpoint(txin.prevout));
            if (created_in_block.count(txin.prevout) == 0) {
                prior_inputs.push_back(txin.prevout);
            }
        }
    }

    // Build an isolated CCoinsViewCache containing all prior-block spent coins
    // so we can run full CheckTxInputs + VerifyScript on every transaction in
    // the block before mutating the reverse-peel UTXO state.
    CCoinsView dummy_base;
    CCoinsViewCache peel_coins_view(&dummy_base);
    std::vector<lotus::v2::Coin> prior_spent_v2_coins;
    if (spent_coins.size() == prior_inputs.size()) {
        prior_spent_v2_coins.reserve(prior_inputs.size());
        for (size_t i = 0; i < prior_inputs.size(); ++i) {
            const lotus::v2::Coin &v2_c = spent_coins[i];
            if (!(v2_c.outpoint == OutPointToV2Outpoint(prior_inputs[i]))) {
                error = "undo prior spent coin outpoint mismatch";
                return false;
            }
            if (v2_c.creation_height >= current_height_u64) {
                error = "undo prior spent coin creation_height >= block height";
                return false;
            }
            prior_spent_v2_coins.push_back(v2_c);
            ::Coin legacy_c(lotus::v2::LegacyTxOutput(v2_c.output),
                            static_cast<int32_t>(v2_c.creation_height),
                            v2_c.coinbase);
            peel_coins_view.AddCoin(prior_inputs[i], std::move(legacy_c),
                                    /*possible_overwrite=*/true);
        }
    } else if (spent_coins.size() == all_inputs.size()) {
        for (size_t i = 0; i < all_inputs.size(); ++i) {
            const lotus::v2::Coin &v2_c = spent_coins[i];
            if (!(v2_c.outpoint == OutPointToV2Outpoint(all_inputs[i]))) {
                error = "undo spent coin outpoint mismatch";
                return false;
            }
            if (created_in_block.count(all_inputs[i]) == 0) {
                if (v2_c.creation_height >= current_height_u64) {
                    error =
                        "undo prior spent coin creation_height >= block height";
                    return false;
                }
                prior_spent_v2_coins.push_back(v2_c);
                ::Coin legacy_c(lotus::v2::LegacyTxOutput(v2_c.output),
                                static_cast<int32_t>(v2_c.creation_height),
                                v2_c.coinbase);
                peel_coins_view.AddCoin(all_inputs[i], std::move(legacy_c),
                                        /*possible_overwrite=*/true);
            }
        }
    } else {
        error = "undo spent coins count mismatch";
        return false;
    }

    std::optional<lotus::v2::Hash> expected_parent_anchor =
        GetFastSyncStateAnchor(pindex->pprev->GetBlockHash());
    if (!expected_parent_anchor.has_value() && pindex->pprev->nHeight == 0) {
        expected_parent_anchor =
            ComputeGenesisUtxoRoot(m_chainman.GetParams().GenesisBlock());
    }

    auto verified_parent_utxo = *m_reverse_peel_utxo;
    lotus::v2::Hash parent_utxo_root{};
    if (!lotus::v2::VerifyAndPeelReverseBlock(
            static_cast<uint64_t>(pindex->nHeight), /*parent_mtp=*/0,
            block_outputs, block_spent_outpoints, spent_coins,
            verified_parent_utxo, expected_parent_anchor, parent_utxo_root,
            error)) {
        return false;
    }

    // A root match proves the transferred bytes, not ABC script/UTXO validity.
    // Reconstruct the parent view and run the same consensus transition as
    // ordinary forward validation, including CTOR, sequence locks and sigchecks.
    CCoinsView parent_base;
    CCoinsViewCache parent_view(&parent_base);
    try {
        for (const auto &c : verified_parent_utxo.Coins()) {
            if (c.creation_height >= current_height_u64 ||
                c.creation_height > uint64_t(std::numeric_limits<int32_t>::max()) ||
                c.creation_height == 0) {
                error = "invalid historical coin creation height";
                return false;
            }
            auto out = lotus::v2::LegacyTxOutput(c.output);
            if (out.scriptPubKey.IsUnspendable()) {
                error = "unspendable output in historical UTXO set";
                return false;
            }
            parent_view.AddCoin(V2OutpointToOutPoint(c.outpoint),
                ::Coin(std::move(out), int32_t(c.creation_height), c.coinbase), false);
        }
    } catch (const std::exception &e) {
        error = e.what();
        return false;
    }
    parent_view.SetBestBlock(pindex->pprev->GetBlockHash());
    BlockValidationState full_state;
    if (!ConnectBlock(block, full_state, pindex, parent_view,
            BlockValidationOptions(m_chainman.GetConfig()), nullptr,
            /*fJustCheck=*/true, /*force_script_checks=*/true)) {
        error = "historical ConnectBlock failed: " + full_state.ToString();
        return false;
    }

    // Construct the ordinary on-disk undo record from the authenticated prior
    // coins and deterministic intra-block outputs after full validation.
    CBlockUndo block_undo;
    block_undo.vtxundo.resize(block.vtx.size() - 1);
    for (size_t tx_i = 1; tx_i < block.vtx.size(); ++tx_i) {
        for (const auto &in : block.vtx[tx_i]->vin) {
            auto created = created_output_map.find(in.prevout);
            if (created != created_output_map.end()) {
                block_undo.vtxundo[tx_i - 1].vprevout.emplace_back(
                    lotus::v2::LegacyTxOutput(created->second.output),
                    pindex->nHeight, created->second.is_coinbase);
            } else {
                const auto *coin = verified_parent_utxo.Find(OutPointToV2Outpoint(in.prevout));
                assert(coin);
                block_undo.vtxundo[tx_i - 1].vprevout.emplace_back(
                    lotus::v2::LegacyTxOutput(coin->output),
                    int32_t(coin->creation_height), coin->coinbase);
            }
        }
    }

    if (!pindex->nStatus.hasData()) {
        FlatFilePos block_pos = m_blockman.WriteBlock(block, pindex->nHeight);
        if (block_pos.IsNull()) { error = "failed writing historical block"; return false; }
        m_chainman.ReceivedBlockTransactions(block, pindex, block_pos);
    }
    if (!pindex->nStatus.hasUndo() && pindex->nHeight > 0) {
        BlockValidationState undo_state;
        if (!m_blockman.WriteBlockUndo(block_undo, undo_state, *pindex)) {
            error = "failed writing historical undo: " + undo_state.ToString();
            return false;
        }
    }

    // Creation provenance is resolved by lower blocks. Do not claim complete
    // script validation while any transferred input provenance remains pending.
    if (pending_it != m_pending_undo_coin_checks.end()) m_pending_undo_coin_checks.erase(pending_it);
    for (const auto &c : prior_spent_v2_coins) m_pending_undo_coin_checks[c.creation_height].push_back(c);
    *m_reverse_peel_utxo = std::move(verified_parent_utxo);
    m_reverse_checked_blocks.push_back(pindex);
    m_blockman.m_dirty_blockindex.insert(pindex);

    lotus::v2::SmtBatchUpdateParallel(m_reverse_peel_smt_root,
                                      smt_erased_outputs,
                                      prior_spent_v2_coins);
    const uint64_t parent_height = static_cast<uint64_t>(pindex->pprev->nHeight);
    const lotus::v2::MonetaryState parent_monetary =
        ComputeMonetaryStateFromSmt(m_reverse_peel_smt_root, parent_height);
    CacheFastSyncBlockState(pindex->pprev->GetBlockHash(),
                            m_reverse_peel_smt_root, parent_monetary,
                            parent_utxo_root, parent_height, false);

    m_earliest_verified_block = pindex->pprev;
    m_earliest_verified_height = pindex->pprev->nHeight;
    ++m_peeled_blocks_count;
    // Until input provenance reaches genesis, this remains a provisional
    // reconstruction. Keep the authenticated pivot as the reorg floor.
    if (m_earliest_verified_height == 0) UpdateFastSyncPivotBase(nullptr);

    const int max_peel_blocks = GetFastSyncMaxPeelBlocks();
    if (m_earliest_verified_height == 0) {
        assert(m_pending_undo_coin_checks.empty());
        for (auto *verified : m_reverse_checked_blocks) {
            verified->RaiseValidity(BlockValidity::SCRIPTS);
            m_blockman.m_dirty_blockindex.insert(verified);
        }
        m_reverse_checked_blocks.clear();
        m_blockman.WriteBlockIndexDB();
        CoinsDB().ClearFastSyncSnapshot();
    }
    if (m_earliest_verified_height == 0 ||
        (max_peel_blocks > 0 && m_peeled_blocks_count >= max_peel_blocks)) {
        m_fast_sync_active = false;
        m_reverse_peel_utxo.reset();
        m_reverse_peel_smt_root.reset();
        // Retain unresolved provenance when stopping at a shallow horizon.
    }

    node::PublishChainTipSnapshot(m_chainman, m_mempool);
    error.clear();
    return true;
}
