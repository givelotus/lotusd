// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MINING_POOL_H
#define BITCOIN_NODE_MINING_POOL_H

#include <consensus/amount.h>
#include <lotus_v2/header.h>
#include <node/pool_payout.h>
#include <util/fs.h>
#include <primitives/block.h>
#include <primitives/blockhash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <sync.h>
#include <uint256.h>
#include <univalue.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

class ArgsManager;
class Config;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace node {
struct MiningTemplateSnapshot;
struct NodeContext;
} // namespace node

class ChainstateManager;

namespace lotus::v2::node {

static constexpr bool DEFAULT_MINING_POOL_ENABLED = true;
/** The pool's default fee, as -poolfeepercent takes it. */
static constexpr const char *DEFAULT_POOL_FEE_PERCENT = "5";
static constexpr int64_t DEFAULT_POOL_TARGET_SPACING_SEC = 5;
static constexpr int64_t DEFAULT_POOL_RATE_LIMIT_WINDOW_MS = 60'000;
static constexpr size_t DEFAULT_POOL_RATE_LIMIT_MAX_REQUESTS = 240;
static constexpr size_t DEFAULT_POOL_RATE_LIMIT_MAX_BUCKETS = 50'000;

/**
 * Bounded per-peer sliding-window HTTP rate limiter for the built-in pool.
 * Returns 0 when admitted, or a positive Retry-After duration in seconds.
 */
class PoolRateLimiter {
public:
    explicit PoolRateLimiter(
        int64_t window_ms = DEFAULT_POOL_RATE_LIMIT_WINDOW_MS,
        size_t max_requests = DEFAULT_POOL_RATE_LIMIT_MAX_REQUESTS,
        size_t max_buckets = DEFAULT_POOL_RATE_LIMIT_MAX_BUCKETS)
        : m_window_ms(window_ms), m_max_requests(max_requests),
          m_max_buckets(max_buckets) {}

    int64_t CheckAndRecord(const std::string &peer_key, int64_t now_ms);
    void Reset();

private:
    struct Bucket {
        std::deque<int64_t> timestamps;
        std::list<std::string>::iterator lru_it;
    };

    int64_t m_window_ms;
    size_t m_max_requests;
    size_t m_max_buckets;
    mutable std::mutex m_mutex;
    std::list<std::string> m_lru;
    std::unordered_map<std::string, Bucket> m_buckets;
};
/**
 * How long the pool keeps a job after handing it out. A worker is kept, and
 * counted in the pool's statistics, while it has a kept job. Two minutes
 * outlasts a long poll (at most 60 seconds) and a block interval.
 */
static constexpr int64_t POOL_RECENT_MS = 120'000;
/**
 * The jobs kept for one worker: its newest, at most this many once it has
 * an accepted share, and its newest alone before.
 */
static constexpr size_t POOL_WORKER_JOBS = 8;
/** A share's time may be at most this many seconds after its job's time. */
static constexpr uint64_t POOL_TIME_ROLL_SEC = 60;
/** The shares one job takes; it is counted with room for this many. */
static constexpr size_t POOL_JOB_SHARES = 64;
/** The memory the pool's jobs may hold, with their shares, in bytes. */
static constexpr size_t POOL_MAX_JOB_BYTES = size_t{64} << 20;
/** At most this many workers are remembered at once, by ids this long. */
static constexpr size_t POOL_MAX_WORKERS = 16384;
static constexpr size_t POOL_MAX_WORKER_ID_SIZE = 128;
/** The largest share submission /pool/submit reads. */
static constexpr size_t POOL_MAX_SUBMIT_BODY = 4096;
/**
 * The longest message a worker may have written into its job's coinbase. A
 * pool rule, not a consensus one: the job pays fewer workers when that is
 * what it takes to make room for one this long.
 */
static constexpr size_t POOL_MAX_MESSAGE_BYTES = 1024;
/** A share's weight is its difficulty in units of 1/65536. */
static constexpr uint64_t POOL_SHARE_WEIGHT_UNIT = 65536;
/** Unpaid shares are written to disk no more often than this. */
static constexpr int64_t POOL_UNPAID_SAVE_INTERVAL_MS = 30'000;
/**
 * A worker's hash rate is measured over this many of the last periods this
 * long, the one now running included: ten minutes. Vardiff can leave minutes
 * between two shares, and over one minute the figure would mostly be chance.
 */
static constexpr int64_t POOL_HASHRATE_PERIOD_MS = 10'000;
static constexpr int64_t POOL_HASHRATE_PERIODS = 60;

/**
 * A job the pool has handed out to one worker, kept as POOL_RECENT_MS and
 * POOL_WORKER_JOBS allow.
 */
struct PoolJob {
    uint64_t job_id{0};
    uint64_t template_id{0};
    //! The worker it was handed out to, and the share target it was
    //! handed out with: the worker's then, or the network target if that
    //! is easier. Its shares are judged against it and weigh what it says.
    std::string worker_key;
    uint256 share_target;
    int64_t issued_ms{0};
    CBlockHeader header_134;
    CTransactionRef coinbase_tx;
    //! Shared by the jobs built from one template.
    std::shared_ptr<const std::vector<CTransactionRef>> template_txs;
    lotus::v2::Hash subtree_a_root{};
    lotus::v2::Hash body_hash{};
    BlockHash parent_id{BlockHash()};
    uint32_t nBits{0};
    uint256 network_target;
    int64_t created_time{0};
    uint64_t block_size{0};
    Amount block_reward{Amount::zero()};
    // Immutable economics committed by this job's coinbase/header.
    uint16_t operator_fee_bps{0};
    std::string operator_address;
    Amount operator_commission{Amount::zero()};
    Amount worker_reward{Amount::zero()};
    //! The unpaid work a block of this job pays for, and what it drops.
    std::vector<PoolWork> work;
    bool block_sealed{false};
    //! The time and nonce of each share it has taken. No other job has its
    //! header (its coinbase names it), so these are all its work.
    std::vector<std::pair<uint64_t, uint64_t>> shares;
    //! What the job counts towards POOL_MAX_JOB_BYTES, besides its template.
    size_t bytes{0};
};

/**
 * Per-worker state tracked by the built-in mining pool.
 */
struct PoolWorker {
    std::string worker_id;
    uint32_t nonce_prefix{0};
    CTxOut payout;
    bool is_newsletter_subscriber{false};
    uint256 share_target;
    uint64_t accepted_shares{0};
    uint64_t rejected_shares{0};
    uint64_t blocks_found{0};
    double cumulative_work{0.0};
    double newsletter_credits_usd_cents{0.0};
    //! When its last share was accepted; 0 before its first.
    int64_t last_share_time_ms{0};
    //! When its last current-target share was accepted for vardiff timing.
    int64_t last_vardiff_share_time_ms{0};
    std::deque<int64_t> recent_share_intervals_ms;
    //! When its hash rate began to be measured: at its first share, whose own
    //! work is not counted, being found before then.
    std::optional<int64_t> measured_since_ms;
    //! The expected hashes of the shares accepted since, summed by period
    //! (the time divided by POOL_HASHRATE_PERIOD_MS), oldest first: the
    //! periods with a share, of the last POOL_HASHRATE_PERIODS at that share.
    struct PeriodWork {
        int64_t period{0};
        double expected_hashes{0.0};
    };
    std::vector<PeriodWork> recent_work;
    //! Its kept jobs, oldest first.
    std::deque<uint64_t> jobs;
};

/**
 * Result of submitting a share to the built-in mining pool.
 */
struct ShareSubmissionResult {
    bool accepted{false};
    std::string reason;
    bool block_found{false};
    BlockHash block_hash{BlockHash()};
    BlockHash share_hash{BlockHash()};
    uint256 share_target;
    uint64_t accepted_shares{0};
    uint64_t rejected_shares{0};
    double newsletter_credits_usd_cents{0.0};
    bool subscription_unlocked{false};

    UniValue ToUniValue() const;
};

/**
 * A job could not be built for the chain as it is this instant: there is no
 * valid template yet, or a block arrived after the template was taken.
 * Nothing is wrong with the request; the caller should ask again.
 */
class MiningJobRetry : public std::runtime_error {
public:
    MiningJobRetry() : std::runtime_error("Mining template snapshot unavailable") {}
    explicit MiningJobRetry(const std::string &why) : std::runtime_error(why) {}
};

/**
 * The node is in initial sync, so no job is handed out
 * (::node::MayHandOutBlockTemplate). The caller should ask again later.
 */
class MiningInitialSync : public std::runtime_error {
public:
    MiningInitialSync()
        : std::runtime_error(
              "The node is in initial sync and waiting for blocks") {}
};

/**
 * Built-in non-custodial HTTP/SSE Mining Pool & Newsletter Hashpower
 * Paywall Engine for lotusd.
 */
class MiningPoolManager {
public:
    MiningPoolManager();
    ~MiningPoolManager();

    /** Exact floor commission; rejects negative amounts or bps above 10000. */
    static Amount OperatorCommission(Amount miner_slice, uint16_t bps);

    /**
     * Whether a change of the mempool alone is reason to assemble the pool's
     * template again (see AssembledTemplate): at once while a build is
     * cheap, and otherwise only when twenty times the last build's duration
     * has passed since it, so that assembling for the pool holds the chain
     * lock for a twentieth of the time at most, however fast transactions
     * arrive. A new tip or a change of what a Snowstorm host froze never
     * waits for this.
     */
    static bool AssembleAgainForMempool(std::chrono::microseconds since_built,
                                        std::chrono::microseconds build_took);
    /** Parse 0..100 percent with at most two decimal places, exactly. */
    static uint16_t ParseOperatorFeePercent(const std::string &percent);

    /**
     * Configure pool settings from CLI/config arguments, and read the
     * unpaid shares from unpaid_path. A file that cannot be used throws.
     * Blocks held when the pool last stopped are read from beside it
     * (HELD_BLOCKS_DIRNAME). Without a path both are kept in memory only; a
     * node always gives one (PoolUnpaidPath).
     */
    void Configure(const ArgsManager &args, const Config &config,
                   const fs::path &unpaid_path = {});

    /** Reset all pool state (jobs, workers, unpaid shares). Useful for tests. */
    void Reset();

    /** Return whether the built-in mining pool is enabled. */
    bool IsEnabled() const;

    /** Reject new node-dependent work, then drain accepted work before
     * teardown. */
    void Interrupt();
    void Stop();

    /**
     * Register or retrieve a worker and build a current V2 mining job.
     *
     * A nonempty `message` (any bytes) of at most POOL_MAX_MESSAGE_BYTES is
     * pushed into the job's coinbase data after the job's tag, so a block
     * found on the job carries it. When the payouts leave too little room
     * under the coinbase bounds consensus sets
     * (lotus::v2::MAX_COINBASE_DATA_BYTES, lotus::v2::MAX_COINBASE_BYTES),
     * the job pays fewer workers: the payout rule (ComputePoolSettlement)
     * with just enough fewer worker outputs. Those it leaves out keep their
     * unpaid work. A longer message is left out and the job handed out
     * without it. The reply says whether it went in ("message_included")
     * and the most it may be ("message_max_bytes").
     */
    UniValue GetMiningJobJSON(const Config &config, ::node::NodeContext &node,
                              const std::string &worker_id,
                              PoolJob *out_job = nullptr,
                              PoolWorker *out_worker = nullptr,
                              const std::string &message = {});

    /**
     * Push `message` into the coinbase's data if both coinbase bounds still
     * hold with it; returns whether it did. Nothing changes if not.
     */
    static bool AppendCoinbaseMessage(CMutableTransaction &coinbase,
                                      Span<const uint8_t> message);

    /** Format a job JSON string as an SSE `event: job\ndata: ...\n\n` frame. */
    static std::string FormatSSEJobEvent(const UniValue &job_json);

    /**
     * Validate a submitted share, record it unpaid and update vardiff. A
     * share that is a block is submitted at once if the real time target
     * (GetRTTWorkRequiredForBlock) allows it, and held if not: see
     * ReleaseHeldBlock, which every share submission also runs.
     */
    ShareSubmissionResult SubmitShare(const Config &config,
                                      ::node::NodeContext &node,
                                      uint64_t job_id,
                                      const std::string &worker_id,
                                      std::optional<uint64_t> nTime,
                                      uint64_t nNonce);

    /**
     * Submit the held block once the real time target has grown to its
     * hash, and drop it if the chain's tip is no longer its parent. A block
     * from before a restart also waits while the chain is still below its
     * height. The node calls this once a second; a held block waits for nothing else.
     * It also takes note of the tip and forgets what the pool no longer
     * keeps (ForgetLocked).
     */
    void ReleaseHeldBlock(::node::NodeContext &node);

    /**
     * Run ReleaseHeldBlock once a second, on a thread of the pool's own,
     * until the pool is interrupted. Submitting a block can wait for the
     * validation queue, which only the scheduler's thread serves, so that
     * thread never submits one.
     */
    void StartReleasing(::node::NodeContext &node);

    //! A file for each held block, named by its hash.
    static constexpr const char *HELD_BLOCKS_DIRNAME = "pool_held_blocks";

    //! Where a held block is on its way to the chain (SetHeldBlockHook).
    enum class HeldPoint { FOUND, SAVED, RECORDED, SUBMITTED };
    /** Called at each point with no lock held. Only tests set it, before the
     * pool has a block: throwing from it leaves the files as a crash would. */
    void SetHeldBlockHook(std::function<void(HeldPoint)> hook) {
        m_held_hook = std::move(hook);
    }

    /** Return overall pool statistics as a UniValue JSON object. */
    UniValue GetPoolInfoJSON();

    /** Return statistics for a specific worker (or combined stats). */
    UniValue GetWorkerStatsJSON(const std::string &worker_id);

    /** Explicitly override a worker's share target (useful for testing). */
    void SetWorkerShareTarget(const std::string &worker_id,
                              const uint256 &target,
                              const Config &config);

    /** Override target spacing in seconds for vardiff. */
    void SetTargetSpacingSec(int64_t spacing_sec);

    /**
     * Bring the unpaid shares in line with the active chain
     * (ReconcilePoolUnpaid). Jobs, found blocks and the statistics RPCs
     * call it; shares are taken and put back nowhere else.
     * @return the tip of the chain they were brought in line with
     */
    BlockHash SyncUnpaid(ChainstateManager &chainman);

    /** A copy of the unpaid shares and the pool's recent blocks. */
    PoolUnpaidState GetUnpaid() const;

    /** Check and record an HTTP pool request from peer_key. Returns 0 if
     * allowed, or Retry-After seconds (>= 1) if rate-limited. */
    int64_t CheckHTTPRequestRateLimit(const std::string &peer_key,
                                      int64_t now_ms = 0);

private:
    // A request retains its NodeContext dependencies until its operation ends.
    // Never wait for operations or acquire cs_main while holding m_mutex.
    class Operation {
    public:
        explicit Operation(MiningPoolManager &pool);
        ~Operation();
        Operation(const Operation &) = delete;
        Operation &operator=(const Operation &) = delete;

    private:
        MiningPoolManager &m_pool;
    };
    /**
     * The template jobs are built from while the block assembler builds this
     * node's templates (::node::AssemblerBuildsTemplates): what
     * CreateNewBlock builds on the tip, from the overlay a Snowstorm host
     * froze. It is built again at once when the tip or what the host froze
     * changes, and when the mempool changes as AssembleAgainForMempool allows.
     */
    std::shared_ptr<const ::node::MiningTemplateSnapshot>
    AssembledTemplate(const Config &config, ::node::NodeContext &node,
                      ChainstateManager &chainman);
    struct AssembledTemplateCache;
    //! Guards m_assembled; taken with cs_main held, never the other way.
    std::mutex m_assembled_mutex;
    std::shared_ptr<AssembledTemplateCache> m_assembled;
    //! Held for the whole of SyncUnpaid, before cs_main and m_mutex.
    std::mutex m_unpaid_sync_mutex;
    mutable std::mutex m_mutex;
    std::condition_variable m_drained;
    //! Runs ReleaseHeldBlock each second (StartReleasing); woken to stop.
    std::thread m_releaser;
    std::condition_variable m_release_wake;
    size_t m_active_operations{0};
    bool m_stopping{false};
    uint256 m_initial_share_target;
    bool m_configured{false};
    bool m_enabled{DEFAULT_MINING_POOL_ENABLED};
    uint16_t m_operator_fee_bps{0};
    std::string m_pool_address_arg;
    std::optional<CTxOut> m_fallback_payout;
    //! Where the pool's fee is paid, and that destination's address.
    std::optional<CTxOut> m_fee_payout;
    std::string m_fee_address;
    std::string m_payout_error;
    int64_t m_target_spacing_sec{DEFAULT_POOL_TARGET_SPACING_SEC};

    const Config *m_config{nullptr};
    //! The terms of the last job built: its worker reward, how many worker
    //! outputs its coinbase had room for and its dust limit. Statistics
    //! use them to say what the next block would pay.
    struct JobTerms {
        Amount worker_reward;
        size_t max_worker_outputs;
        Amount dust;
    };
    std::optional<JobTerms> m_last_job_terms;
    //! The parent of the last job on which a message left room for fewer
    //! worker outputs, and the fewest that any job on that parent had. A
    //! block found on such a job pays fewer workers than the terms above.
    std::optional<std::pair<BlockHash, size_t>> m_fewest_worker_outputs;
    /**
     * What a block found now pays on those terms: the payout rule
     * (ComputePoolSettlement) on the unpaid shares. When the rule pays
     * nobody, the worker asking is paid the worker reward.
     * @param work the unpaid work that the block takes
     */
    std::vector<PoolPayment>
    NextPaymentsLocked(const JobTerms &terms, const PoolPayee &asking,
                       std::vector<PoolWork> *work = nullptr) const;

    PoolUnpaidState m_unpaid;
    fs::path m_unpaid_path;
    //! Whether m_unpaid has changed since it was written, and when it was.
    mutable bool m_unpaid_dirty{false};
    mutable int64_t m_unpaid_saved_ms{0};
    void SaveUnpaidLocked() const;

    /**
     * A block the pool has found that the real time target does not allow
     * yet. Nodes park a block whose hash is above that target when they
     * receive it, and the target only grows as time passes since the
     * parent, so the block is kept until the target reaches its hash.
     * Its shares are unpaid work like any others; it has no record among
     * the pool's blocks until it is submitted. It is saved to a file before
     * it waits, so that it outlives the process.
     */
    struct HeldBlock : PoolHeldBlock {
        BlockHash hash;
        //! The job it was found on; 0 for a block from before a restart.
        uint64_t job_id{0};
        //! Whether it was saved, or could not be.
        bool saved{false};
        //! Seconds to the next try after the node could not take it.
        int64_t retry_pause{1};
        //! Why it could not, each reason logged once.
        std::set<std::string> refusals;
    };
    //! The held blocks' files. Only the thread that has m_releasing set writes
    //! them, without m_mutex.
    fs::path m_held_dir;
    fs::path HeldPath(const BlockHash &hash) const;
    void ForgetHeldFile(const BlockHash &hash) const;
    std::function<void(HeldPoint)> m_held_hook;
    void AtHeldPoint(HeldPoint point) const {
        if (m_held_hook) m_held_hook(point);
    }
    //! The one block held since the start: the lowest hash found on the
    //! newest tip.
    std::optional<HeldBlock> m_held;
    //! The blocks from before the start, lowest first. Only the thread that
    //! has m_releasing set changes them, under m_mutex.
    std::vector<HeldBlock> m_restored;
    //! Saved blocks that a better one took the place of in m_held.
    std::vector<BlockHash> m_replaced;
    //! Submitted blocks, whose files are kept until no crash can take the
    //! blocks back.
    std::vector<std::pair<int, BlockHash>> m_submitted;
    //! A thread is deciding on or submitting held blocks.
    bool m_releasing{false};
    /** Keep `block` if it is a better block to hold than the one held: of
     * two on the same parent the lower hash, which the target reaches
     * first; otherwise the one of the later job, built on the later tip. */
    void HoldBlockLocked(HeldBlock &&block);
    /**
     * Submit a held block, or drop it. Only for the thread that has
     * m_releasing set.
     * @param[out] on_chain the block, if it is now on the active chain
     * @return false if the block still waits
     */
    bool HandleHeld(::node::NodeContext &node, HeldBlock &held,
                    bool sync_queue, std::optional<BlockHash> &on_chain);
    /**
     * What ReleaseHeldBlock does, for a caller that is already an
     * Operation.
     * @param sync_queue wait for the validation queue after a block is
     *        submitted, for a caller that answers with the block
     * @param releasing the caller has already set m_releasing, under the
     *        lock in which it held a block, and so releases it itself
     * @return the block submitted that is now on the active chain
     */
    std::optional<BlockHash> ReleaseHeld(::node::NodeContext &node,
                                         bool sync_queue,
                                         bool releasing = false);

    uint64_t m_next_job_id{1};
    uint32_t m_next_nonce_prefix{1};
    //! Drawn when the pool starts, and in each job's coinbase with the job's
    //! id: no two jobs have the same header, before a restart or after.
    uint64_t m_coinbase_salt{0};
    //! Kept jobs by id, which is the order they were handed out in.
    std::map<uint64_t, PoolJob> m_jobs;
    /**
     * Kept jobs in the order the pool forgets them when it has no room:
     * by when their worker's last share was accepted, the jobs of workers
     * with none first, then by id. A job asked for without work never
     * takes the place of a job of a worker that has done work.
     */
    std::set<std::pair<int64_t, uint64_t>> m_job_order;
    std::unordered_map<std::string, PoolWorker> m_workers;
    //! The kept jobs of the workers without an accepted share, by whom the
    //! worker pays, and the payees by how many they have, most first, then
    //! by the first of them handed out: negated count and job, to payee.
    std::map<PoolPayee, std::set<uint64_t>> m_idle_jobs;
    std::map<std::pair<size_t, uint64_t>, PoolPayee> m_idle_rank;
    //! The transactions of the templates kept jobs were built from, by the
    //! root that commits to them, and how many kept jobs use each.
    struct TemplateTxs {
        std::shared_ptr<const std::vector<CTransactionRef>> txs;
        size_t jobs{0};
    };
    std::map<lotus::v2::Hash, TemplateTxs> m_template_txs;
    //! The memory of the kept jobs, their shares and their templates.
    size_t m_job_bytes{0};
    //! The chain's tip as the pool last saw it, written only with cs_main
    //! held: by SyncUnpaid, which every job runs, each second
    //! (ReleaseHeldBlock), and when one of its blocks joins the chain. A
    //! share is taken only for a job on it, and taking a share never waits
    //! for cs_main.
    BlockHash m_tip;
    /**
     * Forget a job, and its template once no kept job uses it, and its
     * worker once it has no kept job.
     */
    void EraseJobLocked(std::map<uint64_t, PoolJob>::iterator it);
    /**
     * Forget what the pool no longer keeps, the one place it is done,
     * before every job, share and statistic and after each job is made:
     * jobs handed out more than POOL_RECENT_MS ago, and while their memory
     * passes POOL_MAX_JOB_BYTES, the first jobs of m_job_order: after a
     * job is made for a worker of `asking`, the jobs JobWithoutShareLocked
     * names first.
     */
    void ForgetLocked(int64_t now_ms, const PoolPayee *asking = nullptr);
    /** Keep m_idle_jobs and m_idle_rank as a job of a worker without an
     * accepted share is kept (`idle`) or no longer is. */
    void SetIdleJobLocked(const PoolWorker &worker, uint64_t job_id,
                          bool idle);
    /**
     * The job the pool forgets to make room for a new worker of `asking`,
     * whose job is kept already if `joined`: of the jobs of workers
     * without an accepted share, the one handed out first among those of
     * the payee with the most. A payee that makes up worker names so has
     * the most and gives up its own; one name of each of many payees
     * leaves no payee to tell from another, and the first handed a job
     * goes. None if there is no such job.
     */
    std::optional<uint64_t> JobWithoutShareLocked(const PoolPayee &asking,
                                                  bool joined) const;
    /** Keep the worker's jobs in m_job_order by its last accepted share,
     * which was `before`. */
    void ReorderJobsLocked(const PoolWorker &worker, int64_t before);

    uint64_t m_total_accepted_shares{0};
    uint64_t m_total_rejected_shares{0};
    uint64_t m_blocks_found{0};
    double m_total_work{0.0};

    PoolWorker &GetOrCreateWorkerLocked(const std::string &worker_id,
                                        const Config &config);
    CTxOut ResolveWorkerPayoutLocked(const std::string &worker_id,
                                            const Config &config,
                                            bool &is_newsletter_out) const;
    CTxOut GetFallbackPayoutLocked() const;
    static uint256 GetInitialShareTarget(const Consensus::Params &params);
    static uint64_t ShareWeight(const uint256 &share_target,
                                const uint256 &pow_limit);
    friend struct PoolDifficultyTest;
    void RecordShareWorkLocked(PoolWorker &worker,
                               const uint256 &job_share_target,
                               int64_t now_ms);
    void UpdateVarDiffLocked(PoolWorker &worker,
                             const uint256 &job_share_target,
                             const uint256 &network_target, int64_t now_ms,
                             const Consensus::Params &params);
    /**
     * The worker's hash rate as of now: the work of its shares in the last
     * POOL_HASHRATE_PERIODS over all of that time, however long ago the last
     * share was, or over the time since its first share while that is
     * shorter.
     */
    double EstimateWorkerHashrateLocked(const PoolWorker &worker,
                                        int64_t now_ms) const;
    /**
     * The sum of the workers' hash rates, added up at most once a second:
     * it takes milliseconds for POOL_MAX_WORKERS, any of which may ask.
     */
    double PoolHashrateLocked(int64_t now_ms);
    double m_hashrate{0.0};
    std::optional<int64_t> m_hashrate_time_ms;
    PoolRateLimiter m_http_rate_limiter;
};

} // namespace lotus::v2::node

namespace node {
using lotus::v2::node::MiningPoolManager;

/** Startup/shutdown run serially; publication and handler acquisition are
 * atomic. */
std::shared_ptr<MiningPoolManager> GetMiningPool(const NodeContext &node);
/** Where a node keeps its pool's unpaid shares. */
fs::path PoolUnpaidPath(const ArgsManager &args);
/**
 * A pool set up from the node's options and its file of unpaid shares, not
 * yet running; null if the node does not run one. Throws on an option or a
 * file it cannot use.
 */
std::shared_ptr<MiningPoolManager> ConfigureMiningPool(const NodeContext &node,
                                                       const Config &config);
/**
 * Publish the pool, unless it is null, and start its thread, which reads the
 * chain from then on: node.chainman must have its active chainstate.
 */
void StartMiningPool(NodeContext &node,
                     std::shared_ptr<MiningPoolManager> pool);
void InterruptMiningPool(NodeContext &node);
void StopMiningPool(NodeContext &node);
} // namespace node

#endif // BITCOIN_NODE_MINING_POOL_H
