// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_FEE_HYSTERESIS_H
#define LOTUS_V2_FEE_HYSTERESIS_H

#include <util/atomic_snapshot.h>

#include <atomic>
#include <boost/lockfree/queue.hpp>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <primitives/blockhash.h>
#include <thread>

class CBlockIndex;
class Config;

namespace lotus::v2 {

// What is left of the fee-hysteresis controller: the adaptive block-size
// state. It no longer sets or reports any fee. A transaction is admitted by
// the indexed relay fee alone (V2IndexedRelayFee in validation.h).

constexpr uint64_t DEFAULT_MIN_ADAPTIVE_TARGET_BYTES = 16'000'000;
constexpr uint64_t DEFAULT_MIN_ADAPTIVE_MAX_BLOCK_BYTES = 32'000'000;
constexpr uint64_t DEFAULT_ADAPTIVE_MAX_BLOCK_CEILING = 1'000'000'000;
constexpr uint64_t DEFAULT_ADAPTIVE_HEADROOM_MULTIPLIER = 4;
constexpr uint32_t DEFAULT_ADAPTIVE_EMA_SHIFT = 4;

struct FeeHysteresisConfig {
    uint64_t min_adaptive_target_bytes = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    uint64_t min_adaptive_max_block_bytes = DEFAULT_MIN_ADAPTIVE_MAX_BLOCK_BYTES;
    uint64_t max_adaptive_block_bytes = DEFAULT_ADAPTIVE_MAX_BLOCK_CEILING;
    uint64_t adaptive_headroom_multiplier = DEFAULT_ADAPTIVE_HEADROOM_MULTIPLIER;
    uint32_t adaptive_ema_shift = DEFAULT_ADAPTIVE_EMA_SHIFT;
};

struct FeeRateInfo {
    bool adaptive_history_available = true;
    uint64_t ema_block_size_bytes = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    uint64_t adaptive_target_block_size = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    uint64_t adaptive_max_block_size = DEFAULT_MIN_ADAPTIVE_MAX_BLOCK_BYTES;
    uint64_t adaptive_max_generated_block_size = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    uint64_t mempool_backlog_bytes = 0;

    auto Values() const {
        return std::tuple{adaptive_history_available,
            ema_block_size_bytes, adaptive_target_block_size,
            adaptive_max_block_size, adaptive_max_generated_block_size,
            mempool_backlog_bytes};
    }
};

class FeePolicyWorker;

class FeeHysteresisController {
public:
    explicit FeeHysteresisController(
        FeeHysteresisConfig config = FeeHysteresisConfig{});

    bool HasCompleteAdaptiveHistory() const noexcept;
    uint64_t GetEmaBlockSizeBytes() const noexcept;
    uint64_t GetAdaptiveTargetBlockSize() const noexcept;
    uint64_t GetAdaptiveMaxBlockSize() const noexcept;
    uint64_t GetAdaptiveMaxGeneratedBlockSize() const noexcept;
    uint64_t GetMempoolBacklogBytes() const noexcept;

    FeeRateInfo GetFeeRateInfo(int64_t now_ms) const;

    uint64_t RecordConnectedBlock(uint64_t block_size_bytes, int64_t now_ms);
    /** Publish active ancestry only; callers hold cs_main. Cache misses rebuild
     * deterministically. */
    void SyncActiveTip(const CBlockIndex *tip, int64_t now_ms);
    void RecordMempoolBacklog(uint64_t mempool_bytes, int64_t now_ms);
    void Reset(int64_t now_ms = 0);

private:
    friend class FeePolicyWorker;
    FeeRateInfo ComputeFeeRateInfo(int64_t now_ms) const;
    void PublishPolicy(int64_t now_ms);
    void RecordBacklogForGeneration(uint64_t bytes, int64_t now_ms,
                                    uint64_t generation);
    std::atomic<uint64_t> policy_generation_{0};
    std::atomic<bool> asynchronous_policy_{false};
    util::AtomicSnapshot<decltype(FeeRateInfo{}.Values())> published_info_;

    uint64_t ComputeAdaptiveTargetLocked() const noexcept;
    uint64_t ComputeAdaptiveMaxBlockSizeLocked() const noexcept;
    uint64_t ComputeAdaptiveMaxGeneratedBlockSizeLocked() const noexcept;

    void AdvanceEmaLocked(uint64_t block_size_bytes);
    struct ChainEma { uint64_t ema; bool complete; };
    bool adaptive_history_available_{true};
    std::map<BlockHash, ChainEma> chain_ema_cache_;
    std::deque<BlockHash> chain_ema_cache_order_;
    BlockHash active_tip_hash_;

    FeeHysteresisConfig config_;
    mutable std::mutex mutex_;
    uint64_t ema_block_size_bytes_ = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    uint64_t last_block_size_bytes_ = 0;
    uint64_t mempool_backlog_bytes_ = 0;
};

/** Node-owned local admission policy worker. Never owns chain or mempool
 * objects. Producers enqueue absolute backlog samples without allocation or
 * waiting for the consumer. On overflow an old queued sample is evicted to
 * retain the newest absolute total; lost samples cannot accumulate lost
 * admit/remove deltas. Consensus EMA remains synchronous.
 */
class FeePolicyWorker {
public:
    explicit FeePolicyWorker(FeeHysteresisController &controller);
    ~FeePolicyWorker();
    void Start();
    void Stop();
    void RecordBacklog(uint64_t bytes, int64_t now_ms) noexcept;
    uint64_t DroppedSamples() const noexcept {
        return dropped_.load(std::memory_order_relaxed);
    }
    uint64_t Failures() const noexcept {
        return failures_.load(std::memory_order_relaxed);
    }

private:
    struct Sample {
        uint64_t bytes;
        int64_t timestamp_ms;
        uint64_t generation;
    };
    void Run();
    FeeHysteresisController &controller_;
    boost::lockfree::queue<Sample, boost::lockfree::capacity<1024>> queue_;
    std::atomic<uint64_t> dropped_{0};
    std::atomic<uint64_t> failures_{0};
    std::atomic<bool> stopping_{false};
    std::mutex wake_mutex_;
    std::condition_variable wake_;
    std::thread thread_;
};

FeeHysteresisController &GetGlobalFeeHysteresisController();

/** Resource bound for block-bearing messages and raw disk payloads, with 256
 * KiB headroom. */
uint64_t GetBlockPayloadLimit(const Config &config);

} // namespace lotus::v2

#endif // LOTUS_V2_FEE_HYSTERESIS_H
