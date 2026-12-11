// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "fee_hysteresis.h"

#include <chain.h>
#include <chrono>
#include <logging.h>
#include <util/time.h>
#include <vector>

#include <algorithm>
#include <limits>

namespace lotus::v2 {

namespace {
using UInt128 = unsigned __int128;

uint64_t ClampU128ToU64(UInt128 v) noexcept {
    if (v > UInt128(std::numeric_limits<uint64_t>::max())) {
        return std::numeric_limits<uint64_t>::max();
    }
    return static_cast<uint64_t>(v);
}
} // namespace

FeeHysteresisController::FeeHysteresisController(FeeHysteresisConfig config)
    : config_(config) {
    if (config_.min_adaptive_target_bytes == 0) {
        config_.min_adaptive_target_bytes = DEFAULT_MIN_ADAPTIVE_TARGET_BYTES;
    }
    if (config_.min_adaptive_max_block_bytes <
        config_.min_adaptive_target_bytes) {
        config_.min_adaptive_max_block_bytes =
            std::max<uint64_t>(DEFAULT_MIN_ADAPTIVE_MAX_BLOCK_BYTES,
                               config_.min_adaptive_target_bytes * 2);
    }
    if (config_.max_adaptive_block_bytes <
        config_.min_adaptive_max_block_bytes) {
        config_.max_adaptive_block_bytes = config_.min_adaptive_max_block_bytes;
    }
    if (config_.adaptive_headroom_multiplier == 0) {
        config_.adaptive_headroom_multiplier =
            DEFAULT_ADAPTIVE_HEADROOM_MULTIPLIER;
    }
    if (config_.adaptive_ema_shift > 16) {
        config_.adaptive_ema_shift = 16;
    }
    ema_block_size_bytes_ = config_.min_adaptive_target_bytes;
}

uint64_t FeeHysteresisController::ComputeAdaptiveTargetLocked() const noexcept {
    return std::clamp(ema_block_size_bytes_,
                      config_.min_adaptive_target_bytes,
                      config_.max_adaptive_block_bytes);
}

uint64_t FeeHysteresisController::ComputeAdaptiveMaxGeneratedBlockSizeLocked()
    const noexcept {
    const uint64_t target = ComputeAdaptiveTargetLocked();
    const uint64_t demand_headroom =
        mempool_backlog_bytes_ > 0
            ? ClampU128ToU64(UInt128(mempool_backlog_bytes_) + 1'000'000)
            : 0ULL;
    const uint64_t ema_expanded =
        ema_block_size_bytes_ > config_.min_adaptive_target_bytes
            ? ClampU128ToU64(UInt128(target) * 2)
            : target;
    const uint64_t desired = std::max(ema_expanded, demand_headroom);
    const uint64_t upper =
        config_.max_adaptive_block_bytes > 1000
            ? config_.max_adaptive_block_bytes - 1000
            : config_.max_adaptive_block_bytes;
    return std::clamp(desired, config_.min_adaptive_target_bytes, upper);
}

uint64_t
FeeHysteresisController::ComputeAdaptiveMaxBlockSizeLocked() const noexcept {
    const uint64_t target = ComputeAdaptiveTargetLocked();
    const uint64_t ema_headroom =
        ema_block_size_bytes_ > config_.min_adaptive_target_bytes
            ? ClampU128ToU64(UInt128(target) *
                             UInt128(config_.adaptive_headroom_multiplier))
            : config_.min_adaptive_max_block_bytes;
    // Capacity is a function of active-chain history, never local mempool
    // contents.
    const uint64_t desired =
        std::max(config_.min_adaptive_max_block_bytes, ema_headroom);
    return std::clamp(desired, config_.min_adaptive_max_block_bytes,
                      config_.max_adaptive_block_bytes);
}

bool FeeHysteresisController::HasCompleteAdaptiveHistory() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return adaptive_history_available_;
}

uint64_t FeeHysteresisController::GetEmaBlockSizeBytes() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return ema_block_size_bytes_;
}

uint64_t FeeHysteresisController::GetAdaptiveTargetBlockSize() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return ComputeAdaptiveTargetLocked();
}

uint64_t FeeHysteresisController::GetAdaptiveMaxBlockSize() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return ComputeAdaptiveMaxBlockSizeLocked();
}

uint64_t
FeeHysteresisController::GetAdaptiveMaxGeneratedBlockSize() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return ComputeAdaptiveMaxGeneratedBlockSizeLocked();
}

uint64_t FeeHysteresisController::GetMempoolBacklogBytes() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return mempool_backlog_bytes_;
}

FeeRateInfo FeeHysteresisController::GetFeeRateInfo(int64_t now_ms) const {
    if (asynchronous_policy_.load(std::memory_order_acquire)) {
        // Read one coherent published group without a controller/publication
        // mutex. Calculation and pruning remain on the policy worker.
        return std::apply([](auto... fields) { return FeeRateInfo{fields...}; },
                          published_info_.Load());
    }
    return ComputeFeeRateInfo(now_ms);
}

void FeeHysteresisController::PublishPolicy(int64_t now_ms) {
    const auto info = ComputeFeeRateInfo(now_ms);
    published_info_.Store(info.Values());
}

FeeRateInfo
FeeHysteresisController::ComputeFeeRateInfo(int64_t /*now_ms*/) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return FeeRateInfo{
        .adaptive_history_available = adaptive_history_available_,
        .ema_block_size_bytes = ema_block_size_bytes_,
        .adaptive_target_block_size = ComputeAdaptiveTargetLocked(),
        .adaptive_max_block_size = ComputeAdaptiveMaxBlockSizeLocked(),
        .adaptive_max_generated_block_size =
            ComputeAdaptiveMaxGeneratedBlockSizeLocked(),
        .mempool_backlog_bytes = mempool_backlog_bytes_,
    };
}

uint64_t FeeHysteresisController::RecordConnectedBlock(
    uint64_t block_size_bytes, int64_t /*now_ms*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    last_block_size_bytes_ = block_size_bytes;
    AdvanceEmaLocked(block_size_bytes);
    if (mempool_backlog_bytes_ > block_size_bytes) {
        mempool_backlog_bytes_ -= block_size_bytes;
    } else {
        mempool_backlog_bytes_ = 0;
    }
    return ComputeAdaptiveMaxBlockSizeLocked();
}

void FeeHysteresisController::AdvanceEmaLocked(uint64_t block_size_bytes) {
    const uint32_t shift = config_.adaptive_ema_shift;
    if (block_size_bytes > ema_block_size_bytes_) {
        const uint32_t up_shift = std::max<uint32_t>(1, shift / 2);
        const uint64_t delta =
            (block_size_bytes - ema_block_size_bytes_) >> up_shift;
        ema_block_size_bytes_ = std::max(
            ema_block_size_bytes_ + std::max<uint64_t>(1, delta),
            block_size_bytes / 2);
    } else if (block_size_bytes < ema_block_size_bytes_) {
        const uint64_t delta =
            (ema_block_size_bytes_ - block_size_bytes) >> shift;
        ema_block_size_bytes_ =
            ema_block_size_bytes_ > delta
                ? ema_block_size_bytes_ - delta
                : config_.min_adaptive_target_bytes;
    }
    ema_block_size_bytes_ = std::clamp(
        ema_block_size_bytes_, config_.min_adaptive_target_bytes,
        config_.max_adaptive_block_bytes);
}

void FeeHysteresisController::SyncActiveTip(const CBlockIndex *tip,
                                            int64_t /*now_ms*/) {
    if (!tip) return;
    std::lock_guard<std::mutex> lock(mutex_);
    {
        if (active_tip_hash_ == tip->GetBlockHash()) return;
        const bool extends =
            tip->pprev && active_tip_hash_ == tip->pprev->GetBlockHash();
        if (!extends) {
            // A backlog sampled on an orphan must not survive a rollback or
            // a restart.
            policy_generation_.fetch_add(1, std::memory_order_relaxed);
        }
        std::vector<const CBlockIndex *> missing;
        const CBlockIndex *ancestor = tip;
        while (ancestor && !chain_ema_cache_.count(ancestor->GetBlockHash())) {
            missing.push_back(ancestor);
            ancestor = ancestor->pprev;
        }
        adaptive_history_available_ =
            ancestor ? chain_ema_cache_.at(ancestor->GetBlockHash()).complete
                     : true;
        ema_block_size_bytes_ =
            ancestor ? chain_ema_cache_.at(ancestor->GetBlockHash()).ema
                     : config_.min_adaptive_target_bytes;
        for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
            if ((*it)->nHeight > 0 && (*it)->nSize == 0)
                adaptive_history_available_ = false;
            if (adaptive_history_available_)
                AdvanceEmaLocked((*it)->nSize);
            else
                ema_block_size_bytes_ = config_.min_adaptive_target_bytes;
            const auto hash = (*it)->GetBlockHash();
            chain_ema_cache_.emplace(
                hash,
                ChainEma{ema_block_size_bytes_, adaptive_history_available_});
            chain_ema_cache_order_.push_back(hash);
            // Bounded memory; old/deep reorgs rebuild from immutable
            // block-index sizes.
            if (chain_ema_cache_order_.size() > 4096) {
                chain_ema_cache_.erase(chain_ema_cache_order_.front());
                chain_ema_cache_order_.pop_front();
            }
        }
        last_block_size_bytes_ = tip->nSize;
        active_tip_hash_ = tip->GetBlockHash();
    }
}

void FeeHysteresisController::RecordMempoolBacklog(uint64_t mempool_bytes,
                                                   int64_t /*now_ms*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    mempool_backlog_bytes_ = mempool_bytes;
}

void FeeHysteresisController::RecordBacklogForGeneration(
    uint64_t bytes, int64_t /*now_ms*/, uint64_t generation) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (generation != policy_generation_.load(std::memory_order_relaxed))
        return;
    mempool_backlog_bytes_ = bytes;
}

void FeeHysteresisController::Reset(int64_t /*now_ms*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    policy_generation_.fetch_add(1, std::memory_order_relaxed);
    chain_ema_cache_.clear();
    chain_ema_cache_order_.clear();
    active_tip_hash_.SetNull();
    adaptive_history_available_ = true;
    ema_block_size_bytes_ = config_.min_adaptive_target_bytes;
    last_block_size_bytes_ = 0;
    mempool_backlog_bytes_ = 0;
}

FeePolicyWorker::FeePolicyWorker(FeeHysteresisController &controller)
    : controller_(controller) {}

FeePolicyWorker::~FeePolicyWorker() {
    Stop();
}

void FeePolicyWorker::Start() {
    if (thread_.joinable()) return;
    stopping_.store(false, std::memory_order_relaxed);
    const auto now =
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    controller_.PublishPolicy(now);
    controller_.asynchronous_policy_.store(true, std::memory_order_release);
    try {
        thread_ = std::thread(&FeePolicyWorker::Run, this);
    } catch (...) {
        controller_.asynchronous_policy_.store(false,
                                               std::memory_order_release);
        throw;
    }
}

void FeePolicyWorker::Stop() {
    stopping_.store(true, std::memory_order_relaxed);
    wake_.notify_one();
    if (thread_.joinable()) thread_.join();
    controller_.asynchronous_policy_.store(false, std::memory_order_release);
}

void FeePolicyWorker::RecordBacklog(uint64_t bytes, int64_t now_ms) noexcept {
    const Sample sample{bytes, now_ms,
        controller_.policy_generation_.load(std::memory_order_relaxed)};
    // Fixed storage, no consumer lock or allocation. On overflow retain the
    // newest absolute total by evicting an older sample. Boost's queue is MPMC,
    // so a producer may safely remove a sample concurrently with the worker.
    // CAS retries are lock-free; they never wait for the consumer to run.
    while (!queue_.push(sample)) {
        Sample discarded;
        if (queue_.pop(discarded)) {
            dropped_.fetch_add(1, std::memory_order_relaxed);
        }
    }
    // No producer/consumer wake mutex on the admission path. Poll at most
    // every 20 ms; staleness of local admission policy is intentional.
}

void FeePolicyWorker::Run() {
    for (;;) {
        try {
            Sample sample;
            for (unsigned n = 0; n < 1024 && queue_.pop(sample); ++n) {
                controller_.RecordBacklogForGeneration(
                    sample.bytes, sample.timestamp_ms, sample.generation);
            }
            const auto now =
                TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
            controller_.PublishPolicy(now);
        } catch (const std::exception &) {
            // Keep the last complete published policy, retry next tick. This
            // local-policy failure cannot change authoritative chain capacity.
            if (failures_.fetch_add(1, std::memory_order_relaxed) == 0) {
                LogWarning("Local fee policy worker failed; retaining last "
                           "published policy and retrying.\n");
            }
        }
        if (stopping_.load(std::memory_order_relaxed)) break;
        std::unique_lock<std::mutex> lock(wake_mutex_);
        wake_.wait_for(lock, std::chrono::milliseconds(20), [this] {
            return stopping_.load(std::memory_order_relaxed);
        });
    }
}

FeeHysteresisController &GetGlobalFeeHysteresisController() {
    static FeeHysteresisController instance{};
    return instance;
}

} // namespace lotus::v2
