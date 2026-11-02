// Copyright (c) 2026 The Lotus developers
#include "signing.h"
#include "batch_randomizers.h"

#include <crypto/sha256.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorr.h>
#include <secp256k1_schnorrsig.h>

#include <util/parallel_range.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <thread>

namespace lotus::v2 {
namespace {
bool VerifyBatchSlice(std::span<const BatchSigItem> slice) {
    if (slice.empty()) return true;
    if (slice.size() == 1) {
        return secp256k1_schnorrsig_verify(
                   secp256k1_context_static, slice[0].sig.data(),
                   slice[0].msg.data(), slice[0].msg.size(),
                   reinterpret_cast<const secp256k1_xonly_pubkey *>(
                       slice[0].parsed_pubkey.data())) == 1;
    }
    const size_t n = slice.size();
    std::vector<const unsigned char *> sigs(n);
    std::vector<const unsigned char *> msgs(n);
    std::vector<const secp256k1_xonly_pubkey *> pubkeys(n);

    for (size_t i = 0; i < n; ++i) {
        sigs[i] = slice[i].sig.data();
        msgs[i] = slice[i].msg.data();
        pubkeys[i] = reinterpret_cast<const secp256k1_xonly_pubkey *>(
            slice[i].parsed_pubkey.data());
    }
    const auto rand32 = GenerateBatchRandomizers(
        n, "Lotus/v2/schnorr-batch-randomizer");

    return secp256k1_schnorrsig_verify_batch(
               secp256k1_context_static, sigs.data(), msgs.data(),
               pubkeys.data(), rand32.data(), n) == 1;
}

bool VerifyLegacyBatchSlice(std::span<const LegacyBatchSigItem> slice) {
    if (slice.empty()) return true;
    if (slice.size() == 1) {
        return secp256k1_schnorr_verify(
                   secp256k1_context_static, slice[0].sig.data(),
                   slice[0].msg.data(),
                   reinterpret_cast<const secp256k1_pubkey *>(
                       slice[0].parsed_pubkey.data())) == 1;
    }
    const size_t n = slice.size();
    std::vector<const unsigned char *> sigs(n);
    std::vector<const unsigned char *> msgs(n);
    std::vector<const secp256k1_pubkey *> pubkeys(n);

    for (size_t i = 0; i < n; ++i) {
        sigs[i] = slice[i].sig.data();
        msgs[i] = slice[i].msg.data();
        pubkeys[i] = reinterpret_cast<const secp256k1_pubkey *>(
            slice[i].parsed_pubkey.data());
    }
    const auto rand32 = GenerateBatchRandomizers(
        n, "Lotus/v2/legacy-schnorr-batch-randomizer");

    return secp256k1_schnorr_verify_batch(
               secp256k1_context_static, sigs.data(), msgs.data(),
               pubkeys.data(), rand32.data(), n) == 1;
}

std::optional<size_t> BisectBatchSlice(std::span<const BatchSigItem> slice,
                                       size_t base_offset) {
    if (slice.empty()) return std::nullopt;
    if (VerifyBatchSlice(slice)) return std::nullopt;
    if (slice.size() == 1) return base_offset;
    const size_t mid = slice.size() / 2;
    if (auto left = BisectBatchSlice(slice.subspan(0, mid), base_offset)) {
        return left;
    }
    return BisectBatchSlice(slice.subspan(mid), base_offset + mid);
}

std::optional<size_t>
BisectLegacyBatchSlice(std::span<const LegacyBatchSigItem> slice,
                       size_t base_offset) {
    if (slice.empty()) return std::nullopt;
    if (VerifyLegacyBatchSlice(slice)) return std::nullopt;
    if (slice.size() == 1) return base_offset;
    const size_t mid = slice.size() / 2;
    if (auto left =
            BisectLegacyBatchSlice(slice.subspan(0, mid), base_offset)) {
        return left;
    }
    return BisectLegacyBatchSlice(slice.subspan(mid), base_offset + mid);
}

size_t EffectiveBatchThreads(size_t total_items, size_t requested_threads) {
    if (total_items < 32) return 1;
    size_t hw = requested_threads;
    if (hw == 0) {
        hw = std::min<size_t>(
            std::max<size_t>(std::thread::hardware_concurrency(), 1), 16);
    }
    return std::min<size_t>(hw, (total_items + 15) / 16);
}
} // namespace

bool BatchSigCollector::Add(std::span<const uint8_t> pubkey,
                            std::span<const uint8_t> sig, const Hash &msg) {
    if (pubkey.size() != 32 || sig.size() < 64) return false;
    secp256k1_xonly_pubkey parsed;
    if (!secp256k1_xonly_pubkey_parse(secp256k1_context_static, &parsed,
                                      pubkey.data())) {
        return false;
    }
    BatchSigItem item;
    std::memcpy(item.pubkey.data(), pubkey.data(), 32);
    std::memcpy(item.parsed_pubkey.data(), parsed.data, 64);
    std::memcpy(item.sig.data(), sig.data(), 64);
    item.msg = msg;
    items_.push_back(item);
    return true;
}

bool BatchSigCollector::AddLegacySchnorr(std::span<const uint8_t> pubkey,
                                         std::span<const uint8_t> sig64,
                                         const uint8_t *msg32,
                                         const uint8_t *cache_entry32,
                                         bool store_in_cache) {
    if (sig64.size() != 64 || msg32 == nullptr ||
        (pubkey.size() != 33 && pubkey.size() != 65)) {
        return false;
    }
    secp256k1_pubkey parsed;
    if (!secp256k1_ec_pubkey_parse(secp256k1_context_static, &parsed,
                                   pubkey.data(), pubkey.size())) {
        return false;
    }
    LegacyBatchSigItem item;
    std::memcpy(item.parsed_pubkey.data(), parsed.data, 64);
    std::memcpy(item.sig.data(), sig64.data(), 64);
    std::memcpy(item.msg.data(), msg32, 32);
    if (store_in_cache && cache_entry32 != nullptr) {
        std::memcpy(item.cache_entry.data(), cache_entry32, 32);
        item.store_in_cache = true;
    }
    legacy_items_.push_back(item);
    return true;
}

void BatchSigCollector::Merge(const BatchSigCollector &other) {
    if (!other.items_.empty()) {
        items_.insert(items_.end(), other.items_.begin(), other.items_.end());
    }
    if (!other.legacy_items_.empty()) {
        legacy_items_.insert(legacy_items_.end(), other.legacy_items_.begin(),
                             other.legacy_items_.end());
    }
}

void BatchSigCollector::Merge(BatchSigCollector &&other) {
    if (!other.items_.empty()) {
        if (items_.empty()) {
            items_ = std::move(other.items_);
        } else {
            items_.insert(items_.end(), other.items_.begin(),
                          other.items_.end());
            other.items_.clear();
        }
    }
    if (!other.legacy_items_.empty()) {
        if (legacy_items_.empty()) {
            legacy_items_ = std::move(other.legacy_items_);
        } else {
            legacy_items_.insert(legacy_items_.end(),
                                 other.legacy_items_.begin(),
                                 other.legacy_items_.end());
            other.legacy_items_.clear();
        }
    }
}

bool BatchSigCollector::VerifyAll(size_t num_threads) const {
    if (!items_.empty()) {
        const size_t threads = EffectiveBatchThreads(items_.size(), num_threads);
        const std::span<const BatchSigItem> all(items_.data(), items_.size());
        if (threads <= 1) {
            if (!VerifyBatchSlice(all)) return false;
        } else {
            std::atomic<bool> all_valid{true};
            auto run_chunk = [&](size_t t) {
                const size_t begin = (items_.size() * t) / threads;
                const size_t end = (items_.size() * (t + 1)) / threads;
                if (begin >= end || !all_valid.load(std::memory_order_relaxed))
                    return;
                if (!VerifyBatchSlice(all.subspan(begin, end - begin))) {
                    all_valid.store(false, std::memory_order_relaxed);
                }
            };
            util::GetParallelRangeExecutor().Run(
                threads, 1, [&](size_t first, size_t last) {
                    for (size_t t = first; t < last; ++t) run_chunk(t);
                });
            if (!all_valid.load(std::memory_order_relaxed)) return false;
        }
    }

    if (!legacy_items_.empty()) {
        const size_t threads =
            EffectiveBatchThreads(legacy_items_.size(), num_threads);
        const std::span<const LegacyBatchSigItem> all(legacy_items_.data(),
                                                      legacy_items_.size());
        if (threads <= 1) {
            if (!VerifyLegacyBatchSlice(all)) return false;
        } else {
            std::atomic<bool> all_valid{true};
            auto run_chunk = [&](size_t t) {
                const size_t begin = (legacy_items_.size() * t) / threads;
                const size_t end = (legacy_items_.size() * (t + 1)) / threads;
                if (begin >= end || !all_valid.load(std::memory_order_relaxed))
                    return;
                if (!VerifyLegacyBatchSlice(all.subspan(begin, end - begin))) {
                    all_valid.store(false, std::memory_order_relaxed);
                }
            };
            util::GetParallelRangeExecutor().Run(
                threads, 1, [&](size_t first, size_t last) {
                    for (size_t t = first; t < last; ++t) run_chunk(t);
                });
            if (!all_valid.load(std::memory_order_relaxed)) return false;
        }
    }

    return true;
}

std::optional<size_t>
BatchSigCollector::FirstFailingIndex(size_t num_threads) const {
    if (!items_.empty()) {
        const size_t threads = EffectiveBatchThreads(items_.size(), num_threads);
        const std::span<const BatchSigItem> all(items_.data(), items_.size());
        if (threads <= 1) {
            if (auto fail = BisectBatchSlice(all, 0)) {
                return fail;
            }
        } else {
            std::vector<uint8_t> chunk_ok(threads, 1);
            auto check_chunk = [&](size_t t) {
                const size_t begin = (items_.size() * t) / threads;
                const size_t end = (items_.size() * (t + 1)) / threads;
                if (begin < end &&
                    !VerifyBatchSlice(all.subspan(begin, end - begin))) {
                    chunk_ok[t] = 0;
                }
            };
            util::GetParallelRangeExecutor().Run(
                threads, 1, [&](size_t first, size_t last) {
                    for (size_t t = first; t < last; ++t) check_chunk(t);
                });
            for (size_t t = 0; t < threads; ++t) {
                if (chunk_ok[t] == 0) {
                    const size_t begin = (items_.size() * t) / threads;
                    const size_t end = (items_.size() * (t + 1)) / threads;
                    if (auto fail = BisectBatchSlice(
                            all.subspan(begin, end - begin), begin)) {
                        return fail;
                    }
                }
            }
        }
    }

    if (!legacy_items_.empty()) {
        const size_t base = items_.size();
        const size_t threads =
            EffectiveBatchThreads(legacy_items_.size(), num_threads);
        const std::span<const LegacyBatchSigItem> all(legacy_items_.data(),
                                                      legacy_items_.size());
        if (threads <= 1) {
            if (auto fail = BisectLegacyBatchSlice(all, base)) {
                return fail;
            }
        } else {
            std::vector<uint8_t> chunk_ok(threads, 1);
            auto check_chunk = [&](size_t t) {
                const size_t begin = (legacy_items_.size() * t) / threads;
                const size_t end = (legacy_items_.size() * (t + 1)) / threads;
                if (begin < end &&
                    !VerifyLegacyBatchSlice(all.subspan(begin, end - begin))) {
                    chunk_ok[t] = 0;
                }
            };
            util::GetParallelRangeExecutor().Run(
                threads, 1, [&](size_t first, size_t last) {
                    for (size_t t = first; t < last; ++t) check_chunk(t);
                });
            for (size_t t = 0; t < threads; ++t) {
                if (chunk_ok[t] == 0) {
                    const size_t begin = (legacy_items_.size() * t) / threads;
                    const size_t end = (legacy_items_.size() * (t + 1)) / threads;
                    if (auto fail = BisectLegacyBatchSlice(
                            all.subspan(begin, end - begin), base + begin)) {
                        return fail;
                    }
                }
            }
        }
    }

    return std::nullopt;
}

} // namespace lotus::v2

