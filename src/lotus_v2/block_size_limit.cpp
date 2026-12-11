// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "block_size_limit.h"

#include <blockindex.h>

#include <algorithm>
#include <cassert>
#include <limits>

namespace lotus::v2 {

namespace {

/**
 * The sizes declared by pindexPrev and the blocks before it, at most
 * `window` of them: the window of the block that follows pindexPrev.
 */
std::vector<uint64_t> WindowSizes(const CBlockIndex *pindexPrev,
                                  uint32_t window) {
    std::vector<uint64_t> sizes;
    sizes.reserve(window);
    for (const CBlockIndex *index{pindexPrev};
         index != nullptr && sizes.size() < window; index = index->pprev) {
        sizes.push_back(index->nSize);
    }
    return sizes;
}

BlockSizeLimitInfo InfoOf(const BlockSizeWindow &window,
                          const BlockSizeLimitParams &params) {
    const uint64_t median{window.Median(params.window)};
    return {BlockSizeLimitFromMedian(median, params), median,
            uint32_t(window.Size())};
}

} // namespace

uint64_t BlockSizeLimitFromMedian(uint64_t median,
                                  const BlockSizeLimitParams &params) noexcept {
    const uint64_t max{std::numeric_limits<uint64_t>::max()};
    const uint64_t scaled{params.multiplier != 0 &&
                                  median > max / params.multiplier
                              ? max
                              : median * params.multiplier};
    return std::max(params.floor, scaled);
}

uint64_t LowerMedian(std::vector<uint64_t> sizes) noexcept {
    if (sizes.empty()) {
        return 0;
    }
    const auto middle{sizes.begin() + (sizes.size() - 1) / 2};
    std::nth_element(sizes.begin(), middle, sizes.end());
    return *middle;
}

uint64_t BlockSizeWindowMedian(std::vector<uint64_t> earlier_sizes,
                               uint32_t window) noexcept {
    assert(earlier_sizes.size() <= window);
    // Sorted, the empty slots come first: the median is among them unless
    // the blocks reach past the middle slot.
    const size_t empty{window - earlier_sizes.size()};
    const size_t middle{(size_t{window} - 1) / 2};
    if (window == 0 || middle < empty) {
        return 0;
    }
    const auto at{earlier_sizes.begin() + (middle - empty)};
    std::nth_element(earlier_sizes.begin(), at, earlier_sizes.end());
    return *at;
}

uint64_t BlockSizeLimit(std::vector<uint64_t> window_sizes,
                        const BlockSizeLimitParams &params) noexcept {
    return BlockSizeLimitFromMedian(
        BlockSizeWindowMedian(std::move(window_sizes), params.window), params);
}

void BlockSizeWindow::Assign(std::vector<uint64_t> sizes) {
    m_sorted = std::move(sizes);
    std::sort(m_sorted.begin(), m_sorted.end());
}

void BlockSizeWindow::Slide(uint64_t entering,
                            std::optional<uint64_t> leaving) {
    if (leaving) {
        const auto out{
            std::lower_bound(m_sorted.begin(), m_sorted.end(), *leaving)};
        assert(out != m_sorted.end() && *out == *leaving);
        m_sorted.erase(out);
    }
    m_sorted.insert(
        std::upper_bound(m_sorted.begin(), m_sorted.end(), entering),
        entering);
}

uint64_t BlockSizeWindow::Median(uint32_t window) const noexcept {
    assert(m_sorted.size() <= window);
    const size_t empty{window - m_sorted.size()};
    const size_t middle{(size_t{window} - 1) / 2};
    return window == 0 || middle < empty ? 0 : m_sorted[middle - empty];
}

BlockSizeLimitInfo
ComputeNextBlockSizeLimit(const CBlockIndex *pindexPrev,
                          const BlockSizeLimitParams &params) {
    BlockSizeWindow window;
    window.Assign(WindowSizes(pindexPrev, params.window));
    return InfoOf(window, params);
}

BlockSizeLimitInfo BlockSizeLimitCache::Next(const CBlockIndex *pindexPrev) {
    if (pindexPrev == nullptr) {
        return InfoOf(BlockSizeWindow{}, m_params);
    }
    LOCK(m_mutex);
    ++m_clock;
    Entry *parent{nullptr};
    Entry *oldest{&m_entries[0]};
    for (Entry &entry : m_entries) {
        if (entry.prev == pindexPrev) {
            entry.last_used = m_clock;
            return InfoOf(entry.window, m_params);
        }
        if (entry.prev != nullptr && entry.prev == pindexPrev->pprev) {
            parent = &entry;
        }
        if (entry.last_used < oldest->last_used) {
            oldest = &entry;
        }
    }
    if (parent != nullptr) {
        // One block forward: pindexPrev enters, and once every slot holds a
        // block the block `window` before it leaves.
        std::optional<uint64_t> leaving;
        if (parent->window.Size() == m_params.window) {
            const CBlockIndex *out{pindexPrev->GetAncestor(
                pindexPrev->nHeight - int(m_params.window))};
            assert(out != nullptr);
            leaving = out->nSize;
        }
        parent->window.Slide(pindexPrev->nSize, leaving);
        parent->prev = pindexPrev;
        parent->last_used = m_clock;
        return InfoOf(parent->window, m_params);
    }
    oldest->window.Assign(WindowSizes(pindexPrev, m_params.window));
    oldest->prev = pindexPrev;
    oldest->last_used = m_clock;
    return InfoOf(oldest->window, m_params);
}

} // namespace lotus::v2
