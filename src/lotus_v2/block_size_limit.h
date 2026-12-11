// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_BLOCK_SIZE_LIMIT_H
#define LOTUS_V2_BLOCK_SIZE_LIMIT_H

#include <consensus/params.h>
#include <sync.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

class CBlockIndex;

namespace lotus::v2 {

using BlockSizeLimitParams = Consensus::BlockSizeLimitParams;

/** max(floor, multiplier * median), saturating. */
uint64_t BlockSizeLimitFromMedian(uint64_t median,
                                  const BlockSizeLimitParams &params) noexcept;

/**
 * The lower median of the sizes, 0 if there are none. The sizes are taken
 * by value: they are reordered to find it.
 */
uint64_t LowerMedian(std::vector<uint64_t> sizes) noexcept;

/**
 * The median of a block's window, given the sizes declared by the previous
 * min(window, height) blocks in any order: the lower median of `window`
 * values, the slots before the genesis block counting as 0.
 * `earlier_sizes` must not hold more than `window` sizes.
 */
uint64_t BlockSizeWindowMedian(std::vector<uint64_t> earlier_sizes,
                               uint32_t window) noexcept;

/**
 * The limit for a block, given the sizes declared by the previous
 * min(window, height) blocks in any order. This is the rule in one call; it
 * is what the reference model's vectors check.
 */
uint64_t BlockSizeLimit(std::vector<uint64_t> window_sizes,
                        const BlockSizeLimitParams &params) noexcept;

/**
 * The sizes of the blocks in one window, kept sorted so that the median is
 * read in constant time and the window moves forward by one block with a
 * binary search and one move of at most `window` values (40 KiB at 5,040).
 * The slots before the genesis block are not stored: Median counts them.
 */
class BlockSizeWindow {
public:
    /** Replace the window's contents. */
    void Assign(std::vector<uint64_t> sizes);
    /**
     * Move forward by one block: its size enters, and the size that falls
     * out of the window, if the window was already full, leaves. `leaving`
     * must be a size the window holds.
     */
    void Slide(uint64_t entering, std::optional<uint64_t> leaving);
    /**
     * The lower median of `window` values: the sizes held and a 0 for each
     * slot they leave empty. The window must not hold more than `window`
     * sizes.
     */
    uint64_t Median(uint32_t window) const noexcept;
    size_t Size() const noexcept { return m_sorted.size(); }

private:
    std::vector<uint64_t> m_sorted;
};

/** The limit for one block and what it was computed from. */
struct BlockSizeLimitInfo {
    //! The largest size the block may declare.
    uint64_t limit{0};
    //! The lower median of the window, empty slots counted as 0.
    uint64_t median{0};
    //! How many of the window's slots hold a block: min(window, the
    //! block's height). The others are before the genesis block.
    uint32_t window_blocks{0};

    friend bool operator==(const BlockSizeLimitInfo &,
                           const BlockSizeLimitInfo &) = default;
};

/**
 * The limit for the block that follows pindexPrev (nullptr for the genesis
 * block), read from the block index: the sizes are the ones the headers
 * declare, so no block is read from disk. This walks the window each time
 * it is called; BlockSizeLimitCache gives the same answer without the walk.
 */
BlockSizeLimitInfo
ComputeNextBlockSizeLimit(const CBlockIndex *pindexPrev,
                          const BlockSizeLimitParams &params);

/**
 * ComputeNextBlockSizeLimit with the windows it last used kept, so that
 * asking for consecutive blocks, as header sync and block connection do,
 * costs one step of the window each instead of a walk over it.
 *
 * It holds nothing that is not derived from the block index, is not stored,
 * and starts empty: the first question after start-up walks one window
 * (5,040 index entries). Two windows are kept because headers and blocks
 * advance at different places in the chain. Entries are found by the
 * address of pindexPrev, so the cache must not outlive the block index it
 * reads; BlockManager owns both.
 */
class BlockSizeLimitCache {
public:
    explicit BlockSizeLimitCache(const BlockSizeLimitParams &params)
        : m_params{params} {}

    BlockSizeLimitInfo Next(const CBlockIndex *pindexPrev)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct Entry {
        const CBlockIndex *prev{nullptr};
        BlockSizeWindow window;
        uint64_t last_used{0};
    };

    const BlockSizeLimitParams m_params;
    Mutex m_mutex;
    std::array<Entry, 2> m_entries GUARDED_BY(m_mutex);
    uint64_t m_clock GUARDED_BY(m_mutex){0};
};

} // namespace lotus::v2

#endif // LOTUS_V2_BLOCK_SIZE_LIMIT_H
