// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_BLOCK_SIZE_LIMIT_H
#define LOTUS_V2_BLOCK_SIZE_LIMIT_H

#include <cstdint>
#include <span>
#include <vector>

class CBlockIndex;

namespace lotus::v2 {

/**
 * The maximum block size as a function of the chain.
 *
 * The limit for a block depends only on the sizes declared in the headers of
 * the blocks before it on the same chain, so every node computes the same
 * number for the same parent, whatever it has in its mempool, whenever it
 * started and whichever chain it followed before.
 *
 * Let P be the limit a block was subject to (`floor` for the first block
 * under the rule) and `size` the size its header declares. The block is
 * counted in three tallies, each by comparing its size with a fraction of P:
 *
 *   fast   if size * fast_den  >= P * fast_num
 *   slow   if size * slow_den  >= P * slow_num
 *   decay  if size * decay_den >= P * decay_num
 *
 * With FAST, SLOW and DECAY the tallies over the block and the `window - 1`
 * blocks before it (blocks before the rule began count in none), the limit
 * for the next block is
 *
 *   if      FAST  >= fast_count:   P + P / fast_rate
 *   else if SLOW  >= slow_count:   P + P / slow_rate
 *   else if DECAY <  decay_count:  max(floor, P - P / decay_rate)
 *   else:                          P
 *
 * never above `ceiling`. Divisions round down; the comparisons are made in
 * 128 bits, so no declared size can make one wrap.
 *
 * A block is judged against the limit it was itself subject to, so growth
 * cannot be had by filling blocks to an old, smaller limit, and a miner who
 * produces a minority of the blocks cannot move a tally past its count.
 *
 * Every value below is a consensus parameter.
 */
struct BlockSizeLimitParams {
    /** Number of blocks tallied: one week at 1,440 blocks a day. */
    uint32_t window{10'080};

    /** Fast growth: more than three quarters of the window at or above a
     * sixteenth of the limit doubles it in about 65,700 blocks. */
    uint32_t fast_count{7'561};
    uint32_t fast_num{1};
    uint32_t fast_den{16};
    uint64_t fast_rate{94'785};

    /** Slow growth: more than half of the window at or above an eighth of
     * the limit doubles it in about 262,800 blocks. */
    uint32_t slow_count{5'041};
    uint32_t slow_num{1};
    uint32_t slow_den{8};
    uint64_t slow_rate{379'140};

    /** Decay: fewer than this many blocks at or above a sixteenth of the
     * limit halves it in about 65,700 blocks. */
    uint32_t decay_count{5'041};
    uint32_t decay_num{1};
    uint32_t decay_den{16};
    uint64_t decay_rate{94'785};

    /** Initial value and lower bound, in bytes. */
    uint64_t floor{32'000'000};
    /**
     * The largest ceiling this software supports, in bytes. Not a policy
     * choice: it is the lowest of the limits built into how a block is
     * encoded, sent and stored.
     *
     * The one that binds is the transaction count. A block's transactions
     * are a vector whose length may not exceed MAX_SIZE (33,554,432) when
     * read back, and a transaction is at least MIN_TX_SIZE (100) bytes, so
     * a block of at most 33,554,432 * 100 bytes can always be read. A
     * larger one could hold more transactions than any node could decode.
     *
     * Above that come the 32-bit lengths: of a peer-to-peer message
     * (4,294,967,295 less the 24-byte envelope and the 262,144 bytes allowed
     * around a block) and of a block record on disk (4,294,967,295). The
     * header's own size field is 64 bits wide. Each is tied to this value
     * by a static_assert where the bound lives. The size of a block file is
     * not among them: a block larger than a file is stored in a file of its
     * own.
     */
    static constexpr uint64_t MAX_CEILING{3'355'443'200};
    /** Upper bound on the limit, in bytes; at most MAX_CEILING. */
    uint64_t ceiling{MAX_CEILING};
    /** Height of the first block under the rule. Blocks below it have the
     * floor as their limit and count in no tally. */
    uint32_t activation_height{0};

    /** Whether the values describe a usable rule. */
    bool IsValid() const noexcept;

    friend bool operator==(const BlockSizeLimitParams &,
                           const BlockSizeLimitParams &) = default;
};

/** What the rule carries from one block to the next. */
struct BlockSizeLimitState {
    /** Maximum size of the next block. Never zero once computed. */
    uint64_t limit{0};
    /** Tallies over the window ending at this block. */
    uint32_t fast{0};
    uint32_t slow{0};
    uint32_t decay{0};

    friend bool operator==(const BlockSizeLimitState &,
                           const BlockSizeLimitState &) = default;
};

/** One block as the rule sees it: its declared size and the limit it was
 * subject to. */
struct BlockSizeSample {
    uint64_t size{0};
    uint64_t limit{0};
};

/** The state before any block under the rule. */
BlockSizeLimitState InitialBlockSizeLimitState(
    const BlockSizeLimitParams &params) noexcept;

/**
 * The state after a block of `size` whose parent left `parent`. `leaving` is
 * the block that drops out of the window, the one `params.window` blocks
 * before this one, or nullptr when that is before the rule began.
 *
 * This is the only place the rule's arithmetic is written.
 */
BlockSizeLimitState AdvanceBlockSizeLimit(const BlockSizeLimitState &parent,
                                          uint64_t size,
                                          const BlockSizeSample *leaving,
                                          const BlockSizeLimitParams &params)
    noexcept;

/**
 * Limits for a chain given as a list of sizes, sizes[i] being the declared
 * size of the block at height i. Returns sizes.size() + 1 values: element h
 * is the limit for the block at height h, and the last is the limit for the
 * block that would follow.
 */
std::vector<uint64_t>
ComputeBlockSizeLimits(std::span<const uint64_t> sizes,
                       const BlockSizeLimitParams &params);

/**
 * The limit for a block whose parent is `prev` (nullptr for genesis). This is
 * the one place the node gets the number from; validation, mining, the
 * peer-to-peer bounds and the reported values all come through here.
 *
 * Reads the value stored on `prev` when there is one and otherwise derives it
 * from the ancestors' sizes, which gives the same answer.
 */
uint64_t GetNextBlockSizeLimit(const CBlockIndex *prev,
                               const BlockSizeLimitParams &params);

/** Store on `index` the state after it, and return the limit for the block
 * that follows. `params` must be the chain's consensus parameters: the
 * stored state is not tagged with them. Costs one ancestor lookup when the
 * ancestors are stored already. */
uint64_t CacheNextBlockSizeLimit(CBlockIndex &index,
                                 const BlockSizeLimitParams &params);

} // namespace lotus::v2

#endif // LOTUS_V2_BLOCK_SIZE_LIMIT_H
