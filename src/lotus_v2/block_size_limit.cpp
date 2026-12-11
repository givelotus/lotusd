// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "block_size_limit.h"

#include <blockindex.h>

#include <algorithm>

namespace lotus::v2 {

namespace {
using UInt128 = unsigned __int128;

/** size / limit >= num / den, without division or overflow. */
bool AtLeastFraction(uint64_t size, uint64_t limit, uint32_t num,
                     uint32_t den) noexcept {
    return UInt128(size) * den >= UInt128(limit) * num;
}

/** Add or remove one block's contribution to the tallies. */
void Tally(BlockSizeLimitState &state, const BlockSizeSample &block,
           bool add, const BlockSizeLimitParams &p) noexcept {
    const auto apply = [add](uint32_t &count, bool counted) {
        if (!counted) return;
        if (add) {
            ++count;
        } else if (count > 0) {
            --count;
        }
    };
    apply(state.fast,
          AtLeastFraction(block.size, block.limit, p.fast_num, p.fast_den));
    apply(state.slow,
          AtLeastFraction(block.size, block.limit, p.slow_num, p.slow_den));
    apply(state.decay,
          AtLeastFraction(block.size, block.limit, p.decay_num, p.decay_den));
}

/** The state after `index`: stored, or derived from its ancestors. */
BlockSizeLimitState StateAfter(const CBlockIndex *index,
                               const BlockSizeLimitParams &params) {
    // Walk back to the nearest block that has the state stored, then forward
    // again. Nothing is stored here: only CacheNextBlockSizeLimit writes.
    std::vector<const CBlockIndex *> pending;
    const CBlockIndex *stored = index;
    while (stored && stored->m_block_size_limit.limit == 0) {
        pending.push_back(stored);
        stored = stored->pprev;
    }
    BlockSizeLimitState state = stored ? stored->m_block_size_limit
                                       : InitialBlockSizeLimitState(params);
    if (pending.empty()) {
        return state;
    }
    std::reverse(pending.begin(), pending.end());
    const int64_t first_height = pending.front()->nHeight;
    // The limit each pending block was subject to, by position.
    std::vector<uint64_t> subject_to;
    subject_to.reserve(pending.size());
    for (const CBlockIndex *block : pending) {
        subject_to.push_back(state.limit);
        if (block->nHeight < int64_t(params.activation_height)) {
            state = InitialBlockSizeLimitState(params);
            continue;
        }
        const int64_t leaving_height =
            int64_t(block->nHeight) - int64_t(params.window);
        BlockSizeSample leaving;
        const bool has_leaving =
            leaving_height >= int64_t(params.activation_height);
        if (has_leaving && leaving_height >= first_height) {
            const size_t pos = size_t(leaving_height - first_height);
            leaving = {pending[pos]->nSize, subject_to[pos]};
        } else if (has_leaving) {
            // Below the pending run every block has its state stored.
            const CBlockIndex *old = stored->GetAncestor(int(leaving_height));
            leaving = {old->nSize,
                       old->pprev ? old->pprev->m_block_size_limit.limit
                                  : params.floor};
        }
        state = AdvanceBlockSizeLimit(state, block->nSize,
                                      has_leaving ? &leaving : nullptr, params);
    }
    return state;
}
} // namespace

bool BlockSizeLimitParams::IsValid() const noexcept {
    return window >= 1 && fast_count >= 1 && slow_count >= 1 &&
           fast_num >= 1 && fast_den >= 1 && slow_num >= 1 && slow_den >= 1 &&
           decay_num >= 1 && decay_den >= 1 && fast_rate >= 1 &&
           slow_rate >= 1 && decay_rate >= 1 && floor >= 1 && floor <= ceiling;
}

BlockSizeLimitState
InitialBlockSizeLimitState(const BlockSizeLimitParams &params) noexcept {
    return BlockSizeLimitState{.limit = params.floor};
}

BlockSizeLimitState
AdvanceBlockSizeLimit(const BlockSizeLimitState &parent, uint64_t size,
                      const BlockSizeSample *leaving,
                      const BlockSizeLimitParams &params) noexcept {
    BlockSizeLimitState next = parent;
    if (leaving) {
        Tally(next, *leaving, /*add=*/false, params);
    }
    Tally(next, BlockSizeSample{size, parent.limit}, /*add=*/true, params);

    uint64_t limit = parent.limit;
    if (next.fast >= params.fast_count) {
        const uint64_t step = limit / params.fast_rate;
        limit = step > params.ceiling - std::min(limit, params.ceiling)
                    ? params.ceiling
                    : limit + step;
    } else if (next.slow >= params.slow_count) {
        const uint64_t step = limit / params.slow_rate;
        limit = step > params.ceiling - std::min(limit, params.ceiling)
                    ? params.ceiling
                    : limit + step;
    } else if (next.decay < params.decay_count) {
        limit -= limit / params.decay_rate;
    }
    next.limit = std::clamp(limit, params.floor, params.ceiling);
    return next;
}

std::vector<uint64_t>
ComputeBlockSizeLimits(std::span<const uint64_t> sizes,
                       const BlockSizeLimitParams &params) {
    std::vector<uint64_t> limits;
    limits.reserve(sizes.size() + 1);
    BlockSizeLimitState state = InitialBlockSizeLimitState(params);
    limits.push_back(state.limit);
    for (size_t height = 0; height < sizes.size(); ++height) {
        if (height >= params.activation_height) {
            BlockSizeSample leaving;
            const bool has_leaving =
                height >= size_t{params.window} + params.activation_height;
            if (has_leaving) {
                const size_t old = height - params.window;
                leaving = {sizes[old], limits[old]};
            }
            state = AdvanceBlockSizeLimit(
                state, sizes[height], has_leaving ? &leaving : nullptr, params);
        }
        limits.push_back(state.limit);
    }
    return limits;
}

uint64_t GetNextBlockSizeLimit(const CBlockIndex *prev,
                               const BlockSizeLimitParams &params) {
    return StateAfter(prev, params).limit;
}

uint64_t CacheNextBlockSizeLimit(CBlockIndex &index,
                                 const BlockSizeLimitParams &params) {
    index.m_block_size_limit = BlockSizeLimitState{};
    index.m_block_size_limit = StateAfter(&index, params);
    return index.m_block_size_limit.limit;
}

} // namespace lotus::v2
