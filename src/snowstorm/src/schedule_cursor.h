// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/schedule.h>
namespace snowstorm::detail {
/** Allocation-free position in one item's schedule. Hit number j of an item (hit
 * 0 is index 0) always has state item + j*increment, so a holder of an index and
 * its hit number can resume without retaining generator state.
 */
struct ScheduleCursor {
    std::uint64_t state{};
    SymbolIndex index{};
};
/** Cursor positioned on hit `hit` of `item`, whose schedule index is `index`. */
ScheduleCursor schedule_cursor_at(ShortId item, std::uint64_t hit, SymbolIndex index) noexcept;
/** Advance to the next hit of the whole 40-bit index domain, independent of any
 * cached range. Returns false, leaving `cursor` unspecified, on domain exhaustion.
 */
bool schedule_cursor_next(ScheduleCursor &cursor) noexcept;
} // namespace snowstorm::detail
