// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <snowstorm/schedule.h>
#include "schedule_cursor.h"
#include <algorithm>
#include <cmath>

namespace snowstorm {
namespace {
using Wide = unsigned __int128;
constexpr unsigned INDEX_BITS = 40;
constexpr unsigned DRAW_BITS = 32;
constexpr unsigned WORD_BITS = 64;
constexpr auto INDEX_BOUND = std::uint64_t{1} << INDEX_BITS;
constexpr auto DRAW_SCALE = std::uint64_t{1} << DRAW_BITS;
constexpr std::uint64_t MIX_INCREMENT = 0x9e3779b97f4a7c15ULL;
constexpr std::uint64_t MIX_FIRST = 0xbf58476d1ce4e5b9ULL;
constexpr std::uint64_t MIX_SECOND = 0x94d049bb133111ebULL;
constexpr unsigned MIX_SHIFT_FIRST = 30;
constexpr unsigned MIX_SHIFT_SECOND = 27;
constexpr unsigned MIX_SHIFT_LAST = 31;

std::uint32_t draw_next(std::uint64_t &state) noexcept {
    state += MIX_INCREMENT;
    auto value = state;
    value = (value ^ (value >> MIX_SHIFT_FIRST)) * MIX_FIRST;
    value = (value ^ (value >> MIX_SHIFT_SECOND)) * MIX_SECOND;
    return static_cast<std::uint32_t>(value ^ (value >> MIX_SHIFT_LAST));
}
bool reaches(SymbolIndex index, std::uint64_t remaining, Wide target) noexcept {
    return Wide{remaining} * (Wide{index} + 1) * (Wide{index} + 2) >= target;
}
}
Error schedule_next(SymbolIndex current, std::uint32_t draw,
                    SymbolIndex max_index, SymbolIndex &next) noexcept {
    if (current >= INDEX_BOUND || max_index >= INDEX_BOUND) return Error::invalid_range;
    if (current >= max_index) return Error::exhausted;
    const auto remaining = DRAW_SCALE - draw;
    const Wide target = Wide{DRAW_SCALE} * (Wide{current} + 1) * (Wide{current} + 2);
    if (!reaches(max_index, remaining, target)) return Error::exhausted;
    // The result is the least index above current that reaches the target, and reaches() is exact and
    // monotonic. So a floating estimate only chooses where this search starts, and can't change the
    // result. Its error is a few steps at most, and a step costs a multiplication, not a division.
    auto candidate = current + 1;
    if (!reaches(candidate, remaining, target)) {
        const auto scaled = (static_cast<double>(current) + 1.0) * (static_cast<double>(current) + 2.0) *
            (static_cast<double>(DRAW_SCALE) / static_cast<double>(remaining));
        const auto estimate = static_cast<SymbolIndex>(std::sqrt(scaled + 0.25));
        candidate = std::clamp(estimate > 1 ? estimate - 1 : 0, candidate, max_index);
        while (!reaches(candidate, remaining, target)) ++candidate;
        while (candidate > current + 1 && reaches(candidate - 1, remaining, target)) --candidate;
    }
    next = candidate;
    return Error::ok;
}
ScheduleIterator::ScheduleIterator(ShortId item, SymbolIndex max_index) {
    exhausted_ = true;
    // Invalid construction yields an exhausted iterator; reset reports the error.
    (void)reset(item, max_index);
}
Error ScheduleIterator::reset(ShortId item, SymbolIndex max_index) noexcept {
    if (item == 0 || max_index >= INDEX_BOUND) return Error::invalid_argument;
    state_ = item;
    index_ = 0;
    max_index_ = max_index;
    first_ = true;
    exhausted_ = false;
    return Error::ok;
}
std::optional<SymbolIndex> ScheduleIterator::next() noexcept {
    if (exhausted_) return std::nullopt;
    if (first_) {
        first_ = false;
        return index_;
    }
    const auto draw = draw_next(state_);
    if (schedule_next(index_, draw, max_index_, index_) != Error::ok) {
        exhausted_ = true;
        return std::nullopt;
    }
    return index_;
}
detail::ScheduleCursor detail::schedule_cursor_at(ShortId item, std::uint64_t hit, SymbolIndex index) noexcept {
    return {item + hit * MIX_INCREMENT, index};
}
bool detail::schedule_cursor_next(ScheduleCursor &cursor) noexcept {
    const auto draw = draw_next(cursor.state);
    return schedule_next(cursor.index, draw, INDEX_BOUND - 1, cursor.index) == Error::ok;
}
bool schedule_includes(ShortId item, SymbolIndex index) noexcept {
    if (item == 0 || index >= INDEX_BOUND) return false;
    ScheduleIterator iterator(item, index);
    while (const auto next = iterator.next()) {
        if (*next == index) return true;
    }
    return false;
}
} // namespace snowstorm
