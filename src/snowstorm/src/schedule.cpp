// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <snowstorm/schedule.h>
#include "schedule_cursor.h"
#include "schedule_walk.h"
#include <algorithm>
#include <cmath>

namespace snowstorm {
namespace {
using Wide = unsigned __int128;
constexpr auto INDEX_BOUND = detail::SCHEDULE_INDEX_BOUND;
bool reaches(SymbolIndex index, std::uint64_t remaining, Wide target) noexcept {
    return Wide{remaining} * (Wide{index} + 1) * (Wide{index} + 2) >= target;
}
}
bool detail::schedule_step_exact(SymbolIndex current, std::uint64_t remaining, SymbolIndex last, SymbolIndex &next) noexcept {
    const Wide target = Wide{SCHEDULE_DRAW_SCALE} * (Wide{current} + 1) * (Wide{current} + 2);
    if (!reaches(last, remaining, target)) return false;
    // reaches() is exact and monotonic, so a floating estimate only chooses where this search starts.
    auto candidate = current + 1;
    if (!reaches(candidate, remaining, target)) {
        const auto scaled = (static_cast<double>(current) + 1.0) * (static_cast<double>(current) + 2.0) *
            (static_cast<double>(SCHEDULE_DRAW_SCALE) / static_cast<double>(remaining));
        const auto estimate = static_cast<SymbolIndex>(std::sqrt(scaled + 0.25));
        candidate = std::clamp(estimate > 1 ? estimate - 1 : 0, candidate, last);
        while (!reaches(candidate, remaining, target)) ++candidate;
        while (candidate > current + 1 && reaches(candidate - 1, remaining, target)) --candidate;
    }
    next = candidate;
    return true;
}
Error schedule_next(SymbolIndex current, std::uint32_t draw,
                    SymbolIndex max_index, SymbolIndex &next) noexcept {
    if (current >= INDEX_BOUND || max_index >= INDEX_BOUND) return Error::invalid_range;
    return detail::schedule_step(current, draw, max_index, next) ? Error::ok : Error::exhausted;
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
    if (!detail::schedule_step(index_, detail::schedule_draw(state_), max_index_, index_)) {
        exhausted_ = true;
        return std::nullopt;
    }
    return index_;
}
detail::ScheduleCursor detail::schedule_cursor_at(ShortId item, std::uint64_t hit, SymbolIndex index) noexcept {
    return {item + hit * SCHEDULE_INCREMENT, index};
}
bool detail::schedule_cursor_next(ScheduleCursor &cursor) noexcept {
    return schedule_step(cursor.index, schedule_draw(cursor.state), INDEX_BOUND - 1, cursor.index);
}
bool schedule_includes(ShortId item, SymbolIndex index) noexcept {
    if (item == 0 || index >= INDEX_BOUND) return false;
    std::uint64_t state = item;
    SymbolIndex at{};
    while (at < index) if (!detail::schedule_step(at, detail::schedule_draw(state), index, at)) return false;
    return true;
}
} // namespace snowstorm
