// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include "cell_count.h"
#include <snowstorm/cell.h>
#include <snowstorm/schedule.h>
#include <array>
#include <cmath>
#include <span>
namespace snowstorm::detail {
constexpr auto SCHEDULE_INDEX_BOUND = std::uint64_t{1} << 40;
constexpr auto SCHEDULE_DRAW_SCALE = std::uint64_t{1} << 32;
constexpr std::uint64_t SCHEDULE_INCREMENT = 0x9e3779b97f4a7c15ULL;
/** One SplitMix64 output, cut to 32 bits. */
inline std::uint32_t schedule_draw(std::uint64_t &state) noexcept {
    state += SCHEDULE_INCREMENT;
    auto value = state;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return static_cast<std::uint32_t>(value ^ (value >> 31));
}
/** The step in exact integer arithmetic. False when there is no index up to `last`. */
bool schedule_step_exact(SymbolIndex current, std::uint64_t remaining, SymbolIndex last, SymbolIndex &next) noexcept;
/** §4.2: the least index n above `current` with (n+1)(n+2) * remaining >= (current+1)(current+2) * 2^32, or
 * false when that is past `last`. Both bounds are below 2^40. The root is found in floating point, off by
 * less than 0.001 there, and exact arithmetic decides only when it falls that close to an integer. */
inline bool schedule_step(SymbolIndex current, std::uint32_t draw, SymbolIndex last, SymbolIndex &next) noexcept {
    constexpr double CLOSE = 1e-3;
    if (current >= last) return false;
    const auto remaining = SCHEDULE_DRAW_SCALE - draw;
    const double middle = static_cast<double>(current) + 1.5;
    const double root = std::sqrt((middle * middle - 0.25) * (static_cast<double>(SCHEDULE_DRAW_SCALE) / static_cast<double>(remaining)) + 0.25) - 1.5;
    const double up = std::ceil(root), gap = up - root;
    if (gap <= CLOSE || gap >= 1 - CLOSE) return schedule_step_exact(current, remaining, last, next);
    if (up > static_cast<double>(last)) return false;
    next = static_cast<SymbolIndex>(up);
    return true;
}
/** Adds or removes one valid ID. False, and no change, when the count would leave its range. */
inline bool add_to_cell(Cell &cell, const ItemPowers &powers, Sign sign) noexcept {
    const auto count = std::int64_t{cell.count} + static_cast<int>(sign);
    if (!valid_cell_count(cell.count) || !valid_cell_count(count)) return false;
    cell.count = static_cast<std::int32_t>(count);
    cell.s1 ^= powers.item;
    cell.s3 ^= powers.cube;
    cell.s5 ^= powers.fifth;
    return true;
}
/** Calls visit(powers, index) for each scheduled index up to `last` of each nonzero ID. A step waits on the one
 * before it, so eight IDs are walked side by side, which takes a quarter of the time. An ID's own indices
 * ascend, and the IDs come mixed, so `visit` must not depend on their order. */
template <typename Visit> void walk_schedules(std::span<const ShortId> ids, SymbolIndex last, Visit &&visit) noexcept {
    struct Lane { ItemPowers powers; std::uint64_t state; SymbolIndex index; };
    std::array<Lane, 8> lanes;
    std::size_t taken = 0, live = 0;
    const auto start = [&](Lane &lane) { lane = {item_powers(ids[taken]), ids[taken], 0}; ++taken; };
    while (live < lanes.size() && taken < ids.size()) start(lanes[live++]);
    while (live != 0) {
        for (std::size_t i = 0; i < live;) {
            auto &lane = lanes[i];
            visit(std::as_const(lane.powers), lane.index);
            if (schedule_step(lane.index, schedule_draw(lane.state), last, lane.index)) { ++i; continue; }
            if (taken < ids.size()) { start(lane); ++i; }
            else lane = lanes[--live];
        }
    }
}
} // namespace snowstorm::detail
