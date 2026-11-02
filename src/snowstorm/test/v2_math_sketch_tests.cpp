// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/sketch_engine.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/schedule.h>
#include <algorithm>
#include <vector>

namespace {
using namespace snowstorm;
using detail::SketchEngine;
using snowstorm_math_test::Rng;

/** Each published cell must equal direct encoding of the current IDs, and the engine's
 * own encode must agree for an arbitrary range that may not be cached. */
void check_against_encode(const SketchEngine &engine, const std::vector<ShortId> &ids,
                          Rng &rng, SymbolIndex maximum) {
    const auto view = engine.view();
    BOOST_REQUIRE(std::is_sorted(view.indices.begin(), view.indices.end()));
    BOOST_REQUIRE(std::adjacent_find(view.indices.begin(), view.indices.end()) == view.indices.end());
    std::vector<Cell> expected;
    for (std::size_t start = 0, stop; start < view.indices.size(); start = stop) {
        stop = start + 1;
        while (stop < view.indices.size() && view.indices[stop] == view.indices[stop - 1] + 1) ++stop;
        expected.resize(stop - start);
        BOOST_REQUIRE(encode(ids, {view.indices[start], view.indices[stop - 1] + 1}, expected) == Error::ok);
        for (auto i = start; i < stop; ++i) {
            BOOST_REQUIRE_EQUAL(view.counts[i], expected[i - start].count);
            BOOST_REQUIRE_EQUAL(view.s1[i], expected[i - start].s1);
            BOOST_REQUIRE_EQUAL(view.s3[i], expected[i - start].s3);
            BOOST_REQUIRE_EQUAL(view.s5[i], expected[i - start].s5);
        }
    }
    const auto begin = rng.bounded(maximum + 1);
    const auto end = std::min(maximum + 1, begin + rng.bounded(32));
    std::vector<Cell> direct(end - begin), through_engine(end - begin);
    BOOST_REQUIRE(encode(ids, {begin, end}, direct) == Error::ok);
    BOOST_REQUIRE(engine.encode({begin, end}, through_engine) == Error::ok);
    for (std::size_t i = 0; i < direct.size(); ++i) {
        BOOST_REQUIRE_EQUAL(through_engine[i].count, direct[i].count);
        BOOST_REQUIRE_EQUAL(through_engine[i].s1, direct[i].s1);
        BOOST_REQUIRE_EQUAL(through_engine[i].s3, direct[i].s3);
        BOOST_REQUIRE_EQUAL(through_engine[i].s5, direct[i].s5);
    }
}

Range random_range(Rng &rng, SymbolIndex maximum) {
    const auto shape = rng.bounded(4);
    SymbolIndex begin{}, length{};
    if (shape == 0) { begin = 0; length = 1 + rng.bounded(16); }            // Prefix.
    else if (shape == 1) { begin = rng.bounded(32); length = rng.bounded(4); } // Near overlap.
    else if (shape == 2) { begin = rng.bounded(maximum + 1); length = 1; }  // Sparse probe.
    else { begin = rng.bounded(maximum + 1); length = rng.bounded(64); }    // Anywhere.
    return {begin, std::min(begin + length, maximum + 1)};
}
} // namespace

namespace {
/** Every hit of one item in the whole index domain, from the public iterator. */
std::vector<SymbolIndex> full_schedule(ShortId id) {
    std::vector<SymbolIndex> hits;
    ScheduleIterator iterator(id, (std::uint64_t{1} << 40) - 1);
    while (const auto index = iterator.next()) hits.push_back(*index);
    return hits;
}
/** What one item's cursor must do, worked out from its schedule alone: a statement of the
 * walking rule that shares no code with the engine. Hits are read from the row, or walked
 * from its end. Forward walking takes one step per hit newly passed.
 */
class StepModel {
    static constexpr std::size_t ROW = 32;
    std::vector<SymbolIndex> hits_;
    std::size_t walked_{1};
    std::size_t row_length() const {
        std::size_t length = 0;
        while (length < walked_ && length < ROW && hits_[length] <= 0xffffffffULL) ++length;
        return length;
    }
public:
    explicit StepModel(ShortId id) : hits_(full_schedule(id)) {}
    std::uint64_t extend(Range range) {
        std::uint64_t steps = 0;
        const auto last = hits_[walked_ - 1];
        const auto high = std::min(range.end, last + 1);
        if (range.begin < high) {
            const auto stored = row_length();
            if (stored < walked_ && hits_[stored - 1] < high) {
                auto j = stored;
                while (j < hits_.size() && hits_[j] < high) { ++j; ++steps; }
                ++steps;  // The step that finds the first hit at or past the end.
            }
        }
        while (walked_ < hits_.size() && hits_[walked_] < range.end) { ++walked_; ++steps; }
        return steps;
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_sketch)

// Required check: arbitrary extension orders, including overlapping, non-contiguous
// and descending ranges, against direct encode after every operation.
BOOST_AUTO_TEST_CASE(extension_equals_encode_in_random_orders) {
    for (std::uint64_t trial = 0; trial < 2000; ++trial) {
        Rng rng(0x51e70000 + trial);
        const SymbolIndex maximum = trial % 3 == 0 ? 63 : trial % 3 == 1 ? 1023 : (std::uint64_t{1} << 39) - 1;
        const std::size_t capacity = 8 + rng.bounded(std::min<std::uint64_t>(maximum - 7, 256));
        SketchEngine engine(48, capacity, maximum);
        std::vector<ShortId> ids;
        for (int op = 0; op < 24; ++op) {
            const auto action = rng.bounded(5);
            if (action == 0 && ids.size() < 48) {
                const auto id = rng.nonzero();
                BOOST_REQUIRE(engine.add(id) == Error::ok);
                ids.push_back(id);
            } else if (action == 1 && !ids.empty()) {
                const auto at = rng.bounded(ids.size());
                BOOST_REQUIRE(engine.remove(ids[at]) == Error::ok);
                ids[at] = ids.back(); ids.pop_back();
            } else {
                const auto error = engine.cache_range(random_range(rng, maximum));
                BOOST_REQUIRE(error == Error::ok || error == Error::capacity);
            }
            // Direct encoding walks each item to each high index, so sample those trials.
            if (maximum <= 1023 || rng.bounded(8) == 0) check_against_encode(engine, ids, rng, maximum);
        }
        check_against_encode(engine, ids, rng, maximum);
    }
}

// An extension is interleaved with mutation. Nothing may be visible before the final
// call, and the published result must be exact for the set at that moment.
BOOST_AUTO_TEST_CASE(budgeted_extension_with_concurrent_mutation_equals_encode) {
    for (std::uint64_t trial = 0; trial < 2000; ++trial) {
        Rng rng(0x51e71000 + trial);
        const SymbolIndex maximum = trial % 4 != 3 ? 1023 : (std::uint64_t{1} << 39) - 1;
        SketchEngine engine(64, 512, maximum);
        std::vector<ShortId> ids;
        const auto start = rng.bounded(40);
        for (std::size_t i = 0; i < start; ++i) {
            ids.push_back(rng.nonzero());
            BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
        }
        BOOST_REQUIRE(engine.cache_range(random_range(rng, maximum)) == Error::ok);
        BOOST_REQUIRE(engine.cache_range(random_range(rng, maximum)) == Error::ok);
        for (int job = 0; job < 4; ++job) {
            const auto range = random_range(rng, maximum);
            const auto published = engine.view().indices.size();
            const auto started = engine.begin_extension(range);
            BOOST_REQUIRE(started == Error::ok || started == Error::capacity);
            if (started != Error::ok) continue;
            while (engine.extension_active()) {
                BOOST_REQUIRE_EQUAL(engine.view().indices.size(), published);
                const auto action = rng.bounded(4);
                if (action == 0 && ids.size() < 64) {
                    ids.push_back(rng.nonzero());
                    BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
                } else if (action == 1 && !ids.empty()) {
                    const auto at = rng.bounded(ids.size());
                    BOOST_REQUIRE(engine.remove(ids[at]) == Error::ok);
                    ids[at] = ids.back(); ids.pop_back();
                }
                if (rng.bounded(8) == 0) check_against_encode(engine, ids, rng, maximum);
                const auto progress = engine.continue_extension(1 + rng.bounded(8));
                BOOST_REQUIRE(progress.error == Error::ok);
                BOOST_REQUIRE_EQUAL(progress.done, !engine.extension_active());
            }
            const auto view = engine.view();
            for (auto index = range.begin; index < range.end; ++index)
                BOOST_REQUIRE(std::binary_search(view.indices.begin(), view.indices.end(), index));
            check_against_encode(engine, ids, rng, maximum);
        }
    }
}

// The budget limits one call, not the job. With budget 1, each call does exactly one
// item or the publish, so the number of calls is bounded by the current item count.
BOOST_AUTO_TEST_CASE(budget_bounds_each_call_and_always_makes_progress) {
    constexpr std::size_t ITEMS = 2000;
    SketchEngine engine(ITEMS, 4096, (std::uint64_t{1} << 39) - 1);
    Rng rng(0x51e72000);
    for (std::size_t i = 0; i < ITEMS; ++i) BOOST_REQUIRE(engine.add(rng.nonzero()) == Error::ok);
    BOOST_REQUIRE(engine.begin_extension({0, 4096}) == Error::ok);
    BOOST_REQUIRE(engine.continue_extension(0).error == Error::invalid_argument);
    std::uint64_t calls = 0, total = 0, largest_item = 0;
    while (true) {
        const auto progress = engine.continue_extension(1);
        BOOST_REQUIRE(progress.error == Error::ok);
        ++calls; total += progress.work;
        if (progress.done) break;
        if (calls > 1) largest_item = std::max(largest_item, progress.work);
    }
    BOOST_CHECK_EQUAL(calls, ITEMS + 1);
    // Schedule walks reach about 2*ln(4096)=17 hits per item, so no item is near this.
    BOOST_CHECK_LT(largest_item, 128U);
    BOOST_CHECK_LT(total, ITEMS * 64 + 2 * 4096);
    // Monotone walk: re-requesting the range, or a smaller one, walks nothing.
    BOOST_REQUIRE(engine.cache_range({0, 4096}) == Error::ok);
    BOOST_CHECK(!engine.extension_active());
}

// A hostile range is refused before any work, leaving the cache as it was.
BOOST_AUTO_TEST_CASE(hostile_ranges_refused_without_mutation) {
    const SymbolIndex maximum = 1023;
    SketchEngine engine(8, 16, maximum);
    Rng rng(0x51e73000);
    std::vector<ShortId> ids{rng.nonzero(), rng.nonzero()};
    for (const auto id : ids) BOOST_REQUIRE(engine.add(id) == Error::ok);
    BOOST_REQUIRE(engine.cache_range({4, 8}) == Error::ok);
    for (const Range range : {Range{9, 3}, Range{0, maximum + 2},
                              Range{0, ~std::uint64_t{0}}, Range{~std::uint64_t{0} - 1, ~std::uint64_t{0}}}) {
        BOOST_CHECK(engine.cache_range(range) == Error::invalid_range);
        BOOST_CHECK(engine.begin_extension(range) == Error::invalid_range);
        BOOST_CHECK(!engine.extension_active());
    }
    BOOST_CHECK(engine.cache_range({0, 64}) == Error::capacity);
    BOOST_CHECK(engine.begin_extension({0, 64}) == Error::capacity);
    BOOST_CHECK_EQUAL(engine.view().indices.size(), 4U);
    check_against_encode(engine, ids, rng, maximum);
    BOOST_REQUIRE(engine.begin_extension({0, 2}) == Error::ok);
    BOOST_CHECK(engine.begin_extension({2, 3}) == Error::invalid_argument);
    engine.cancel_extension();
    BOOST_CHECK(!engine.extension_active());
    BOOST_CHECK_EQUAL(engine.view().indices.size(), 4U);
    check_against_encode(engine, ids, rng, maximum);
}

// The maximum-index range walks every item to the top of the domain. A range above the walked
// position then costs one comparison per item. One below it and past the row repeats the
// walk from the row's end, for every extension, and the charge has to say so.
BOOST_AUTO_TEST_CASE(repeated_high_index_ranges_are_charged_for_their_walks) {
    constexpr std::size_t ITEMS = 256;
    const SymbolIndex maximum = (std::uint64_t{1} << 39) - 1;
    SketchEngine engine(ITEMS, 512, maximum);
    Rng rng(0x51e74000);
    std::vector<ShortId> ids;
    for (std::size_t i = 0; i < ITEMS; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.begin_extension({maximum, maximum + 1}) == Error::ok);
    const auto first = engine.continue_extension(~std::uint64_t{0});
    BOOST_REQUIRE(first.done);
    BOOST_CHECK_GT(first.work, ITEMS * 16);
    BOOST_REQUIRE(engine.begin_extension({maximum - 1, maximum}) == Error::ok);
    const auto second = engine.continue_extension(~std::uint64_t{0});
    BOOST_REQUIRE(second.done);
    BOOST_CHECK_LE(second.work, ITEMS * 2 + 8);
    BOOST_REQUIRE(engine.begin_extension({maximum / 2, maximum / 2 + 1}) == Error::ok);
    const auto third = engine.continue_extension(~std::uint64_t{0});
    BOOST_REQUIRE(third.done);
    // About 20 hits lie past the row at this height, so each item pays for them.
    BOOST_CHECK_GT(third.work, ITEMS * 10);
    check_against_encode(engine, ids, rng, maximum);
}

// Generator steps measured against a model built from the schedule alone, for ranges above,
// inside and far past the row, ascending and descending. `work` covers every one of them.
BOOST_AUTO_TEST_CASE(work_covers_every_measured_schedule_step) {
    constexpr std::size_t ITEMS = 64;
    const SymbolIndex maximum = (std::uint64_t{1} << 39) - 1;
    SketchEngine engine(ITEMS, 512, maximum);
    Rng rng(0x51e7a000);
    std::vector<StepModel> models;
    for (std::size_t i = 0; i < ITEMS; ++i) {
        const auto id = rng.nonzero();
        BOOST_REQUIRE(engine.add(id) == Error::ok);
        models.emplace_back(id);
    }
    std::vector<Range> ranges{{0, 8}, {8, 16}, {4, 32}, {1000, 1004}, {1u << 20, (1u << 20) + 2}};
    for (std::uint64_t k = 0; k < 8; ++k) ranges.push_back({maximum / 2 + k * 3, maximum / 2 + k * 3 + 1});
    for (std::uint64_t k = 0; k < 8; ++k) ranges.push_back({maximum / 4 - k * 5, maximum / 4 - k * 5 + 1});
    ranges.push_back({maximum, maximum + 1});
    for (std::uint64_t k = 1; k < 8; ++k) ranges.push_back({maximum - k * 7, maximum - k * 7 + 1});
    for (const auto range : ranges) {
        BOOST_TEST_CONTEXT("range " << range.begin << " to " << range.end) {
            std::uint64_t expected = 0;
            for (auto &model : models) expected += model.extend(range);
            const auto before = engine.schedule_steps();
            BOOST_REQUIRE(engine.begin_extension(range) == Error::ok);
            std::uint64_t work = 0;
            while (engine.extension_active()) work += engine.continue_extension(7).work;
            BOOST_CHECK_EQUAL(engine.schedule_steps() - before, expected);
            BOOST_CHECK_GE(work, expected + ITEMS);
        }
    }
}

// A remove must not walk an item whose schedule has no hit near the cached cells. Removing
// the early exit that gives this repeats the walk per remove, though every cell stays exact.
BOOST_AUTO_TEST_CASE(remove_walks_nothing_when_no_hit_falls_in_cached_cells) {
    constexpr std::size_t ITEMS = 128;
    const SymbolIndex maximum = (std::uint64_t{1} << 39) - 1;
    SketchEngine engine(ITEMS, 8, maximum);
    Rng rng(0x51e7b000);
    std::vector<ShortId> ids;
    for (std::size_t i = 0; i < ITEMS; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.cache_range({maximum, maximum + 1}) == Error::ok);
    const auto before = engine.schedule_steps();
    for (std::size_t i = 0; i < ITEMS / 2; ++i) BOOST_REQUIRE(engine.remove(ids[i]) == Error::ok);
    BOOST_CHECK_EQUAL(engine.schedule_steps(), before);
}

// The charge has to reach publication. A descending one-cell range rotates every cached cell,
// and merging alternate indices moves about S*log2(S)/2 cells.
BOOST_AUTO_TEST_CASE(publication_moves_are_in_the_work) {
    constexpr std::size_t CELLS = 4096;
    SketchEngine engine(8, 2 * CELLS + 2, 1u << 16);
    Rng rng(0x51e7c000);
    for (int i = 0; i < 8; ++i) BOOST_REQUIRE(engine.add(rng.nonzero()) == Error::ok);
    BOOST_REQUIRE(engine.cache_range({1, CELLS + 1}) == Error::ok);
    BOOST_REQUIRE(engine.begin_extension({0, 1}) == Error::ok);
    const auto rotated = engine.continue_extension(~std::uint64_t{0});
    BOOST_REQUIRE(rotated.done);
    BOOST_CHECK_GE(rotated.work, CELLS);

    SketchEngine alternate(8, 2 * CELLS + 2, 1u << 16);
    for (int i = 0; i < 8; ++i) BOOST_REQUIRE(alternate.add(rng.nonzero()) == Error::ok);
    for (std::uint64_t i = 0; i < CELLS; ++i) BOOST_REQUIRE(alternate.cache_range({2 * i, 2 * i + 1}) == Error::ok);
    BOOST_REQUIRE(alternate.begin_extension({0, 2 * CELLS}) == Error::ok);
    const auto merged = alternate.continue_extension(~std::uint64_t{0});
    BOOST_REQUIRE(merged.done);
    BOOST_CHECK_GE(merged.work, CELLS * 10);  // Labelling and setup alone come to about 3.
    BOOST_CHECK_EQUAL(alternate.view().indices.size(), 2 * CELLS);
    // The other half of the claim: a range joining a consecutive run needs no search.
    SketchEngine run(8, 2 * CELLS, 1u << 16);
    for (int i = 0; i < 8; ++i) BOOST_REQUIRE(run.add(rng.nonzero()) == Error::ok);
    BOOST_REQUIRE(run.cache_range({0, CELLS}) == Error::ok);
    BOOST_REQUIRE(run.begin_extension({0, CELLS + 4}) == Error::ok);
    BOOST_CHECK_LT(run.continue_extension(~std::uint64_t{0}).work, 8 * 64 + CELLS * 2 + 64);
}

// A stale position after a remove loses the next item added: it lands below the position
// and nobody visits it. Reach this with every current item staged but nothing published.
BOOST_AUTO_TEST_CASE(remove_after_all_items_staged_keeps_the_next_add) {
    const SymbolIndex maximum = 1023;
    SketchEngine engine(16, 64, maximum);
    Rng rng(0x51e7d000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 8; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.begin_extension({0, 32}) == Error::ok);
    for (int i = 0; i < 8; ++i) BOOST_REQUIRE(!engine.continue_extension(1).done);
    BOOST_REQUIRE(engine.remove(ids.back()) == Error::ok);
    ids.pop_back();
    ids.push_back(rng.nonzero());
    BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    while (engine.extension_active()) BOOST_REQUIRE(engine.continue_extension(1).error == Error::ok);
    BOOST_CHECK_EQUAL(engine.view().indices.size(), 32U);
    check_against_encode(engine, ids, rng, maximum);
}

// Hits past 2^32 cannot be in a 32-bit row. Mean hits below 2^32 are about 44, so a few
// items in a hundred pass that height with room left in the row: they are the case that
// matters, and random ranges almost never land on one of their hits. Walk to the top first,
// so the later read of each aimed cell goes through the row.
BOOST_AUTO_TEST_CASE(hits_above_32_bits_stay_out_of_the_row) {
    const SymbolIndex maximum = (std::uint64_t{1} << 39) - 1;
    Rng rng(0x51e7e000);
    constexpr std::size_t WANTED = 16;
    std::vector<ShortId> ids;
    std::vector<SymbolIndex> aimed;
    while (ids.size() < WANTED) {
        const auto id = rng.nonzero();
        const auto hits = full_schedule(id);
        std::size_t low = 0;
        while (low < hits.size() && hits[low] <= 0xffffffffULL) ++low;
        if (low >= 32 || low >= hits.size() || hits[low] > maximum) continue;
        ids.push_back(id);
        aimed.push_back(hits[low]);
    }
    SketchEngine engine(WANTED + 1, WANTED + 8, maximum);
    for (const auto id : ids) BOOST_REQUIRE(engine.add(id) == Error::ok);
    BOOST_REQUIRE(engine.cache_range({maximum, maximum + 1}) == Error::ok);
    for (const auto index : aimed) BOOST_REQUIRE(engine.cache_range({index, index + 1}) == Error::ok);
    check_against_encode(engine, ids, rng, maximum);
    // And through the update path: a remove must clear those cells exactly.
    for (const auto id : ids) BOOST_REQUIRE(engine.remove(id) == Error::ok);
    const auto view = engine.view();
    for (std::size_t i = 0; i < view.indices.size(); ++i) {
        BOOST_REQUIRE_EQUAL(view.counts[i], 0);
        BOOST_REQUIRE_EQUAL(view.s1[i], 0U);
    }
}

// The row's size is a claim about reachable ranges, not about all of them.
BOOST_AUTO_TEST_CASE(row_covers_nearly_every_item_only_at_reachable_indices) {
    Rng rng(0x51e7f000);
    const auto share_over_row = [&](SymbolIndex end) {
        std::size_t over = 0;
        constexpr std::size_t SAMPLES = 4000;
        for (std::size_t i = 0; i < SAMPLES; ++i) {
            ScheduleIterator iterator(rng.nonzero(), end - 1);
            std::size_t hits = 0;
            while (iterator.next()) ++hits;
            if (hits > 32) ++over;
        }
        return static_cast<double>(over) / SAMPLES;
    };
    BOOST_CHECK_LT(share_over_row(131072), 0.05);
    BOOST_CHECK_GT(share_over_row(std::uint64_t{1} << 39), 0.95);
}

// The reachable set at the largest set size: 74,892 prefix cells and probes to 131071. The
// probe cell must not take the prefix's room, in either order, when the cache is sized by
// cached_cell_limit. Sampled cells are summed directly from the schedule, because the free
// encode's duplicate check is quadratic at this size.
BOOST_AUTO_TEST_CASE(probe_cell_leaves_room_for_the_whole_prefix_at_the_largest_set) {
    constexpr std::uint64_t M = 262112, MAX_CELLS = 74892;
    const SymbolIndex maximum = 64 * M + 4096;
    Rng rng(0x51e80000);
    std::vector<ShortId> ids;
    for (std::uint64_t i = 0; i < M; ++i) ids.push_back(rng.nonzero());
    BOOST_CHECK_EQUAL(detail::cached_cell_limit(MAX_CELLS, M), MAX_CELLS + 1);

    // Why the extra cell is needed.
    {
        SketchEngine tight(M, MAX_CELLS, maximum);
        BOOST_REQUIRE(tight.cache_range({131071, 131072}) == Error::ok);
        BOOST_CHECK(tight.begin_extension({0, MAX_CELLS}) == Error::capacity);
    }
    const auto check_cell = [&](const SketchEngine &engine, SymbolIndex index) {
        std::int32_t count = 0;
        std::uint64_t s1 = 0;
        for (const auto id : ids) {
            if (schedule_includes(id, index)) { ++count; s1 ^= id; }
        }
        const auto view = engine.view();
        const auto found = std::lower_bound(view.indices.begin(), view.indices.end(), index);
        BOOST_REQUIRE(found != view.indices.end() && *found == index);
        const auto at = static_cast<std::size_t>(found - view.indices.begin());
        BOOST_CHECK_EQUAL(view.counts[at], count);
        BOOST_CHECK_EQUAL(view.s1[at], s1);
    };
    for (const bool probe_first : {true, false}) {
        SketchEngine engine(M, detail::cached_cell_limit(MAX_CELLS, M), maximum);
        for (const auto id : ids) BOOST_REQUIRE(engine.add(id) == Error::ok);
        const auto extend = [&](Range range) {
            BOOST_REQUIRE(engine.begin_extension(range) == Error::ok);
            while (engine.extension_active()) BOOST_REQUIRE(engine.continue_extension(1u << 20).error == Error::ok);
        };
        if (probe_first) extend({131071, 131072});
        extend({0, MAX_CELLS});
        for (unsigned j = 1; ((std::uint64_t{1} << j) - 1) <= M; ++j) {
            extend({(std::uint64_t{1} << j) - 1, std::uint64_t{1} << j});
        }
        BOOST_CHECK_EQUAL(engine.view().indices.size(), MAX_CELLS + 1);
        for (const SymbolIndex index : {SymbolIndex{0}, SymbolIndex{1}, MAX_CELLS - 1, SymbolIndex{131071}}) check_cell(engine, index);
    }
}

// Across set sizes: the limit is the prefix plus each probe index above it, which is one
// cell from 131071 items and none below that.
BOOST_AUTO_TEST_CASE(cached_cell_limit_matches_the_probe_list) {
    const auto max_cells = [](std::uint64_t m) { return std::min<std::uint64_t>(64 * m + 4097, 74892); };
    for (const std::uint64_t m : {1ULL, 2ULL, 1023ULL, 8192ULL, 74891ULL, 74892ULL, 74893ULL, 131070ULL, 131071ULL, 262112ULL}) {
        const auto cells = max_cells(m);
        std::uint64_t above = 0;
        for (std::uint64_t index = 1; index <= m; index = 2 * index + 1) above += index >= cells;
        BOOST_CHECK_EQUAL(detail::cached_cell_limit(cells, m), cells + above);
        BOOST_CHECK_EQUAL(above, m >= 131071 ? 1U : 0U);
    }
}

// One staged range at a time. A second request is told so and can see which range holds the
// slot, and a parked extension blocks neither updates nor reads. Cancelling frees the slot.
BOOST_AUTO_TEST_CASE(a_parked_extension_is_visible_and_blocks_nothing_else) {
    const SymbolIndex maximum = 1023;
    SketchEngine engine(16, 128, maximum);
    Rng rng(0x51e81000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 8; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_CHECK(!engine.extension_range().has_value());
    BOOST_REQUIRE(engine.begin_extension({0, 64}) == Error::ok);
    BOOST_REQUIRE(!engine.continue_extension(1).done);
    BOOST_REQUIRE(engine.extension_range().has_value());
    BOOST_CHECK_EQUAL(engine.extension_range()->end, 64U);
    BOOST_CHECK(engine.begin_extension({100, 101}) == Error::invalid_argument);
    ids.push_back(rng.nonzero());
    BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    BOOST_REQUIRE(engine.remove(ids.front()) == Error::ok);
    ids.erase(ids.begin());
    std::vector<Cell> direct(4), through_engine(4);
    BOOST_REQUIRE(encode(ids, {500, 504}, direct) == Error::ok);
    BOOST_REQUIRE(engine.encode({500, 504}, through_engine) == Error::ok);
    for (std::size_t i = 0; i < 4; ++i) BOOST_CHECK_EQUAL(through_engine[i].s1, direct[i].s1);
    engine.cancel_extension();
    BOOST_CHECK(!engine.extension_range().has_value());
    BOOST_CHECK(engine.begin_extension({100, 101}) == Error::ok);
}

BOOST_AUTO_TEST_CASE(storage_growth_keeps_staged_cells) {
    Rng rng(0x51e75000);
    const SymbolIndex maximum = 1023;
    SketchEngine engine(32, 8, maximum);
    std::vector<ShortId> ids;
    for (int i = 0; i < 32; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.begin_extension({0, 8}) == Error::ok);
    BOOST_REQUIRE(!engine.continue_extension(1).done);
    engine.reserve_symbols(64);
    while (engine.extension_active()) BOOST_REQUIRE(engine.continue_extension(4).error == Error::ok);
    BOOST_CHECK_EQUAL(engine.view().indices.size(), 8U);
    check_against_encode(engine, ids, rng, maximum);
}

// Above about 32 hits a row is full and hits continue by walking. High maxima reach
// that: a schedule to 2^39 has about 50 hits, so these are the overflow path.
BOOST_AUTO_TEST_CASE(long_schedules_past_the_row_stay_exact) {
    const SymbolIndex maximum = (std::uint64_t{1} << 39) - 1;
    SketchEngine engine(128, 256, maximum);
    Rng rng(0x51e77000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 128; ++i) {
        ids.push_back(rng.nonzero());
        BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
    }
    BOOST_REQUIRE(engine.cache_range({0, 8}) == Error::ok);
    BOOST_REQUIRE(engine.cache_range({maximum - 64, maximum + 1}) == Error::ok);
    BOOST_REQUIRE(engine.cache_range({1000000, 1000064}) == Error::ok);
    check_against_encode(engine, ids, rng, maximum);
    for (int round = 0; round < 64; ++round) {
        const auto at = rng.bounded(ids.size());
        BOOST_REQUIRE(engine.remove(ids[at]) == Error::ok);
        ids[at] = rng.nonzero();
        BOOST_REQUIRE(engine.add(ids[at]) == Error::ok);
    }
    check_against_encode(engine, ids, rng, maximum);
    for (const auto id : ids) BOOST_REQUIRE(engine.remove(id) == Error::ok);
    const auto view = engine.view();
    for (std::size_t i = 0; i < view.indices.size(); ++i) {
        BOOST_REQUIRE_EQUAL(view.counts[i], 0);
        BOOST_REQUIRE_EQUAL(view.s1[i], 0U);
        BOOST_REQUIRE_EQUAL(view.s3[i], 0U);
        BOOST_REQUIRE_EQUAL(view.s5[i], 0U);
    }
}

// A range below the dense run, or one that joins it, must leave direct indexing exact.
BOOST_AUTO_TEST_CASE(direct_index_follows_every_cached_shape) {
    const SymbolIndex maximum = 4095;
    Rng rng(0x51e78000);
    for (const std::vector<Range> &shape : std::vector<std::vector<Range>>{
             {{0, 64}}, {{64, 128}, {0, 64}}, {{8, 16}, {32, 40}, {16, 32}, {0, 8}},
             {{100, 200}, {4000, 4001}, {50, 100}, {200, 201}}, {{7, 8}, {6, 7}, {5, 6}}}) {
        SketchEngine engine(64, 512, maximum);
        std::vector<ShortId> ids;
        for (const auto range : shape) {
            ids.push_back(rng.nonzero());
            BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
            BOOST_REQUIRE(engine.cache_range(range) == Error::ok);
            check_against_encode(engine, ids, rng, maximum);
        }
        for (int i = 0; i < 32; ++i) {
            ids.push_back(rng.nonzero());
            BOOST_REQUIRE(engine.add(ids.back()) == Error::ok);
        }
        check_against_encode(engine, ids, rng, maximum);
        while (ids.size() > 3) {
            BOOST_REQUIRE(engine.remove(ids.back()) == Error::ok);
            ids.pop_back();
        }
        check_against_encode(engine, ids, rng, maximum);
    }
}

// Every byte of the index arrays is charged, and they are bounded by the admitted-item
// capacity: nothing grows with the set of IDs a peer shows us.
BOOST_AUTO_TEST_CASE(index_arrays_are_bounded_and_charged) {
    SketchEngine engine(100, 64, 1023);
    const auto memory = engine.memory();
    BOOST_CHECK_EQUAL(memory.schedule_row_bytes, 100U * 128U);
    BOOST_CHECK_LE(memory.item_record_bytes, 128U);
    BOOST_CHECK_LE(memory.schedule_row_bytes / 100U, 128U);
    BOOST_CHECK_EQUAL(memory.requested_bytes(),
                      memory.object_bytes + memory.powers_capacity * memory.item_record_bytes +
                      memory.schedule_row_bytes + memory.index_capacity * memory.index_record_bytes +
                      memory.symbol_capacity * (sizeof(SymbolIndex) + sizeof(std::int32_t) + 3 * sizeof(std::uint64_t)));
    Rng rng(0x51e79000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 100; ++i) ids.push_back(rng.nonzero());
    for (const auto id : ids) BOOST_REQUIRE(engine.add(id) == Error::ok);
    BOOST_CHECK(engine.add(rng.nonzero()) == Error::capacity);
    BOOST_REQUIRE(engine.cache_range({0, 64}) == Error::ok);
    for (const auto id : ids) BOOST_REQUIRE(engine.remove(id) == Error::ok);
    BOOST_CHECK_EQUAL(engine.memory().requested_bytes(), memory.requested_bytes());
}

// Hot paths stay off the heap after construction. The probe fails rather than skips
// wherever it cannot see allocation.
BOOST_AUTO_TEST_CASE(extension_and_updates_never_allocate) {
    SketchEngine engine(1024, 2048, (std::uint64_t{1} << 39) - 1);
    Rng rng(0x51e76000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 1024; ++i) ids.push_back(rng.nonzero());
    std::vector<Cell> out(256);
    BOOST_REQUIRE_MESSAGE(snowstorm_math_test::heap_probe_sees_allocation(),
                          "no way to observe allocation in this build, so this test proves nothing");
    const auto before = snowstorm_math_test::heap_probe();
    for (const auto id : ids) (void)engine.add(id);
    (void)engine.cache_range({8, 64});
    (void)engine.cache_range({0, 128});      // Overlaps, so it merges.
    (void)engine.begin_extension({1000, 1500});
    (void)engine.continue_extension(16);
    (void)engine.remove(ids[0]);
    (void)engine.add(ids[0]);
    while (engine.extension_active()) (void)engine.continue_extension(4096);
    (void)engine.encode({100000, 100256}, out);
    for (const auto id : ids) (void)engine.remove(id);
    BOOST_CHECK_EQUAL(snowstorm_math_test::heap_probe(), before);
}

BOOST_AUTO_TEST_SUITE_END()
