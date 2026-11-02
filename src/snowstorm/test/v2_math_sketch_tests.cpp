// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/sketch_engine.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/schedule.h>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <stdlib.h>
#include <new>
#include <vector>

namespace {
using namespace snowstorm;
using detail::SketchEngine;
using snowstorm_math_test::Rng;

std::atomic<std::uint64_t> heap_calls{0};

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

// Replacing global allocation lets a test prove a path never reaches the heap. A
// jemalloc build force-loads its own definitions, so only other builds, including the
// sanitizer build, define SNOWSTORM_TEST_COUNT_HEAP and enforce the no-allocation test.
#ifdef SNOWSTORM_TEST_COUNT_HEAP
void *operator new(std::size_t size) {
    heap_calls.fetch_add(1, std::memory_order_relaxed);
    if (void *pointer = std::malloc(size != 0 ? size : 1)) return pointer;
    throw std::bad_alloc();
}
void *operator new(std::size_t size, std::align_val_t alignment) {
    heap_calls.fetch_add(1, std::memory_order_relaxed);
    void *pointer{};
    if (posix_memalign(&pointer, static_cast<std::size_t>(alignment), size != 0 ? size : 1) == 0) return pointer;
    throw std::bad_alloc();
}
void operator delete(void *pointer) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::align_val_t) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t, std::align_val_t) noexcept { std::free(pointer); }
#endif

namespace {
[[maybe_unused]] bool allocation_visible() {
    const auto before = heap_calls.load();
    // A direct call: the compiler may elide a new/delete expression pair.
    ::operator delete(::operator new(8));
    return heap_calls.load() != before;
}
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
    BOOST_CHECK_LT(total, ITEMS * 64 + 3 * 4096);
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

// The maximum-index range walks every item to the top of the domain. The monotone
// walk means a peer repeating it costs one item comparison per item afterwards.
BOOST_AUTO_TEST_CASE(repeated_high_index_ranges_do_not_repeat_walks) {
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
    BOOST_CHECK_LE(second.work, ITEMS + 8);
    check_against_encode(engine, ids, rng, maximum);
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

// Hot paths stay off the heap after construction.
BOOST_AUTO_TEST_CASE(extension_and_updates_never_allocate) {
    SketchEngine engine(1024, 2048, (std::uint64_t{1} << 39) - 1);
    Rng rng(0x51e76000);
    std::vector<ShortId> ids;
    for (int i = 0; i < 1024; ++i) ids.push_back(rng.nonzero());
    std::vector<Cell> out(256);
#ifdef SNOWSTORM_TEST_COUNT_HEAP
    BOOST_REQUIRE(allocation_visible());
#else
    BOOST_TEST_MESSAGE("allocation counter inactive in a jemalloc build");
#endif
    const auto before = heap_calls.load();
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
    BOOST_CHECK_EQUAL(heap_calls.load(), before);
}

BOOST_AUTO_TEST_SUITE_END()
