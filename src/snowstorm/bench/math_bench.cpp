// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Benchmarks for the mathematical optimizations. Build and run:
//   ninja -C <build> snowstorm-math-bench
//   <build>/src/snowstorm/snowstorm-math-bench [sketch] [updates] [charge] [field] [occupancy]
// Each figure is the fastest of several repetitions, which reduces, and does not
// remove, interference from other work on the machine. Compare ratios on one run.
#include "../src/field_batch.h"
#include "../src/occupancy_estimate.h"
#include "../src/sketch_engine.h"
#include <snowstorm/schedule.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <random>
#include <set>
#include <vector>

using namespace snowstorm;
namespace {
using Clock = std::chrono::steady_clock;
volatile std::uint64_t sink;
constexpr std::uint64_t RNG_SEED = 0x9e3779b97f4a7c15ULL;
std::uint64_t rng_state = RNG_SEED;
std::uint64_t rng() {
    auto z = rng_state += 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
std::vector<ShortId> distinct_ids(std::size_t count) {
    std::set<ShortId> ids;
    while (ids.size() < count) {
        const auto id = rng();
        if (id != 0) ids.insert(id);
    }
    return {ids.begin(), ids.end()};
}
template <typename F> double best_seconds(int repetitions, F &&body) {
    double best = 1e30;
    for (int i = 0; i < repetitions; ++i) {
        const auto start = Clock::now();
        body();
        best = std::min(best, std::chrono::duration<double>(Clock::now() - start).count());
    }
    return best;
}

/** The extension algorithm this benchmark replaced: every item tested against every
 * index by walking its schedule, and the sorted arrays shifted per inserted index.
 */
class ReplacedCache {
    std::vector<ItemPowers> items_;
    std::vector<SymbolIndex> indices_;
    std::vector<Cell> cells_;
public:
    explicit ReplacedCache(std::span<const ShortId> ids) {
        for (const auto id : ids) items_.push_back(item_powers(id));
    }
    void cache_range(Range range) {
        for (auto index = range.begin; index < range.end; ++index) {
            Cell cell{};
            for (const auto &powers : items_) {
                if (schedule_includes(powers.item, index)) (void)cell_add(cell, powers, Sign::positive);
            }
            const auto pos = std::lower_bound(indices_.begin(), indices_.end(), index) - indices_.begin();
            indices_.insert(indices_.begin() + pos, index);
            cells_.insert(cells_.begin() + pos, cell);
        }
    }
    Cell first() const { return cells_.front(); }
};

void bench_extension() {
    std::puts("sketch extension, doubling prefix to 4096 cells");
    for (const std::size_t count : {std::size_t{1000}, std::size_t{8192}}) {
        const auto ids = distinct_ids(count);
        const auto engine_run = [&](std::uint64_t budget) {
            detail::SketchEngine engine(count, 4096, 74894);
            for (const auto id : ids) (void)engine.add(id);
            SymbolIndex low = 0;
            for (const SymbolIndex high : {1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}) {
                if (budget == 0) {
                    (void)engine.cache_range({low, high});
                } else {
                    (void)engine.begin_extension({low, high});
                    while (engine.extension_active()) (void)engine.continue_extension(budget);
                }
                low = high;
            }
            sink = engine.view().s1[0];
        };
        const auto add_only = best_seconds(5, [&] {
            detail::SketchEngine engine(count, 4096, 74894);
            for (const auto id : ids) (void)engine.add(id);
            sink = engine.size();
        });
        const auto batched = best_seconds(5, [&] { engine_run(0); });
        const auto budgeted = best_seconds(5, [&] { engine_run(4096); });
        const auto one_shot = best_seconds(5, [&] {
            detail::SketchEngine engine(count, 4096, 74894);
            for (const auto id : ids) (void)engine.add(id);
            (void)engine.cache_range({0, 4096});
            sink = engine.view().s1[0];
        });
        std::vector<Cell> output(4096);
        const auto direct = best_seconds(3, [&] {
            (void)encode(ids, {0, 4096}, output);
            sink = output[0].s1;
        });
        const auto replaced = best_seconds(1, [&] {
            ReplacedCache cache(ids);
            SymbolIndex low = 0;
            for (const SymbolIndex high : {1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}) {
                cache.cache_range({low, high});
                low = high;
            }
            sink = cache.first().s1;
        });
        std::printf("N=%zu: replaced %.1f ms; doubling %.2f ms (of which adds %.2f ms); budget 4096 %.2f ms; "
                    "one call %.2f ms; encode %.2f ms; ratio replaced/doubling %.0f\n",
                    count, replaced * 1e3, batched * 1e3, add_only * 1e3, budgeted * 1e3, one_shot * 1e3,
                    direct * 1e3, replaced / batched);
    }
}

std::vector<detail::OccupancyCell> honest_cells(std::uint64_t difference, SymbolIndex cells) {
    std::vector<detail::OccupancyCell> result;
    for (SymbolIndex i = 1; i < cells; ++i) result.push_back({i, true});
    for (std::uint64_t item = 0; item < difference; ++item) {
        auto id = rng();
        if (id == 0) id = 1;
        ScheduleIterator iterator(id, cells - 1);
        while (const auto index = iterator.next()) if (*index != 0) result[*index - 1].empty = false;
    }
    return result;
}

void bench_occupancy() {
    std::puts("occupancy estimate: time; a full likelihood scan over the same range for comparison");
    for (const std::uint64_t cells : {2048U, 16384U}) {
        const auto difference = cells / 2, upper = 4 * difference;
        const auto sketch = honest_cells(difference, cells);
        std::vector<detail::OccupancyTerm> workspace(sketch.size());
        detail::OccupancyConfig config;
        config.upper_bound = upper;
        detail::OccupancyEstimate result;
        const auto fast = best_seconds(7, [&] { result = detail::estimate_occupancy(sketch, workspace, config); sink = result.value; });
        std::uint64_t scanned = 0;
        const auto scan = best_seconds(1, [&] {
            double best = -1e300;
            for (std::uint64_t d = 1; d <= upper; ++d) {
                double total = 0;
                for (const auto &cell : sketch) {
                    const auto log_q = std::log1p(-2.0 / (static_cast<double>(cell.index) + 2.0));
                    const auto absent = static_cast<double>(d) * log_q;
                    total += cell.empty ? absent : std::log(-std::expm1(absent));
                }
                if (total > best) { best = total; scanned = d; }
            }
            sink = scanned;
        });
        std::printf("m=%llu d=%llu: estimate %llu in %.3f ms; scan found %llu in %.1f ms; ratio %.0f\n",
                    static_cast<unsigned long long>(cells), static_cast<unsigned long long>(difference),
                    static_cast<unsigned long long>(result.value), fast * 1e3,
                    static_cast<unsigned long long>(scanned), scan * 1e3, scan / fast);
    }
    std::puts("default gate, honest prefixes, 2000 trials: censored share; uncensored relative bias and RMSE");
    for (const std::uint64_t cells : {4U, 8U, 16U, 32U, 64U, 128U, 256U, 1024U, 4096U}) {
        for (const std::uint64_t difference : {cells / 2, cells, 2 * cells, 8 * cells}) {
            if (difference == 0) continue;
            const int trials = cells >= 1024 ? 200 : 2000;
            int censored = 0, estimated = 0;
            double bias = 0, squared = 0;
            for (int trial = 0; trial < trials; ++trial) {
                const auto sketch = honest_cells(difference, cells);
                std::vector<detail::OccupancyTerm> workspace(sketch.size());
                detail::OccupancyConfig config;
                config.upper_bound = 64 * cells;
                const auto result = detail::estimate_occupancy(sketch, workspace, config);
                if (result.status != detail::OccupancyStatus::estimate) { ++censored; continue; }
                ++estimated;
                const auto error = (static_cast<double>(result.value) - static_cast<double>(difference)) /
                                   static_cast<double>(difference);
                bias += error; squared += error * error;
            }
            std::printf("m=%-5llu d=%-6llu censored %5.1f%%", static_cast<unsigned long long>(cells),
                        static_cast<unsigned long long>(difference), 100.0 * censored / trials);
            if (estimated != 0) {
                std::printf("  bias %+.3f rmse %.3f (n=%d)", bias / estimated, std::sqrt(squared / estimated), estimated);
            }
            std::puts("");
        }
    }
}

/** The update this benchmark replaced: walk the schedule and search for each hit. */
void replaced_update(const ItemPowers &powers, std::span<const SymbolIndex> indices, std::span<std::int32_t> counts,
                     std::span<std::uint64_t> s1, std::span<std::uint64_t> s3, std::span<std::uint64_t> s5, int sign) {
    ScheduleIterator iterator(powers.item, indices.back());
    while (const auto index = iterator.next()) {
        const auto pos = std::lower_bound(indices.begin(), indices.end(), *index) - indices.begin();
        if (pos < static_cast<std::ptrdiff_t>(indices.size()) && indices[pos] == *index) {
            counts[pos] += sign; s1[pos] ^= powers.item; s3[pos] ^= powers.cube; s5[pos] ^= powers.fifth;
        }
    }
}

void bench_updates() {
    std::puts("sketch add and remove, 8192 items and 4096 cached cells, ns per operation");
    constexpr std::size_t ITEMS = 8192, SYMBOLS = 4096, BATCH = 4096;
    const auto ids = distinct_ids(ITEMS + BATCH);
    const auto base = std::span(ids).first(ITEMS);
    const auto extra = std::span(ids).subspan(ITEMS, BATCH);
    std::vector<SymbolIndex> indices(SYMBOLS);
    for (std::size_t i = 0; i < SYMBOLS; ++i) indices[i] = i;
    std::vector<std::int32_t> counts(SYMBOLS);
    std::vector<std::uint64_t> s1(SYMBOLS), s3(SYMBOLS), s5(SYMBOLS);
    std::vector<ItemPowers> powers;
    for (const auto id : extra) powers.push_back(item_powers(id));
    const auto replaced = best_seconds(5, [&] {
        for (const auto &item : powers) replaced_update(item, indices, counts, s1, s3, s5, 1);
    }) * 1e9 / BATCH;
    for (const auto shape : {0, 1}) {
        detail::SketchEngine engine(ITEMS + BATCH, SYMBOLS + 1, 74894);
        for (const auto id : base) (void)engine.add(id);
        if (shape == 0) {
            (void)engine.cache_range({0, SYMBOLS});
        } else {
            (void)engine.cache_range({0, SYMBOLS - 1});
            (void)engine.cache_range({SYMBOLS + 10, SYMBOLS + 11});
        }
        double add = 1e30, remove = 1e30;
        for (int repetition = 0; repetition < 7; ++repetition) {
            auto start = Clock::now();
            for (const auto id : extra) (void)engine.add(id);
            add = std::min(add, std::chrono::duration<double>(Clock::now() - start).count());
            start = Clock::now();
            for (const auto id : extra) (void)engine.remove(id);
            remove = std::min(remove, std::chrono::duration<double>(Clock::now() - start).count());
        }
        std::printf("%s: replaced update %.0f; first add %.0f; remove %.1f; ratio replaced/remove %.0f\n",
                    shape == 0 ? "contiguous cells" : "one cell past a gap", replaced,
                    add * 1e9 / BATCH, remove * 1e9 / BATCH, replaced / (remove * 1e9 / BATCH));
        // Each remove here directly follows its own add, so its lines are hot. The other
        // items, in shuffled order, are nearer what a real remove meets.
        std::vector<ShortId> shuffled(base.begin(), base.end());
        std::shuffle(shuffled.begin(), shuffled.end(), std::mt19937_64(RNG_SEED));
        shuffled.resize(BATCH);
        const auto start = Clock::now();
        for (const auto id : shuffled) (void)engine.remove(id);
        const auto cold = std::chrono::duration<double>(Clock::now() - start).count() * 1e9 / BATCH;
        std::printf("%s: remove in shuffled order %.1f, one pass; ratio replaced/remove %.1f\n",
                    shape == 0 ? "contiguous cells" : "one cell past a gap", cold, replaced / cold);
    }
    std::printf("record bytes: schedule row 128 per item capacity, plus the item record; "
                "engine requested at 8192 items and 4096 cells %zu\n",
                detail::SketchEngine(ITEMS, SYMBOLS, 74894).memory().requested_bytes());
}

/** Whether `work` tracks real cost, on the shapes where it used to fall short. */
void bench_charge() {
    std::puts("extension work against time; a generator step costs far more than other units");
    const auto run = [](const char *name, std::size_t items, SymbolIndex maximum, const std::vector<Range> &ranges) {
        detail::SketchEngine engine(items, 8192, maximum);
        for (const auto id : distinct_ids(items)) (void)engine.add(id);
        const auto steps_before = engine.schedule_steps();
        std::uint64_t work = 0, largest = 0;
        const auto start = Clock::now();
        for (const auto range : ranges) {
            if (engine.begin_extension(range) != Error::ok) continue;
            while (engine.extension_active()) {
                const auto progress = engine.continue_extension(4096);
                work += progress.work;
                largest = std::max(largest, progress.work);
            }
        }
        const auto seconds = std::chrono::duration<double>(Clock::now() - start).count();
        std::printf("%s: work %llu; steps %llu; %.1f ms; %.1f ns per unit; largest call %llu\n", name,
                    static_cast<unsigned long long>(work),
                    static_cast<unsigned long long>(engine.schedule_steps() - steps_before),
                    seconds * 1e3, seconds * 1e9 / static_cast<double>(work), static_cast<unsigned long long>(largest));
    };
    const SymbolIndex top = (std::uint64_t{1} << 39) - 1;
    std::vector<Range> doubling, past_row{{top, top + 1}}, ascending, descending;
    for (std::uint64_t cells = 16; cells <= 4096; cells *= 2) doubling.push_back({0, cells});
    for (std::uint64_t k = 0; k < 64; ++k) past_row.push_back({top / 2 + k, top / 2 + k + 1});
    for (std::uint64_t k = 0; k < 2048; ++k) {
        ascending.push_back({k, k + 1});
        descending.push_back({2047 - k, 2048 - k});
    }
    run("N=8192, prefix doubling to 4096", 8192, top, doubling);
    run("N=8192, one walk to the top and 64 ranges past the row", 8192, top, past_row);
    run("N=1024, 2048 one-cell ranges ascending", 1024, top, ascending);
    run("N=1024, 2048 one-cell ranges descending", 1024, top, descending);
}

/** Short arrays held in cache, repeated, so a figure reflects arithmetic and not
 * memory bandwidth, which other jobs on a shared machine also consume. */
void bench_field() {
    std::puts("field kernels, ns per element, 4096 elements in cache");
    constexpr std::size_t COUNT = 4096, ROUNDS = 256, TOTAL = COUNT * ROUNDS;
    std::vector<std::uint64_t> a(COUNT), b(COUNT), output(COUNT), scratch(COUNT);
    std::vector<gf64::detail::OddPowers> powers(COUNT);
    for (auto &value : a) { value = rng(); if (value == 0) value = 1; }
    for (auto &value : b) { value = rng(); if (value == 0) value = 1; }
    const auto timed = [&](int repetitions, auto &&round) {
        return best_seconds(repetitions, [&] { for (std::size_t r = 0; r < ROUNDS; ++r) round(); }) * 1e9 / TOTAL;
    };
    const auto dispatched_mul = timed(9, [&] {
        for (std::size_t i = 0; i < COUNT; ++i) output[i] = gf64::mul(a[i], b[i]);
        sink = output[0];
    });
    const auto dispatched_powers = timed(9, [&] {
        std::uint64_t accumulated = 0;
        for (std::size_t i = 0; i < COUNT; ++i) {
            const auto squared = gf64::square(a[i]);
            accumulated ^= gf64::mul(squared, a[i]) ^ gf64::mul(gf64::square(squared), a[i]);
        }
        sink = accumulated;
    });
    const auto dispatched_inverse = timed(9, [&] {
        std::uint64_t product = 1;
        for (std::size_t i = 0; i < COUNT; ++i) { scratch[i] = product; product = gf64::mul(product, a[i]); }
        auto inverse = gf64::inv(product).value;
        for (std::size_t i = COUNT; i != 0; --i) {
            output[i - 1] = gf64::mul(inverse, scratch[i - 1]);
            inverse = gf64::mul(inverse, a[i - 1]);
        }
        sink = output[0];
    });
    std::printf("call gf64::mul per multiply: mul %.2f; x^3,x^5 %.2f; batch inverse %.2f\n",
                dispatched_mul, dispatched_powers, dispatched_inverse);
    for (const auto backend : {gf64::Backend::portable, gf64::Backend::pmull, gf64::Backend::pclmul}) {
        if (!gf64::backend_available(backend)) continue;
        const int repetitions = backend == gf64::Backend::portable ? 3 : 9;
        const auto mul = timed(repetitions, [&] {
            (void)gf64::detail::mul_batch_backend(backend, a, b, output);
            sink = output[0];
        });
        const auto odd = timed(repetitions, [&] {
            (void)gf64::detail::odd_powers_batch_backend(backend, a, powers);
            sink = powers[0].cube;
        });
        const auto inverse = timed(repetitions, [&] {
            (void)gf64::detail::batch_inv_backend(backend, a, output, scratch);
            sink = output[0];
        });
        std::printf("inlined kernel, backend %d: mul %.2f; x^3,x^5 %.2f; batch inverse %.2f\n",
                    static_cast<int>(backend), mul, odd, inverse);
    }
    const auto powers_call = timed(9, [&] {
        std::uint64_t accumulated = 0;
        for (std::size_t i = 0; i < COUNT; ++i) accumulated ^= item_powers(a[i]).fifth;
        sink = accumulated;
    });
    std::printf("item_powers per call, through its kernel: %.2f\n", powers_call);
}
} // namespace

int main(int argc, char **argv) {
    const auto wanted = [&](const char *name) {
        if (argc < 2) return true;
        for (int i = 1; i < argc; ++i) if (!std::strcmp(argv[i], name)) return true;
        return false;
    };
    // Reseeding means a mode's figures do not depend on which modes ran before it.
    const auto run = [&](const char *name, void (*bench)()) {
        if (!wanted(name)) return;
        rng_state = RNG_SEED;
        bench();
    };
    run("sketch", bench_extension);
    run("updates", bench_updates);
    run("charge", bench_charge);
    run("field", bench_field);
    run("occupancy", bench_occupancy);
    return 0;
}
