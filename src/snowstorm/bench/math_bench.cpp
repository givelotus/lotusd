// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Benchmarks for the mathematical optimizations. Build and run:
//   ninja -C <build> snowstorm-math-bench
//   <build>/src/snowstorm/snowstorm-math-bench [sketch] ...
// Each figure is the fastest of several repetitions, which reduces, and does not
// remove, interference from other work on the machine. Compare ratios on one run.
#include "../src/sketch_engine.h"
#include <snowstorm/schedule.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <set>
#include <vector>

using namespace snowstorm;
namespace {
using Clock = std::chrono::steady_clock;
volatile std::uint64_t sink;
std::uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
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
} // namespace

int main(int argc, char **argv) {
    const auto wanted = [&](const char *name) {
        if (argc < 2) return true;
        for (int i = 1; i < argc; ++i) if (!std::strcmp(argv[i], name)) return true;
        return false;
    };
    if (wanted("sketch")) bench_extension();
    return 0;
}
