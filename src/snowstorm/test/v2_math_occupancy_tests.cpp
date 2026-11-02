// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/occupancy_estimate.h"
#include "v2_math_exact_reference.h"
#include "v2_math_support.h"
#include <boost/test/unit_test.hpp>
#include <snowstorm/schedule.h>
#include <cmath>
#include <vector>

namespace {
using namespace snowstorm;
using namespace snowstorm::detail;
using snowstorm_math_test::Rng;
using snowstorm_math_test::exact::Fraction;
using snowstorm_math_test::exact::Integer;

/** Exact lowest maximizer of L(d) over [low, high], in integers. With denominator
 * D=prod(i+2), L(d)=N(d)/D^d, so L(a) vs L(a+1) compares N(a)*D with N(a+1). */
std::uint64_t exact_lowest_maximum(const std::vector<OccupancyCell> &cells, std::uint64_t low, std::uint64_t high) {
    Integer denominator = 1;
    for (const auto &cell : cells) if (cell.index != 0) denominator *= cell.index + 2;
    const auto numerator = [&](std::uint64_t d) {
        Integer result = 1;
        for (const auto &cell : cells) {
            if (cell.index == 0) continue;
            const Integer a = boost::multiprecision::pow(Integer(cell.index), static_cast<unsigned>(d));
            const Integer b = boost::multiprecision::pow(Integer(cell.index + 2), static_cast<unsigned>(d));
            result *= cell.empty ? a : Integer(b - a);
        }
        return result;
    };
    auto best = low;
    Integer best_numerator = numerator(low), scale = 1;
    for (auto d = low + 1; d <= high; ++d) {
        scale *= denominator;
        // L(d) > L(best) <=> N(d) > N(best) * D^(d-best).
        const auto current = numerator(d);
        if (current > best_numerator * scale) {
            best = d; best_numerator = current; scale = 1;
        }
    }
    return best;
}
std::vector<OccupancyCell> from_mask(const std::vector<SymbolIndex> &indices, std::uint64_t nonempty) {
    std::vector<OccupancyCell> cells;
    for (std::size_t i = 0; i < indices.size(); ++i) cells.push_back({indices[i], ((nonempty >> i) & 1) == 0});
    return cells;
}
/** Compare estimate with exact, with the gates opened so every pattern is exercised. */
void compare_with_exact(const std::vector<OccupancyCell> &cells, std::uint64_t low, std::uint64_t high) {
    std::vector<OccupancyTerm> workspace(cells.size());
    OccupancyConfig config;
    config.lower_bound = low; config.upper_bound = high; config.min_cells = 0; config.min_empty = 0;
    const auto result = estimate_occupancy(cells, workspace, config);
    const auto exact = exact_lowest_maximum(cells, low, high + 1);
    BOOST_REQUIRE(result.error == Error::ok);
    if (exact == high + 1) {
        BOOST_REQUIRE(result.status == OccupancyStatus::censored);
        BOOST_REQUIRE(result.reason == OccupancyCensor::above_upper_bound);
        BOOST_REQUIRE_EQUAL(result.value, low);
    } else {
        BOOST_REQUIRE(result.status == OccupancyStatus::estimate);
        BOOST_REQUIRE_EQUAL(result.value, exact);
    }
}
OccupancyEstimate estimate_with(const std::vector<OccupancyCell> &cells, std::uint64_t low, std::uint64_t high,
                                std::uint64_t min_cells = 16, std::uint64_t min_empty = 8) {
    std::vector<OccupancyTerm> workspace(cells.size());
    OccupancyConfig config;
    config.lower_bound = low; config.upper_bound = high; config.min_cells = min_cells; config.min_empty = min_empty;
    return estimate_occupancy(cells, workspace, config);
}
/** One true difference of d random items over prefix [1,m). */
std::vector<OccupancyCell> honest_prefix(Rng &rng, std::uint64_t d, SymbolIndex m) {
    std::vector<OccupancyCell> cells;
    for (SymbolIndex i = 1; i < m; ++i) cells.push_back({i, true});
    for (std::uint64_t item = 0; item < d; ++item) {
        ScheduleIterator iterator(rng.nonzero(), m - 1);
        while (const auto index = iterator.next()) if (*index != 0) cells[*index - 1].empty = false;
    }
    return cells;
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_occupancy)

// The model the likelihood rests on: for ideal draws, the probability of each inclusion
// pattern of one item equals the product of 2/(i+2) and its complement. Exact fractions,
// over the schedule's own next-index distribution P(next>j | current=i)=(i+1)(i+2)/((j+1)(j+2)).
BOOST_AUTO_TEST_CASE(item_inclusions_are_independent_exactly) {
    for (SymbolIndex m : {2U, 3U, 5U, 8U, 11U}) {
        const auto after = [](SymbolIndex i, SymbolIndex j) {
            return Fraction(Integer((i + 1) * (i + 2)), Integer((j + 1) * (j + 2)));
        };
        for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << (m - 1)); ++mask) {
            Fraction chain = 1, product = 1;
            SymbolIndex current = 0;
            for (SymbolIndex i = 1; i < m; ++i) {
                const bool included = (mask >> (i - 1)) & 1;
                const Fraction p(Integer(2), Integer(i + 2));
                product *= included ? p : Fraction(1 - p);
                if (included) {
                    chain *= after(current, i - 1) - after(current, i);
                    current = i;
                }
            }
            chain *= after(current, m - 1);
            BOOST_REQUIRE(chain == product);
        }
    }
}

// Every empty/nonempty pattern over a prefix, against exact evaluation.
BOOST_AUTO_TEST_CASE(exhaustive_prefix_patterns_match_exact_lowest_maximum) {
    for (SymbolIndex m = 2; m <= 11; ++m) {
        std::vector<SymbolIndex> indices;
        for (SymbolIndex i = 1; i < m; ++i) indices.push_back(i);
        for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << indices.size()); ++mask) {
            const auto cells = from_mask(indices, mask);
            compare_with_exact(cells, 1, m <= 8 ? 64 : 32);
        }
    }
}

// The estimator must not depend on a contiguous prefix: probes, gaps and high indices.
BOOST_AUTO_TEST_CASE(exhaustive_sparse_index_sets_match_exact_lowest_maximum) {
    const std::vector<std::vector<SymbolIndex>> sets{
        {1, 3, 7, 15, 31, 63, 127, 255},
        {2, 4, 8, 16, 32, 64},
        {1, 100, 10000, 1000000},
        {3, 5, 6, 9, 10, 12, 17, 18, 20},
    };
    for (const auto &indices : sets) {
        for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << indices.size()); ++mask) {
            compare_with_exact(from_mask(indices, mask), 1, 48);
            compare_with_exact(from_mask(indices, mask), 7, 24);
        }
    }
}

// The exact tie found in review: L(1)=L(2). The lower one is returned, deterministically.
BOOST_AUTO_TEST_CASE(exact_tie_takes_the_lower_value) {
    std::vector<OccupancyCell> cells;
    for (SymbolIndex i = 1; i <= 8; ++i) cells.push_back({i, !(i == 2 || i == 3 || i == 4 || i == 8)});
    BOOST_REQUIRE_EQUAL(exact_lowest_maximum(cells, 1, 40), 1U);
    // The tie is real: compare L(1) and L(2) exactly.
    Fraction l1 = 1, l2 = 1;
    for (const auto &cell : cells) {
        const Fraction q(Integer(cell.index), Integer(cell.index + 2));
        l1 *= cell.empty ? q : Fraction(1 - q);
        l2 *= cell.empty ? Fraction(q * q) : Fraction(1 - q * q);
    }
    BOOST_REQUIRE(l1 == l2);
    const auto result = estimate_with(cells, 1, 40, 0, 0);
    BOOST_REQUIRE(result.status == OccupancyStatus::estimate);
    BOOST_CHECK_EQUAL(result.value, 1U);
}

// A saturated or tiny sketch gives no precise estimate, whatever its pattern. m>=4 would
// allow most of these. Every pattern with too few cells or empties must be censored.
BOOST_AUTO_TEST_CASE(tiny_and_saturated_sketches_are_censored) {
    for (SymbolIndex m = 2; m <= 16; ++m) {
        std::vector<SymbolIndex> indices;
        for (SymbolIndex i = 1; i < m; ++i) indices.push_back(i);
        for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << indices.size()); ++mask) {
            const auto result = estimate_with(from_mask(indices, mask), 3, 4096);
            BOOST_REQUIRE(result.status == OccupancyStatus::censored);
            BOOST_REQUIRE(result.reason == OccupancyCensor::too_few_cells);
            BOOST_REQUIRE_EQUAL(result.value, 3U);
        }
    }
    // Plenty of cells, none empty: only "large" is known.
    std::vector<OccupancyCell> full;
    for (SymbolIndex i = 1; i <= 4096; ++i) full.push_back({i, false});
    const auto saturated = estimate_with(full, 5, 1U << 20);
    BOOST_CHECK(saturated.status == OccupancyStatus::censored);
    BOOST_CHECK(saturated.reason == OccupancyCensor::too_few_empty);
    BOOST_CHECK_EQUAL(saturated.value, 5U);
    // Enough empties, but still rising at the cap.
    Rng rng(0xacc00001);
    const auto capped = estimate_with(honest_prefix(rng, 512, 2048), 1, 8);
    BOOST_CHECK(capped.status == OccupancyStatus::censored);
    BOOST_CHECK(capped.reason == OccupancyCensor::above_upper_bound);
}

BOOST_AUTO_TEST_CASE(index_zero_recognizes_empty_and_forged_differences) {
    const std::vector<OccupancyCell> none{{0, true}, {1, true}, {2, true}};
    const auto empty = estimate_with(none, 1, 100);
    BOOST_CHECK(empty.status == OccupancyStatus::empty);
    BOOST_CHECK_EQUAL(empty.value, 0U);
    const std::vector<OccupancyCell> contradictory{{0, true}, {1, true}, {2, false}};
    BOOST_CHECK(estimate_with(contradictory, 1, 100).status == OccupancyStatus::inconsistent);
    // Without index 0, an all-empty sketch only clips to the caller's lower bound.
    std::vector<OccupancyCell> quiet;
    for (SymbolIndex i = 1; i <= 64; ++i) quiet.push_back({i, true});
    const auto clipped = estimate_with(quiet, 4, 100);
    BOOST_CHECK(clipped.status == OccupancyStatus::estimate);
    BOOST_CHECK_EQUAL(clipped.value, 4U);
    BOOST_CHECK(clipped.clipped_to_lower);
}

BOOST_AUTO_TEST_CASE(invalid_input_is_refused_not_trusted) {
    const std::vector<OccupancyCell> good{{1, true}};
    std::vector<OccupancyTerm> workspace(4);
    const auto status_of = [&](const std::vector<OccupancyCell> &cells, std::uint64_t low, std::uint64_t high) {
        OccupancyConfig config;
        config.lower_bound = low; config.upper_bound = high;
        return estimate_occupancy(cells, workspace, config);
    };
    BOOST_CHECK(status_of(good, 0, 8).error == Error::invalid_argument);
    BOOST_CHECK(status_of(good, 9, 8).error == Error::invalid_argument);
    BOOST_CHECK(status_of(good, 1, MAX_OCCUPANCY_DIFFERENCE + 1).error == Error::invalid_argument);
    BOOST_CHECK(status_of({{2, true}, {2, true}}, 1, 8).error == Error::invalid_argument);
    BOOST_CHECK(status_of({{3, true}, {2, true}}, 1, 8).error == Error::invalid_argument);
    BOOST_CHECK(status_of({{std::uint64_t{1} << 40, true}}, 1, 8).error == Error::invalid_range);
    BOOST_CHECK(status_of({{1, true}, {2, true}, {3, true}, {4, true}, {5, true}}, 1, 8).error == Error::capacity);
    std::vector<OccupancyCell> huge(MAX_OCCUPANCY_CELLS + 1);
    std::vector<OccupancyTerm> big(huge.size());
    OccupancyConfig config; config.upper_bound = 8;
    BOOST_CHECK(estimate_occupancy(huge, big, config).error == Error::capacity);
}

// Random forged patterns at any index cannot cause a sanitizer fault, a non-finite
// comparison or an out-of-range value.
BOOST_AUTO_TEST_CASE(forged_patterns_stay_bounded) {
    Rng rng(0xacc00002);
    for (int trial = 0; trial < 4000; ++trial) {
        std::vector<OccupancyCell> cells;
        SymbolIndex index = rng.bounded(3);
        for (std::uint64_t i = 0, n = rng.bounded(200); i < n && index < (std::uint64_t{1} << 40); ++i) {
            cells.push_back({index, rng.bounded(2) == 0});
            index += 1 + (rng.next() >> (24 + rng.bounded(40)));
        }
        const auto low = 1 + rng.bounded(16);
        const auto high = low + (rng.next() >> (24 + rng.bounded(40)));
        if (high > MAX_OCCUPANCY_DIFFERENCE) continue;
        const auto result = estimate_with(cells, low, high, rng.bounded(32), rng.bounded(16));
        BOOST_REQUIRE(result.error == Error::ok);
        if (result.status == OccupancyStatus::estimate) {
            BOOST_REQUIRE(result.value >= low && result.value <= high);
        } else if (result.status == OccupancyStatus::censored) {
            BOOST_REQUIRE_EQUAL(result.value, low);
        }
    }
}

// Large honest sketches: the estimate is a maximum of an independently written
// log-likelihood. Differences below this tolerance are numerical, not a defect.
BOOST_AUTO_TEST_CASE(large_honest_sketches_are_local_maxima) {
    Rng rng(0xacc00003);
    const auto log_likelihood = [](const std::vector<OccupancyCell> &cells, std::uint64_t d) {
        double total = 0;
        for (const auto &cell : cells) {
            const auto log_q = std::log(static_cast<double>(cell.index) / (static_cast<double>(cell.index) + 2));
            const auto all_absent = static_cast<double>(d) * log_q;
            total += cell.empty ? all_absent : std::log(-std::expm1(all_absent));
        }
        return total;
    };
    for (const SymbolIndex m : {128U, 512U, 2048U}) {
        for (const std::uint64_t d : {std::uint64_t{m / 8}, std::uint64_t{m / 2}, std::uint64_t{m}}) {
            const auto cells = honest_prefix(rng, d, m);
            const auto result = estimate_with(cells, 1, 16 * m);
            // At d=m a short sketch may have too few empties, and must then say so.
            if (result.status == OccupancyStatus::censored) {
                BOOST_REQUIRE(result.reason == OccupancyCensor::too_few_empty);
                BOOST_REQUIRE_EQUAL(d, m);
                continue;
            }
            BOOST_REQUIRE(result.status == OccupancyStatus::estimate);
            const auto best = log_likelihood(cells, result.value);
            BOOST_CHECK_GE(best + 1e-8, log_likelihood(cells, result.value + 1));
            if (result.value > 1) BOOST_CHECK_GE(best + 1e-8, log_likelihood(cells, result.value - 1));
            // Honest sketches at these loads land near the truth, not merely on a maximum.
            BOOST_CHECK_LT(std::abs(static_cast<double>(result.value) - static_cast<double>(d)),
                           static_cast<double>(d) * 0.6 + 8);
        }
    }
}

// What the estimate does not promise. Forged patterns are aimed at chosen values and come back
// as a plain estimate, and upper_bound is all that limits the outcome.
BOOST_AUTO_TEST_CASE(forged_patterns_steer_the_estimate_up_to_the_caller_bound) {
    constexpr std::size_t CELLS = 65536;
    std::vector<OccupancyTerm> workspace(CELLS);
    Rng rng(0x0cc0000f);
    const auto forged_for = [&](double target) {
        std::vector<OccupancyCell> cells(CELLS);
        for (std::size_t i = 0; i < CELLS; ++i) {
            const auto index = static_cast<double>(i);
            const auto uniform = static_cast<double>(rng.next() >> 11) * 0x1p-53;
            cells[i] = {i, i != 0 && uniform < std::pow(index / (index + 2), target)};
        }
        return cells;
    };
    for (const double target : {100.0, 10000.0}) {
        const auto cells = forged_for(target);
        const auto estimate = estimate_occupancy(cells, workspace, {1, std::uint64_t{1} << 30, 16, 8});
        BOOST_REQUIRE(estimate.status == OccupancyStatus::estimate);
        BOOST_CHECK_GT(static_cast<double>(estimate.value), target / 2);
        BOOST_CHECK_LT(static_cast<double>(estimate.value), target * 2);
        // The same cells with a smaller bound cannot report above that bound.
        const auto capped = estimate_occupancy(cells, workspace, {1, estimate.value / 2, 16, 8});
        BOOST_CHECK(capped.status == OccupancyStatus::censored);
        BOOST_CHECK_LE(capped.value, estimate.value / 2);
    }
}

// Index 0 holds no information about d, so it does not count toward min_cells.
BOOST_AUTO_TEST_CASE(gate_counts_only_informative_cells) {
    const auto with_cells = [](std::size_t informative) {
        std::vector<OccupancyCell> cells{{0, false}};
        for (std::size_t i = 1; i <= informative; ++i) cells.push_back({i, i > informative / 2});
        return cells;
    };
    std::vector<OccupancyTerm> workspace(32);
    const OccupancyConfig config{1, 1024, 16, 1};
    const auto below = estimate_occupancy(with_cells(15), workspace, config);
    BOOST_CHECK(below.status == OccupancyStatus::censored);
    BOOST_CHECK(below.reason == OccupancyCensor::too_few_cells);
    BOOST_CHECK(estimate_occupancy(with_cells(16), workspace, config).reason != OccupancyCensor::too_few_cells);
}

BOOST_AUTO_TEST_SUITE_END()
