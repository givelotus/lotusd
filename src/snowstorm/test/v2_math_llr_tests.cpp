// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "../src/llr_directed.h"
#include "../src/log_factorial.h"
#include "v2_math_exact_reference.h"
#include "v2_math_support.h"
#include <boost/multiprecision/cpp_dec_float.hpp>
#include <boost/test/unit_test.hpp>
#include <cmath>
#include <limits>
#include <vector>

namespace {
using namespace snowstorm;
using namespace snowstorm::detail;
using snowstorm_math_test::Rng;
using snowstorm_math_test::exact::Integer;
using snowstorm_math_test::exact::choose;
using Precise = boost::multiprecision::cpp_dec_float_100;

/** log2(n!) in 100 digits, independent of the double table under test. */
const std::vector<Precise> &precise_log_factorial() {
    static const auto table = [] {
        std::vector<Precise> result(LLR_MAX_POPULATION + 1, Precise(0));
        const Precise ln2 = boost::multiprecision::log(Precise(2));
        for (std::uint64_t i = 2; i <= LLR_MAX_POPULATION; ++i) {
            result[i] = result[i - 1] + boost::multiprecision::log(Precise(i)) / ln2;
        }
        return result;
    }();
    return table;
}
Precise precise_choose(std::uint64_t n, std::uint64_t k) {
    const auto &table = precise_log_factorial();
    return table[n] - table[k] - table[n - k];
}
/** The exact finite log ratio, or nullopt-like false when a mass is zero. */
bool precise_llr(std::uint64_t y, std::uint64_t n, std::uint64_t m0, std::uint64_t m1, std::uint64_t k, Precise &out) {
    if (y > m0 || y > m1 || k - y > n - m0 || k - y > n - m1) return false;
    out = precise_choose(m1, y) + precise_choose(n - m1, k - y) - precise_choose(m0, y) - precise_choose(n - m0, k - y);
    return true;
}
struct ExactRatio { Integer top; Integer bottom; };
ExactRatio exact_ratio(std::uint64_t y, std::uint64_t n, std::uint64_t m0, std::uint64_t m1, std::uint64_t k) {
    return {choose(m1, y) * choose(n - m1, k - y), choose(m0, y) * choose(n - m0, k - y)};
}
} // namespace

BOOST_AUTO_TEST_SUITE(snowstorm_math_llr)

// One ratio combines 12 table entries in up to 12 additions. Bound the table error by
// exact evaluation, each addition by half a unit in the last place at the largest
// possible magnitude, and require the margin to exceed their sum.
BOOST_AUTO_TEST_CASE(margin_exceeds_the_derived_error_bound) {
    const auto &precise = precise_log_factorial();
    Precise worst = 0;
    for (std::size_t n = 0; n <= LLR_MAX_POPULATION; ++n) {
        const Precise error = boost::multiprecision::abs(Precise(LOG_FACTORIAL[n]) - precise[n]);
        worst = std::max(worst, error);
    }
    const auto table_error = worst.convert_to<double>();
    const double largest = LOG_FACTORIAL.back();
    const auto addition_error = 0.5 * (std::nextafter(4 * largest, 8 * largest) - 4 * largest);
    const auto bound = 12 * table_error + 12 * addition_error;
    BOOST_TEST_MESSAGE("table error " << table_error << ", addition error " << addition_error << ", bound " << bound);
    BOOST_CHECK_LT(bound, LLR_MARGIN);
}

// Production values against 100-digit values: every tuple of small populations, then
// the operational beta=1/5 tuples and random others up to the table limit.
BOOST_AUTO_TEST_CASE(interval_contains_the_exact_value_across_the_domain) {
    double worst = 0;
    std::uint64_t compared = 0;
    const auto check = [&](std::uint64_t y, std::uint64_t n, std::uint64_t m0, std::uint64_t m1, std::uint64_t k) {
        const auto interval = directed_llr(y, n, m0, m1, k);
        BOOST_REQUIRE(interval.error == Error::ok);
        BOOST_REQUIRE(interval.lower <= interval.upper);
        Precise exact;
        if (!precise_llr(y, n, m0, m1, k, exact)) {
            BOOST_REQUIRE(std::isinf(interval.lower));
            BOOST_REQUIRE_EQUAL(interval.lower, interval.upper);
            return;
        }
        BOOST_REQUIRE(Precise(interval.lower) <= exact);
        BOOST_REQUIRE(exact <= Precise(interval.upper));
        const auto value = hypergeometric_llr(y, n, m0, m1, k).value;
        worst = std::max(worst, boost::multiprecision::abs(Precise(value) - exact).convert_to<double>());
        ++compared;
    };
    for (std::uint64_t n = 1; n <= 14; ++n) {
        for (std::uint64_t m1 = 1; m1 <= n; ++m1) {
            for (std::uint64_t m0 = 0; m0 < m1; ++m0) {
                for (std::uint64_t k = 1; k <= n; ++k) {
                    for (std::uint64_t y = 0; y <= k; ++y) check(y, n, m0, m1, k);
                }
            }
        }
    }
    for (std::uint64_t n = 3; n <= LLR_MAX_POPULATION; n += 1 + n / 64) {
        const auto m0 = 3 * n / 5;
        const auto m1 = std::min(n, (4 * n + 4) / 5);
        if (m1 <= m0) continue;
        for (const std::uint64_t k : {std::min<std::uint64_t>(n, 8), std::min<std::uint64_t>(n, 32)}) {
            for (std::uint64_t y = 0; y <= k; ++y) check(y, n, m0, m1, k);
        }
    }
    Rng rng(0x11200001);
    for (int trial = 0; trial < 20000; ++trial) {
        const auto n = 2 + rng.bounded(LLR_MAX_POPULATION - 1);
        const auto m1 = 1 + rng.bounded(n);
        const auto m0 = rng.bounded(m1);
        const auto k = 1 + rng.bounded(n);
        check(rng.bounded(k + 1), n, m0, m1, k);
    }
    BOOST_TEST_MESSAGE("compared " << compared << " finite ratios; worst production error " << worst);
    BOOST_CHECK_LT(worst, LLR_MARGIN);
}

// Threshold 35 in the v1 shape: positive increments for 8 draws. Every multiset is
// classified; an uncertain result, and a sample of the rest, are checked in integers:
// the product of ratios is at least 2^35 exactly when the exact sum reaches 35.
BOOST_AUTO_TEST_CASE(threshold_side_never_contradicts_exact_evaluation) {
    constexpr double THRESHOLD = 35;
    Rng rng(0x11200002);
    std::uint64_t total = 0, uncertain = 0, exact_hits = 0, checked = 0;
    std::vector<std::vector<std::uint64_t>> tuples{{25, 15, 16}};
    for (std::uint64_t n = 8; n <= 1024; n += n < 64 ? 1 : n / 8) {
        tuples.push_back({n, 3 * n / 5, (4 * n + 4) / 5});
        tuples.push_back({n, n / 2, n / 2 + 1});
    }
    for (const auto &tuple : tuples) {
        const auto n = tuple[0], m0 = tuple[1], m1 = std::min(tuple[2], n);
        if (m0 >= m1) continue;
        std::vector<std::uint64_t> outcomes;
        for (std::uint64_t y = 0; y <= 8; ++y) {
            const auto interval = directed_llr(y, n, m0, m1, 8);
            if (interval.error == Error::ok && std::isfinite(interval.lower) && interval.lower > 0) outcomes.push_back(y);
        }
        if (outcomes.empty() || outcomes.size() > 4) continue;
        std::vector<std::uint64_t> counts(outcomes.size(), 0);
        // Tuples with small increments have very many multisets; each gets a share.
        const auto limit = total + 2000000;
        const auto walk = [&](const auto &self, std::size_t at, DirectedConfidence running) -> void {
            if (total >= limit) return;
            if (at == outcomes.size()) {
                ++total;
                const auto side = threshold_side(running, THRESHOLD);
                uncertain += side == ThresholdSide::uncertain;
                if (side != ThresholdSide::uncertain && rng.bounded(4096) != 0) return;
                ++checked;
                Integer top = 1, bottom = 1;
                for (std::size_t i = 0; i < outcomes.size(); ++i) {
                    const auto ratio = exact_ratio(outcomes[i], n, m0, m1, 8);
                    for (std::uint64_t c = 0; c < counts[i]; ++c) { top *= ratio.top; bottom *= ratio.bottom; }
                }
                const auto scaled = bottom << static_cast<unsigned>(THRESHOLD);
                exact_hits += top == scaled;
                if (side == ThresholdSide::reached) BOOST_REQUIRE(top >= scaled);
                if (side == ThresholdSide::below) BOOST_REQUIRE(top < scaled);
                if (top == scaled) BOOST_REQUIRE(side == ThresholdSide::uncertain);
                return;
            }
            const auto increment = directed_llr(outcomes[at], n, m0, m1, 8);
            counts[at] = 0;
            for (auto current = running; counts[at] < 60 && current.lower < THRESHOLD * 1.5; ++counts[at]) {
                self(self, at + 1, current);
                BOOST_REQUIRE(directed_update(current, increment, 0, 1e6) == Error::ok);
            }
        };
        walk(walk, 0, DirectedConfidence{});
    }
    BOOST_TEST_MESSAGE("multisets " << total << ", uncertain " << uncertain << ", checked exactly " << checked
                                    << ", exact hits among checked " << exact_hits);
    BOOST_CHECK_GT(total, 100000U);
    BOOST_CHECK_GE(exact_hits, 1U);
}

// The reachable exact boundary from review.
BOOST_AUTO_TEST_CASE(reachable_exact_boundary_is_uncertain) {
    const auto ratio = exact_ratio(8, 25, 15, 16, 8);
    BOOST_REQUIRE(ratio.top == 2 * ratio.bottom);
    const auto increment = directed_llr(8, 25, 15, 16, 8);
    BOOST_REQUIRE(increment.error == Error::ok);
    BOOST_CHECK_LE(increment.lower, 1.0);
    BOOST_CHECK_GE(increment.upper, 1.0);
    DirectedConfidence confidence{};
    for (int i = 0; i < 35; ++i) BOOST_REQUIRE(directed_update(confidence, increment, 0, 1000) == Error::ok);
    BOOST_CHECK(threshold_side(confidence, 35) == ThresholdSide::uncertain);
    // A step on either side of the boundary is decided.
    BOOST_CHECK(threshold_side(confidence, 36) == ThresholdSide::below);
    BOOST_REQUIRE(directed_update(confidence, increment, 0, 1000) == Error::ok);
    BOOST_CHECK(threshold_side(confidence, 35) == ThresholdSide::reached);
}

// The production saturating update stays inside the directed interval, on random paths
// that mix positive, negative and infinite increments.
BOOST_AUTO_TEST_CASE(production_update_stays_inside_the_interval) {
    Rng rng(0x11200003);
    for (int trial = 0; trial < 20000; ++trial) {
        const auto n = 8 + rng.bounded(1017);
        const auto m0 = n / 2;
        const auto m1 = std::min(n, m0 + 1 + rng.bounded(n / 2));
        if (m0 >= m1) continue;
        double production = 0;
        DirectedConfidence interval{};
        for (int step = 0; step < 40; ++step) {
            const auto y = rng.bounded(9);
            const auto value = hypergeometric_llr(y, n, m0, m1, 8);
            BOOST_REQUIRE(value.error == Error::ok);
            const auto updated = update_root_confidence(production, value.value, 35);
            BOOST_REQUIRE(updated.error == Error::ok);
            production = updated.value;
            BOOST_REQUIRE(directed_update(interval, directed_llr(y, n, m0, m1, 8), 0, 35) == Error::ok);
            BOOST_REQUIRE(interval.lower <= production && production <= interval.upper);
        }
    }
}

BOOST_AUTO_TEST_CASE(invalid_input_is_refused) {
    BOOST_CHECK(directed_llr(1, LLR_MAX_POPULATION + 1, 1, 2, 8).error == Error::invalid_range);
    BOOST_CHECK(directed_llr(9, 16, 4, 8, 8).error == Error::invalid_argument);
    BOOST_CHECK(directed_llr(1, 16, 8, 8, 8).error == Error::invalid_argument);
    DirectedConfidence confidence{};
    const DirectedLlr one{Error::ok, 1, 1};
    BOOST_CHECK(directed_update(confidence, {Error::overflow, 0, 0}, 0, 1) == Error::overflow);
    BOOST_CHECK(directed_update(confidence, one, 2, 1) == Error::invalid_argument);
    BOOST_CHECK(directed_update(confidence, one, 0, std::numeric_limits<double>::infinity()) == Error::invalid_argument);
    const auto nan = std::numeric_limits<double>::quiet_NaN();
    BOOST_CHECK(directed_update(confidence, {Error::ok, nan, nan}, 0, 1) == Error::invalid_argument);
    BOOST_CHECK_EQUAL(confidence.lower, 0);
    BOOST_CHECK_EQUAL(confidence.upper, 0);
    const auto infinite = directed_llr(8, 16, 7, 8, 8);
    BOOST_REQUIRE(infinite.error == Error::ok);
    BOOST_CHECK(std::isinf(infinite.lower) && infinite.lower == infinite.upper);
    BOOST_REQUIRE(directed_update(confidence, infinite, 0, 35) == Error::ok);
    BOOST_CHECK_EQUAL(confidence.lower, 35);
}

BOOST_AUTO_TEST_SUITE_END()
