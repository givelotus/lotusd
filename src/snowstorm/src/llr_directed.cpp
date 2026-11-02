// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "llr_directed.h"
#include <algorithm>
#include <cmath>
#include <limits>
namespace snowstorm::detail {
namespace {
constexpr double INF = std::numeric_limits<double>::infinity();
}
DirectedLlr directed_llr(std::uint64_t y, std::uint64_t population, std::uint64_t m0,
                         std::uint64_t m1, std::uint64_t draws) noexcept {
    if (population > LLR_MAX_POPULATION) return {Error::invalid_range, 0, 0};
    const auto value = hypergeometric_llr(y, population, m0, m1, draws);
    if (value.error != Error::ok) return {value.error, 0, 0};
    if (!std::isfinite(value.value)) return {Error::ok, value.value, value.value};
    return {Error::ok, std::nextafter(value.value - LLR_MARGIN, -INF), std::nextafter(value.value + LLR_MARGIN, INF)};
}
Error directed_update(DirectedConfidence &confidence, const DirectedLlr &increment,
                      double floor, double ceiling) noexcept {
    if (increment.error != Error::ok) return increment.error;
    if (!std::isfinite(confidence.lower) || !std::isfinite(confidence.upper) || confidence.lower > confidence.upper ||
        !std::isfinite(floor) || !std::isfinite(ceiling) || floor > ceiling ||
        std::isnan(increment.lower) || std::isnan(increment.upper) || increment.lower > increment.upper)
        return Error::invalid_argument;
    confidence.lower = std::clamp(std::nextafter(confidence.lower + increment.lower, -INF), floor, ceiling);
    confidence.upper = std::clamp(std::nextafter(confidence.upper + increment.upper, INF), floor, ceiling);
    return Error::ok;
}
ThresholdSide threshold_side(const DirectedConfidence &confidence, double threshold) noexcept {
    if (confidence.lower >= threshold) return ThresholdSide::reached;
    if (confidence.upper < threshold) return ThresholdSide::below;
    return ThresholdSide::uncertain;
}
} // namespace snowstorm::detail
