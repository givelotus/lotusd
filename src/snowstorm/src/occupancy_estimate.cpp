// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include "occupancy_estimate.h"
#include <bit>
#include <cmath>
#include <limits>
namespace snowstorm::detail {
namespace {
constexpr std::uint64_t INDEX_BOUND = std::uint64_t{1} << 40;
constexpr double TIE_SCALE = std::numeric_limits<double>::epsilon();
constexpr double TIE_EXTRA_TERMS = 8;
OccupancyEstimate refused(Error error) noexcept { return {error, OccupancyStatus::invalid}; }
OccupancyEstimate censored(std::uint64_t bound, OccupancyCensor reason) noexcept {
    return {Error::ok, OccupancyStatus::censored, reason, bound, false};
}
/** True when log(L(d+1)/L(d)) exceeds the tolerance, meaning d+1 is strictly better.
 * Each term is log((1-q^(d+1))/(1-q^d)) = log1p(p/expm1(-d*log q)): positive and small,
 * with no cancellation between large values. */
bool rising(std::span<const OccupancyTerm> nonempty, double log_q_empty_sum, std::uint64_t d) noexcept {
    const auto size = static_cast<double>(d);
    double gain = 0;
    for (const auto &term : nonempty) gain += std::log1p(term.p / std::expm1(-size * term.log_q));
    const auto tolerance = (static_cast<double>(nonempty.size()) + TIE_EXTRA_TERMS) * TIE_SCALE * (gain - log_q_empty_sum);
    return gain + log_q_empty_sum > tolerance;
}
}
OccupancyEstimate estimate_occupancy(std::span<const OccupancyCell> cells, std::span<OccupancyTerm> workspace,
                                     const OccupancyConfig &config) noexcept {
    if (config.lower_bound == 0 || config.lower_bound > config.upper_bound ||
        config.upper_bound > MAX_OCCUPANCY_DIFFERENCE) return refused(Error::invalid_argument);
    if (cells.size() > MAX_OCCUPANCY_CELLS || workspace.size() < cells.size()) return refused(Error::capacity);
    bool zero_empty = false;
    std::size_t informative = 0, empties = 0, nonempties = 0;
    double log_q_empty_sum = 0;
    for (std::size_t i = 0; i < cells.size(); ++i) {
        const auto index = cells[i].index;
        if (index >= INDEX_BOUND) return refused(Error::invalid_range);
        if (i != 0 && index <= cells[i - 1].index) return refused(Error::invalid_argument);
        if (index == 0) { zero_empty = cells[i].empty; continue; }
        ++informative;
        const auto p = 2.0 / (static_cast<double>(index) + 2.0);
        const auto log_q = std::log1p(-p);
        if (cells[i].empty) {
            ++empties;
            log_q_empty_sum += log_q;
        } else {
            workspace[nonempties++] = {log_q, p};
        }
    }
    // Before the gates: an empty difference needs no statistics, however small the sketch.
    if (zero_empty) {
        if (nonempties != 0) return {Error::ok, OccupancyStatus::inconsistent};
        return {Error::ok, OccupancyStatus::empty, OccupancyCensor::none, 0, false};
    }
    if (informative < config.min_cells) return censored(config.lower_bound, OccupancyCensor::too_few_cells);
    if (empties < config.min_empty) return censored(config.lower_bound, OccupancyCensor::too_few_empty);
    const auto nonempty = workspace.first(nonempties);
    if (rising(nonempty, log_q_empty_sum, config.upper_bound))
        return censored(config.lower_bound, OccupancyCensor::above_upper_bound);
    // The first d in range where the likelihood stops rising.
    auto low = config.lower_bound, high = config.upper_bound;
    while (low < high) {
        const auto middle = low + (high - low) / 2;
        if (rising(nonempty, log_q_empty_sum, middle)) low = middle + 1;
        else high = middle;
    }
    return {Error::ok, OccupancyStatus::estimate, OccupancyCensor::none, low,
            low == config.lower_bound};
}
} // namespace snowstorm::detail
