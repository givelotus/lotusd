// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Round timing (§6.9) and the portable sample draw (§§1.4, 8.1).
#include <snowstorm/v2/evidence.h>
#include <algorithm>
#include "rng.h"
namespace snowstorm::v2 {
ApiError normal_round_duration(std::span<const Time> estimates, std::uint32_t threshold,
                               std::uint32_t deadline_factor, Time max_duration, Time &duration) noexcept {
    if (threshold == 0 || threshold > estimates.size() || estimates.size() > 1024 || max_duration <= 0) return ApiError::invalid_argument;
    std::array<Time, 1024> sorted;
    std::copy(estimates.begin(), estimates.end(), sorted.begin());
    const auto end = sorted.begin() + static_cast<std::ptrdiff_t>(estimates.size());
    std::nth_element(sorted.begin(), sorted.begin() + threshold - 1, end);
    const auto t = std::max<Time>(sorted[threshold - 1], 0);
    const auto scaled = static_cast<unsigned __int128>(static_cast<std::uint64_t>(t)) * deadline_factor;
    const auto capped = std::min<unsigned __int128>(scaled, static_cast<std::uint64_t>(max_duration));
    duration = std::max<Time>(1, static_cast<Time>(capped));
    return ApiError::ok;
}
Time next_round_duration(Time current, Time normal, bool root_success, std::uint32_t current_root_matches,
                         std::uint32_t unanswered, std::uint32_t threshold, Time max_duration) noexcept {
    const auto waiting = std::uint64_t{current_root_matches} + unanswered;
    if (!root_success && waiting >= threshold) {
        return current > max_duration / 2 ? max_duration : std::min(max_duration, 2 * current);
    }
    return std::min(max_duration, std::max(normal, current / 2));
}
ApiError draw_sample(std::uint64_t &state, std::uint32_t population, std::uint32_t k, std::vector<std::uint32_t> &out) {
    if (k > population) return ApiError::invalid_argument;
    std::vector<std::uint32_t> order(population);
    for (std::uint32_t i = 0; i < population; ++i) order[i] = i;
    out.clear();
    out.reserve(k);
    for (std::uint32_t i = 0; i < k; ++i) {
        const auto offset = detail::bounded(state, population - i);
        std::swap(order[i], order[i + static_cast<std::uint32_t>(offset)]);
        out.push_back(order[i]);
    }
    return ApiError::ok;
}
} // namespace snowstorm::v2
