// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Derived resource limits of §12.
#include <snowstorm/v2/limits.h>
#include <snowstorm/v2/evidence.h>
#include <snowstorm/v2/wire.h>
#include "../sketch_engine.h"
#include "node_vote_rules.h"
#include <algorithm>
namespace snowstorm::v2 {
namespace {
constexpr std::uint64_t MAX_M = (MAX_MESSAGE_BYTES - 256) / 8;
constexpr std::uint64_t MAX_D = 1024;
constexpr std::uint64_t INDEX_CEILING = (std::uint64_t{1} << 39) - 1;
}
ApiError derive_limits(std::uint64_t m, std::uint32_t sample_size, std::uint32_t peers,
                       std::uint64_t max_indexed_inputs, std::uint64_t max_inputs_per_body,
                       Limits &out) noexcept {
    if (m == 0 || m > MAX_M || sample_size < rules::MIN_K || sample_size > MAX_SAMPLE_SIZE || peers > MAX_D) return ApiError::invalid_argument;
    Limits l{};
    l.max_set_size = m;
    l.max_peers = peers;
    l.max_pending = 2 * m + 32;
    l.max_failure_marks = 8 * m + 128;
    l.max_donor_failure_marks = std::max<std::uint64_t>(16, l.max_failure_marks / 64);
    l.max_donor_claims = std::max<std::uint64_t>(16, l.max_pending / 8);
    l.max_item_records = m + l.max_pending;
    l.max_capture_records = l.max_item_records;
    l.max_batches = m;
    l.max_indexed_inputs = max_indexed_inputs != 0 ? max_indexed_inputs : 16 * m;
    if (max_indexed_inputs > 16 * MAX_M * 16) return ApiError::invalid_argument;
    l.max_inputs_per_body = max_inputs_per_body != 0 ? max_inputs_per_body : std::max<std::uint64_t>(1, l.max_indexed_inputs / 16);
    if (l.max_inputs_per_body > l.max_indexed_inputs) return ApiError::invalid_argument;
    l.max_symbol_index = std::min(INDEX_CEILING, 64 * m + 4096);
    l.max_cells = std::min<std::uint64_t>(l.max_symbol_index + 1, WIRE_MAX_CELLS);
    l.max_cached_cells = snowstorm::detail::cached_cell_limit(l.max_cells, m);
    l.max_retained_cells = sample_size * l.max_cells;
    l.max_inbound_claims = 2 * m;
    l.max_outbound_claims = 2 * m + l.max_pending;
    l.max_donors_per_id = std::min<std::uint64_t>(peers, 8);
    l.max_donor_records = 8 * (m + l.max_pending + l.max_failure_marks);
    l.max_actions = 16 * (std::uint64_t{peers} + 1) + 4 * l.max_cells + 4 * l.max_pending;
    l.peer_floor_bytes = 1024;
    l.node_floor_bytes = 4096;
    out = l;
    return ApiError::ok;
}
std::uint64_t reply_cell_room(const Limits &limits, std::uint64_t exclusions) noexcept {
    constexpr std::uint64_t B = MAX_MESSAGE_BYTES;
    constexpr std::uint64_t FIXED = REPLY_HEADER_MAX;
    if (exclusions > (B - FIXED) / sizeof(ShortId)) return 0;
    return std::min<std::uint64_t>(limits.max_cells, (B - FIXED - 8 * exclusions) / CELL_BYTES);
}
} // namespace snowstorm::v2
