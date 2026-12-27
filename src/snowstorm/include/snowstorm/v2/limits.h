// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/v2/evidence.h>
#include <snowstorm/v2/types.h>
#include <snowstorm/v2/wire.h>
/** @defgroup snowstorm_v2_limits Snowstorm contract v4 resource limits
 * CONTRACT ONLY. §12. All values are exact derived limits or named Config values, and
 * all products are checked. Exceeding one is a typed outcome, never an assertion.
 * @{
 */
namespace snowstorm::v2 {
/** §1.4: the largest valid M, and so the default: a cell's count is a signed 32-bit number, and a peel adds
 * its claims to the reference. It is what the format can count, not a choice of how much to track. The
 * mempool's own limit governs how many bodies there are, and storage grows with those. */
inline constexpr std::uint64_t MAX_SET_SIZE = std::uint64_t{1} << 30;
/** §12: the set size past which the limits on one peer's unproven claims stop growing with M. They bound work
 * in flight and what a peer can make this node remember, never what it tracks. */
inline constexpr std::uint64_t MAX_WINDOW_SET = (MAX_MESSAGE_BYTES - 256) / 8;
/** §12: read-only derived limits for one Config and peer limit. */
struct Limits {
    std::uint64_t max_set_size{};          ///< M: distinct bodies, and distinct IDs, live or archived.
    std::uint64_t max_peers{};             ///< D limit, at most 1024.
    std::uint64_t max_pending{};           ///< P=2w+32, with w=min(M,MAX_WINDOW_SET): one reservation per ID across all record states.
    std::uint64_t max_failure_marks{};     ///< F=8w+128: per mark table.
    std::uint64_t max_donor_failure_marks{}; ///< Q=max(16,floor(F/64)) per connection, per tip.
    std::uint64_t max_donor_claims{};      ///< max(16,floor(P/8)) live records per first donor.
    std::uint64_t max_item_records{};      ///< M+P.
    std::uint64_t max_capture_records{};   ///< M+P: one shared capture per round.
    std::uint64_t max_batches{};           ///< M: batches are nonempty and disjoint.
    std::uint64_t max_indexed_inputs{};    ///< Total spent-input keys indexed for tracked bodies.
    std::uint64_t max_inputs_per_body{};   ///< A body above this is a capacity error.
    std::uint64_t max_symbol_index{};      ///< min(2^39-1,64M+4096).
    std::uint64_t max_probe_index{};       ///< w: the largest cell index a probe may name.
    std::uint64_t max_cells{};             ///< min(max_symbol_index+1,WIRE_MAX_CELLS).
    std::uint64_t max_cached_cells{};      ///< max_cells plus each probe index 2^j-1<=w at or above it; also bounds a staged extension.
    std::uint64_t max_retained_cells{};    ///< K*max_cells across retained replies.
    std::uint64_t max_inbound_claims{};    ///< 2w signed items per inbound peel.
    std::uint64_t max_outbound_claims{};   ///< 2w+P signed items per reply peel.
    std::uint64_t max_donors_per_id{};     ///< min(peers,8). The node passes the largest D, 1024, so a record holds up to 8.
    std::uint64_t max_donor_records{};     ///< 8*(M+P+F).
    std::uint64_t max_actions{};           ///< 16(D+1)+4*max_cells+4P records per call.
    std::uint64_t peer_floor_bytes{};      ///< 1024.
    std::uint64_t node_floor_bytes{};      ///< 4096.
};
/** §12: derive at K=`sample_size`; invalid inputs return invalid_argument and leave `out`
 * unchanged. max_indexed_inputs of 0 selects its derived default. */
ApiError derive_limits(std::uint64_t max_set_size, std::uint32_t peers,
                       std::uint64_t max_indexed_inputs, std::uint64_t max_inputs_per_body,
                       Limits &out, std::uint32_t sample_size = SAMPLE_SIZE) noexcept;
/** §6.1: most cells a reply may carry with `exclusions` raw IDs, within B. */
std::uint64_t reply_cell_room(const Limits &limits, std::uint64_t exclusions) noexcept;
} // namespace snowstorm::v2
/** @} */
