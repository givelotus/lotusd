// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/sketch.h>
#include <optional>
namespace snowstorm::detail {
/** Exact owned allocation layout, without caller/owner object storage. */
struct SketchMemory {
    std::size_t object_bytes{};
    std::size_t powers_capacity{};
    std::size_t index_capacity{};
    std::size_t index_record_bytes{};
    std::size_t symbol_capacity{};
    std::size_t item_record_bytes{};
    std::size_t schedule_row_bytes{};
    std::size_t requested_bytes() const noexcept {
        return object_bytes + powers_capacity * item_record_bytes + schedule_row_bytes + index_capacity * index_record_bytes +
            symbol_capacity * (sizeof(SymbolIndex) + sizeof(std::int32_t) + 3 * sizeof(std::uint64_t));
    }
};
/** Outcome of one budgeted extension call. `work` is what this call really did, in units
 * of one item visited, one schedule hit read or stepped past, including steps below the
 * range and repeats of hits past the row, or one cell written or moved, with a cell's
 * columns counting once. A search of cached indices that are not consecutive charges its
 * comparisons per hit. `work` is therefore an upper bound on those operations, and
 * it may charge a hit twice: once read, once written. Units are not equal in time: a
 * generator step measured about 15 times the rest, so a time limit derived from `work`
 * has to assume the dearest shape.
 */
struct ExtensionProgress {
    Error error{Error::ok};
    bool done{};
    std::uint64_t work{};
};
/** Cells a cache needs for every range a peer can reach: the whole prefix, plus each probe
 * index 2^j-1 <= max_set_size above it. A probe cell above the prefix then takes none of
 * the prefix's room, in either order of arrival. The peer can name nothing else, provided
 * the caller refuses other ranges. Only 131071 is such an index at any permitted set size,
 * and only from 131071 items.
 */
constexpr std::uint64_t cached_cell_limit(std::uint64_t max_cells, std::uint64_t max_set_size) noexcept {
    std::uint64_t limit = max_cells;
    for (unsigned j = 1; j < 64 && (std::uint64_t{1} << j) - 1 <= max_set_size; ++j) {
        if ((std::uint64_t{1} << j) - 1 >= max_cells) ++limit;
    }
    return limit;
}
/** Single cache implementation shared by public SketchCache and SetStore.
 * Item storage grows by doubling as add() needs it, up to max_items, and clear() gives the growth back.
 * Only explicit reserve_symbols may grow the cells; encode never allocates.
 */
class SketchEngine {
    class Impl;
    std::unique_ptr<Impl> impl_;
public:
    SketchEngine(std::size_t max_items, std::size_t max_symbols, SymbolIndex maximum);
    ~SketchEngine();
    SketchEngine(SketchEngine &&) noexcept;
    SketchEngine &operator=(SketchEngine &&) noexcept;
    void clear() noexcept;
    /** Complete extension in one call. A range costs at least one visit per current item
     * however few cells it adds, plus the cells moved to keep indices sorted, up to every
     * cached cell. So many small ranges cost far more than one call covering them: up to
     * max_cells*N in all. A range reachable by a peer should use the budgeted calls below,
     * because this one never yields. An extension already in progress is completed first,
     * also without yielding.
     */
    Error cache_range(Range range) noexcept;
    /** Start a resumable extension. It validates and stages only: no cached cell or
     * view changes until the final continue_extension call publishes the whole range.
     * Errors leave the cache unchanged, and starting a second one is invalid_argument.
     * A range already cached, or empty, starts nothing.
     *
     * There is one staged extension, so the caller decides what a request for a different
     * range does, using extension_range(). If it simply refused, a peer could park a large
     * range and block every other uncached range. Continuing the staged range first, at
     * the requester's charge, or cancelling it, both prevent that. Parked work holds only
     * cells it already reserved, and add, remove and encode keep working.
     */
    Error begin_extension(Range range) noexcept;
    /** Do about `budget` units of the started extension. budget==0 is invalid_argument.
     * Any other budget makes progress: it does at least one whole item or the final
     * publication, which may exceed it by that one step, and which cannot be preempted.
     * The excess is in `work`. Done with no active extension reports done at no work. add
     * and remove stay valid between calls, and an item added or removed meanwhile is
     * reflected exactly in the published cells. They walk at most one item's schedule
     * each, and return no charge.
     */
    ExtensionProgress continue_extension(std::uint64_t budget) noexcept;
    /** Drop an unfinished extension. Published cells are untouched. */
    void cancel_extension() noexcept;
    bool extension_active() const noexcept;
    /** The staged range, while one is active. */
    std::optional<Range> extension_range() const noexcept;
    /** Every schedule generator step this engine has taken, by any call except the const
     * encode. For tests that compare the charge with what really ran.
     */
    std::uint64_t schedule_steps() const noexcept;
    Error add(ShortId item) noexcept;
    Error remove(ShortId item) noexcept;
    std::size_t size() const noexcept;
    bool contains(ShortId item) const noexcept;
    Error encode(Range range, std::span<Cell> output) const noexcept;
    SketchView view() const noexcept;
    void reserve_symbols(std::size_t count);
    /** Owned heap bytes; excludes this engine object, counted by its owner. */
    std::size_t allocated_bytes() const noexcept;
    SketchMemory memory() const noexcept;
};
} // namespace snowstorm::detail
