// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#pragma once
#include <snowstorm/sketch.h>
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
/** Outcome of one budgeted extension call. `work` is what this call really did, in
 * units of one item visited, one schedule hit or one cell written or moved.
 */
struct ExtensionProgress {
    Error error{Error::ok};
    bool done{};
    std::uint64_t work{};
};
/** Single cache implementation shared by public SketchCache and SetStore.
 * Only explicit reserve_symbols may grow storage; updates/encode never allocate.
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
    /** Complete extension in one call. The work is proportional to the current items
     * and to the cells the range adds or moves. A range reachable by a peer should use
     * the budgeted calls below, because this one never yields. An extension already
     * in progress is completed first.
     */
    Error cache_range(Range range) noexcept;
    /** Start a resumable extension. It validates and stages only: no cached cell or
     * view changes until the final continue_extension call publishes the whole range.
     * Errors leave the cache unchanged, and starting a second one is invalid_argument.
     * A range already cached, or empty, starts nothing.
     */
    Error begin_extension(Range range) noexcept;
    /** Do about `budget` units of the started extension. budget==0 is invalid_argument.
     * Any other budget makes progress: it does at least one whole item or the final
     * publication, which may exceed it by that one step. Done with no active extension
     * reports done at no work. add and remove stay valid between calls, and an item
     * added or removed meanwhile is reflected exactly in the published cells.
     */
    ExtensionProgress continue_extension(std::uint64_t budget) noexcept;
    /** Drop an unfinished extension. Published cells are untouched. */
    void cancel_extension() noexcept;
    bool extension_active() const noexcept;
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
