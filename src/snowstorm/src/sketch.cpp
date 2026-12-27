// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
#include <snowstorm/sketch.h>
#include <snowstorm/schedule.h>
#include "aligned_array.h"
#include "schedule_cursor.h"
#include "sketch_engine.h"
#include <algorithm>
#include <bit>
#include <limits>
#include <memory>
#include <stdexcept>

namespace snowstorm {
namespace {
constexpr unsigned INDEX_BITS = 40;
constexpr auto INDEX_BOUND = std::uint64_t{1} << INDEX_BITS;
constexpr auto MAX_ITEMS = std::numeric_limits<std::int32_t>::max();
constexpr auto NO_INDEX = std::numeric_limits<SymbolIndex>::max();
Error check_range(Range range, SymbolIndex maximum, std::size_t slots) noexcept {
    if (range.begin > range.end || range.end > maximum + 1) return Error::invalid_range;
    if (range.end - range.begin != slots) return Error::capacity;
    return Error::ok;
}
void encode_item(const ItemPowers &powers, Range range, std::span<Cell> output) noexcept {
    if (range.begin == range.end) return;
    ScheduleIterator iterator(powers.item, range.end - 1);
    while (const auto index = iterator.next()) {
        if (*index >= range.begin) (void)cell_add(output[*index - range.begin], powers, Sign::positive);
    }
}
/** Fixed load <= 1/2, backwards-shift deletion: no tombstone accumulation. */
class ItemIndex {
    struct Slot { ShortId key{}; std::size_t value{}; };
    std::vector<Slot> slots_;
    std::size_t mask_;
    unsigned shift_;
    std::size_t home(ShortId item) const noexcept {
        constexpr std::uint64_t GOLDEN_RATIO = 0x9e3779b97f4a7c15ULL;
        return (item * GOLDEN_RATIO) >> shift_;
    }
    std::size_t position(ShortId item) const noexcept {
        auto pos = home(item);
        while (slots_[pos].key && slots_[pos].key != item) pos = (pos + 1) & mask_;
        return pos;
    }
public:
    explicit ItemIndex(std::size_t capacity)
        : slots_(std::bit_ceil(std::max(std::size_t{2}, capacity * 2))),
          mask_(slots_.size() - 1), shift_(std::numeric_limits<ShortId>::digits - std::countr_zero(slots_.size())) {}
    std::optional<std::size_t> find(ShortId item) const noexcept {
        if (item == 0) return std::nullopt;
        const auto &slot = slots_[position(item)];
        if (slot.key == 0) return std::nullopt;
        return slot.value;
    }
    void set(ShortId item, std::size_t value) noexcept { slots_[position(item)] = {item, value}; }
    void erase(ShortId item) noexcept {
        auto hole = position(item);
        auto pos = (hole + 1) & mask_;
        while (slots_[pos].key) {
            const auto origin = home(slots_[pos].key);
            if (((hole - origin) & mask_) < ((pos - origin) & mask_)) {
                slots_[hole] = slots_[pos];
                hole = pos;
            }
            pos = (pos + 1) & mask_;
        }
        slots_[hole] = {};
    }
    void clear() noexcept { std::fill(slots_.begin(), slots_.end(), Slot{}); }
    std::size_t slot_capacity() const noexcept { return slots_.capacity(); }
    static constexpr std::size_t slot_bytes() noexcept { return sizeof(Slot); }
};
/** Schedule hits kept per admitted item, which keeps a row within the 128-byte record
 * bound. An item has about 2*ln(end)-1 hits below `end`, so what 32 covers depends on the
 * index: share of items with more hits is under 1% at end=2^16, about 8% at 2^19, about
 * half at 2^24 and nearly all at 2^39. The ranges a peer can reach end near 2^17 at most,
 * where the row covers nearly every item. Elsewhere it holds only the leading hits, and
 * longer schedules, and indices past 32 bits, stay correct by walking on from the last
 * stored, at a charged cost.
 */
constexpr std::size_t SCHEDULE_ROW = 32;
/** Items a sketch has storage for before it first grows, by doubling. */
constexpr std::size_t START_ITEMS = 65536;
/** An admitted item with its walked schedule position. The forward walk is monotone, so
 * each hit becomes `next` only once. That does not make reads free: hits past the row are
 * not retained, so a range below `last` and past the row walks again from the row's end
 * every time. Such a range costs up to the item's whole schedule per extension. It is
 * charged, step by step, and is what bounds a peer's choice of ranges.
 * Only add() creates these: no decoded, forged or unknown ID ever reaches this table.
 * Its row holds the first `stored` hits, and index 0 is always the first of them.
 */
struct ItemRecord {
    ItemPowers powers{};
    SymbolIndex last{};           // Greatest walked hit.
    SymbolIndex next{NO_INDEX};   // First hit after `last`; NO_INDEX past the domain.
    std::uint64_t hits{};         // Hits at or below `last`, including index 0.
    std::uint64_t stored{};       // Leading hits held in this item's row.
};
/** What a schedule read really did. `steps` counts generator steps alone, and `units` is
 * the charge of contract section 12: also one for each row hit read and each item or cell.
 */
struct WalkCost {
    std::uint64_t units{};
    std::uint64_t steps{};
};
/** The only place a cached item's schedule advances, so no step goes uncounted. */
bool advance(detail::ScheduleCursor &cursor, WalkCost &cost) noexcept {
    ++cost.units;
    ++cost.steps;
    return detail::schedule_cursor_next(cursor);
}
ItemRecord new_record(const ItemPowers &powers, std::uint32_t *row, WalkCost &cost) noexcept {
    ItemRecord record{powers, 0, NO_INDEX, 1, 1};
    row[0] = 0;
    auto cursor = detail::schedule_cursor_at(powers.item, 0, 0);
    if (advance(cursor, cost)) record.next = cursor.index;
    return record;
}
void walk_to(ItemRecord &record, std::uint32_t *row, SymbolIndex end, WalkCost &cost) noexcept {
    while (record.next < end) {
        record.last = record.next;
        if (record.stored == record.hits && record.stored < SCHEDULE_ROW &&
            record.last <= std::numeric_limits<std::uint32_t>::max()) {
            row[record.stored++] = static_cast<std::uint32_t>(record.last);
        }
        auto cursor = detail::schedule_cursor_at(record.powers.item, record.hits, record.last);
        ++record.hits;
        record.next = advance(cursor, cost) ? cursor.index : NO_INDEX;
    }
}
/** Visit the item's hits in [low, high) in order, without changing the record. The row
 * search is at most six comparisons, which the caller's one unit per item covers.
 */
template <typename Visit>
void for_each_hit(const ItemRecord &record, const std::uint32_t *row, SymbolIndex low, SymbolIndex high,
                  WalkCost &cost, Visit &&visit) noexcept {
    if (low >= high || (record.last < low && record.next >= high)) return;
    const auto stored = static_cast<std::size_t>(record.stored);
    auto position = low == 0 ? std::size_t{0} : static_cast<std::size_t>(
        std::lower_bound(row, row + stored, low, [](std::uint32_t hit, SymbolIndex value) { return hit < value; }) - row);
    for (; position < stored; ++position) {
        if (row[position] >= high) return;
        ++cost.units;
        visit(SymbolIndex{row[position]});
    }
    if (record.stored == record.hits && record.next >= high) return;
    auto cursor = detail::schedule_cursor_at(record.powers.item, record.stored - 1, row[stored - 1]);
    while (advance(cursor, cost) && cursor.index < high) {
        if (cursor.index >= low) visit(cursor.index);
    }
}
}
Error encode(std::span<const ShortId> items, Range range, std::span<Cell> output) noexcept {
    const auto valid = check_range(range, INDEX_BOUND - 1, output.size());
    if (valid != Error::ok) return valid;
    if (items.size() > MAX_ITEMS) return Error::overflow;
    // The caller owns arbitrary-order IDs and no scratch is available in this API.
    // Check uniqueness before writing any output; cache encoding uses its index.
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (items[i] == 0) return Error::invalid_id;
        if (std::find(items.begin(), items.begin() + i, items[i]) != items.begin() + i) return Error::duplicate;
    }
    std::fill(output.begin(), output.end(), Cell{});
    for (const auto item : items) encode_item(item_powers(item), range, output);
    return Error::ok;
}
class detail::SketchEngine::Impl {
public:
    /** One range being staged. Staged cells sit just past the published symbols, in
     * index order of the missing indices, so no storage is needed beyond the published
     * capacity and readers see nothing until publish().
     */
    struct Extension {
        bool active{};
        Range range{};
        std::size_t first{};    // Published position of the range start.
        std::size_t cached{};   // Published indices already inside the range.
        std::size_t missing{};  // Staged cells.
        std::size_t cursor{};   // Items at positions below this are staged.
        std::uint64_t setup{};  // Work done by begin, charged to the next step.
        bool cached_run{};      // The cached indices are consecutive: rank needs no search.
        std::uint64_t search{}; // Units of one search of the cached indices otherwise.
    };
    std::size_t max_items;
    std::size_t start_items;  // Item storage held from the start and after clear().
    std::size_t room;         // Items the rows and the index have storage for.
    std::size_t max_symbols;
    SymbolIndex maximum;
    std::vector<ItemRecord> items;
    ItemIndex lookup;
    detail::AlignedArray<SymbolIndex> indices;
    detail::AlignedArray<std::int32_t> counts;
    detail::AlignedArray<std::uint64_t> s1, s3, s5;
    std::unique_ptr<std::uint32_t[]> rows;  // SCHEDULE_ROW entries per item capacity.
    std::size_t symbols{};
    // The leading run of consecutive indices, reached without a search.
    SymbolIndex dense_base{};
    std::size_t dense_length{};
    Extension extension;
    std::uint64_t steps{};  // Every generator step, for tests of the charge.
    Impl(std::size_t item_limit, std::size_t symbol_limit, SymbolIndex bound)
        : max_items(item_limit), start_items(std::min(item_limit, START_ITEMS)), room(start_items), max_symbols(symbol_limit), maximum(bound), lookup(start_items),
          indices(detail::aligned_array<SymbolIndex>(symbol_limit)),
          counts(detail::aligned_array<std::int32_t>(symbol_limit)),
          s1(detail::aligned_array<std::uint64_t>(symbol_limit)),
          s3(detail::aligned_array<std::uint64_t>(symbol_limit)),
          s5(detail::aligned_array<std::uint64_t>(symbol_limit)),
          rows(std::make_unique_for_overwrite<std::uint32_t[]>(start_items * SCHEDULE_ROW)) { items.reserve(start_items); }
    /** Moves the item storage to `count` items. Running out of memory here ends the process, as it
     * does wherever a tracked body needs a node of its own: a set and its sketch must not part. */
    void resize_items(std::size_t count) {
        auto moved = std::make_unique_for_overwrite<std::uint32_t[]>(count * SCHEDULE_ROW);
        std::copy_n(rows.get(), items.size() * SCHEDULE_ROW, moved.get());
        std::vector<ItemRecord> records;
        records.reserve(count);
        records.assign(items.begin(), items.end());
        ItemIndex index(count);
        for (std::size_t i = 0; i < records.size(); ++i) index.set(records[i].powers.item, i);
        rows = std::move(moved);
        items = std::move(records);
        lookup = std::move(index);
        room = count;
    }
    std::uint32_t *row(std::size_t item) noexcept { return rows.get() + item * SCHEDULE_ROW; }
    const std::uint32_t *row(std::size_t item) const noexcept { return rows.get() + item * SCHEDULE_ROW; }
    /** Position of a published index, or `symbols` when it is not published. */
    std::size_t position(SymbolIndex index) const noexcept {
        const auto offset = index - dense_base;  // Wraps high for an index below the base.
        if (offset < dense_length) return static_cast<std::size_t>(offset);
        const auto end = indices.get() + symbols;
        const auto found = std::lower_bound(indices.get() + dense_length, end, index);
        return found != end && *found == index ? static_cast<std::size_t>(found - indices.get()) : symbols;
    }
    /** Returns the indices scanned. */
    std::uint64_t refresh_dense() noexcept {
        dense_base = symbols == 0 ? 0 : indices[0];
        dense_length = symbols == 0 ? 0 : std::min(dense_length, symbols);
        if (symbols != 0 && dense_length != 0 && indices[dense_length - 1] != dense_base + dense_length - 1) dense_length = 0;
        std::uint64_t scanned{};
        while (dense_length < symbols && indices[dense_length] == dense_base + dense_length) { ++dense_length; ++scanned; }
        return scanned;
    }
    std::size_t lower(SymbolIndex index) const noexcept {
        if (symbols == 0) return 0;
        return std::lower_bound(indices.get(), indices.get() + symbols, index) - indices.get();
    }
    Cell get(std::size_t pos) const noexcept { return {counts[pos], s1[pos], s3[pos], s5[pos]}; }
    /** Counts stay within int32: |count| is at most the item count, capped at MAX_ITEMS. */
    void apply(std::size_t pos, const ItemPowers &powers, Sign sign) noexcept {
        counts[pos] += static_cast<int>(sign);
        s1[pos] ^= powers.item; s3[pos] ^= powers.cube; s5[pos] ^= powers.fifth;
    }
    void update(std::size_t item, Sign sign) noexcept {
        if (symbols == 0) return;
        const auto &record = items[item];
        WalkCost cost;
        for_each_hit(record, row(item), indices[0], indices[symbols - 1] + 1, cost, [&](SymbolIndex index) {
            const auto pos = position(index);
            if (pos != symbols) apply(pos, record.powers, sign);
        });
        steps += cost.steps;
    }
    /** Add to a staged cell; an index the range already had published is skipped. Returns
     * the units: one for a cell written, and any search of the cached indices.
     */
    std::uint64_t stage_hit(SymbolIndex index, const ItemPowers &powers, Sign sign) noexcept {
        auto rank = index - extension.range.begin;
        std::uint64_t units{};
        if (extension.cached_run) {
            const auto base = indices[extension.first];
            if (index >= base) {
                if (index - base < extension.cached) return 0;
                rank -= extension.cached;
            }
        } else if (extension.cached != 0) {
            units = extension.search;
            const auto run = indices.get() + extension.first;
            const auto found = std::lower_bound(run, run + extension.cached, index);
            if (found != run + extension.cached && *found == index) return units;
            rank -= static_cast<std::size_t>(found - run);
        }
        apply(symbols + rank, powers, sign);
        return units + 1;
    }
    void stage(std::size_t item, SymbolIndex end, Sign sign, WalkCost &cost) noexcept {
        const auto &record = items[item];
        std::uint64_t written{};
        for_each_hit(record, row(item), extension.range.begin, end, cost, [&](SymbolIndex index) {
            written += stage_hit(index, record.powers, sign);
        });
        cost.units += written;
    }
    /** One whole item: stage the hits it has walked, then walk and stage the rest. */
    std::uint64_t visit(std::size_t item) noexcept {
        auto &record = items[item];
        const auto end = extension.range.end;
        WalkCost cost{1, 0};
        stage(item, std::min(end, record.last + 1), Sign::positive, cost);
        while (record.next < end) {
            if (record.next >= extension.range.begin) cost.units += stage_hit(record.next, record.powers, Sign::positive);
            walk_to(record, row(item), record.next + 1, cost);
        }
        steps += cost.steps;
        return cost.units;
    }
    Error begin(Range range) noexcept {
        if (extension.active) return Error::invalid_argument;
        if (range.begin > range.end || range.end > maximum + 1) return Error::invalid_range;
        const auto first = lower(range.begin);
        const auto cached = lower(range.end) - first;
        const auto missing = range.end - range.begin - cached;
        if (missing > max_symbols - symbols) return Error::capacity;
        if (missing == 0) return Error::ok;
        const bool cached_run = cached != 0 && indices[first + cached - 1] - indices[first] == cached - 1;
        extension = {true, range, first, cached, static_cast<std::size_t>(missing), 0, missing, cached_run,
                     static_cast<std::uint64_t>(std::bit_width(cached))};
        std::fill_n(counts.get() + symbols, missing, 0);
        std::fill_n(s1.get() + symbols, missing, 0);
        std::fill_n(s3.get() + symbols, missing, 0);
        std::fill_n(s5.get() + symbols, missing, 0);
        return Error::ok;
    }
    /** Returns the cells moved. A cell's five columns count once. */
    std::uint64_t rotate_columns(std::size_t first, std::size_t middle, std::size_t last) noexcept {
        std::rotate(indices.get() + first, indices.get() + middle, indices.get() + last);
        std::rotate(counts.get() + first, counts.get() + middle, counts.get() + last);
        std::rotate(s1.get() + first, s1.get() + middle, s1.get() + last);
        std::rotate(s3.get() + first, s3.get() + middle, s3.get() + last);
        std::rotate(s5.get() + first, s5.get() + middle, s5.get() + last);
        return last - first;
    }
    /** Merge two adjacent sorted runs by rotation: no heap and O(n log n) moves. Returns
     * the cells moved.
     */
    std::uint64_t merge_runs(std::size_t first, std::size_t middle, std::size_t last) noexcept {
        if (first == middle || middle == last || indices[middle - 1] < indices[middle]) return 0;
        if (last - first == 2) return rotate_columns(first, middle, last);
        const auto data = indices.get();
        std::size_t left, right;
        if (middle - first > last - middle) {
            left = first + (middle - first) / 2;
            right = std::lower_bound(data + middle, data + last, data[left]) - data;
        } else {
            right = middle + (last - middle) / 2;
            left = std::upper_bound(data + first, data + middle, data[right]) - data;
        }
        const auto moved = rotate_columns(left, middle, right);
        const auto split = left + (right - middle);
        return moved + merge_runs(first, left, split) + merge_runs(split, right, last);
    }
    /** Move staged cells to their sorted positions in one step, and publish them. */
    std::uint64_t publish() noexcept {
        const auto &job = extension;
        const auto total = symbols + job.missing;
        const auto run_end = job.first + job.cached;
        // Label staged cells with the indices the range lacks, in ascending order.
        auto missing_index = job.range.begin;
        auto cached = job.first;
        for (auto pos = symbols; pos < total; ++pos, ++missing_index) {
            while (cached < run_end && indices[cached] == missing_index) { ++cached; ++missing_index; }
            indices[pos] = missing_index;
        }
        std::uint64_t moved = job.missing + job.cached;
        // Published suffix above the range goes after the staged cells.
        if (run_end != symbols) moved += rotate_columns(run_end, symbols, total);
        if (job.cached != 0) moved += merge_runs(job.first, run_end, run_end + job.missing);
        symbols = total;
        extension = {};
        return moved + refresh_dense();
    }
    ExtensionProgress step(std::uint64_t budget) noexcept {
        if (!extension.active) return {Error::ok, true, 0};
        if (budget == 0) return {Error::invalid_argument, false, 0};
        std::uint64_t work = extension.setup;
        extension.setup = 0;
        bool progressed = false;
        while (extension.cursor < items.size()) {
            if (progressed && work >= budget) return {Error::ok, false, work};
            work += visit(extension.cursor);
            ++extension.cursor;
            progressed = true;
        }
        if (progressed && work >= budget) return {Error::ok, false, work};
        return {Error::ok, true, work + publish()};
    }
    /** Keep staged cells exact across swap-removal: an unvisited item moved below the
     * cursor is staged now, because the cursor will not reach it.
     */
    void remove_at(std::size_t pos) noexcept {
        const auto last = items.size() - 1;
        update(pos, Sign::negative);
        lookup.erase(items[pos].powers.item);
        const bool staged = extension.active && pos < extension.cursor;
        if (staged) {
            WalkCost cost;
            stage(pos, extension.range.end, Sign::negative, cost);
            steps += cost.steps;
        }
        if (pos != last) {
            items[pos] = items[last];
            std::copy_n(row(last), items[pos].stored, row(pos));
            lookup.set(items[pos].powers.item, pos);
            if (staged && last >= extension.cursor) (void)visit(pos);
        }
        items.pop_back();
        if (extension.active) extension.cursor = std::min(extension.cursor, items.size());
    }
};
detail::SketchEngine::SketchEngine(std::size_t max_items, std::size_t max_symbols, SymbolIndex maximum) {
    if (max_items > MAX_ITEMS || maximum >= INDEX_BOUND || max_symbols > maximum + 1) {
        throw std::invalid_argument("invalid Snowstorm sketch capacity or index bound");
    }
    impl_ = std::make_unique<Impl>(max_items, max_symbols, maximum);
}
detail::SketchEngine::~SketchEngine() = default;
detail::SketchEngine::SketchEngine(SketchEngine &&) noexcept = default;
detail::SketchEngine &detail::SketchEngine::operator=(SketchEngine &&) noexcept = default;
void detail::SketchEngine::clear() noexcept {
    impl_->items.clear();
    if (impl_->room > impl_->start_items) impl_->resize_items(impl_->start_items);
    else impl_->lookup.clear();
    impl_->symbols = 0; impl_->extension = {};
    impl_->refresh_dense();
}
Error detail::SketchEngine::cache_range(Range range) noexcept {
    (void)impl_->step(std::numeric_limits<std::uint64_t>::max());
    const auto started = impl_->begin(range);
    if (started != Error::ok) return started;
    return impl_->step(std::numeric_limits<std::uint64_t>::max()).error;
}
Error detail::SketchEngine::begin_extension(Range range) noexcept { return impl_->begin(range); }
detail::ExtensionProgress detail::SketchEngine::continue_extension(std::uint64_t budget) noexcept {
    return impl_->step(budget);
}
void detail::SketchEngine::cancel_extension() noexcept { impl_->extension = {}; }
bool detail::SketchEngine::extension_active() const noexcept { return impl_->extension.active; }
std::optional<Range> detail::SketchEngine::extension_range() const noexcept {
    if (!impl_->extension.active) return std::nullopt;
    return impl_->extension.range;
}
std::uint64_t detail::SketchEngine::schedule_steps() const noexcept { return impl_->steps; }
Error detail::SketchEngine::add(ShortId item) noexcept {
    if (item == 0) return Error::invalid_id;
    if (impl_->lookup.find(item)) return Error::duplicate;
    if (impl_->items.size() == impl_->max_items) return Error::capacity;
    const auto pos = impl_->items.size();
    if (pos == impl_->room) impl_->resize_items(std::min(impl_->max_items, 2 * impl_->room));
    impl_->lookup.set(item, pos);
    WalkCost cost;
    impl_->items.push_back(new_record(item_powers(item), impl_->row(pos), cost));
    if (impl_->symbols != 0) {
        walk_to(impl_->items.back(), impl_->row(pos), impl_->indices[impl_->symbols - 1] + 1, cost);
        impl_->update(pos, Sign::positive);
    }
    impl_->steps += cost.steps;
    return Error::ok;
}
Error detail::SketchEngine::remove(ShortId item) noexcept {
    const auto pos = impl_->lookup.find(item);
    if (!pos) return Error::not_found;
    impl_->remove_at(*pos);
    return Error::ok;
}
std::size_t detail::SketchEngine::size() const noexcept { return impl_->items.size(); }
bool detail::SketchEngine::contains(ShortId item) const noexcept { return impl_->lookup.find(item).has_value(); }
Error detail::SketchEngine::encode(Range range, std::span<Cell> output) const noexcept {
    const auto valid = check_range(range, impl_->maximum, output.size());
    if (valid != Error::ok) return valid;
    const auto first = impl_->lower(range.begin);
    if (impl_->lower(range.end) - first == output.size()) {
        for (std::size_t i = 0; i < output.size(); ++i) output[i] = impl_->get(first + i);
        return Error::ok;
    }
    std::fill(output.begin(), output.end(), Cell{});
    for (std::size_t item = 0; item < impl_->items.size(); ++item) {
        const auto &record = impl_->items[item];
        WalkCost cost;
        for_each_hit(record, impl_->row(item), range.begin, range.end, cost, [&](SymbolIndex index) {
            (void)cell_add(output[index - range.begin], record.powers, Sign::positive);
        });
    }
    return Error::ok;
}
SketchView detail::SketchEngine::view() const noexcept {
    const auto n = impl_->symbols;
    return {{impl_->indices.get(), n}, {impl_->counts.get(), n}, {impl_->s1.get(), n},
            {impl_->s3.get(), n}, {impl_->s5.get(), n}};
}
void detail::SketchEngine::reserve_symbols(std::size_t count) {
    if (count <= impl_->max_symbols) return;
    if (count > impl_->maximum + 1) throw std::invalid_argument("invalid sketch symbol growth");
    auto indices = detail::aligned_array<SymbolIndex>(count);
    auto counts = detail::aligned_array<std::int32_t>(count);
    auto first = detail::aligned_array<std::uint64_t>(count);
    auto third = detail::aligned_array<std::uint64_t>(count);
    auto fifth = detail::aligned_array<std::uint64_t>(count);
    // Staged cells of an unfinished extension move with the published ones.
    const auto used = impl_->symbols + (impl_->extension.active ? impl_->extension.missing : 0);
    for (std::size_t i = 0; i < used; ++i) {
        indices[i] = impl_->indices[i]; counts[i] = impl_->counts[i];
        first[i] = impl_->s1[i]; third[i] = impl_->s3[i]; fifth[i] = impl_->s5[i];
    }
    impl_->indices = std::move(indices); impl_->counts = std::move(counts);
    impl_->s1 = std::move(first); impl_->s3 = std::move(third); impl_->s5 = std::move(fifth);
    impl_->max_symbols = count;
}
std::size_t detail::SketchEngine::allocated_bytes() const noexcept {
    return memory().requested_bytes();
}
detail::SketchMemory detail::SketchEngine::memory() const noexcept {
    return {sizeof(Impl), impl_->items.capacity(), impl_->lookup.slot_capacity(), ItemIndex::slot_bytes(), impl_->max_symbols, sizeof(ItemRecord),
            impl_->room * SCHEDULE_ROW * sizeof(std::uint32_t)};
}
class SketchCache::Impl : public detail::SketchEngine {
public:
    using SketchEngine::SketchEngine;
};
SketchCache::SketchCache(std::size_t max_items, std::size_t max_symbols, SymbolIndex maximum)
    : impl_(std::make_unique<Impl>(max_items, max_symbols, maximum)) {}
SketchCache::~SketchCache() = default;
SketchCache::SketchCache(SketchCache &&) noexcept = default;
SketchCache &SketchCache::operator=(SketchCache &&) noexcept = default;
void SketchCache::clear() noexcept { impl_->clear(); }
Error SketchCache::cache_range(Range range) noexcept { return impl_->cache_range(range); }
Error SketchCache::add(ShortId item) noexcept { return impl_->add(item); }
Error SketchCache::remove(ShortId item) noexcept { return impl_->remove(item); }
std::size_t SketchCache::size() const noexcept { return impl_->size(); }
bool SketchCache::contains(ShortId item) const noexcept { return impl_->contains(item); }
Error SketchCache::encode(Range range, std::span<Cell> output) const noexcept { return impl_->encode(range, output); }
SketchView SketchCache::view() const noexcept { return impl_->view(); }
} // namespace snowstorm
