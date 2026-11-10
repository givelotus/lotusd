// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// §6.8 decoder calibration tables: validation, identity, digest and lookup.
#include "sizing_calibration.h"
#include "../field_tables.h"
#include "sha256.h"
#include <snowstorm/v2/wire.h>
#include <algorithm>
#include <new>
namespace snowstorm::v2::detail {
static_assert(CALIBRATION_FIELD_REDUCTION == snowstorm::gf64::detail::REDUCTION);
static_assert(CALIBRATION_CELL_BYTES == CELL_BYTES);
namespace {
constexpr std::string_view TAG{"snowstorm-sizing-calibration-1"};
constexpr bool is_hex_commit(std::string_view text) noexcept {
    if (text.size() != 40) return false;
    return std::all_of(text.begin(), text.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
std::uint64_t gcd(std::uint64_t a, std::uint64_t b) noexcept {
    while (b != 0) { const auto t = a % b; a = b; b = t; }
    return a;
}
} // namespace
bool calibration_matches_running(const CalibrationIdentity &identity) noexcept {
    return identity.table_version == CALIBRATION_TABLE_VERSION && identity.field_reduction == CALIBRATION_FIELD_REDUCTION &&
           identity.cell_format == CALIBRATION_CELL_FORMAT && identity.cell_bytes == CALIBRATION_CELL_BYTES &&
           identity.schedule_law == CALIBRATION_SCHEDULE_LAW && identity.peeler_revision == CALIBRATION_PEELER_REVISION &&
           identity.sign_law == CALIBRATION_SIGN_LAW && identity.quantile_convention == CALIBRATION_QUANTILE_CONVENTION &&
           identity.quantiles == CALIBRATION_QUANTILES && identity.trials != 0 && is_hex_commit(identity.generator_commit);
}
std::array<Byte, 32> calibration_digest(const CalibrationIdentity &identity, std::span<const CalibrationRow> rows) noexcept {
    Sha256 hash;
    hash.update(reinterpret_cast<const Byte *>(TAG.data()), TAG.size());
    hash.integer<std::uint32_t>(identity.table_version);
    hash.integer<std::uint64_t>(identity.field_reduction);
    hash.integer<std::uint32_t>(identity.cell_format);
    hash.integer<std::uint32_t>(identity.cell_bytes);
    hash.integer<std::uint32_t>(identity.schedule_law);
    hash.integer<std::uint32_t>(identity.peeler_revision);
    hash.integer<std::uint64_t>(identity.claim_limit);
    hash.integer<std::uint32_t>(identity.sign_law);
    hash.integer<std::uint64_t>(identity.trials);
    hash.integer<std::uint32_t>(identity.quantile_convention);
    hash.integer<std::uint32_t>(static_cast<std::uint32_t>(identity.quantiles.size()));
    for (const auto q : identity.quantiles) hash.integer<std::uint32_t>(q);
    hash.integer<std::uint64_t>(identity.seed);
    hash.integer<std::uint32_t>(static_cast<std::uint32_t>(identity.generator_commit.size()));
    hash.update(reinterpret_cast<const Byte *>(identity.generator_commit.data()), identity.generator_commit.size());
    hash.integer<std::uint64_t>(rows.size());
    for (const auto &row : rows) {
        hash.integer<std::uint64_t>(row.difference);
        for (const auto value : row.symbols) hash.integer<std::uint64_t>(value);
    }
    return hash.finish();
}
std::size_t calibration_column(Rational q) noexcept {
    if (q.den == 0 || q.num == 0 || q.num >= q.den) return CALIBRATION_COLUMNS;
    const auto divisor = gcd(q.num, q.den);
    const Rational reduced{q.num / divisor, q.den / divisor};
    for (std::size_t i = 0; i < CALIBRATION_COLUMNS; ++i) {
        const auto common = gcd(CALIBRATION_QUANTILES[i], 1000);
        if (reduced.num == CALIBRATION_QUANTILES[i] / common && reduced.den == 1000 / common) return i;
    }
    return CALIBRATION_COLUMNS;
}
std::shared_ptr<const CalibrationTable> CalibrationTable::make(const CalibrationIdentity &identity, std::span<const CalibrationRow> rows) {
    if (!calibration_matches_running(identity) || rows.empty() || rows.front().difference != 1) return nullptr;
    if (identity.claim_limit < rows.back().difference) return nullptr;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto &row = rows[i];
        if (row.symbols.front() == 0 || !std::is_sorted(row.symbols.begin(), row.symbols.end())) return nullptr;
        if (i != 0 && row.difference <= rows[i - 1].difference) return nullptr;
    }
    auto table = std::shared_ptr<CalibrationTable>(new CalibrationTable());
    table->identity_ = identity;
    table->rows_.assign(rows.begin(), rows.end());
    table->envelope_ = table->rows_;
    for (std::size_t i = 1; i < table->envelope_.size(); ++i) {
        for (std::size_t c = 0; c < CALIBRATION_COLUMNS; ++c) {
            table->envelope_[i].symbols[c] = std::max(table->envelope_[i].symbols[c], table->envelope_[i - 1].symbols[c]);
        }
    }
    table->digest_ = calibration_digest(identity, rows);
    return table;
}
std::uint64_t CalibrationTable::symbols(std::size_t column, std::uint64_t difference) const noexcept {
    if (difference == 0 || column >= CALIBRATION_COLUMNS || envelope_.empty()) return 1;
    const auto found = std::lower_bound(envelope_.begin(), envelope_.end(), difference,
                                        [](const CalibrationRow &row, std::uint64_t d) { return row.difference < d; });
    if (found != envelope_.end()) return found->symbols[column];
    // Above the grid, scale the top row by d, rounding up.
    const auto &top = envelope_.back();
    const auto scaled = (static_cast<unsigned __int128>(top.symbols[column]) * difference + top.difference - 1) / top.difference;
    return scaled > UINT64_MAX ? UINT64_MAX : static_cast<std::uint64_t>(scaled);
}
namespace {
class CalibratedSizingModel final : public SizingModel {
    std::shared_ptr<const CalibrationTable> table_;
    std::size_t column_;
public:
    CalibratedSizingModel(std::shared_ptr<const CalibrationTable> table, std::size_t column) : table_(std::move(table)), column_(column) {}
    std::uint64_t required_symbols(std::uint64_t d) const noexcept override { return table_->symbols(column_, d); }
    /** The largest calibrated quantile whose S_q(d) the prefix reaches: a measured probability for
     * an exact d, which an estimated d doesn't carry over to (§6.8). */
    Rational decode_probability(std::uint64_t d, std::uint64_t prefix) const noexcept override {
        if (d == 0) return {1, 1};
        for (std::size_t c = CALIBRATION_COLUMNS; c-- > 0;) {
            if (prefix >= table_->symbols(c, d)) return {CALIBRATION_QUANTILES[c], 1000};
        }
        return {0, 1};
    }
    std::array<Byte, 32> digest() const noexcept override { return table_->digest(); }
    std::size_t column() const noexcept { return column_; }
};
} // namespace
std::size_t calibrated_column(const SizingModel &model) noexcept {
    const auto *calibrated = dynamic_cast<const CalibratedSizingModel *>(&model);
    return calibrated ? calibrated->column() : CALIBRATION_COLUMNS;
}
std::shared_ptr<const SizingModel> make_calibrated_sizing_model(std::shared_ptr<const CalibrationTable> table, std::size_t column) {
    if (!table || column >= CALIBRATION_COLUMNS) return nullptr;
    return std::make_shared<const CalibratedSizingModel>(std::move(table), column);
}
} // namespace snowstorm::v2::detail
namespace snowstorm::v2 {
std::shared_ptr<const SizingModel> calibrated_sizing_model(Rational q) {
    const auto column = detail::calibration_column(q);
    if (column == detail::CALIBRATION_COLUMNS) return nullptr;
    return detail::make_calibrated_sizing_model(detail::CalibrationTable::builtin(), column);
}
} // namespace snowstorm::v2
namespace snowstorm::v2::detail {
std::shared_ptr<const CalibrationTable> CalibrationTable::builtin() {
    static constexpr std::uint64_t ROWS[] = {
#include "sizing_table_rows.inc"
        0,  // Terminates the list, and keeps the array nonempty before any row exists.
    };
    static const std::shared_ptr<const CalibrationTable> table = [] {
        static constexpr CalibrationIdentity IDENTITY{
#include "sizing_table_identity.inc"
        };
        std::vector<CalibrationRow> rows;
        const std::span<const std::uint64_t> data(ROWS);
        for (std::size_t at = 0; at + CALIBRATION_COLUMNS + 1 <= data.size() - 1; at += CALIBRATION_COLUMNS + 1) {
            CalibrationRow row;
            row.difference = data[at];
            for (std::size_t c = 0; c < CALIBRATION_COLUMNS; ++c) row.symbols[c] = data[at + 1 + c];
            rows.push_back(row);
        }
        return make(IDENTITY, rows);
    }();
    return table;
}
} // namespace snowstorm::v2::detail
