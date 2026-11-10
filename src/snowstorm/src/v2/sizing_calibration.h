// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// §6.8 decoder calibration: S_q(d), the shortest prefix at which this core's own peeler decodes a
// difference of d with probability at least q, with the identity that says which decoder,
// schedule and table it measured. The generator is gen_sizing_table.cpp; the core never runs it.
#pragma once
#include <snowstorm/v2/sizing.h>
#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>
namespace snowstorm::v2::detail {
/** The running decoder's identity. A table is used only if it names exactly these. Bump the
 * matching value, and regenerate the table, whenever what it names changes behaviour. */
/** GF(2^64) reduction x^64 = x^4+x^3+x+1, the low word of the field polynomial (§2). */
inline constexpr std::uint64_t CALIBRATION_FIELD_REDUCTION = 0x1b;
/** §4.1: a cell is i32 count and the s1, s3, s5 field sums, 28 bytes on the wire. */
inline constexpr std::uint32_t CALIBRATION_CELL_FORMAT = 1;
inline constexpr std::uint32_t CALIBRATION_CELL_BYTES = 28;
/** §4.2: index 0 always, then the SplitMix64 u32 draw law with p_i = 2/(i+2). */
inline constexpr std::uint32_t CALIBRATION_SCHEDULE_LAW = 1;
/** The worklist peeler of peeler_engine.cpp and cell_decode.cpp: singles then pairs per pass,
 * hostile-input checks, a fresh reset per reply, and a claim limit that commits nothing above it. */
inline constexpr std::uint32_t CALIBRATION_PEELER_REVISION = 1;
/** The canonical byte layout below and the table's file format. */
inline constexpr std::uint32_t CALIBRATION_TABLE_VERSION = 1;
/** Per trial, the smallest n at which a fresh peel of cells [0,n) is done, found by doubling then
 * bisection, so a fresh peel at n-1 is not done. S_q(d) is the ceil(q*T)-th smallest of the T
 * trial values: the lower inverse of the empirical distribution. */
inline constexpr std::uint32_t CALIBRATION_QUANTILE_CONVENTION = 1;
/** Each trial draws d distinct nonzero 64-bit IDs, each on a fair-coin side of the difference. */
inline constexpr std::uint32_t CALIBRATION_SIGN_LAW = 1;
/** The quantiles every table carries, in thousandths (§6.8 profile table). */
inline constexpr std::array<std::uint32_t, 5> CALIBRATION_QUANTILES{500, 750, 900, 950, 990};
inline constexpr std::size_t CALIBRATION_COLUMNS = CALIBRATION_QUANTILES.size();

/** Everything a table says about how it was made, besides its rows. */
struct CalibrationIdentity {
    std::uint32_t table_version{};
    std::uint64_t field_reduction{};
    std::uint32_t cell_format{};
    std::uint32_t cell_bytes{};
    std::uint32_t schedule_law{};
    std::uint32_t peeler_revision{};
    /** The reply-peel claim limit the generator ran with. It isn't compared with the running node's
     * 2M+P: that is usually smaller, and it doesn't change S_q(d) for any d within it, since an honest
     * peel of d items claims d. A difference above the running limit fails that node's peel whatever
     * is sent, so the table only matters for d within running capacity. */
    std::uint64_t claim_limit{};
    std::uint32_t sign_law{};
    std::uint64_t trials{};
    std::uint32_t quantile_convention{};
    std::array<std::uint32_t, CALIBRATION_COLUMNS> quantiles{};
    std::uint64_t seed{};
    /** The commit holding the generator that produced the rows, as 40 hex digits. */
    std::string_view generator_commit;
};
/** One grid point: d and S_q(d) for each of CALIBRATION_QUANTILES. */
struct CalibrationRow {
    std::uint64_t difference{};
    std::array<std::uint64_t, CALIBRATION_COLUMNS> symbols{};
};
/** Whether `identity` names the running decoder, schedule and table version. No field is inferred. */
bool calibration_matches_running(const CalibrationIdentity &identity) noexcept;
/** SHA-256 of the identity and rows in canonical bytes. */
std::array<Byte, 32> calibration_digest(const CalibrationIdentity &identity, std::span<const CalibrationRow> rows) noexcept;
/** Index into CALIBRATION_QUANTILES of q, or CALIBRATION_COLUMNS if q isn't one of them. */
std::size_t calibration_column(Rational q) noexcept;

/** An immutable, validated table. */
class CalibrationTable {
public:
    /** Null unless the identity matches the running decoder, the grid is strictly ascending from 1
     * and every row is positive and nondecreasing across quantiles. A column may dip by sampling
     * noise; lookups use its running maximum over the grid, so S_q is nondecreasing in d. */
    static std::shared_ptr<const CalibrationTable> make(const CalibrationIdentity &identity, std::span<const CalibrationRow> rows);
    /** The table embedded in the core, or null if it doesn't match the running decoder. */
    static std::shared_ptr<const CalibrationTable> builtin();
    const CalibrationIdentity &identity() const noexcept { return identity_; }
    std::span<const CalibrationRow> rows() const noexcept { return rows_; }
    const std::array<Byte, 32> &digest() const noexcept { return digest_; }
    /** S_q(d) for column `column`: the column's running maximum at the smallest grid point at or
     * above d, and above the grid that value at the top times d/top, rounded up. 1 for d=0. */
    std::uint64_t symbols(std::size_t column, std::uint64_t difference) const noexcept;
private:
    CalibrationIdentity identity_{};
    std::vector<CalibrationRow> rows_;
    /** rows_ with each column replaced by its running maximum. Not part of the digest. */
    std::vector<CalibrationRow> envelope_;
    std::array<Byte, 32> digest_{};
};
/** §6.8: the calibration seen at one quantile. Its digest is the table's, since q is policy. */
std::shared_ptr<const SizingModel> make_calibrated_sizing_model(std::shared_ptr<const CalibrationTable> table, std::size_t column);
/** The column a model made by make_calibrated_sizing_model reads, or CALIBRATION_COLUMNS for any other
 * model: a host's own model has no q the core can see. */
std::size_t calibrated_column(const SizingModel &model) noexcept;
} // namespace snowstorm::v2::detail
