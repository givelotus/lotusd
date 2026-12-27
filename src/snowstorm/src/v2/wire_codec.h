// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Reading and writing the fields every wire version shares (§6.1).
#ifndef SNOWSTORM_V2_WIRE_CODEC_H
#define SNOWSTORM_V2_WIRE_CODEC_H
#include <snowstorm/v2/wire.h>
#include "../wire_bytes.h"
#include <algorithm>
#include <limits>
namespace snowstorm::v2::codec {
using snowstorm::detail::read_le;
using snowstorm::detail::write_le;
constexpr std::uint8_t COMPACT_U16 = 253, COMPACT_U32 = 254, COMPACT_U64 = 255;

/** Bounds-checked reader. The first failure sticks, so a parser may check once per field. */
class Reader {
    ByteSpan bytes_;
    std::size_t position_{};
public:
    ParseError error{ParseError::ok};
    explicit Reader(ByteSpan bytes) noexcept : bytes_(bytes) {}
    std::size_t remaining() const noexcept { return bytes_.size() - position_; }
    void fail(ParseError value) noexcept { if (error == ParseError::ok) error = value; }
    ByteSpan take(std::size_t count) noexcept {
        if (error != ParseError::ok) return {};
        if (count > remaining()) { fail(ParseError::truncated); return {}; }
        const auto result = bytes_.subspan(position_, count);
        position_ += count;
        return result;
    }
    template <typename UInt> UInt integer() noexcept {
        const auto bytes = take(sizeof(UInt));
        return bytes.size() == sizeof(UInt) ? read_le<UInt>(bytes) : UInt{};
    }
    template <std::size_t N> void fixed(std::array<Byte, N> &out) noexcept {
        const auto bytes = take(N);
        if (bytes.size() == N) std::copy(bytes.begin(), bytes.end(), out.begin());
    }
    std::uint64_t compact() noexcept {
        const auto marker = integer<std::uint8_t>();
        std::uint64_t value{marker}, minimum{};
        if (marker == COMPACT_U16) { value = integer<std::uint16_t>(); minimum = COMPACT_U16; }
        else if (marker == COMPACT_U32) { value = integer<std::uint32_t>(); minimum = 0x10000; }
        else if (marker == COMPACT_U64) { value = integer<std::uint64_t>(); minimum = std::uint64_t{1} << 32; }
        if (error == ParseError::ok && value < minimum) fail(ParseError::noncanonical_size);
        return value;
    }
};
/** Same grammar for measuring and writing. */
class Writer {
    MutableByteSpan out_;
    bool measure_;
public:
    std::size_t position{};
    bool failed{};
    Writer(MutableByteSpan out, bool measure) noexcept : out_(out), measure_(measure) {}
    void put(ByteSpan bytes) noexcept {
        if (failed) return;
        if (position > MAX_MESSAGE_BYTES || bytes.size() > MAX_MESSAGE_BYTES - position) { failed = true; return; }
        if (!measure_) {
            if (bytes.size() > out_.size() - position) { failed = true; return; }
            std::copy(bytes.begin(), bytes.end(), out_.begin() + static_cast<std::ptrdiff_t>(position));
        }
        position += bytes.size();
    }
    template <typename UInt> void integer(UInt value) noexcept {
        std::array<Byte, sizeof(UInt)> bytes{};
        write_le<UInt>(value, bytes);
        put(bytes);
    }
    void compact(std::uint64_t value) noexcept {
        if (value < COMPACT_U16) integer(static_cast<std::uint8_t>(value));
        else if (value <= 0xffff) { integer(COMPACT_U16); integer(static_cast<std::uint16_t>(value)); }
        else if (value <= 0xffffffff) { integer(COMPACT_U32); integer(static_cast<std::uint32_t>(value)); }
        else { integer(COMPACT_U64); integer(value); }
    }
};
inline std::size_t compact_bytes(std::uint64_t value) noexcept {
    return value < COMPACT_U16 ? 1 : value <= 0xffff ? 3 : value <= 0xffffffff ? 5 : 9;
}
inline void write_header(Writer &w, Kind kind, const Header &h) noexcept {
    w.integer(WIRE_VERSION);
    w.integer(static_cast<std::uint8_t>(kind));
    w.put(h.tip_context);
    w.integer(h.epoch);
    w.put(h.prefix_root);
    w.integer(h.poll_id);
}
inline void write_cell(Writer &w, const Cell &cell) noexcept {
    w.integer(static_cast<std::uint32_t>(cell.count));
    w.integer(cell.s1); w.integer(cell.s3); w.integer(cell.s5);
}
inline void write_ids(Writer &w, const std::vector<ShortId> &ids) noexcept {
    w.compact(ids.size());
    for (const auto id : ids) w.integer(id);
}
inline void read_cells(Reader &r, std::uint64_t count, std::uint64_t set_size, std::vector<Cell> &cells) {
    if (r.error != ParseError::ok) return;
    if (count > WIRE_MAX_CELLS) { r.fail(ParseError::oversize); return; }
    if (count > r.remaining() / CELL_BYTES) { r.fail(ParseError::truncated); return; }
    cells.resize(static_cast<std::size_t>(count));
    for (std::size_t i = 0; i < cells.size(); ++i) {
        auto &cell = cells[i];
        const auto raw = r.integer<std::uint32_t>();
        cell.count = static_cast<std::int32_t>(raw);
        cell.s1 = r.integer<std::uint64_t>();
        cell.s3 = r.integer<std::uint64_t>();
        cell.s5 = r.integer<std::uint64_t>();
        if (cell.count == std::numeric_limits<std::int32_t>::min()) { r.fail(ParseError::count_overflow); return; }
        // §6.1: every cell is within [0,set_size], and index 0 holds exactly set_size.
        if (cell.count < 0 || static_cast<std::uint64_t>(cell.count) > set_size ||
            (i == 0 && static_cast<std::uint64_t>(cell.count) != set_size)) {
            r.fail(ParseError::invalid_set_count);
            return;
        }
    }
}
inline void read_ids(Reader &r, std::uint64_t count, std::vector<ShortId> &ids) {
    if (r.error != ParseError::ok) return;
    if (count > WIRE_MAX_IDS) { r.fail(ParseError::oversize); return; }
    if (count > r.remaining() / sizeof(ShortId)) { r.fail(ParseError::truncated); return; }
    ids.resize(static_cast<std::size_t>(count));
    ShortId previous{};
    for (auto &id : ids) {
        id = r.integer<std::uint64_t>();
        if (id == 0) { r.fail(ParseError::invalid_field); return; }
        if (id <= previous) { r.fail(ParseError::unordered_ids); return; }
        previous = id;
    }
}
inline bool sets_disjoint(const std::vector<ShortId> &a, const std::vector<ShortId> &b) noexcept {
    auto i = a.begin();
    auto j = b.begin();
    while (i != a.end() && j != b.end()) {
        if (*i == *j) return false;
        if (*i < *j) ++i; else ++j;
    }
    return true;
}
} // namespace snowstorm::v2::codec
#endif
