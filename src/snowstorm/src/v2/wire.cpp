// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Wire version 3 (§6.1) and its proofs and exclusion encodings (§§6.2, 6.3).
#include <snowstorm/v2/wire.h>
#include "siphash.h"
#include "../wire_bytes.h"
#include <algorithm>
#include <bit>
#include <limits>
#include <new>
namespace snowstorm::v2 {
namespace {
using snowstorm::detail::read_le;
using snowstorm::detail::write_le;
constexpr std::uint8_t COMPACT_U16 = 253, COMPACT_U32 = 254, COMPACT_U64 = 255;
constexpr std::size_t KIND_OFFSET = 1, POLL_ID_OFFSET = 74;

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
std::size_t compact_bytes(std::uint64_t value) noexcept {
    return value < COMPACT_U16 ? 1 : value <= 0xffff ? 3 : value <= 0xffffffff ? 5 : 9;
}
/** Number of entries in the probe list {0} ∪ {2^j-1 <= set_size : j>=1}. */
std::uint64_t probe_length(std::uint64_t set_size) noexcept {
    if (set_size == std::numeric_limits<std::uint64_t>::max()) return 1 + 64;
    return 1 + (std::bit_width(set_size + 1) - 1);
}
void write_header(Writer &w, Kind kind, const Header &h) noexcept {
    w.integer(WIRE_VERSION);
    w.integer(static_cast<std::uint8_t>(kind));
    w.put(h.tip_context);
    w.integer(h.epoch);
    w.put(h.prefix_root);
    w.integer(h.poll_id);
}
void write_cell(Writer &w, const Cell &cell) noexcept {
    w.integer(static_cast<std::uint32_t>(cell.count));
    w.integer(cell.s1); w.integer(cell.s3); w.integer(cell.s5);
}
void write_ids(Writer &w, const std::vector<ShortId> &ids) noexcept {
    w.compact(ids.size());
    for (const auto id : ids) w.integer(id);
}
void write_message(Writer &w, const Message &message) noexcept {
    if (const auto *m = std::get_if<Poll>(&message)) {
        write_header(w, Kind::poll, m->header);
        w.put(m->nonce); w.put(m->root); w.integer(m->set_size);
        w.integer(static_cast<std::uint8_t>(m->mode)); w.integer(m->n); w.compact(m->cells.size());
        for (const auto &cell : m->cells) write_cell(w, cell);
    } else if (const auto *m = std::get_if<ReplyMatch>(&message)) {
        write_header(w, Kind::reply_match, m->header);
        w.put(m->proof);
    } else if (const auto *m = std::get_if<Reply>(&message)) {
        write_header(w, Kind::reply, m->header);
        w.put(m->root_vote); w.integer(m->set_size);
        write_ids(w, m->exclusions);
        if (m->cells.size() > WIRE_MAX_CELLS) w.failed = true;
        w.compact(m->cells.size());
        for (const auto &cell : m->cells) write_cell(w, cell);
    } else if (const auto *m = std::get_if<ReplyDiff>(&message)) {
        write_header(w, Kind::reply_diff, m->header);
        w.put(m->root_vote); w.integer(m->set_size); w.integer(m->basis_check);
        write_ids(w, m->missing); write_ids(w, m->wanted);
        w.integer(static_cast<std::uint8_t>(m->encoding));
        w.compact(m->exclusion_count); w.compact(m->exclusion_payload.size());
        w.put(m->exclusion_payload);
    } else if (const auto *m = std::get_if<ReplyAbstain>(&message)) {
        write_header(w, Kind::reply_abstain, m->header);
        w.integer(static_cast<std::uint8_t>(m->reason));
    } else if (const auto *m = std::get_if<RepairReq>(&message)) {
        write_header(w, Kind::repair_req, m->header);
        w.put(m->nonce); w.put(m->root); w.integer(m->scope);
        w.compact(m->ranges.size());
        for (const auto &range : m->ranges) { w.integer(range.lo); w.integer(range.hi); }
    } else if (const auto *m = std::get_if<RepairReply>(&message)) {
        write_header(w, Kind::repair_reply, m->header);
        w.put(m->root_vote);
        w.compact(m->ranges.size());
        for (const auto &range : m->ranges) {
            w.integer(range.count); w.put(range.xor_value);
            w.compact(range.hashes.size());
            for (const auto &hash : range.hashes) w.put(hash);
        }
    }
}
void read_cells(Reader &r, std::uint64_t count, std::uint64_t set_size, std::vector<Cell> &cells) {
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
void read_ids(Reader &r, std::uint64_t count, std::vector<ShortId> &ids) {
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
bool sets_disjoint(const std::vector<ShortId> &a, const std::vector<ShortId> &b) noexcept {
    auto i = a.begin();
    auto j = b.begin();
    while (i != a.end() && j != b.end()) {
        if (*i == *j) return false;
        if (*i < *j) ++i; else ++j;
    }
    return true;
}
/** §6.1 rank rule. Allocates nothing: it walks the payload and only reports validity. */
ParseError check_rank_payload(ByteSpan payload, std::uint64_t count, std::uint64_t set_size) noexcept {
    Reader r(payload);
    std::uint64_t rank{};
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto value = r.compact();
        if (r.error != ParseError::ok) return r.error;
        if (i == 0) {
            rank = value;
        } else {
            if (rank == std::numeric_limits<std::uint64_t>::max() ||
                value > std::numeric_limits<std::uint64_t>::max() - rank - 1) return ParseError::invalid_field;
            rank += value + 1;
        }
        if (rank >= set_size) return ParseError::invalid_field;
    }
    return r.remaining() == 0 ? ParseError::ok : ParseError::trailing_bytes;
}
ParseError check_exclusion_payload(const ReplyDiff &m) noexcept {
    const ByteSpan payload(m.exclusion_payload);
    const auto count = m.exclusion_count;
    switch (m.encoding) {
    case ExclusionEncoding::raw: {
        if (payload.size() != count * sizeof(ShortId)) return ParseError::invalid_field;
        ShortId previous{};
        for (std::size_t i = 0; i < payload.size(); i += sizeof(ShortId)) {
            const auto id = read_le<std::uint64_t>(payload.subspan(i));
            if (id == 0) return ParseError::invalid_field;
            if (id <= previous) return ParseError::unordered_ids;
            previous = id;
        }
        return ParseError::ok;
    }
    case ExclusionEncoding::bitmap: {
        const auto bytes = m.set_size / 8 + (m.set_size % 8 != 0 ? 1 : 0);
        if (payload.size() != bytes) return ParseError::invalid_field;
        std::uint64_t population{};
        for (const auto byte : payload) population += static_cast<std::uint64_t>(std::popcount(byte));
        if (m.set_size % 8 != 0 && (payload.back() >> (m.set_size % 8)) != 0) return ParseError::invalid_field;
        return population == count ? ParseError::ok : ParseError::invalid_field;
    }
    case ExclusionEncoding::rank:
        // §6.1: each rank takes at least one byte; checked before any decoding work.
        if (count > payload.size()) return ParseError::invalid_field;
        return check_rank_payload(payload, count, m.set_size);
    }
    return ParseError::invalid_field;
}
constexpr std::uint64_t REPAIR_MAX_RANGES{16}, REPAIR_MAX_HASHES{4};  // §6.1.
ParseResult parse_impl(ByteSpan bytes) {
    ParseResult result;
    if (bytes.empty()) { result.error = ParseError::truncated; return result; }
    if (bytes[0] != WIRE_VERSION) { result.error = ParseError::unsupported_version; return result; }
    if (bytes.size() > MAX_MESSAGE_BYTES) { result.error = ParseError::oversize; return result; }
    Reader r(bytes);
    r.take(1);
    const auto kind = r.integer<std::uint8_t>();
    Header header;
    r.fixed(header.tip_context);
    header.epoch = r.integer<std::uint64_t>();
    r.fixed(header.prefix_root);
    header.poll_id = r.integer<std::uint64_t>();
    if (r.error != ParseError::ok) { result.error = r.error; return result; }
    if (kind > static_cast<std::uint8_t>(Kind::repair_reply)) { result.error = ParseError::unknown_kind; return result; }
    if (header.epoch == 0 || header.poll_id == 0) { result.error = ParseError::invalid_field; return result; }
    const auto finish = [&](auto &&message) {
        if (r.error == ParseError::ok && r.remaining() != 0) r.fail(ParseError::trailing_bytes);
        if (r.error != ParseError::ok) { result.error = r.error; return; }
        result.message.emplace(std::forward<decltype(message)>(message));
    };
    switch (static_cast<Kind>(kind)) {
    case Kind::poll: {
        Poll m;
        m.header = header;
        r.fixed(m.nonce); r.fixed(m.root);
        m.set_size = r.integer<std::uint64_t>();
        const auto mode = r.integer<std::uint8_t>();
        m.n = r.integer<std::uint64_t>();
        const auto count = r.compact();
        if (r.error == ParseError::ok) {
            if (mode > static_cast<std::uint8_t>(PollMode::cumulative)) r.fail(ParseError::invalid_field);
            m.mode = static_cast<PollMode>(mode);
            if (m.mode != PollMode::probe && (m.n < 1 || count != m.n)) r.fail(ParseError::invalid_field);
            if (m.mode == PollMode::probe && (m.n != 0 || count < 1 || count > probe_length(m.set_size))) r.fail(ParseError::invalid_field);
        }
        read_cells(r, count, m.set_size, m.cells);
        finish(std::move(m));
        break;
    }
    case Kind::reply_match: {
        ReplyMatch m;
        m.header = header;
        r.fixed(m.proof);
        finish(std::move(m));
        break;
    }
    case Kind::reply: {
        Reply m;
        m.header = header;
        r.fixed(m.root_vote);
        m.set_size = r.integer<std::uint64_t>();
        const auto exclusions = r.compact();
        if (r.error == ParseError::ok && exclusions > m.set_size) r.fail(ParseError::invalid_field);
        read_ids(r, exclusions, m.exclusions);
        const auto count = r.compact();
        if (r.error == ParseError::ok && count < 1) r.fail(ParseError::invalid_field);
        read_cells(r, count, m.set_size, m.cells);
        finish(std::move(m));
        break;
    }
    case Kind::reply_diff: {
        ReplyDiff m;
        m.header = header;
        r.fixed(m.root_vote);
        m.set_size = r.integer<std::uint64_t>();
        m.basis_check = r.integer<std::uint64_t>();
        read_ids(r, r.compact(), m.missing);
        read_ids(r, r.compact(), m.wanted);
        const auto encoding = r.integer<std::uint8_t>();
        m.exclusion_count = r.compact();
        const auto payload = r.compact();
        if (r.error == ParseError::ok) {
            if (encoding > static_cast<std::uint8_t>(ExclusionEncoding::rank)) r.fail(ParseError::invalid_field);
            m.encoding = static_cast<ExclusionEncoding>(encoding);
            if (!sets_disjoint(m.missing, m.wanted)) r.fail(ParseError::invalid_field);
            if (m.exclusion_count > m.set_size) r.fail(ParseError::invalid_field);
            if (m.exclusion_count > WIRE_MAX_IDS ||
                m.missing.size() + m.wanted.size() > WIRE_MAX_IDS - std::min<std::uint64_t>(m.exclusion_count, WIRE_MAX_IDS)) {
                r.fail(ParseError::oversize);
            }
            if (payload > r.remaining()) r.fail(ParseError::truncated);
        }
        if (r.error == ParseError::ok) {
            const auto view = r.take(static_cast<std::size_t>(payload));
            m.exclusion_payload.assign(view.begin(), view.end());
            const auto checked = check_exclusion_payload(m);
            if (checked != ParseError::ok) r.fail(checked);
        }
        finish(std::move(m));
        break;
    }
    case Kind::reply_abstain: {
        ReplyAbstain m;
        m.header = header;
        const auto reason = r.integer<std::uint8_t>();
        if (r.error == ParseError::ok && reason > static_cast<std::uint8_t>(AbstainReason::tip_mismatch)) r.fail(ParseError::invalid_field);
        m.reason = static_cast<AbstainReason>(reason);
        finish(std::move(m));
        break;
    }
    case Kind::repair_req: {
        RepairReq m;
        m.header = header;
        r.fixed(m.nonce); r.fixed(m.root);
        m.scope = r.integer<std::uint8_t>();
        const auto count = r.compact();
        if (r.error == ParseError::ok && (m.scope > 1 || count < 1 || count > REPAIR_MAX_RANGES)) r.fail(ParseError::invalid_field);
        if (r.error == ParseError::ok) m.ranges.reserve(static_cast<std::size_t>(count));
        for (std::uint64_t i = 0; r.error == ParseError::ok && i < count; ++i) {
            RepairRange range;
            range.lo = r.integer<std::uint64_t>();
            range.hi = r.integer<std::uint64_t>();
            // Strictly ascending and disjoint.
            if (r.error == ParseError::ok && (range.lo > range.hi || (!m.ranges.empty() && range.lo <= m.ranges.back().hi))) r.fail(ParseError::invalid_field);
            m.ranges.push_back(range);
        }
        finish(std::move(m));
        break;
    }
    case Kind::repair_reply: {
        RepairReply m;
        m.header = header;
        r.fixed(m.root_vote);
        const auto count = r.compact();
        if (r.error == ParseError::ok && (count < 1 || count > REPAIR_MAX_RANGES)) r.fail(ParseError::invalid_field);
        if (r.error == ParseError::ok) m.ranges.reserve(static_cast<std::size_t>(count));
        for (std::uint64_t i = 0; r.error == ParseError::ok && i < count; ++i) {
            RepairRangeReply range;
            range.count = r.integer<std::uint64_t>();
            r.fixed(range.xor_value);
            const auto hashes = r.compact();
            if (r.error == ParseError::ok && hashes > REPAIR_MAX_HASHES) r.fail(ParseError::invalid_field);
            for (std::uint64_t j = 0; r.error == ParseError::ok && j < hashes; ++j) {
                TxHash hash{};
                r.fixed(hash);
                range.hashes.push_back(hash);
            }
            m.ranges.push_back(std::move(range));
        }
        finish(std::move(m));
        break;
    }
    }
    return result;
}
} // namespace

ParseResult parse(ByteSpan bytes) noexcept {
    try {
        return parse_impl(bytes);
    } catch (const std::bad_alloc &) {
        ParseResult failed;
        failed.error = ParseError::resource_limit;
        return failed;
    }
}
std::optional<Correlation> peek_correlation(ByteSpan bytes) noexcept {
    if (bytes.size() < COMMON_HEADER_BYTES || bytes[0] != WIRE_VERSION) return std::nullopt;
    const auto kind = bytes[KIND_OFFSET];
    if (kind == static_cast<std::uint8_t>(Kind::poll) || kind > static_cast<std::uint8_t>(Kind::reply_abstain)) return std::nullopt;
    return Correlation{static_cast<Kind>(kind), read_le<std::uint64_t>(bytes.subspan(POLL_ID_OFFSET))};
}
bool serialized_size(const Message &message, std::size_t &bytes) noexcept {
    bytes = 0;
    Writer w({}, true);
    write_message(w, message);
    if (w.failed) return false;
    bytes = w.position;
    return true;
}
bool serialize(const Message &message, MutableByteSpan output, std::size_t &bytes_written) noexcept {
    bytes_written = 0;
    Writer w(output, false);
    write_message(w, message);
    if (w.failed) return false;
    bytes_written = w.position;
    return true;
}
Proof candidate_proof(const Nonce &nonce, std::span<const ShortId> ids) noexcept {
    const auto k0 = read_le<std::uint64_t>(ByteSpan(nonce));
    const auto k1 = read_le<std::uint64_t>(ByteSpan(nonce).subspan(8));
    std::uint64_t first{}, second{};
    for (const auto id : ids) {
        first ^= detail::siphash_domain_id(k0, k1, 0, id);
        second ^= detail::siphash_domain_id(k0, k1, 1, id);
    }
    Proof proof{};
    write_le<std::uint64_t>(first, MutableByteSpan(proof).first(8));
    write_le<std::uint64_t>(second, MutableByteSpan(proof).subspan(8));
    return proof;
}
std::uint64_t basis_check(const Nonce &nonce, std::span<const ShortId> ids) noexcept {
    const auto k0 = read_le<std::uint64_t>(ByteSpan(nonce));
    const auto k1 = read_le<std::uint64_t>(ByteSpan(nonce).subspan(8));
    std::uint64_t value{};
    for (const auto id : ids) value ^= detail::siphash_domain_id(k0, k1, 2, id);
    return value;
}
bool probe_indices(std::uint64_t set_size, std::size_t cap, std::vector<SymbolIndex> &out) {
    out.clear();
    if (cap == 0) return true;
    out.push_back(0);
    for (unsigned j = 1; j <= 64 && out.size() < cap; ++j) {
        const auto index = j == 64 ? std::numeric_limits<std::uint64_t>::max() : (std::uint64_t{1} << j) - 1;
        if (index > set_size) break;
        out.push_back(index);
    }
    return true;
}
ExclusionEncoding choose_encoding(std::span<const ShortId> basis, std::span<const ShortId> exclusions) noexcept {
    const auto raw = exclusions.size() * sizeof(ShortId);
    const auto bitmap = basis.size() / 8 + (basis.size() % 8 != 0 ? 1 : 0);
    std::size_t rank_bytes{};
    std::size_t previous{};
    bool first = true;
    auto cursor = basis.begin();
    for (const auto id : exclusions) {
        cursor = std::lower_bound(cursor, basis.end(), id);
        if (cursor == basis.end() || *cursor != id) return ExclusionEncoding::raw;
        const auto rank = static_cast<std::size_t>(cursor - basis.begin());
        rank_bytes += compact_bytes(first ? rank : rank - previous - 1);
        previous = rank;
        first = false;
    }
    auto best = ExclusionEncoding::raw;
    auto size = raw;
    if (bitmap < size) { best = ExclusionEncoding::bitmap; size = bitmap; }
    if (rank_bytes < size) best = ExclusionEncoding::rank;
    return best;
}
bool decode_exclusions(const ReplyDiff &reply, std::span<const ShortId> basis, std::vector<ShortId> &out) {
    out.clear();
    if (reply.exclusion_count > basis.size() || reply.set_size != basis.size()) return false;
    if (check_exclusion_payload(reply) != ParseError::ok) return false;
    const ByteSpan payload(reply.exclusion_payload);
    out.reserve(static_cast<std::size_t>(reply.exclusion_count));
    switch (reply.encoding) {
    case ExclusionEncoding::raw:
        for (std::size_t i = 0; i < payload.size(); i += sizeof(ShortId)) {
            const auto id = read_le<std::uint64_t>(payload.subspan(i));
            if (!std::binary_search(basis.begin(), basis.end(), id)) { out.clear(); return false; }
            out.push_back(id);
        }
        return true;
    case ExclusionEncoding::bitmap:
        for (std::size_t i = 0; i < basis.size(); ++i) {
            if ((payload[i / 8] >> (i % 8)) & 1) out.push_back(basis[i]);
        }
        return true;
    case ExclusionEncoding::rank: {
        Reader r(payload);
        std::uint64_t rank{};
        for (std::uint64_t i = 0; i < reply.exclusion_count; ++i) {
            const auto value = r.compact();
            rank = i == 0 ? value : rank + value + 1;
            out.push_back(basis[static_cast<std::size_t>(rank)]);
        }
        return true;
    }
    }
    return false;
}
} // namespace snowstorm::v2
