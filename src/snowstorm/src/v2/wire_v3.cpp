// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Wire version 3's replies, which list every ID the sender votes against (§6.2). Version 4 replaces
// both. This file goes when version 3 does.
#include "wire_v3.h"
#include <bit>
namespace snowstorm::v2 {
using namespace codec;
namespace {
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
} // namespace
void write_reply_v3(Writer &w, const Reply &message) noexcept {
    const auto *m = &message;
    if (m->header.version != WIRE_VERSION) w.failed = true;
    write_header(w, Kind::reply, m->header);
    w.put(m->root_vote); w.integer(m->set_size);
    write_ids(w, m->exclusions);
    if (m->cells.size() > WIRE_MAX_CELLS) w.failed = true;
    w.compact(m->cells.size());
    for (const auto &cell : m->cells) write_cell(w, cell);
}
void write_reply_diff_v3(Writer &w, const ReplyDiff &message) noexcept {
    const auto *m = &message;
    if (m->header.version != WIRE_VERSION) w.failed = true;
    write_header(w, Kind::reply_diff, m->header);
    w.put(m->root_vote); w.integer(m->set_size); w.integer(m->basis_check);
    write_ids(w, m->missing); write_ids(w, m->wanted);
    w.integer(static_cast<std::uint8_t>(m->encoding));
    w.compact(m->exclusion_count); w.compact(m->exclusion_payload.size());
    w.put(m->exclusion_payload);
}
Reply read_reply_v3(Reader &r, const Header &header) {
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
    return m;
}
ReplyDiff read_reply_diff_v3(Reader &r, const Header &header) {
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
    return m;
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
