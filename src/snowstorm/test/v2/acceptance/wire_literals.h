// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Hand-written §6.1 frames for the hostile wire cases. They are plain byte concatenation, so
// any malformed frame can be built, and they share no code with the core or the oracle encoder.
#pragma once
#include "fixture_v2.h"
#include <array>
#include <string_view>

namespace snowstorm::v2::test::literal {
using u64 = std::uint64_t;
inline void le64(Bytes &out, u64 v) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<Byte>(v >> (8 * i)));
}
inline void le32(Bytes &out, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<Byte>(v >> (8 * i)));
}
inline void repeat(Bytes &out, Byte v, std::size_t n) { out.insert(out.end(), n, v); }
/** Canonical CompactSize. */
inline void compact(Bytes &out, u64 v) {
    if (v < 253) {
        out.push_back(static_cast<Byte>(v));
    } else if (v <= 0xffff) {
        out.push_back(253);
        out.push_back(static_cast<Byte>(v));
        out.push_back(static_cast<Byte>(v >> 8));
    } else if (v <= 0xffffffffULL) {
        out.push_back(254);
        le32(out, static_cast<std::uint32_t>(v));
    } else {
        out.push_back(255);
        le64(out, v);
    }
}
inline Bytes from_hex(std::string_view text) {
    const auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a') + 10;
        throw std::invalid_argument("bad hex");
    };
    Bytes out;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<Byte>(digit(text[i]) * 16 + digit(text[i + 1])));
    return out;
}
/** The §6.1 golden context: tip aa…, epoch 2, prefix bb…, poll_id 7, unless stated. */
inline Bytes header(Byte kind, u64 poll_id = 7, u64 epoch = 2, Byte version = 3) {
    Bytes out{version, kind};
    repeat(out, 0xaa, 32);
    le64(out, epoch);
    repeat(out, 0xbb, 32);
    le64(out, poll_id);
    return out;
}
struct RawCell {
    std::int32_t count{};
    u64 s1{}, s3{}, s5{};
};
inline void put(Bytes &out, const RawCell &cell) {
    le32(out, static_cast<std::uint32_t>(cell.count));
    le64(out, cell.s1);
    le64(out, cell.s3);
    le64(out, cell.s5);
}
inline constexpr std::size_t POLL_M_OFFSET = 82 + 16 + 32 + 8 + 1 + 8;
inline constexpr std::size_t POLL_MODE_OFFSET = 82 + 16 + 32 + 8;
inline constexpr std::size_t POLL_N_OFFSET = POLL_MODE_OFFSET + 1;
inline constexpr std::size_t REPLY_EXCLUSION_COUNT_OFFSET = 82 + 32 + 8;
inline constexpr std::size_t DIFF_MISSING_COUNT_OFFSET = 82 + 32 + 8 + 8;
inline Bytes poll_frame(u64 set_size = 0, Byte mode = 0, u64 n = 1, const std::vector<RawCell> &cells = {RawCell{}}) {
    auto out = header(0);
    for (unsigned i = 0; i < 16; ++i) out.push_back(static_cast<Byte>(i));
    repeat(out, 0xcc, 32);
    le64(out, set_size);
    out.push_back(mode);
    le64(out, n);
    compact(out, cells.size());
    for (const auto &cell : cells) put(out, cell);
    return out;
}
inline Bytes match_frame(u64 poll_id = 7) {
    auto out = header(1, poll_id);
    repeat(out, 0x5a, 16);
    return out;
}
inline Bytes reply_frame(u64 set_size = 1, const std::vector<u64> &exclusions = {}, const std::vector<RawCell> &cells = {RawCell{1, 1, 1, 1}}, u64 poll_id = 7) {
    auto out = header(2, poll_id);
    repeat(out, 0xdd, 32);
    le64(out, set_size);
    compact(out, exclusions.size());
    for (const auto id : exclusions) le64(out, id);
    compact(out, cells.size());
    for (const auto &cell : cells) put(out, cell);
    return out;
}
inline Bytes diff_frame(u64 set_size, const std::vector<u64> &missing, const std::vector<u64> &wanted, Byte encoding, u64 exclusion_count,
                        const Bytes &payload, u64 poll_id = 7) {
    auto out = header(3, poll_id);
    repeat(out, 0xdd, 32);
    le64(out, set_size);
    le64(out, 0x0102030405060708ULL);
    compact(out, missing.size());
    for (const auto id : missing) le64(out, id);
    compact(out, wanted.size());
    for (const auto id : wanted) le64(out, id);
    out.push_back(encoding);
    compact(out, exclusion_count);
    compact(out, payload.size());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}
inline Bytes abstain_frame(Byte reason = 0, u64 poll_id = 7) {
    auto out = header(4, poll_id);
    out.push_back(reason);
    return out;
}
inline Bytes ids_payload(const std::vector<u64> &ids) {
    Bytes out;
    for (const auto id : ids) le64(out, id);
    return out;
}
/** Rewrites the correlation bytes at offsets 74..81. */
inline Bytes with_poll_id(Bytes frame, u64 poll_id) {
    for (unsigned i = 0; i < 8; ++i) frame.at(74 + i) = static_cast<Byte>(poll_id >> (8 * i));
    return frame;
}
/** Replaces one byte range, for surgical edits at a stated offset. */
inline Bytes splice(Bytes frame, std::size_t offset, std::size_t erase, const Bytes &insert) {
    frame.erase(frame.begin() + static_cast<std::ptrdiff_t>(offset), frame.begin() + static_cast<std::ptrdiff_t>(offset + erase));
    frame.insert(frame.begin() + static_cast<std::ptrdiff_t>(offset), insert.begin(), insert.end());
    return frame;
}
/** Both parsers refuse it, with no partial message. */
inline void expect_malformed(const Bytes &frame) {
    const auto parsed = parse(frame);
    BOOST_CHECK(parsed.error != ParseError::ok);
    BOOST_CHECK(!parsed.message.has_value());
    BOOST_CHECK(oracle_wire::parse(frame).verdict == oracle_wire::Verdict::malformed);
}
/** Both parsers accept it. */
inline void expect_valid(const Bytes &frame) {
    const auto parsed = parse(frame);
    BOOST_CHECK(parsed.error == ParseError::ok);
    BOOST_CHECK(parsed.message.has_value());
    BOOST_CHECK(oracle_wire::parse(frame).verdict == oracle_wire::Verdict::ok);
}
/** A canonical encoding of a parsed message. */
inline bool reserialize(const Message &message, Bytes &out) {
    std::size_t size = 0;
    if (!serialized_size(message, size)) return false;
    out.assign(size, 0);
    std::size_t written = 0;
    if (!serialize(message, out, written) || written != size) return false;
    return true;
}
inline bool same_cells(std::span<const Cell> a, std::span<const oracle_wire::Cell> b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].count != b[i].count || a[i].s1 != b[i].s1 || a[i].s3 != b[i].s3 || a[i].s5 != b[i].s5) return false;
    }
    return true;
}
inline bool same_header(const Header &a, const oracle_wire::Header &b) {
    return std::equal(a.tip_context.begin(), a.tip_context.end(), b.tip.begin()) && a.epoch == b.epoch &&
           std::equal(a.prefix_root.begin(), a.prefix_root.end(), b.prefix.begin()) && a.poll_id == b.poll_id && a.version == b.version;
}
inline bool same_section(const SetSection &a, const oracle_wire::Section &b) {
    return a.size == b.size && static_cast<std::uint8_t>(a.form) == b.form && a.check == b.check &&
           std::equal(a.added.begin(), a.added.end(), b.added.begin(), b.added.end()) &&
           std::equal(a.removed.begin(), a.removed.end(), b.removed.begin(), b.removed.end()) && same_cells(a.cells, b.cells);
}
/** Field-by-field agreement between a production parse and the oracle's. */
inline bool same_message(const Message &production, const oracle_wire::Message &model) {
    if (production.index() != model.index()) return false;
    if (const auto *p = std::get_if<Poll>(&production)) {
        const auto &m = std::get<oracle_wire::Poll>(model);
        return same_header(p->header, m.header) && std::equal(p->nonce.begin(), p->nonce.end(), m.nonce.begin()) &&
               std::equal(p->root.begin(), p->root.end(), m.root.begin()) && p->set_size == m.set_size &&
               static_cast<std::uint8_t>(p->mode) == m.mode && p->n == m.n && same_cells(p->cells, m.cells) &&
               p->candidate_count == m.candidate_count && same_cells(p->candidate_cells, m.candidate_cells);
    }
    if (const auto *p = std::get_if<ReplyMatch>(&production)) {
        const auto &m = std::get<oracle_wire::Match>(model);
        return same_header(p->header, m.header) && std::equal(p->proof.begin(), p->proof.end(), m.proof.begin());
    }
    if (const auto *p = std::get_if<Reply>(&production)) {
        const auto &m = std::get<oracle_wire::Reply>(model);
        return same_header(p->header, m.header) && std::equal(p->root_vote.begin(), p->root_vote.end(), m.root_vote.begin()) &&
               p->set_size == m.set_size && std::equal(p->exclusions.begin(), p->exclusions.end(), m.exclusions.begin(), m.exclusions.end()) &&
               same_cells(p->cells, m.cells);
    }
    if (const auto *p = std::get_if<ReplyDiff>(&production)) {
        const auto &m = std::get<oracle_wire::Diff>(model);
        return same_header(p->header, m.header) && std::equal(p->root_vote.begin(), p->root_vote.end(), m.root_vote.begin()) &&
               p->set_size == m.set_size && p->basis_check == m.basis_check &&
               std::equal(p->missing.begin(), p->missing.end(), m.missing.begin(), m.missing.end()) &&
               std::equal(p->wanted.begin(), p->wanted.end(), m.wanted.begin(), m.wanted.end()) &&
               static_cast<std::uint8_t>(p->encoding) == m.encoding && p->exclusion_count == m.exclusion_count &&
               std::equal(p->exclusion_payload.begin(), p->exclusion_payload.end(), m.payload.begin(), m.payload.end());
    }
    if (const auto *p = std::get_if<SetReply>(&production)) {
        const auto &m = std::get<oracle_wire::SetReply>(model);
        return same_header(p->header, m.header) && std::equal(p->root_vote.begin(), p->root_vote.end(), m.root_vote.begin()) &&
               p->split == m.split && p->part == m.part && same_section(p->set, m.set) && same_section(p->candidates, m.candidates);
    }
    if (const auto *p = std::get_if<RepairReq>(&production)) {
        const auto &m = std::get<oracle_wire::RepairReq>(model);
        return same_header(p->header, m.header) && std::equal(p->nonce.begin(), p->nonce.end(), m.nonce.begin()) &&
               std::equal(p->root.begin(), p->root.end(), m.root.begin()) && p->scope == m.scope &&
               std::equal(p->ranges.begin(), p->ranges.end(), m.ranges.begin(), m.ranges.end(), [](const RepairRange &a, const oracle_wire::RepairRange &b) { return a.lo == b.lo && a.hi == b.hi; });
    }
    if (const auto *p = std::get_if<RepairReply>(&production)) {
        const auto &m = std::get<oracle_wire::RepairReply>(model);
        return same_header(p->header, m.header) && std::equal(p->root_vote.begin(), p->root_vote.end(), m.root_vote.begin()) &&
               std::equal(p->ranges.begin(), p->ranges.end(), m.ranges.begin(), m.ranges.end(), [](const RepairRangeReply &a, const oracle_wire::RepairRangeReply &b) {
                   return a.count == b.count && std::equal(a.xor_value.begin(), a.xor_value.end(), b.xor_value.begin()) &&
                          std::equal(a.hashes.begin(), a.hashes.end(), b.hashes.begin(), b.hashes.end(), [](const auto &x, const auto &y) { return std::equal(x.begin(), x.end(), y.begin()); });
               });
    }
    const auto &p = std::get<ReplyAbstain>(production);
    const auto &m = std::get<oracle_wire::Abstain>(model);
    return same_header(p.header, m.header) && static_cast<std::uint8_t>(p.reason) == m.reason;
}
} // namespace snowstorm::v2::test::literal
