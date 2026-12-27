// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Wire version 3 (§6.1) and its proofs and exclusion encodings (§§6.2, 6.3).
#include <snowstorm/v2/wire.h>
#include "siphash.h"
#include "wire_v3.h"
#include <algorithm>
#include <bit>
#include <limits>
#include <new>
namespace snowstorm::v2 {
namespace {
using snowstorm::detail::read_le;
using snowstorm::detail::write_le;
using namespace codec;
constexpr std::size_t KIND_OFFSET = 1, POLL_ID_OFFSET = 74;
/** Number of entries in the probe list {0} ∪ {2^j-1 <= set_size : j>=1}. */
std::uint64_t probe_length(std::uint64_t set_size) noexcept {
    if (set_size == std::numeric_limits<std::uint64_t>::max()) return 1 + 64;
    return 1 + (std::bit_width(set_size + 1) - 1);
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
        write_reply_v3(w, *m);
    } else if (const auto *m = std::get_if<ReplyDiff>(&message)) {
        write_reply_diff_v3(w, *m);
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
            if (mode > static_cast<std::uint8_t>(PollMode::probe)) r.fail(ParseError::invalid_field);
            m.mode = static_cast<PollMode>(mode);
            if (m.mode == PollMode::prefix && (m.n < 1 || count != m.n)) r.fail(ParseError::invalid_field);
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
    case Kind::reply:
        finish(read_reply_v3(r, header));
        break;
    case Kind::reply_diff:
        finish(read_reply_diff_v3(r, header));
        break;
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
        if (r.error == ParseError::ok && (m.scope != 0 || count < 1 || count > REPAIR_MAX_RANGES)) r.fail(ParseError::invalid_field);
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
} // namespace snowstorm::v2
