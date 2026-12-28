// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "wire_model.h"
#include <algorithm>
#include <bit>

namespace snowstorm_v2_oracle::wire {
void put_u64(Bytes &out, u64 value) {
    for (int b = 0; b < 8; ++b) out.push_back(static_cast<u8>(value >> (8 * b)));
}
void put_compact(Bytes &out, u64 value) {
    if (value < 253) {
        out.push_back(static_cast<u8>(value));
    } else if (value <= 0xffff) {
        out.push_back(0xfd);
        for (int b = 0; b < 2; ++b) out.push_back(static_cast<u8>(value >> (8 * b)));
    } else if (value <= 0xffffffff) {
        out.push_back(0xfe);
        for (int b = 0; b < 4; ++b) out.push_back(static_cast<u8>(value >> (8 * b)));
    } else {
        out.push_back(0xff);
        put_u64(out, value);
    }
}
void put_header(Bytes &out, u8 kind, const Header &h, u8 version) {
    out.push_back(version);
    out.push_back(kind);
    out.insert(out.end(), h.tip.begin(), h.tip.end());
    put_u64(out, h.epoch);
    out.insert(out.end(), h.prefix.begin(), h.prefix.end());
    put_u64(out, h.poll_id);
}
void put_cell(Bytes &out, const Cell &cell) {
    const u32 count = static_cast<u32>(cell.count);
    for (int b = 0; b < 4; ++b) out.push_back(static_cast<u8>(count >> (8 * b)));
    put_u64(out, cell.s1);
    put_u64(out, cell.s3);
    put_u64(out, cell.s5);
}
namespace {
void put_ids(Bytes &out, const std::vector<u64> &ids) {
    put_compact(out, ids.size());
    for (const u64 id : ids) put_u64(out, id);
}
void put_cells(Bytes &out, const std::vector<Cell> &cells) {
    put_compact(out, cells.size());
    for (const auto &cell : cells) put_cell(out, cell);
}
struct Reader {
    ByteView in;
    std::size_t at{};
    bool ok{true};
    std::size_t left() const { return in.size() - at; }
    bool have(std::size_t n) {
        if (!ok || left() < n) ok = false;
        return ok;
    }
    u8 byte() { return have(1) ? in[at++] : u8{0}; }
    u64 le(std::size_t n) {
        if (!have(n)) return 0;
        u64 out = 0;
        for (std::size_t b = 0; b < n; ++b) out |= u64{in[at + b]} << (8 * b);
        at += n;
        return out;
    }
    template <std::size_t N> std::array<u8, N> array() {
        std::array<u8, N> out{};
        if (!have(N)) return out;
        std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(at), N, out.begin());
        at += N;
        return out;
    }
    u64 compact() {
        const u8 first = byte();
        if (!ok || first < 253) return first;
        if (first == 0xfd) {
            const u64 v = le(2);
            if (v < 253) ok = false;
            return v;
        }
        if (first == 0xfe) {
            const u64 v = le(4);
            if (v <= 0xffff) ok = false;
            return v;
        }
        const u64 v = le(8);
        if (v <= 0xffffffff) ok = false;
        return v;
    }
};
bool read_ids(Reader &r, u64 &total, std::vector<u64> &out) {
    const u64 count = r.compact();
    if (!r.ok || count > MAX_IDS || count > r.left() / 8) return false;
    total += count;
    if (total > MAX_IDS) return false;
    out.reserve(count);
    for (u64 i = 0; i < count; ++i) {
        const u64 id = r.le(8);
        if (id == 0 || (!out.empty() && id <= out.back())) return false;
        out.push_back(id);
    }
    return r.ok;
}
bool read_cells(Reader &r, u64 m, u64 set_size, std::vector<Cell> &out) {
    if (m > MAX_CELLS || m > r.left() / CELL) return false;
    out.reserve(m);
    for (u64 i = 0; i < m; ++i) {
        Cell cell;
        cell.count = static_cast<std::int32_t>(static_cast<u32>(r.le(4)));
        cell.s1 = r.le(8);
        cell.s3 = r.le(8);
        cell.s5 = r.le(8);
        if (!r.ok || cell.count < 0 || static_cast<u64>(cell.count) > set_size) return false;
        if (i == 0 && static_cast<u64>(cell.count) != set_size) return false;
        out.push_back(cell);
    }
    return true;
}
bool disjoint(const std::vector<u64> &a, const std::vector<u64> &b) {
    std::vector<u64> both;
    std::set_intersection(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(both));
    return both.empty();
}
bool valid_exclusions(const Diff &d, u64 listed_ids) {
    if (d.encoding > RANK || d.exclusion_count > d.set_size || d.exclusion_count > MAX_IDS) return false;
    if (d.encoding == RAW) {
        if (d.payload.size() != d.exclusion_count * 8) return false;
        Reader r{d.payload};
        u64 previous = 0;
        for (u64 i = 0; i < d.exclusion_count; ++i) {
            const u64 id = r.le(8);
            if (id == 0 || id <= previous) return false;
            previous = id;
        }
        return listed_ids + d.exclusion_count <= MAX_IDS;
    }
    if (d.encoding == BITMAP) {
        const u64 want = d.set_size / 8 + (d.set_size % 8 != 0 ? 1 : 0);
        if (d.payload.size() != want) return false;
        u64 population = 0;
        for (const u8 byte : d.payload) population += static_cast<u64>(std::popcount(byte));
        if (const u64 used = d.set_size % 8; used != 0 && !d.payload.empty() && (d.payload.back() >> used) != 0) return false;
        return population == d.exclusion_count && listed_ids + population <= MAX_IDS;
    }
    if (d.exclusion_count > d.payload.size()) return false;
    Reader r{d.payload};
    u64 previous = 0;
    for (u64 i = 0; i < d.exclusion_count; ++i) {
        const u64 gap = r.compact();
        if (!r.ok) return false;
        u64 rank = gap;
        if (i != 0) {
            // rank_i = rank_{i-1} + gap + 1, with every addition checked.
            if (gap == UINT64_MAX || previous > UINT64_MAX - (gap + 1)) return false;
            rank = previous + gap + 1;
        }
        if (rank >= d.set_size) return false;
        previous = rank;
    }
    return r.left() == 0 && listed_ids + d.exclusion_count <= MAX_IDS;
}
/** §6.1 [v5.47]: every ID has `part` as its top `split` bits. */
bool in_part(const std::vector<u64> &ids, u8 split, u64 part) {
    return std::all_of(ids.begin(), ids.end(), [&](u64 id) { return split == 0 || (id >> (64 - split)) == part; });
}
/** §6.1 [v5.46]. `limit` is the largest size the set may state, and `inner` marks the candidates. */
bool read_section(Reader &r, u64 limit, bool inner, Section &out) {
    out.size = r.le(8);
    out.form = r.byte();
    if (!r.ok || out.size > limit) return false;
    if (out.form == SAME) return inner && out.size == limit;
    u64 ignored = 0;
    if (out.form == LIST) return read_ids(r, ignored, out.added) && out.added.size() == out.size;
    if (out.form == SKETCH) {
        const u64 count = r.compact();
        return r.ok && count >= 1 && read_cells(r, count, out.size, out.cells);
    }
    if (out.form != DIFFERENCE) return false;
    out.check = r.le(8);
    ignored = 0;
    if (!read_ids(r, ignored, out.added)) return false;
    ignored = 0;
    return read_ids(r, ignored, out.removed) && out.added.size() <= out.size && disjoint(out.added, out.removed);
}
} // namespace
Bytes encode(const Message &message) {
    Bytes out;
    std::visit(
        [&](const auto &m) {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, Poll>) {
                put_header(out, POLL, m.header, m.header.version);
                out.insert(out.end(), m.nonce.begin(), m.nonce.end());
                out.insert(out.end(), m.root.begin(), m.root.end());
                put_u64(out, m.set_size);
                out.push_back(m.mode);
                put_u64(out, m.n);
                put_cells(out, m.cells);
                if (m.header.version == 4) {
                    put_u64(out, m.candidate_count);
                    put_cells(out, m.candidate_cells);
                }
            } else if constexpr (std::is_same_v<T, Match>) {
                put_header(out, MATCH, m.header, m.header.version);
                out.insert(out.end(), m.proof.begin(), m.proof.end());
            } else if constexpr (std::is_same_v<T, Reply>) {
                put_header(out, REPLY, m.header, m.header.version);
                out.insert(out.end(), m.root_vote.begin(), m.root_vote.end());
                put_u64(out, m.set_size);
                put_ids(out, m.exclusions);
                put_compact(out, m.cells.size());
                for (const auto &cell : m.cells) put_cell(out, cell);
            } else if constexpr (std::is_same_v<T, Diff>) {
                put_header(out, DIFF, m.header, m.header.version);
                out.insert(out.end(), m.root_vote.begin(), m.root_vote.end());
                put_u64(out, m.set_size);
                put_u64(out, m.basis_check);
                put_ids(out, m.missing);
                put_ids(out, m.wanted);
                out.push_back(m.encoding);
                put_compact(out, m.exclusion_count);
                put_compact(out, m.payload.size());
                out.insert(out.end(), m.payload.begin(), m.payload.end());
            } else if constexpr (std::is_same_v<T, SetReply>) {
                put_header(out, REPLY, m.header, m.header.version);
                out.insert(out.end(), m.root_vote.begin(), m.root_vote.end());
                out.push_back(m.split);
                put_u64(out, m.part);
                for (const Section *part : {&m.set, &m.candidates}) {
                    put_u64(out, part->size);
                    out.push_back(part->form);
                    if (part->form == DIFFERENCE) put_u64(out, part->check);
                    if (part->form == DIFFERENCE || part->form == LIST) put_ids(out, part->added);
                    if (part->form == DIFFERENCE) put_ids(out, part->removed);
                    if (part->form == SKETCH) put_cells(out, part->cells);
                }
            } else if constexpr (std::is_same_v<T, Abstain>) {
                put_header(out, ABSTAIN, m.header, m.header.version);
                out.push_back(m.reason);
            } else if constexpr (std::is_same_v<T, RepairReq>) {
                put_header(out, REPAIR_REQ, m.header, m.header.version);
                out.insert(out.end(), m.nonce.begin(), m.nonce.end());
                out.insert(out.end(), m.root.begin(), m.root.end());
                out.push_back(m.scope);
                put_compact(out, m.ranges.size());
                for (const auto &range : m.ranges) {
                    put_u64(out, range.lo);
                    put_u64(out, range.hi);
                }
            } else {
                put_header(out, REPAIR_REPLY, m.header, m.header.version);
                out.insert(out.end(), m.root_vote.begin(), m.root_vote.end());
                put_compact(out, m.ranges.size());
                for (const auto &range : m.ranges) {
                    put_u64(out, range.count);
                    out.insert(out.end(), range.xor_value.begin(), range.xor_value.end());
                    put_compact(out, range.hashes.size());
                    for (const auto &hash : range.hashes) out.insert(out.end(), hash.begin(), hash.end());
                }
            }
        },
        message);
    return out;
}
std::vector<u64> probe_list(u64 set_size) {
    std::vector<u64> out{0};
    for (unsigned j = 1; j <= 64; ++j) {
        const u64 index = j == 64 ? UINT64_MAX : (u64{1} << j) - 1;
        if (index > set_size) break;
        out.push_back(index);
    }
    return out;
}
std::optional<u64> poll_id_of(ByteView bytes) {
    if (bytes.size() < HEADER) return std::nullopt;
    u64 out = 0;
    for (int b = 0; b < 8; ++b) out |= u64{bytes[74 + b]} << (8 * b);
    return out;
}
Parsed parse(ByteView bytes) {
    if (bytes.empty()) return {Verdict::malformed, std::nullopt};
    if (bytes[0] != 3 && bytes[0] != 4) return {Verdict::wrong_version, std::nullopt};
    const Parsed bad{Verdict::malformed, std::nullopt};
    if (bytes.size() > MAX_MESSAGE || bytes.size() < HEADER) return bad;
    Reader r{bytes};
    Header h;
    h.version = r.byte();
    const u8 kind = r.byte();
    h.tip = r.array<32>();
    h.epoch = r.le(8);
    h.prefix = r.array<32>();
    h.poll_id = r.le(8);
    if (kind > REPAIR_REPLY || h.epoch == 0 || h.poll_id == 0) return bad;
    Message message;
    if (kind == POLL) {
        Poll m;
        m.header = h;
        m.nonce = r.array<16>();
        m.root = r.array<32>();
        m.set_size = r.le(8);
        m.mode = r.byte();
        m.n = r.le(8);
        const u64 count = r.compact();
        if (!r.ok || m.mode > 1) return bad;
        if (m.mode == 0) {
            if (m.n < 1 || count != m.n) return bad;
        } else {
            if (m.n != 0 || count < 1 || count > probe_list(m.set_size).size()) return bad;
        }
        if (!read_cells(r, count, m.set_size, m.cells)) return bad;
        if (h.version == 4) {
            m.candidate_count = r.le(8);
            const u64 cells = r.compact();
            // None when the candidates are the whole set, and some otherwise.
            if (!r.ok || m.candidate_count > m.set_size || (m.candidate_count == m.set_size ? cells != 0 : cells == 0)) return bad;
            if (!read_cells(r, cells, m.candidate_count, m.candidate_cells)) return bad;
        }
        message = std::move(m);
    } else if (kind == MATCH) {
        Match m;
        m.header = h;
        m.proof = r.array<16>();
        message = m;
    } else if (h.version == 4 && kind == REPLY) {
        SetReply m;
        m.header = h;
        m.root_vote = r.array<32>();
        m.split = r.byte();
        m.part = r.le(8);
        if (!r.ok || m.split >= 64 || (m.split == 0 ? m.part != 0 : m.part >= (u64{1} << m.split))) return bad;
        if (!read_section(r, UINT64_MAX, false, m.set) || !read_section(r, m.set.size, true, m.candidates)) return bad;
        for (const Section *s : {&m.set, &m.candidates}) {
            if (!in_part(s->added, m.split, m.part) || !in_part(s->removed, m.split, m.part)) return bad;
        }
        message = std::move(m);
    } else if (h.version == 4 && kind == DIFF) {
        return bad;
    } else if (kind == REPLY) {
        Reply m;
        m.header = h;
        m.root_vote = r.array<32>();
        m.set_size = r.le(8);
        u64 total = 0;
        if (!r.ok || !read_ids(r, total, m.exclusions) || m.exclusions.size() > m.set_size) return bad;
        const u64 count = r.compact();
        if (!r.ok || count < 1 || !read_cells(r, count, m.set_size, m.cells)) return bad;
        message = std::move(m);
    } else if (kind == DIFF) {
        Diff m;
        m.header = h;
        m.root_vote = r.array<32>();
        m.set_size = r.le(8);
        m.basis_check = r.le(8);
        u64 total = 0;
        if (!r.ok || !read_ids(r, total, m.missing) || !read_ids(r, total, m.wanted) || !disjoint(m.missing, m.wanted)) return bad;
        m.encoding = r.byte();
        m.exclusion_count = r.compact();
        const u64 payload = r.compact();
        if (!r.ok || payload > r.left()) return bad;
        const auto *start = bytes.data() + r.at;
        m.payload.assign(start, start + payload);
        r.at += static_cast<std::size_t>(payload);
        if (!valid_exclusions(m, total)) return bad;
        message = std::move(m);
    } else if (kind == ABSTAIN) {
        Abstain m;
        m.header = h;
        m.reason = r.byte();
        if (m.reason > TIP_MISMATCH) return bad;
        message = m;
    } else if (kind == REPAIR_REQ) {
        RepairReq m;
        m.header = h;
        m.nonce = r.array<16>();
        m.root = r.array<32>();
        m.scope = r.byte();
        const u64 count = r.compact();
        if (!r.ok || m.scope != 0 || count < 1 || count > MAX_REPAIR_RANGES) return bad;
        for (u64 i = 0; i < count; ++i) {
            RepairRange range;
            range.lo = r.le(8);
            range.hi = r.le(8);
            if (!r.ok || range.lo > range.hi) return bad;
            if (!m.ranges.empty() && range.lo <= m.ranges.back().hi) return bad;
            m.ranges.push_back(range);
        }
        message = std::move(m);
    } else {
        RepairReply m;
        m.header = h;
        m.root_vote = r.array<32>();
        const u64 count = r.compact();
        // Each range takes at least 25 bytes, so this bounds the allocation before any is made. A
        // count differing from the request's is contextual, and so isn't judged here (§6.12).
        if (!r.ok || count > r.left() / 25) return bad;
        for (u64 i = 0; i < count; ++i) {
            RepairRangeReply range;
            range.count = r.le(8);
            range.xor_value = r.array<16>();
            const u64 hashes = r.compact();
            if (!r.ok || hashes > MAX_REPAIR_HASHES) return bad;
            for (u64 j = 0; j < hashes; ++j) range.hashes.push_back(r.array<32>());
            m.ranges.push_back(std::move(range));
        }
        message = std::move(m);
    }
    if (!r.ok || r.left() != 0) return bad;
    return {Verdict::ok, std::move(message)};
}
} // namespace snowstorm_v2_oracle::wire
