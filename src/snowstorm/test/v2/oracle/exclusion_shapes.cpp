// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "exclusion_shapes.h"
#include <algorithm>
#include <limits>

namespace snowstorm_v2_oracle::exclusion_shapes {
namespace {
std::vector<std::size_t> basis_sizes() {
    // 60 sizes from the simulator's schedule.
    std::vector<std::size_t> sizes{0, 1};
    for (std::size_t trial = 2; trial < 10; ++trial) sizes.push_back(trial * 7);
    for (std::size_t trial = 10; trial < 60; ++trial) sizes.push_back(50 + trial * 15);
    // §6.2's own boundaries: bitmap byte edges, the CompactSize widths of a rank, and the limit
    // of the simulator's 16-bit ranks, which the contract's ranks do not share.
    for (const std::size_t edge : {2, 3, 7, 8, 9, 15, 16, 17, 251, 252, 253, 254, 255, 256, 257, 65535, 65536}) sizes.push_back(edge);
    std::sort(sizes.begin(), sizes.end());
    sizes.erase(std::unique(sizes.begin(), sizes.end()), sizes.end());
    return sizes;
}
enum class Spacing { wide, consecutive, top };
std::vector<u64> make_basis(std::size_t size, Spacing spacing, u64 seed) {
    SplitMix64 rng{seed};
    std::vector<u64> out(size);
    if (spacing == Spacing::top) {
        for (std::size_t i = 0; i < size; ++i) out[i] = std::numeric_limits<u64>::max() - (size - 1 - i);
    } else if (spacing == Spacing::consecutive) {
        for (std::size_t i = 0; i < size; ++i) out[i] = 1 + i;
    } else {
        u64 current = 1000 + rng.bounded(65536);
        for (std::size_t i = 0; i < size; ++i) {
            current += 1 + rng.bounded(500000000);
            out[i] = current;
        }
    }
    return out;
}
std::vector<u64> pick_density(const std::vector<u64> &basis, unsigned permille, u64 seed) {
    SplitMix64 rng{seed};
    std::vector<u64> out;
    for (const u64 id : basis) {
        if (permille >= 1000 || (permille != 0 && rng.bounded(1000) < permille)) out.push_back(id);
    }
    return out;
}
/** A value's next wider CompactSize form, which §6.1 forbids. */
void put_wide(Bytes &out, u64 value) {
    const auto le = [&](unsigned width) {
        for (unsigned i = 0; i < width; ++i) out.push_back(static_cast<u8>(value >> (8 * i)));
    };
    if (value < 253) {
        out.push_back(0xfd);
        le(2);
    } else if (value <= 0xffff) {
        out.push_back(0xfe);
        le(4);
    } else {
        // Every value up to 2^32-1 fits this form, and no ID count in a frame exceeds that.
        out.push_back(0xff);
        le(8);
    }
}
Bytes rank_payload(const std::vector<u64> &ranks) {
    Bytes out;
    for (std::size_t i = 0; i < ranks.size(); ++i) wire::put_compact(out, i == 0 ? ranks[0] : ranks[i] - ranks[i - 1] - 1);
    return out;
}
enum class Wide { none, missing_count, wanted_count, exclusion_count, exclusion_bytes };
Bytes diff_frame(const wire::Diff &d, Wide wide) {
    Bytes out;
    wire::put_header(out, wire::DIFF, d.header);
    out.insert(out.end(), d.root_vote.begin(), d.root_vote.end());
    wire::put_u64(out, d.set_size);
    wire::put_u64(out, d.basis_check);
    const auto count = [&](Wide field, u64 value) {
        if (wide == field) put_wide(out, value);
        else wire::put_compact(out, value);
    };
    count(Wide::missing_count, d.missing.size());
    for (const u64 id : d.missing) wire::put_u64(out, id);
    count(Wide::wanted_count, d.wanted.size());
    for (const u64 id : d.wanted) wire::put_u64(out, id);
    out.push_back(d.encoding);
    count(Wide::exclusion_count, d.exclusion_count);
    count(Wide::exclusion_bytes, d.payload.size());
    out.insert(out.end(), d.payload.begin(), d.payload.end());
    return out;
}
} // namespace
Shape density_shape(std::size_t size, unsigned permille, u64 seed) {
    Shape shape;
    shape.name = "density/" + std::to_string(size) + "/" + std::to_string(permille);
    shape.basis = make_basis(size, Spacing::wide, seed);
    shape.exclusions = pick_density(shape.basis, permille, seed ^ 0x51);
    return shape;
}
void for_each_shape(const std::function<void(const Shape &)> &visit) {
    u64 seed = 0x5eed0000;
    for (const std::size_t size : basis_sizes()) {
        for (const Spacing spacing : {Spacing::wide, Spacing::consecutive, Spacing::top}) {
            const auto basis = make_basis(size, spacing, ++seed);
            const std::string prefix = std::to_string(size) + "/" + std::to_string(static_cast<int>(spacing)) + "/";
            for (const unsigned permille : {0u, 10u, 50u, 250u, 500u, 900u, 1000u}) {
                visit({prefix + "permille" + std::to_string(permille), basis, pick_density(basis, permille, ++seed)});
            }
            if (size == 0) continue;
            visit({prefix + "first", basis, {basis.front()}});
            visit({prefix + "last", basis, {basis.back()}});
            if (size >= 2) visit({prefix + "first_last", basis, {basis.front(), basis.back()}});
            if (size >= 4) visit({prefix + "adjacent_middle", basis, {basis[size / 2 - 1], basis[size / 2]}});
            // Rank gaps either side of the one-byte CompactSize limit.
            for (const std::size_t gap : {251u, 252u, 253u, 254u}) {
                if (size <= gap + 1) continue;
                std::vector<u64> spaced;
                for (std::size_t at = 0; at < size; at += gap + 1) spaced.push_back(basis[at]);
                visit({prefix + "gap" + std::to_string(gap), basis, std::move(spaced)});
            }
        }
    }
}
std::size_t compact_bytes(u64 value) {
    if (value < 253) return 1;
    if (value <= 0xffff) return 3;
    if (value <= 0xffffffff) return 5;
    return 9;
}
std::vector<u64> ranks_of(const Shape &shape) {
    std::vector<u64> out;
    std::size_t at = 0;
    for (const u64 id : shape.exclusions) {
        while (shape.basis.at(at) != id) ++at;
        out.push_back(at);
    }
    return out;
}
std::array<u64, 3> payload_sizes(const Shape &shape) {
    const auto ranks = ranks_of(shape);
    u64 rank = 0;
    for (std::size_t i = 0; i < ranks.size(); ++i) rank += compact_bytes(i == 0 ? ranks[0] : ranks[i] - ranks[i - 1] - 1);
    return {u64{shape.exclusions.size()} * 8, (u64{shape.basis.size()} + 7) / 8, rank};
}
u8 expected_encoding(const Shape &shape) {
    const auto sizes = payload_sizes(shape);
    u8 best = 0;
    for (u8 encoding = 1; encoding < 3; ++encoding) {
        if (sizes[encoding] < sizes[best]) best = encoding;
    }
    return best;
}
wire::Diff valid_diff(const Shape &shape, u8 encoding, const wire::Header &header, const Nonce16 &nonce) {
    wire::Diff d;
    d.header = header;
    d.root_vote.fill(0x5a);
    d.set_size = shape.basis.size();
    d.basis_check = basis_check(nonce, shape.basis);
    d.encoding = encoding;
    d.exclusion_count = shape.exclusions.size();
    d.payload = capture::encode_exclusions(encoding, shape.basis, shape.exclusions);
    return d;
}
std::vector<Hostile> hostile_frames(const Shape &shape, const wire::Diff &base) {
    std::vector<Hostile> out;
    const auto add = [&](std::string name, wire::Diff d) { out.push_back({std::move(name), wire::encode(d)}); };
    const u64 n = shape.exclusions.size();
    const u64 size = shape.basis.size();
    // §6.1: counts are canonical CompactSize, in every field of every encoding.
    for (const u8 encoding : {u8{wire::RAW}, u8{wire::BITMAP}, u8{wire::RANK}}) {
        auto d = base;
        d.encoding = encoding;
        d.payload = capture::encode_exclusions(encoding, shape.basis, shape.exclusions);
        const std::string tag = "encoding" + std::to_string(encoding) + "/";
        out.push_back({tag + "wide_missing_count", diff_frame(d, Wide::missing_count)});
        out.push_back({tag + "wide_wanted_count", diff_frame(d, Wide::wanted_count)});
        out.push_back({tag + "wide_exclusion_count", diff_frame(d, Wide::exclusion_count)});
        out.push_back({tag + "wide_exclusion_bytes", diff_frame(d, Wide::exclusion_bytes)});
    }
    // §6.1: the enum byte is in its domain, so no fourth encoding exists on this wire.
    for (const u8 encoding : {u8{3}, u8{9}, u8{255}}) {
        auto d = base;
        d.encoding = encoding;
        add("encoding_outside_domain/" + std::to_string(encoding), d);
    }
    if (n + 1 > 0) {
        auto d = base;
        d.exclusion_count = size + 1;
        add("count_above_set_size", d);
    }
    // raw
    {
        auto d = base;
        d.encoding = wire::RAW;
        d.payload = capture::encode_exclusions(wire::RAW, shape.basis, shape.exclusions);
        auto longer = d;
        longer.payload.push_back(0);
        add("raw/one_byte_more", longer);
        if (n >= 1) {
            auto shorter = d;
            shorter.payload.pop_back();
            add("raw/one_byte_less", shorter);
            auto zero = d;
            std::fill_n(zero.payload.begin(), 8, u8{0});
            add("raw/zero_id", zero);
        }
        if (n + 1 <= size) {
            auto more = d;
            more.exclusion_count = n + 1;
            add("raw/count_one_more", more);
        }
        if (n >= 2) {
            auto swapped = d;
            std::swap_ranges(swapped.payload.begin(), swapped.payload.begin() + 8, swapped.payload.begin() + 8);
            add("raw/descending", swapped);
            auto duplicate = d;
            std::copy_n(duplicate.payload.begin(), 8, duplicate.payload.begin() + 8);
            add("raw/duplicate", duplicate);
        }
    }
    // bitmap
    {
        auto d = base;
        d.encoding = wire::BITMAP;
        d.payload = capture::encode_exclusions(wire::BITMAP, shape.basis, shape.exclusions);
        auto longer = d;
        longer.payload.push_back(0);
        add("bitmap/one_byte_more", longer);
        if (!d.payload.empty()) {
            auto shorter = d;
            shorter.payload.pop_back();
            add("bitmap/one_byte_less", shorter);
        }
        if (size % 8 != 0) {
            auto padding = d;
            padding.payload.back() |= static_cast<u8>(0x80);
            padding.exclusion_count = n + 1 <= size ? n + 1 : n;
            add("bitmap/padding_bit_counted", padding);
            auto uncounted = d;
            uncounted.payload.back() |= static_cast<u8>(0x80);
            add("bitmap/padding_bit_uncounted", uncounted);
        }
        if (n + 1 <= size) {
            auto more = d;
            more.exclusion_count = n + 1;
            add("bitmap/population_one_less_than_count", more);
        }
        if (n >= 1) {
            auto fewer = d;
            fewer.exclusion_count = n - 1;
            add("bitmap/population_one_more_than_count", fewer);
        }
    }
    // rank
    {
        auto d = base;
        d.encoding = wire::RANK;
        d.payload = capture::encode_exclusions(wire::RANK, shape.basis, shape.exclusions);
        const auto ranks = ranks_of(shape);
        auto trailing = d;
        trailing.payload.push_back(0);
        add("rank/trailing_byte", trailing);
        if (n >= 1) {
            auto truncated = d;
            truncated.payload.pop_back();
            add("rank/truncated", truncated);
            auto fewer = d;
            fewer.exclusion_count = n - 1;
            add("rank/count_one_less", fewer);
            // The first and last values, each in a wider form than §6.1 allows.
            const auto widen = [&](std::size_t which) {
                Bytes payload;
                for (std::size_t i = 0; i < ranks.size(); ++i) {
                    const u64 gap = i == 0 ? ranks[0] : ranks[i] - ranks[i - 1] - 1;
                    if (i == which) put_wide(payload, gap);
                    else wire::put_compact(payload, gap);
                }
                return payload;
            };
            auto first = d;
            first.payload = widen(0);
            add("rank/first_value_noncanonical", first);
            auto last = d;
            last.payload = widen(ranks.size() - 1);
            add("rank/last_value_noncanonical", last);
            // A rank at set_size, and a gap that wraps.
            if (ranks.back() + 1 <= size) {
                auto beyond = d;
                beyond.exclusion_count = n + 1;
                beyond.payload = rank_payload(ranks);
                wire::put_compact(beyond.payload, size - ranks.back() - 1);
                add("rank/value_equal_to_set_size", beyond);
                auto wrap = d;
                wrap.exclusion_count = n + 1;
                wrap.payload = rank_payload(ranks);
                wire::put_compact(wrap.payload, std::numeric_limits<u64>::max());
                add("rank/gap_wraps", wrap);
            }
        }
        if (n + 1 <= size) {
            auto more = d;
            more.exclusion_count = n + 1;
            add("rank/count_one_more", more);
        }
        // Checked before any allocation: the count exceeds the bytes that could hold it.
        if (d.payload.size() < size) {
            auto over = d;
            over.exclusion_count = d.payload.size() + 1;
            add("rank/count_above_bytes", over);
        }
    }
    return out;
}
std::vector<Hostile> hostile_reply_frames(const Shape &shape, const wire::Header &header) {
    std::vector<Hostile> out;
    const auto frame = [&](bool wide_exclusions, bool wide_cells, const std::vector<u64> &ids) {
        Bytes bytes;
        wire::put_header(bytes, wire::REPLY, header);
        bytes.insert(bytes.end(), 32, u8{0x5a});
        wire::put_u64(bytes, shape.basis.size());
        if (wide_exclusions) put_wide(bytes, ids.size());
        else wire::put_compact(bytes, ids.size());
        for (const u64 id : ids) wire::put_u64(bytes, id);
        if (wide_cells) put_wide(bytes, 0);
        else wire::put_compact(bytes, 0);
        return bytes;
    };
    out.push_back({"reply/wide_exclusion_count", frame(true, false, shape.exclusions)});
    out.push_back({"reply/wide_cell_count", frame(false, true, shape.exclusions)});
    if (shape.exclusions.size() >= 2) {
        auto descending = shape.exclusions;
        std::swap(descending[0], descending[1]);
        out.push_back({"reply/descending", frame(false, false, descending)});
        auto duplicate = shape.exclusions;
        duplicate[1] = duplicate[0];
        out.push_back({"reply/duplicate", frame(false, false, duplicate)});
    }
    if (!shape.exclusions.empty()) {
        auto zero = shape.exclusions;
        zero[0] = 0;
        out.push_back({"reply/zero_id", frame(false, false, zero)});
    }
    return out;
}
std::optional<Bytes> outside_basis_frame(const Shape &shape, const wire::Diff &base) {
    // The smallest nonzero ID outside the basis, placed in order with the shape's own exclusions.
    u64 outside = 1;
    for (const u64 id : shape.basis) {
        if (id != outside) break;
        ++outside;
    }
    if (outside == 0 || shape.exclusions.size() + 1 > shape.basis.size()) return std::nullopt;
    auto ids = shape.exclusions;
    ids.insert(std::lower_bound(ids.begin(), ids.end(), outside), outside);
    auto d = base;
    d.encoding = wire::RAW;
    d.exclusion_count = ids.size();
    d.payload.clear();
    for (const u64 id : ids) wire::put_u64(d.payload, id);
    return wire::encode(d);
}
} // namespace snowstorm_v2_oracle::exclusion_shapes
