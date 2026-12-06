// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "capture_model.h"
#include "../../oracle/field.h"
#include "../../oracle/schedule.h"
#include <algorithm>
#include <bit>

namespace snowstorm_v2_oracle::capture {
using snowstorm_oracle::SignedItem;
std::vector<u64> basis(const IdSet &a_cap, std::span<const u64> wanted, std::span<const u64> missing) {
    IdSet out = a_cap;
    for (const u64 id : wanted) out.erase(id);
    out.insert(missing.begin(), missing.end());
    return {out.begin(), out.end()};
}
Bytes encode_exclusions(u8 encoding, std::span<const u64> b, std::span<const u64> ex) {
    Bytes out;
    if (encoding == wire::RAW) {
        for (const u64 id : ex) wire::put_u64(out, id);
    } else if (encoding == wire::BITMAP) {
        out.assign(b.size() / 8 + (b.size() % 8 != 0 ? 1 : 0), 0);
        for (const u64 id : ex) {
            const auto position = static_cast<std::size_t>(std::lower_bound(b.begin(), b.end(), id) - b.begin());
            out[position / 8] |= static_cast<u8>(1u << (position % 8));
        }
    } else {
        u64 previous = 0;
        bool first = true;
        for (const u64 id : ex) {
            const auto rank = static_cast<u64>(std::lower_bound(b.begin(), b.end(), id) - b.begin());
            wire::put_compact(out, first ? rank : rank - previous - 1);
            previous = rank;
            first = false;
        }
    }
    return out;
}
u8 choose_encoding(std::span<const u64> b, std::span<const u64> ex) {
    u8 best = wire::RAW;
    std::size_t best_size = encode_exclusions(wire::RAW, b, ex).size();
    for (u8 encoding : {u8{wire::BITMAP}, u8{wire::RANK}}) {
        const auto size = encode_exclusions(encoding, b, ex).size();
        if (size < best_size) {
            best = encoding;
            best_size = size;
        }
    }
    return best;
}
std::optional<std::vector<u64>> decode_exclusions(u8 encoding, u64 count, ByteView payload, std::span<const u64> b) {
    std::vector<u64> out;
    if (encoding == wire::RAW) {
        if (payload.size() != u128{count} * 8) return std::nullopt;
        for (u64 i = 0; i < count; ++i) {
            u64 id = 0;
            for (int k = 0; k < 8; ++k) id |= u64{payload[8 * i + k]} << (8 * k);
            if (!std::binary_search(b.begin(), b.end(), id)) return std::nullopt;
            if (!out.empty() && id <= out.back()) return std::nullopt;
            out.push_back(id);
        }
        return out;
    }
    if (encoding == wire::BITMAP) {
        if (payload.size() != b.size() / 8 + (b.size() % 8 != 0 ? 1 : 0)) return std::nullopt;
        for (std::size_t position = 0; position < payload.size() * 8; ++position) {
            if (payload[position / 8] >> (position % 8) & 1) {
                if (position >= b.size()) return std::nullopt;
                out.push_back(b[position]);
            }
        }
        if (out.size() != count) return std::nullopt;
        return out;
    }
    if (encoding != wire::RANK || count > payload.size()) return std::nullopt;
    std::size_t at = 0;
    const auto compact = [&](u64 &value) {
        if (at >= payload.size()) return false;
        const u8 first = payload[at++];
        const std::size_t width = first < 253 ? 0 : first == 0xfd ? 2 : first == 0xfe ? 4 : 8;
        if (first < 253) {
            value = first;
            return true;
        }
        if (payload.size() - at < width) return false;
        value = 0;
        for (std::size_t k = 0; k < width; ++k) value |= u64{payload[at + k]} << (8 * k);
        at += width;
        return (width == 2 && value >= 253) || (width == 4 && value > 0xffff) || (width == 8 && value > 0xffffffff);
    };
    u64 previous = 0;
    for (u64 i = 0; i < count; ++i) {
        u64 gap = 0;
        if (!compact(gap)) return std::nullopt;
        u64 rank = gap;
        if (i != 0) {
            if (gap == UINT64_MAX || previous > UINT64_MAX - gap - 1) return std::nullopt;
            rank = previous + gap + 1;
        }
        if (rank >= b.size()) return std::nullopt;
        out.push_back(b[static_cast<std::size_t>(rank)]);
        previous = rank;
    }
    if (at != payload.size()) return std::nullopt;
    return out;
}
bool diff_lists_consistent(const IdSet &a_cap, std::span<const u64> wanted, std::span<const u64> missing, u64 set_size) {
    for (const u64 id : wanted) {
        if (!a_cap.contains(id)) return false;
    }
    for (const u64 id : missing) {
        if (a_cap.contains(id)) return false;
    }
    const u128 expected = u128{a_cap.size()} + missing.size();
    return wanted.size() <= expected && expected - wanted.size() == set_size;
}
ResidualModel::ResidualModel(std::vector<wire::Cell> raw, IdSet ref) : raw_(std::move(raw)), ref_(std::move(ref)) {
    residual_ = raw_;
    const auto encoded = snowstorm_oracle::encode(ref_, 0, raw_.size());
    for (std::size_t i = 0; i < raw_.size(); ++i) residual_[i] = snowstorm_oracle::subtract(raw_[i], encoded[i]);
}
void ResidualModel::reference_add(u64 id) {
    if (!ref_.insert(id).second) return;
    for (const auto index : snowstorm_oracle::schedule(id, raw_.empty() ? 0 : raw_.size() - 1)) {
        if (index < residual_.size()) snowstorm_oracle::add(residual_[index], id, -1);
    }
}
void ResidualModel::reference_remove(u64 id) {
    if (ref_.erase(id) == 0) return;
    for (const auto index : snowstorm_oracle::schedule(id, raw_.empty() ? 0 : raw_.size() - 1)) {
        if (index < residual_.size()) snowstorm_oracle::add(residual_[index], id, +1);
    }
}
bool ResidualModel::invariant_holds() const {
    const auto encoded = snowstorm_oracle::encode(ref_, 0, raw_.size());
    for (std::size_t i = 0; i < raw_.size(); ++i) {
        if (!(snowstorm_oracle::subtract(raw_[i], encoded[i]) == residual_[i])) return false;
    }
    return true;
}
PeelOutcome peel(std::span<const wire::Cell> cells, std::span<const u64> indices, const IdSet &ref_in) {
    using snowstorm_oracle::mul;
    using snowstorm_oracle::power;
    PeelOutcome result;
    IdSet ref = ref_in;
    std::vector<wire::Cell> residual(cells.begin(), cells.end());
    const auto is_zero = [](const wire::Cell &c) { return c.count == 0 && c.s1 == 0 && c.s3 == 0 && c.s5 == 0; };
    const auto remove_item = [&](u64 x, int sigma) {
        for (std::size_t i = 0; i < residual.size(); ++i) {
            if (snowstorm_oracle::includes(x, indices[i])) snowstorm_oracle::add(residual[i], x, -sigma);
        }
        if (sigma > 0) ref.insert(x);
        else ref.erase(x);
        (sigma > 0 ? result.partial.positive : result.partial.negative).insert(x);
    };
    std::set<std::pair<u64, int>> claims;
    for (bool progress = true; progress;) {
        progress = false;
        // Singletons first, then pairs, over a fresh scan each pass.
        for (std::size_t i = 0; i < residual.size() && !progress; ++i) {
            const auto &c = residual[i];
            if ((c.count == 1 || c.count == -1) && c.s1 != 0 && c.s3 == power(c.s1, 3) && c.s5 == power(c.s1, 5) &&
                snowstorm_oracle::includes(c.s1, indices[i]) && (c.count == 1) == !ref.contains(c.s1)) {
                if (!claims.insert({c.s1, c.count}).second) {
                    result.contradiction = true;
                    return result;
                }
                remove_item(c.s1, c.count);
                progress = true;
            }
        }
        for (std::size_t i = 0; i < residual.size() && !progress; ++i) {
            const auto &c = residual[i];
            if ((c.count == 2 || c.count == -2 || c.count == 0) && c.s1 != 0) {
                const auto inverse = snowstorm_oracle::inverse(power(c.s1, 3));
                if (!inverse) continue;
                const u64 d = 1 ^ mul(c.s3, *inverse);
                if (snowstorm_oracle::trace(d) != 0) continue;
                // A root u of u^2+u=d. Theta construction for the even-degree field.
                // u = sum_{i<63} (sum_{j<=i} d^(2^j)) * theta^(2^(i+1)), theta=x^61.
                u64 u = 0, partial = 0, dd = d, tt = u64{1} << 61;
                for (int k = 0; k < 63; ++k) {
                    partial ^= dd;
                    tt = mul(tt, tt);
                    u ^= mul(partial, tt);
                    dd = mul(dd, dd);
                }
                if (!snowstorm_oracle::verifies_root(d, u)) continue;
                const u64 x1 = mul(c.s1, u), x2 = x1 ^ c.s1;
                if (x1 == 0 || x2 == 0 || x1 == x2) continue;
                if ((power(x1, 5) ^ power(x2, 5)) != c.s5) continue;
                if (!snowstorm_oracle::includes(x1, indices[i]) || !snowstorm_oracle::includes(x2, indices[i])) continue;
                const int s1 = ref.contains(x1) ? -1 : 1, s2 = ref.contains(x2) ? -1 : 1;
                if (s1 + s2 != c.count) continue;
                if (!claims.insert({x1, s1}).second || !claims.insert({x2, s2}).second) {
                    result.contradiction = true;
                    return result;
                }
                remove_item(x1, s1);
                remove_item(x2, s2);
                progress = true;
            }
        }
    }
    if (std::all_of(residual.begin(), residual.end(), is_zero)) result.complete = result.partial;
    return result;
}
std::vector<u64> trial_proof_ids(const IdSet &prefix_ids, const IdSet &yield_working_ids) {
    IdSet all = prefix_ids;
    all.insert(yield_working_ids.begin(), yield_working_ids.end());
    return {all.begin(), all.end()};
}
} // namespace snowstorm_v2_oracle::capture
