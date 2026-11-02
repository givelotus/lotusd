// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
#include "run_table_model.h"
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <numeric>

namespace snowstorm_v2_oracle::run_table {
namespace {
using BigInt = boost::multiprecision::cpp_int;
using BigRat = boost::multiprecision::cpp_rational;

BigInt binomial(u32 n, u32 r) {
    BigInt out = 1;
    r = std::min(r, n - r);
    for (u32 i = 1; i <= r; ++i) out = out * (n - r + i) / i;
    return out;
}
BigInt ipow(BigInt base, u32 e) {
    BigInt out = 1;
    for (; e != 0; e >>= 1) {
        if (e & 1) out *= base;
        base *= base;
    }
    return out;
}
/** Pr[Binomial(K,p0)=y] = C(K,y) * s^y * f^(K-y) / d^K, with p0=s/d, f=d-s, all integer.
 * With beta=n/m: p0=(m+n)/(2m). */
struct Law {
    u32 k;
    BigInt s, f, d, scale; // scale = d^K
    std::vector<BigInt> numerator; // numerator[y] of Pr[Bin=y], over scale.
    Law(u32 k_, Ratio beta) : k(k_) {
        d = BigInt(beta.den) * 2;
        s = BigInt(beta.den) + beta.num;
        f = d - s;
        scale = ipow(d, k);
        numerator.resize(k + 1);
        for (u32 y = 0; y <= k; ++y) numerator[y] = binomial(k, y) * ipow(s, y) * ipow(f, k - y);
    }
    BigInt tail(u32 y) const {
        BigInt total = 0;
        for (u32 i = y; i <= k; ++i) total += numerator[i];
        return total;
    }
};
bool valid_beta(Ratio b) { return b.den != 0 && u128{b.num} * 3 < u128{b.den}; }
bool valid_eps(Ratio e) { return e.den != 0 && e.num != 0 && e.num < e.den; }
u32 threshold_of(const Law &law) {
    for (u32 y = 0; y <= law.k; ++y) {
        if (law.tail(y) * 2 < law.scale) return y;
    }
    return law.k + 1;
}
/** floor(2^s * log2(scale/tail)) = floor(log2((scale/tail)^(2^s))). Exact. */
u64 score_of(const Law &law, u32 y) {
    BigInt top = ipow(law.scale, u32{1} << S);
    BigInt bottom = ipow(law.tail(y), u32{1} << S);
    u64 estimate = 0;
    const auto top_bits = boost::multiprecision::msb(top), bottom_bits = boost::multiprecision::msb(bottom);
    estimate = top_bits - bottom_bits;
    // top >= bottom since tail <= scale, so the ratio lies in [2^estimate/2, 2^(estimate+1)).
    if ((bottom << estimate) > top) --estimate;
    return estimate;
}
u128 to_u128(const BigInt &v) { return static_cast<u128>(v); }
/** ceil(a*b/2^120) with a full 128x128 product. a*b must fit in 256 bits. */
inline u128 mul_ceil_q(u128 a, u128 b) {
    const u64 a0 = static_cast<u64>(a), a1 = static_cast<u64>(a >> 64);
    const u64 b0 = static_cast<u64>(b), b1 = static_cast<u64>(b >> 64);
    const u128 p00 = u128{a0} * b0, p01 = u128{a0} * b1, p10 = u128{a1} * b0, p11 = u128{a1} * b1;
    const u128 middle = (p00 >> 64) + static_cast<u64>(p01) + static_cast<u64>(p10);
    const u128 low = (middle << 64) | static_cast<u64>(p00);
    const u128 high = p11 + (p01 >> 64) + (p10 >> 64) + (middle >> 64);
    // (high:low) >> 120, rounded up.
    const u128 shifted = (high << 8) | (low >> 120);
    const bool remainder = (low & ((u128{1} << 120) - 1)) != 0;
    return shifted + (remainder ? 1 : 0);
}
} // namespace

u32 success_threshold(u32 k, Ratio beta) { return threshold_of(Law(k, beta)); }
u64 score(u32 k, Ratio beta, u32 y) { return score_of(Law(k, beta), y); }

std::optional<u64> ScopeList::threshold(u32 r) const {
    if (r < 3 || r > run_max || t[r - 3] == NONE) return std::nullopt;
    return t[r - 3];
}
bool ScopeList::qualifies(u64 r, u64 sum) const {
    if (r < 3 || r > run_max) return false;
    const u64 value = t[static_cast<std::size_t>(r) - 3];
    return value != NONE && sum >= value;
}

Build build_k(u32 k, Ratio beta, Ratio epsilon, KEntry &out, u64 work_limit) {
    if (k < 3 || k > 128 || !valid_beta(beta) || !valid_eps(epsilon)) return Build::invalid_argument;
    const Law law(k, beta);
    KEntry entry;
    entry.k = k;
    entry.a = threshold_of(law);
    if (entry.a > k) return Build::invalid_argument;
    for (u32 y = entry.a; y <= k; ++y) entry.e.push_back(static_cast<u32>(score_of(law, y)));
    const BigInt q = BigInt(1) << Q_BITS;
    // Step 1: v(y)=ceil(Q*2*Pr[Bin=y]), offset each score from e'(a).
    struct Step {
        u32 offset;
        u128 v;
    };
    std::vector<Step> steps;
    for (u32 y = entry.a; y <= k; ++y) {
        const BigInt numerator = q * 2 * law.numerator[y];
        BigInt v = numerator / law.scale;
        if (v * law.scale != numerator) v += 1;
        steps.push_back({entry.e[y - entry.a] - entry.e[0], to_u128(v)});
    }
    // Step 3: tau=floor(Q*4b), with b=epsilon for the root and epsilon/2 for an item.
    const u128 tau_root = to_u128(q * 4 * epsilon.num / epsilon.den);
    const u128 tau_item = to_u128(q * 2 * epsilon.num / epsilon.den);
    const u32 span = entry.e.back() - entry.e[0];
    std::vector<u128> mass{u128{1} << Q_BITS}, next;
    bool root_open = true, item_open = true;
    for (u32 r = 1; root_open || item_open; ++r) {
        if (r > MAX_R) return Build::infeasible;
        const std::size_t width = std::size_t{r} * span + 1;
        const u64 cost = u64{steps.size()} * mass.size();
        if (entry.work > work_limit - std::min(work_limit, cost)) return Build::infeasible;
        entry.work += cost;
        next.assign(width, 0);
        for (const auto &step : steps) {
            for (std::size_t i = 0; i < mass.size(); ++i) {
                if (mass[i] != 0) next[i + step.offset] += mul_ceil_q(mass[i], step.v);
            }
        }
        mass.swap(next);
        if (r < 3) continue;
        // Steps 3 and 4, scanning from the top so G accumulates; only attainable t count.
        const u64 base = u64{r} * entry.e[0];
        u128 g = 0;
        std::optional<u64> least_root, least_item;
        for (std::size_t i = width; i-- > 0;) {
            if (mass[i] == 0) continue;
            g += mass[i];
            if (g <= tau_root) least_root = base + i;
            if (g <= tau_item) least_item = base + i;
            if (g > tau_root && g > tau_item) break;
        }
        // Step 5: G_r(r*e'(a)) is the whole mass; it passed exactly when the scan reached i=0
        // with g still within budget, and index 0 is always attainable.
        const auto close = [&](ScopeList &list, bool &open, const std::optional<u64> &least) {
            if (!open) return;
            list.t.push_back(least.value_or(NONE));
            if (least && *least == base) {
                list.run_max = r;
                open = false;
            }
        };
        close(entry.root, root_open, least_root);
        close(entry.item, item_open, least_item);
    }
    out = std::move(entry);
    return Build::ok;
}

const KEntry *Table::find(u32 k) const {
    for (const auto &e : entries) {
        if (e.k == k) return &e;
    }
    return nullptr;
}
namespace {
void put32(Bytes &b, u32 v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<u8>(v >> (8 * i)));
}
void put64(Bytes &b, u64 v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<u8>(v >> (8 * i)));
}
void put_list(Bytes &b, const ScopeList &list) {
    put32(b, list.run_max);
    for (const u64 t : list.t) put64(b, t);
}
Ratio lowest(Ratio r) {
    const u64 g = std::gcd(r.num, r.den);
    return g == 0 ? r : Ratio{r.num / g, r.den / g};
}
} // namespace
Bytes canonical_entry(const KEntry &entry) {
    Bytes out;
    put32(out, entry.a);
    for (const u32 e : entry.e) put32(out, e);
    put_list(out, entry.root);
    put_list(out, entry.item);
    return out;
}
Bytes canonical_bytes(const Table &table) {
    static constexpr char tag[] = "snowstorm-run-table-1";
    Bytes out(tag, tag + sizeof(tag) - 1);
    put32(out, S);
    const auto beta = lowest(table.beta), eps = lowest(table.epsilon);
    put64(out, beta.num);
    put64(out, beta.den);
    put64(out, eps.num);
    put64(out, eps.den);
    put32(out, table.first_k);
    put32(out, table.last_k);
    for (const auto &entry : table.entries) {
        const auto bytes = canonical_entry(entry);
        out.insert(out.end(), bytes.begin(), bytes.end());
    }
    return out;
}
Hash32 digest(const Table &table) { return sha256(canonical_bytes(table)); }
std::string hex(ByteView bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const u8 b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

bool exact_rational_agrees(const KEntry &entry, Ratio beta, Ratio epsilon, u32 max_r, std::string &why) {
    const Law law(entry.k, beta);
    const BigRat q = BigRat(BigInt(1) << Q_BITS);
    const auto probability = [&](u32 y) { return BigRat(law.numerator[y], law.scale); };
    // Exact 2^r * Pr[S_r = t, every Y_i >= a], over the absolute integer sum, and the
    // normative rounded recursion in big integers, written apart from build_k's fixed
    // point arithmetic, so both the arithmetic and the procedure get a second reading.
    std::map<u64, BigRat> exact{{u64{0}, BigRat(1)}};
    std::map<u64, BigInt> rounded{{u64{0}, BigInt(1) << Q_BITS}};
    std::vector<BigInt> v(entry.k + 1);
    for (u32 y = entry.a; y <= entry.k; ++y) {
        const BigRat value = q * 2 * probability(y);
        BigInt floor_value = boost::multiprecision::numerator(value) / boost::multiprecision::denominator(value);
        v[y] = floor_value * boost::multiprecision::denominator(value) == boost::multiprecision::numerator(value)
                   ? floor_value : floor_value + 1;
    }
    const BigInt qi = BigInt(1) << Q_BITS;
    const BigRat tau_root = BigRat(BigInt(qi * 4 * epsilon.num / epsilon.den));
    const BigRat tau_item = BigRat(BigInt(qi * 2 * epsilon.num / epsilon.den));
    const BigInt tau_root_i = qi * 4 * epsilon.num / epsilon.den, tau_item_i = qi * 2 * epsilon.num / epsilon.den;
    for (u32 r = 1; r <= max_r; ++r) {
        std::map<u64, BigRat> exact_next;
        std::map<u64, BigInt> rounded_next;
        for (u32 y = entry.a; y <= entry.k; ++y) {
            const u64 step = entry.e[y - entry.a];
            const BigRat weight = 2 * probability(y);
            for (const auto &[t, m] : exact) exact_next[t + step] += m * weight;
            for (const auto &[t, m] : rounded) {
                const BigInt product = m * v[y];
                BigInt quotient = product >> Q_BITS;
                if ((quotient << Q_BITS) != product) quotient += 1;
                rounded_next[t + step] += quotient;
            }
        }
        exact.swap(exact_next);
        rounded.swap(rounded_next);
        if (r < 3) continue;
        const auto compare = [&](const ScopeList &list, const BigInt &tau_i, const BigRat &tau_r, const char *name) {
            if (r > list.run_max) return true;
            std::optional<u64> least_rounded, least_exact;
            BigInt g_rounded = 0;
            BigRat g_exact = 0;
            auto e_it = exact.rbegin();
            for (auto it = rounded.rbegin(); it != rounded.rend(); ++it, ++e_it) {
                if (it->first != e_it->first) {
                    why = std::string(name) + ": attainable scores differ";
                    return false;
                }
                g_rounded += it->second;
                g_exact += q * e_it->second;
                if (BigRat(g_rounded) < g_exact) {
                    why = std::string(name) + ": rounding did not stay an upper bound";
                    return false;
                }
                if (g_rounded <= tau_i) least_rounded = it->first;
                if (g_exact <= tau_r) least_exact = it->first;
            }
            const auto recorded = list.t[r - 3];
            if (least_rounded.value_or(NONE) != recorded) {
                why = std::string(name) + ": big-integer recursion disagrees with fixed-point T_r at r=" + std::to_string(r);
                return false;
            }
            // Rounding only ever raises G, so the rounded threshold can lie above the exact one
            // and never below it. A gap is tolerated only for that direction.
            if (least_rounded && (!least_exact || *least_rounded < *least_exact)) {
                why = std::string(name) + ": rounded T_r below the exact tail at r=" + std::to_string(r);
                return false;
            }
            return true;
        };
        if (!compare(entry.root, tau_root_i, tau_root, "root") || !compare(entry.item, tau_item_i, tau_item, "item")) return false;
    }
    return true;
}
} // namespace snowstorm_v2_oracle::run_table
