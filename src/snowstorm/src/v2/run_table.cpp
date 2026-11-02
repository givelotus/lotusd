// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
// Exact success thresholds and the integer run table of §8.3. No floating point appears
// here: every value comes from rational or fixed-point integer arithmetic.
#include <snowstorm/v2/evidence.h>
#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <new>
#include <numeric>
#include <string>
#include <string_view>
namespace snowstorm::v2 {
namespace {
using u128 = unsigned __int128;
/** Fixed-capacity unsigned integer on the caller's stack; `noexcept` paths may use it. */
template <std::size_t LIMBS> class Big {
    std::array<std::uint32_t, LIMBS> limb_{};
    std::size_t used_{};
    void trim() noexcept { while (used_ != 0 && limb_[used_ - 1] == 0) --used_; }
public:
    Big() noexcept = default;
    explicit Big(u128 value) noexcept {
        while (value != 0) { limb_[used_++] = static_cast<std::uint32_t>(value); value >>= 32; }
    }
    bool is_zero() const noexcept { return used_ == 0; }
    std::size_t bits() const noexcept { return used_ == 0 ? 0 : (used_ - 1) * 32 + static_cast<std::size_t>(std::bit_width(limb_[used_ - 1])); }
    Big operator*(const Big &other) const noexcept {
        Big out;
        out.used_ = std::min(used_ + other.used_, LIMBS);
        for (std::size_t i = 0; i < used_; ++i) {
            std::uint64_t carry = 0;
            for (std::size_t j = 0; j < other.used_ && i + j < LIMBS; ++j) {
                const auto value = std::uint64_t{limb_[i]} * other.limb_[j] + out.limb_[i + j] + carry;
                out.limb_[i + j] = static_cast<std::uint32_t>(value);
                carry = value >> 32;
            }
            if (i + other.used_ < LIMBS) out.limb_[i + other.used_] = static_cast<std::uint32_t>(carry);
        }
        out.trim();
        return out;
    }
    Big &operator+=(const Big &other) noexcept {
        std::uint64_t carry = 0;
        const auto length = std::max(used_, other.used_);
        for (std::size_t i = 0; i < length; ++i) {
            const auto value = std::uint64_t{limb_[i]} + other.limb_[i] + carry;
            limb_[i] = static_cast<std::uint32_t>(value);
            carry = value >> 32;
        }
        used_ = length;
        if (carry != 0 && used_ < LIMBS) limb_[used_++] = static_cast<std::uint32_t>(carry);
        return *this;
    }
    /** Requires *this >= other. */
    Big &operator-=(const Big &other) noexcept {
        std::uint64_t borrow = 0;
        for (std::size_t i = 0; i < used_; ++i) {
            const auto value = std::uint64_t{limb_[i]} - other.limb_[i] - borrow;
            limb_[i] = static_cast<std::uint32_t>(value);
            borrow = (value >> 32) & 1;
        }
        trim();
        return *this;
    }
    Big shifted_left(std::size_t bits_count) const noexcept {
        Big out;
        const auto words = bits_count / 32;
        const auto rest = bits_count % 32;
        if (used_ == 0) return out;
        out.used_ = std::min(used_ + words + 1, LIMBS);
        for (std::size_t i = used_; i-- > 0;) {
            const auto value = std::uint64_t{limb_[i]} << rest;
            if (i + words + 1 < LIMBS) out.limb_[i + words + 1] |= static_cast<std::uint32_t>(value >> 32);
            if (i + words < LIMBS) out.limb_[i + words] |= static_cast<std::uint32_t>(value);
        }
        out.trim();
        return out;
    }
    friend int compare(const Big &a, const Big &b) noexcept {
        if (a.used_ != b.used_) return a.used_ < b.used_ ? -1 : 1;
        for (std::size_t i = a.used_; i-- > 0;) {
            if (a.limb_[i] != b.limb_[i]) return a.limb_[i] < b.limb_[i] ? -1 : 1;
        }
        return 0;
    }
};
/** 2^64 denominators raised to K<=128 need 8320 bits, with a little room for the sum. */
using TailBig = Big<272>;
/** The 16th power of such a tail, shifted by the score, needs 133,120 bits and more. */
using PowerBig = Big<8400>;
template <std::size_t N> Big<N> power(const Big<N> &base, std::uint32_t exponent) noexcept {
    Big<N> result(1), square = base;
    while (exponent != 0) {
        if ((exponent & 1) != 0) result = result * square;
        exponent >>= 1;
        if (exponent != 0) square = square * square;
    }
    return result;
}
/** C(k,y) fits u128 for k<=128. */
u128 binomial(std::uint32_t k, std::uint32_t y) noexcept {
    y = std::min(y, k - y);
    u128 result = 1;
    for (std::uint32_t i = 1; i <= y; ++i) {
        const auto g = std::gcd(static_cast<std::uint64_t>(k - y + i), static_cast<std::uint64_t>(i));
        const auto factor = (k - y + i) / g, divisor = i / g;
        result = result / divisor * factor + result % divisor * factor / divisor;
    }
    return result;
}
/** Rational p0=(1+beta)/2 as p/d and 1-p0 as q/d, all from beta's exact terms. */
struct Binomial {
    std::uint32_t k;
    u128 p, q, d;
    static Binomial of(std::uint32_t k, Rational beta) noexcept {
        return {k, u128{beta.den} + beta.num, u128{beta.den} - beta.num, u128{beta.den} * 2};
    }
    /** C(k,y)p^y q^(k-y); the probability of exactly y over d^k. */
    template <std::size_t N> Big<N> mass(std::uint32_t y) const noexcept {
        return Big<N>(binomial(k, y)) * power(Big<N>(p), y) * power(Big<N>(q), k - y);
    }
    template <std::size_t N> Big<N> tail(std::uint32_t y) const noexcept {
        Big<N> total;
        for (std::uint32_t i = y; i <= k; ++i) total += mass<N>(i);
        return total;
    }
    template <std::size_t N> Big<N> total() const noexcept { return power(Big<N>(d), k); }
};
bool beta_in_domain(Rational beta) noexcept {
    return beta.den != 0 && u128{beta.num} * 3 < beta.den;
}
bool epsilon_in_domain(Rational epsilon) noexcept {
    return epsilon.den != 0 && epsilon.num != 0 && epsilon.num < epsilon.den;
}
Rational reduced(Rational value) noexcept {
    const auto divisor = std::gcd(value.num, value.den);
    return divisor == 0 ? value : Rational{value.num / divisor, value.den / divisor};
}
std::uint32_t threshold_of(std::uint32_t k, const Binomial &model) noexcept {
    const auto total = model.template total<272>();
    TailBig tail;
    // Tails grow as y falls, so the answer is the lowest y whose tail is below half.
    auto y = k + 1;
    while (y > 0) {
        tail += model.template mass<272>(y - 1);
        if (compare(tail.shifted_left(1), total) >= 0) break;
        --y;
    }
    return y;
}
/** e'_K(y) = floor(16 * -log2(tail/total)): the largest n with tail^16 * 2^n <= total^16. */
std::uint64_t score_of(const Binomial &model, std::uint32_t y) noexcept {
    PowerBig tail = power(model.template tail<8400>(y), 1 << SCORE_FRACTION_BITS);
    PowerBig total = power(model.template total<8400>(), 1 << SCORE_FRACTION_BITS);
    auto n = total.bits() >= tail.bits() ? total.bits() - tail.bits() : 0;
    while (n > 0 && compare(tail.shifted_left(n), total) > 0) --n;
    while (compare(tail.shifted_left(n + 1), total) <= 0) ++n;
    return n;
}
/** v(y) = ceil(Q * 2 * mass/total), at most 2^121, by binary long division. */
u128 mass_of(const Binomial &model, std::uint32_t y) noexcept {
    auto rest = model.template mass<272>(y).shifted_left(MASS_FRACTION_BITS + 1);
    const auto total = model.template total<272>();
    u128 quotient = 0;
    for (std::size_t bit = MASS_FRACTION_BITS + 2; bit-- > 0;) {
        const auto scaled = total.shifted_left(bit);
        if (compare(scaled, rest) <= 0) { rest -= scaled; quotient |= u128{1} << bit; }
    }
    return quotient + (rest.is_zero() ? 0 : 1);
}
/** floor(Q * 4b), for b = epsilon, or epsilon/2 on an item side. */
u128 budget_of(Rational epsilon, unsigned extra_bits) noexcept {
    auto rest = Big<16>(epsilon.num).shifted_left(MASS_FRACTION_BITS + extra_bits);
    const Big<16> den(epsilon.den);
    u128 quotient = 0;
    for (std::size_t bit = MASS_FRACTION_BITS + extra_bits + 1; bit-- > 0;) {
        const auto scaled = den.shifted_left(bit);
        if (compare(scaled, rest) <= 0) { rest -= scaled; quotient |= u128{1} << bit; }
    }
    return quotient;
}
/** ceil(a*v/2^120) for a,v <= about 2^122, through a 256-bit product. */
inline u128 scaled_up(u128 a, u128 v) noexcept {
    const auto a0 = static_cast<std::uint64_t>(a), a1 = static_cast<std::uint64_t>(a >> 64);
    const auto v0 = static_cast<std::uint64_t>(v), v1 = static_cast<std::uint64_t>(v >> 64);
    const u128 low = u128{a0} * v0;
    const u128 middle1 = u128{a0} * v1;
    const u128 middle2 = u128{a1} * v0;
    const u128 high = u128{a1} * v1;
    const u128 cross = (low >> 64) + static_cast<std::uint64_t>(middle1) + static_cast<std::uint64_t>(middle2);
    const std::uint64_t limb0 = static_cast<std::uint64_t>(low);
    const std::uint64_t limb1 = static_cast<std::uint64_t>(cross);
    const u128 upper = high + (middle1 >> 64) + (middle2 >> 64) + (cross >> 64);
    // Bits 120 and above of the product; bits below decide the rounding up.
    constexpr unsigned SHIFT = MASS_FRACTION_BITS - 64;
    const u128 result = (upper << (64 - SHIFT)) | (limb1 >> SHIFT);
    const bool inexact = limb0 != 0 || (limb1 & ((std::uint64_t{1} << SHIFT) - 1)) != 0;
    return result + (inexact ? 1 : 0);
}
struct ScopeList {
    std::uint32_t run_limit{};
    std::vector<std::uint64_t> thresholds;  // T_r for r in 3..run_limit.
};
struct RowData {
    std::uint32_t threshold{};
    std::vector<std::uint32_t> scores;  // e'_K(y) for y in threshold..K.
    std::array<ScopeList, 2> scopes;    // Root first, as in the canonical bytes.
};
constexpr std::size_t scope_index(RunScope scope) noexcept { return scope == RunScope::root ? 0 : 1; }
/** Steps 1 to 5 of §8.3 for one K, over the score offset from r*e'(a). */
ApiError build_row(std::uint32_t k, Rational beta, Rational epsilon, std::uint64_t &work, RowData &row) {
    const auto model = Binomial::of(k, beta);
    row.threshold = threshold_of(k, model);
    const auto a = row.threshold;
    std::vector<u128> mass;
    std::vector<std::uint64_t> score;
    for (std::uint32_t y = a; y <= k; ++y) {
        const auto value = score_of(model, y);
        if (value > std::numeric_limits<std::uint32_t>::max()) return ApiError::infeasible;
        score.push_back(value);
        mass.push_back(mass_of(model, y));
        row.scores.push_back(static_cast<std::uint32_t>(value));
    }
    const auto floor_score = score.front();
    std::vector<std::uint64_t> delta;
    for (const auto value : score) delta.push_back(value - floor_score);
    const auto top = delta.back();
    const std::array<u128, 2> budget{budget_of(epsilon, 2), budget_of(epsilon, 1)};
    std::array<bool, 2> finished{false, false};
    std::vector<u128> current{u128{1} << MASS_FRACTION_BITS}, next;
    for (std::uint64_t r = 1; !finished[0] || !finished[1]; ++r) {
        if (r > MAX_RUN_LENGTH) return ApiError::infeasible;
        next.assign(current.size() + static_cast<std::size_t>(top), u128{0});
        for (std::size_t term = 0; term < mass.size(); ++term) {
            const auto shift = static_cast<std::size_t>(delta[term]);
            const auto v = mass[term];
            for (std::size_t offset = 0; offset < current.size(); ++offset) {
                const auto m = current[offset];
                if (m != 0) next[offset + shift] += scaled_up(m, v);
            }
        }
        const auto transitions = u128{current.size()} * mass.size();
        if (transitions > MAX_RUN_TABLE_WORK - work) return ApiError::infeasible;
        work += static_cast<std::uint64_t>(transitions);
        current.swap(next);
        if (r < 3) continue;
        // Walk from the top score: G grows as t falls, and T_r is the last attainable t
        // whose G stays within the budget.
        std::array<std::uint64_t, 2> found{NO_RUN_THRESHOLD, NO_RUN_THRESHOLD};
        std::array<bool, 2> open{!finished[0], !finished[1]};
        u128 tail = 0;
        for (std::size_t offset = current.size(); offset-- > 0 && (open[0] || open[1]);) {
            if (current[offset] == 0) continue;
            tail += current[offset];
            for (std::size_t scope = 0; scope < 2; ++scope) {
                if (!open[scope]) continue;
                if (tail <= budget[scope]) found[scope] = r * floor_score + offset;
                else open[scope] = false;
            }
        }
        for (std::size_t scope = 0; scope < 2; ++scope) {
            if (finished[scope]) continue;
            row.scopes[scope].thresholds.push_back(found[scope]);
            // Every all-success path qualifies once T_r is the floor score itself.
            if (open[scope]) {
                finished[scope] = true;
                row.scopes[scope].run_limit = static_cast<std::uint32_t>(r);
            }
        }
    }
    return ApiError::ok;
}
/** FIPS 180-4, for the table identity; the core has no other use for a hash. */
class Sha256 {
    std::array<std::uint32_t, 8> h_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<Byte, 64> block_{};
    std::size_t fill_{};
    std::uint64_t length_{};
    void compress() noexcept {
        static constexpr std::array<std::uint32_t, 64> K{
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = std::uint32_t{block_[i * 4]} << 24 | std::uint32_t{block_[i * 4 + 1]} << 16 |
                   std::uint32_t{block_[i * 4 + 2]} << 8 | block_[i * 4 + 3];
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const auto s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const auto s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        auto s = h_;
        for (std::size_t i = 0; i < 64; ++i) {
            const auto t1 = s[7] + (std::rotr(s[4], 6) ^ std::rotr(s[4], 11) ^ std::rotr(s[4], 25)) +
                ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
            const auto t2 = (std::rotr(s[0], 2) ^ std::rotr(s[0], 13) ^ std::rotr(s[0], 22)) +
                ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s = {t1 + t2, s[0], s[1], s[2], s[3] + t1, s[4], s[5], s[6]};
        }
        for (std::size_t i = 0; i < 8; ++i) h_[i] += s[i];
    }
public:
    void update(const Byte *data, std::size_t size) noexcept {
        length_ += size;
        while (size != 0) {
            const auto chunk = std::min(size, block_.size() - fill_);
            std::memcpy(block_.data() + fill_, data, chunk);
            fill_ += chunk; data += chunk; size -= chunk;
            if (fill_ == block_.size()) { compress(); fill_ = 0; }
        }
    }
    template <typename UInt> void integer(UInt value) noexcept {
        std::array<Byte, sizeof(UInt)> bytes{};
        for (std::size_t i = 0; i < sizeof(UInt); ++i) bytes[i] = static_cast<Byte>(value >> (8 * i));
        update(bytes.data(), bytes.size());
    }
    std::array<Byte, 32> finish() noexcept {
        const auto bits = length_ * 8;
        const Byte marker = 0x80;
        update(&marker, 1);
        const Byte zero = 0;
        while (fill_ != 56) update(&zero, 1);
        std::array<Byte, 8> size{};
        for (std::size_t i = 0; i < 8; ++i) size[i] = static_cast<Byte>(bits >> (56 - 8 * i));
        update(size.data(), size.size());
        std::array<Byte, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            for (std::size_t j = 0; j < 4; ++j) out[i * 4 + j] = static_cast<Byte>(h_[i] >> (24 - 8 * j));
        }
        return out;
    }
};
} // namespace

/** The table's whole content. `first_k` is 3, and rows hold K in 3..3+rows.size()-1. */
constexpr std::uint64_t NONE = NO_RUN_THRESHOLD;
struct RunTable::Impl {
    Rational beta{};
    Rational epsilon{};
    std::vector<RowData> rows;
    std::array<Byte, 32> identity{};
    const RowData *row(std::uint32_t k) const noexcept {
        return k >= 3 && k - 3 < rows.size() ? &rows[k - 3] : nullptr;
    }
    /** §8.3: the SHA-256 of the canonical bytes. */
    void seal() noexcept {
        Sha256 hash;
        constexpr std::string_view TAG{"snowstorm-run-table-1"};
        hash.update(reinterpret_cast<const Byte *>(TAG.data()), TAG.size());
        hash.integer<std::uint32_t>(SCORE_FRACTION_BITS);
        hash.integer<std::uint64_t>(beta.num); hash.integer<std::uint64_t>(beta.den);
        hash.integer<std::uint64_t>(epsilon.num); hash.integer<std::uint64_t>(epsilon.den);
        hash.integer<std::uint32_t>(3);
        hash.integer<std::uint32_t>(static_cast<std::uint32_t>(rows.size() + 2));
        for (const auto &entry : rows) {
            hash.integer<std::uint32_t>(entry.threshold);
            for (const auto score : entry.scores) hash.integer<std::uint32_t>(score);
            for (const auto &scope : entry.scopes) {
                hash.integer<std::uint32_t>(scope.run_limit);
                for (const auto value : scope.thresholds) hash.integer<std::uint64_t>(value);
            }
        }
        identity = hash.finish();
    }
    static void publish(RunTable &out, std::shared_ptr<const Impl> impl) noexcept { out.impl_ = std::move(impl); }
    static const Impl *of(const RunTable &table) noexcept { return table.impl_.get(); }
    static RunTable make_builtin();
    [[gnu::used]] friend const RunTable &default_run_table() noexcept {
        // Immutable after this one thread-safe initialization.
        static const RunTable table = Impl::make_builtin();
        return table;
    }
    [[gnu::used]] friend bool run_qualifies(const RunTable &table, std::uint32_t k, RunScope scope, std::uint64_t run_length,
                              std::uint64_t run_score) noexcept {
        const auto *impl = Impl::of(table);
        const auto *row = impl ? impl->row(k) : nullptr;
        if (!row || run_length < 3) return false;
        const auto &list = row->scopes[scope_index(scope)];
        if (run_length > list.run_limit) return false;
        const auto value = list.thresholds[static_cast<std::size_t>(run_length - 3)];
        return value != NO_RUN_THRESHOLD && run_score >= value;
    }
};
RunTable::RunTable() noexcept = default;
Rational RunTable::beta() const noexcept { return impl_ ? impl_->beta : Rational{}; }
Rational RunTable::epsilon() const noexcept { return impl_ ? impl_->epsilon : Rational{}; }
std::uint32_t RunTable::max_k() const noexcept {
    return impl_ && !impl_->rows.empty() ? static_cast<std::uint32_t>(impl_->rows.size() + 2) : 0;
}
std::uint32_t RunTable::threshold(std::uint32_t k) const noexcept {
    const auto *row = impl_ ? impl_->row(k) : nullptr;
    return row ? row->threshold : 0;
}
std::uint64_t RunTable::score(std::uint32_t k, std::uint32_t y) const noexcept {
    const auto *row = impl_ ? impl_->row(k) : nullptr;
    if (!row || y < row->threshold || y > k) return 0;
    return row->scores[y - row->threshold];
}
std::uint32_t RunTable::max_run_length(std::uint32_t k, RunScope scope) const noexcept {
    const auto *row = impl_ ? impl_->row(k) : nullptr;
    return row ? row->scopes[scope_index(scope)].run_limit : 0;
}
std::array<Byte, 32> RunTable::digest() const noexcept { return impl_ ? impl_->identity : std::array<Byte, 32>{}; }
std::uint32_t default_contested_bound(const RunTable &table, std::uint32_t k) noexcept {
    const auto top = table.max_run_length(k, RunScope::root);
    if (top == 0) return 0;
    // The shortest root run at constant y, or 0 when y is below the gate or never qualifies.
    // §8.5: y=K-floor(K/5) lets a pair survive 20% silent peers.
    const auto first_qualifying = [&](std::uint32_t y) -> std::uint32_t {
        if (y < table.threshold(k)) return 0;
        const auto score = table.score(k, y);
        std::uint64_t total = 0;
        for (std::uint32_t length = 1; length <= top; ++length) {
            total += score;
            if (run_qualifies(table, k, RunScope::root, length, total)) return length;
        }
        return 0;
    };
    auto length = first_qualifying(k - k / 5);
    if (length == 0) length = first_qualifying(k);
    return std::max<std::uint32_t>(30, length + 18);
}
ApiError success_threshold(std::uint32_t k, Rational beta, std::uint32_t &threshold) noexcept {
    if (k < 3 || k > MAX_SAMPLE_SIZE || !beta_in_domain(beta)) return ApiError::invalid_argument;
    threshold = threshold_of(k, Binomial::of(k, reduced(beta)));
    return ApiError::ok;
}
ApiError build_run_table(Rational beta, Rational epsilon, std::uint32_t max_k, RunTable &out) {
    if (max_k < 3 || max_k > MAX_SAMPLE_SIZE || !beta_in_domain(beta) || !epsilon_in_domain(epsilon)) return ApiError::invalid_argument;
    auto table = std::make_shared<RunTable::Impl>();
    table->beta = reduced(beta);
    table->epsilon = reduced(epsilon);
    table->rows.resize(max_k - 2);
    std::uint64_t work{};
    for (std::uint32_t k = 3; k <= max_k; ++k) {
        const auto error = build_row(k, table->beta, table->epsilon, work, table->rows[k - 3]);
        if (error != ApiError::ok) return error;
    }
    table->seal();
    out.impl_ = std::move(table);
    return ApiError::ok;
}
/** The built-in table's rows, as produced by gen_run_table for beta=1/5, epsilon=10^-9. */
RunTable RunTable::Impl::make_builtin() {
    static constexpr std::uint64_t DATA[] = {
#include "run_table_default.inc"
        0,  // Terminates the list, and keeps the array nonempty before any row exists.
    };
    auto table = std::make_shared<Impl>();
    table->beta = {1, 5};
    table->epsilon = {1, 1000000000};
    const std::span<const std::uint64_t> data(DATA);
    std::size_t at = 0;
    for (std::uint32_t k = 3; at + 1 < data.size(); ++k) {
        RowData row;
        row.threshold = static_cast<std::uint32_t>(data[at++]);
        for (std::uint32_t y = row.threshold; y <= k; ++y) row.scores.push_back(static_cast<std::uint32_t>(data[at++]));
        for (auto &scope : row.scopes) {
            scope.run_limit = static_cast<std::uint32_t>(data[at++]);
            for (std::uint32_t r = 3; r <= scope.run_limit; ++r) scope.thresholds.push_back(data[at++]);
        }
        table->rows.push_back(std::move(row));
    }
    table->seal();
    RunTable out;
    publish(out, std::move(table));
    return out;
}
namespace detail {
/** One row in the flat form of run_table_default.inc, for the generator tool. */
ApiError run_table_row_text(std::uint32_t k, Rational beta, Rational epsilon, std::string &out) {
    if (k < 3 || k > MAX_SAMPLE_SIZE || !beta_in_domain(beta) || !epsilon_in_domain(epsilon)) return ApiError::invalid_argument;
    RowData row;
    std::uint64_t work{};
    const auto error = build_row(k, reduced(beta), reduced(epsilon), work, row);
    if (error != ApiError::ok) return error;
    const auto put = [&](std::uint64_t value) {
        out += value == NO_RUN_THRESHOLD ? std::string("NONE") : std::to_string(value);
        out += ',';
    };
    out += "// K=" + std::to_string(k) + ", " + std::to_string(work) + " transitions\n";
    put(row.threshold);
    for (const auto score : row.scores) put(score);
    for (const auto &scope : row.scopes) {
        out += '\n';
        put(scope.run_limit);
        for (const auto value : scope.thresholds) put(value);
    }
    out += '\n';
    return ApiError::ok;
}
} // namespace detail
} // namespace snowstorm::v2
