// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see COPYING.
//
// Slow exact reference for the voting statistics of specification section 8. Test
// only: rational arithmetic with no floating point. It is what production thresholds
// are checked against, and it enumerates every run, so it only suits small K and r.
//
// Tail probabilities, success_threshold and the enumeration are independent of how a
// run is scored. A score model supplies only zero() and add(score, y), and scores need
// only be totally ordered. Changing the score definition means changing the model
// passed in: TailProductScore is the definition with real-valued logarithms, and
// LatticeScore takes any integer table of per-success scores.
#pragma once
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <vector>
namespace snowstorm_math_test::exact {
using Integer = boost::multiprecision::cpp_int;
using Fraction = boost::multiprecision::cpp_rational;

inline Integer choose(std::uint64_t n, std::uint64_t k) {
    if (k > n) return 0;
    k = std::min(k, n - k);
    Integer result = 1;
    for (std::uint64_t i = 1; i <= k; ++i) result = result * (n - k + i) / i;
    return result;
}
inline Fraction power(const Fraction &base, std::uint64_t exponent) {
    Fraction result = 1, square = base;
    for (; exponent != 0; exponent >>= 1) {
        if (exponent & 1) result *= square;
        square *= square;
    }
    return result;
}
/** Pr[Binomial(k,p) == y]. */
inline Fraction binomial_mass(std::uint32_t k, const Fraction &p, std::uint32_t y) {
    if (y > k) return 0;
    return Fraction(choose(k, y)) * power(p, y) * power(1 - p, k - y);
}
/** Pr[Binomial(k,p) >= y], inclusive. */
inline Fraction binomial_tail(std::uint32_t k, const Fraction &p, std::uint32_t y) {
    Fraction total = 0;
    for (auto i = y; i <= k; ++i) total += binomial_mass(k, p, i);
    return total;
}
/** p0 = (1+beta)/2 for a majority of honest nodes under corruption beta. */
inline Fraction null_probability(const Fraction &beta) { return (1 + beta) / 2; }
/** min{ y : Pr[Binomial(k,p0) >= y] < 1/2 }, by exact comparison. */
inline std::uint32_t success_threshold(std::uint32_t k, const Fraction &beta) {
    const auto p0 = null_probability(beta);
    for (std::uint32_t y = 0; y <= k; ++y) {
        if (binomial_tail(k, p0, y) < Fraction(1, 2)) return y;
    }
    return k + 1;
}

/** A higher score is a less likely run: the smaller the product of success tails. */
struct TailProductScore {
    struct Value {
        Fraction product{1};
        bool operator<(const Value &other) const { return product > other.product; }
    };
    std::uint32_t k;
    Fraction p0;
    Value zero() const { return {}; }
    Value add(const Value &score, std::uint32_t y) const { return {score.product * binomial_tail(k, p0, y)}; }
};
/** An integer score per success count, indexed by y. */
struct LatticeScore {
    using Value = std::int64_t;
    std::vector<std::int64_t> per_success;
    Value zero() const { return 0; }
    Value add(Value score, std::uint32_t y) const { return score + per_success.at(y); }
};
/** floor(2^s * -log2(tail)), computed exactly with big integers. tail is in (0,1]. */
inline std::int64_t lattice_score(const Fraction &tail, unsigned s) {
    if (tail <= 0 || tail > 1) throw std::invalid_argument("tail outside (0,1]");
    Integer top = boost::multiprecision::denominator(tail);
    Integer bottom = boost::multiprecision::numerator(tail);
    for (unsigned i = 0; i < s; ++i) { top *= top; bottom *= bottom; }
    // floor(log2(top/bottom)), for top >= bottom > 0.
    auto estimate = static_cast<std::int64_t>(boost::multiprecision::msb(top)) -
                    static_cast<std::int64_t>(boost::multiprecision::msb(bottom));
    if (estimate > 0 && (bottom << estimate) > top) --estimate;
    return estimate;
}

/** One distinct score at run length r, with the unconditional probability of every
 * run of r successes attaining exactly it. */
template <typename Value> struct RunAtom {
    Value score;
    Fraction probability;
};
/** Every run of r rounds that each reach `threshold`, merged by score, best score
 * first. Runs are enumerated as multisets with multinomial weights. Empty when the
 * number of multisets would exceed max_multisets. */
template <typename Model>
std::vector<RunAtom<typename Model::Value>> run_distribution(
    std::uint32_t k, const Fraction &p0, std::uint32_t threshold, std::uint32_t r,
    const Model &model, std::uint64_t max_multisets = 2000000) {
    using Value = typename Model::Value;
    if (threshold > k) return {};
    if (choose(k - threshold + r, r) > max_multisets) return {};
    std::vector<Fraction> masses(k + 1);
    for (auto y = threshold; y <= k; ++y) masses[y] = binomial_mass(k, p0, y);
    std::map<Value, Fraction> merged;
    const auto walk = [&](const auto &self, std::uint32_t y, std::uint32_t left, const Value &score,
                          const Fraction &weight) -> void {
        if (y == k) {
            auto final_score = score;
            for (std::uint32_t i = 0; i < left; ++i) final_score = model.add(final_score, y);
            merged[final_score] += weight * power(masses[y], left);
            return;
        }
        auto current = score;
        for (std::uint32_t count = 0; count <= left; ++count) {
            self(self, y + 1, left - count, current,
                 weight * Fraction(choose(left, count)) * power(masses[y], count));
            current = model.add(current, y);
        }
    };
    walk(walk, threshold, r, model.zero(), Fraction(1));
    std::vector<RunAtom<Value>> atoms;
    atoms.reserve(merged.size());
    for (auto entry = merged.rbegin(); entry != merged.rend(); ++entry) atoms.push_back({entry->first, entry->second});
    return atoms;
}
/** The least attained score whose inclusive upper tail is within budget, or nothing
 * when no score qualifies at this length. Atoms come from run_distribution. */
template <typename Value>
std::optional<Value> run_threshold(const std::vector<RunAtom<Value>> &atoms, const Fraction &budget) {
    std::optional<Value> result;
    Fraction cumulative = 0;
    for (const auto &atom : atoms) {
        cumulative += atom.probability;
        if (cumulative > budget) break;
        result = atom.score;
    }
    return result;
}
/** Section 8.3's table procedure as the contract states it, in integers with Q=2^120 and
 * rounding up at each step. Unlike run_threshold it can report the published T_r exactly,
 * including at a boundary atom. Advance one round at a time.
 */
class RoundedRuns {
    Integer q_{Integer(1) << 120};
    std::uint32_t a_, k_;
    std::vector<std::int64_t> scores_;
    std::vector<Integer> v_;
    std::map<std::int64_t, Integer> mass_;
    static Integer ceiling(const Fraction &value) {
        const Integer top = boost::multiprecision::numerator(value);
        const Integer bottom = boost::multiprecision::denominator(value);
        return (top + bottom - 1) / bottom;
    }
public:
    RoundedRuns(std::uint32_t k, const Fraction &p0, std::uint32_t a, const LatticeScore &model)
        : a_(a), k_(k), scores_(model.per_success) {
        v_.resize(k + 1);
        for (auto y = a; y <= k; ++y) v_[y] = ceiling(Fraction(q_) * 2 * binomial_mass(k, p0, y));
        mass_[0] = q_;
    }
    void next() {
        std::map<std::int64_t, Integer> result;
        for (const auto &[score, weight] : mass_) {
            for (auto y = a_; y <= k_; ++y) {
                const Integer product = weight * v_[y];
                result[score + scores_[y]] += (product + q_ - 1) / q_;
            }
        }
        mass_ = std::move(result);
    }
    Integer tau(const Fraction &b) const {
        const Fraction scaled = Fraction(q_) * 4 * b;
        return Integer(boost::multiprecision::numerator(scaled) / boost::multiprecision::denominator(scaled));
    }
    /** The least attainable score whose upper tail G is within tau, if any. */
    std::optional<std::int64_t> threshold(const Fraction &b) const {
        const auto limit = tau(b);
        std::optional<std::int64_t> result;
        Integer tail = 0;
        for (auto entry = mass_.rbegin(); entry != mass_.rend(); ++entry) {
            tail += entry->second;
            if (tail > limit) break;
            result = entry->first;
        }
        return result;
    }
    /** Whether every all-success path of this length qualifies. */
    bool all_paths_fit(const Fraction &b) const {
        Integer tail = 0;
        for (const auto &entry : mass_) tail += entry.second;
        return tail <= tau(b);
    }
};
/** The length-specific budget of section 8.3, for r >= 3: b * 2^-(r-2). */
inline Fraction run_budget(const Fraction &b, std::uint32_t r) {
    return b / Fraction(Integer(1) << (r - 2));
}
} // namespace snowstorm_math_test::exact
