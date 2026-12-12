// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_AMOUNT_H
#define BITCOIN_CONSENSUS_AMOUNT_H

#include <lotus_v2/unit.h>
#include <serialize.h>
#include <util/overflow.h>

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <type_traits>

class UniValue;

struct Amount {
private:
    int64_t amount;

    static constexpr int64_t SaturatedAdd(int64_t a, int64_t b) noexcept {
        int64_t out = 0;
        if (__builtin_add_overflow(a, b, &out)) {
            return b < 0 ? INT64_MIN : INT64_MAX;
        }
        return out;
    }
    static constexpr int64_t SaturatedSub(int64_t a, int64_t b) noexcept {
        int64_t out = 0;
        if (__builtin_sub_overflow(a, b, &out)) {
            return b > 0 ? INT64_MIN : INT64_MAX;
        }
        return out;
    }
    static constexpr int64_t SaturatedMul(int64_t a, int64_t b) noexcept {
        int64_t out = 0;
        if (__builtin_mul_overflow(a, b, &out)) {
            return (a < 0) != (b < 0) ? INT64_MIN : INT64_MAX;
        }
        return out;
    }

    explicit constexpr Amount(int64_t _amount) : amount(_amount) {}

public:
    constexpr Amount() noexcept : amount(0) {}
    /**
     * Convenient implicit UniValue conversion operator
     */
    operator UniValue() const;

    static constexpr Amount zero() noexcept { return Amount(0); }
    static constexpr Amount satoshi() noexcept { return Amount(1); }

    /**
     * Implement standard operators
     */
    // Sums saturate at the limits of int64_t instead of overflowing. One
    // amount may be as large as 2^62, so two valid amounts can add to 2^63;
    // a saturated sum is above MAX_MONEY and fails MoneyRange. Totals over
    // many outputs or blocks that pass 2^63 - 1 atoms stay pinned there.
    Amount &operator+=(const Amount a) {
        amount = SaturatedAdd(amount, a.amount);
        return *this;
    }
    Amount &operator-=(const Amount a) {
        amount = SaturatedSub(amount, a.amount);
        return *this;
    }

    /**
     * Equality
     */
    friend constexpr bool operator==(const Amount a, const Amount b) {
        return a.amount == b.amount;
    }
    friend constexpr bool operator!=(const Amount a, const Amount b) {
        return !(a == b);
    }

    /**
     * Comparison
     */
    friend constexpr bool operator<(const Amount a, const Amount b) {
        return a.amount < b.amount;
    }
    friend constexpr bool operator>(const Amount a, const Amount b) {
        return b < a;
    }
    friend constexpr bool operator<=(const Amount a, const Amount b) {
        return !(a > b);
    }
    friend constexpr bool operator>=(const Amount a, const Amount b) {
        return !(a < b);
    }

    /**
     * Unary minus
     */
    constexpr Amount operator-() const {
        return Amount(SaturatedSub(0, amount));
    }

    /**
     * Addition and subtraction.
     */
    friend constexpr Amount operator+(const Amount a, const Amount b) {
        return Amount(SaturatedAdd(a.amount, b.amount));
    }
    friend constexpr Amount operator-(const Amount a, const Amount b) {
        return Amount(SaturatedSub(a.amount, b.amount));
    }
    /** Amount addition with integer overflow check. */
    [[nodiscard]] std::optional<Amount>
    CheckedAdd(const Amount &other) const noexcept;

    /** Amount addition with integer saturation. */
    void SaturatingAdd(const Amount &other) noexcept;

    /**
     * Multiplication
     */
    friend constexpr Amount operator*(const int64_t a, const Amount b) {
        return Amount(SaturatedMul(a, b.amount));
    }
    friend constexpr Amount operator*(const int a, const Amount b) {
        return Amount(SaturatedMul(a, b.amount));
    }

    /**
     * Division
     */
    constexpr int64_t operator/(const Amount b) const {
        return amount / b.amount;
    }
    constexpr Amount operator/(const int64_t b) const {
        return Amount(amount / b);
    }
    constexpr Amount operator/(const int b) const { return Amount(amount / b); }
    Amount &operator/=(const int64_t n) {
        amount /= n;
        return *this;
    }

    /**
     * Modulus
     */
    constexpr Amount operator%(const Amount b) const {
        return Amount(amount % b.amount);
    }
    constexpr Amount operator%(const int64_t b) const {
        return Amount(amount % b);
    }
    constexpr Amount operator%(const int b) const { return Amount(amount % b); }

    /**
     * Do not implement double ops to get an error with double and ensure
     * casting to integer is explicit.
     */
    friend constexpr Amount operator*(const double a, const Amount b) = delete;
    constexpr Amount operator/(const double b) const = delete;
    constexpr Amount operator%(const double b) const = delete;

    // ostream support
    friend std::ostream &operator<<(std::ostream &stream, const Amount &ca) {
        return stream << ca.amount;
    }

    std::string ToString() const;

    // serialization support
    SERIALIZE_METHODS(Amount, obj) { READWRITE(obj.amount); }
};

static constexpr Amount SATOSHI = Amount::satoshi();
// One XPI, in atoms: the unit defined in lotus_v2/unit.h.
static constexpr Amount COIN = int64_t(lotus::v2::ATOMS_PER_XPI) * SATOSHI;

struct Currency {
    Amount baseunit;
    Amount subunit;
    uint8_t decimals;
    std::string_view ticker;

    static const Currency &get();
    static std::string getTicker() { return std::string{get().ticker}; }

    /**
     * State RPC amounts in XEC (100 atoms, two decimals) instead of XPI for
     * the rest of the process. Only regtest start-up calls this, for tests
     * inherited from eCash; the atoms on the wire and on disk are unchanged.
     */
    static void SelectLegacyXecForRegtest();
};

/**
 * No amount larger than this (in atoms) is valid. The exact value is
 * consensus critical.
 */
// Lotus: 2^62 atoms, about 4.61 trillion XPI, a limit on each single amount
// (an output, a fee, a stake). It is not a supply cap: the bootstrap reserve
// alone is larger and lives in a 128-bit state field.
static constexpr Amount MAX_MONEY = (int64_t{1} << 62) * SATOSHI;
inline bool MoneyRange(const Amount nValue) {
    return nValue >= Amount::zero() && nValue <= MAX_MONEY;
}

inline Amount MoneyClamp(const Amount nValue) {
    return std::clamp(nValue, Amount::zero(), MAX_MONEY);
}

/**
 * A sum of amounts over many outputs, transactions or blocks.
 *
 * One amount is at most 2^62 atoms, but a sum of amounts is not bounded by
 * that: the coins of the chain together, or the outputs of one block, can
 * hold more than 2^63 atoms. A total is therefore kept in 128 bits, which no
 * sum of 64-bit amounts a chain can hold reaches, and is signed so that the
 * difference of two totals is a total.
 *
 * In JSON a total is a string, in the same unit and with the same decimals
 * as an amount, because a JSON number that large loses digits in most
 * parsers.
 */
class AmountTotal {
    __int128 m_atoms{0};

    explicit constexpr AmountTotal(__int128 atoms) : m_atoms(atoms) {}

public:
    constexpr AmountTotal() noexcept = default;
    constexpr AmountTotal(const Amount a) noexcept : m_atoms(a / SATOSHI) {}

    /** The total as a decimal string in the RPC unit, like an amount. */
    std::string ToDecimalString() const;
    /** A JSON string holding ToDecimalString(). */
    operator UniValue() const;

    AmountTotal &operator+=(const AmountTotal a) {
        m_atoms += a.m_atoms;
        return *this;
    }
    AmountTotal &operator-=(const AmountTotal a) {
        m_atoms -= a.m_atoms;
        return *this;
    }
    friend constexpr AmountTotal operator+(const AmountTotal a,
                                           const AmountTotal b) {
        return AmountTotal(a.m_atoms + b.m_atoms);
    }
    friend constexpr AmountTotal operator-(const AmountTotal a,
                                           const AmountTotal b) {
        return AmountTotal(a.m_atoms - b.m_atoms);
    }
    friend constexpr bool operator==(const AmountTotal a,
                                     const AmountTotal b) {
        return a.m_atoms == b.m_atoms;
    }
    friend constexpr auto operator<=>(const AmountTotal a,
                                      const AmountTotal b) {
        return a.m_atoms <=> b.m_atoms;
    }

    /**
     * The total split evenly over n parts, rounded toward zero. The caller
     * knows the quotient is an amount (an average of amounts is); one that
     * is not is clamped to the range of the amount type.
     */
    Amount DividedBy(const int64_t n) const {
        const __int128 q{m_atoms / n};
        constexpr __int128 max{std::numeric_limits<int64_t>::max()};
        constexpr __int128 min{std::numeric_limits<int64_t>::min()};
        return int64_t(std::clamp(q, min, max)) * SATOSHI;
    }

    // Low 64 bits, then the high 64 bits, little-endian.
    template <typename Stream> void Serialize(Stream &s) const {
        ::Serialize(s, uint64_t(m_atoms));
        ::Serialize(s, int64_t(m_atoms >> 64));
    }
    template <typename Stream> void Unserialize(Stream &s) {
        uint64_t low;
        int64_t high;
        ::Unserialize(s, low);
        ::Unserialize(s, high);
        m_atoms = (__int128(high) << 64) | __int128(low);
    }
};

#endif // BITCOIN_CONSENSUS_AMOUNT_H
