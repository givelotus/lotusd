// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_AMOUNT_H
#define BITCOIN_CONSENSUS_AMOUNT_H

#include <serialize.h>
#include <util/overflow.h>

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <type_traits>

class UniValue;

struct Amount {
private:
    int64_t amount;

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
    Amount &operator+=(const Amount a) {
        amount += a.amount;
        return *this;
    }
    Amount &operator-=(const Amount a) {
        amount -= a.amount;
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
    constexpr Amount operator-() const { return Amount(-amount); }

    /**
     * Addition and subtraction.
     */
    friend constexpr Amount operator+(const Amount a, const Amount b) {
        return Amount(a.amount + b.amount);
    }
    friend constexpr Amount operator-(const Amount a, const Amount b) {
        return a + -b;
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
        return Amount(a * b.amount);
    }
    friend constexpr Amount operator*(const int a, const Amount b) {
        return Amount(a * b.amount);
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
// One XPI is 1,000,000 atoms (P06).
static constexpr Amount COIN = 1000000 * SATOSHI;

struct Currency {
    Amount baseunit;
    Amount subunit;
    uint8_t decimals;
    std::string_view ticker;

    static const Currency &get();
    static std::string getTicker() { return std::string{get().ticker}; }
};

/**
 * No single native amount larger than this (in atoms) is valid: 2^62 atoms,
 * about 4.61 trillion XPI (C16a).
 *
 * This limits amounts, not supply. Consensus keeps no supply total and never
 * caps issuance; the monetary profile bounds what can be issued instead. Each
 * output value, fee and stake amount must be in MoneyRange. Two amounts of
 * MAX_MONEY already add to one past the signed 64-bit range, so every sum of
 * amounts uses checked arithmetic and rejects on overflow.
 */
static constexpr Amount MAX_MONEY = (int64_t{1} << 62) * SATOSHI;
inline bool MoneyRange(const Amount nValue) {
    return nValue >= Amount::zero() && nValue <= MAX_MONEY;
}

/**
 * a + b, if a, b and their sum are all in MoneyRange. The addition is checked:
 * two amounts in MoneyRange can add past INT64_MAX.
 */
inline std::optional<Amount> MoneySum(const Amount a, const Amount b) {
    if (!MoneyRange(a) || !MoneyRange(b)) {
        return std::nullopt;
    }
    const std::optional<Amount> sum = a.CheckedAdd(b);
    if (!sum || !MoneyRange(*sum)) {
        return std::nullopt;
    }
    return sum;
}

inline Amount MoneyClamp(const Amount nValue) {
    return std::clamp(nValue, Amount::zero(), MAX_MONEY);
}

#endif // BITCOIN_CONSENSUS_AMOUNT_H
