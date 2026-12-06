// Copyright (c) 2016-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>

#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/moneystr.h>

#include <tinyformat.h>
#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <limits>

#include <array>
#include <limits>

BOOST_FIXTURE_TEST_SUITE(amount_tests, BasicTestingSetup)

static void CheckAmounts(int64_t aval, int64_t bval) {
    Amount a(aval * SATOSHI), b(bval * SATOSHI);

    // Equality
    BOOST_CHECK_EQUAL(a == b, aval == bval);
    BOOST_CHECK_EQUAL(b == a, aval == bval);

    BOOST_CHECK_EQUAL(a != b, aval != bval);
    BOOST_CHECK_EQUAL(b != a, aval != bval);

    // Comparison
    BOOST_CHECK_EQUAL(a < b, aval < bval);
    BOOST_CHECK_EQUAL(b < a, bval < aval);

    BOOST_CHECK_EQUAL(a > b, aval > bval);
    BOOST_CHECK_EQUAL(b > a, bval > aval);

    BOOST_CHECK_EQUAL(a <= b, aval <= bval);
    BOOST_CHECK_EQUAL(b <= a, bval <= aval);

    BOOST_CHECK_EQUAL(a >= b, aval >= bval);
    BOOST_CHECK_EQUAL(b >= a, bval >= aval);

    // Unary minus
    BOOST_CHECK_EQUAL(-a, -aval * SATOSHI);
    BOOST_CHECK_EQUAL(-b, -bval * SATOSHI);

    // Addition and subtraction.
    BOOST_CHECK_EQUAL(a + b, b + a);
    BOOST_CHECK_EQUAL(a + b, (aval + bval) * SATOSHI);

    BOOST_CHECK_EQUAL(a - b, -(b - a));
    BOOST_CHECK_EQUAL(a - b, (aval - bval) * SATOSHI);

    // Multiplication
    BOOST_CHECK_EQUAL(aval * b, bval * a);
    BOOST_CHECK_EQUAL(aval * b, (aval * bval) * SATOSHI);

    // Division
    if (b != Amount::zero()) {
        BOOST_CHECK_EQUAL(a / b, aval / bval);
        BOOST_CHECK_EQUAL(a / bval, (a / b) * SATOSHI);
    }

    if (a != Amount::zero()) {
        BOOST_CHECK_EQUAL(b / a, bval / aval);
        BOOST_CHECK_EQUAL(b / aval, (b / a) * SATOSHI);
    }

    // Modulus
    if (b != Amount::zero()) {
        BOOST_CHECK_EQUAL(a % b, a % bval);
        BOOST_CHECK_EQUAL(a % b, (aval % bval) * SATOSHI);
    }

    if (a != Amount::zero()) {
        BOOST_CHECK_EQUAL(b % a, b % aval);
        BOOST_CHECK_EQUAL(b % a, (bval % aval) * SATOSHI);
    }

    // OpAssign
    Amount v;
    BOOST_CHECK_EQUAL(v, Amount::zero());
    v += a;
    BOOST_CHECK_EQUAL(v, a);
    v += b;
    BOOST_CHECK_EQUAL(v, a + b);
    v += b;
    BOOST_CHECK_EQUAL(v, a + 2 * b);
    v -= 2 * a;
    BOOST_CHECK_EQUAL(v, 2 * b - a);
}

BOOST_AUTO_TEST_CASE(AmountTests) {
    std::array<int64_t, 8> values = {{-23, -1, 0, 1, 2, 3, 42, 99999999}};

    for (int64_t i : values) {
        for (int64_t j : values) {
            CheckAmounts(i, j);
        }
    }

    BOOST_CHECK_EQUAL(COIN + COIN, 2 * COIN);
    BOOST_CHECK_EQUAL(2 * COIN + COIN, 3 * COIN);
    BOOST_CHECK_EQUAL(-1 * COIN + COIN, Amount::zero());

    BOOST_CHECK_EQUAL(COIN - COIN, Amount::zero());
    BOOST_CHECK_EQUAL(COIN - 2 * COIN, -1 * COIN);
}

BOOST_AUTO_TEST_CASE(univalue_conversion_matches_printf_formatting) {
    const auto &currency = Currency::get();
    const auto expected = [&](const Amount value) {
        const int64_t raw{value / SATOSHI};
        int64_t quotient = value / currency.baseunit;
        int64_t remainder = (value % currency.baseunit) / currency.subunit;
        if (raw < 0) {
            quotient = -quotient;
            remainder = -remainder;
        }
        return strprintf("%s%d.%0*d", raw < 0 ? "-" : "", quotient,
                         currency.decimals, remainder);
    };
    for (const int64_t raw :
         {int64_t{0}, int64_t{1}, int64_t{-1}, int64_t{9}, int64_t{10},
          int64_t{99}, int64_t{100}, int64_t{101}, int64_t{-101},
          int64_t{100'000'000}, int64_t{123'456'789}, int64_t{-123'456'789},
          int64_t{21'000'000'000'000'000},
          std::numeric_limits<int64_t>::max(),
          -std::numeric_limits<int64_t>::max()}) {
        const Amount value{raw * SATOSHI};
        BOOST_CHECK_EQUAL(UniValue(value).getValStr(), expected(value));
    }
}

BOOST_AUTO_TEST_CASE(MoneyRangeTest) {
    BOOST_CHECK_EQUAL(MoneyRange(-SATOSHI), false);
    BOOST_CHECK_EQUAL(MoneyRange(Amount::zero()), true);
    BOOST_CHECK_EQUAL(MoneyRange(SATOSHI), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY + SATOSHI), false);
}

BOOST_AUTO_TEST_CASE(MoneyClampTest) {
    BOOST_CHECK_EQUAL(MoneyClamp(-SATOSHI), Amount::zero());
    BOOST_CHECK_EQUAL(MoneyClamp(Amount::zero()), Amount::zero());
    BOOST_CHECK_EQUAL(MoneyClamp(SATOSHI), SATOSHI);
    BOOST_CHECK_EQUAL(MoneyClamp(COIN), COIN);
    BOOST_CHECK_EQUAL(MoneyClamp(MAX_MONEY), MAX_MONEY);
    BOOST_CHECK_EQUAL(MoneyClamp(MAX_MONEY + SATOSHI), MAX_MONEY);
    BOOST_CHECK_EQUAL(MoneyClamp(-MAX_MONEY), Amount::zero());
    BOOST_CHECK_EQUAL(MoneyClamp(std::numeric_limits<int64_t>::min() * SATOSHI),
                      Amount::zero());
    BOOST_CHECK_EQUAL(MoneyClamp(std::numeric_limits<int64_t>::max() * SATOSHI),
                      MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(CheckedAddTest) {
    constexpr Amount MINI{std::numeric_limits<int64_t>::min() * SATOSHI};
    constexpr Amount MAXI{std::numeric_limits<int64_t>::max() * SATOSHI};

    BOOST_CHECK(!SATOSHI.CheckedAdd(MAXI));
    BOOST_CHECK(!MAXI.CheckedAdd(MAXI));
    BOOST_CHECK_EQUAL(Amount::zero(),
                      Amount::zero().CheckedAdd(Amount::zero()).value());
    BOOST_CHECK_EQUAL(MAXI, Amount::zero().CheckedAdd(MAXI).value());
    BOOST_CHECK_EQUAL(MAXI, SATOSHI.CheckedAdd(MAXI - SATOSHI).value());

    BOOST_CHECK(!MINI.CheckedAdd(-SATOSHI));
    BOOST_CHECK(!MINI.CheckedAdd(MINI));
    BOOST_CHECK_EQUAL(MINI, Amount::zero().CheckedAdd(MINI).value());
    BOOST_CHECK_EQUAL(MINI, (-SATOSHI).CheckedAdd(MINI + SATOSHI).value());
    BOOST_CHECK_EQUAL(-SATOSHI, MINI.CheckedAdd(MAXI).value());
}

BOOST_AUTO_TEST_CASE(BinaryOperatorTest) {
    CFeeRate a{1 * SATOSHI}, b{2 * SATOSHI};
    BOOST_CHECK(a < b);
    BOOST_CHECK(b > a);
    BOOST_CHECK(a == a);
    BOOST_CHECK(a <= b);
    BOOST_CHECK(a <= a);
    BOOST_CHECK(b >= a);
    BOOST_CHECK(b >= b);
    // a should be 0.00000002 BTC/kB now
    a += a;
    BOOST_CHECK(a == b);
}

BOOST_AUTO_TEST_CASE(ToStringTest) {
    CFeeRate feeRate{1 * SATOSHI};
    BOOST_CHECK_EQUAL(feeRate.ToString(),
                      "0.000001 " + Currency::getTicker() + "/kB");
}

BOOST_AUTO_TEST_CASE(XPIDenominationTest) {
    const auto &currency = Currency::get();
    BOOST_CHECK_EQUAL(currency.ticker, "XPI");
    BOOST_CHECK_EQUAL(currency.baseunit, 1000000 * SATOSHI);
    BOOST_CHECK_EQUAL(currency.subunit, SATOSHI);
    BOOST_CHECK_EQUAL(currency.decimals, 6);
    // COIN is an inherited integer accounting constant, not the XPI
    // denominator.
    BOOST_CHECK_EQUAL(COIN / SATOSHI, 100000000);
    for (int64_t atoms : {0, 1, 9999, 10000, 1234567, 100000000}) {
        const Amount amount = atoms * SATOSHI;
        Amount parsed;
        BOOST_REQUIRE(ParseMoney(FormatMoney(amount), parsed));
        BOOST_CHECK_EQUAL(parsed, amount);
    }
    BOOST_CHECK_EQUAL(UniValue(SATOSHI).write(), "0.000001");
    BOOST_CHECK_EQUAL(UniValue(1234567 * SATOSHI).write(), "1.234567");
    BOOST_CHECK_EQUAL((1234567 * SATOSHI).ToString(), "1.234567 XPI");
    Amount parsed;
    BOOST_CHECK(!ParseMoney("0.0000001", parsed));
    BOOST_CHECK(!ParseMoney("1.2345678", parsed));
}

BOOST_AUTO_TEST_CASE(SaturatingArithmeticTest) {
    // The limit is 2^62 atoms, so two in-range amounts always sum in range
    // of the type, and three can pass its end. Sums stop at the end of the
    // type instead of wrapping, so a MoneyRange check on a sum cannot be
    // fooled by a wrapped total.
    const Amount top = std::numeric_limits<int64_t>::max() * SATOSHI;
    const Amount bottom = std::numeric_limits<int64_t>::min() * SATOSHI;
    BOOST_CHECK_EQUAL(MAX_MONEY, (int64_t{1} << 62) * SATOSHI);
    BOOST_CHECK_EQUAL(MAX_MONEY + MAX_MONEY, top);
    BOOST_CHECK(!MoneyRange(MAX_MONEY + MAX_MONEY));
    BOOST_CHECK_EQUAL(MAX_MONEY + MAX_MONEY + MAX_MONEY, top);
    BOOST_CHECK(!MoneyRange(MAX_MONEY + MAX_MONEY + MAX_MONEY + MAX_MONEY));
    Amount sum = Amount::zero();
    for (int i = 0; i < 8; ++i) {
        sum += MAX_MONEY;
    }
    BOOST_CHECK_EQUAL(sum, top);
    BOOST_CHECK_EQUAL(top + SATOSHI, top);
    BOOST_CHECK_EQUAL(bottom - SATOSHI, bottom);
    BOOST_CHECK_EQUAL(Amount::zero() - MAX_MONEY - MAX_MONEY - MAX_MONEY,
                      bottom);
    BOOST_CHECK_EQUAL(-bottom, top);
    BOOST_CHECK_EQUAL(3 * MAX_MONEY, top);
    BOOST_CHECK_EQUAL(-3 * MAX_MONEY, bottom);
    BOOST_CHECK_EQUAL(MAX_MONEY - MAX_MONEY, Amount::zero());
}

BOOST_AUTO_TEST_SUITE_END()
