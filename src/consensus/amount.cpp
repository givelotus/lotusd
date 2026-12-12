// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>

#include <univalue.h>

#include <tinyformat.h>

#include <algorithm>
#include <atomic>
#include <charconv>

using namespace std::string_view_literals;

// RPCs retain atom precision; a wallet's two-decimal display is a separate UI
// choice.
static constexpr Currency XPI{COIN, SATOSHI, 6, "XPI"sv};

// The denomination of the eCash tests this code base inherits. It is only a
// way to state the same atoms in RPC requests and results, selected by -ecash
// on regtest; no chain and no serialized amount depends on it.
static constexpr Currency LEGACY_XEC{100 * SATOSHI, SATOSHI, 2, "XEC"sv};

static std::atomic<const Currency *> g_currency{&XPI};

void Currency::SelectLegacyXecForRegtest() {
    g_currency.store(&LEGACY_XEC, std::memory_order_relaxed);
}

const Currency &Currency::get() {
    return *g_currency.load(std::memory_order_relaxed);
}

std::string Amount::ToString() const {
    const auto &currency = Currency::get();
    return strprintf("%d.%0*d %s", *this / currency.baseunit, currency.decimals,
                     (*this % currency.baseunit) / currency.subunit,
                     std::string{currency.ticker});
}

Amount::operator UniValue() const {
    const auto &currency = Currency::get();
    int64_t quotient = *this / currency.baseunit;
    int64_t remainder = (*this % currency.baseunit) / currency.subunit;
    // Verbose mempool RPCs format several of these per transaction.
    char buf[64];
    char *p = buf;
    if (amount < 0) {
        *p++ = '-';
        quotient = -quotient;
        remainder = -remainder;
    }
    p = std::to_chars(p, buf + sizeof(buf), quotient).ptr;
    *p++ = '.';
    if (currency.decimals == 0) {
        // Nothing in the fraction, but it has always been printed.
        *p++ = '0';
    }
    for (int i = currency.decimals - 1; i >= 0; --i) {
        p[i] = static_cast<char>('0' + (remainder % 10));
        remainder /= 10;
    }
    p += currency.decimals;
    return UniValue(UniValue::VNUM,
                    std::string(buf, static_cast<size_t>(p - buf)));
}

std::optional<Amount> Amount::CheckedAdd(const Amount &other) const noexcept {
    auto result = ::CheckedAdd(this->amount, other.amount);
    if (result.has_value()) {
        return Amount(result.value());
    }
    return std::nullopt;
}

void Amount::SaturatingAdd(const Amount &other) noexcept {
    amount = ::SaturatingAdd(this->amount, other.amount);
}

std::string AmountTotal::ToDecimalString() const {
    const auto &currency = Currency::get();
    const bool negative{m_atoms < 0};
    // The magnitude fits: a total is far from the ends of 128 bits.
    unsigned __int128 magnitude{negative ? -static_cast<unsigned __int128>(
                                               m_atoms)
                                         : static_cast<unsigned __int128>(
                                               m_atoms)};
    magnitude /= static_cast<uint64_t>(currency.subunit / SATOSHI);
    // Digits, least significant first: the fraction, the point, the whole
    // part (at least one digit of each, as an amount is printed).
    std::string out;
    const int decimals{std::max<int>(currency.decimals, 1)};
    for (int i = 0; i < decimals; ++i) {
        if (i < currency.decimals) {
            out.push_back(static_cast<char>('0' + int(magnitude % 10)));
            magnitude /= 10;
        } else {
            out.push_back('0');
        }
    }
    out.push_back('.');
    do {
        out.push_back(static_cast<char>('0' + int(magnitude % 10)));
        magnitude /= 10;
    } while (magnitude != 0);
    if (negative) {
        out.push_back('-');
    }
    std::reverse(out.begin(), out.end());
    return out;
}

AmountTotal::operator UniValue() const {
    return UniValue(ToDecimalString());
}
