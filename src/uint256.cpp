// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <uint256.h>

#include <util/strencodings.h>

template <unsigned int BITS> std::string base_blob<BITS>::GetHex() const {
    return HexStr(m_data);
}

template <unsigned int BITS>
void base_blob<BITS>::SetHexDeprecated(const std::string_view str) {
    std::fill(m_data.begin(), m_data.end(), 0);

    const auto trimmed =
        util::RemovePrefixView(util::TrimStringView(str), "0x");

    // Bytes in string order: the first two digits are the first byte. Digits
    // past the blob's width are ignored, and a trailing odd digit is the high
    // half of its byte.
    size_t i = 0;
    for (const char c : trimmed) {
        const signed char digit = ::HexDigit(c);
        if (digit == -1 || i / 2 >= size_t(WIDTH)) {
            break;
        }
        m_data[i / 2] |= uint8_t(digit) << (i % 2 == 0 ? 4 : 0);
        ++i;
    }
}

// Explicit instantiations for base_blob<160>
template std::string base_blob<160>::GetHex() const;
template std::string base_blob<160>::ToString() const;
template void base_blob<160>::SetHexDeprecated(std::string_view);

// Explicit instantiations for base_blob<256>
template std::string base_blob<256>::GetHex() const;
template std::string base_blob<256>::ToString() const;
template void base_blob<256>::SetHexDeprecated(std::string_view);

const uint256 uint256::ZERO(0);
const uint256 uint256::ONE(1);
