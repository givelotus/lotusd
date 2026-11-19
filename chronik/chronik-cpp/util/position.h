// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHRONIK_CPP_UTIL_POSITION_H
#define BITCOIN_CHRONIK_CPP_UTIL_POSITION_H

#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>

namespace chronik::util {

/**
 * A block-file position as the Rust Chronik index stores it (u32). A V2
 * block file can pass 4 GiB, and the native implementation stores u64
 * positions; the Rust one fails here rather than index a truncated
 * position.
 */
inline uint32_t RustIndexPosition(uint64_t pos) {
    if (pos > std::numeric_limits<uint32_t>::max()) {
        throw std::runtime_error(
            "Block-file position " + std::to_string(pos) +
            " exceeds the Rust Chronik index's u32 positions; use "
            "-DCHRONIK_IMPLEMENTATION=native");
    }
    return uint32_t(pos);
}

} // namespace chronik::util

#endif // BITCOIN_CHRONIK_CPP_UTIL_POSITION_H
