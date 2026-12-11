// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef LOTUS_V2_UNIT_H
#define LOTUS_V2_UNIT_H

#include <cstdint>

namespace lotus::v2 {

/**
 * One XPI is 1,000,000 atoms. This is the only definition of the unit: COIN
 * (consensus/amount.h) and every amount written in XPI derive from it.
 */
inline constexpr uint64_t ATOMS_PER_XPI = 1'000'000;

} // namespace lotus::v2

#endif // LOTUS_V2_UNIT_H
