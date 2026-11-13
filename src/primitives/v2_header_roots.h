// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_V2_HEADER_ROOTS_H
#define BITCOIN_PRIMITIVES_V2_HEADER_ROOTS_H

#include <primitives/blockhash.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>

/**
 * The height and state root each accepted V2 header commits to, by block
 * hash: what a state rebuilt from state files is checked against.
 *
 * The block index records a header here when it accepts or loads it. The
 * map has its own mutex, which is taken under any other lock and never
 * holds one while taken, so the state store can consult it while holding
 * its own lock, whatever locks its caller holds; cs_main is never needed.
 * A block hash commits to its header, so an entry is never wrong, only
 * possibly unneeded: entries are never removed (about 100 bytes a header).
 */
void RecordV2HeaderRoot(const BlockHash &hash, uint64_t height, const uint256 &state_root);
std::optional<std::pair<uint64_t, uint256>> LookupV2HeaderRoot(const BlockHash &hash);
size_t CountV2HeaderRoots();

#endif // BITCOIN_PRIMITIVES_V2_HEADER_ROOTS_H
