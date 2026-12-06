// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license; see COPYING.
//
// Input shapes for the §6.2 exclusion codec: basis sizes, densities, spacing and boundary
// positions. The sizes and densities follow an earlier simulator's round-trip test; only those
// numbers are taken from it. Its codec, its Elias-Fano mode and its outcomes are not used. Each
// expected result here is derived from §§6.1 and 6.2.
#pragma once
#include "capture_model.h"
#include <functional>
#include <string>

namespace snowstorm_v2_oracle::exclusion_shapes {
struct Shape {
    std::string name;
    std::vector<u64> basis;       ///< Ascending; the immutable B_j.
    std::vector<u64> exclusions;  ///< Ascending subset of the basis.
};
/** Visits every shape once, in a fixed order, from fixed seeds. */
void for_each_shape(const std::function<void(const Shape &)> &visit);
/** One shape of `size` IDs, wide spacing, excluding each with `permille` probability. */
Shape density_shape(std::size_t size, unsigned permille, u64 seed);

/** Bytes of a canonical CompactSize, by §6.1's ranges. */
std::size_t compact_bytes(u64 value);
/** Positions of the exclusions in the basis, by a merge. */
std::vector<u64> ranks_of(const Shape &shape);
/** §6.2's payload sizes by arithmetic alone, with no encoder: raw, bitmap, rank. */
std::array<u64, 3> payload_sizes(const Shape &shape);
/** §6.2: the shortest, with ties to the lowest value. */
u8 expected_encoding(const Shape &shape);

/** A REPLY_DIFF with empty lists over this shape, valid for any header. */
wire::Diff valid_diff(const Shape &shape, u8 encoding, const wire::Header &header = {}, const Nonce16 &nonce = {});

/** A frame §6.1 makes structurally invalid. */
struct Hostile {
    std::string name;
    Bytes frame;
};
/** Every stateless violation this shape can carry, built over `base`. */
std::vector<Hostile> hostile_frames(const Shape &shape, const wire::Diff &base);
/** REPLY frames (always raw) with a noncanonical count, or a stateless list violation. */
std::vector<Hostile> hostile_reply_frames(const Shape &shape, const wire::Header &header = {});
/** A REPLY_DIFF with empty lists whose raw payload names an ID outside the basis, or nullopt when
 * none can be inserted in order. Passes the parser and fails against B_j. */
std::optional<Bytes> outside_basis_frame(const Shape &shape, const wire::Diff &base);
} // namespace snowstorm_v2_oracle::exclusion_shapes
