// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_NETSIZE_H
#define BITCOIN_NET_NETSIZE_H

#include <arith_uint256.h>
#include <key.h>
#include <primitives/blockhash.h>
#include <serialize.h>
#include <uint256.h>
#include <util/fs.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>

/**
 * Estimated network size: each node draws, for every block, an id that is
 * uniform on [0, 1) and that only its own key can produce; nodes pass on the
 * smallest id they have seen for the block. With T nodes the smallest id of
 * a block is about 1/(T+1), so recent blocks' minima give an estimate of T.
 * No consensus rule reads it; Snowstorm's gate below its sample size does
 * (net/netsize_gossip.h, doc/p2p-network-size.md).
 *
 * The id is a verifiable random function of the node's key and the block
 * hash (the block hash is the salt: nobody knows it before the block
 * exists):
 *
 *   H     = hash-to-curve(public key, block hash)  (try-and-increment)
 *   gamma = sk * H
 *   proof = Chaum-Pedersen proof that log_G(pk) = log_H(gamma): (c, s)
 *   id    = TaggedHash("LotusNetSize/id", gamma), read big-endian
 *
 * The key holder cannot choose its id for a block (it is fixed by the key
 * and the block), and every fresh key costs curve operations.
 */
namespace netsize {

using Point = std::array<uint8_t, 33>;
using Scalar = std::array<uint8_t, 32>;

/**
 * One node's claim for one block, as it travels in the `netsize` message
 * (162 bytes): block hash (32), public key (33, compressed), gamma (33,
 * compressed), c (32), s (32). The id is recomputed from gamma by the
 * receiver, never sent.
 */
struct Claim {
    BlockHash block;
    Point pubkey{};
    Point gamma{};
    Scalar c{};
    Scalar s{};

    SERIALIZE_METHODS(Claim, obj) {
        READWRITE(obj.block, obj.pubkey, obj.gamma, obj.c, obj.s);
    }

    friend bool operator==(const Claim &a, const Claim &b) {
        return a.block == b.block && a.pubkey == b.pubkey &&
               a.gamma == b.gamma && a.c == b.c && a.s == b.s;
    }
};

/** Serialized size of a claim */
static constexpr size_t CLAIM_SIZE{32 + 33 + 33 + 32 + 32};

/**
 * H = hash-to-curve(public key, block hash): the first x =
 * TaggedHash("LotusNetSize/H", pk || block || counter) (counter one byte,
 * from 0) that is the x coordinate of a point, taken with even y.
 * nullopt only if all 256 counters fail (never in practice).
 */
std::optional<Point> HashToCurve(const Point &pubkey, const BlockHash &block);

/** gamma = sk * H, for H = HashToCurve(this key's public key, block) */
std::optional<Point> GammaFor(const CKey &key, const Point &h);

/** The id carried by gamma: TaggedHash("LotusNetSize/id", gamma), big-endian */
arith_uint256 ClaimId(const Point &gamma);

/** The id as a fraction of 2^256, in [0, 1) */
double IdFraction(const arith_uint256 &id);

/** This key's claim for a block (deterministic). nullopt on failure. */
std::optional<Claim> MakeClaim(const CKey &key, const BlockHash &block);

/**
 * Check a claim's proof. Returns its id if the proof is good: pk and gamma
 * valid compressed points, c and s valid nonzero scalars, and c equal to
 * the challenge recomputed from s*G - c*pk and s*H - c*gamma. Whether the
 * block is one the node tracks is the caller's concern (see Gossip).
 */
std::optional<arith_uint256> VerifyClaim(const Claim &claim);

/** File of the node's key in the data directory */
inline constexpr const char *KEY_FILE_NAME{"netsize_key"};

/**
 * Read the node's network-size key from `path` (64 hex characters), or
 * make one and write it there (mode 0600) if the file does not exist.
 * nullopt and `error` set if the file exists but is not a valid key, or
 * cannot be written.
 */
std::optional<CKey> LoadOrCreateKey(const fs::path &path, std::string &error);

} // namespace netsize

#endif // BITCOIN_NET_NETSIZE_H
