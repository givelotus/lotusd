// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_HEADER_HISTORY_H
#define LOTUS_V2_HEADER_HISTORY_H

#include "tagged_hash.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

// The header history tree: a Merkle tree over the blocks of a chain whose
// every node also carries the work and the last median-time-past of the
// blocks under it. The block at height h commits the root of the tree over
// heights 0 to h - 1, so one recent header commits every ancestor, the work
// behind each of them, and the order of their times.
//
// FORMAT (consensus). All integers are little-endian; H is
// TaggedHash(HashDomain::HeaderHistory, .).
//
//   A node is (hash: 32 bytes, w: u256, mtp: u64). In a preimage a node is
//   hash || w as 32 bytes || mtp as 8 bytes, 72 bytes.
//
//   Leaf j:      hash = H(chain_id || 0x00 || j:u64 || block_id_j)
//                w    = floor(2^256 / (target_j + 1)), the work of block j
//                mtp  = the median-time-past of block j
//   Internal node whose children L and R have height k (0 for two leaves):
//                hash = H(chain_id || 0x01 || k:u8 || L || R)
//                w    = L.w + R.w
//                mtp  = R.mtp
//                valid only if L.mtp <= R.mtp and L.w + R.w < 2^256
//   Internal node whose right child is empty (the tree is padded on the
//   right; which positions are empty follows from the leaf count):
//                hash = H(chain_id || 0x01 || k:u8 || L || 72 zero bytes)
//                w    = L.w
//                mtp  = L.mtp
//   Root of a tree of count leaves, top being its top node (leaf 0 when
//   count is 1):
//                H(chain_id || 0x02 || count:u64 || top)
//   Root of the empty tree (count 0, committed by the genesis block only):
//                32 zero bytes
//
// The tree over count leaves has depth ceil(log2(count)): leaves at height
// 0, the top at that depth, every level padded on the right with empty
// nodes. A node depends only on its two children, so appending a leaf
// changes only the nodes on its path and the tree is built from a frontier
// of at most 64 nodes (HeaderHistoryFrontier), one per set bit of count.
//
// The cumulative work of the chain through block h is top.w of the tree
// block h commits plus the work of block h itself.

namespace lotus::v2 {

using Hash256 = Hash;

inline constexpr Hash256 NULL_HASH{};

// A 256-bit unsigned integer, little-endian.
using HistoryWork = std::array<uint8_t, 32>;

struct HistoryNode {
    Hash256 hash{};
    HistoryWork w{};
    uint64_t mtp{0};

    bool IsEmpty() const noexcept { return *this == HistoryNode{}; }
    bool operator==(const HistoryNode &) const = default;
};

inline constexpr size_t HISTORY_NODE_BYTES = 72;

// out = a + b. False, leaving out untouched, when the sum reaches 2^256.
bool AddHistoryWork(const HistoryWork &a, const HistoryWork &b,
                    HistoryWork &out) noexcept;

struct HeaderHistoryFrontier {
    uint64_t count{0};
    // peaks[k], for each set bit k of count, is the complete subtree of
    // height k that ends at the last leaf covered by the bits above k and k.
    std::array<HistoryNode, 64> peaks{};

    bool operator==(const HeaderHistoryFrontier &) const = default;
    bool operator!=(const HeaderHistoryFrontier &) const = default;
};

struct HeaderInclusionProof {
    uint64_t leaf_height{0};
    uint64_t total_count{0};
    Hash256 block_hash{};
    HistoryWork w{};
    uint64_t mtp{0};
    // One sibling per level, from the leaf's own level up: depth of the tree
    // of total_count leaves.
    std::vector<HistoryNode> siblings;

    bool operator==(const HeaderInclusionProof &) const = default;
    bool operator!=(const HeaderInclusionProof &) const = default;
};

// A proof that a complete node, the one at `level` (height above the
// leaves) and `index` (counted from the left at that level), is in the tree
// of total_count leaves. It covers leaves [index << level, (index + 1) <<
// level).
struct HeaderNodeProof {
    uint8_t level{0};
    uint64_t index{0};
    uint64_t total_count{0};
    HistoryNode node{};
    // One sibling per level from `level` up to the top.
    std::vector<HistoryNode> siblings;

    bool operator==(const HeaderNodeProof &) const = default;
};

Hash256 HeaderLeafHash(std::span<const uint8_t, 32> chain_id, uint64_t height,
                       const Hash256 &block_hash);

HistoryNode HeaderLeafNode(std::span<const uint8_t, 32> chain_id,
                           uint64_t height, const Hash256 &block_hash,
                           const HistoryWork &w, uint64_t mtp);

// The parent of two nodes of height `level`; `right` is null where the tree
// is padded. Nothing when the rules above forbid the node: the times
// decrease or the work overflows.
std::optional<HistoryNode>
HeaderInternalNode(std::span<const uint8_t, 32> chain_id, uint8_t level,
                   const HistoryNode &left, const HistoryNode *right);

// The frontier after appending the block at height prev.count. Nothing when
// the append is invalid (times decrease or work overflows): a block whose
// history cannot be built is an invalid block.
std::optional<HeaderHistoryFrontier>
AppendHeaderToFrontier(std::span<const uint8_t, 32> chain_id,
                       const HeaderHistoryFrontier &prev,
                       const Hash256 &block_hash, const HistoryWork &w,
                       uint64_t mtp);

// The top node of the tree the frontier describes; nothing for the empty
// tree and for a frontier whose peaks cannot be joined.
std::optional<HistoryNode>
HeaderHistoryTop(std::span<const uint8_t, 32> chain_id,
                 const HeaderHistoryFrontier &frontier);

// The root a block commits. 32 zero bytes for the empty tree. Nothing for a
// frontier whose peaks cannot be joined.
std::optional<Hash256>
HeaderHistoryRoot(std::span<const uint8_t, 32> chain_id,
                  const HeaderHistoryFrontier &frontier);

// PROOFS. None of this is consensus; it is what a client holding one recent
// header uses to check claims about that header's ancestors.
//
// What a sampling verifier must check for each sampled block h, given a tip
// header it already trusts to be the claimed chain's tip, the tip's
// history root (opened from the tip's state root with VerifyHistoryOpening
// in sparse_state.h), and for h: its header, its inclusion proof, the
// 32-byte opening of its own state root, and its parent's header and
// inclusion proof:
//
//   1. The header hashes to the proof's block_hash, and its height field is
//      the proof's leaf_height.
//   2. VerifyHeaderInclusionProof succeeds against the tip's history root.
//      This also yields the work of the chain before h (the sum of the left
//      siblings) and enforces time order against every left sibling.
//   3. The leaf's w is the work of the header's bits, decoded canonically
//      (sign bit clear, not zero, not above the network's limit, no other
//      encoding of the same target).
//   4. The header's hash meets the target of its bits.
//   5. The header's time is at most the verifier's clock plus 7200 seconds.
//   6. The parent header is leaf h - 1 (same checks 1 to 3), the header
//      names it as previous block, and the header's bits are what the
//      difficulty rule gives from the parent.
//   7. Prefix: VerifyHistoryPrefix, the tree block h itself committed (root
//      opened from h's own state root, count h) is the left part of the
//      tip's tree. Without it a fabricated block could commit a different
//      past than the one it sits in.
//   8. Ramp: for each level i >= 4 with (h >> i) >= 1, the exact work of
//      blocks [b_i, h), b_i = ((h >> i) - 1) << i, from VerifyHistoryWindow,
//      is at least 99% of LB(D, K), where K = h - b_i, D is the work of h's
//      bits, and
//          LB(D, K) = 6 * D * sum over q = 1..floor(K / 11) of
//                     rho^(-11 q - 10),   rho = 2^(1/1440),
//      the least work K blocks can hold if the difficulty rule was obeyed
//      up to a block of difficulty D.
//   9. The leaf's mtp is not below the mtp of any left sibling on its path
//      (enforced by 2) and the header's time is above the parent leaf's
//      mtp.
//  10. The number of samples is computed from the work the proof itself
//      shows (the sums at the sampled positions), not from a figure the
//      prover states.

// Checks that the leaf is in the tree with this root. On success
// prefix_work_out is the total work of leaves 0 to leaf_height - 1 (the sum
// of the left siblings on the path) and total_work_out that of every leaf.
// A sibling where the tree is padded must be exactly the empty node; any
// other must not be.
bool VerifyHeaderInclusionProof(std::span<const uint8_t, 32> chain_id,
                                const HeaderInclusionProof &proof,
                                const Hash256 &expected_root,
                                HistoryWork &prefix_work_out,
                                HistoryWork &total_work_out);
bool VerifyHeaderInclusionProof(std::span<const uint8_t, 32> chain_id,
                                const HeaderInclusionProof &proof,
                                const Hash256 &expected_root);

bool VerifyHeaderNodeProof(std::span<const uint8_t, 32> chain_id,
                           const HeaderNodeProof &proof,
                           const Hash256 &expected_root);

// The prefix check. `proof` places leaf h in a later tree; its left
// siblings are the frontier of the tree over leaves 0 to h - 1. True when
// the root of that tree is `committed_root`, the history root block h
// itself commits. The caller verifies `proof` against the later root.
bool VerifyHistoryPrefix(std::span<const uint8_t, 32> chain_id,
                         const HeaderInclusionProof &proof,
                         const Hash256 &committed_root);

// The exact work of a window of blocks before h. For level i, the window is
// leaves [b, h) with b = ((h >> i) - 1) << i: the 2^i leaves under the left
// neighbour of h's ancestor at level i, then the leaves between that
// ancestor's left edge and h. `leaf` is h's inclusion proof and
// `left_neighbour` proves the node at (level i, index (h >> i) - 1), both
// in the tree with `expected_root`. On success begin_out is b and
// work_out the sum of the work of leaves b to h - 1. False when h has no
// such neighbour ((h >> i) is zero).
bool VerifyHistoryWindow(std::span<const uint8_t, 32> chain_id,
                         const HeaderInclusionProof &leaf,
                         const HeaderNodeProof &left_neighbour, uint8_t level,
                         const Hash256 &expected_root, uint64_t &begin_out,
                         HistoryWork &work_out);

// count:u64, then the peak of each set bit of count from the lowest, 72
// bytes each.
std::vector<uint8_t> EncodeHeaderHistoryFrontier(
    const HeaderHistoryFrontier &frontier);
bool DecodeHeaderHistoryFrontier(std::span<const uint8_t> bytes,
                                 HeaderHistoryFrontier &out);

// leaf_height:u64 || total_count:u64 || block_hash || w || mtp:u64 ||
// n:u8 || n siblings of 72 bytes.
std::vector<uint8_t> EncodeHeaderInclusionProof(
    const HeaderInclusionProof &proof);
bool DecodeHeaderInclusionProof(std::span<const uint8_t> bytes,
                                HeaderInclusionProof &out);

// The whole tree in memory, for a node that serves proofs. Validation does
// not use it: a validating node keeps only the frontier of each block it
// may build on. It holds every node of every level, 72 bytes each, about
// 144 bytes for each block of the chain, plus the block hashes.
class HeaderHistoryTree {
public:
    HeaderHistoryTree() = default;

    void Clear();
    uint64_t Count() const noexcept { return m_frontier.count; }
    const HeaderHistoryFrontier &GetFrontier() const noexcept {
        return m_frontier;
    }
    bool GetFrontierAt(uint64_t target_count,
                       HeaderHistoryFrontier &out) const;

    // False, changing nothing, when the append is invalid.
    bool Append(std::span<const uint8_t, 32> chain_id,
                const Hash256 &block_hash, const HistoryWork &w,
                uint64_t mtp);
    bool PopBack();

    // 32 zero bytes when there is no such tree.
    Hash256 GetRoot(std::span<const uint8_t, 32> chain_id) const;
    Hash256 GetRootAt(std::span<const uint8_t, 32> chain_id,
                      uint64_t target_count) const;
    Hash256 GetLeafBlockHash(uint64_t height) const;

    bool BuildInclusionProof(std::span<const uint8_t, 32> chain_id,
                             uint64_t height,
                             HeaderInclusionProof &out) const;
    bool BuildInclusionProofAt(std::span<const uint8_t, 32> chain_id,
                               uint64_t height, uint64_t target_count,
                               HeaderInclusionProof &out) const;
    // The node at (level, index) must be complete in the tree of
    // target_count leaves.
    bool BuildNodeProofAt(std::span<const uint8_t, 32> chain_id, uint8_t level,
                          uint64_t index, uint64_t target_count,
                          HeaderNodeProof &out) const;

private:
    // The sibling of the node at (level, index) in the tree of target_count
    // leaves: a stored complete node, the partial right edge, or empty.
    bool SiblingAt(std::span<const uint8_t, 32> chain_id, unsigned level,
                   uint64_t index, uint64_t target_count,
                   HistoryNode &out) const;

    HeaderHistoryFrontier m_frontier{};
    std::vector<Hash256> m_block_hashes;
    std::array<std::vector<HistoryNode>, 64> m_levels{};
};

} // namespace lotus::v2

#endif // LOTUS_V2_HEADER_HISTORY_H
