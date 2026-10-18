// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_SPARSE_STATE_H
#define LOTUS_V2_SPARSE_STATE_H

#include "output.h"
#include "tagged_hash.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace lotus::v2 {

// Internal legacy state coins may carry any spendable ABC script (<=10000).
constexpr size_t MAX_COIN_BYTES = 10068;

struct Outpoint {
    Hash tx_id{};
    uint32_t index{};
    bool operator==(const Outpoint &) const = default;
};

struct OutpointLess {
    bool operator()(const Outpoint &a, const Outpoint &b) const {
        return a.tx_id != b.tx_id ? a.tx_id < b.tx_id : a.index < b.index;
    }
};

struct Coin {
    Outpoint outpoint;
    Output output;
    uint64_t creation_height{};
    uint64_t creation_parent_mtp{};
    bool coinbase{};
};

// Coin output grammar is checked by the Output codec. Burn outputs reject.
bool EncodeCoin(const Coin &coin, std::vector<uint8_t> &encoded);
bool DecodeCoinBytes(std::span<const uint8_t> encoded, Coin &coin);
Hash OutpointKey(const Outpoint &outpoint);
Hash EmptyUtxoRoot();
bool UtxoLeaf(const Coin &coin, Hash &out);
// The node splitting at `depth` whose keys share `prefix` (their bits below
// `depth`; every bit at or above `depth` must be zero). Rejects depth >= 256
// or a noncanonical prefix without changing `out`.
bool UtxoNode(uint16_t depth, const Hash &prefix, const Hash &left, const Hash &right,
              Hash &out);


// Empty: the tree is empty. Present: the queried coin. OtherLeaf: another
// coin ends the query's walk. Divergent: a node whose prefix the query's key
// leaves ends the walk.
enum class ProofPresence : uint8_t { Empty = 0, Present = 1, OtherLeaf = 2, Divergent = 3 };
struct UtxoProofNode {
    uint16_t depth{};
    Hash prefix{};
    Hash left{};
    Hash right{};
    bool operator==(const UtxoProofNode &) const = default;
};
struct CoinProof {
    ProofPresence presence{};
    std::optional<Coin> coin;          // Present and OtherLeaf.
    std::optional<UtxoProofNode> node; // Divergent.
    Hash bitmap{}; // Bit d marks a node splitting at depth d on the walk.
    std::vector<Hash> siblings; // Deepest sibling first.
};

// Interior nodes of the UTXO tree exist only where two non-empty subtrees
// split. A subtree is described to its parent by its digest, its split depth
// (UTXO_LEAF_DEPTH for a single coin) and the key of any coin in it; the keys
// of a subtree agree on every bit below its split depth.
constexpr uint16_t UTXO_LEAF_DEPTH = 256;
struct UtxoSubtree {
    Hash digest{};
    Hash key{};
    uint16_t depth{UTXO_LEAF_DEPTH};
};
// Bits of `key` below `depth`; bits depth .. 255 are zero.
Hash KeyPrefix(const Hash &key, unsigned depth);
// Lowest bit index at which a and b differ, or 256 when they are equal.
unsigned FirstDifferentBit(const Hash &a, const Hash &b);
// Digest of the node splitting at `depth` (< 256) into two non-empty
// subtrees, `left` holding the keys whose bit `depth` is 0. `node_key` is any
// key in the node's subtree (only its bits below `depth` are used).
Hash UtxoJoin(unsigned depth, const Hash &node_key, const UtxoSubtree &left,
              const UtxoSubtree &right);
// The hash standing for `subtree` as the root of the keys sharing its bits
// below `depth` (<= subtree.depth): the tree root for depth 0, a proof
// sibling at split d for depth d + 1, a shard root for the shard's depth.
Hash UtxoSubtreeRoot(unsigned depth, const UtxoSubtree &subtree);
// The tree root given its top subtree; nullptr for the empty tree.
Hash UtxoTopRoot(const UtxoSubtree *top);
// Terminal of an absence proof whose query key leaves `node`'s prefix at
// bit `bit` (< node.depth). `left` and `right` are node's children. Sets
// presence, clears the coin and fills the terminal node (its depth, prefix
// and both child digests); the bitmap and siblings are the caller's.
void UtxoDivergence(CoinProof &proof, unsigned bit, const UtxoSubtree &node,
                    const UtxoSubtree &left, const UtxoSubtree &right);

// Typed proof verifier. Wire framing and consensus context are separate.
bool VerifyCoinProof(const Outpoint &query, const CoinProof &proof,
                     const Hash &expected_root);

// Bounded scalar reference model, not a database or incremental production
// index. Every operation recomputes its root from the complete coin set.
class UtxoSet {
public:
    bool Insert(const Coin &coin); // Reject duplicate outpoint or occupied key.
    bool Erase(const Outpoint &outpoint);
    const Coin *Find(const Outpoint &outpoint) const;
    Hash Root() const;
    CoinProof Prove(const Outpoint &query) const;
    size_t Size() const { return coins_.size(); }
    const std::vector<Coin> &Coins() const { return coins_; }

private:
    std::vector<Coin> coins_;
};

struct MonetaryState {
    uint64_t bootstrap_reserve{};
    uint64_t tail_subsidy{};
    Hash prev_work{}; // LE unsigned u256.
    uint64_t ema_block_cost{};
};
std::array<uint8_t, 56> EncodeMonetaryState(const MonetaryState &state);
MonetaryState DecodeMonetaryState(const std::vector<uint8_t> &wire);
Hash StateRoot(const ChainId &chain_id, uint64_t height,
               const Hash &utxo_root, const MonetaryState &state);

} // namespace lotus::v2
#endif
