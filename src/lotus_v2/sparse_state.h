// Copyright (c) 2026 The Lotus developers
#ifndef LOTUS_V2_SPARSE_STATE_H
#define LOTUS_V2_SPARSE_STATE_H

#include "output.h"
#include "tagged_hash.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <vector>

namespace lotus::v2 {

// Internal legacy state coins may carry any spendable ABC script (<=10000).
// Versioned coin provenance includes the fee share and effective expiry.
constexpr uint8_t COIN_ENCODING_VERSION = 2;
constexpr size_t COIN_METADATA_BYTES = 34;
// The bound over all coins, including those holding a legacy output.
constexpr size_t MAX_COIN_BYTES = 10085;
// A coin's outpoint: its transaction id and u32 output index.
constexpr size_t OUTPOINT_BYTES = sizeof(Hash) + sizeof(uint32_t);
// Bytes of the CompactSize encoding of n.
constexpr size_t CompactSizeLength(uint64_t n) {
    return n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9;
}
// The bound over native coins: outpoint, the largest output with its
// CompactSize length, and the metadata suffix. A bound that covers native
// coins alone uses it; one that may include a legacy coin (any spent or
// stored coin: legacy transaction versions are accepted) uses MAX_COIN_BYTES.
constexpr size_t MAX_NATIVE_COIN_BYTES = OUTPOINT_BYTES +
                                         CompactSizeLength(MAX_OUTPUT_BYTES) +
                                         MAX_OUTPUT_BYTES + COIN_METADATA_BYTES;
// The same without a state root.
constexpr size_t MAX_NATIVE_STATELESS_COIN_BYTES =
    MAX_NATIVE_COIN_BYTES - sizeof(Hash);
static_assert(MAX_NATIVE_COIN_BYTES == 298);
static_assert(MAX_NATIVE_COIN_BYTES <= MAX_COIN_BYTES);

// C17a Deterministic Fee-Backed UTXO Expiry & Fee-Capped Cleaning Crew constants.
constexpr uint64_t UTXO_MIN_LIFESPAN_BLOCKS = 131400;      // ~3 months at 1-min blocks
constexpr uint64_t UTXO_MAX_LIFESPAN_BLOCKS = 21024000;    // ~40 years at 1-min blocks (ordinary cap & coinbase lifespan)
constexpr uint64_t UTXO_RENT_ATOMS_PER_BLOCK = 1;          // 1 atom (10^-8 XPI) per block of lifespan extension
constexpr size_t MAX_EXPIRY_SWEEPS_PER_BLOCK = 1024;       // Hard cap on expired UTXO sweeps per block
constexpr uint64_t CLEANING_CREW_BASE_REWARD_ATOMS = 2000; // 2,000 atoms per swept expired UTXO (capped by block fees)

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
    uint64_t fee_per_output{};
    uint64_t expiration_height{};
};

using CoinEntry = Coin;

constexpr uint64_t ComputeTxFeePerSpendableOutput(uint64_t total_fee_atoms,
                                                  size_t spendable_output_count) {
    return spendable_output_count == 0
               ? 0
               : total_fee_atoms / static_cast<uint64_t>(spendable_output_count);
}

constexpr uint64_t ComputeUtxoLifespanBlocks(bool coinbase,
                                             uint64_t fee_per_output = 0) {
    if (coinbase) {
        return UTXO_MAX_LIFESPAN_BLOCKS;
    }
    const uint64_t extension = fee_per_output / UTXO_RENT_ATOMS_PER_BLOCK;
    if (extension >= UTXO_MAX_LIFESPAN_BLOCKS - UTXO_MIN_LIFESPAN_BLOCKS) {
        return UTXO_MAX_LIFESPAN_BLOCKS;
    }
    return UTXO_MIN_LIFESPAN_BLOCKS + extension;
}

constexpr uint64_t ComputeUtxoExpirationHeight(uint64_t creation_height,
                                               bool coinbase,
                                               uint64_t fee_per_output = 0) {
    const uint64_t lifespan = ComputeUtxoLifespanBlocks(coinbase, fee_per_output);
    if (creation_height > std::numeric_limits<uint64_t>::max() - lifespan) {
        return std::numeric_limits<uint64_t>::max();
    }
    return creation_height + lifespan;
}

constexpr uint64_t ComputeUtxoLifespanBlocks(const Coin &coin) {
    return ComputeUtxoLifespanBlocks(coin.coinbase, coin.fee_per_output);
}

constexpr uint64_t ComputeUtxoExpirationHeight(const Coin &coin) {
    if (coin.expiration_height != 0) {
        return coin.expiration_height;
    }
    return ComputeUtxoExpirationHeight(coin.creation_height, coin.coinbase,
                                       coin.fee_per_output);
}

constexpr bool IsUtxoExpired(const Coin &coin, uint64_t block_height) {
    return block_height >= ComputeUtxoExpirationHeight(coin);
}

constexpr uint64_t ComputeCleaningCrewBounty(size_t swept_count,
                                             uint64_t total_block_fees_atoms) {
    const uint64_t capped_count = std::min<uint64_t>(
        static_cast<uint64_t>(swept_count), MAX_EXPIRY_SWEEPS_PER_BLOCK);
    const uint64_t uncapped = capped_count * CLEANING_CREW_BASE_REWARD_ATOMS;
    return std::min(uncapped, total_block_fees_atoms / 2);
}

struct ExpirySweepResult {
    std::vector<Coin> swept_coins;
    uint64_t swept_count{};
    uint64_t burned_value_atoms{};
    uint64_t cleaning_crew_bounty_atoms{};
};

// Coin output grammar is checked by the P01 Output codec. Burn outputs reject.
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
    std::vector<Coin> CollectExpiredCoins(
        uint64_t block_height,
        size_t max_sweeps = MAX_EXPIRY_SWEEPS_PER_BLOCK) const;
    ExpirySweepResult SweepExpired(
        uint64_t block_height, uint64_t total_block_fees_atoms = 0,
        size_t max_sweeps = MAX_EXPIRY_SWEEPS_PER_BLOCK);
    Hash Root() const;
    CoinProof Prove(const Outpoint &query) const;
    size_t Size() const { return coins_.size(); }
    const std::vector<Coin> &Coins() const { return coins_; }

private:
    std::vector<Coin> coins_;
};

// 128-bit atoms: the bootstrap reserve of the moving-reference profiles
// starts above 2^64.
using MonetaryReserve = unsigned __int128;
// Carried average of per-block work scaled by 2^ref_shift: LE unsigned u288.
using ReferenceWork = std::array<uint8_t, 36>;

inline constexpr size_t FIXED_REFERENCE_MONETARY_BYTES = 56;
inline constexpr size_t MOVING_REFERENCE_MONETARY_BYTES = 100;

// The core monetary record. Two layouts, selected by ref_work_acc:
//   all-zero ref_work_acc (tail formula version 1, the development profile):
//     reserve:u64 || tail:u64 || prev_work:u256 || ema:u64, 56 bytes;
//   non-zero ref_work_acc (tail formula version 2, the moving reference):
//     reserve:u128 || tail:u64 || prev_work:u256 || ref_work_acc:u288 ||
//     ema:u64, 100 bytes.
// A version 2 accumulator is never zero, so the field also names the layout.
struct MonetaryState {
    MonetaryReserve bootstrap_reserve{};
    uint64_t tail_subsidy{};
    Hash prev_work{}; // LE unsigned u256.
    uint64_t ema_block_cost{};
    Hash history_root{};
    ReferenceWork ref_work_acc{};

    bool HasMovingReference() const noexcept {
        return ref_work_acc != ReferenceWork{};
    }
    bool operator==(const MonetaryState &) const noexcept = default;
};

// Encoded core record: 56 or 100 bytes, held inline.
class MonetaryBytes {
public:
    using value_type = uint8_t;
    using const_iterator = const uint8_t *;
    MonetaryBytes() noexcept = default;
    explicit MonetaryBytes(std::span<const uint8_t> bytes);
    const uint8_t *data() const noexcept { return bytes_.data(); }
    uint8_t *data() noexcept { return bytes_.data(); }
    size_t size() const noexcept { return size_; }
    const uint8_t *begin() const noexcept { return bytes_.data(); }
    const uint8_t *end() const noexcept { return bytes_.data() + size_; }
    uint8_t operator[](size_t i) const noexcept { return bytes_[i]; }
    uint8_t &operator[](size_t i) noexcept { return bytes_[i]; }
    void fill(uint8_t value) noexcept {
        std::fill(bytes_.begin(), bytes_.begin() + size_, value);
    }
    bool operator==(const MonetaryBytes &other) const noexcept {
        return size_ == other.size_ &&
               std::equal(begin(), end(), other.begin());
    }

private:
    friend MonetaryBytes EncodeMonetaryState(const MonetaryState &state);
    std::array<uint8_t, MOVING_REFERENCE_MONETARY_BYTES> bytes_{};
    size_t size_{FIXED_REFERENCE_MONETARY_BYTES};
};

inline bool IsMonetaryRecordSize(size_t size) noexcept {
    return size == FIXED_REFERENCE_MONETARY_BYTES ||
           size == MOVING_REFERENCE_MONETARY_BYTES;
}

// Throws std::invalid_argument when a version 1 record's reserve exceeds u64.
MonetaryBytes EncodeMonetaryState(const MonetaryState &state);
// The bytes a block commits for its monetary state, as StateRoot hashes them:
// the core record followed by the 32-byte header history root. A
// moving-reference state always carries the root (zero at genesis), so its
// committed form is 132 bytes at every height. A fixed-reference state
// carries it only once it is non-zero (56 or 88 bytes).
std::vector<uint8_t> EncodeCommittedMonetaryState(const MonetaryState &state);
// Accepts the committed form, and the core record (56 or 100 bytes) alone,
// which decodes with a zero history root. DecodeMonetaryState inverts
// EncodeCommittedMonetaryState.
MonetaryState DecodeMonetaryState(const std::vector<uint8_t> &wire);
Hash StateRoot(const ChainId &chain_id, uint64_t height,
               const Hash &utxo_root, const MonetaryState &state);

} // namespace lotus::v2
#endif
