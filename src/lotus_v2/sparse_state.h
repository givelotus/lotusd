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
#include <stdexcept>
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

// A coin's lifespan, per network. An ordinary coin lives min_blocks plus one
// block for every rent_atoms_per_block atoms of its creating transaction's
// fee share, up to max_blocks; a coinbase coin lives max_blocks. The values
// are fixed for a network when it is compiled, like its other consensus
// parameters, and no option changes them.
struct UtxoLifespanParams {
    uint64_t min_blocks;
    uint64_t max_blocks;
    uint64_t rent_atoms_per_block;
    bool operator==(const UtxoLifespanParams &) const = default;
};
// Mainnet and testnet, whose blocks are 120 seconds apart: at least 262,980
// blocks (365.25 days), at most 21,024,000 blocks (29,200 days, about 80
// years), and one more block for each atom of fee share.
inline constexpr UtxoLifespanParams MAIN_UTXO_LIFESPAN{262980, 21024000, 1};
// Regtest: short enough for a test to mine past a coin's expiry.
inline constexpr UtxoLifespanParams REGTEST_UTXO_LIFESPAN{1000, 21024000, 1};
// The lifespan parameters of the selected network (mainnet's until one is
// selected). SetUtxoLifespan throws std::invalid_argument unless
// 1 <= min_blocks <= max_blocks and rent_atoms_per_block >= 1.
const UtxoLifespanParams &UtxoLifespan() noexcept;
void SetUtxoLifespan(const UtxoLifespanParams &params);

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

// Rent: what a coin pays for each block of lifespan beyond the minimum, in
// atoms times 2^INDEXED_RENT_SHIFT, so the rate keeps 32 bits below one atom
// and does not round to zero as the index falls. It is derived from the
// committed monetary state of the parent of the block that creates the coin
// (IndexedRentPerBlock in monetary.h), so it follows the chain's index; a
// coin's expiry is fixed when the coin is created and later rates do not
// move it. A rate too large for 128 bits is held at the largest value, which
// buys no block for any 64-bit fee share, as the exact rate would.
inline constexpr uint32_t INDEXED_RENT_SHIFT = 32;
struct RentRate {
    unsigned __int128 per_block{};
    bool operator==(const RentRate &) const = default;
};

// The rate of a network that has no index, and the rate every indexed
// network has at its launch state: rent_atoms_per_block atoms per block.
constexpr RentRate FlatRentRate(const UtxoLifespanParams &params) {
    return {static_cast<unsigned __int128>(params.rent_atoms_per_block)
            << INDEXED_RENT_SHIFT};
}

// Blocks of lifespan that `atoms` buy one coin at that rent:
//   floor(atoms * 2^INDEXED_RENT_SHIFT / rate.per_block),
// rounded down, UINT64_MAX when it does not fit. Exact for every 64-bit
// amount. Throws std::invalid_argument for a zero rate.
constexpr uint64_t IndexedRentLifetime(uint64_t atoms, const RentRate &rate) {
    using Wide = unsigned __int128;
    if (rate.per_block == 0) {
        throw std::invalid_argument("zero rent rate");
    }
    const Wide blocks = (Wide(atoms) << INDEXED_RENT_SHIFT) / rate.per_block;
    return blocks > std::numeric_limits<uint64_t>::max()
               ? std::numeric_limits<uint64_t>::max()
               : static_cast<uint64_t>(blocks);
}

constexpr uint64_t ComputeUtxoLifespanBlocks(const UtxoLifespanParams &params,
                                             bool coinbase,
                                             uint64_t fee_per_output,
                                             const RentRate &rate) {
    if (coinbase) {
        return params.max_blocks;
    }
    const uint64_t extension = IndexedRentLifetime(fee_per_output, rate);
    if (extension >= params.max_blocks - params.min_blocks) {
        return params.max_blocks;
    }
    return params.min_blocks + extension;
}

inline uint64_t ComputeUtxoExpirationHeight(uint64_t creation_height,
                                            bool coinbase,
                                            uint64_t fee_per_output,
                                            const RentRate &rate) {
    const uint64_t lifespan = ComputeUtxoLifespanBlocks(
        UtxoLifespan(), coinbase, fee_per_output, rate);
    if (creation_height > std::numeric_limits<uint64_t>::max() - lifespan) {
        return std::numeric_limits<uint64_t>::max();
    }
    return creation_height + lifespan;
}

// For a coin record that carries no expiry height (test fixtures): the
// expiry at the flat rate. Every coin a block or the mempool creates gets its
// expiry from ComputeCoinTerms and never comes this way.
inline uint64_t ComputeUtxoExpirationHeight(uint64_t creation_height,
                                            bool coinbase,
                                            uint64_t fee_per_output = 0) {
    return ComputeUtxoExpirationHeight(creation_height, coinbase,
                                       fee_per_output,
                                       FlatRentRate(UtxoLifespan()));
}

// What a transaction's fee buys each coin it creates. Every coin of one
// transaction gets the same terms.
struct CoinTerms {
    uint64_t fee_per_output{};
    uint64_t expiration_height{};
};

// The one place a new coin's fee share and expiration height are computed.
// fee_atoms is the creating transaction's fee: its native inputs less all of
// its native outputs, burn outputs included among the outputs, so burned
// value buys no lifespan. coin_count is the number of coins the transaction
// creates (its outputs that are not burns). A coinbase pays no fee. rate is
// the rent rate of the block that creates the coin.
inline CoinTerms ComputeCoinTerms(uint64_t creation_height, bool coinbase,
                                  uint64_t fee_atoms, size_t coin_count,
                                  const RentRate &rate) {
    const uint64_t fee_per_output =
        coinbase ? 0 : ComputeTxFeePerSpendableOutput(fee_atoms, coin_count);
    return {fee_per_output,
            ComputeUtxoExpirationHeight(creation_height, coinbase,
                                        fee_per_output, rate)};
}

inline uint64_t ComputeUtxoExpirationHeight(const Coin &coin) {
    if (coin.expiration_height != 0) {
        return coin.expiration_height;
    }
    return ComputeUtxoExpirationHeight(coin.creation_height, coin.coinbase,
                                       coin.fee_per_output);
}

inline bool IsUtxoExpired(const Coin &coin, uint64_t block_height) {
    return block_height >= ComputeUtxoExpirationHeight(coin);
}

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
inline constexpr size_t MOVING_REFERENCE_MONETARY_BYTES = 92;

// The core monetary record. Two layouts, selected by ref_work_acc:
//   all-zero ref_work_acc (tail formula version 1, the development profile):
//     reserve:u64 || tail:u64 || prev_work:u256 || ema:u64, 56 bytes;
//   non-zero ref_work_acc (tail formula version 2, the launch profiles):
//     reserve:u128 || tail:u64 || prev_work:u256 || ref_work_acc:u288,
//     92 bytes.
// A version 2 accumulator is never zero, so the field also names the layout.
// The record is hashed into every state root, so it holds only what a rule
// reads. ema_block_cost, the average of block cost the development profile's
// burn floor reads, is in the 56-byte record alone: a version 2 state keeps
// it zero and its record has no such field.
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

// Encoded core record: 56 or 92 bytes, held inline.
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
// The monetary state with its header history root, as it is stored and
// sent: the core record followed by the 32-byte root. A moving-reference
// state always carries the root (zero at genesis), 132 bytes. A
// fixed-reference state carries it only once it is non-zero (56 or 88
// bytes). StateRoot does not hash these bytes: it hashes the record and the
// root in two steps.
std::vector<uint8_t> EncodeCommittedMonetaryState(const MonetaryState &state);
// Accepts the committed form, and the core record (56 or 100 bytes) alone,
// which decodes with a zero history root. DecodeMonetaryState inverts
// EncodeCommittedMonetaryState.
MonetaryState DecodeMonetaryState(const std::vector<uint8_t> &wire);

// The state root a block header commits, in two steps so that the header
// history root can be opened from it with 32 bytes and nothing else of the
// state. H is TaggedHash(HashDomain::State, .):
//
//   core       = H(0x01 || utxo_root || len || record)
//   state_root = H(0x00 || chain_id || height:u64 LE || core || history_root)
//
// record is the monetary record (EncodeMonetaryState: 56 or 100 bytes) and
// len its length as one byte. history_root is the root of the header
// history tree over the block's ancestors (header_history.h). The rule has
// no exception: the genesis block has no ancestors and commits the root of
// the empty tree, 32 zero bytes.
Hash StateCore(const Hash &utxo_root, const MonetaryState &state);
Hash StateRootFromCore(const ChainId &chain_id, uint64_t height,
                       const Hash &core, const Hash &history_root);
// StateRootFromCore of StateCore(utxo_root, state) and state.history_root.
Hash StateRoot(const ChainId &chain_id, uint64_t height,
               const Hash &utxo_root, const MonetaryState &state);
// The opening of a header's history root: true when a block at this height
// with this state root commits history_root. `core` is the 32-byte opening.
bool VerifyHistoryOpening(const ChainId &chain_id, uint64_t height,
                          const Hash &state_root, const Hash &core,
                          const Hash &history_root);

} // namespace lotus::v2
#endif
