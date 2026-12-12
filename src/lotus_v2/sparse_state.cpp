#include "sparse_state.h"

#include "tagged_hash.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <stdexcept>
#include <string>

namespace lotus::v2 {
namespace {
UtxoLifespanParams g_utxo_lifespan{MAIN_UTXO_LIFESPAN};
} // namespace

const UtxoLifespanParams &UtxoLifespan() noexcept { return g_utxo_lifespan; }

void SetUtxoLifespan(const UtxoLifespanParams &params) {
    if (params.min_blocks < 1 || params.max_blocks < params.min_blocks ||
        params.rent_atoms_per_block < 1) {
        throw std::invalid_argument("UTXO lifespan parameters out of range");
    }
    g_utxo_lifespan = params;
}

namespace {
template <size_t N> void PutLE(std::array<uint8_t, N> &out, size_t at,
                              uint64_t value, unsigned width) {
    for (unsigned i = 0; i < width; ++i) out[at + i] = static_cast<uint8_t>(value >> (8 * i));
}

void PutCompactSize(std::vector<uint8_t> &out, uint64_t n) {
    if (n < 253) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        out.push_back(253);
        for (unsigned i = 0; i < 2; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    } else if (n <= 0xffffffffU) {
        out.push_back(254);
        for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    } else {
        out.push_back(255);
        for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
    }
}

bool KeyBit(const Hash &key, unsigned depth) {
    return (key[depth / 8] >> (depth % 8)) & 1;
}

void SetBit(Hash &bitmap, unsigned depth) { bitmap[depth / 8] |= uint8_t{1} << (depth % 8); }
bool GetBit(const Hash &bitmap, unsigned depth) { return (bitmap[depth / 8] >> (depth % 8)) & 1; }

Hash NodeHash(unsigned depth, const Hash &prefix, const Hash &left, const Hash &right) {
    assert(depth < 256);
    std::array<uint8_t, 99> input{};
    input[0] = 3;
    input[1] = static_cast<uint8_t>(depth);
    input[2] = static_cast<uint8_t>(depth >> 8);
    std::copy(prefix.begin(), prefix.end(), input.begin() + 3);
    std::copy(left.begin(), left.end(), input.begin() + 35);
    std::copy(right.begin(), right.end(), input.begin() + 67);
    return TaggedHash(HashDomain::Utxo, input);
}

Hash Prefix(const Hash &key, unsigned depth) {
    Hash out{};
    for (unsigned d = 0; d < depth; ++d) {
        if (KeyBit(key, d)) out[d / 8] |= uint8_t{1} << (d % 8);
    }
    return out;
}

struct Entry {
    Hash key;
    const Coin *coin;
};

// Reference recursion over the definition: a node at the lowest bit where
// the keys differ, nothing for a single-child level. Independent of the
// incremental helpers below.
unsigned SplitDepth(const std::vector<Entry> &entries) {
    for (unsigned d = 0; d < 256; ++d) {
        for (const Entry &entry : entries) {
            if (KeyBit(entry.key, d) != KeyBit(entries[0].key, d)) return d;
        }
    }
    assert(false); // Insertion rejects equal keys.
    return 256;
}

Hash RootOf(const std::vector<Entry> &entries) {
    if (entries.empty()) return EmptyUtxoRoot();
    if (entries.size() == 1) {
        Hash result;
        const bool valid = UtxoLeaf(*entries[0].coin, result);
        assert(valid);
        (void)valid;
        return result;
    }
    const unsigned depth = SplitDepth(entries);
    std::vector<Entry> left, right;
    for (const Entry &entry : entries) {
        (KeyBit(entry.key, depth) ? right : left).push_back(entry);
    }
    return NodeHash(depth, Prefix(entries[0].key, depth), RootOf(left), RootOf(right));
}

std::vector<Entry> Entries(const std::vector<Coin> &coins) {
    std::vector<Entry> entries;
    entries.reserve(coins.size());
    for (const Coin &coin : coins) entries.push_back({OutpointKey(coin.outpoint), &coin});
    return entries;
}

void ProveAt(const std::vector<Entry> &entries, const Outpoint &query,
             const Hash &query_key, CoinProof &proof) {
    if (entries.empty()) {
        proof.presence = ProofPresence::Empty;
        return;
    }
    if (entries.size() == 1) {
        proof.coin = *entries[0].coin;
        proof.presence = entries[0].coin->outpoint == query
                             ? ProofPresence::Present : ProofPresence::OtherLeaf;
        return;
    }
    const unsigned depth = SplitDepth(entries);
    std::vector<Entry> left, right;
    for (const Entry &entry : entries) {
        (KeyBit(entry.key, depth) ? right : left).push_back(entry);
    }
    const Hash prefix = Prefix(entries[0].key, depth);
    if (Prefix(query_key, depth) != prefix) {
        proof.presence = ProofPresence::Divergent;
        proof.node = UtxoProofNode{static_cast<uint16_t>(depth), prefix, RootOf(left),
                                   RootOf(right)};
        return;
    }
    const bool bit = KeyBit(query_key, depth);
    ProveAt(bit ? right : left, query, query_key, proof);
    SetBit(proof.bitmap, depth);
    proof.siblings.push_back(RootOf(bit ? left : right));
}
} // namespace

bool EncodeCoin(const Coin &coin, std::vector<uint8_t> &encoded) {
    if (coin.output.IsBurn()) return false;
    std::vector<uint8_t> output;
    std::string error;
    // A legacy coin is recorded with its LegacyCoinWire (0x80 discriminator).
    if (!EncodeCoinOutput(coin.output, output, error)) return false;
    std::vector<uint8_t> result;
    result.reserve(36 + 9 + output.size() + COIN_METADATA_BYTES);
    result.insert(result.end(), coin.outpoint.tx_id.begin(), coin.outpoint.tx_id.end());
    for (unsigned i = 0; i < 4; ++i) result.push_back(static_cast<uint8_t>(coin.outpoint.index >> (8 * i)));
    PutCompactSize(result, output.size());
    result.insert(result.end(), output.begin(), output.end());
    for (unsigned i = 0; i < 8; ++i) result.push_back(static_cast<uint8_t>(coin.creation_height >> (8 * i)));
    for (unsigned i = 0; i < 8; ++i) result.push_back(static_cast<uint8_t>(coin.creation_parent_mtp >> (8 * i)));
    result.push_back(coin.coinbase ? 1 : 0);
    result.push_back(COIN_ENCODING_VERSION);
    for (unsigned i = 0; i < 8; ++i) result.push_back(uint8_t(coin.fee_per_output >> (8 * i)));
    const uint64_t expiry = ComputeUtxoExpirationHeight(coin);
    for (unsigned i = 0; i < 8; ++i) result.push_back(uint8_t(expiry >> (8 * i)));
    if (result.size() > MAX_COIN_BYTES) return false;
    encoded = std::move(result);
    return true;
}

bool DecodeCoinBytes(std::span<const uint8_t> encoded, Coin &out) {
    if (encoded.size() < 36 + 1 + COIN_METADATA_BYTES || encoded.size() > MAX_COIN_BYTES) {
        return false;
    }
    Coin coin;
    std::copy_n(encoded.data(), 32, coin.outpoint.tx_id.begin());
    coin.outpoint.index = uint32_t(encoded[32]) |
                          (uint32_t(encoded[33]) << 8) |
                          (uint32_t(encoded[34]) << 16) |
                          (uint32_t(encoded[35]) << 24);
    size_t pos = 36;
    uint64_t out_len = 0;
    const uint8_t lead = encoded[pos++];
    if (lead < 253) {
        out_len = lead;
    } else {
        const unsigned width = lead == 253 ? 2 : lead == 254 ? 4 : 8;
        if (pos + width > encoded.size()) return false;
        for (unsigned i = 0; i < width; ++i) {
            out_len |= uint64_t(encoded[pos++]) << (8 * i);
        }
    }
    if (out_len > encoded.size() - pos || encoded.size() - pos - out_len != COIN_METADATA_BYTES) return false;
    std::string error;
    if (!DecodeCoinOutput(std::vector<uint8_t>(encoded.begin() + pos,
                                               encoded.begin() + pos + out_len),
                          coin.output, error)) {
        return false;
    }
    pos += static_cast<size_t>(out_len);
    coin.creation_height = 0;
    coin.creation_parent_mtp = 0;
    for (unsigned i = 0; i < 8; ++i) {
        coin.creation_height |= uint64_t(encoded[pos + i]) << (8 * i);
        coin.creation_parent_mtp |= uint64_t(encoded[pos + 8 + i]) << (8 * i);
    }
    const uint8_t cb_flag = encoded[pos + 16];
    if (cb_flag > 1) return false;
    coin.coinbase = (cb_flag == 1);
    if (encoded[pos + 17] != COIN_ENCODING_VERSION) return false;
    for (unsigned i = 0; i < 8; ++i) {
        coin.fee_per_output |= uint64_t(encoded[pos + 18 + i]) << (8 * i);
        coin.expiration_height |= uint64_t(encoded[pos + 26 + i]) << (8 * i);
    }
    std::vector<uint8_t> roundtrip;
    if (!EncodeCoin(coin, roundtrip) || roundtrip.size() != encoded.size() ||
        !std::equal(roundtrip.begin(), roundtrip.end(), encoded.begin())) {
        return false;
    }
    out = std::move(coin);
    return true;
}

Hash OutpointKey(const Outpoint &outpoint) {
    Hash key = outpoint.tx_id;
    for (unsigned i = 0; i < 4; ++i) {
        key[28 + i] ^= static_cast<uint8_t>(outpoint.index >> (8 * i));
    }
    return key;
}

Hash EmptyUtxoRoot() {
    static const Hash kEmpty =
        TaggedHash(HashDomain::Utxo, std::array<uint8_t, 1>{2});
    return kEmpty;
}

bool UtxoLeaf(const Coin &coin, Hash &out) {
    std::vector<uint8_t> serialized;
    serialized.reserve(128);
    if (!EncodeCoin(coin, serialized)) return false;
    const Hash key = OutpointKey(coin.outpoint);
    if (serialized.size() < 253) {
        std::array<uint8_t, 1 + 32 + 1 + 252> stack_buf{};
        stack_buf[0] = 0;
        std::memcpy(stack_buf.data() + 1, key.data(), 32);
        stack_buf[33] = static_cast<uint8_t>(serialized.size());
        std::memcpy(stack_buf.data() + 34, serialized.data(), serialized.size());
        out = TaggedHash(HashDomain::Utxo,
                         std::span<const uint8_t>(stack_buf.data(),
                                                  34 + serialized.size()));
        return true;
    }
    std::vector<uint8_t> input;
    input.reserve(1 + 32 + 9 + serialized.size());
    input.push_back(0);
    input.insert(input.end(), key.begin(), key.end());
    PutCompactSize(input, serialized.size());
    input.insert(input.end(), serialized.begin(), serialized.end());
    out = TaggedHash(HashDomain::Utxo, input);
    return true;
}

bool UtxoNode(uint16_t depth, const Hash &prefix, const Hash &left, const Hash &right,
              Hash &out) {
    if (depth >= 256 || Prefix(prefix, depth) != prefix) return false;
    out = NodeHash(depth, prefix, left, right);
    return true;
}

Hash KeyPrefix(const Hash &key, unsigned depth) {
    assert(depth <= 256);
    Hash out{};
    const unsigned whole = depth / 8;
    std::copy(key.begin(), key.begin() + whole, out.begin());
    if (depth % 8) out[whole] = key[whole] & static_cast<uint8_t>((1u << (depth % 8)) - 1);
    return out;
}

unsigned FirstDifferentBit(const Hash &a, const Hash &b) {
    for (unsigned i = 0; i < 32; ++i) {
        const uint8_t x = a[i] ^ b[i];
        if (x) return 8 * i + static_cast<unsigned>(__builtin_ctz(x));
    }
    return 256;
}

Hash UtxoJoin(unsigned depth, const Hash &node_key, const UtxoSubtree &left,
              const UtxoSubtree &right) {
    assert(depth < 256 && depth < left.depth && depth < right.depth);
    return NodeHash(depth, KeyPrefix(node_key, depth), left.digest, right.digest);
}

Hash UtxoTopRoot(const UtxoSubtree *top) {
    return top ? top->digest : EmptyUtxoRoot();
}

Hash UtxoSubtreeRoot(unsigned, const UtxoSubtree &subtree) {
    return subtree.digest;
}

void UtxoDivergence(CoinProof &proof, unsigned bit, const UtxoSubtree &node,
                    const UtxoSubtree &left, const UtxoSubtree &right) {
    assert(bit < node.depth);
    (void)bit;
    proof.presence = ProofPresence::Divergent;
    proof.coin.reset();
    proof.node = UtxoProofNode{node.depth, KeyPrefix(node.key, node.depth), left.digest,
                               right.digest};
}

bool UtxoSet::Insert(const Coin &coin) {
    Hash ignored;
    if (!UtxoLeaf(coin, ignored)) return false;
    const Hash key = OutpointKey(coin.outpoint);
    for (const Coin &existing : coins_) {
        if (existing.outpoint == coin.outpoint || OutpointKey(existing.outpoint) == key) return false;
    }
    Coin stored = coin;
    if (stored.expiration_height == 0) {
        stored.expiration_height = ComputeUtxoExpirationHeight(
            stored.creation_height, stored.coinbase, stored.fee_per_output);
    }
    coins_.push_back(std::move(stored));
    return true;
}

bool UtxoSet::Erase(const Outpoint &outpoint) {
    auto it = std::find_if(coins_.begin(), coins_.end(),
                           [&](const Coin &coin) { return coin.outpoint == outpoint; });
    if (it == coins_.end()) return false;
    coins_.erase(it);
    return true;
}

const Coin *UtxoSet::Find(const Outpoint &outpoint) const {
    auto it = std::find_if(coins_.begin(), coins_.end(),
                           [&](const Coin &coin) { return coin.outpoint == outpoint; });
    return it == coins_.end() ? nullptr : &(*it);
}

Hash UtxoSet::Root() const { return RootOf(Entries(coins_)); }

CoinProof UtxoSet::Prove(const Outpoint &query) const {
    CoinProof proof;
    ProveAt(Entries(coins_), query, OutpointKey(query), proof);
    return proof;
}

bool VerifyCoinProof(const Outpoint &query, const CoinProof &proof,
                     const Hash &expected_root) {
    const uint8_t presence = static_cast<uint8_t>(proof.presence);
    if (presence > 3) return false;
    if (proof.coin.has_value() != (presence == 1 || presence == 2)) return false;
    if (proof.node.has_value() != (presence == 3)) return false;
    int highest = -1;
    size_t count = 0;
    for (unsigned d = 0; d < 256; ++d) {
        if (GetBit(proof.bitmap, d)) {
            highest = d;
            ++count;
        }
    }
    if (proof.siblings.size() != count) return false;
    const unsigned k = highest + 1;
    const Hash query_key = OutpointKey(query);
    Hash acc = EmptyUtxoRoot();
    if (proof.presence == ProofPresence::Empty) {
        // Only an empty tree has an empty subtree on a walk.
        if (count != 0) return false;
    } else if (proof.coin) {
        const Coin &coin = *proof.coin;
        if ((coin.outpoint == query) != (proof.presence == ProofPresence::Present)) return false;
        if (Prefix(OutpointKey(coin.outpoint), k) != Prefix(query_key, k)) return false;
        if (!UtxoLeaf(coin, acc)) return false;
    } else {
        const UtxoProofNode &node = *proof.node;
        if (node.depth < k || node.depth >= 256) return false;
        if (Prefix(node.prefix, node.depth) != node.prefix) return false;
        // The node lies on the walk (agrees below k) but the query leaves its
        // prefix (differs somewhere in k .. depth - 1).
        if (Prefix(node.prefix, k) != Prefix(query_key, k) ||
            Prefix(query_key, node.depth) == node.prefix) {
            return false;
        }
        if (node.left == EmptyUtxoRoot() || node.right == EmptyUtxoRoot()) return false;
        acc = NodeHash(node.depth, node.prefix, node.left, node.right);
    }
    size_t sibling_index = 0;
    for (int d = static_cast<int>(k) - 1; d >= 0; --d) {
        if (!GetBit(proof.bitmap, d)) continue;
        const Hash &sibling = proof.siblings[sibling_index++];
        if (sibling == EmptyUtxoRoot()) return false;
        const Hash prefix = Prefix(query_key, d);
        acc = KeyBit(query_key, d) ? NodeHash(d, prefix, sibling, acc)
                                   : NodeHash(d, prefix, acc, sibling);
    }
    return acc == expected_root;
}

MonetaryBytes::MonetaryBytes(std::span<const uint8_t> bytes) {
    if (!IsMonetaryRecordSize(bytes.size())) {
        throw std::invalid_argument("MonetaryState length");
    }
    std::copy(bytes.begin(), bytes.end(), bytes_.begin());
    size_ = bytes.size();
}

MonetaryBytes EncodeMonetaryState(const MonetaryState &state) {
    MonetaryBytes out;
    auto &b = out.bytes_;
    const uint64_t low = static_cast<uint64_t>(state.bootstrap_reserve);
    const uint64_t high = static_cast<uint64_t>(state.bootstrap_reserve >> 64);
    if (!state.HasMovingReference()) {
        if (high != 0) {
            throw std::invalid_argument("fixed-reference reserve width");
        }
        PutLE(b, 0, low, 8);
        PutLE(b, 8, state.tail_subsidy, 8);
        std::copy(state.prev_work.begin(), state.prev_work.end(), b.begin() + 16);
        PutLE(b, 48, state.ema_block_cost, 8);
        std::copy(state.chain_work.begin(), state.chain_work.end(),
                  b.begin() + 56);
        out.size_ = FIXED_REFERENCE_MONETARY_BYTES;
        return out;
    }
    PutLE(b, 0, low, 8);
    PutLE(b, 8, high, 8);
    PutLE(b, 16, state.tail_subsidy, 8);
    std::copy(state.prev_work.begin(), state.prev_work.end(), b.begin() + 24);
    std::copy(state.ref_work_acc.begin(), state.ref_work_acc.end(),
              b.begin() + 56);
    PutLE(b, 92, state.ema_block_cost, 8);
    std::copy(state.chain_work.begin(), state.chain_work.end(),
              b.begin() + 100);
    out.size_ = MOVING_REFERENCE_MONETARY_BYTES;
    return out;
}

MonetaryState DecodeMonetaryState(const std::vector<uint8_t> &wire) {
    const bool moving = wire.size() == MOVING_REFERENCE_MONETARY_BYTES ||
                        wire.size() == MOVING_REFERENCE_MONETARY_BYTES + 32;
    if (!moving && wire.size() != FIXED_REFERENCE_MONETARY_BYTES &&
        wire.size() != FIXED_REFERENCE_MONETARY_BYTES + 32) {
        throw std::invalid_argument("MonetaryState length");
    }
    auto read_u64 = [&](size_t offset) -> uint64_t {
        uint64_t value = 0;
        for (size_t i = 0; i < 8; ++i) {
            value |= static_cast<uint64_t>(wire[offset + i]) << (8 * i);
        }
        return value;
    };
    MonetaryState state{};
    const size_t work_at = moving ? 24 : 16;
    const size_t core = moving ? MOVING_REFERENCE_MONETARY_BYTES
                               : FIXED_REFERENCE_MONETARY_BYTES;
    state.bootstrap_reserve = read_u64(0);
    if (moving) {
        state.bootstrap_reserve |= MonetaryReserve(read_u64(8)) << 64;
    }
    state.tail_subsidy = read_u64(work_at - 8);
    std::copy_n(wire.begin() + work_at, 32, state.prev_work.begin());
    if (state.prev_work == Hash{}) {
        throw std::invalid_argument("zero previous work");
    }
    if (moving) {
        std::copy_n(wire.begin() + 56, 36, state.ref_work_acc.begin());
        if (!state.HasMovingReference()) {
            throw std::invalid_argument("zero reference work");
        }
    }
    state.ema_block_cost = read_u64(core - 40);
    std::copy_n(wire.begin() + core - 32, 32, state.chain_work.begin());
    if (wire.size() == core + 32) {
        std::copy_n(wire.begin() + core, 32, state.history_root.begin());
    }
    return state;
}

std::vector<uint8_t> EncodeCommittedMonetaryState(const MonetaryState &state) {
    const auto record = EncodeMonetaryState(state);
    std::vector<uint8_t> out(record.begin(), record.end());
    if (state.HasMovingReference() || state.history_root != Hash{}) {
        out.insert(out.end(), state.history_root.begin(),
                   state.history_root.end());
    }
    return out;
}

Hash StateRoot(const ChainId &chain_id, uint64_t height,
               const Hash &utxo_root, const MonetaryState &state) {
    // 0x00 || ChainID || height:u64 || UtxoRoot || Bytes(MonetaryState),
    // where the bytes are the committed form of the state: the record and
    // the header-history root, 164 bytes at every height above zero for a
    // moving-reference (tail formula version 2) state, so its preimage is
    // 238 bytes. The record ends with chain_work and the history root
    // follows it, so the last 64 bytes hashed are chain_work || history_root.
    //
    // The genesis block's state root is part of each network's parameters
    // and was fixed before the record carried chain_work: at height zero the
    // record is hashed without that field. Its cumulative work is the
    // genesis block's own work, which the parameters also fix.
    std::vector<uint8_t> committed = EncodeCommittedMonetaryState(state);
    if (height == 0) {
        const size_t record = state.HasMovingReference()
                                  ? MOVING_REFERENCE_MONETARY_BYTES
                                  : FIXED_REFERENCE_MONETARY_BYTES;
        committed.erase(committed.begin() + (record - 32),
                        committed.begin() + record);
    }
    std::array<uint8_t, 74 + MOVING_REFERENCE_MONETARY_BYTES + 32> input{};
    input[0] = 0;
    std::copy(chain_id.begin(), chain_id.end(), input.begin() + 1);
    PutLE(input, 33, height, 8);
    std::copy(utxo_root.begin(), utxo_root.end(), input.begin() + 41);
    input[73] = static_cast<uint8_t>(committed.size()); // CompactSize, below 0xfd.
    std::copy(committed.begin(), committed.end(), input.begin() + 74);
    return TaggedHash(HashDomain::State,
                      std::span<const uint8_t>(input.data(),
                                               74 + committed.size()));
}

StateOpening MakeStateOpening(const Hash &utxo_root,
                              const MonetaryState &state) {
    return {utxo_root, EncodeMonetaryState(state)};
}

bool VerifyStateOpening(const ChainId &chain_id, uint64_t height,
                        const Hash &state_root, const StateOpening &opening,
                        const Hash &history_root, Hash &chain_work_out) {
    if (height == 0) {
        return false; // The genesis state root does not commit chain work.
    }
    MonetaryState state;
    try {
        std::vector<uint8_t> committed(opening.record.begin(),
                                       opening.record.end());
        committed.insert(committed.end(), history_root.begin(),
                         history_root.end());
        state = DecodeMonetaryState(committed);
    } catch (const std::invalid_argument &) {
        return false;
    }
    if (StateRoot(chain_id, height, opening.utxo_root, state) != state_root) {
        return false;
    }
    chain_work_out = state.chain_work;
    return true;
}

} // namespace lotus::v2
