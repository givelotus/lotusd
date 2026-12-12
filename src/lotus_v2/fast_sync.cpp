// Copyright (c) 2026 The Lotus developers
#include "fast_sync.h"
#include "monetary.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <set>

namespace lotus::v2 {
namespace {

bool KeyBitAt(const Hash &key, uint8_t depth) {
    return ((key[depth / 8] >> (depth % 8)) & 1u) != 0;
}

void WriteLE16(std::vector<uint8_t> &out, uint16_t val) {
    out.push_back(static_cast<uint8_t>(val & 0xFFu));
    out.push_back(static_cast<uint8_t>((val >> 8) & 0xFFu));
}

void WriteLE64(std::vector<uint8_t> &out, uint64_t val) {
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((val >> (8 * i)) & 0xFFu));
    }
}

uint16_t ReadLE16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint64_t ReadLE64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

void WriteCompactSize(std::vector<uint8_t> &out, uint64_t n) {
    if (n < 253) {
        out.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xFFFFu) {
        out.push_back(253);
        WriteLE16(out, static_cast<uint16_t>(n));
    } else {
        out.push_back(254);
        for (unsigned i = 0; i < 4; ++i) {
            out.push_back(static_cast<uint8_t>((n >> (8 * i)) & 0xFFu));
        }
    }
}

bool ReadCompactSize(const std::vector<uint8_t> &bytes, size_t &offset,
                     uint64_t max_val, uint64_t &out) {
    if (offset >= bytes.size()) return false;
    const uint8_t lead = bytes[offset++];
    if (lead < 253) {
        out = lead;
    } else if (lead == 253) {
        if (bytes.size() - offset < 2) return false;
        out = ReadLE16(bytes.data() + offset);
        offset += 2;
        if (out < 253) return false;
    } else if (lead == 254) {
        if (bytes.size() - offset < 4) return false;
        uint64_t v = 0;
        for (unsigned i = 0; i < 4; ++i) {
            v |= static_cast<uint64_t>(bytes[offset + i]) << (8 * i);
        }
        offset += 4;
        if (v < 0x10000ULL) return false;
        out = v;
    } else {
        if (bytes.size() - offset < 8) return false;
        out = ReadLE64(bytes.data() + offset);
        offset += 8;
        if (out < 0x100000000ULL) return false;
    }
    return out <= max_val;
}

bool DecodeCanonicalCoinBytes(const uint8_t *data, size_t len, Coin &out,
                              std::string &error) {
    if (len < 37 + COIN_METADATA_BYTES || len > MAX_COIN_BYTES) {
        error = "invalid coin byte length";
        return false;
    }
    std::copy_n(data, 32, out.outpoint.tx_id.begin());
    out.outpoint.index = static_cast<uint32_t>(data[32]) |
                         (static_cast<uint32_t>(data[33]) << 8) |
                         (static_cast<uint32_t>(data[34]) << 16) |
                         (static_cast<uint32_t>(data[35]) << 24);
    std::vector<uint8_t> buf(data, data + len);
    size_t offset = 36;
    uint64_t out_len = 0;
    if (!ReadCompactSize(buf, offset, MAX_COIN_OUTPUT_BYTES, out_len) ||
        buf.size() - offset < out_len ||
        buf.size() - (offset + static_cast<size_t>(out_len)) != COIN_METADATA_BYTES) {
        error = "invalid coin output framing";
        return false;
    }
    std::vector<uint8_t> output_bytes(buf.begin() + offset,
                                      buf.begin() + offset + static_cast<size_t>(out_len));
    if (!DecodeCoinOutput(output_bytes, out.output, error)) {
        return false;
    }
    offset += static_cast<size_t>(out_len);
    out.creation_height = ReadLE64(buf.data() + offset);
    out.creation_parent_mtp = ReadLE64(buf.data() + offset + 8);
    const uint8_t cb_flag = buf[offset + 16];
    if (cb_flag > 1) {
        error = "invalid coinbase flag in coin";
        return false;
    }
    out.coinbase = (cb_flag == 1);
    if (buf[offset + 17] != COIN_ENCODING_VERSION) {
        error = "invalid coin encoding version";
        return false;
    }
    out.fee_per_output = ReadLE64(buf.data() + offset + 18);
    out.expiration_height = ReadLE64(buf.data() + offset + 26);

    std::vector<uint8_t> reencoded;
    if (!EncodeCoin(out, reencoded) || reencoded != buf) {
        error = "non-canonical coin encoding";
        return false;
    }
    return true;
}

struct KeyedCoinRef {
    Hash key{};
    const Coin *coin = nullptr;
};

bool ComputeSubtreeEntry(const std::vector<KeyedCoinRef> &entries,
                         unsigned depth, ShardRootEntry &out) {
    if (entries.empty()) {
        out = {0, EmptyUtxoRoot()};
        return true;
    }
    if (entries.size() == 1) {
        out.cardinality_tag = 1;
        return UtxoLeaf(*entries[0].coin, out.subtree_root);
    }
    if (depth >= 256) {
        return false;
    }
    std::vector<KeyedCoinRef> left;
    std::vector<KeyedCoinRef> right;
    left.reserve(entries.size());
    right.reserve(entries.size());
    for (const auto &entry : entries) {
        if (KeyBitAt(entry.key, static_cast<uint8_t>(depth))) {
            right.push_back(entry);
        } else {
            left.push_back(entry);
        }
    }
    ShardRootEntry left_entry, right_entry;
    if (!ComputeSubtreeEntry(left, depth + 1, left_entry) ||
        !ComputeSubtreeEntry(right, depth + 1, right_entry)) {
        return false;
    }
    return FoldShardPair(static_cast<uint8_t>(depth), left_entry, right_entry, out);
}

bool SplitAndExportShardsRecursive(
    const UtxoSet &utxo, const Hash &pivot_block_id,
    const std::vector<KeyedCoinRef> &entries, uint8_t depth,
    uint16_t prefix_bits, size_t max_shard_leaves,
    std::vector<UtxoShardMessage> &out, std::string &error) {
    if (entries.empty()) {
        return true;
    }
    if (entries.size() <= max_shard_leaves) {
        UtxoShardMessage msg;
        if (!ExportUtxoShard(utxo, pivot_block_id, depth, prefix_bits, msg,
                             error, max_shard_leaves)) {
            return false;
        }
        out.push_back(std::move(msg));
        return true;
    }
    if (depth >= kMaxUtxoShardPrefixDepth) {
        error = "sub-shard at maximum depth 16 still exceeds leaf limit";
        return false;
    }
    std::vector<KeyedCoinRef> left;
    std::vector<KeyedCoinRef> right;
    for (const auto &e : entries) {
        if (KeyBitAt(e.key, depth)) {
            right.push_back(e);
        } else {
            left.push_back(e);
        }
    }
    const uint16_t left_prefix = prefix_bits;
    const uint16_t right_prefix =
        static_cast<uint16_t>(prefix_bits | (uint16_t{1} << depth));
    return SplitAndExportShardsRecursive(utxo, pivot_block_id, left,
                                         static_cast<uint8_t>(depth + 1),
                                         left_prefix, max_shard_leaves, out,
                                         error) &&
           SplitAndExportShardsRecursive(utxo, pivot_block_id, right,
                                         static_cast<uint8_t>(depth + 1),
                                         right_prefix, max_shard_leaves, out,
                                         error);
}

} // namespace

bool CheckFastSyncPivotEligibility(const FastSyncPivotCandidate &candidate,
                                   std::string &error) {
    if (!candidate.has_minimum_chain_work) {
        error = "pivot does not meet minimum chain work";
        return false;
    }
    if (candidate.pivot_height > candidate.best_header_height) {
        error = "pivot height exceeds best header height";
        return false;
    }
    if (!candidate.is_avalanche_finalized) {
        // Hole 13: Dual Pivot Authentication Gate.
        if (candidate.buried_blocks < kFastSyncMinBuriedBlocks ||
            candidate.distinct_netgroup_confirmations <
                kFastSyncMinNetgroupConfirmations) {
            error = "unfinalized pivot lacks 100 buried blocks across >= 3 distinct netgroups";
            return false;
        }
        // Hole 14: Pivot Safety Cushion.
        if (candidate.best_header_height - candidate.pivot_height <
            kFastSyncPivotSafetyCushion) {
            error = "unfinalized pivot violates 10-block safety cushion below tip";
            return false;
        }
    }
    error.clear();
    return true;
}

uint16_t OutpointPrefixBits(const Hash &outpoint_key, uint8_t prefix_depth) {
    uint16_t bits = 0;
    const uint8_t limit = std::min<uint8_t>(prefix_depth, 16);
    for (uint8_t d = 0; d < limit; ++d) {
        if (KeyBitAt(outpoint_key, d)) {
            bits |= static_cast<uint16_t>(uint16_t{1} << d);
        }
    }
    return bits;
}

bool IsValidShardRootEntry(const ShardRootEntry &entry) {
    if (entry.cardinality_tag > 2) return false;
    if (entry.cardinality_tag == 0) {
        return entry.subtree_root == EmptyUtxoRoot();
    }
    return entry.subtree_root != EmptyUtxoRoot();
}

bool FoldShardPair(uint8_t depth, const ShardRootEntry &left,
                   const ShardRootEntry &right, ShardRootEntry &out) {
    if (!IsValidShardRootEntry(left) || !IsValidShardRootEntry(right)) {
        return false;
    }
    if (left.cardinality_tag == 0 && right.cardinality_tag == 0) {
        out = {0, EmptyUtxoRoot()};
        return true;
    }
    if (left.cardinality_tag == 1 && right.cardinality_tag == 0) {
        out = {1, left.subtree_root};
        return true;
    }
    if (left.cardinality_tag == 0 && right.cardinality_tag == 1) {
        out = {1, right.subtree_root};
        return true;
    }
    out.cardinality_tag = 2;
    return UtxoNode(depth, left.subtree_root, right.subtree_root,
                    out.subtree_root);
}

std::optional<Hash> FoldDepth8ShardRoots(
    const std::array<ShardRootEntry, kFastSyncShardCount> &shards,
    std::string *error) {
    for (size_t i = 0; i < shards.size(); ++i) {
        if (!IsValidShardRootEntry(shards[i])) {
            if (error) *error = "invalid shard root entry tag or empty digest mismatch";
            return std::nullopt;
        }
    }
    std::vector<ShardRootEntry> current(shards.begin(), shards.end());
    for (int d = 7; d >= 0; --d) {
        const size_t half = static_cast<size_t>(1u << d);
        std::vector<ShardRootEntry> next(half);
        for (size_t prefix = 0; prefix < half; ++prefix) {
            const ShardRootEntry &left = current[prefix];
            const ShardRootEntry &right = current[prefix | half];
            FoldShardPair(static_cast<uint8_t>(d), left, right, next[prefix]);
        }
        current = std::move(next);
    }
    if (error) error->clear();
    return current[0].subtree_root;
}

bool VerifyUtxoRootsAgainstHeader(const Header &pivot_header,
                                  const ChainId &chain_id,
                                  const UtxoRootsMessage &msg,
                                  std::string &error) {
    Hash expected_pivot_id{};
    if (!BlockId(chain_id, pivot_header, expected_pivot_id) ||
        msg.pivot_block_id != expected_pivot_id) {
        error = "utxoroots pivot_block_id does not match authenticated pivot header";
        return false;
    }
    if (msg.height != pivot_header.height) {
        error = "utxoroots height does not match pivot header height";
        return false;
    }
    MonetaryState decoded_monetary{};
    try {
        decoded_monetary = DecodeMonetaryState(
            std::vector<uint8_t>(msg.monetary_state.begin(),
                                 msg.monetary_state.end()));
    } catch (const std::exception &e) {
        error = std::string("invalid utxoroots monetary_state: ") + e.what();
        return false;
    }
    decoded_monetary.history_root = msg.history_root;
    const auto folded_utxo_root = FoldDepth8ShardRoots(msg.shards, &error);
    if (!folded_utxo_root) {
        return false;
    }
    const Hash computed_state_root = StateRoot(
        chain_id, pivot_header.height, *folded_utxo_root, decoded_monetary);
    if (computed_state_root != pivot_header.state_root) {
        error = "utxoroots folded StateRoot does not match pivot header state_root";
        return false;
    }
    error.clear();
    return true;
}

bool VerifyAndBuildUtxoShard(const ShardRootEntry &expected_depth8_entry,
                             uint64_t pivot_height,
                             const UtxoShardMessage &shard,
                             ShardRootEntry *computed_subshard_out,
                             std::string &error) {
    if (!IsValidShardRootEntry(expected_depth8_entry)) {
        error = "invalid expected depth-8 shard root entry";
        return false;
    }
    if (shard.prefix_depth < kMinUtxoShardPrefixDepth ||
        shard.prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "utxoshard prefix_depth out of range [8..16]";
        return false;
    }
    if (shard.prefix_depth < 16 &&
        (shard.prefix_bits >> shard.prefix_depth) != 0) {
        error = "utxoshard prefix_bits has non-zero bits above prefix_depth";
        return false;
    }
    const size_t expected_siblings =
        static_cast<size_t>(shard.prefix_depth - kMinUtxoShardPrefixDepth);
    if (shard.boundary_siblings.size() != expected_siblings) {
        error = "utxoshard boundary_siblings length does not match prefix_depth - 8";
        return false;
    }
    // Hole 15: Strict leaf cap.
    if (shard.coins.size() > kMaxUtxoShardLeaves) {
        error = "utxoshard exceeds maximum allowed 4096 leaves";
        return false;
    }

    std::vector<KeyedCoinRef> keyed;
    keyed.reserve(shard.coins.size());
    Hash prev_key{};
    for (size_t i = 0; i < shard.coins.size(); ++i) {
        const Coin &coin = shard.coins[i];
        // Hole 11: Reject burn outputs (C17) and invalid coins.
        if (coin.output.IsBurn()) {
            error = "utxoshard contains unspendable burn output";
            return false;
        }
        if (coin.creation_height > pivot_height) {
            error = "utxoshard coin creation_height exceeds pivot height";
            return false;
        }
        Hash leaf_hash{};
        if (!UtxoLeaf(coin, leaf_hash)) {
            error = "utxoshard coin failed canonical UtxoLeaf validation";
            return false;
        }
        const Hash key = OutpointKey(coin.outpoint);
        // Hole 11: Strict prefix enforcement against cross-shard key smuggling.
        if (OutpointPrefixBits(key, shard.prefix_depth) != shard.prefix_bits) {
            error = "utxoshard coin OutpointKey does not match shard prefix_bits";
            return false;
        }
        // Strict ascending key order (also prevents duplicate keys).
        if (i > 0 && !(prev_key < key)) {
            error = "utxoshard coins are not in strictly ascending OutpointKey order";
            return false;
        }
        prev_key = key;
        keyed.push_back(KeyedCoinRef{key, &coin});
    }

    ShardRootEntry sub_entry{};
    ComputeSubtreeEntry(keyed, shard.prefix_depth, sub_entry);
    if (computed_subshard_out) {
        *computed_subshard_out = sub_entry;
    }

    // Fold from depth (prefix_depth - 1) down to depth 8 using boundary_siblings.
    ShardRootEntry cur = sub_entry;
    for (size_t i = 0; i < expected_siblings; ++i) {
        const uint8_t d =
            static_cast<uint8_t>((shard.prefix_depth - 1) - i);
        const Hash &sib_hash = shard.boundary_siblings[i];
        const bool bit_is_right = ((shard.prefix_bits >> d) & 1u) != 0;

        ShardRootEntry sib_entry{};
        if (sib_hash == EmptyUtxoRoot()) {
            sib_entry = {0, EmptyUtxoRoot()};
        } else if (cur.cardinality_tag >= 1) {
            // Whenever cur has >= 1 leaf and sibling is non-empty, the parent
            // at depth d has >= 2 leaves (cardinality_tag = 2), so sib's tag
            // (1 or 2) produces the exact same UtxoNode(d, left, right) hash.
            sib_entry = {2, sib_hash};
        } else {
            // cur is empty (0 leaves), sibling is non-empty.
            // If expected_depth8_entry has cardinality_tag == 1 and all higher
            // siblings are empty, sibling is a single collapsed leaf (tag 1).
            bool higher_all_empty = true;
            for (size_t j = i + 1; j < expected_siblings; ++j) {
                if (shard.boundary_siblings[j] != EmptyUtxoRoot()) {
                    higher_all_empty = false;
                    break;
                }
            }
            const uint8_t inferred_tag =
                (expected_depth8_entry.cardinality_tag == 1 && higher_all_empty)
                    ? 1
                    : 2;
            sib_entry = {inferred_tag, sib_hash};
        }

        const ShardRootEntry &left = bit_is_right ? sib_entry : cur;
        const ShardRootEntry &right = bit_is_right ? cur : sib_entry;
        ShardRootEntry next{};
        FoldShardPair(d, left, right, next);
        cur = next;
    }

    if (cur != expected_depth8_entry) {
        error = "utxoshard folded depth-8 entry does not match authenticated ShardRootEntry";
        return false;
    }
    error.clear();
    return true;
}

std::vector<uint8_t> EncodeGetUtxoRootsRequest(const GetUtxoRootsRequest &req) {
    return std::vector<uint8_t>(req.pivot_block_id.begin(),
                                req.pivot_block_id.end());
}

bool DecodeGetUtxoRootsRequest(const std::vector<uint8_t> &bytes,
                               GetUtxoRootsRequest &out,
                               std::string &error) {
    if (bytes.size() != 32) {
        error = "invalid getutxoroots request size";
        return false;
    }
    std::copy_n(bytes.data(), 32, out.pivot_block_id.begin());
    error.clear();
    return true;
}

std::vector<uint8_t> EncodeUtxoRootsMessage(const UtxoRootsMessage &msg) {
    std::vector<uint8_t> out;
    out.reserve(32 + 8 + msg.monetary_state.size() +
                kFastSyncShardCount * 33 + 32);
    out.insert(out.end(), msg.pivot_block_id.begin(), msg.pivot_block_id.end());
    WriteLE64(out, msg.height);
    out.insert(out.end(), msg.monetary_state.begin(), msg.monetary_state.end());
    for (const auto &shard : msg.shards) {
        out.push_back(shard.cardinality_tag);
        out.insert(out.end(), shard.subtree_root.begin(),
                   shard.subtree_root.end());
    }
    out.insert(out.end(), msg.history_root.begin(), msg.history_root.end());
    return out;
}

bool DecodeUtxoRootsMessage(const std::vector<uint8_t> &bytes,
                            UtxoRootsMessage &out,
                            std::string &error) {
    // The monetary record is 56 or 100 bytes; every other field is fixed, so
    // the total length names the layout.
    constexpr size_t kFixedSize = 32 + 8 + kFastSyncShardCount * 33 + 32;
    if (bytes.size() < kFixedSize ||
        !IsMonetaryRecordSize(bytes.size() - kFixedSize)) {
        error = "invalid utxoroots message size";
        return false;
    }
    const size_t monetary_size = bytes.size() - kFixedSize;
    UtxoRootsMessage parsed;
    std::copy_n(bytes.data(), 32, parsed.pivot_block_id.begin());
    parsed.height = ReadLE64(bytes.data() + 32);
    parsed.monetary_state = MonetaryBytes(
        std::span<const uint8_t>(bytes.data() + 40, monetary_size));
    size_t offset = 40 + monetary_size;
    for (size_t i = 0; i < kFastSyncShardCount; ++i) {
        parsed.shards[i].cardinality_tag = bytes[offset++];
        std::copy_n(bytes.data() + offset, 32,
                    parsed.shards[i].subtree_root.begin());
        offset += 32;
        if (!IsValidShardRootEntry(parsed.shards[i])) {
            error = "utxoroots contains invalid shard root entry";
            return false;
        }
    }
    std::copy_n(bytes.data() + offset, 32, parsed.history_root.begin());
    out = parsed;
    error.clear();
    return true;
}

bool EncodeGetUtxoShardRequest(const GetUtxoShardRequest &req,
                               std::vector<uint8_t> &out,
                               std::string &error) {
    if (req.prefix_depth < kMinUtxoShardPrefixDepth ||
        req.prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "getutxoshard prefix_depth out of range [8..16]";
        return false;
    }
    if (req.prefix_depth < 16 && (req.prefix_bits >> req.prefix_depth) != 0) {
        error = "getutxoshard prefix_bits out of range for prefix_depth";
        return false;
    }
    out.clear();
    out.reserve(35);
    out.insert(out.end(), req.pivot_block_id.begin(), req.pivot_block_id.end());
    out.push_back(req.prefix_depth);
    WriteLE16(out, req.prefix_bits);
    error.clear();
    return true;
}

bool DecodeGetUtxoShardRequest(const std::vector<uint8_t> &bytes,
                               GetUtxoShardRequest &out,
                               std::string &error) {
    if (bytes.size() != 35) {
        error = "invalid getutxoshard request size";
        return false;
    }
    GetUtxoShardRequest parsed;
    std::copy_n(bytes.data(), 32, parsed.pivot_block_id.begin());
    parsed.prefix_depth = bytes[32];
    parsed.prefix_bits = ReadLE16(bytes.data() + 33);
    if (parsed.prefix_depth < kMinUtxoShardPrefixDepth ||
        parsed.prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "getutxoshard prefix_depth out of range [8..16]";
        return false;
    }
    if (parsed.prefix_depth < 16 &&
        (parsed.prefix_bits >> parsed.prefix_depth) != 0) {
        error = "getutxoshard prefix_bits out of range for prefix_depth";
        return false;
    }
    out = parsed;
    error.clear();
    return true;
}

bool EncodeUtxoShardMessage(const UtxoShardMessage &msg,
                            std::vector<uint8_t> &out,
                            std::string &error) {
    if (msg.prefix_depth < kMinUtxoShardPrefixDepth ||
        msg.prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "utxoshard prefix_depth out of range [8..16]";
        return false;
    }
    if (msg.prefix_depth < 16 && (msg.prefix_bits >> msg.prefix_depth) != 0) {
        error = "utxoshard prefix_bits out of range for prefix_depth";
        return false;
    }
    const size_t expected_siblings =
        static_cast<size_t>(msg.prefix_depth - kMinUtxoShardPrefixDepth);
    if (msg.boundary_siblings.size() != expected_siblings) {
        error = "utxoshard boundary_siblings count mismatch";
        return false;
    }
    if (msg.coins.size() > kMaxUtxoShardLeaves) {
        error = "utxoshard coins exceed 4096 limit";
        return false;
    }
    std::vector<uint8_t> buf;
    buf.reserve(35 + expected_siblings * 32 + msg.coins.size() * 64);
    buf.insert(buf.end(), msg.pivot_block_id.begin(), msg.pivot_block_id.end());
    buf.push_back(msg.prefix_depth);
    WriteLE16(buf, msg.prefix_bits);
    for (const Hash &sib : msg.boundary_siblings) {
        buf.insert(buf.end(), sib.begin(), sib.end());
    }
    WriteCompactSize(buf, msg.coins.size());
    for (const Coin &coin : msg.coins) {
        std::vector<uint8_t> encoded_coin;
        if (!EncodeCoin(coin, encoded_coin)) {
            error = "utxoshard failed to encode coin";
            return false;
        }
        WriteCompactSize(buf, encoded_coin.size());
        buf.insert(buf.end(), encoded_coin.begin(), encoded_coin.end());
    }
    out = std::move(buf);
    error.clear();
    return true;
}

bool DecodeUtxoShardMessage(const std::vector<uint8_t> &bytes,
                            UtxoShardMessage &out,
                            std::string &error) {
    if (bytes.size() < 36) {
        error = "truncated utxoshard message header";
        return false;
    }
    UtxoShardMessage parsed;
    std::copy_n(bytes.data(), 32, parsed.pivot_block_id.begin());
    parsed.prefix_depth = bytes[32];
    parsed.prefix_bits = ReadLE16(bytes.data() + 33);
    if (parsed.prefix_depth < kMinUtxoShardPrefixDepth ||
        parsed.prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "utxoshard prefix_depth out of range [8..16]";
        return false;
    }
    if (parsed.prefix_depth < 16 &&
        (parsed.prefix_bits >> parsed.prefix_depth) != 0) {
        error = "utxoshard prefix_bits out of range for prefix_depth";
        return false;
    }
    const size_t expected_siblings =
        static_cast<size_t>(parsed.prefix_depth - kMinUtxoShardPrefixDepth);
    size_t offset = 35;
    if (bytes.size() - offset < expected_siblings * 32) {
        error = "truncated utxoshard boundary_siblings";
        return false;
    }
    parsed.boundary_siblings.resize(expected_siblings);
    for (size_t i = 0; i < expected_siblings; ++i) {
        std::copy_n(bytes.data() + offset, 32,
                    parsed.boundary_siblings[i].begin());
        offset += 32;
    }
    uint64_t coin_count = 0;
    if (!ReadCompactSize(bytes, offset, kMaxUtxoShardLeaves, coin_count)) {
        error = "invalid or excessive utxoshard coin count";
        return false;
    }
    parsed.coins.resize(static_cast<size_t>(coin_count));
    for (size_t i = 0; i < parsed.coins.size(); ++i) {
        uint64_t coin_len = 0;
        if (!ReadCompactSize(bytes, offset, MAX_COIN_BYTES, coin_len) ||
            bytes.size() - offset < coin_len) {
            error = "truncated utxoshard coin record";
            return false;
        }
        if (!DecodeCanonicalCoinBytes(bytes.data() + offset,
                                      static_cast<size_t>(coin_len),
                                      parsed.coins[i], error)) {
            return false;
        }
        offset += static_cast<size_t>(coin_len);
    }
    if (offset != bytes.size()) {
        error = "trailing bytes in utxoshard message";
        return false;
    }
    out = std::move(parsed);
    error.clear();
    return true;
}

bool ExportUtxoRoots(const UtxoSet &utxo, const ChainId &chain_id,
                     const Header &pivot_header, const MonetaryState &monetary,
                     UtxoRootsMessage &out, std::string &error) {
    Hash pivot_id{};
    if (!BlockId(chain_id, pivot_header, pivot_id)) {
        error = "invalid pivot header for ExportUtxoRoots";
        return false;
    }
    if (StateRoot(chain_id, pivot_header.height, utxo.Root(), monetary) !=
        pivot_header.state_root) {
        error = "utxo and monetary state do not match pivot_header.state_root";
        return false;
    }

    std::array<std::vector<KeyedCoinRef>, kFastSyncShardCount> buckets;
    for (const Coin &coin : utxo.Coins()) {
        const Hash key = OutpointKey(coin.outpoint);
        const uint8_t shard_idx = key[0];
        buckets[shard_idx].push_back(KeyedCoinRef{key, &coin});
    }
    for (auto &b : buckets) {
        std::sort(b.begin(), b.end(),
                  [](const KeyedCoinRef &a, const KeyedCoinRef &c) {
                      return a.key < c.key;
                  });
    }

    UtxoRootsMessage msg;
    msg.pivot_block_id = pivot_id;
    msg.height = pivot_header.height;
    msg.monetary_state = EncodeMonetaryState(monetary);
    msg.history_root = monetary.history_root;
    for (size_t s = 0; s < kFastSyncShardCount; ++s) {
        ComputeSubtreeEntry(buckets[s], kMinUtxoShardPrefixDepth,
                            msg.shards[s]);
    }

    out = msg;
    error.clear();
    return true;
}

bool ExportUtxoShard(const UtxoSet &utxo, const Hash &pivot_block_id,
                     uint8_t prefix_depth, uint16_t prefix_bits,
                     UtxoShardMessage &out, std::string &error,
                     size_t max_shard_leaves) {
    if (prefix_depth < kMinUtxoShardPrefixDepth ||
        prefix_depth > kMaxUtxoShardPrefixDepth) {
        error = "prefix_depth out of range [8..16]";
        return false;
    }
    if (prefix_depth < 16 && (prefix_bits >> prefix_depth) != 0) {
        error = "prefix_bits has bits set above prefix_depth";
        return false;
    }

    const uint8_t depth8_idx = static_cast<uint8_t>(prefix_bits & 0xFFu);
    std::vector<KeyedCoinRef> depth8_entries;
    for (const Coin &coin : utxo.Coins()) {
        const Hash key = OutpointKey(coin.outpoint);
        if (key[0] == depth8_idx) {
            depth8_entries.push_back(KeyedCoinRef{key, &coin});
        }
    }
    std::sort(depth8_entries.begin(), depth8_entries.end(),
              [](const KeyedCoinRef &a, const KeyedCoinRef &b) {
                  return a.key < b.key;
              });

    // Walk from depth 8 to prefix_depth, recording boundary sibling hashes.
    std::vector<Hash> siblings_top_down;
    siblings_top_down.reserve(prefix_depth - kMinUtxoShardPrefixDepth);
    std::vector<KeyedCoinRef> current = std::move(depth8_entries);
    for (uint8_t d = kMinUtxoShardPrefixDepth; d < prefix_depth; ++d) {
        const bool target_bit = ((prefix_bits >> d) & 1u) != 0;
        std::vector<KeyedCoinRef> target_side;
        std::vector<KeyedCoinRef> sibling_side;
        for (const auto &e : current) {
            if (KeyBitAt(e.key, d) == target_bit) {
                target_side.push_back(e);
            } else {
                sibling_side.push_back(e);
            }
        }
        ShardRootEntry sib_entry{};
        if (!ComputeSubtreeEntry(sibling_side, d + 1, sib_entry)) {
            error = "failed computing boundary sibling subtree";
            return false;
        }
        siblings_top_down.push_back(sib_entry.subtree_root);
        current = std::move(target_side);
    }

    if (current.size() > max_shard_leaves ||
        current.size() > kMaxUtxoShardLeaves) {
        error = "requested shard exceeds maximum leaf count; split to deeper prefix_depth";
        return false;
    }

    UtxoShardMessage msg;
    msg.pivot_block_id = pivot_block_id;
    msg.prefix_depth = prefix_depth;
    msg.prefix_bits = prefix_bits;
    // Order boundary_siblings from depth (prefix_depth - 1) down to depth 8.
    msg.boundary_siblings.assign(siblings_top_down.rbegin(),
                                 siblings_top_down.rend());
    msg.coins.reserve(current.size());
    for (const auto &e : current) {
        msg.coins.push_back(*e.coin);
    }
    out = std::move(msg);
    error.clear();
    return true;
}

bool ExportAdaptiveUtxoShards(const UtxoSet &utxo, const Hash &pivot_block_id,
                              std::vector<UtxoShardMessage> &out,
                              std::string &error, size_t max_shard_leaves) {
    if (max_shard_leaves == 0 || max_shard_leaves > kMaxUtxoShardLeaves) {
        error = "invalid max_shard_leaves parameter";
        return false;
    }
    std::array<std::vector<KeyedCoinRef>, kFastSyncShardCount> buckets;
    for (const Coin &coin : utxo.Coins()) {
        const Hash key = OutpointKey(coin.outpoint);
        buckets[key[0]].push_back(KeyedCoinRef{key, &coin});
    }
    for (auto &b : buckets) {
        std::sort(b.begin(), b.end(),
                  [](const KeyedCoinRef &a, const KeyedCoinRef &c) {
                      return a.key < c.key;
                  });
    }
    std::vector<UtxoShardMessage> shards;
    for (uint16_t s = 0; s < kFastSyncShardCount; ++s) {
        if (buckets[s].empty()) continue;
        if (!SplitAndExportShardsRecursive(utxo, pivot_block_id, buckets[s],
                                           kMinUtxoShardPrefixDepth, s,
                                           max_shard_leaves, shards, error)) {
            return false;
        }
    }
    out = std::move(shards);
    error.clear();
    return true;
}

bool AssembleAndVerifyFastSyncPivot(
    const Header &pivot_header, const ChainId &chain_id,
    const UtxoRootsMessage &roots_msg,
    const std::vector<UtxoShardMessage> &shards, UtxoSet &out_utxo,
    MonetaryState &out_monetary, std::string &error) {
    if (!VerifyUtxoRootsAgainstHeader(pivot_header, chain_id, roots_msg,
                                      error)) {
        return false;
    }

    std::array<std::vector<const UtxoShardMessage *>, kFastSyncShardCount>
        by_depth8;
    for (const auto &shard : shards) {
        if (shard.pivot_block_id != roots_msg.pivot_block_id) {
            error = "utxoshard pivot_block_id mismatch";
            return false;
        }
        if (shard.prefix_depth < kMinUtxoShardPrefixDepth ||
            shard.prefix_depth > kMaxUtxoShardPrefixDepth) {
            error = "utxoshard prefix_depth out of range";
            return false;
        }
        const uint8_t s = static_cast<uint8_t>(shard.prefix_bits & 0xFFu);
        by_depth8[s].push_back(&shard);
    }

    UtxoSet assembled;
    for (size_t s = 0; s < kFastSyncShardCount; ++s) {
        const ShardRootEntry &expected = roots_msg.shards[s];
        const auto &subshards = by_depth8[s];
        if (expected.cardinality_tag == 0) {
            for (const auto *sub : subshards) {
                ShardRootEntry sub_out{};
                if (!VerifyAndBuildUtxoShard(expected, pivot_header.height,
                                             *sub, &sub_out, error)) {
                    return false;
                }
            }
            continue;
        }

        if (subshards.empty()) {
            error = "missing utxoshard for non-empty depth-8 shard " +
                    std::to_string(s);
            return false;
        }

        // Verify each subshard individually against the depth-8 entry and
        // collect all coins for depth-8 shard s to ensure no missing sub-branches.
        std::vector<KeyedCoinRef> shard_coins;
        std::set<std::pair<uint8_t, uint16_t>> seen_prefixes;
        for (const auto *sub : subshards) {
            if (!seen_prefixes
                     .emplace(sub->prefix_depth, sub->prefix_bits)
                     .second) {
                error = "duplicate utxoshard prefix";
                return false;
            }
            ShardRootEntry sub_out{};
            if (!VerifyAndBuildUtxoShard(expected, pivot_header.height, *sub,
                                         &sub_out, error)) {
                return false;
            }
            for (const Coin &coin : sub->coins) {
                if (!assembled.Insert(coin)) {
                    error = "overlapping or invalid coin across subshards";
                    return false;
                }
                shard_coins.push_back(
                    KeyedCoinRef{OutpointKey(coin.outpoint), &coin});
            }
        }
        std::sort(shard_coins.begin(), shard_coins.end(),
                  [](const KeyedCoinRef &a, const KeyedCoinRef &b) {
                      return a.key < b.key;
                  });
        ShardRootEntry combined_depth8{};
        if (!ComputeSubtreeEntry(shard_coins, kMinUtxoShardPrefixDepth,
                                 combined_depth8) ||
            combined_depth8 != expected) {
            error = "incomplete subshard coverage for depth-8 shard " +
                    std::to_string(s);
            return false;
        }
    }

    MonetaryState mon = DecodeMonetaryState(
        std::vector<uint8_t>(roots_msg.monetary_state.begin(),
                             roots_msg.monetary_state.end()));
    mon.history_root = roots_msg.history_root;

    out_utxo = std::move(assembled);
    out_monetary = mon;
    error.clear();
    return true;
}

namespace {


} // namespace

std::vector<uint8_t> EncodeGetBlockUndoRequest(const GetBlockUndoRequest &req) {
    return std::vector<uint8_t>(req.block_id.begin(), req.block_id.end());
}

bool DecodeGetBlockUndoRequest(const std::vector<uint8_t> &bytes,
                               GetBlockUndoRequest &out,
                               std::string &error) {
    if (bytes.size() != 32) {
        error = "invalid getblockundo request size";
        return false;
    }
    std::copy_n(bytes.data(), 32, out.block_id.begin());
    error.clear();
    return true;
}

bool EncodeBlockUndoMessage(const BlockUndoMessage &msg,
                            uint64_t max_prior_spent_coins,
                            std::vector<uint8_t> &out,
                            std::string &error) {
    if (msg.prior_spent_coins.size() > max_prior_spent_coins) {
        error = "blockundo prior_spent_coins exceeds the block's";
        return false;
    }
    if (msg.prior_spent_coins.size() > std::numeric_limits<uint32_t>::max()) {
        // WriteCompactSize writes at most four bytes; no frame holds more.
        error = "blockundo prior_spent_coins cannot be counted";
        return false;
    }
    std::vector<uint8_t> buf;
    buf.reserve(32 + 56 + msg.prior_spent_coins.size() * 64);
    buf.insert(buf.end(), msg.block_id.begin(), msg.block_id.end());
    buf.insert(buf.end(), msg.parent_monetary_state.begin(),
               msg.parent_monetary_state.end());
    WriteCompactSize(buf, msg.prior_spent_coins.size());
    for (const Coin &coin : msg.prior_spent_coins) {
        std::vector<uint8_t> encoded_coin;
        if (!EncodeCoin(coin, encoded_coin)) {
            error = "blockundo failed to encode coin";
            return false;
        }
        WriteCompactSize(buf, encoded_coin.size());
        buf.insert(buf.end(), encoded_coin.begin(), encoded_coin.end());
    }
    out = std::move(buf);
    error.clear();
    return true;
}

bool DecodeBlockUndoMessage(const std::vector<uint8_t> &bytes,
                            uint64_t max_prior_spent_coins,
                            BlockUndoMessage &out,
                            std::string &error, size_t monetary_bytes) {
    if (!IsMonetaryRecordSize(monetary_bytes) ||
        bytes.size() < 32 + monetary_bytes + 1) {
        error = "truncated blockundo message header";
        return false;
    }
    BlockUndoMessage parsed;
    std::copy_n(bytes.data(), 32, parsed.block_id.begin());
    parsed.parent_monetary_state = MonetaryBytes(
        std::span<const uint8_t>(bytes.data() + 32, monetary_bytes));
    size_t offset = 32 + monetary_bytes;
    uint64_t count = 0;
    if (!ReadCompactSize(bytes, offset, max_prior_spent_coins, count)) {
        error = "invalid blockundo coin count";
        return false;
    }
    if (count > (bytes.size() - offset) / kMinBlockUndoCoinRecordBytes) {
        error = "blockundo coin count exceeds its payload";
        return false;
    }
    // Bounded by the payload now, not by the declared count alone.
    parsed.prior_spent_coins.resize(static_cast<size_t>(count));
    for (size_t i = 0; i < parsed.prior_spent_coins.size(); ++i) {
        uint64_t coin_len = 0;
        if (!ReadCompactSize(bytes, offset, MAX_COIN_BYTES, coin_len) ||
            bytes.size() - offset < coin_len) {
            error = "truncated blockundo coin record";
            return false;
        }
        if (!DecodeCanonicalCoinBytes(bytes.data() + offset,
                                      static_cast<size_t>(coin_len),
                                      parsed.prior_spent_coins[i], error)) {
            return false;
        }
        offset += static_cast<size_t>(coin_len);
    }
    if (offset != bytes.size()) {
        error = "trailing bytes in blockundo message";
        return false;
    }
    out = std::move(parsed);
    error.clear();
    return true;
}

} // namespace lotus::v2
