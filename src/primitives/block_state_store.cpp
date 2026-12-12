// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block_state_store.h>

#include <primitives/block.h>

#include <crypto/sha256.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/utxo_tree_cache.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <vector>

// A state as the store's block state record carries it (opaque to the store):
//
//   u8 has_root || root summary (when has_root) || parent block hash[32]
//   || u32 n || monetary state (n bytes, committed form)
//   || u32 m || header history frontier (m bytes)
//   || u32 difficulty bits
//   || u32 k || k times (u32 c || coin (c bytes)): the block's coinbase
//      coins, which enter the tree with the block's child
//   || first 8 bytes of SHA256 of all of the above
//
// The sums of the root are trusted by every reader of the tree and no hash
// of the tree covers them, hence the checksum.

namespace {

using lotus::v2::UtxoTreeStoreError;

constexpr size_t CHECKSUM_BYTES = 8;

lotus::v2::Hash StoreKey(const BlockHash &block) {
    lotus::v2::Hash key;
    std::memcpy(key.data(), block.begin(), key.size());
    return key;
}

void PutLE32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        out.push_back(uint8_t(value >> (8 * i)));
    }
}

std::array<uint8_t, CHECKSUM_BYTES> Checksum(std::span<const uint8_t> bytes) {
    uint8_t digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(digest);
    std::array<uint8_t, CHECKSUM_BYTES> out;
    std::memcpy(out.data(), digest, out.size());
    return out;
}

std::vector<uint8_t> EncodeState(const StoredBlockState &state) {
    std::vector<uint8_t> out;
    out.push_back(state.utxo_root ? 1 : 0);
    if (state.utxo_root) {
        lotus::v2::SmtEncodeSummary(*state.utxo_root, out);
    }
    out.insert(out.end(), state.parent_hash.begin(), state.parent_hash.end());
    const std::vector<uint8_t> monetary =
        lotus::v2::EncodeCommittedMonetaryState(state.mon_state);
    PutLE32(out, uint32_t(monetary.size()));
    out.insert(out.end(), monetary.begin(), monetary.end());
    const std::vector<uint8_t> frontier =
        lotus::v2::EncodeHeaderHistoryFrontier(state.history_frontier);
    PutLE32(out, uint32_t(frontier.size()));
    out.insert(out.end(), frontier.begin(), frontier.end());
    PutLE32(out, state.bits);
    PutLE32(out, uint32_t(state.pending_coinbase.size()));
    for (const lotus::v2::Coin &coin : state.pending_coinbase) {
        std::vector<uint8_t> encoded;
        if (!lotus::v2::EncodeCoin(coin, encoded)) {
            throw UtxoTreeStoreError(
                "utxo tree store: a coinbase coin of a block state does not "
                "encode, so the state is not stored");
        }
        PutLE32(out, uint32_t(encoded.size()));
        out.insert(out.end(), encoded.begin(), encoded.end());
    }
    const auto checksum = Checksum(out);
    out.insert(out.end(), checksum.begin(), checksum.end());
    return out;
}

StoredBlockState DecodeState(const BlockHash &block, uint64_t height,
                             std::span<const uint8_t> bytes) {
    const auto corrupt = [&]() -> UtxoTreeStoreError {
        return UtxoTreeStoreError("utxo tree store is corrupt: the state of block " +
                                  block.GetHex() + " is damaged");
    };
    if (bytes.size() < CHECKSUM_BYTES) {
        throw corrupt();
    }
    const std::span<const uint8_t> body =
        bytes.first(bytes.size() - CHECKSUM_BYTES);
    const auto checksum = Checksum(body);
    if (!std::equal(checksum.begin(), checksum.end(),
                    bytes.end() - CHECKSUM_BYTES)) {
        throw corrupt();
    }
    size_t pos = 0;
    const auto take = [&](size_t n) {
        if (body.size() - pos < n) {
            throw corrupt();
        }
        const std::span<const uint8_t> part = body.subspan(pos, n);
        pos += n;
        return part;
    };
    const auto take_sized = [&]() {
        const std::span<const uint8_t> len = take(4);
        return take(uint32_t(len[0]) | uint32_t(len[1]) << 8 |
                    uint32_t(len[2]) << 16 | uint32_t(len[3]) << 24);
    };
    StoredBlockState state;
    state.height = height;
    const uint8_t has_root = take(1)[0];
    if (has_root > 1) {
        throw corrupt();
    }
    if (has_root) {
        state.utxo_root =
            lotus::v2::SmtDecodeSummary(take(lotus::v2::SMT_NODE_SUMMARY_BYTES));
    }
    std::memcpy(state.parent_hash.begin(), take(32).data(), 32);
    const std::span<const uint8_t> monetary = take_sized();
    try {
        state.mon_state = lotus::v2::DecodeMonetaryState(
            std::vector<uint8_t>(monetary.begin(), monetary.end()));
    } catch (const std::exception &) {
        throw corrupt();
    }
    if (!lotus::v2::DecodeHeaderHistoryFrontier(take_sized(),
                                                state.history_frontier)) {
        throw corrupt();
    }
    const std::span<const uint8_t> bits = take(4);
    state.bits = uint32_t(bits[0]) | uint32_t(bits[1]) << 8 |
                 uint32_t(bits[2]) << 16 | uint32_t(bits[3]) << 24;
    const std::span<const uint8_t> pending = take(4);
    const uint32_t pending_count =
        uint32_t(pending[0]) | uint32_t(pending[1]) << 8 |
        uint32_t(pending[2]) << 16 | uint32_t(pending[3]) << 24;
    for (uint32_t i = 0; i < pending_count; ++i) {
        lotus::v2::Coin coin;
        if (!lotus::v2::DecodeCoinBytes(take_sized(), coin)) {
            throw corrupt();
        }
        state.pending_coinbase.push_back(std::move(coin));
    }
    if (pos != body.size()) {
        throw corrupt();
    }
    return state;
}

} // namespace

BlockStateStore::BlockStateStore(const std::string &dir,
                                 const lotus::v2::ChainId &chain_id)
    : m_store(std::filesystem::path(dir), chain_id) {
    if (const std::optional<lotus::v2::Hash> block = m_store.FlushedBlock()) {
        BlockHash hash;
        std::memcpy(hash.begin(), block->data(), 32);
        std::optional<StoredBlockState> state = ReadState(hash);
        if (!state) {
            throw UtxoTreeStoreError(
                "utxo tree store is corrupt: the state of block " +
                hash.GetHex() + ", whose tree it holds, is missing");
        }
        m_flushed.emplace(hash, std::move(*state));
    }
    lotus::v2::SmtAttachStore(&m_store);
}

BlockStateStore::~BlockStateStore() {
    lotus::v2::SmtDetachStore(&m_store);
}

std::optional<StoredBlockState>
BlockStateStore::ReadState(const BlockHash &block) const {
    const std::optional<lotus::v2::UtxoTreeBlockState> stored =
        m_store.ReadBlockState(StoreKey(block));
    if (!stored) {
        return std::nullopt;
    }
    return DecodeState(block, stored->height, stored->state);
}

BlockStateFlushResult BlockStateStore::Flush(
    const BlockHash &block, const StoredBlockState &state,
    std::span<const std::pair<BlockHash, StoredBlockState>> states,
    uint64_t prune_below_height) {
    using NodePtr = std::shared_ptr<const lotus::v2::SmtNode>;
    // DecodeState refuses a monetary record that does not decode, so a
    // state with one is refused here, before anything is written: a record
    // that cannot be read back is never stored.
    const auto must_decode = [](const BlockHash &hash,
                                const StoredBlockState &stored) {
        if (!lotus::v2::MonetaryStateDecodes(stored.mon_state)) {
            throw lotus::v2::UtxoTreeStoreError(
                "utxo tree store: the monetary state of block " +
                hash.GetHex() + " does not decode, so it is not stored");
        }
    };
    must_decode(block, state);
    for (const auto &[hash, recorded] : states) {
        must_decode(hash, recorded);
    }
    // The difference between the stored tree and the block's tree. Only the
    // parts that differ are entered.
    std::vector<NodePtr> entered;
    std::vector<lotus::v2::Hash> left;
    lotus::v2::SmtDiff(
        m_flushed ? m_flushed->second.utxo_root : nullptr, state.utxo_root,
        [&](const lotus::v2::Hash &digest) { left.push_back(digest); },
        [&](const NodePtr &node) { entered.push_back(node); });
    // Key order, so the store is written from one end to the other.
    std::sort(entered.begin(), entered.end(),
              [](const NodePtr &a, const NodePtr &b) {
                  return a->digest < b->digest;
              });
    std::sort(left.begin(), left.end());

    BlockStateFlushResult result;
    {
        lotus::v2::UtxoTreeStore::Flush flush(m_store);
        size_t put = 0;
        size_t del = 0;
        while (put < entered.size() || del < left.size()) {
            if (del == left.size() ||
                (put < entered.size() && entered[put]->digest < left[del])) {
                flush.PutNode(entered[put]->digest,
                              lotus::v2::SmtEncodeNode(*entered[put]));
                ++put;
            } else {
                flush.DeleteNode(left[del]);
                ++del;
            }
        }
        for (const auto &[hash, recorded] : states) {
            flush.PutBlockState(StoreKey(hash), recorded.height,
                                EncodeState(recorded));
        }
        flush.PutBlockState(StoreKey(block), state.height, EncodeState(state));
        if (prune_below_height != 0) {
            flush.PruneBlockStates(prune_below_height);
        }
        flush.Commit(StoreKey(block));
        result.nodes_written = flush.NodesPut();
        result.nodes_deleted = flush.NodesDeleted();
        result.bytes_written = flush.BytesPut();
        result.states_written = states.size() + 1;
    }

    // The next block reads these nodes first; spare it the store.
    for (const NodePtr &node : entered) {
        lotus::v2::SmtCacheNode(node);
    }
    StoredBlockState flushed = state;
    if (flushed.utxo_root) {
        flushed.utxo_root = lotus::v2::SmtUnloaded(*flushed.utxo_root);
    }
    m_flushed.emplace(block, std::move(flushed));
    return result;
}
