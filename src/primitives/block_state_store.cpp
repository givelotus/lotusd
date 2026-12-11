// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block_state_store.h>

#include <crypto/sha256.h>
#include <lotus_v2/sparse_state.h>
#include <lotus_v2/utxo_tree_cache.h>

#include <cstring>
#include <filesystem>
#include <vector>

// A state as the store's version record carries it (opaque to the store):
//
//   u8 has_root || root summary (when has_root) || parent block hash[32]
//   || u32 n || monetary state (n bytes, committed form)
//   || u32 m || header history frontier (m bytes)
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
    const auto checksum = Checksum(out);
    out.insert(out.end(), checksum.begin(), checksum.end());
    return out;
}

StoredBlockState DecodeState(const BlockHash &block,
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
                                                state.history_frontier) ||
        pos != body.size()) {
        throw corrupt();
    }
    return state;
}

} // namespace

BlockStateStore::BlockStateStore(const std::string &dir,
                                     const lotus::v2::ChainId &chain_id)
    : m_store(std::filesystem::path(dir), chain_id) {
    lotus::v2::SmtAttachStore(&m_store);
}

BlockStateStore::~BlockStateStore() {
    lotus::v2::SmtAttachStore(nullptr);
}

bool BlockStateStore::Has(const BlockHash &block) const {
    return m_store.HasVersion(StoreKey(block));
}

std::optional<StoredBlockState>
BlockStateStore::Read(const BlockHash &block) const {
    const std::optional<lotus::v2::UtxoTreeVersion> version =
        m_store.ReadVersion(StoreKey(block));
    if (!version) {
        return std::nullopt;
    }
    return DecodeState(block, version->state);
}

bool BlockStateStore::Commit(const BlockHash &block, uint64_t height,
                               const StoredBlockState &state,
                               const BlockHash &link) {
    if (Has(block)) {
        return false;
    }
    std::optional<lotus::v2::Hash> link_key;
    std::shared_ptr<const lotus::v2::SmtNode> link_root;
    if (!link.IsNull()) {
        if (const std::optional<StoredBlockState> linked = Read(link)) {
            link_key = StoreKey(link);
            link_root = linked->utxo_root;
        }
    }

    std::vector<std::shared_ptr<const lotus::v2::SmtNode>> created;
    std::vector<std::vector<uint8_t>> records;
    std::vector<lotus::v2::Hash> link_only;
    lotus::v2::SmtDiff(
        link_root, state.utxo_root,
        [&](const lotus::v2::Hash &digest) { link_only.push_back(digest); },
        [&](const std::shared_ptr<const lotus::v2::SmtNode> &node) {
            records.push_back(lotus::v2::SmtEncodeNode(*node));
            created.push_back(node);
        });
    std::vector<lotus::v2::UtxoTreeNodeRecord> v_only;
    v_only.reserve(created.size());
    for (size_t i = 0; i < created.size(); ++i) {
        v_only.push_back({created[i]->digest, records[i]});
    }
    if (!m_store.CommitVersion(StoreKey(block), height, link_key,
                               EncodeState(state), v_only, link_only)) {
        return false;
    }
    // The next block reads these nodes first; spare it the store.
    for (size_t i = 0; i < created.size(); ++i) {
        lotus::v2::SmtCacheNode(created[i], records[i].size());
    }
    return true;
}

void BlockStateStore::Sync() {
    m_store.Sync();
}

void BlockStateStore::Prune(uint64_t below_height) {
    m_store.Prune(below_height);
    // What is left below the height and attached to nothing is a state that
    // was stored whole and whose neighbours, if it ever had any, are gone.
    // No stored difference names its nodes, so walk its tree.
    for (const lotus::v2::UtxoTreeVersionInfo &version : m_store.ListVersions()) {
        if (version.height >= below_height) {
            break;
        }
        if (version.degree != 0) {
            continue;
        }
        const std::optional<lotus::v2::UtxoTreeVersion> stored =
            m_store.ReadVersion(version.block);
        if (!stored) {
            continue;
        }
        BlockHash block;
        std::memcpy(block.begin(), version.block.data(), 32);
        const std::shared_ptr<const lotus::v2::SmtNode> root =
            DecodeState(block, stored->state).utxo_root;
        m_store.DropUnlinkedVersion(
            version.block,
            [&](const lotus::v2::UtxoTreeStore::ReleaseNode &release) {
                lotus::v2::SmtForEachDigest(root, release);
            });
    }
}
