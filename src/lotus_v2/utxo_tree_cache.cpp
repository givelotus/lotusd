// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "utxo_tree_cache.h"

#include "sparse_state.h"
#include "utxo_tree_store.h"

#include <array>
#include <atomic>
#include <cstring>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>

namespace lotus::v2 {

namespace {

constexpr uint8_t RECORD_LEAF = 0x00;
constexpr uint8_t RECORD_INTERIOR = 0x01;
constexpr size_t INTERIOR_RECORD_BYTES = 1 + 2 + 2 * SMT_NODE_SUMMARY_BYTES;

// A node or a coin as allocated by make_shared: the object, the control
// block and allocator rounding.
constexpr size_t SHARED_OVERHEAD = 32;
// The cache's own list and index entry for a node.
constexpr size_t ENTRY_OVERHEAD = 128;

std::string HexStr(const Hash &hash) {
    static constexpr char DIGITS[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 * hash.size());
    for (const uint8_t byte : hash) {
        out.push_back(DIGITS[byte >> 4]);
        out.push_back(DIGITS[byte & 15]);
    }
    return out;
}

[[noreturn]] void ThrowCorrupt(const Hash &digest, const char *what) {
    throw UtxoTreeStoreError("utxo tree store is corrupt: node " +
                             HexStr(digest) + " " + what);
}

void PutLE(std::vector<uint8_t> &out, uint64_t value, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) {
        out.push_back(uint8_t(value >> (8 * i)));
    }
}

uint64_t GetLE(const uint8_t *in, unsigned bytes) {
    uint64_t value = 0;
    for (unsigned i = 0; i < bytes; ++i) {
        value |= uint64_t{in[i]} << (8 * i);
    }
    return value;
}

// What a loaded node takes in memory: itself, and either its coin with the
// buffers the coin owns (about the size of its record) or its two unloaded
// children.
size_t NodeCharge(const SmtNode &node, size_t record_bytes) {
    const size_t one = sizeof(SmtNode) + SHARED_OVERHEAD;
    if (node.IsLeaf()) {
        return ENTRY_OVERHEAD + one + sizeof(Coin) + SHARED_OVERHEAD +
               record_bytes;
    }
    return ENTRY_OVERHEAD + 3 * one;
}

struct DigestHasher {
    size_t operator()(const Hash &digest) const noexcept {
        // A digest is uniformly distributed. The first byte picks the shard.
        uint64_t word;
        std::memcpy(&word, digest.data() + 8, sizeof(word));
        return size_t(word);
    }
};

class NodeCache {
public:
    SmtNodePtr Find(const Hash &digest) {
        Shard &shard = ShardOf(digest);
        std::lock_guard<std::mutex> lock(shard.mutex);
        const auto it = shard.index.find(digest);
        if (it == shard.index.end()) {
            m_misses.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
        m_hits.fetch_add(1, std::memory_order_relaxed);
        return it->second->node;
    }

    // Returns the node the cache holds for the digest: `node`, or the one
    // that was there already.
    SmtNodePtr Insert(SmtNodePtr node, size_t charge) {
        const size_t shard_budget =
            m_budget.load(std::memory_order_relaxed) / SHARDS;
        Shard &shard = ShardOf(node->digest);
        // Evicted nodes are freed after the lock is released.
        std::list<Entry> evicted;
        std::lock_guard<std::mutex> lock(shard.mutex);
        const auto it = shard.index.find(node->digest);
        if (it != shard.index.end()) {
            shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
            return it->second->node;
        }
        shard.lru.push_front(Entry{node, charge});
        shard.index.emplace(node->digest, shard.lru.begin());
        shard.bytes += charge;
        while (shard.bytes > shard_budget && !shard.lru.empty()) {
            const auto last = std::prev(shard.lru.end());
            shard.bytes -= last->charge;
            shard.index.erase(last->node->digest);
            evicted.splice(evicted.begin(), shard.lru, last);
        }
        return node;
    }

    void Clear() {
        for (Shard &shard : m_shards) {
            std::list<Entry> dropped;
            std::lock_guard<std::mutex> lock(shard.mutex);
            shard.index.clear();
            dropped.swap(shard.lru);
            shard.bytes = 0;
        }
    }

    void SetBudget(size_t bytes) {
        m_budget.store(bytes, std::memory_order_relaxed);
        Clear();
    }

    SmtNodeCacheStats Stats() {
        SmtNodeCacheStats stats;
        for (Shard &shard : m_shards) {
            std::lock_guard<std::mutex> lock(shard.mutex);
            stats.bytes += shard.bytes;
            stats.nodes += shard.index.size();
        }
        stats.hits = m_hits.load(std::memory_order_relaxed);
        stats.misses = m_misses.load(std::memory_order_relaxed);
        return stats;
    }

private:
    static constexpr size_t SHARDS = 64;
    struct Entry {
        SmtNodePtr node;
        size_t charge;
    };
    struct Shard {
        std::mutex mutex;
        std::list<Entry> lru; // most recently used first
        std::unordered_map<Hash, std::list<Entry>::iterator, DigestHasher>
            index;
        size_t bytes{0};
    };

    Shard &ShardOf(const Hash &digest) { return m_shards[digest[0] % SHARDS]; }

    std::array<Shard, SHARDS> m_shards;
    std::atomic<size_t> m_budget{SMT_NODE_CACHE_BYTES};
    std::atomic<uint64_t> m_hits{0};
    std::atomic<uint64_t> m_misses{0};
};

// Never destroyed: stores are closed, and detach themselves, while static
// objects are being destroyed.
NodeCache &Cache() {
    static NodeCache *const cache = new NodeCache;
    return *cache;
}

std::atomic<const UtxoTreeStore *> g_store{nullptr};

// A child as its parent's record names it must be the node its own record
// gives. The digest covers the coin of a leaf and the prefix and child
// digests of an interior node; the sums are checked here, level by level.
bool SameSummary(const SmtNode &named, const SmtNode &loaded) {
    return named.depth == loaded.depth && named.count == loaded.count &&
           named.total_value.lo == loaded.total_value.lo &&
           named.total_value.hi == loaded.total_value.hi &&
           named.min_expiration_height == loaded.min_expiration_height &&
           KeyPrefix(named.key, named.depth) ==
               KeyPrefix(loaded.key, loaded.depth);
}

// `node` itself as a loaded shared pointer.
SmtNodePtr Loaded(const SmtNodePtr &node) {
    return node->IsLoaded() ? node : SmtLoadUnloaded(*node);
}

} // namespace

void SmtAttachStore(const UtxoTreeStore *store) {
    g_store.store(store, std::memory_order_release);
    Cache().Clear();
}

SmtNodePtr SmtLoadUnloaded(const SmtNode &node) {
    SmtNodePtr loaded = Cache().Find(node.digest);
    if (!loaded) {
        const UtxoTreeStore *store = g_store.load(std::memory_order_acquire);
        if (!store) {
            throw UtxoTreeStoreError("utxo tree node " + HexStr(node.digest) +
                                     " is not loaded and no store is open");
        }
        const std::optional<std::vector<uint8_t>> record =
            store->ReadNode(node.digest);
        if (!record) {
            throw UtxoTreeStoreError("utxo tree store is corrupt: node " +
                                     HexStr(node.digest) + " is missing");
        }
        SmtNodePtr decoded = SmtDecodeNode(node.digest, *record);
        const size_t charge = NodeCharge(*decoded, record->size());
        loaded = Cache().Insert(std::move(decoded), charge);
    }
    if (!SameSummary(node, *loaded)) {
        ThrowCorrupt(node.digest, "does not have the sums its parent recorded");
    }
    return loaded;
}

SmtNodePtr SmtUnloaded(const SmtNode &node) {
    auto out = std::make_shared<SmtNode>();
    out->digest = node.digest;
    out->count = node.count;
    out->min_expiration_height = node.min_expiration_height;
    out->depth = node.depth;
    out->total_value = node.total_value;
    out->key = node.key;
    return out;
}

void SmtEncodeSummary(const SmtNode &node, std::vector<uint8_t> &out) {
    out.insert(out.end(), node.digest.begin(), node.digest.end());
    out.insert(out.end(), node.key.begin(), node.key.end());
    PutLE(out, node.depth, 2);
    PutLE(out, node.count, 8);
    PutLE(out, node.total_value.lo, 8);
    PutLE(out, node.total_value.hi, 8);
    PutLE(out, node.min_expiration_height, 4);
}

SmtNodePtr SmtDecodeSummary(std::span<const uint8_t> in) {
    if (in.size() != SMT_NODE_SUMMARY_BYTES) {
        throw UtxoTreeStoreError(
            "utxo tree store is corrupt: a node summary has a bad size");
    }
    auto node = std::make_shared<SmtNode>();
    const uint8_t *p = in.data();
    std::memcpy(node->digest.data(), p, 32);
    std::memcpy(node->key.data(), p + 32, 32);
    node->depth = uint16_t(GetLE(p + 64, 2));
    node->count = GetLE(p + 66, 8);
    node->total_value.lo = GetLE(p + 74, 8);
    node->total_value.hi = GetLE(p + 82, 8);
    node->min_expiration_height = uint32_t(GetLE(p + 90, 4));
    if (node->depth > UTXO_LEAF_DEPTH || node->count == 0 ||
        (node->IsLeaf() ? node->count != 1 : node->count < 2)) {
        ThrowCorrupt(node->digest, "is named with an impossible depth or count");
    }
    return node;
}

std::vector<uint8_t> SmtEncodeNode(const SmtNode &node) {
    std::vector<uint8_t> out;
    if (node.IsLeaf()) {
        std::vector<uint8_t> coin;
        if (!EncodeCoin(*node.coin, coin)) {
            // A leaf only exists for a coin that UtxoLeaf accepted.
            throw UtxoTreeStoreError("utxo tree leaf " + HexStr(node.digest) +
                                     " holds a coin that cannot be encoded");
        }
        out.reserve(1 + coin.size());
        out.push_back(RECORD_LEAF);
        out.insert(out.end(), coin.begin(), coin.end());
        return out;
    }
    out.reserve(INTERIOR_RECORD_BYTES);
    out.push_back(RECORD_INTERIOR);
    PutLE(out, node.depth, 2);
    SmtEncodeSummary(*node.child[0], out);
    SmtEncodeSummary(*node.child[1], out);
    return out;
}

SmtNodePtr SmtDecodeNode(const Hash &digest, std::span<const uint8_t> record) {
    if (record.empty()) {
        ThrowCorrupt(digest, "has an empty record");
    }
    if (record[0] == RECORD_LEAF) {
        Coin coin;
        Hash leaf_hash;
        if (!DecodeCoinBytes(record.subspan(1), coin) ||
            !UtxoLeaf(coin, leaf_hash)) {
            ThrowCorrupt(digest, "does not hold a coin");
        }
        if (leaf_hash != digest) {
            ThrowCorrupt(digest, "holds a coin that hashes to another digest");
        }
        return MakeSmtLeaf(coin, OutpointKey(coin.outpoint), leaf_hash);
    }
    if (record[0] != RECORD_INTERIOR ||
        record.size() != INTERIOR_RECORD_BYTES) {
        ThrowCorrupt(digest, "has a record of an unknown form");
    }
    auto node = std::make_shared<SmtNode>();
    node->depth = uint16_t(GetLE(record.data() + 1, 2));
    node->child[0] =
        SmtDecodeSummary(record.subspan(3, SMT_NODE_SUMMARY_BYTES));
    node->child[1] = SmtDecodeSummary(
        record.subspan(3 + SMT_NODE_SUMMARY_BYTES, SMT_NODE_SUMMARY_BYTES));
    const SmtNode &left = *node->child[0];
    const SmtNode &right = *node->child[1];
    // The children are below the split and on their own sides of it.
    if (node->depth >= UTXO_LEAF_DEPTH || left.depth <= node->depth ||
        right.depth <= node->depth ||
        FirstDifferentBit(left.key, right.key) != node->depth ||
        SmtKeyBit(left.key, node->depth)) {
        ThrowCorrupt(digest, "names children that are not below its split");
    }
    SmtSumChildren(*node);
    node->Refresh();
    if (node->digest != digest) {
        ThrowCorrupt(digest, "has a record that hashes to another digest");
    }
    return node;
}

void SmtCacheNode(const SmtNodePtr &node, size_t record_bytes) {
    const size_t charge = NodeCharge(*node, record_bytes);
    if (node->IsLeaf()) {
        Cache().Insert(node, charge);
        return;
    }
    // The cache must not own what is below a node, or it would hold whole
    // subtrees it has not accounted for.
    auto detached = std::make_shared<SmtNode>(*node);
    for (auto &child : detached->child) {
        if (child->IsLoaded()) {
            child = SmtUnloaded(*child);
        }
    }
    Cache().Insert(std::move(detached), charge);
}

void SmtDiff(const SmtNodePtr &a, const SmtNodePtr &b,
             const std::function<void(const Hash &)> &only_a,
             const std::function<void(const SmtNodePtr &)> &only_b) {
    if (!a) {
        SmtForEachNode(b, only_b);
        return;
    }
    if (!b) {
        SmtForEachDigest(a, only_a);
        return;
    }
    if (a->digest == b->digest) {
        return;
    }
    // A digest fixes where its node is: a leaf's covers its key, an interior
    // node's its prefix. So the same node can only be met at the same place
    // in both trees, and two subtrees over disjoint key ranges share nothing.
    const unsigned split = FirstDifferentBit(a->key, b->key);
    const unsigned shallower = std::min(a->depth, b->depth);
    if (split < shallower) {
        SmtForEachDigest(a, only_a);
        SmtForEachNode(b, only_b);
        return;
    }
    if (a->depth == b->depth) {
        // Same place, different node. (Two leaves get here only with the
        // same key, since split >= 256.)
        only_a(a->digest);
        const SmtNodePtr loaded_b = Loaded(b);
        only_b(loaded_b);
        if (a->IsLeaf()) {
            return;
        }
        SmtNodePtr hold;
        const SmtNode *loaded_a = SmtLoad(a, hold);
        SmtDiff(loaded_a->child[0], loaded_b->child[0], only_a, only_b);
        SmtDiff(loaded_a->child[1], loaded_b->child[1], only_a, only_b);
        return;
    }
    if (a->depth < b->depth) {
        // `a` splits where `b` does not: `b` lies under one child of `a`,
        // and the other child has nothing in common with `b`.
        only_a(a->digest);
        SmtNodePtr hold;
        const SmtNode *loaded_a = SmtLoad(a, hold);
        const unsigned bit = SmtKeyBit(b->key, a->depth);
        SmtDiff(loaded_a->child[bit], b, only_a, only_b);
        SmtForEachDigest(loaded_a->child[1 - bit], only_a);
        return;
    }
    const SmtNodePtr loaded_b = Loaded(b);
    only_b(loaded_b);
    const unsigned bit = SmtKeyBit(a->key, b->depth);
    SmtDiff(a, loaded_b->child[bit], only_a, only_b);
    SmtForEachNode(loaded_b->child[1 - bit], only_b);
}

void SmtForEachDigest(const SmtNodePtr &root,
                      const std::function<void(const Hash &)> &fn) {
    if (!root) {
        return;
    }
    fn(root->digest);
    if (root->IsLeaf()) {
        return;
    }
    SmtNodePtr hold;
    const SmtNode *loaded = SmtLoad(root, hold);
    SmtForEachDigest(loaded->child[0], fn);
    SmtForEachDigest(loaded->child[1], fn);
}

void SmtForEachNode(const SmtNodePtr &root,
                    const std::function<void(const SmtNodePtr &)> &fn) {
    if (!root) {
        return;
    }
    const SmtNodePtr loaded = Loaded(root);
    fn(loaded);
    if (loaded->IsLeaf()) {
        return;
    }
    SmtForEachNode(loaded->child[0], fn);
    SmtForEachNode(loaded->child[1], fn);
}

SmtNodeCacheStats GetSmtNodeCacheStats() {
    return Cache().Stats();
}

void SetSmtNodeCacheBytesForTest(size_t bytes) {
    Cache().SetBudget(bytes);
}

} // namespace lotus::v2
