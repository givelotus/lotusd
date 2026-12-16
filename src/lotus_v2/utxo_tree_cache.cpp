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
#include <shared_mutex>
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
    for (size_t i = hash.size(); i-- > 0;) {
        const uint8_t byte = hash[i];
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

// What the cache holds for a loaded node: its entry, the node, and for an
// interior node its two unloaded children.
size_t NodeCharge(const SmtNode &node) {
    const size_t stubs =
        node.IsLeaf() ? 0 : 2 * (sizeof(SmtNode) + SHARED_OVERHEAD);
    return ENTRY_OVERHEAD + SmtNodeMemory(node) + stubs;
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

// The attached stores. Readers hold the lock shared while they read from
// a store, so a store is not closed under them.
std::shared_mutex g_stores_mutex;
std::vector<const UtxoTreeStore *> g_stores;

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
struct SmtHeldState {
    SmtNodePtr root;
    std::vector<std::shared_ptr<const void>> holds;

    bool Dropped() const noexcept {
        for (const auto &hold : holds) {
            if (UtxoTreeStore::IsHoldDropped(hold)) {
                return true;
            }
        }
        return false;
    }
};

struct SmtHeldDeleter {
    std::shared_ptr<const SmtHeldState> state;
    void operator()(const SmtNode *) const noexcept {}
};

thread_local const SmtHeldState *g_active_held{nullptr};

const SmtHeldState *HeldStateOf(const SmtNodePtr &node) noexcept {
    if (const auto *deleter = std::get_deleter<SmtHeldDeleter>(node)) {
        return deleter->state.get();
    }
    return nullptr;
}

SmtNodePtr Loaded(const SmtNodePtr &node) {
    return node->IsLoaded() ? node : SmtLoadUnloaded(node);
}

} // namespace

void SmtAttachStore(const UtxoTreeStore *store) {
    {
        std::unique_lock<std::shared_mutex> lock(g_stores_mutex);
        g_stores.push_back(store);
    }
    Cache().Clear();
}

void SmtDetachStore(const UtxoTreeStore *store) {
    {
        std::unique_lock<std::shared_mutex> lock(g_stores_mutex);
        std::erase(g_stores, store);
    }
    Cache().Clear();
}

size_t SmtNodeMemory(const SmtNode &node) {
    size_t bytes = sizeof(SmtNode) + SHARED_OVERHEAD;
    if (node.coin) {
        const Output &output = node.coin->output;
        bytes += sizeof(Coin) + SHARED_OVERHEAD +
                 output.branches.capacity() * sizeof(Hash32) +
                 output.paths.capacity() * sizeof(std::vector<uint8_t>);
        for (const std::vector<uint8_t> &path : output.paths) {
            bytes += path.capacity();
        }
        if (output.legacy_script) {
            bytes += output.legacy_script->capacity();
        }
    }
    return bytes;
}

SmtNodePtr SmtLoadUnloaded(const SmtNode &node) {
    SmtNodePtr loaded = Cache().Find(node.digest);
    if (!loaded) {
        std::optional<std::vector<uint8_t>> record;
        {
            std::shared_lock<std::shared_mutex> lock(g_stores_mutex);
            if (g_stores.empty()) {
                throw UtxoTreeStoreError("utxo tree node " +
                                         HexStr(node.digest) +
                                         " is not loaded and no store is open");
            }
            for (const UtxoTreeStore *store : g_stores) {
                record = store->ReadNode(node.digest);
                if (record) {
                    break;
                }
            }
        }
        if (!record) {
            if (g_active_held && g_active_held->Dropped()) {
                throw UtxoTreeStaleReadError(
                    "utxo tree node " + HexStr(node.digest) +
                    " is no longer stored: the tree read is older than "
                    "the node keeps for its readers");
            }
            throw UtxoTreeStoreError("utxo tree store is corrupt: node " +
                                     HexStr(node.digest) + " is missing");
        }
        SmtNodePtr decoded = SmtDecodeNode(node.digest, *record);
        const size_t charge = NodeCharge(*decoded);
        loaded = Cache().Insert(std::move(decoded), charge);
    }
    if (!SameSummary(node, *loaded)) {
        ThrowCorrupt(node.digest, "does not have the sums its parent recorded");
    }
    return loaded;
}

SmtNodePtr SmtLoadUnloaded(const SmtNodePtr &node) {
    if (const SmtHeldState *state = HeldStateOf(node)) {
        const SmtHeldState *prev = g_active_held;
        g_active_held = state;
        struct Restore {
            const SmtHeldState *prev;
            ~Restore() noexcept { g_active_held = prev; }
        } restore{prev};
        return SmtLoadUnloaded(*node);
    }
    return SmtLoadUnloaded(*node);
}

SmtReadScope::SmtReadScope(const SmtNodePtr &root) noexcept
    : m_prev(g_active_held) {
    if (const SmtHeldState *state = HeldStateOf(root)) {
        g_active_held = state;
    }
}

SmtReadScope::~SmtReadScope() noexcept {
    g_active_held = static_cast<const SmtHeldState *>(m_prev);
}

SmtNodePtr SmtHeld(const SmtNodePtr &root) {
    if (!root) {
        return root;
    }
    auto state = std::make_shared<SmtHeldState>();
    state->root = root;
    {
        std::shared_lock<std::shared_mutex> lock(g_stores_mutex);
        for (const UtxoTreeStore *store : g_stores) {
            state->holds.push_back(store->Hold());
        }
    }
    const SmtNode *node = state->root.get();
    return SmtNodePtr(node, SmtHeldDeleter{std::move(state)});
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

void SmtCacheNode(const SmtNodePtr &node) {
    const size_t charge = NodeCharge(*node);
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

namespace {
// `node` with these children, which are the same subtrees as its own.
SmtNodePtr WithChildren(const SmtNodePtr &node, SmtNodePtr left,
                        SmtNodePtr right) {
    if (left == node->child[0] && right == node->child[1]) {
        return node;
    }
    auto copy = std::make_shared<SmtNode>(*node);
    copy->child = {std::move(left), std::move(right)};
    return copy;
}
} // namespace

SmtNodePtr SmtGraft(const SmtNodePtr &a, const SmtNodePtr &b,
                    const std::function<void(const SmtNodePtr &)> &only_b) {
    // The cases are those of SmtDiff.
    if (!b) {
        return nullptr;
    }
    if (!a) {
        SmtForEachNode(b, only_b);
        return b;
    }
    if (a->digest == b->digest) {
        return a;
    }
    const unsigned split = FirstDifferentBit(a->key, b->key);
    const unsigned shallower = std::min(a->depth, b->depth);
    if (split < shallower) {
        SmtForEachNode(b, only_b);
        return b;
    }
    if (a->depth < b->depth) {
        SmtNodePtr hold;
        const SmtNode *loaded_a = SmtLoad(a, hold);
        return SmtGraft(loaded_a->child[SmtKeyBit(b->key, a->depth)], b,
                        only_b);
    }
    const SmtNodePtr loaded_b = Loaded(b);
    only_b(loaded_b);
    if (loaded_b->IsLeaf()) {
        return loaded_b;
    }
    if (a->depth == b->depth) {
        SmtNodePtr hold;
        const SmtNode *loaded_a = SmtLoad(a, hold);
        return WithChildren(
            loaded_b,
            SmtGraft(loaded_a->child[0], loaded_b->child[0], only_b),
            SmtGraft(loaded_a->child[1], loaded_b->child[1], only_b));
    }
    const unsigned bit = SmtKeyBit(a->key, b->depth);
    std::array<SmtNodePtr, 2> children = loaded_b->child;
    children[bit] = SmtGraft(a, loaded_b->child[bit], only_b);
    SmtForEachNode(loaded_b->child[1 - bit], only_b);
    return WithChildren(loaded_b, std::move(children[0]),
                        std::move(children[1]));
}

namespace {

void SmtForEachDigestRec(const SmtNodePtr &root,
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
    SmtForEachDigestRec(loaded->child[0], fn);
    SmtForEachDigestRec(loaded->child[1], fn);
}

void SmtForEachNodeRec(const SmtNodePtr &root,
                       const std::function<void(const SmtNodePtr &)> &fn) {
    if (!root) {
        return;
    }
    const SmtNodePtr loaded = Loaded(root);
    fn(loaded);
    if (loaded->IsLeaf()) {
        return;
    }
    SmtForEachNodeRec(loaded->child[0], fn);
    SmtForEachNodeRec(loaded->child[1], fn);
}

SmtNodePtr SmtResidentRec(const SmtNodePtr &root) {
    if (!root) {
        return nullptr;
    }
    const SmtNodePtr loaded = Loaded(root);
    if (loaded->IsLeaf()) {
        return loaded;
    }
    SmtNodePtr left = SmtResidentRec(loaded->child[0]);
    SmtNodePtr right = SmtResidentRec(loaded->child[1]);
    if (left == loaded->child[0] && right == loaded->child[1]) {
        return loaded;
    }
    auto resident = std::make_shared<SmtNode>(*loaded);
    resident->child = {std::move(left), std::move(right)};
    return resident;
}

} // namespace

void SmtForEachDigest(const SmtNodePtr &root,
                      const std::function<void(const Hash &)> &fn) {
    SmtReadScope scope(root);
    SmtForEachDigestRec(root, fn);
}

void SmtForEachNode(const SmtNodePtr &root,
                    const std::function<void(const SmtNodePtr &)> &fn) {
    SmtReadScope scope(root);
    SmtForEachNodeRec(root, fn);
}

SmtNodePtr SmtResident(const SmtNodePtr &root) {
    SmtReadScope scope(root);
    return SmtResidentRec(root);
}

SmtNodeCacheStats GetSmtNodeCacheStats() {
    return Cache().Stats();
}

void SetSmtNodeCacheBytesForTest(size_t bytes) {
    Cache().SetBudget(bytes);
}

} // namespace lotus::v2
