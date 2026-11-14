// Where the V2 state cache's memory goes (contrib/bench/v2-state-memory).
// apply.py appends this to primitives/block.cpp, so it can read the cache,
// and registers the getv2statememory RPC. macOS and jemalloc only: it reads
// the task's resident size and jemalloc's statistics and size classes.
#include <mach/mach.h>
#include <type_traits>
#include <unordered_set>
extern "C" int mallctl(const char *, void *, size_t *, void *, size_t);
extern "C" size_t nallocx(size_t, int);

namespace {
size_t DiagAlloc(size_t n) { return n ? nallocx(n, 0) : 0; }
uint64_t DiagJe(const char *name) {
    uint64_t value = 0;
    size_t len = sizeof(value);
    if (mallctl(name, &value, &len, nullptr, 0) != 0) return 0;
    return value;
}
size_t DiagCoinHeap(const lotus::v2::Coin &c) {
    size_t bytes = DiagAlloc(c.output.branches.capacity() * sizeof(lotus::v2::Hash32)) +
                   DiagAlloc(c.output.paths.capacity() * sizeof(std::vector<uint8_t>));
    for (const auto &p : c.output.paths) bytes += DiagAlloc(p.capacity());
    if (c.output.legacy_script) bytes += DiagAlloc(c.output.legacy_script->capacity());
    return bytes;
}
struct DiagTree {
    uint64_t internal{0}, leaves{0}, coins{0}, coin_heap{0};
};
// Counts nodes and coins reachable from root that were not seen before.
void DiagWalk(const SmtNode *root, std::unordered_set<const void *> &seen, DiagTree &out) {
    std::vector<const SmtNode *> stack;
    if (root) stack.push_back(root);
    while (!stack.empty()) {
        const SmtNode *n = stack.back();
        stack.pop_back();
        if (!seen.insert(n).second) continue;
        if (n->coin) {
            ++out.leaves;
            if (seen.insert(n->coin.get()).second) {
                ++out.coins;
                out.coin_heap += DiagCoinHeap(*n->coin);
            }
        } else {
            ++out.internal;
        }
        for (const auto &c : n->child) {
            if (c) stack.push_back(c.get());
        }
    }
}
std::string DiagTreeJson(const DiagTree &t) {
    const size_t node = DiagAlloc(sizeof(std::__shared_weak_count) + sizeof(SmtNode));
    const size_t coin = DiagAlloc(sizeof(std::__shared_weak_count) + sizeof(lotus::v2::Coin));
    return strprintf("{\"internal\":%u,\"leaves\":%u,\"node_alloc\":%u,\"node_bytes\":%u,"
                     "\"coins\":%u,\"coin_alloc\":%u,\"coin_bytes\":%u,\"coin_heap_bytes\":%u}",
                     t.internal, t.leaves, node, (t.internal + t.leaves) * node, t.coins, coin,
                     t.coins * coin, t.coin_heap);
}
} // namespace

std::string V2StateMemoryReportJson(const BlockHash &tip) {
    uint64_t epoch = 1;
    size_t elen = sizeof(epoch);
    mallctl("epoch", &epoch, &elen, &epoch, elen);
    mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count);
    std::string out = strprintf(
        "{\"rss\":%u,\"je_allocated\":%u,\"je_active\":%u,\"je_resident\":%u,\"je_mapped\":%u,"
        "\"je_metadata\":%u,\"je_retained\":%u",
        uint64_t(info.resident_size), DiagJe("stats.allocated"), DiagJe("stats.active"),
        DiagJe("stats.resident"), DiagJe("stats.mapped"), DiagJe("stats.metadata"),
        DiagJe("stats.retained"));

    std::unique_lock<std::mutex> lock(g_v2_utxo_mutex);
    std::unordered_set<const void *> seen;
    seen.reserve(16'000'000);
    DiagTree live, older;
    const auto tip_it = g_v2_state_snapshots.find(tip);
    if (tip_it != g_v2_state_snapshots.end()) DiagWalk(tip_it->second.utxo_root.get(), seen, live);
    out += ",\"tip_cached\":" + std::string(tip_it != g_v2_state_snapshots.end() ? "true" : "false");
    out += ",\"live\":" + DiagTreeJson(live);

    const size_t coin_size = sizeof(
        typename std::remove_cvref_t<decltype(V2BlockStateSnapshot{}.inserted_coins)>::value_type);
    uint64_t erased = 0, erased_bytes = 0, inserted = 0, inserted_bytes = 0, inserted_heap = 0;
    uint64_t inserted_unshared = 0;
    std::string per;
    // The change lists hold either copies of the inserted coins or
    // references to coins; a referenced coin no tree holds is counted once.
    // Generic, so that only the branch for the list's element type compiles.
    auto vectors = [&](const auto &s) {
        using Inserted = typename std::remove_cvref_t<decltype(s.inserted_coins)>::value_type;
        erased += s.erased_outpoints.size();
        erased_bytes += DiagAlloc(s.erased_outpoints.capacity() * sizeof(lotus::v2::Outpoint));
        inserted += s.inserted_coins.size();
        inserted_bytes += DiagAlloc(s.inserted_coins.capacity() * sizeof(Inserted));
        for (const auto &c : s.inserted_coins) {
            if constexpr (std::is_same_v<Inserted, lotus::v2::Coin>) {
                inserted_heap += DiagCoinHeap(c);
            } else if (c && seen.insert(c.get()).second) {
                ++inserted_unshared;
                inserted_heap += DiagAlloc(sizeof(std::__shared_weak_count) +
                                           sizeof(lotus::v2::Coin)) +
                                 DiagCoinHeap(*c);
            }
        }
    };
    // Most recently used first.
    for (const BlockHash &hash : g_v2_state_lru) {
        const auto it = g_v2_state_snapshots.find(hash);
        if (it == g_v2_state_snapshots.end()) continue;
        DiagTree one;
        if (hash != tip) DiagWalk(it->second.utxo_root.get(), seen, one);
        older.internal += one.internal;
        older.leaves += one.leaves;
        older.coins += one.coins;
        older.coin_heap += one.coin_heap;
        vectors(it->second);
        per += strprintf("%s{\"block\":\"%s\",\"new_nodes\":%u,\"new_coins\":%u,\"erased\":%u,"
                         "\"inserted\":%u}",
                         per.empty() ? "" : ",", hash.ToString().substr(0, 16),
                         one.internal + one.leaves, one.coins, it->second.erased_outpoints.size(),
                         it->second.inserted_coins.size());
    }
    DiagTree candidates;
    size_t valid_candidates = 0;
    for (const auto &entry : g_v2_candidate_cache) {
        if (!entry.valid) continue;
        ++valid_candidates;
        DiagWalk(entry.snapshot.utxo_root.get(), seen, candidates);
        vectors(entry.snapshot);
    }
    out += strprintf(",\"snapshots\":%u,\"lru\":%u,\"older\":%s,\"candidates\":%u,"
                     "\"candidate_trees\":%s,\"vectors\":{\"erased\":%u,\"erased_bytes\":%u,"
                     "\"inserted\":%u,\"entry_size\":%u,\"inserted_bytes\":%u,"
                     "\"inserted_unshared\":%u,\"inserted_heap_bytes\":%u},"
                     "\"per_snapshot\":[%s]}",
                     g_v2_state_snapshots.size(), g_v2_state_lru.size(), DiagTreeJson(older),
                     valid_candidates, DiagTreeJson(candidates), erased, erased_bytes, inserted,
                     coin_size, inserted_bytes, inserted_unshared, inserted_heap, per);
    return out;
}
