// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Measures the in-memory UTXO commitment tree for a coin set made of whole
// transactions: how many tree nodes one coin costs, how many nodes one insert
// or erase creates (each created node is hashed exactly once), how many
// coins per second the tree can insert, erase and batch-update, and the peak
// memory of the process.
//
// Usage: lotus_v2_utxo_tree_bench <coins> <outputs-per-transaction>
//            [<store directory> [<node cache MiB> [<blocks>]]]
//
// With a store directory (which must not exist yet) the tree is then flushed
// to a UtxoTreeStore and the same kind of work is measured the way the node
// does it: blocks of erases and inserts change the tree in memory, and every
// so many blocks one flush writes the nodes that entered the tree and deletes
// those that left it, in key order, in one durable transaction. Runs of
// <blocks> blocks (60 unless given) are measured with a flush after every
// block, every 10 blocks and once at the end, each with an empty node cache
// ("cold": every node comes from the store) and with the cache as the
// previous run left it ("warm"); then coin lookups, cold and warm.
//
// Only the public tree interface is used (SmtInsert, SmtErase,
// SmtBatchUpdateParallel, SmtRoot and the child links of a node), so the same
// source measures any tree shape behind that interface.

#include "mempool_overlay.h"
#include "utxo_tree_cache.h"
#include "utxo_tree_store.h"

#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
// windows.h first: psapi.h uses its types.
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

namespace {

using lotus::v2::Coin;
using lotus::v2::Hash;
using lotus::v2::Outpoint;
using lotus::v2::SmtNode;
using NodePtr = std::shared_ptr<const SmtNode>;

struct Rng {
    uint64_t state;
    uint64_t Next() {
        uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    Hash NextHash() {
        Hash h;
        for (size_t i = 0; i < 4; ++i) {
            const uint64_t word = Next();
            for (size_t j = 0; j < 8; ++j) {
                h[8 * i + j] = static_cast<uint8_t>(word >> (8 * j));
            }
        }
        return h;
    }
};

Coin MakeCoin(const Hash &tx_id, uint32_t index) {
    Coin coin;
    coin.outpoint = {tx_id, index};
    coin.output.value = 1000;
    // One spending branch with one path: the smallest valid native output.
    Hash branch;
    branch.fill(0x11);
    coin.output.branches = {branch};
    coin.output.paths = {{0}};
    coin.creation_height = 1;
    return coin;
}

// Appends the coins of whole transactions until `coins` more exist.
void AppendTransactions(Rng &rng, size_t coins, uint32_t outputs_per_tx,
                        std::vector<Coin> &out) {
    const size_t target = out.size() + coins;
    while (out.size() < target) {
        const Hash tx_id = rng.NextHash();
        for (uint32_t i = 0; i < outputs_per_tx && out.size() < target; ++i) {
            out.push_back(MakeCoin(tx_id, i));
        }
    }
}

struct Shape {
    uint64_t nodes{0};
    uint64_t leaves{0};
    uint64_t leaf_path_nodes{0};
    uint64_t max_path_nodes{0};
};

// Walks the whole tree. A leaf's path length is the number of nodes from the
// root to the leaf, both included: the nodes one touch of that coin rehashes.
void Walk(const SmtNode *node, uint64_t path_nodes, Shape &shape) {
    if (!node) {
        return;
    }
    ++shape.nodes;
    if (node->IsLeaf()) {
        ++shape.leaves;
        shape.leaf_path_nodes += path_nodes;
        shape.max_path_nodes = std::max(shape.max_path_nodes, path_nodes);
        return;
    }
    Walk(node->child[0].get(), path_nodes + 1, shape);
    Walk(node->child[1].get(), path_nodes + 1, shape);
}

// Nodes that `root` owns alone. The tree is persistent: an update copies the
// nodes it changes and shares the rest with the previous root. While the
// previous root is alive, a shared node has a second owner, so the nodes
// reachable from `root` through sole-owner links are exactly the ones the
// update created.
uint64_t CountCreated(const NodePtr &node) {
    if (!node || node.use_count() != 1) {
        return 0;
    }
    if (node->IsLeaf()) {
        return 1;
    }
    return 1 + CountCreated(node->child[0]) + CountCreated(node->child[1]);
}

double Seconds(std::chrono::steady_clock::time_point since) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                         since)
        .count();
}

double PeakRssMiB() {
#ifdef WIN32
    // Windows has no getrusage; its peak working set is the same figure.
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &counters,
                                 sizeof(counters))) {
        return 0;
    }
    return static_cast<double>(counters.PeakWorkingSetSize) /
           (1024.0 * 1024.0);
#else
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
#ifdef __APPLE__
    return static_cast<double>(usage.ru_maxrss) / (1024.0 * 1024.0);
#else
    return static_cast<double>(usage.ru_maxrss) / 1024.0;
#endif
#endif
}

struct FlushCost {
    uint64_t flushes{0};
    uint64_t puts{0};
    uint64_t deletes{0};
    uint64_t bytes{0};
    double diff_seconds{0};
    double sort_seconds{0};
    double write_seconds{0};
    double commit_seconds{0};
    double cache_seconds{0};
    double Seconds() const {
        return diff_seconds + sort_seconds + write_seconds + commit_seconds +
               cache_seconds;
    }
};

// Makes `root` the stored tree, as the node's flush does: the difference
// between the stored tree and `root`, sorted by key, puts and deletes merged,
// one transaction. Returns `root` unloaded.
NodePtr FlushTree(lotus::v2::UtxoTreeStore &store, uint32_t number,
                  const NodePtr &stored, const NodePtr &root,
                  FlushCost &cost) {
    Hash block{};
    block[0] = 0xB1;
    for (int i = 0; i < 4; ++i) {
        block[1 + i] = static_cast<uint8_t>(number >> (8 * i));
    }
    auto start = std::chrono::steady_clock::now();
    std::vector<NodePtr> entered;
    std::vector<Hash> left;
    lotus::v2::SmtDiff(
        stored, root, [&](const Hash &digest) { left.push_back(digest); },
        [&](const NodePtr &node) { entered.push_back(node); });
    cost.diff_seconds += Seconds(start);
    start = std::chrono::steady_clock::now();
    std::sort(entered.begin(), entered.end(),
              [](const NodePtr &a, const NodePtr &b) {
                  return a->digest < b->digest;
              });
    std::sort(left.begin(), left.end());
    cost.sort_seconds += Seconds(start);
    start = std::chrono::steady_clock::now();
    {
        lotus::v2::UtxoTreeStore::Flush flush(store);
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
        const uint8_t state = 0;
        flush.PutBlockState(block, number, {&state, 1});
        cost.write_seconds += Seconds(start);
        start = std::chrono::steady_clock::now();
        flush.Commit(block);
        cost.commit_seconds += Seconds(start);
        cost.puts += flush.NodesPut();
        cost.deletes += flush.NodesDeleted();
        cost.bytes += flush.BytesPut();
    }
    start = std::chrono::steady_clock::now();
    for (const NodePtr &node : entered) {
        lotus::v2::SmtCacheNode(node);
    }
    cost.cache_seconds += Seconds(start);
    ++cost.flushes;
    return root ? lotus::v2::SmtUnloaded(*root) : nullptr;
}

uint64_t FileBytes(const char *dir) {
    std::error_code ec;
    const auto size =
        std::filesystem::file_size(std::filesystem::path(dir) / "mdbx.dat", ec);
    return ec ? 0 : size;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 3 || argc > 6) {
        std::fprintf(stderr,
                     "usage: %s <coins> <outputs-per-transaction> "
                     "[<store directory> [<node cache MiB> [<blocks>]]]\n",
                     argv[0]);
        return 2;
    }
    const size_t coin_count = std::strtoull(argv[1], nullptr, 10);
    const uint32_t outputs_per_tx =
        static_cast<uint32_t>(std::strtoul(argv[2], nullptr, 10));
    if (coin_count == 0 || outputs_per_tx == 0) {
        return 2;
    }
    Rng rng{0x6c6f747573ULL};
    std::printf("coins=%zu outputs_per_tx=%u\n", coin_count,
                static_cast<unsigned>(outputs_per_tx));

    // 1. Single-threaded build.
    std::vector<Coin> coins;
    coins.reserve(coin_count);
    AppendTransactions(rng, coin_count, outputs_per_tx, coins);
    NodePtr root;
    auto start = std::chrono::steady_clock::now();
    for (const Coin &coin : coins) {
        lotus::v2::SmtInsert(root, coin);
    }
    const double insert_seconds = Seconds(start);
    std::printf("insert_per_second=%.0f\n", coin_count / insert_seconds);

    Shape shape;
    Walk(root.get(), 1, shape);
    if (shape.leaves != coin_count) {
        std::fprintf(stderr, "tree holds %llu coins, expected %zu\n",
                     static_cast<unsigned long long>(shape.leaves),
                     coin_count);
        return 1;
    }
    std::printf("nodes_per_coin=%.3f\n",
                static_cast<double>(shape.nodes) / coin_count);
    std::printf("mean_path_nodes=%.2f max_path_nodes=%llu\n",
                static_cast<double>(shape.leaf_path_nodes) / coin_count,
                static_cast<unsigned long long>(shape.max_path_nodes));
    std::printf("peak_rss_after_build_mib=%.0f\n", PeakRssMiB());

    // 2. Nodes created (= hashes computed) by one insert and by one erase,
    //    measured on the full tree. Every update is discarded afterwards.
    const size_t sample_txs = std::max<size_t>(1, 2048 / outputs_per_tx);
    uint64_t insert_created = 0;
    uint64_t insert_ops = 0;
    for (size_t t = 0; t < sample_txs; ++t) {
        std::vector<Coin> fresh;
        AppendTransactions(rng, outputs_per_tx, outputs_per_tx, fresh);
        NodePtr with_tx = root;
        for (const Coin &coin : fresh) {
            const NodePtr before = with_tx; // Keeps the shared nodes owned twice.
            lotus::v2::SmtInsert(with_tx, coin);
            insert_created += CountCreated(with_tx);
            ++insert_ops;
        }
    }
    uint64_t erase_created = 0;
    const uint64_t erase_ops = 2048;
    for (uint64_t i = 0; i < erase_ops; ++i) {
        const Coin &victim = coins[rng.Next() % coins.size()];
        NodePtr without = root;
        lotus::v2::SmtErase(without, victim.outpoint);
        erase_created += CountCreated(without);
    }
    std::printf("hashes_per_insert=%.2f\n",
                static_cast<double>(insert_created) / insert_ops);
    std::printf("hashes_per_erase=%.2f\n",
                static_cast<double>(erase_created) / erase_ops);

    // 3. Parallel batch update: each batch spends coins spread over the set
    //    and creates as many coins in new whole transactions.
    const size_t batch_coins = std::min<size_t>(coin_count / 10, 10000);
    const size_t batches = 5;
    std::vector<size_t> order(coins.size());
    for (size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    for (size_t i = order.size(); i > 1; --i) {
        std::swap(order[i - 1], order[rng.Next() % i]);
    }
    size_t next_victim = 0;
    double batch_seconds = 0;
    for (size_t b = 0; b < batches; ++b) {
        std::vector<Outpoint> erased;
        erased.reserve(batch_coins);
        for (size_t i = 0; i < batch_coins; ++i) {
            erased.push_back(coins[order[next_victim++]].outpoint);
        }
        std::vector<Coin> inserted;
        inserted.reserve(batch_coins);
        AppendTransactions(rng, batch_coins, outputs_per_tx, inserted);
        start = std::chrono::steady_clock::now();
        lotus::v2::SmtBatchUpdateParallel(root, erased, inserted);
        batch_seconds += Seconds(start);
    }
    std::printf("batch_touches_per_second=%.0f (batches of %zu erases + %zu "
                "inserts)\n",
                2.0 * batch_coins * batches / batch_seconds, batch_coins,
                batch_coins);

    // 4. Single-threaded erase of coins spread over the set.
    const size_t erase_count = std::min<size_t>(coin_count / 10, 20000);
    start = std::chrono::steady_clock::now();
    for (size_t i = 0; i < erase_count; ++i) {
        lotus::v2::SmtErase(root, coins[order[next_victim++]].outpoint);
    }
    const double erase_seconds = Seconds(start);
    std::printf("erase_per_second=%.0f\n", erase_count / erase_seconds);

    Shape after;
    Walk(root.get(), 1, after);
    if (after.leaves != coin_count - erase_count) {
        std::fprintf(stderr, "tree holds %llu coins after the updates\n",
                     static_cast<unsigned long long>(after.leaves));
        return 1;
    }
    const Hash digest = lotus::v2::SmtRoot(root);
    std::printf("root=");
    for (uint8_t byte : digest) {
        std::printf("%02x", byte);
    }
    std::printf("\npeak_rss_mib=%.0f\n", PeakRssMiB());
    if (argc < 4) {
        return 0;
    }

    // 5. The same tree in a store, read through the node cache.
    lotus::v2::UtxoTreeStore store(argv[3], Hash{});
    lotus::v2::SmtAttachStore(&store);
    const auto empty_cache = [&] {
        lotus::v2::SmtDetachStore(&store);
        lotus::v2::SmtAttachStore(&store);
    };
    if (argc >= 5) {
        lotus::v2::SetSmtNodeCacheBytesForTest(
            std::strtoull(argv[4], nullptr, 10) << 20);
    }
    const size_t blocks = argc == 6 ? std::strtoull(argv[5], nullptr, 10) : 60;
    uint32_t flush_number = 0;
    FlushCost first;
    root = FlushTree(store, flush_number++, nullptr, root, first);
    std::printf("store_write_coins_per_second=%.0f (%llu nodes, %.1f MiB of "
                "keys and records, %.3f s; file %.1f MiB)\n",
                after.leaves / first.Seconds(),
                static_cast<unsigned long long>(first.puts),
                first.bytes / 1048576.0, first.Seconds(),
                FileBytes(argv[3]) / 1048576.0);
    std::printf("peak_rss_after_first_flush_mib=%.0f\n", PeakRssMiB());

    const size_t block_coins = std::min<size_t>(coin_count / 50, 1000);
    const size_t lookups = std::min<size_t>(coin_count / 10, 20000);
    // The coins in the tree: blocks spend any of them, old or new.
    std::vector<Outpoint> live;
    live.reserve(coins.size());
    for (size_t i = next_victim; i < order.size(); ++i) {
        live.push_back(coins[order[i]].outpoint);
    }
    for (const size_t interval : {size_t{1}, size_t{10}, blocks}) {
        for (const bool cold : {true, false}) {
            if (cold) {
                empty_cache();
            }
            double update_seconds = 0;
            double hold_seconds = 0;
            FlushCost cost;
            uint64_t created = 0;
            uint64_t unflushed_bytes = 0;
            uint64_t peak_unflushed_bytes = 0;
            NodePtr stored = root;
            for (size_t b = 0; b < blocks; ++b) {
                std::vector<Outpoint> erased;
                for (size_t i = 0; i < block_coins; ++i) {
                    const size_t victim = rng.Next() % live.size();
                    erased.push_back(live[victim]);
                    live[victim] = live.back();
                    live.pop_back();
                }
                std::vector<Coin> inserted;
                AppendTransactions(rng, block_coins, outputs_per_tx, inserted);
                for (const Coin &coin : inserted) {
                    live.push_back(coin.outpoint);
                }
                // What connecting a block does: change the tree, then count
                // what the block added to the memory held until the flush.
                start = std::chrono::steady_clock::now();
                const NodePtr parent = root;
                lotus::v2::SmtBatchUpdateParallel(root, erased, inserted);
                update_seconds += Seconds(start);
                start = std::chrono::steady_clock::now();
                root = lotus::v2::SmtGraft(parent, root, [&](const NodePtr &node) {
                    ++created;
                    unflushed_bytes += lotus::v2::SmtNodeMemory(*node);
                });
                hold_seconds += Seconds(start);
                peak_unflushed_bytes =
                    std::max(peak_unflushed_bytes, unflushed_bytes);
                if ((b + 1) % interval == 0 || b + 1 == blocks) {
                    root = FlushTree(store, flush_number++, stored, root, cost);
                    stored = root;
                    unflushed_bytes = 0;
                }
            }
            const double touches = 2.0 * block_coins * blocks;
            const double total = update_seconds + hold_seconds + cost.Seconds();
            const uint64_t ops = cost.puts + cost.deletes;
            std::printf(
                "flush_every_%zu_blocks_%s: %.0f touches/s (%zu blocks of %zu "
                "erases + %zu inserts, %.3f s: update %.3f s, count new nodes "
                "%.3f s, flush %.3f s)\n",
                interval, cold ? "cold" : "warm", touches / total, blocks,
                block_coins, block_coins, total, update_seconds, hold_seconds,
                cost.Seconds());
            std::printf(
                "  nodes created by blocks %llu (%.2f per touch); %llu "
                "flushes: %llu puts + %llu deletes = %.2f store operations "
                "per touch, %.1f MiB of keys and records\n",
                static_cast<unsigned long long>(created), created / touches,
                static_cast<unsigned long long>(cost.flushes),
                static_cast<unsigned long long>(cost.puts),
                static_cast<unsigned long long>(cost.deletes), ops / touches,
                cost.bytes / 1048576.0);
            std::printf(
                "  per flush: %.0f operations, %.1f ms (diff %.1f, sort %.1f, "
                "puts and deletes %.1f, commit and fsync %.1f, node cache "
                "%.1f); %.2f us per operation; peak memory of unflushed "
                "nodes %.1f MiB\n",
                static_cast<double>(ops) / cost.flushes,
                1000 * cost.Seconds() / cost.flushes,
                1000 * cost.diff_seconds / cost.flushes,
                1000 * cost.sort_seconds / cost.flushes,
                1000 * cost.write_seconds / cost.flushes,
                1000 * cost.commit_seconds / cost.flushes,
                1000 * cost.cache_seconds / cost.flushes,
                ops ? 1e6 * cost.Seconds() / ops : 0.0,
                peak_unflushed_bytes / 1048576.0);
        }
    }
    for (const bool cold : {true, false}) {
        if (cold) {
            empty_cache();
        }
        start = std::chrono::steady_clock::now();
        for (size_t i = 0; i < lookups; ++i) {
            if (!lotus::v2::SmtFind(root,
                                    live[(i * 7919) % live.size()])) {
                std::fprintf(stderr, "a stored coin was not found\n");
                return 1;
            }
        }
        std::printf("store_%s_lookups_per_second=%.0f\n",
                    cold ? "cold" : "warm", lookups / Seconds(start));
    }
    const lotus::v2::SmtNodeCacheStats stats = lotus::v2::GetSmtNodeCacheStats();
    std::printf("store_nodes=%llu store_file_mib=%.1f cache_mib=%.1f "
                "cache_nodes=%llu\n",
                static_cast<unsigned long long>(store.NodeCount()),
                FileBytes(argv[3]) / 1048576.0, stats.bytes / 1048576.0,
                static_cast<unsigned long long>(stats.nodes));
    std::printf("peak_rss_with_store_mib=%.0f\n", PeakRssMiB());
    lotus::v2::SmtDetachStore(&store);
    return 0;
}
