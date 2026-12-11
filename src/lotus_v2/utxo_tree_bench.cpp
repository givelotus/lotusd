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
//            [<store directory> [<node cache MiB>]]
//
// With a store directory (which must not exist yet) the tree is then written
// to a UtxoTreeStore and the same kind of work is measured on the stored
// tree, read through the node cache: blocks of erases and inserts, each
// committed as a block's version, and coin lookups, both with an empty cache
// ("cold": every node comes from the store) and with the cache as the
// previous work left it ("warm").
//
// Only the public tree interface is used (SmtInsert, SmtErase,
// SmtBatchUpdateParallel, SmtRoot and the child links of a node), so the same
// source measures any tree shape behind that interface.

#include "mempool_overlay.h"
#include "utxo_tree_cache.h"
#include "utxo_tree_store.h"

#include <sys/resource.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
#ifdef __APPLE__
    return static_cast<double>(usage.ru_maxrss) / (1024.0 * 1024.0);
#else
    return static_cast<double>(usage.ru_maxrss) / 1024.0;
#endif
}

// Commits `root` as version `number`, as a diff against `link_root` when
// that is the previous version, and returns it unloaded.
NodePtr CommitVersion(lotus::v2::UtxoTreeStore &store, uint32_t number,
                      const NodePtr &link_root, const NodePtr &root) {
    const auto id = [](uint32_t n) {
        Hash hash{};
        hash[0] = 0xB1;
        for (int i = 0; i < 4; ++i) {
            hash[1 + i] = static_cast<uint8_t>(n >> (8 * i));
        }
        return hash;
    };
    std::vector<NodePtr> created;
    std::vector<std::vector<uint8_t>> records;
    std::vector<Hash> link_only;
    lotus::v2::SmtDiff(
        number ? link_root : nullptr, root,
        [&](const Hash &digest) { link_only.push_back(digest); },
        [&](const NodePtr &node) {
            records.push_back(lotus::v2::SmtEncodeNode(*node));
            created.push_back(node);
        });
    std::vector<lotus::v2::UtxoTreeNodeRecord> v_only;
    for (size_t i = 0; i < created.size(); ++i) {
        v_only.push_back({created[i]->digest, records[i]});
    }
    store.CommitVersion(id(number), number,
                        number ? std::optional<Hash>(id(number - 1))
                               : std::nullopt,
                        {}, v_only, link_only);
    for (size_t i = 0; i < created.size(); ++i) {
        lotus::v2::SmtCacheNode(created[i], records[i].size());
    }
    return lotus::v2::SmtUnloaded(*root);
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 3 || argc > 5) {
        std::fprintf(stderr,
                     "usage: %s <coins> <outputs-per-transaction> "
                     "[<store directory> [<node cache MiB>]]\n",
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
    if (argc == 5) {
        lotus::v2::SetSmtNodeCacheBytesForTest(
            std::strtoull(argv[4], nullptr, 10) << 20);
    }
    uint32_t version = 0;
    start = std::chrono::steady_clock::now();
    root = CommitVersion(store, version++, nullptr, root);
    store.Sync();
    std::printf("store_write_coins_per_second=%.0f\n",
                after.leaves / Seconds(start));

    const size_t block_coins = std::min<size_t>(coin_count / 50, 1000);
    const size_t blocks = 5;
    const size_t lookups = std::min<size_t>(coin_count / 10, 20000);
    for (const bool cold : {true, false}) {
        double update_seconds = 0;
        double commit_seconds = 0;
        for (size_t b = 0; b < blocks; ++b) {
            std::vector<Outpoint> erased;
            for (size_t i = 0; i < block_coins; ++i) {
                erased.push_back(coins[order[next_victim++]].outpoint);
            }
            std::vector<Coin> inserted;
            AppendTransactions(rng, block_coins, outputs_per_tx, inserted);
            if (cold) {
                lotus::v2::SmtAttachStore(&store);
            }
            start = std::chrono::steady_clock::now();
            const NodePtr parent = root;
            lotus::v2::SmtBatchUpdateParallel(root, erased, inserted);
            update_seconds += Seconds(start);
            start = std::chrono::steady_clock::now();
            root = CommitVersion(store, version++, parent, root);
            commit_seconds += Seconds(start);
        }
        const double touches = 2.0 * block_coins * blocks;
        std::printf("store_%s_block_touches_per_second=%.0f (blocks of %zu "
                    "erases + %zu inserts; update alone %.0f/s, commit alone "
                    "%.0f/s)\n",
                    cold ? "cold" : "warm",
                    touches / (update_seconds + commit_seconds), block_coins,
                    block_coins, touches / update_seconds,
                    touches / commit_seconds);
    }
    // Coins nothing above erased: the last tenth of the shuffled order.
    for (const bool cold : {true, false}) {
        if (cold) {
            lotus::v2::SmtAttachStore(&store);
        }
        start = std::chrono::steady_clock::now();
        for (size_t i = 0; i < lookups; ++i) {
            if (!lotus::v2::SmtFind(
                    root, coins[order[order.size() - 1 - i]].outpoint)) {
                std::fprintf(stderr, "a stored coin was not found\n");
                return 1;
            }
        }
        std::printf("store_%s_lookups_per_second=%.0f\n",
                    cold ? "cold" : "warm", lookups / Seconds(start));
    }
    start = std::chrono::steady_clock::now();
    store.Sync();
    const lotus::v2::SmtNodeCacheStats stats = lotus::v2::GetSmtNodeCacheStats();
    std::printf("store_sync_seconds=%.3f store_nodes=%llu cache_mib=%.1f "
                "cache_nodes=%llu\n",
                Seconds(start),
                static_cast<unsigned long long>(store.NodeCount()),
                stats.bytes / 1048576.0,
                static_cast<unsigned long long>(stats.nodes));
    std::printf("peak_rss_with_store_mib=%.0f\n", PeakRssMiB());
    lotus::v2::SmtAttachStore(nullptr);
    return 0;
}
