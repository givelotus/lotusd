// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/notifications_interface.h>
#include <lotus_v2/fast_sync_serve.h>
#include <lotus_v2/utxo_tree_cache.h>
#include <lotus_v2/utxo_tree_store.h>

#include <mdbx.h>
#include <net/v2_protocol_handler.h>
#include <primitives/block.h>
#include <primitives/block_state_store.h>
#include <script/script.h>
#include <util/fs.h>

#include <test/util/random.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

using TreeHash = lotus::v2::Hash;
using lotus::v2::Outpoint;
using lotus::v2::OutpointLess;
using lotus::v2::SmtNode;
using lotus::v2::SmtNodePtr;
using lotus::v2::UtxoTreeStoreError;
using TreeCoin = lotus::v2::Coin;

namespace {

const TreeHash CHAIN = {{0xC7}};

TreeHash BlockId(uint32_t n) {
    TreeHash hash{};
    hash[0] = 0xB1;
    std::memcpy(hash.data() + 1, &n, sizeof(n));
    return hash;
}

TreeCoin RandomCoin(FastRandomContext &rng) {
    TreeCoin coin;
    const uint256 id = rng.rand256();
    std::memcpy(coin.outpoint.tx_id.data(), id.begin(), 32);
    coin.outpoint.index = rng.randrange(4);
    coin.output.value = 1 + rng.randrange(1'000'000);
    std::vector<uint8_t> script(1 + rng.randrange(40), uint8_t(OP_TRUE));
    coin.output.legacy_script = std::move(script);
    coin.creation_height = 1 + rng.randrange(1000);
    coin.creation_parent_mtp = rng.randrange(1 << 30);
    coin.coinbase = rng.randrange(8) == 0;
    coin.fee_per_output = rng.randrange(5000);
    // Explicit, so that a spread of heights is swept in the tests.
    coin.expiration_height = 2000 + rng.randrange(1000);
    return coin;
}

// The tests' own picture of a coin set.
using CoinMap = std::map<Outpoint, TreeCoin, OutpointLess>;

struct Change {
    std::vector<Outpoint> erased;
    std::vector<TreeCoin> inserted;
};

Change RandomChange(FastRandomContext &rng, CoinMap &coins, size_t erase,
                    size_t insert) {
    Change change;
    for (size_t i = 0; i < erase && !coins.empty(); ++i) {
        auto it = coins.begin();
        std::advance(it, rng.randrange(coins.size()));
        change.erased.push_back(it->first);
        coins.erase(it);
    }
    for (size_t i = 0; i < insert; ++i) {
        TreeCoin coin = RandomCoin(rng);
        if (coins.emplace(coin.outpoint, coin).second) {
            change.inserted.push_back(std::move(coin));
        }
    }
    return change;
}

// One change applied through each of the three ways the node changes a tree.
void Apply(SmtNodePtr &root, const Change &change, unsigned how) {
    switch (how % 3) {
        case 0:
            for (const Outpoint &outpoint : change.erased) {
                lotus::v2::SmtErase(root, outpoint);
            }
            for (const TreeCoin &coin : change.inserted) {
                BOOST_REQUIRE(lotus::v2::SmtInsert(root, coin));
            }
            break;
        case 1:
            BOOST_REQUIRE_EQUAL(lotus::v2::SmtBatchUpdateParallel(
                                    root, change.erased, change.inserted),
                                0U);
            break;
        case 2: {
            lotus::v2::UtxoOverlayArena arena(root);
            if (change.erased.size() + change.inserted.size() >= 32) {
                BOOST_REQUIRE_EQUAL(arena.BatchUpdateParallel(change.erased,
                                                              change.inserted),
                                    0U);
            } else {
                for (const Outpoint &outpoint : change.erased) {
                    arena.EraseOutpoint(outpoint);
                }
                for (const TreeCoin &coin : change.inserted) {
                    BOOST_REQUIRE(arena.InsertCoin(coin));
                }
            }
            const TreeHash digest = arena.RootDigest();
            root = arena.GetSmtRoot();
            BOOST_CHECK(lotus::v2::SmtRoot(root) == digest);
            break;
        }
    }
}

// Every node digest of a tree whose nodes are all in memory.
void ResidentNodes(const SmtNodePtr &node, std::set<TreeHash> &out) {
    if (!node) {
        return;
    }
    BOOST_REQUIRE(node->IsLoaded());
    BOOST_CHECK(out.insert(node->digest).second);
    if (!node->IsLeaf()) {
        ResidentNodes(node->child[0], out);
        ResidentNodes(node->child[1], out);
    }
}

std::set<TreeHash> ResidentNodes(const SmtNodePtr &root) {
    std::set<TreeHash> out;
    ResidentNodes(root, out);
    return out;
}

struct Diff {
    std::set<TreeHash> only_a;
    std::set<TreeHash> only_b;
};

// SmtDiff, checking that no node is reported twice and that every node of
// `b` comes loaded.
Diff RunDiff(const SmtNodePtr &a, const SmtNodePtr &b) {
    Diff diff;
    lotus::v2::SmtDiff(
        a, b,
        [&](const TreeHash &digest) {
            BOOST_CHECK(diff.only_a.insert(digest).second);
        },
        [&](const SmtNodePtr &node) {
            BOOST_REQUIRE(node->IsLoaded());
            BOOST_CHECK(diff.only_b.insert(node->digest).second);
        });
    return diff;
}

void CheckDiff(const SmtNodePtr &a, const SmtNodePtr &b,
               const std::set<TreeHash> &nodes_a,
               const std::set<TreeHash> &nodes_b) {
    std::set<TreeHash> expect_a, expect_b;
    std::set_difference(nodes_a.begin(), nodes_a.end(), nodes_b.begin(),
                        nodes_b.end(), std::inserter(expect_a, expect_a.end()));
    std::set_difference(nodes_b.begin(), nodes_b.end(), nodes_a.begin(),
                        nodes_a.end(), std::inserter(expect_b, expect_b.end()));
    const Diff diff = RunDiff(a, b);
    BOOST_CHECK(diff.only_a == expect_a);
    BOOST_CHECK(diff.only_b == expect_b);
}

// A store and the tree it holds.
struct TreeOnDisk {
    BlockStateStore store;
    uint32_t flushes{0};

    explicit TreeOnDisk(const fs::path &dir)
        : store(fs::PathToString(dir), CHAIN) {}

    // Makes `root` the stored tree and returns it unloaded: from here on
    // the tree is read from the store.
    SmtNodePtr Flush(const SmtNodePtr &root,
                     BlockStateFlushResult *result = nullptr) {
        StoredBlockState state;
        state.utxo_root = root;
        state.mon_state = lotus::v2::GetInitialV2MonetaryState();
        state.height = ++flushes;
        const TreeHash id = BlockId(flushes);
        BlockHash block;
        std::memcpy(block.begin(), id.data(), 32);
        const BlockStateFlushResult flushed = store.Flush(block, state, {}, 0);
        if (result) {
            *result = flushed;
        }
        BOOST_REQUIRE(store.Flushed());
        BOOST_CHECK(store.Flushed()->first == block);
        const SmtNodePtr stored = store.Flushed()->second.utxo_root;
        BOOST_CHECK(!stored || !stored->IsLoaded());
        BOOST_CHECK(lotus::v2::SmtRoot(stored) == lotus::v2::SmtRoot(root));
        return stored;
    }

    // The digests of the nodes on disk.
    std::set<TreeHash> Nodes() const {
        std::set<TreeHash> nodes;
        store.Nodes().ForEachNode(
            [&](const TreeHash &hash, std::span<const uint8_t>) {
                nodes.insert(hash);
            });
        return nodes;
    }
};

// The nodes of a tree that are in memory: those reached from the root
// without loading anything.
size_t NodesInMemory(const SmtNodePtr &node) {
    if (!node || !node->IsLoaded()) {
        return 0;
    }
    return node->IsLeaf() ? 1
                          : 1 + NodesInMemory(node->child[0]) +
                                NodesInMemory(node->child[1]);
}

void CheckSameTree(const SmtNodePtr &resident, const SmtNodePtr &lazy,
                   const CoinMap &coins, FastRandomContext &rng) {
    BOOST_REQUIRE_EQUAL(!resident, !lazy);
    BOOST_CHECK(lotus::v2::SmtRoot(resident) == lotus::v2::SmtRoot(lazy));
    if (!resident) {
        return;
    }
    BOOST_CHECK_EQUAL(resident->count, lazy->count);
    BOOST_CHECK_EQUAL(resident->count, coins.size());
    BOOST_CHECK(lotus::v2::SmtTotal(resident) == lotus::v2::SmtTotal(lazy));
    BOOST_CHECK_EQUAL(resident->min_expiration_height,
                      lazy->min_expiration_height);
    // Present coins, and outpoints that are not there.
    size_t step = std::max<size_t>(1, coins.size() / 64);
    size_t i = 0;
    for (const auto &[outpoint, coin] : coins) {
        if (i++ % step != 0) {
            continue;
        }
        const auto found = lotus::v2::SmtFind(lazy, outpoint);
        BOOST_REQUIRE(found);
        BOOST_CHECK(found->output == coin.output);
        BOOST_CHECK_EQUAL(found->expiration_height, coin.expiration_height);
        Outpoint other = outpoint;
        other.index += 100;
        BOOST_CHECK(!lotus::v2::SmtFind(lazy, other));
    }
    for (int n = 0; n < 16; ++n) {
        BOOST_CHECK(!lotus::v2::SmtFind(lazy, RandomCoin(rng).outpoint));
    }
}

// Changes one byte of a stored node's value behind the store's back, or
// deletes the node when `offset` is empty. A node's value is its record.
void DamageNode(const fs::path &dir, const TreeHash &digest,
                std::optional<size_t> offset, uint8_t mask = 0x01) {
    MDBX_env *env = nullptr;
    BOOST_REQUIRE_EQUAL(mdbx_env_create(&env), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_set_maxdbs(env, 8), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_open(env, fs::PathToString(dir).c_str(),
                                      MDBX_ENV_DEFAULTS, 0600),
                        MDBX_SUCCESS);
    MDBX_txn *txn = nullptr;
    BOOST_REQUIRE_EQUAL(
        mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &txn), MDBX_SUCCESS);
    MDBX_dbi dbi = 0;
    BOOST_REQUIRE_EQUAL(mdbx_dbi_open(txn, "nodes", MDBX_DB_DEFAULTS, &dbi),
                        MDBX_SUCCESS);
    MDBX_val key{const_cast<uint8_t *>(digest.data()), digest.size()};
    if (offset) {
        MDBX_val stored;
        BOOST_REQUIRE_EQUAL(mdbx_get(txn, dbi, &key, &stored), MDBX_SUCCESS);
        std::vector<uint8_t> value(
            static_cast<const uint8_t *>(stored.iov_base),
            static_cast<const uint8_t *>(stored.iov_base) + stored.iov_len);
        BOOST_REQUIRE_LT(*offset, value.size());
        value[*offset] ^= mask;
        MDBX_val changed{value.data(), value.size()};
        BOOST_REQUIRE_EQUAL(mdbx_put(txn, dbi, &key, &changed, MDBX_UPSERT),
                            MDBX_SUCCESS);
    } else {
        BOOST_REQUIRE_EQUAL(mdbx_del(txn, dbi, &key, nullptr), MDBX_SUCCESS);
    }
    BOOST_REQUIRE_EQUAL(mdbx_txn_commit(txn), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
}

// The size of the value stored for a node.
size_t StoredValueSize(const fs::path &dir, const TreeHash &digest) {
    MDBX_env *env = nullptr;
    BOOST_REQUIRE_EQUAL(mdbx_env_create(&env), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_set_maxdbs(env, 8), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_open(env, fs::PathToString(dir).c_str(),
                                      MDBX_ENV_DEFAULTS, 0600),
                        MDBX_SUCCESS);
    MDBX_txn *txn = nullptr;
    BOOST_REQUIRE_EQUAL(mdbx_txn_begin(env, nullptr, MDBX_TXN_RDONLY, &txn),
                        MDBX_SUCCESS);
    MDBX_dbi dbi = 0;
    BOOST_REQUIRE_EQUAL(mdbx_dbi_open(txn, "nodes", MDBX_DB_DEFAULTS, &dbi),
                        MDBX_SUCCESS);
    MDBX_val key{const_cast<uint8_t *>(digest.data()), digest.size()};
    MDBX_val stored;
    BOOST_REQUIRE_EQUAL(mdbx_get(txn, dbi, &key, &stored), MDBX_SUCCESS);
    const size_t size = stored.iov_len;
    mdbx_txn_abort(txn);
    BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
    return size;
}

// Apply, for a tree that may be damaged: what the change reports is not
// checked, only where the tree ends up.
void ApplyAnyway(SmtNodePtr &root, const Change &change, unsigned how) {
    switch (how % 3) {
        case 0:
            for (const Outpoint &outpoint : change.erased) {
                lotus::v2::SmtErase(root, outpoint);
            }
            for (const TreeCoin &coin : change.inserted) {
                lotus::v2::SmtInsert(root, coin);
            }
            break;
        case 1:
            lotus::v2::SmtBatchUpdateParallel(root, change.erased,
                                              change.inserted);
            break;
        case 2: {
            lotus::v2::UtxoOverlayArena arena(root);
            arena.BatchUpdateParallel(change.erased, change.inserted);
            root = arena.GetSmtRoot();
            break;
        }
    }
}

// Reads every node of a tree, as a full scan of the coin set would.
size_t ReadWholeTree(const SmtNodePtr &root) {
    size_t nodes = 0;
    lotus::v2::SmtForEachNode(root, [&](const SmtNodePtr &) { ++nodes; });
    return nodes;
}

struct TreeCacheSetup : BasicTestingSetup {
    ~TreeCacheSetup() {
        lotus::v2::SetSmtNodeCacheBytesForTest(lotus::v2::SMT_NODE_CACHE_BYTES);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_tree_cache_tests, TreeCacheSetup)

// A tree kept in the store and read through a cache far smaller than
// itself behaves as the same tree kept whole in memory, through blocks,
// reorganisations and flushes; and after every flush the store holds
// exactly the nodes of the flushed tree.
BOOST_AUTO_TEST_CASE(stored_tree_equals_resident_tree) {
    FastRandomContext rng{uint256{11}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_equal");
    lotus::v2::SetSmtNodeCacheBytesForTest(64 << 10);

    // The chain so far: each block's coins and its tree, whole in memory.
    struct Block {
        CoinMap coins;
        SmtNodePtr resident;
    };
    std::vector<Block> chain{Block{}};
    // The same tree as the node holds it: the stored tree with the changes
    // made since the last flush.
    SmtNodePtr lazy;
    size_t flushes = 0, reorgs = 0;
    for (uint32_t round = 0; round < 120; ++round) {
        if (round % 7 == 6 && chain.size() > 4) {
            // A reorganisation: back to an earlier block, by undoing the
            // difference, as the node steps a tree back.
            const size_t depth = 1 + rng.randrange(4);
            const CoinMap &now = chain.back().coins;
            const CoinMap &then = chain[chain.size() - 1 - depth].coins;
            Change undo;
            for (const auto &[outpoint, coin] : now) {
                if (then.count(outpoint) == 0) {
                    undo.erased.push_back(outpoint);
                }
            }
            for (const auto &[outpoint, coin] : then) {
                if (now.count(outpoint) == 0) {
                    undo.inserted.push_back(coin);
                }
            }
            Apply(lazy, undo, 1);
            chain.resize(chain.size() - depth);
            ++reorgs;
            CheckSameTree(chain.back().resident, lazy, chain.back().coins, rng);
        }
        // Small and large changes, and some that empty most of the tree.
        Block next = chain.back();
        const bool large = round % 4 == 3;
        const size_t erase = round % 13 == 12
                                 ? next.coins.size() * 9 / 10
                                 : rng.randrange(large ? 200 : 12);
        const Change change = RandomChange(rng, next.coins, erase,
                                           rng.randrange(large ? 600 : 16));
        Apply(next.resident, change, round);
        Apply(lazy, change, round);
        chain.push_back(std::move(next));
        const Block &tip = chain.back();
        CheckSameTree(tip.resident, lazy, tip.coins, rng);
        if (rng.randrange(3) != 0) {
            continue;
        }
        BlockStateFlushResult flushed;
        lazy = disk.Flush(lazy, &flushed);
        ++flushes;
        // What stays in memory of the stored tree is one unloaded node,
        // and the store holds its nodes and no others.
        BOOST_CHECK(disk.Nodes() == ResidentNodes(tip.resident));
        BOOST_CHECK_EQUAL(disk.store.NodeCount(),
                          ResidentNodes(tip.resident).size());
        CheckSameTree(tip.resident, lazy, tip.coins, rng);
        BOOST_CHECK_LE(lotus::v2::GetSmtNodeCacheStats().bytes, 64U << 10);
        // Flushing the same tree again writes nothing.
        lazy = disk.Flush(lazy, &flushed);
        BOOST_CHECK_EQUAL(flushed.nodes_written, 0U);
        BOOST_CHECK_EQUAL(flushed.nodes_deleted, 0U);
    }
    BOOST_CHECK_GT(flushes, 20U);
    BOOST_CHECK_GT(reorgs, 10U);
    const Block &tip = chain.back();
    BOOST_REQUIRE_GT(tip.coins.size(), 500U);
    lazy = disk.Flush(lazy);

    // Every coin is found, and a walk of the whole tree returns exactly the
    // coin set.
    for (const auto &[outpoint, coin] : tip.coins) {
        const auto found = lotus::v2::SmtFind(lazy, outpoint);
        BOOST_REQUIRE(found);
        BOOST_CHECK(found->output == coin.output);
    }
    CoinMap walked;
    lotus::v2::SmtForEachNode(lazy, [&](const SmtNodePtr &node) {
        if (node->IsLeaf()) {
            walked.emplace(node->coin->outpoint, *node->coin);
        }
    });
    BOOST_CHECK_EQUAL(walked.size(), tip.coins.size());
    for (const auto &[outpoint, coin] : walked) {
        BOOST_CHECK(tip.coins.count(outpoint) == 1);
    }
    BOOST_CHECK(disk.Nodes() == ResidentNodes(tip.resident));
    BOOST_CHECK_EQUAL(ReadWholeTree(lazy), ResidentNodes(tip.resident).size());
}

// A flush writes the nodes that entered the tree and deletes those that
// left it, no more: its size follows the change, not the tree.
BOOST_AUTO_TEST_CASE(flush_writes_the_difference) {
    FastRandomContext rng{uint256{16}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_flush_diff");
    CoinMap coins;
    SmtNodePtr resident, lazy;
    Apply(resident, RandomChange(rng, coins, 0, 3000), 1);
    BlockStateFlushResult flushed;
    lazy = disk.Flush(resident, &flushed);
    std::set<TreeHash> before = ResidentNodes(resident);
    BOOST_CHECK_EQUAL(flushed.nodes_written, before.size());
    BOOST_CHECK_EQUAL(flushed.nodes_deleted, 0U);
    for (int round = 0; round < 12; ++round) {
        // Several blocks between two flushes: nodes created by one block
        // and replaced by a later one never reach the store.
        for (int block = 0; block < 1 + round % 4; ++block) {
            const Change change = RandomChange(rng, coins, 20, 25);
            Apply(resident, change, block);
            Apply(lazy, change, block);
        }
        const std::set<TreeHash> after = ResidentNodes(resident);
        std::set<TreeHash> entered, left;
        std::set_difference(after.begin(), after.end(), before.begin(),
                            before.end(), std::inserter(entered, entered.end()));
        std::set_difference(before.begin(), before.end(), after.begin(),
                            after.end(), std::inserter(left, left.end()));
        // What is in memory of the tree is what entered it, and the few
        // nodes an erase read to lift them to their parent's place.
        BOOST_CHECK_GE(NodesInMemory(lazy), entered.size());
        BOOST_CHECK_LE(NodesInMemory(lazy), entered.size() + entered.size() / 20);
        lazy = disk.Flush(lazy, &flushed);
        BOOST_CHECK_EQUAL(flushed.nodes_written, entered.size());
        BOOST_CHECK_EQUAL(flushed.nodes_deleted, left.size());
        BOOST_CHECK_EQUAL(NodesInMemory(lazy), 0U);
        BOOST_CHECK(disk.Nodes() == after);
        before = after;
    }
}

// A tree built on a copy of the stored tree that is whole in memory, as the
// mempool overlay builds one, is given back sharing the stored tree's
// unloaded nodes: only what the change created stays in memory.
BOOST_AUTO_TEST_CASE(graft_shares_the_stored_tree) {
    FastRandomContext rng{uint256{17}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_graft");
    lotus::v2::SetSmtNodeCacheBytesForTest(32 << 10);
    for (uint32_t round = 0; round < 40; ++round) {
        CoinMap coins;
        SmtNodePtr resident;
        Apply(resident,
              RandomChange(rng, coins, 0, rng.randrange(round % 5 ? 300 : 3)),
              1);
        const SmtNodePtr stored = disk.Flush(resident);
        const std::set<TreeHash> nodes_a = ResidentNodes(resident);
        SmtNodePtr changed = resident;
        Apply(changed,
              RandomChange(rng, coins, rng.randrange(8), rng.randrange(8)),
              round);
        const std::set<TreeHash> nodes_b = ResidentNodes(changed);
        std::set<TreeHash> expected;
        std::set_difference(nodes_b.begin(), nodes_b.end(), nodes_a.begin(),
                            nodes_a.end(),
                            std::inserter(expected, expected.end()));
        std::set<TreeHash> created;
        const SmtNodePtr grafted = lotus::v2::SmtGraft(
            stored, changed, [&](const SmtNodePtr &node) {
                BOOST_REQUIRE(node->IsLoaded());
                BOOST_CHECK(created.insert(node->digest).second);
            });
        BOOST_CHECK(created == expected);
        BOOST_CHECK(lotus::v2::SmtRoot(grafted) == lotus::v2::SmtRoot(changed));
        BOOST_CHECK_EQUAL(NodesInMemory(grafted), expected.size());
        BOOST_CHECK_EQUAL(ReadWholeTree(grafted), nodes_b.size());
        CheckSameTree(changed, grafted, coins, rng);
        // A tree derived from the stored one already shares it: nothing
        // more is let go.
        created.clear();
        const SmtNodePtr again = lotus::v2::SmtGraft(
            stored, grafted,
            [&](const SmtNodePtr &node) { created.insert(node->digest); });
        BOOST_CHECK(created == expected);
        BOOST_CHECK_EQUAL(NodesInMemory(again), expected.size());
        BOOST_CHECK(lotus::v2::SmtGraft(stored, resident,
                                        [](const SmtNodePtr &) {
                                            BOOST_ERROR("nothing is new");
                                        }) == stored);
        // The whole tree taken into memory no longer needs the store.
        const SmtNodePtr whole = lotus::v2::SmtResident(grafted);
        BOOST_CHECK(ResidentNodes(whole) == nodes_b);
        BOOST_CHECK_EQUAL(NodesInMemory(whole), nodes_b.size());
    }
}

// The node sets a commit is made of, against a brute-force set difference.
BOOST_AUTO_TEST_CASE(diff_matches_brute_force) {
    FastRandomContext rng{uint256{12}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_diff");
    lotus::v2::SetSmtNodeCacheBytesForTest(32 << 10);

    for (uint32_t round = 0; round < 80; ++round) {
        CoinMap coins;
        SmtNodePtr a;
        Apply(a, RandomChange(rng, coins, 0, rng.randrange(round % 5 ? 40 : 3)),
              1);
        const std::set<TreeHash> nodes_a = ResidentNodes(a);
        // `a` once in memory and once as a stored tree.
        SmtNodePtr stored_a = disk.Flush(a);

        // Nothing in common: another random tree.
        {
            CoinMap other_coins;
            SmtNodePtr b;
            Apply(b, RandomChange(rng, other_coins, 0, rng.randrange(30)), 0);
            CheckDiff(a, b, nodes_a, ResidentNodes(b));
            CheckDiff(stored_a, b, nodes_a, ResidentNodes(b));
            CheckDiff(b, stored_a, ResidentNodes(b), nodes_a);
        }
        // The same tree, and the empty tree.
        CheckDiff(a, a, nodes_a, nodes_a);
        CheckDiff(stored_a, a, nodes_a, nodes_a);
        CheckDiff(a, nullptr, nodes_a, {});
        CheckDiff(nullptr, stored_a, {}, nodes_a);

        for (unsigned kind = 0; kind < 6; ++kind) {
            CoinMap b_coins = coins;
            // The resident copy gives the expected node set; the tree under
            // test is derived from the stored `a`, as a block's tree is
            // derived from its parent's.
            SmtNodePtr b = a;
            SmtNodePtr lazy_b = stored_a;
            Change change;
            switch (kind) {
                case 0: // a few erases: each lifts the erased leaf's sibling
                    change = RandomChange(rng, b_coins, 1 + rng.randrange(3), 0);
                    break;
                case 1: // inserts only
                    change = RandomChange(rng, b_coins, 0, 1 + rng.randrange(5));
                    break;
                case 2: // a mix
                    change = RandomChange(rng, b_coins, rng.randrange(8),
                                          rng.randrange(8));
                    break;
                case 3: // everything replaced
                    change = RandomChange(rng, b_coins, b_coins.size(),
                                          rng.randrange(20));
                    break;
                case 4: { // every coin under one bit of the key replaced
                    for (const auto &[outpoint, coin] : coins) {
                        if (lotus::v2::OutpointKey(outpoint)[0] & 1) {
                            change.erased.push_back(outpoint);
                            b_coins.erase(outpoint);
                        }
                    }
                    Change added = RandomChange(rng, b_coins, 0, 12);
                    for (TreeCoin &coin : added.inserted) {
                        if (lotus::v2::OutpointKey(coin.outpoint)[0] & 1) {
                            change.inserted.push_back(std::move(coin));
                        }
                    }
                    break;
                }
                case 5: { // insert, then erase again: back to the old tree
                    const Change added = RandomChange(rng, b_coins, 0, 4);
                    Apply(b, added, round);
                    Apply(lazy_b, added, round);
                    for (const TreeCoin &coin : added.inserted) {
                        change.erased.push_back(coin.outpoint);
                    }
                    break;
                }
            }
            Apply(b, change, round + kind);
            Apply(lazy_b, change, round + kind);
            BOOST_REQUIRE(lotus::v2::SmtRoot(b) == lotus::v2::SmtRoot(lazy_b));
            const std::set<TreeHash> nodes_b = ResidentNodes(b);
            if (kind == 5) {
                BOOST_CHECK(nodes_b == nodes_a);
            }
            CheckDiff(a, b, nodes_a, nodes_b);
            CheckDiff(stored_a, lazy_b, nodes_a, nodes_b);
            CheckDiff(lazy_b, stored_a, nodes_b, nodes_a);
            CheckDiff(b, stored_a, nodes_b, nodes_a);
            // A flush made of this diff stores a tree that reads back
            // whole, and one made of the reverse brings `a` back.
            BlockStateFlushResult there, back;
            const SmtNodePtr stored_b = disk.Flush(lazy_b, &there);
            BOOST_CHECK_EQUAL(ReadWholeTree(stored_b), nodes_b.size());
            BOOST_CHECK(disk.Nodes() == nodes_b);
            stored_a = disk.Flush(a, &back);
            BOOST_CHECK_EQUAL(there.nodes_written, back.nodes_deleted);
            BOOST_CHECK_EQUAL(there.nodes_deleted, back.nodes_written);
            BOOST_CHECK(disk.Nodes() == nodes_a);
        }
    }
}

// A node that is missing or damaged is an error when it is read. It is
// never an absent coin, an empty subtree or a different tree.
BOOST_AUTO_TEST_CASE(damaged_or_missing_node_throws) {
    FastRandomContext rng{uint256{13}};
    const fs::path dir = m_args.GetDataDirBase() / "tree_damage";
    CoinMap coins;
    SmtNodePtr resident;
    Apply(resident, RandomChange(rng, coins, 0, 200), 1);
    // The root, an interior node below it, and a leaf.
    const TreeHash root_digest = resident->digest;
    SmtNodePtr interior = resident->child[0];
    BOOST_REQUIRE(!interior->IsLeaf());
    SmtNodePtr leaf = resident;
    while (!leaf->IsLeaf()) {
        leaf = leaf->child[1];
    }
    const Outpoint leaf_outpoint = leaf->coin->outpoint;

    SmtNodePtr stored;
    {
        TreeOnDisk disk(dir);
        stored = disk.Flush(resident);
    }

    struct Damage {
        TreeHash digest;
        std::optional<size_t> offset;
    };
    const std::vector<Damage> damages = {
        {leaf->digest, std::nullopt}, // leaf missing
        {leaf->digest, 1 + 40},       // a byte of the leaf's coin
        {interior->digest, std::nullopt},
        {interior->digest, 1},          // its split depth
        {interior->digest, 3 + 5},      // a child digest
        {interior->digest, 3 + 32},     // a child key, within its prefix
        {interior->digest, 3 + 66},     // a child's coin count
        {interior->digest, 3 + 74},     // a child's value sum
        {interior->digest, 3 + 90},     // a child's earliest expiry
        {root_digest, 0},               // the record's type byte
    };
    for (const Damage &damage : damages) {
        DamageNode(dir, damage.digest, damage.offset);
        {
            TreeOnDisk disk(dir);
            // Damage to a sum or a key of a child shows when that child is
            // loaded; a full read loads everything.
            BOOST_CHECK_THROW(ReadWholeTree(stored), UtxoTreeStoreError);
            if (damage.digest == leaf->digest) {
                BOOST_CHECK_THROW(lotus::v2::SmtFind(stored, leaf_outpoint),
                                  UtxoTreeStoreError);
                SmtNodePtr changed = stored;
                BOOST_CHECK_THROW(lotus::v2::SmtErase(changed, leaf_outpoint),
                                  UtxoTreeStoreError);
            }
            // Taking the whole tree into memory does not succeed either.
            BOOST_CHECK_THROW(lotus::v2::SmtResident(stored),
                              UtxoTreeStoreError);
        }
        // Undo: put the node back as it was.
        if (damage.offset) {
            DamageNode(dir, damage.digest, damage.offset);
        } else {
            fs::remove_all(dir);
            TreeOnDisk disk(dir);
            disk.Flush(resident);
        }
        TreeOnDisk disk(dir);
        BOOST_CHECK_EQUAL(ReadWholeTree(stored), ResidentNodes(resident).size());
    }

    // Without a store an unloaded node cannot be read at all.
    BOOST_CHECK_THROW(lotus::v2::SmtFind(stored, leaf_outpoint),
                      UtxoTreeStoreError);
}

// Every byte of the stored value of an interior node, changed in turn: the
// tree changed by a block through each of the ways the node changes a tree
// either fails with a store error or has the root it has without the
// damage. The depths, keys and sums a node keeps of its children are used to
// find the way down before those children are read; no damage to them may
// lead to another root.
BOOST_AUTO_TEST_CASE(no_damaged_byte_of_a_node_gives_another_root) {
    FastRandomContext rng{uint256{17}};
    const fs::path dir = m_args.GetDataDirBase() / "tree_every_byte";
    CoinMap coins;
    SmtNodePtr resident;
    Apply(resident, RandomChange(rng, coins, 0, 200), 0);
    const SmtNodePtr interior = resident->child[0];
    BOOST_REQUIRE(!interior->IsLeaf());
    BOOST_REQUIRE(!interior->child[0]->IsLeaf() ||
                  !interior->child[1]->IsLeaf());
    SmtNodePtr stored;
    {
        TreeOnDisk disk(dir);
        stored = disk.Flush(resident);
    }
    // A block that creates coins, many of them below the damaged node: the
    // way down to where a coin goes is found from what the damaged node
    // says of its children.
    const Change change = RandomChange(rng, coins, 0, 100);
    std::vector<TreeHash> expected;
    for (unsigned how = 0; how < 3; ++how) {
        SmtNodePtr root = resident;
        Apply(root, change, how);
        expected.push_back(lotus::v2::SmtRoot(root));
    }

    const size_t size = StoredValueSize(dir, interior->digest);
    BOOST_REQUIRE_GT(size, 3U);
    size_t refused = 0;
    for (size_t offset = 0; offset < size; ++offset) {
        DamageNode(dir, interior->digest, offset, 0xFF);
        for (unsigned how = 0; how < 3; ++how) {
            TreeOnDisk disk(dir);
            SmtNodePtr root = stored;
            TreeHash got;
            try {
                ApplyAnyway(root, change, how);
                got = lotus::v2::SmtRoot(root);
            } catch (const UtxoTreeStoreError &) {
                ++refused;
                continue;
            }
            BOOST_CHECK_MESSAGE(got == expected[how],
                                "byte " << offset << " changed, way " << how
                                        << ": another root");
        }
        DamageNode(dir, interior->digest, offset, 0xFF);
    }
    BOOST_TEST_MESSAGE("refused " << refused << " of " << 3 * size);
    BOOST_CHECK_GT(refused, 0U);
}

// With many more coins than the cache can hold, what the cache holds stays
// within its budget, and what a reader holds is one path.
BOOST_AUTO_TEST_CASE(memory_is_bounded_by_the_cache_not_the_coin_count) {
    FastRandomContext rng{uint256{14}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_budget");
    const size_t budget = 512 << 10;
    lotus::v2::SetSmtNodeCacheBytesForTest(budget);

    CoinMap coins;
    SmtNodePtr root;
    uint64_t peak = 0;
    for (uint32_t block = 0; block < 40; ++block) {
        Apply(root, RandomChange(rng, coins, block ? 100 : 0, 600), 1);
        root = disk.Flush(root);
        peak = std::max(peak, lotus::v2::GetSmtNodeCacheStats().bytes);
    }
    BOOST_REQUIRE_GT(coins.size(), 15000U);
    // The whole tree, in memory, would take several times the budget.
    const uint64_t tree_nodes = 2 * coins.size() - 1;
    BOOST_REQUIRE_GT(tree_nodes * sizeof(SmtNode), 4 * budget);

    // Use counts of the nodes a reader meets: none is owned by anything but
    // the cache and this reader, so evicting it frees it.
    std::vector<std::weak_ptr<const SmtNode>> seen;
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto &[outpoint, coin] : coins) {
            const auto found = lotus::v2::SmtFind(root, outpoint);
            BOOST_REQUIRE(found);
            BOOST_CHECK_EQUAL(found->output.value, coin.output.value);
            peak = std::max(peak, lotus::v2::GetSmtNodeCacheStats().bytes);
        }
        lotus::v2::SmtForEachNode(root, [&](const SmtNodePtr &node) {
            seen.push_back(node);
        });
        peak = std::max(peak, lotus::v2::GetSmtNodeCacheStats().bytes);
    }
    BOOST_CHECK_LE(peak, budget);
    const lotus::v2::SmtNodeCacheStats stats = lotus::v2::GetSmtNodeCacheStats();
    BOOST_CHECK_LE(stats.bytes, budget);
    BOOST_CHECK_LT(stats.nodes, tree_nodes / 4);
    BOOST_CHECK_GT(stats.misses, tree_nodes);
    // Of everything that was loaded, only what the cache still holds is
    // alive.
    size_t alive = 0;
    for (const auto &node : seen) {
        alive += !node.expired();
    }
    BOOST_CHECK_LE(alive, stats.nodes);
    BOOST_CHECK_EQUAL(seen.size(), 2 * tree_nodes);
}

// Changing a tree and storing the result read the nodes on the way to what
// changed, not the tree: a block's cost must not grow with the coin set.
BOOST_AUTO_TEST_CASE(work_is_proportional_to_the_change) {
    FastRandomContext rng{uint256{15}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_work");

    CoinMap coins;
    SmtNodePtr root;
    Apply(root, RandomChange(rng, coins, 0, 60000), 1);
    root = disk.Flush(root);
    const uint64_t tree_nodes = 2 * coins.size() - 1;

    // Each coin erased or inserted is found below at most this many nodes
    // (the depth of a tree of this size, with room to spare), and an erased
    // coin's sibling is read too.
    const uint64_t nodes_per_change = 2 * 32;
    for (const size_t changes : {size_t{1}, size_t{10}, size_t{100}}) {
        for (unsigned how = 0; how < 3; ++how) {
            const Change change = RandomChange(rng, coins, changes, changes);
            // Start from an empty cache: every node needed is a miss.
            lotus::v2::SetSmtNodeCacheBytesForTest(
                lotus::v2::SMT_NODE_CACHE_BYTES);
            const uint64_t before = lotus::v2::GetSmtNodeCacheStats().misses;
            Apply(root, change, how);
            const uint64_t changed =
                lotus::v2::GetSmtNodeCacheStats().misses - before;
            root = disk.Flush(root);
            const uint64_t stored =
                lotus::v2::GetSmtNodeCacheStats().misses - before - changed;
            BOOST_TEST_MESSAGE(
                changes << " coins erased and inserted, way " << how << ": "
                        << changed << " nodes read to change the tree, "
                        << stored << " more to store it, of " << tree_nodes);
            BOOST_CHECK_LE(changed, 2 * changes * nodes_per_change);
            BOOST_CHECK_LE(stored, 2 * changes * nodes_per_change);
        }
    }
}

// A reader that holds a tree (SmtHeld, as an RPC holds the published tip's)
// reads it whole however many flushes delete its nodes meanwhile, up to the
// bound; past it, the reader fails with a stale read, which is not taken for
// a damaged store. A tree nobody holds stays readable for one flush after
// the one that replaced it, as before, and a node missing from it then is a
// store failure as any other.
BOOST_AUTO_TEST_CASE(a_held_tree_stays_readable_across_flushes) {
    using lotus::v2::UtxoTreeStaleReadError;
    using lotus::v2::UtxoTreeStore;
    FastRandomContext rng{uint256{31}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_held_reader");
    CoinMap coins;
    SmtNodePtr root;
    Apply(root, RandomChange(rng, coins, 0, 400), 0);
    const size_t nodes = ResidentNodes(root).size();
    SmtNodePtr live = disk.Flush(root);
    const auto deleting_flush = [&] {
        Apply(live, RandomChange(rng, coins, 50, 50), 0);
        BlockStateFlushResult flushed;
        live = disk.Flush(live, &flushed);
        BOOST_REQUIRE_GT(flushed.nodes_deleted, 0U);
        lotus::v2::SetSmtNodeCacheBytesForTest(
            lotus::v2::SMT_NODE_CACHE_BYTES);
    };
    const auto is_stale = [](const UtxoTreeStoreError &e) {
        return dynamic_cast<const UtxoTreeStaleReadError *>(&e) != nullptr;
    };

    // Held: readable through the bound's flushes and one more.
    SmtNodePtr held = lotus::v2::SmtHeld(live);
    BOOST_CHECK(held.get() == live.get());
    for (size_t flush = 0; flush < 1 + UtxoTreeStore::MAX_HELD_VIEWS;
         ++flush) {
        deleting_flush();
        BOOST_CHECK_EQUAL(ReadWholeTree(held), nodes);
    }
    BOOST_CHECK(!disk.store.Nodes().DroppedHeldView());
    // The next lets go of its view: the reader fails, as a stale read.
    deleting_flush();
    BOOST_CHECK(disk.store.Nodes().DroppedHeldView());
    BOOST_CHECK_EXCEPTION(ReadWholeTree(held), UtxoTreeStoreError, is_stale);
    held.reset();
    BOOST_CHECK(!disk.store.Nodes().DroppedHeldView());

    // Not held: one flush later readable, two flushes later a store failure.
    const SmtNodePtr unheld = live;
    const size_t unheld_nodes = ReadWholeTree(unheld);
    deleting_flush();
    BOOST_CHECK_EQUAL(ReadWholeTree(unheld), unheld_nodes);
    deleting_flush();
    BOOST_CHECK_EXCEPTION(ReadWholeTree(unheld), UtxoTreeStoreError,
                          [&](const UtxoTreeStoreError &e) {
                              return !is_stale(e);
                          });
}

// A hold may be let go of after its store is closed.
BOOST_AUTO_TEST_CASE(a_hold_outlives_its_store) {
    FastRandomContext rng{uint256{32}};
    CoinMap coins;
    SmtNodePtr root;
    Apply(root, RandomChange(rng, coins, 0, 100), 0);
    SmtNodePtr held;
    {
        TreeOnDisk disk(m_args.GetDataDirBase() / "tree_hold_outlives");
        SmtNodePtr live = disk.Flush(root);
        held = lotus::v2::SmtHeld(live);
        Apply(live, RandomChange(rng, coins, 20, 20), 0);
        live = disk.Flush(live);
        Apply(live, RandomChange(rng, coins, 20, 20), 0);
        live = disk.Flush(live);
    }
    held.reset();
}

BOOST_AUTO_TEST_CASE(expired_shard_export_abandons_only_the_request) {
    struct Notifications : kernel::Notifications {
        bool fatal{false};
        void fatalError(const std::string &, const bilingual_str &) override {
            fatal = true;
        }
    } notifications;
    FastRandomContext rng{uint256{33}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_stale_shard");
    CoinMap coins;
    SmtNodePtr live;
    Apply(live, RandomChange(rng, coins, 0, 200), 0);
    live = disk.Flush(live);

    // Suspend the request after taking the hold and before its first
    // tree walk. Resume the callback once deleting flushes evict the view.
    const auto serve = [held = lotus::v2::SmtHeld(live), &notifications] {
        lotus::v2::SmtReadScope scope(held);
        lotus::v2::UtxoShardMessage shard;
        std::string error;
        try {
            lotus::v2::ExportUtxoShardFromTree(held, BlockId(1), 8, 0, shard, error);
            BOOST_FAIL("expected the serving view to expire");
        } catch (const V2StateCacheError &failure) {
            BOOST_REQUIRE(dynamic_cast<const lotus::v2::UtxoTreeStaleReadError *>(
                &failure));
            lotus::v2::net::StopServingOnTreeStoreFailure(
                notifications, failure, "getutxoshard");
        }
    };
    for (size_t i = 0; i < 2 + lotus::v2::UtxoTreeStore::MAX_HELD_VIEWS; ++i) {
        Apply(live, RandomChange(rng, coins, 40, 40), 0);
        BlockStateFlushResult flushed;
        live = disk.Flush(live, &flushed);
        BOOST_REQUIRE_GT(flushed.nodes_deleted, 0U);
    }
    lotus::v2::SetSmtNodeCacheBytesForTest(lotus::v2::SMT_NODE_CACHE_BYTES);
    serve();
    BOOST_CHECK(!notifications.fatal);
}

// A stale held reader whose view was dropped must not mask a genuine missing
// node on a current held or unheld tree read as UtxoTreeStaleReadError.
BOOST_AUTO_TEST_CASE(stale_held_reader_does_not_mask_live_tip_corruption) {
    using lotus::v2::UtxoTreeStaleReadError;
    using lotus::v2::UtxoTreeStore;
    FastRandomContext rng{uint256{33}};
    TreeOnDisk disk(m_args.GetDataDirBase() / "tree_stale_vs_corrupt");
    CoinMap coins;
    SmtNodePtr root;
    Apply(root, RandomChange(rng, coins, 0, 200), 0);
    SmtNodePtr live = disk.Flush(root);

    // Keep an old held view alive past MAX_HELD_VIEWS deleting flushes.
    SmtNodePtr old_held = lotus::v2::SmtHeld(live);
    const SmtNodePtr old_root = live;
    SmtNodePtr parent;
    const auto child = lotus::v2::SmtLoad(old_held, parent)->child[0];
    BOOST_REQUIRE(child);
    for (size_t flush = 0; flush < 2 + UtxoTreeStore::MAX_HELD_VIEWS; ++flush) {
        Apply(live, RandomChange(rng, coins, 40, 40), 0);
        BlockStateFlushResult flushed;
        live = disk.Flush(live, &flushed);
        BOOST_REQUIRE_GT(flushed.nodes_deleted, 0U);
        lotus::v2::SetSmtNodeCacheBytesForTest(
            lotus::v2::SMT_NODE_CACHE_BYTES);
    }

    const auto is_stale = [](const UtxoTreeStoreError &e) {
        return dynamic_cast<const UtxoTreeStaleReadError *>(&e) != nullptr;
    };
    const auto is_not_stale = [&](const UtxoTreeStoreError &e) {
        return !is_stale(e);
    };

    // Template construction retains the hold while its working root
    // changes. Nested reads of the working root and its children are
    // still reads of that generation.
    {
        lotus::v2::SmtReadScope scope(old_held);
        BOOST_CHECK_EXCEPTION(lotus::v2::SmtFind(old_root, lotus::v2::Outpoint{}),
                              UtxoTreeStoreError, is_stale);
        BOOST_CHECK_EXCEPTION(ReadWholeTree(child), UtxoTreeStoreError, is_stale);
        SmtNodePtr batch_root = old_held;
        std::vector<lotus::v2::Outpoint> erasures(32);
        for (uint32_t i = 0; i < 32; ++i) {
            erasures[i].index = i;
        }
        BOOST_CHECK_EXCEPTION(
            lotus::v2::SmtBatchUpdateParallel(batch_root, erasures, {}),
            UtxoTreeStoreError, is_stale);
    }

    // The stale reader itself fails with UtxoTreeStaleReadError.
    BOOST_CHECK_EXCEPTION(ReadWholeTree(old_held), UtxoTreeStoreError, is_stale);

    // Build a synthetic live root referencing a missing node digest while
    // `old_held` is still alive.
    auto missing_root = std::make_shared<lotus::v2::SmtNode>();
    missing_root->digest[0] = 0xDE;
    missing_root->digest[31] = 0xAD;
    missing_root->depth = lotus::v2::UTXO_LEAF_DEPTH;
    missing_root->count = 1;
    SmtNodePtr current_held = lotus::v2::SmtHeld(missing_root);

    // A current held reader hitting a missing node must fail as corruption
    // (UtxoTreeStoreError, not UtxoTreeStaleReadError).
    BOOST_CHECK_EXCEPTION(ReadWholeTree(current_held), UtxoTreeStoreError,
                          is_not_stale);
    BOOST_CHECK_EXCEPTION(
        lotus::v2::SmtFind(current_held, lotus::v2::Outpoint{}),
        UtxoTreeStoreError, is_not_stale);

    // An unheld reader hitting a missing node must also fail as corruption.
    BOOST_CHECK_EXCEPTION(ReadWholeTree(missing_root), UtxoTreeStoreError,
                          is_not_stale);
    BOOST_CHECK_EXCEPTION(
        lotus::v2::SmtFind(missing_root, lotus::v2::Outpoint{}),
        UtxoTreeStoreError, is_not_stale);

    // The stale reader still reports stale until released.
    BOOST_CHECK_EXCEPTION(ReadWholeTree(old_held), UtxoTreeStoreError, is_stale);
}

BOOST_AUTO_TEST_SUITE_END()
