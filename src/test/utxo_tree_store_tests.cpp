// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/utxo_tree_store.h>

#include <mdbx.h>
#include <uint256.h>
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
#include <string>
#include <vector>

// Not "TreeHash": the node has a global function of that name.
using TreeHash = lotus::v2::Hash;
using lotus::v2::UtxoTreeStore;
using lotus::v2::UtxoTreeStoreError;
using lotus::v2::UtxoTreeBlockState;

namespace {

TreeHash MakeHash(uint8_t tag, uint32_t n) {
    TreeHash hash{};
    hash[0] = tag;
    for (int i = 0; i < 4; ++i) {
        hash[1 + i] = uint8_t(n >> (8 * i));
    }
    hash[31] = 1; // never the zero hash
    return hash;
}

TreeHash RandomHash(FastRandomContext &rng) {
    const uint256 r = rng.rand256();
    TreeHash hash;
    std::memcpy(hash.data(), r.begin(), hash.size());
    hash[31] |= 1;
    return hash;
}

// The record of a node is a function of its hash, so any read can be checked.
std::vector<uint8_t> RecordOf(const TreeHash &hash) {
    std::vector<uint8_t> record(hash.begin(), hash.begin() + 1 + hash[0] % 31);
    record.push_back(0xA5);
    return record;
}

const TreeHash CHAIN_A = MakeHash(0xC1, 1);
const TreeHash CHAIN_B = MakeHash(0xC1, 2);

// Changes a store behind its back. An empty `value` deletes the key.
void RawEdit(const fs::path &dir, const char *table,
             const std::vector<uint8_t> &key,
             const std::optional<std::vector<uint8_t>> &value) {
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
    BOOST_REQUIRE_EQUAL(mdbx_dbi_open(txn, table, MDBX_DB_DEFAULTS, &dbi),
                        MDBX_SUCCESS);
    MDBX_val k{const_cast<uint8_t *>(key.data()), key.size()};
    if (value) {
        MDBX_val v{const_cast<uint8_t *>(value->data()), value->size()};
        BOOST_REQUIRE_EQUAL(mdbx_put(txn, dbi, &k, &v, MDBX_UPSERT),
                            MDBX_SUCCESS);
    } else {
        BOOST_REQUIRE_EQUAL(mdbx_del(txn, dbi, &k, nullptr), MDBX_SUCCESS);
    }
    BOOST_REQUIRE_EQUAL(mdbx_txn_commit(txn), MDBX_SUCCESS);
    BOOST_REQUIRE_EQUAL(mdbx_env_close_ex(env, false), MDBX_SUCCESS);
}

std::vector<uint8_t> KeyOf(const TreeHash &hash) {
    return std::vector<uint8_t>(hash.begin(), hash.end());
}

using NodeSet = std::set<TreeHash>;

NodeSet StoredNodes(const UtxoTreeStore &store) {
    NodeSet nodes;
    std::optional<TreeHash> last;
    store.ForEachNode([&](const TreeHash &hash,
                          std::span<const uint8_t> record) {
        BOOST_CHECK(!last || *last < hash);
        last = hash;
        const std::vector<uint8_t> expected = RecordOf(hash);
        BOOST_CHECK(std::equal(record.begin(), record.end(), expected.begin(),
                               expected.end()));
        nodes.insert(hash);
    });
    BOOST_CHECK_EQUAL(store.NodeCount(), nodes.size());
    return nodes;
}

// One flush that makes the stored set `to`, at `block`.
void FlushTo(UtxoTreeStore &store, const NodeSet &from, const NodeSet &to,
             const TreeHash &block, uint64_t height) {
    UtxoTreeStore::Flush flush(store);
    // std::set iterates in ascending order: the two are merged.
    auto put = to.begin();
    auto del = from.begin();
    uint64_t puts = 0, deletes = 0;
    while (put != to.end() || del != from.end()) {
        if (del == from.end() || (put != to.end() && *put < *del)) {
            if (from.count(*put) == 0) {
                flush.PutNode(*put, RecordOf(*put));
                ++puts;
            }
            ++put;
        } else {
            if (to.count(*del) == 0) {
                flush.DeleteNode(*del);
                ++deletes;
            }
            if (put != to.end() && *put == *del) {
                ++put;
            }
            ++del;
        }
    }
    const std::vector<uint8_t> state{uint8_t(height), 0x5A};
    flush.PutBlockState(block, height, state);
    flush.Commit(block);
    BOOST_CHECK_EQUAL(flush.NodesPut(), puts);
    BOOST_CHECK_EQUAL(flush.NodesDeleted(), deletes);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_tree_store_tests, BasicTestingSetup)

// A flush stores exactly the tree it is given, names its block, and is
// there after a reopen.
BOOST_AUTO_TEST_CASE(flush_round_trip) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_round_trip";
    FastRandomContext rng{uint256{21}};
    NodeSet tree;
    auto store = std::make_unique<UtxoTreeStore>(dir, CHAIN_A);
    BOOST_CHECK(!store->FlushedBlock());
    BOOST_CHECK_EQUAL(store->NodeCount(), 0U);
    BOOST_CHECK(!store->ReadNode(RandomHash(rng)));
    for (uint32_t round = 1; round <= 40; ++round) {
        NodeSet next = tree;
        // Some leave, some enter; now and then nearly all leave.
        const size_t leave =
            round % 9 == 0 ? next.size() : rng.randrange(1 + next.size() / 3);
        for (size_t i = 0; i < leave && !next.empty(); ++i) {
            auto it = next.begin();
            std::advance(it, rng.randrange(next.size()));
            next.erase(it);
        }
        const size_t enter = rng.randrange(200);
        for (size_t i = 0; i < enter; ++i) {
            next.insert(RandomHash(rng));
        }
        const TreeHash block = MakeHash(0xB0, round);
        FlushTo(*store, tree, next, block, round);
        tree = next;
        BOOST_CHECK(StoredNodes(*store) == tree);
        BOOST_REQUIRE(store->FlushedBlock());
        BOOST_CHECK(*store->FlushedBlock() == block);
        const std::optional<UtxoTreeBlockState> state =
            store->ReadBlockState(block);
        BOOST_REQUIRE(state);
        BOOST_CHECK_EQUAL(state->height, round);
        BOOST_CHECK((state->state == std::vector<uint8_t>{uint8_t(round), 0x5A}));
        if (round % 7 == 0) {
            store.reset();
            store = std::make_unique<UtxoTreeStore>(dir, CHAIN_A);
            BOOST_CHECK(StoredNodes(*store) == tree);
            BOOST_CHECK(*store->FlushedBlock() == block);
        }
    }
    BOOST_CHECK_EQUAL(store->BlockStateCount(), 40U);
    for (const TreeHash &hash : tree) {
        const auto record = store->ReadNode(hash);
        BOOST_REQUIRE(record);
        BOOST_CHECK(*record == RecordOf(hash));
    }
}

// The node keys of a flush come in ascending order, puts and deletes
// together; a flush that breaks the order stores nothing.
BOOST_AUTO_TEST_CASE(flush_keys_must_ascend) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_order";
    UtxoTreeStore store(dir, CHAIN_A);
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x20, 1);
    const TreeHash n3 = MakeHash(0x30, 1);
    const TreeHash block = MakeHash(0xB0, 1);
    FlushTo(store, {}, {n1, n2, n3}, block, 1);

    const TreeHash n0 = MakeHash(0x08, 1);
    const TreeHash n4 = MakeHash(0x40, 1);
    {
        UtxoTreeStore::Flush flush(store);
        flush.PutNode(n4, RecordOf(n4));
        BOOST_CHECK_THROW(flush.PutNode(n0, RecordOf(n0)), UtxoTreeStoreError);
    }
    {
        UtxoTreeStore::Flush flush(store);
        flush.DeleteNode(n2);
        // The same key again, and a lower one.
        BOOST_CHECK_THROW(flush.PutNode(n2, RecordOf(n2)), UtxoTreeStoreError);
    }
    {
        UtxoTreeStore::Flush flush(store);
        flush.DeleteNode(n3);
        BOOST_CHECK_THROW(flush.DeleteNode(n1), UtxoTreeStoreError);
    }
    {
        // A node that is not stored cannot leave the tree.
        UtxoTreeStore::Flush flush(store);
        BOOST_CHECK_THROW(flush.DeleteNode(n0), UtxoTreeStoreError);
    }
    {
        // The flushed block must have its state.
        UtxoTreeStore::Flush flush(store);
        flush.PutNode(n4, RecordOf(n4));
        BOOST_CHECK_THROW(flush.Commit(MakeHash(0xB0, 2)), UtxoTreeStoreError);
    }
    {
        // A flush that is not committed stores nothing.
        UtxoTreeStore::Flush flush(store);
        flush.DeleteNode(n1);
        flush.PutNode(n4, RecordOf(n4));
        flush.PutBlockState(MakeHash(0xB0, 2), 2, std::vector<uint8_t>{1});
    }
    BOOST_CHECK((StoredNodes(store) == NodeSet{n1, n2, n3}));
    BOOST_CHECK(*store.FlushedBlock() == block);
    BOOST_CHECK_EQUAL(store.BlockStateCount(), 1U);
    // After all that the store still takes a flush.
    FlushTo(store, {n1, n2, n3}, {n0, n2, n4}, MakeHash(0xB0, 2), 2);
    BOOST_CHECK((StoredNodes(store) == NodeSet{n0, n2, n4}));
}

BOOST_AUTO_TEST_CASE(held_reader_across_deleting_flush) {
    UtxoTreeStore store(m_args.GetDataDirBase() / "utxo_tree_concurrent", CHAIN_A);
    TreeHash current = MakeHash(0x10, 0);
    FlushTo(store, {}, {current}, MakeHash(0xB0, 0), 0);
    for (uint32_t height = 1; height <= 64; ++height) {
        const auto held = store.Hold();
        const auto next = MakeHash(0x10, height);
        std::atomic<bool> reading{false}, missing{false};
        std::jthread reader([&](std::stop_token stop) {
            do {
                if (!store.ReadNode(current)) missing = true;
                reading = true;
            } while (!stop.stop_requested());
        });
        while (!reading) std::this_thread::yield();
        FlushTo(store, {current}, {next}, MakeHash(0xB0, height), height);
        reader.request_stop();
        reader.join();
        BOOST_REQUIRE(!missing.load());
        BOOST_REQUIRE(store.ReadNode(current));
        current = next;
    }
}

// A tree handed out before a flush stays readable until the store is
// flushed once more with deletions; then the nodes only it had are gone.
BOOST_AUTO_TEST_CASE(replaced_tree_is_readable_for_one_more_flush) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_previous";
    UtxoTreeStore store(dir, CHAIN_A);
    const TreeHash a = MakeHash(0x10, 1);
    const TreeHash b = MakeHash(0x20, 1);
    const TreeHash c = MakeHash(0x30, 1);
    const TreeHash d = MakeHash(0x40, 1);
    FlushTo(store, {}, {a, b}, MakeHash(0xB0, 1), 1);
    // b leaves the tree.
    FlushTo(store, {a, b}, {a, c}, MakeHash(0xB0, 2), 2);
    BOOST_CHECK((StoredNodes(store) == NodeSet{a, c}));
    BOOST_REQUIRE(store.ReadNode(b));
    BOOST_CHECK(*store.ReadNode(b) == RecordOf(b));
    // A flush that deletes nothing leaves the older view in place.
    FlushTo(store, {a, c}, {a, c, d}, MakeHash(0xB0, 3), 3);
    BOOST_CHECK(store.ReadNode(b));
    BOOST_CHECK(store.ReadNode(d));
    // c leaves: the view before this flush has c and not b.
    FlushTo(store, {a, c, d}, {a, d}, MakeHash(0xB0, 4), 4);
    BOOST_CHECK(!store.ReadNode(b));
    BOOST_CHECK(store.ReadNode(c));
    BOOST_CHECK((StoredNodes(store) == NodeSet{a, d}));
}

BOOST_AUTO_TEST_CASE(block_states_are_kept_and_pruned_by_height) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_states";
    UtxoTreeStore store(dir, CHAIN_A);
    {
        UtxoTreeStore::Flush flush(store);
        for (uint32_t height = 1; height <= 30; ++height) {
            // Two blocks at each height.
            flush.PutBlockState(MakeHash(0xB0, height), height,
                                std::vector<uint8_t>{uint8_t(height)});
            flush.PutBlockState(MakeHash(0xB1, height), height,
                                std::vector<uint8_t>{uint8_t(height), 1});
        }
        flush.Commit(MakeHash(0xB0, 30));
    }
    BOOST_CHECK_EQUAL(store.BlockStateCount(), 60U);
    {
        UtxoTreeStore::Flush flush(store);
        flush.PruneBlockStates(21);
        flush.Commit(MakeHash(0xB0, 30));
    }
    BOOST_CHECK_EQUAL(store.BlockStateCount(), 20U);
    for (uint32_t height = 1; height <= 30; ++height) {
        BOOST_CHECK_EQUAL(store.ReadBlockState(MakeHash(0xB0, height)).has_value(),
                          height >= 21);
        BOOST_CHECK_EQUAL(store.ReadBlockState(MakeHash(0xB1, height)).has_value(),
                          height >= 21);
    }
    BOOST_CHECK(
        (store.ReadBlockState(MakeHash(0xB1, 25))->state ==
         std::vector<uint8_t>{25, 1}));
}

BOOST_AUTO_TEST_CASE(open_checks_chain_and_schema) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_meta";
    const auto names_dir = [&](const UtxoTreeStoreError &e) {
        return std::string(e.what()).find(fs::PathToString(dir)) !=
               std::string::npos;
    };
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x20, 1);
    {
        UtxoTreeStore store(dir, CHAIN_A);
        FlushTo(store, {}, {n1, n2}, MakeHash(0xB0, 1), 1);
    }
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_B), UtxoTreeStoreError,
                          names_dir);
    // The failed open changed nothing.
    { BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).NodeCount(), 2U); }

    const std::vector<uint8_t> meta_key{'s', 't', 'o', 'r', 'e'};
    std::vector<uint8_t> meta(8 + 4 + 32, 0);
    std::memcpy(meta.data(), "UTXOTREE", 8);
    std::copy(CHAIN_A.begin(), CHAIN_A.end(), meta.begin() + 12);
    // A newer schema version (the bytes after the 8-byte magic) is refused,
    // says so, and is left as it is.
    for (const uint32_t newer : {uint32_t{6}, uint32_t{0x01000005}}) {
        for (int i = 0; i < 4; ++i) {
            meta[8 + i] = uint8_t(newer >> (8 * i));
        }
        RawEdit(dir, "meta", meta_key, meta);
        BOOST_CHECK_EXCEPTION(
            UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
            [&](const UtxoTreeStoreError &e) {
                return names_dir(e) &&
                       std::string(e.what()).find("written by a newer "
                                                  "version") !=
                           std::string::npos;
            });
    }
    meta[9] = meta[10] = meta[11] = 0;
    meta[8] = 5;
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).NodeCount(), 2U);

    // A store of an older schema of another chain is refused like any store
    // of another chain, and kept.
    meta[8] = 4;
    std::copy(CHAIN_B.begin(), CHAIN_B.end(), meta.begin() + 12);
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EXCEPTION(
        UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
        [&](const UtxoTreeStoreError &e) {
            return names_dir(e) &&
                   std::string(e.what()).find("different chain") !=
                       std::string::npos;
        });
    std::copy(CHAIN_A.begin(), CHAIN_A.end(), meta.begin() + 12);
    meta[8] = 5;
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).NodeCount(), 2U);

    // A store of an older schema of this chain (3 has no check on its
    // values; the block records of 3 and 4 do not hold the coinbase coins
    // that wait for the next block) is removed, and an empty store of this
    // schema takes its place.
    for (const uint8_t older : {uint8_t{0}, uint8_t{3}, uint8_t{4}}) {
        {
            UtxoTreeStore store(dir, CHAIN_A);
            BOOST_CHECK(!store.ReplacedSchema());
            if (store.NodeCount() == 0) {
                FlushTo(store, {}, {n1, n2}, MakeHash(0xB0, 1), 1);
            }
            BOOST_CHECK_EQUAL(store.NodeCount(), 2U);
        }
        meta[8] = older;
        RawEdit(dir, "meta", meta_key, meta);
        {
            UtxoTreeStore store(dir, CHAIN_A);
            BOOST_CHECK_EQUAL(store.ReplacedSchema().value_or(99), older);
            BOOST_CHECK_EQUAL(store.NodeCount(), 0U);
            BOOST_CHECK_EQUAL(store.BlockStateCount(), 0U);
            BOOST_CHECK(!store.FlushedBlock());
        }
        // The new store is of this schema: it opens as it is.
        BOOST_CHECK(!UtxoTreeStore(dir, CHAIN_A).ReplacedSchema());
    }
    {
        UtxoTreeStore store(dir, CHAIN_A);
        FlushTo(store, {}, {n1, n2}, MakeHash(0xB0, 1), 1);
    }
    // A truncated schema record.
    RawEdit(dir, "meta", meta_key, std::vector<uint8_t>{'U', 'T'});
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
                          names_dir);
    // No schema record at all.
    RawEdit(dir, "meta", meta_key, std::nullopt);
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
                          names_dir);
    // Restored, the store opens again.
    meta[8] = 5;
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).NodeCount(), 2U);
}

BOOST_AUTO_TEST_CASE(a_store_failure_is_not_a_runtime_error) {
    // Code that answers a runtime_error as "cannot be priced" or "not held"
    // and runs on must not catch a failure of the store.
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_not_runtime";
    { UtxoTreeStore store(dir, CHAIN_A); }
    bool as_runtime_error = false;
    bool as_store_error = false;
    try {
        UtxoTreeStore other(dir, CHAIN_B);
    } catch (const std::runtime_error &) {
        as_runtime_error = true;
    } catch (const UtxoTreeStoreError &e) {
        as_store_error = std::string(e.what()).find("different chain") !=
                         std::string::npos;
    }
    BOOST_CHECK(!as_runtime_error);
    BOOST_CHECK(as_store_error);
}

BOOST_AUTO_TEST_CASE(corruption_is_reported) {
    const fs::path base = m_args.GetDataDirBase();
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x20, 1);
    const TreeHash block = MakeHash(0xB0, 1);
    const std::vector<uint8_t> flushed_key{'f', 'l', 'u', 's', 'h', 'e', 'd'};
    {
        // The name of the flushed block is not a block hash.
        const fs::path dir = base / "utxo_tree_corrupt_flushed";
        { UtxoTreeStore store(dir, CHAIN_A); FlushTo(store, {}, {n1, n2}, block, 1); }
        RawEdit(dir, "meta", flushed_key, std::vector<uint8_t>(31, 7));
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.FlushedBlock(), UtxoTreeStoreError);
    }
    {
        // A block state shorter than its height.
        const fs::path dir = base / "utxo_tree_corrupt_state";
        { UtxoTreeStore store(dir, CHAIN_A); FlushTo(store, {}, {n1, n2}, block, 1); }
        RawEdit(dir, "block_states", KeyOf(block), std::vector<uint8_t>(5, 0));
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.ReadBlockState(block), UtxoTreeStoreError);
        UtxoTreeStore::Flush flush(store);
        BOOST_CHECK_THROW(flush.PruneBlockStates(10), UtxoTreeStoreError);
    }
    {
        // A node, a block state and the flushed block whose value is not
        // the one written: any byte of it.
        const fs::path dir = base / "utxo_tree_corrupt_value";
        { UtxoTreeStore store(dir, CHAIN_A); FlushTo(store, {}, {n1, n2}, block, 1); }
        std::vector<uint8_t> node = RecordOf(n1);
        node.resize(node.size() + 8);
        RawEdit(dir, "nodes", KeyOf(n1), node);
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.ReadNode(n1), UtxoTreeStoreError);
        BOOST_CHECK(store.ReadNode(n2).has_value());
        BOOST_CHECK_THROW(
            store.ForEachNode([](const TreeHash &, std::span<const uint8_t>) {}),
            UtxoTreeStoreError);
    }
    {
        // A node key that is not a hash.
        const fs::path dir = base / "utxo_tree_corrupt_key";
        { UtxoTreeStore store(dir, CHAIN_A); FlushTo(store, {}, {n1, n2}, block, 1); }
        RawEdit(dir, "nodes", std::vector<uint8_t>(7, 1),
                std::vector<uint8_t>{1, 2, 3});
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(
            store.ForEachNode([](const TreeHash &, std::span<const uint8_t>) {}),
            UtxoTreeStoreError);
        BOOST_CHECK(store.ReadNode(n1).has_value());
    }
    {
        // A node that disappeared: reading it finds nothing, and a flush
        // that takes it out of the tree reports the disagreement.
        const fs::path dir = base / "utxo_tree_missing_node";
        { UtxoTreeStore store(dir, CHAIN_A); FlushTo(store, {}, {n1, n2}, block, 1); }
        RawEdit(dir, "nodes", KeyOf(n2), std::nullopt);
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK(!store.ReadNode(n2).has_value());
        UtxoTreeStore::Flush flush(store);
        BOOST_CHECK_THROW(flush.DeleteNode(n2), UtxoTreeStoreError);
    }
}

BOOST_AUTO_TEST_SUITE_END()
