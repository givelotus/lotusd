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
using lotus::v2::UtxoTreeNodeRecord;
using lotus::v2::UtxoTreeStore;
using lotus::v2::UtxoTreeStoreError;
using lotus::v2::UtxoTreeVersion;
using lotus::v2::UtxoTreeVersionInfo;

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

struct ModelVersion {
    uint64_t height{0};
    std::optional<TreeHash> link;
    std::set<TreeHash> nodes;
};

using Model = std::map<TreeHash, ModelVersion>;

uint32_t ModelDegree(const Model &model, const TreeHash &block) {
    uint32_t degree = model.at(block).link ? 1 : 0;
    for (const auto &[other, version] : model) {
        if (version.link == block) {
            ++degree;
        }
    }
    return degree;
}

// Mirrors DropVersion: only a version with exactly one edge goes.
bool ModelDrop(Model &model, const TreeHash &block) {
    if (!model.count(block) || ModelDegree(model, block) != 1) {
        return false;
    }
    for (auto &[other, version] : model) {
        if (version.link == block) {
            version.link.reset();
        }
    }
    model.erase(block);
    return true;
}

// Mirrors Prune: ascending (height, block hash) passes until one drops
// nothing.
size_t ModelPrune(Model &model, uint64_t below_height) {
    std::vector<std::pair<uint64_t, TreeHash>> candidates;
    for (const auto &[block, version] : model) {
        if (version.height < below_height) {
            candidates.emplace_back(version.height, block);
        }
    }
    std::sort(candidates.begin(), candidates.end());
    size_t dropped = 0;
    bool progress = true;
    while (progress) {
        progress = false;
        for (const auto &[height, block] : candidates) {
            if (ModelDrop(model, block)) {
                ++dropped;
                progress = true;
            }
        }
    }
    return dropped;
}

// Commits `nodes` as the version of `block` with the exact diff against the
// link's set in the model, and records it in the model.
bool CommitModelVersion(UtxoTreeStore &store, Model &model,
                        const TreeHash &block, uint64_t height,
                        const std::optional<TreeHash> &link,
                        const std::set<TreeHash> &nodes) {
    static const std::set<TreeHash> NO_NODES;
    const std::set<TreeHash> &link_nodes =
        link ? model.at(*link).nodes : NO_NODES;
    std::vector<std::vector<uint8_t>> records;
    std::vector<TreeHash> v_only_hashes;
    std::vector<TreeHash> link_only;
    for (const TreeHash &hash : nodes) {
        if (!link_nodes.count(hash)) {
            v_only_hashes.push_back(hash);
            records.push_back(RecordOf(hash));
        }
    }
    for (const TreeHash &hash : link_nodes) {
        if (!nodes.count(hash)) {
            link_only.push_back(hash);
        }
    }
    std::vector<UtxoTreeNodeRecord> v_only;
    for (size_t i = 0; i < v_only_hashes.size(); ++i) {
        v_only.push_back({v_only_hashes[i], records[i]});
    }
    const std::vector<uint8_t> state(block.begin(), block.begin() + 7);
    const bool committed =
        store.CommitVersion(block, height, link, state, v_only, link_only);
    if (committed) {
        model[block] = ModelVersion{height, link, nodes};
    }
    return committed;
}

// The store must hold exactly the versions of the model and exactly the
// nodes of their trees, each with the reference count the model implies: the
// number of connected groups of versions containing the node, which in a
// forest is (versions containing it) - (edges whose two ends contain it).
void CheckAgainstModel(const UtxoTreeStore &store, const Model &model) {
    std::vector<UtxoTreeVersionInfo> listed = store.ListVersions();
    BOOST_REQUIRE_EQUAL(listed.size(), model.size());
    BOOST_CHECK_EQUAL(store.VersionCount(), model.size());
    for (size_t i = 0; i < listed.size(); ++i) {
        const UtxoTreeVersionInfo &info = listed[i];
        BOOST_REQUIRE(model.count(info.block));
        const ModelVersion &expected = model.at(info.block);
        BOOST_CHECK_EQUAL(info.height, expected.height);
        BOOST_CHECK(info.link == expected.link);
        BOOST_CHECK_EQUAL(info.degree, ModelDegree(model, info.block));
        if (i > 0) {
            BOOST_CHECK(std::make_pair(listed[i - 1].height,
                                       listed[i - 1].block) <
                        std::make_pair(info.height, info.block));
        }
        BOOST_CHECK(store.HasVersion(info.block));
    }

    std::map<TreeHash, int64_t> expected_refs;
    for (const auto &[block, version] : model) {
        for (const TreeHash &hash : version.nodes) {
            ++expected_refs[hash];
        }
        if (version.link) {
            const std::set<TreeHash> &link_nodes =
                model.at(*version.link).nodes;
            for (const TreeHash &hash : version.nodes) {
                if (link_nodes.count(hash)) {
                    --expected_refs[hash];
                }
            }
        }
    }

    std::map<TreeHash, int64_t> stored_refs;
    store.ForEachNode([&](const TreeHash &hash, uint32_t refs,
                          std::span<const uint8_t> record) {
        BOOST_CHECK_GE(refs, 1U);
        stored_refs[hash] = refs;
        const std::vector<uint8_t> expected_record = RecordOf(hash);
        BOOST_CHECK(std::equal(record.begin(), record.end(),
                               expected_record.begin(),
                               expected_record.end()));
    });
    BOOST_CHECK(stored_refs == expected_refs);
    BOOST_CHECK_EQUAL(store.NodeCount(), expected_refs.size());
    for (const auto &[hash, refs] : expected_refs) {
        BOOST_CHECK_GE(refs, 1);
        const auto record = store.ReadNode(hash);
        BOOST_REQUIRE(record.has_value());
        BOOST_CHECK(*record == RecordOf(hash));
    }
}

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

// A two-version store: `parent` holds nodes 1 and 2, `child` (attached to
// the parent) holds nodes 2 and 3.
struct TwoVersions {
    TreeHash parent = MakeHash(0xB0, 1);
    TreeHash child = MakeHash(0xB0, 2);
    TreeHash n1 = MakeHash(0x10, 1);
    TreeHash n2 = MakeHash(0x10, 2);
    TreeHash n3 = MakeHash(0x10, 3);

    explicit TwoVersions(const fs::path &dir) {
        UtxoTreeStore store(dir, CHAIN_A);
        Model model;
        BOOST_REQUIRE(
            CommitModelVersion(store, model, parent, 10, std::nullopt,
                               {n1, n2}));
        BOOST_REQUIRE(
            CommitModelVersion(store, model, child, 11, parent, {n2, n3}));
        CheckAgainstModel(store, model);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_tree_store_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(round_trip_and_idempotent_commit) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_round_trip";
    UtxoTreeStore store(dir, CHAIN_A);
    BOOST_CHECK_EQUAL(store.VersionCount(), 0U);
    BOOST_CHECK_EQUAL(store.NodeCount(), 0U);
    BOOST_CHECK(store.ListVersions().empty());

    const TreeHash a = MakeHash(0xB0, 1);
    const TreeHash b = MakeHash(0xB0, 2);
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x10, 2);
    const TreeHash n3 = MakeHash(0x10, 3);
    BOOST_CHECK(!store.HasVersion(a));
    BOOST_CHECK(!store.ReadVersion(a).has_value());
    BOOST_CHECK(!store.ReadNode(n1).has_value());

    const std::vector<uint8_t> state_a{1, 2, 3, 4, 5};
    const std::vector<uint8_t> r1 = RecordOf(n1);
    const std::vector<uint8_t> r2 = RecordOf(n2);
    const std::vector<uint8_t> r3 = RecordOf(n3);
    const std::vector<UtxoTreeNodeRecord> a_nodes{{n1, r1}, {n2, r2}};
    BOOST_CHECK(store.CommitVersion(a, 7, std::nullopt, state_a, a_nodes, {}));

    // b replaces n1 by n3 and has an empty state.
    const std::vector<UtxoTreeNodeRecord> b_v_only{{n3, r3}};
    const std::vector<TreeHash> b_link_only{n1};
    BOOST_CHECK(store.CommitVersion(b, 8, a, {}, b_v_only, b_link_only));
    store.Sync();

    std::optional<UtxoTreeVersion> va = store.ReadVersion(a);
    BOOST_REQUIRE(va.has_value());
    BOOST_CHECK_EQUAL(va->height, 7U);
    BOOST_CHECK(!va->link.has_value());
    BOOST_CHECK_EQUAL(va->degree, 1U);
    BOOST_CHECK(va->state == state_a);

    std::optional<UtxoTreeVersion> vb = store.ReadVersion(b);
    BOOST_REQUIRE(vb.has_value());
    BOOST_CHECK_EQUAL(vb->height, 8U);
    BOOST_CHECK(vb->link == a);
    BOOST_CHECK_EQUAL(vb->degree, 1U);
    BOOST_CHECK(vb->state.empty());

    BOOST_CHECK(store.ReadNode(n1) == r1);
    BOOST_CHECK(store.ReadNode(n2) == r2);
    BOOST_CHECK(store.ReadNode(n3) == r3);
    BOOST_CHECK_EQUAL(store.NodeCount(), 3U);
    BOOST_CHECK_EQUAL(store.VersionCount(), 2U);

    // Committing either block again changes nothing, whatever is passed.
    const std::vector<uint8_t> other_record{9, 9, 9};
    const std::vector<UtxoTreeNodeRecord> other_nodes{{n1, other_record},
                                                      {n3, other_record}};
    BOOST_CHECK(
        !store.CommitVersion(a, 99, std::nullopt, {}, other_nodes, {}));
    BOOST_CHECK(!store.CommitVersion(b, 8, a, {}, b_v_only, b_link_only));
    // Not even a link that does not exist matters for a known block.
    BOOST_CHECK(
        !store.CommitVersion(b, 8, MakeHash(0xB0, 77), {}, b_v_only, {}));
    std::map<TreeHash, uint32_t> refs;
    store.ForEachNode([&](const TreeHash &hash, uint32_t count,
                          std::span<const uint8_t>) { refs[hash] = count; });
    BOOST_CHECK(
        (refs == std::map<TreeHash, uint32_t>{{n1, 1}, {n2, 1}, {n3, 1}}));
    BOOST_CHECK(store.ReadVersion(a)->state == state_a);
    BOOST_CHECK_EQUAL(store.ReadVersion(a)->height, 7U);
    BOOST_CHECK(store.ReadNode(n1) == r1);

    // A node that is already stored keeps its record; only its count moves.
    const TreeHash c = MakeHash(0xB0, 3);
    BOOST_CHECK(store.CommitVersion(c, 3, std::nullopt, {}, other_nodes, {}));
    BOOST_CHECK(store.ReadNode(n1) == r1);
    BOOST_CHECK(store.ReadNode(n3) == r3);
    refs.clear();
    store.ForEachNode([&](const TreeHash &hash, uint32_t count,
                          std::span<const uint8_t>) { refs[hash] = count; });
    BOOST_CHECK(
        (refs == std::map<TreeHash, uint32_t>{{n1, 2}, {n2, 1}, {n3, 2}}));

    // Commits the store cannot honour.
    const TreeHash d = MakeHash(0xB0, 4);
    BOOST_CHECK_THROW(
        store.CommitVersion(d, 9, MakeHash(0xB0, 77), {}, b_v_only, {}),
        UtxoTreeStoreError);
    BOOST_CHECK_THROW(store.CommitVersion(TreeHash{}, 9, a, {}, {}, {}),
                      UtxoTreeStoreError);
    BOOST_CHECK_THROW(
        store.CommitVersion(d, 9, std::nullopt, {}, {}, b_link_only),
        UtxoTreeStoreError);
    const std::vector<TreeHash> unknown_node{MakeHash(0x10, 77)};
    BOOST_CHECK_THROW(store.CommitVersion(d, 9, a, {}, {}, unknown_node),
                      UtxoTreeStoreError);
    // A refused commit leaves no trace.
    BOOST_CHECK(!store.HasVersion(d));
    BOOST_CHECK_EQUAL(store.VersionCount(), 3U);
    BOOST_CHECK_EQUAL(store.ReadVersion(a)->degree, 1U);
}

BOOST_AUTO_TEST_CASE(drop_needs_exactly_one_edge) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_drop";
    UtxoTreeStore store(dir, CHAIN_A);
    Model model;
    const TreeHash a = MakeHash(0xB0, 1);
    const TreeHash b = MakeHash(0xB0, 2);
    const TreeHash c = MakeHash(0xB0, 3);
    const TreeHash lone = MakeHash(0xB0, 4);
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x10, 2);
    const TreeHash n3 = MakeHash(0x10, 3);
    const TreeHash n4 = MakeHash(0x10, 4);

    BOOST_REQUIRE(
        CommitModelVersion(store, model, a, 1, std::nullopt, {n1, n2}));
    // The only version has no edge.
    BOOST_CHECK(!store.DropVersion(a));
    BOOST_REQUIRE(CommitModelVersion(store, model, b, 2, a, {n1, n3}));
    BOOST_REQUIRE(CommitModelVersion(store, model, c, 2, a, {n2, n4}));
    BOOST_REQUIRE(
        CommitModelVersion(store, model, lone, 0, std::nullopt, {n4}));
    CheckAgainstModel(store, model);

    // a is a fork point (two edges); lone has none; the last is unknown.
    BOOST_CHECK_EQUAL(store.ReadVersion(a)->degree, 2U);
    BOOST_CHECK(!store.DropVersion(a));
    BOOST_CHECK(!store.DropVersion(lone));
    BOOST_CHECK(!store.DropVersion(MakeHash(0xB0, 77)));
    // b and c go (one edge each); that leaves a without an edge.
    BOOST_CHECK_EQUAL(store.Prune(100), 2U);
    BOOST_CHECK_EQUAL(ModelPrune(model, 100), 2U);
    CheckAgainstModel(store, model);
    BOOST_CHECK(store.HasVersion(a));
    BOOST_CHECK(store.HasVersion(lone));
    BOOST_CHECK_EQUAL(store.VersionCount(), 2U);

    // Whatever is left of the first group is a version with no edge.
    BOOST_CHECK_EQUAL(store.Prune(100), 0U);
    for (const UtxoTreeVersionInfo &info : store.ListVersions()) {
        BOOST_CHECK_EQUAL(info.degree, 0U);
        BOOST_CHECK(!store.DropVersion(info.block));
    }
    CheckAgainstModel(store, model);
}

// Two versions committed unlinked are two groups. Each can only be dropped
// by naming its nodes, and never when it is the only version left.
BOOST_AUTO_TEST_CASE(unlinked_version_is_dropped_by_naming_its_nodes) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_unlinked";
    UtxoTreeStore store(dir, CHAIN_A);
    Model model;
    const TreeHash a = MakeHash(0xB0, 1);
    const TreeHash b = MakeHash(0xB0, 2);
    const TreeHash c = MakeHash(0xB0, 3);
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x10, 2);
    const TreeHash n3 = MakeHash(0x10, 3);
    const TreeHash n4 = MakeHash(0x10, 4);
    BOOST_REQUIRE(
        CommitModelVersion(store, model, a, 5, std::nullopt, {n1, n2}));
    BOOST_REQUIRE(
        CommitModelVersion(store, model, b, 9, std::nullopt, {n2, n3}));
    BOOST_REQUIRE(CommitModelVersion(store, model, c, 10, b, {n3, n4}));
    CheckAgainstModel(store, model);

    const auto name = [&](const std::set<TreeHash> &nodes) {
        return [&store, nodes](const UtxoTreeStore::ReleaseNode &release) {
            for (const TreeHash &hash : nodes) {
                // Reading while the drop is open must work: the caller walks
                // the tree through the store.
                BOOST_CHECK(store.ReadNode(hash).has_value());
                release(hash);
            }
        };
    };
    // Neither edge-based drop nor prune touches a version without an edge.
    BOOST_CHECK(!store.DropVersion(a));
    BOOST_CHECK_EQUAL(store.Prune(6), 0U);
    // A version with an edge is not dropped this way.
    BOOST_CHECK(!store.DropUnlinkedVersion(b, name(model.at(b).nodes)));
    BOOST_CHECK(!store.DropUnlinkedVersion(c, name(model.at(c).nodes)));
    BOOST_CHECK(!store.DropUnlinkedVersion(MakeHash(0xB0, 9), name({})));
    CheckAgainstModel(store, model);

    BOOST_CHECK(store.DropUnlinkedVersion(a, name(model.at(a).nodes)));
    model.erase(a);
    CheckAgainstModel(store, model);
    BOOST_CHECK(!store.ReadNode(n1).has_value());
    BOOST_CHECK(store.ReadNode(n2).has_value());

    // A walk that throws leaves the store as it was.
    BOOST_REQUIRE(
        CommitModelVersion(store, model, a, 5, std::nullopt, {n1, n2}));
    BOOST_CHECK_THROW(
        store.DropUnlinkedVersion(a,
                                  [&](const UtxoTreeStore::ReleaseNode &release) {
                                      release(n1);
                                      throw UtxoTreeStoreError("walk failed");
                                  }),
        UtxoTreeStoreError);
    CheckAgainstModel(store, model);
    // Naming a node the version does not hold is a reference underflow.
    BOOST_CHECK_THROW(
        store.DropUnlinkedVersion(a,
                                  [&](const UtxoTreeStore::ReleaseNode &release) {
                                      release(n1);
                                      release(MakeHash(0x10, 77));
                                  }),
        UtxoTreeStoreError);
    CheckAgainstModel(store, model);

    // The last version stays.
    BOOST_CHECK(store.DropVersion(c));
    ModelDrop(model, c);
    BOOST_CHECK(store.DropUnlinkedVersion(a, name(model.at(a).nodes)));
    model.erase(a);
    BOOST_CHECK(!store.DropUnlinkedVersion(b, name(model.at(b).nodes)));
    CheckAgainstModel(store, model);
}

BOOST_AUTO_TEST_CASE(peel_link_drop_in_both_directions) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_peel";
    const TreeHash tip = MakeHash(0xB0, 9);
    const TreeHash below = MakeHash(0xB0, 8);
    const TreeHash lowest = MakeHash(0xB0, 7);
    const TreeHash n1 = MakeHash(0x10, 1);
    const TreeHash n2 = MakeHash(0x10, 2);
    const TreeHash n3 = MakeHash(0x10, 3);

    for (const bool drop_from_bottom : {true, false}) {
        fs::remove_all(dir);
        UtxoTreeStore store(dir, CHAIN_A);
        Model model;
        // Imported at the tip, then peeled backwards: each older version is
        // attached to its child.
        BOOST_REQUIRE(CommitModelVersion(store, model, tip, 9, std::nullopt,
                                         {n1, n2}));
        BOOST_REQUIRE(
            CommitModelVersion(store, model, below, 8, tip, {n2, n3}));
        BOOST_REQUIRE(
            CommitModelVersion(store, model, lowest, 7, below, {n1, n3}));
        CheckAgainstModel(store, model);

        if (drop_from_bottom) {
            BOOST_CHECK(store.DropVersion(lowest));
            BOOST_REQUIRE(ModelDrop(model, lowest));
            CheckAgainstModel(store, model);
            BOOST_CHECK(store.DropVersion(below));
            BOOST_REQUIRE(ModelDrop(model, below));
            BOOST_CHECK(store.ReadNode(n3) == std::nullopt);
        } else {
            BOOST_CHECK(store.DropVersion(tip));
            BOOST_REQUIRE(ModelDrop(model, tip));
            CheckAgainstModel(store, model);
            BOOST_CHECK(!store.ReadVersion(below)->link.has_value());
            BOOST_CHECK(store.DropVersion(below));
            BOOST_REQUIRE(ModelDrop(model, below));
            BOOST_CHECK(store.ReadNode(n2) == std::nullopt);
        }
        CheckAgainstModel(store, model);
        BOOST_CHECK_EQUAL(store.VersionCount(), 1U);
    }
}

BOOST_AUTO_TEST_CASE(random_workload_matches_model) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_random";
    auto store = std::make_unique<UtxoTreeStore>(dir, CHAIN_A);
    Model model;

    // A small pool, so that a hash removed in one version often comes back
    // in a later one and distant versions share nodes.
    std::vector<TreeHash> pool;
    for (uint32_t i = 0; i < 48; ++i) {
        pool.push_back(MakeHash(uint8_t(m_rng.randrange(256)), i));
    }
    const auto random_version = [&]() -> TreeHash {
        auto it = model.begin();
        std::advance(it, m_rng.randrange(model.size()));
        return it->first;
    };

    for (int step = 0; step < 600; ++step) {
        const uint64_t action = m_rng.randrange(100);
        if (model.empty() || action < 55) {
            // Commit a new version.
            const TreeHash block = RandomHash(m_rng);
            std::optional<TreeHash> link;
            uint64_t height = 1000;
            std::set<TreeHash> nodes;
            if (!model.empty() && m_rng.randrange(20) != 0) {
                link = random_version();
                const ModelVersion &base = model.at(*link);
                nodes = base.nodes;
                // Forward (a child of the link, or a fork next to its other
                // children) or backward (a peel: the link is the child).
                const bool peel = base.height > 0 && m_rng.randrange(3) == 0;
                height = peel ? base.height - 1 : base.height + 1;
                const uint64_t changes = m_rng.randrange(8);
                for (uint64_t i = 0; i < changes; ++i) {
                    const TreeHash &hash = pool[m_rng.randrange(pool.size())];
                    if (!nodes.erase(hash)) {
                        nodes.insert(hash);
                    }
                }
            } else {
                // Unlinked: a group of its own (possibly an empty tree).
                height += m_rng.randrange(8);
                const uint64_t count = m_rng.randrange(12);
                for (uint64_t i = 0; i < count; ++i) {
                    nodes.insert(pool[m_rng.randrange(pool.size())]);
                }
            }
            BOOST_REQUIRE(CommitModelVersion(*store, model, block, height,
                                             link, nodes));
        } else if (action < 65) {
            // Replay the commit of a retained block with other contents.
            const TreeHash block = random_version();
            const ModelVersion before = model.at(block);
            const TreeHash &junk = pool[m_rng.randrange(pool.size())];
            const std::vector<uint8_t> record = RecordOf(junk);
            const std::vector<UtxoTreeNodeRecord> v_only{{junk, record}};
            BOOST_CHECK(!store->CommitVersion(block, before.height + 5,
                                              before.link, {}, v_only, {}));
        } else if (action < 88) {
            // Drop one version: allowed exactly when it has one edge.
            const TreeHash block = random_version();
            const bool expect = ModelDegree(model, block) == 1;
            BOOST_CHECK_EQUAL(store->DropVersion(block), expect);
            BOOST_CHECK_EQUAL(ModelDrop(model, block), expect);
        } else if (action < 96) {
            const uint64_t below =
                model.at(random_version()).height + m_rng.randrange(3);
            const size_t expected = ModelPrune(model, below);
            BOOST_CHECK_EQUAL(store->Prune(below), expected);
            for (const auto &[block, version] : model) {
                BOOST_CHECK(version.height >= below ||
                            ModelDegree(model, block) != 1);
            }
        } else {
            // Close and reopen: everything committed is still there.
            store.reset();
            store = std::make_unique<UtxoTreeStore>(dir, CHAIN_A);
        }
        CheckAgainstModel(*store, model);
    }

    // Drop everything that can go. What stays is one version per group.
    const size_t expected = ModelPrune(model, UINT64_MAX);
    BOOST_CHECK_EQUAL(store->Prune(UINT64_MAX), expected);
    CheckAgainstModel(*store, model);
    for (const auto &[block, version] : model) {
        BOOST_CHECK_EQUAL(ModelDegree(model, block), 0U);
    }
    store->Sync();
    store.reset();
    store = std::make_unique<UtxoTreeStore>(dir, CHAIN_A);
    CheckAgainstModel(*store, model);
}

BOOST_AUTO_TEST_CASE(open_checks_chain_and_schema) {
    const fs::path dir = m_args.GetDataDirBase() / "utxo_tree_meta";
    const auto names_dir = [&](const UtxoTreeStoreError &e) {
        return std::string(e.what()).find(fs::PathToString(dir)) !=
               std::string::npos;
    };
    { TwoVersions fixture(dir); }
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_B), UtxoTreeStoreError,
                          names_dir);
    // The failed open changed nothing.
    { BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).VersionCount(), 2U); }

    const std::vector<uint8_t> meta_key{'s', 't', 'o', 'r', 'e'};
    // An unknown schema version (the byte after the 8-byte magic).
    std::vector<uint8_t> meta(8 + 4 + 32, 0);
    std::memcpy(meta.data(), "UTXOTREE", 8);
    meta[8] = 2;
    std::copy(CHAIN_A.begin(), CHAIN_A.end(), meta.begin() + 12);
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
                          names_dir);
    // A truncated schema record.
    RawEdit(dir, "meta", meta_key, std::vector<uint8_t>{'U', 'T'});
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
                          names_dir);
    // No schema record at all.
    RawEdit(dir, "meta", meta_key, std::nullopt);
    BOOST_CHECK_EXCEPTION(UtxoTreeStore(dir, CHAIN_A), UtxoTreeStoreError,
                          names_dir);
    // Restored, the store opens again.
    meta[8] = 1;
    RawEdit(dir, "meta", meta_key, meta);
    BOOST_CHECK_EQUAL(UtxoTreeStore(dir, CHAIN_A).VersionCount(), 2U);
}

BOOST_AUTO_TEST_CASE(corruption_is_reported) {
    const fs::path base = m_args.GetDataDirBase();

    {
        // A node value shorter than its reference count.
        const fs::path dir = base / "utxo_tree_corrupt_node";
        const TwoVersions f(dir);
        RawEdit(dir, "nodes", KeyOf(f.n2), std::vector<uint8_t>{1, 0});
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.ReadNode(f.n2), UtxoTreeStoreError);
        BOOST_CHECK(store.ReadNode(f.n1).has_value());
        BOOST_CHECK_THROW(
            store.ForEachNode(
                [](const TreeHash &, uint32_t, std::span<const uint8_t>) {}),
            UtxoTreeStoreError);
    }
    {
        // A stored node with a reference count of zero.
        const fs::path dir = base / "utxo_tree_corrupt_refs";
        const TwoVersions f(dir);
        RawEdit(dir, "nodes", KeyOf(f.n3), std::vector<uint8_t>{0, 0, 0, 0, 7});
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.ReadNode(f.n3), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
    }
    {
        // A truncated version.
        const fs::path dir = base / "utxo_tree_corrupt_version";
        const TwoVersions f(dir);
        RawEdit(dir, "versions", KeyOf(f.child), std::vector<uint8_t>(43, 0));
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.ReadVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.ListVersions(), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.Prune(100), UtxoTreeStoreError);
    }
    {
        // A diff that is not a whole number of hashes.
        const fs::path dir = base / "utxo_tree_corrupt_edge";
        const TwoVersions f(dir);
        RawEdit(dir, "edges", KeyOf(f.child), std::vector<uint8_t>(4 + 33, 0));
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.DropVersion(f.parent), UtxoTreeStoreError);
        // The failed drops were rolled back as a whole.
        BOOST_CHECK_EQUAL(store.VersionCount(), 2U);
        BOOST_CHECK_EQUAL(store.NodeCount(), 3U);
    }
    {
        // A version whose diff is missing.
        const fs::path dir = base / "utxo_tree_missing_edge";
        const TwoVersions f(dir);
        RawEdit(dir, "edges", KeyOf(f.child), std::nullopt);
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.DropVersion(f.parent), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.Prune(100), UtxoTreeStoreError);
        BOOST_CHECK_EQUAL(store.VersionCount(), 2U);
    }
    {
        // A node released more often than it was referenced.
        const fs::path dir = base / "utxo_tree_underflow";
        const TwoVersions f(dir);
        RawEdit(dir, "nodes", KeyOf(f.n3), std::nullopt);
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK(!store.ReadNode(f.n3).has_value());
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK(store.HasVersion(f.child));
        // Dropping the parent releases n1 only, which is intact.
        BOOST_CHECK(store.DropVersion(f.parent));
        BOOST_CHECK(!store.ReadNode(f.n1).has_value());
    }
    {
        // A version that disappeared while its neighbour still counts it.
        const fs::path dir = base / "utxo_tree_missing_version";
        const TwoVersions f(dir);
        RawEdit(dir, "versions", KeyOf(f.parent), std::nullopt);
        UtxoTreeStore store(dir, CHAIN_A);
        BOOST_CHECK_THROW(store.DropVersion(f.child), UtxoTreeStoreError);
        BOOST_CHECK_THROW(store.ListVersions(), UtxoTreeStoreError);
    }
}

BOOST_AUTO_TEST_SUITE_END()
