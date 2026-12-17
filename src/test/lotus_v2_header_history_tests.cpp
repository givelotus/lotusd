// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/header_history.h>

#include <chainparams.h>
#include <config.h>
#include <consensus/validation.h>
#include <lotus_v2/fast_sync.h>
#include <script/script.h>
#include <timedata.h>
#include <txdb.h>
#include <primitives/block.h>
#include <primitives/block_state_store.h>
#include <test/data/header_history_vectors.json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {

using lotus::v2::HeaderHistoryFrontier;
using lotus::v2::HeaderHistoryTree;
using lotus::v2::HeaderInclusionProof;
using lotus::v2::HeaderNodeProof;
using lotus::v2::HistoryNode;
using lotus::v2::HistoryWork;

lotus::v2::ChainId MakeTestChainId(uint8_t seed = 0x42) {
    lotus::v2::ChainId chain_id{};
    for (size_t i = 0; i < chain_id.size(); ++i) {
        chain_id[i] = static_cast<uint8_t>(seed + i * 17u);
    }
    return chain_id;
}

lotus::v2::Hash256 MakeDeterministicBlockHash(uint64_t height, uint8_t fork_tag = 0) {
    std::array<uint8_t, 9> preimage{};
    for (size_t i = 0; i < 8; ++i) {
        preimage[i] = static_cast<uint8_t>((height >> (8 * i)) & 0xffu);
    }
    preimage[8] = fork_tag;
    return lotus::v2::TaggedHash(lotus::v2::HashDomain::BlockId, preimage);
}

HistoryWork Work(uint64_t value) {
    HistoryWork out{};
    for (size_t i = 0; i < 8; ++i) {
        out[i] = static_cast<uint8_t>(value >> (8 * i));
    }
    return out;
}

uint64_t Low64(const HistoryWork &w) {
    uint64_t out = 0;
    for (size_t i = 0; i < 8; ++i) {
        out |= uint64_t(w[i]) << (8 * i);
    }
    for (size_t i = 8; i < 32; ++i) {
        BOOST_REQUIRE_EQUAL(w[i], 0);
    }
    return out;
}

// The leaf a test chain has at each height: work and times that vary, with
// runs of equal times as real median-time-pasts have.
uint64_t LeafWork(uint64_t height) { return 2 + (height * 7919) % 1000; }
uint64_t LeafMtp(uint64_t height) { return 1'700'000'000 + (height / 3) * 600; }

HistoryNode Leaf(const lotus::v2::ChainId &chain_id, uint64_t height,
                 uint8_t fork_tag = 0) {
    return lotus::v2::HeaderLeafNode(
        chain_id, height, MakeDeterministicBlockHash(height, fork_tag),
        Work(LeafWork(height)), LeafMtp(height));
}

bool AppendLeaf(const lotus::v2::ChainId &chain_id, HeaderHistoryTree &tree,
                uint64_t height, uint8_t fork_tag = 0) {
    return tree.Append(chain_id, MakeDeterministicBlockHash(height, fork_tag),
                       Work(LeafWork(height)), LeafMtp(height));
}

// The tree built the slow, obvious way: every level from the one below,
// padded on the right. Nothing when a rule forbids a node.
std::optional<lotus::v2::Hash256>
RootFromScratch(const lotus::v2::ChainId &chain_id,
                std::vector<HistoryNode> level) {
    if (level.empty()) {
        return lotus::v2::Hash256{};
    }
    const uint64_t count = level.size();
    for (uint8_t k = 0; level.size() > 1; ++k) {
        std::vector<HistoryNode> above;
        for (size_t i = 0; i < level.size(); i += 2) {
            const auto parent = lotus::v2::HeaderInternalNode(
                chain_id, k, level[i],
                i + 1 < level.size() ? &level[i + 1] : nullptr);
            if (!parent) {
                return std::nullopt;
            }
            above.push_back(*parent);
        }
        level = std::move(above);
    }
    // The root is H(chain_id || 0x02 || count || top).
    std::vector<uint8_t> payload(chain_id.begin(), chain_id.end());
    payload.push_back(0x02);
    for (size_t i = 0; i < 8; ++i) {
        payload.push_back(static_cast<uint8_t>(count >> (8 * i)));
    }
    payload.insert(payload.end(), level[0].hash.begin(), level[0].hash.end());
    payload.insert(payload.end(), level[0].w.begin(), level[0].w.end());
    for (size_t i = 0; i < 8; ++i) {
        payload.push_back(static_cast<uint8_t>(level[0].mtp >> (8 * i)));
    }
    return lotus::v2::TaggedHash(lotus::v2::HashDomain::HeaderHistory, payload);
}

lotus::v2::Hash256 HashFromHex(const std::string &hex) {
    const std::vector<uint8_t> bytes = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    lotus::v2::Hash256 out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

HistoryNode NodeFromJson(const UniValue &node) {
    return {HashFromHex(node["hash"].get_str()),
            HashFromHex(node["w"].get_str()), node["mtp"].getInt<uint64_t>()};
}

} // namespace

BOOST_AUTO_TEST_SUITE(lotus_v2_header_history_tests)

// Appending one leaf at a time gives, at every count, the root of the tree
// built from scratch, and the tree class and the bare frontier agree.
BOOST_AUTO_TEST_CASE(every_prefix_root_equals_a_from_scratch_build) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x11);
    HeaderHistoryFrontier frontier{};
    HeaderHistoryTree tree;
    std::vector<HistoryNode> leaves;

    BOOST_CHECK(lotus::v2::HeaderHistoryRoot(chain_id, frontier) ==
                lotus::v2::Hash256{});
    BOOST_CHECK(!lotus::v2::HeaderHistoryTop(chain_id, frontier));
    BOOST_CHECK(tree.GetRoot(chain_id) == lotus::v2::Hash256{});

    std::vector<lotus::v2::Hash256> historical_roots{lotus::v2::Hash256{}};
    uint64_t total_work = 0;
    for (uint64_t h = 0; h < 600; ++h) {
        leaves.push_back(Leaf(chain_id, h));
        const auto next = lotus::v2::AppendHeaderToFrontier(
            chain_id, frontier, MakeDeterministicBlockHash(h),
            Work(LeafWork(h)), LeafMtp(h));
        BOOST_REQUIRE(next);
        frontier = *next;
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
        total_work += LeafWork(h);

        BOOST_CHECK_EQUAL(frontier.count, h + 1);
        BOOST_CHECK(tree.GetFrontier() == frontier);
        const auto root = lotus::v2::HeaderHistoryRoot(chain_id, frontier);
        BOOST_REQUIRE(root);
        BOOST_CHECK(*root != lotus::v2::Hash256{});
        BOOST_CHECK(*root == RootFromScratch(chain_id, leaves));
        BOOST_CHECK(*root == tree.GetRoot(chain_id));
        const auto top = lotus::v2::HeaderHistoryTop(chain_id, frontier);
        BOOST_REQUIRE(top);
        BOOST_CHECK_EQUAL(Low64(top->w), total_work);
        BOOST_CHECK_EQUAL(top->mtp, LeafMtp(h));
        historical_roots.push_back(*root);
    }
    for (uint64_t count = 0; count <= 600; ++count) {
        BOOST_CHECK(tree.GetRootAt(chain_id, count) == historical_roots[count]);
    }
    BOOST_CHECK(tree.GetRootAt(chain_id, 601) == lotus::v2::Hash256{});
}

// The vectors of src/test/data/generate_header_history_vectors.py, an
// independent implementation: every node of the trees of 0, 1, 2, 3, 4, 5
// and 8 leaves, and the two-step state root.
BOOST_AUTO_TEST_CASE(reference_vectors) {
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::header_history_vectors));
    const lotus::v2::ChainId chain_id =
        HashFromHex(vectors["chain_id"].get_str());
    const UniValue &leaves = vectors["leaves"];

    HeaderHistoryTree tree;
    for (size_t j = 0; j < leaves.size(); ++j) {
        const UniValue &leaf = leaves[j];
        const HistoryNode expected = NodeFromJson(leaf);
        const uint32_t bits = leaf["bits"].getInt<uint32_t>();
        // The leaf's work is the work chain selection gives the bits.
        BOOST_CHECK(V2HistoryWorkOfBits(bits) == expected.w);
        const lotus::v2::Hash256 block_id =
            HashFromHex(leaf["block_id"].get_str());
        BOOST_CHECK(lotus::v2::HeaderLeafNode(chain_id, j, block_id, expected.w,
                                              expected.mtp) == expected);
        BOOST_REQUIRE(tree.Append(chain_id, block_id, expected.w, expected.mtp));
    }

    const UniValue &trees = vectors["trees"];
    std::set<uint64_t> counts;
    for (size_t t = 0; t < trees.size(); ++t) {
        const UniValue &want = trees[t];
        const uint64_t count = want["count"].getInt<uint64_t>();
        counts.insert(count);
        HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(tree.GetFrontierAt(count, frontier));
        const auto root = lotus::v2::HeaderHistoryRoot(chain_id, frontier);
        BOOST_REQUIRE(root);
        BOOST_CHECK_EQUAL(HexStr(*root), want["root"].get_str());
        if (count == 0) {
            continue;
        }
        const auto top = lotus::v2::HeaderHistoryTop(chain_id, frontier);
        BOOST_REQUIRE(top);
        BOOST_CHECK_EQUAL(HexStr(top->w), want["total_work"].get_str());
        const UniValue &levels = want["levels"];
        BOOST_CHECK(*top == NodeFromJson(levels[levels.size() - 1][0]));
        // Every complete node of every level is the one the node holds, and
        // every node, padded or not, is rebuilt from the level below.
        for (size_t k = 0; k < levels.size(); ++k) {
            for (size_t i = 0; i < levels[k].size(); ++i) {
                const HistoryNode node = NodeFromJson(levels[k][i]);
                if (((i + 1) << k) <= count) {
                    HeaderNodeProof proof;
                    BOOST_REQUIRE(tree.BuildNodeProofAt(
                        chain_id, static_cast<uint8_t>(k), i, count, proof));
                    BOOST_CHECK(proof.node == node);
                    BOOST_CHECK(
                        lotus::v2::VerifyHeaderNodeProof(chain_id, proof, *root));
                }
                if (k == 0) {
                    continue;
                }
                const HistoryNode left = NodeFromJson(levels[k - 1][2 * i]);
                std::optional<HistoryNode> right;
                if (2 * i + 1 < levels[k - 1].size()) {
                    right = NodeFromJson(levels[k - 1][2 * i + 1]);
                }
                const auto built = lotus::v2::HeaderInternalNode(
                    chain_id, static_cast<uint8_t>(k - 1), left,
                    right ? &*right : nullptr);
                BOOST_REQUIRE(built);
                BOOST_CHECK(*built == node);
            }
        }
    }
    BOOST_CHECK(counts == (std::set<uint64_t>{0, 1, 2, 3, 4, 5, 8}));

    // The state root, in two steps.
    const UniValue &state = vectors["state"];
    const lotus::v2::Hash utxo_root = HashFromHex(state["utxo_root"].get_str());
    const std::vector<uint8_t> record = ParseHex(state["record"].get_str());
    std::vector<uint8_t> core_preimage{0x01};
    core_preimage.insert(core_preimage.end(), utxo_root.begin(), utxo_root.end());
    core_preimage.push_back(static_cast<uint8_t>(record.size()));
    core_preimage.insert(core_preimage.end(), record.begin(), record.end());
    BOOST_CHECK_EQUAL(HexStr(core_preimage), state["core_preimage"].get_str());
    const lotus::v2::Hash core = HashFromHex(state["core"].get_str());
    BOOST_CHECK(lotus::v2::TaggedHash(lotus::v2::HashDomain::State,
                                      core_preimage) == core);
    for (size_t i = 0; i < state["roots"].size(); ++i) {
        const UniValue &want = state["roots"][i];
        const lotus::v2::Hash history_root =
            HashFromHex(want["history_root"].get_str());
        const lotus::v2::Hash state_root =
            HashFromHex(want["state_root"].get_str());
        const uint64_t height = want["height"].getInt<uint64_t>();
        BOOST_CHECK(lotus::v2::StateRootFromCore(chain_id, height, core,
                                                 history_root) == state_root);
        BOOST_CHECK(lotus::v2::VerifyHistoryOpening(chain_id, height,
                                                    state_root, core,
                                                    history_root));
        lotus::v2::Hash other = history_root;
        other[5] ^= 1;
        BOOST_CHECK(!lotus::v2::VerifyHistoryOpening(chain_id, height,
                                                     state_root, core, other));
        BOOST_CHECK(!lotus::v2::VerifyHistoryOpening(chain_id, height + 1,
                                                     state_root, core,
                                                     history_root));
    }
}

// The proofs of the same generator, over a chain of 37 blocks: the library
// verifies every one, yields the sums the generator computed, builds the
// same proofs itself, and rejects every proof marked for rejection.
BOOST_AUTO_TEST_CASE(reference_proof_vectors) {
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::header_history_vectors));
    const lotus::v2::ChainId chain_id =
        HashFromHex(vectors["chain_id"].get_str());
    const UniValue &proofs = vectors["proofs"];
    const uint64_t count = proofs["count"].getInt<uint64_t>();
    BOOST_CHECK_GE(count, 37U);

    HeaderHistoryTree tree;
    for (size_t j = 0; j < proofs["leaves"].size(); ++j) {
        const UniValue &leaf = proofs["leaves"][j];
        const HistoryNode node = NodeFromJson(leaf);
        BOOST_REQUIRE(tree.Append(chain_id,
                                  HashFromHex(leaf["block_id"].get_str()),
                                  node.w, node.mtp));
    }
    BOOST_REQUIRE_EQUAL(tree.Count(), count);
    BOOST_CHECK_EQUAL(HexStr(tree.GetRoot(chain_id)), proofs["root"].get_str());

    const auto decode = [](const UniValue &entry) {
        HeaderInclusionProof proof;
        BOOST_REQUIRE(lotus::v2::DecodeHeaderInclusionProof(
            ParseHex(entry["proof"].get_str()), proof));
        return proof;
    };
    // The proof the node builds for the same leaf and count is the same
    // bytes.
    const auto same_as_built = [&](const UniValue &entry) {
        HeaderInclusionProof built;
        BOOST_REQUIRE(tree.BuildInclusionProofAt(
            chain_id, entry["leaf_height"].getInt<uint64_t>(),
            entry["total_count"].getInt<uint64_t>(), built));
        BOOST_CHECK_EQUAL(HexStr(lotus::v2::EncodeHeaderInclusionProof(built)),
                          entry["proof"].get_str());
    };

    BOOST_CHECK_GE(proofs["inclusion"].size(), 5U);
    for (size_t i = 0; i < proofs["inclusion"].size(); ++i) {
        const UniValue &want = proofs["inclusion"][i];
        const HeaderInclusionProof proof = decode(want);
        same_as_built(want);
        HistoryWork prefix, total;
        BOOST_REQUIRE(lotus::v2::VerifyHeaderInclusionProof(
            chain_id, proof, HashFromHex(want["root"].get_str()), prefix,
            total));
        BOOST_CHECK_EQUAL(HexStr(prefix), want["prefix_work"].get_str());
        BOOST_CHECK_EQUAL(HexStr(total), want["total_work"].get_str());
    }

    const UniValue &opening = proofs["opening"];
    {
        const lotus::v2::Hash core = HashFromHex(opening["core"].get_str());
        const lotus::v2::Hash history_root =
            HashFromHex(opening["history_root"].get_str());
        const lotus::v2::Hash state_root =
            HashFromHex(opening["state_root"].get_str());
        const uint64_t height = opening["height"].getInt<uint64_t>();
        BOOST_CHECK(history_root == tree.GetRootAt(chain_id, height));
        BOOST_CHECK(lotus::v2::VerifyHistoryOpening(chain_id, height,
                                                    state_root, core,
                                                    history_root));
        lotus::v2::Hash other_core = core;
        other_core[0] ^= 1;
        BOOST_CHECK(!lotus::v2::VerifyHistoryOpening(chain_id, height,
                                                     state_root, other_core,
                                                     history_root));
        BOOST_CHECK(!lotus::v2::VerifyHistoryOpening(
            chain_id, height, state_root, core,
            tree.GetRootAt(chain_id, height - 1)));
    }

    BOOST_CHECK_GE(proofs["prefix"].size(), 3U);
    for (size_t i = 0; i < proofs["prefix"].size(); ++i) {
        const UniValue &want = proofs["prefix"][i];
        const HeaderInclusionProof proof = decode(want);
        same_as_built(want);
        BOOST_REQUIRE(lotus::v2::VerifyHeaderInclusionProof(
            chain_id, proof, HashFromHex(want["root"].get_str())));
        const lotus::v2::Hash256 committed =
            HashFromHex(want["committed_root"].get_str());
        BOOST_CHECK(committed == tree.GetRootAt(chain_id, proof.leaf_height));
        BOOST_CHECK(lotus::v2::VerifyHistoryPrefix(chain_id, proof, committed));
        for (size_t j = 0; j < want["other_roots"].size(); ++j) {
            BOOST_CHECK(!lotus::v2::VerifyHistoryPrefix(
                chain_id, proof,
                HashFromHex(want["other_roots"][j].get_str())));
        }
    }

    BOOST_CHECK_GE(proofs["windows"].size(), 1U);
    size_t window_levels = 0;
    for (size_t i = 0; i < proofs["windows"].size(); ++i) {
        const UniValue &want = proofs["windows"][i];
        const HeaderInclusionProof leaf = decode(want);
        same_as_built(want);
        const lotus::v2::Hash256 root = HashFromHex(want["root"].get_str());
        // Every level from 4 up that has a left neighbour is present.
        uint8_t expected_level = 4;
        for (size_t j = 0; j < want["levels"].size(); ++j, ++expected_level) {
            const UniValue &at = want["levels"][j];
            const UniValue &from = at["left_neighbour"];
            HeaderNodeProof neighbour;
            neighbour.level = static_cast<uint8_t>(from["level"].getInt<int>());
            neighbour.index = from["index"].getInt<uint64_t>();
            neighbour.total_count = from["total_count"].getInt<uint64_t>();
            neighbour.node = NodeFromJson(from["node"]);
            for (size_t k = 0; k < from["siblings"].size(); ++k) {
                neighbour.siblings.push_back(NodeFromJson(from["siblings"][k]));
            }
            BOOST_CHECK_EQUAL(neighbour.level, expected_level);
            BOOST_CHECK_EQUAL(neighbour.level, at["level"].getInt<int>());
            HeaderNodeProof built;
            BOOST_REQUIRE(tree.BuildNodeProofAt(
                chain_id, neighbour.level, neighbour.index,
                neighbour.total_count, built));
            BOOST_CHECK(built == neighbour);
            BOOST_CHECK(lotus::v2::VerifyHeaderNodeProof(chain_id, neighbour,
                                                         root));
            uint64_t begin = 0;
            HistoryWork work;
            BOOST_REQUIRE(lotus::v2::VerifyHistoryWindow(
                chain_id, leaf, neighbour, neighbour.level, root, begin, work));
            BOOST_CHECK_EQUAL(begin, at["begin"].getInt<uint64_t>());
            BOOST_CHECK_EQUAL(HexStr(work), at["work"].get_str());
            ++window_levels;
        }
        BOOST_CHECK_EQUAL(leaf.leaf_height >> expected_level, 0U);
    }
    BOOST_CHECK_GE(window_levels, 2U);

    BOOST_CHECK_GE(proofs["must_reject"].size(), 4U);
    for (size_t i = 0; i < proofs["must_reject"].size(); ++i) {
        const UniValue &bad = proofs["must_reject"][i];
        HeaderInclusionProof proof;
        // A proof that does not even decode is rejected too.
        const bool decoded = lotus::v2::DecodeHeaderInclusionProof(
            ParseHex(bad["proof"].get_str()), proof);
        BOOST_CHECK_MESSAGE(
            !decoded || !lotus::v2::VerifyHeaderInclusionProof(
                            chain_id, proof,
                            HashFromHex(bad["root"].get_str())),
            bad["why"].get_str());
    }
}

// StateRoot is the two steps over the monetary record, and the genesis rule
// is the same rule: the root of the empty tree is 32 zero bytes.
BOOST_AUTO_TEST_CASE(state_root_is_core_then_history) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x51);
    lotus::v2::MonetaryState state{};
    state.tail_subsidy = 200;
    state.prev_work = lotus::v2::Hash{2};
    state.ref_work_acc[0] = 4;
    const lotus::v2::Hash utxo_root{9};
    const lotus::v2::Hash core = lotus::v2::StateCore(utxo_root, state);
    const lotus::v2::Hash genesis =
        lotus::v2::StateRoot(chain_id, 0, utxo_root, state);
    BOOST_CHECK(genesis == lotus::v2::StateRootFromCore(chain_id, 0, core,
                                                        lotus::v2::Hash{}));
    state.history_root = lotus::v2::Hash{3};
    // The history root is not part of the core.
    BOOST_CHECK(lotus::v2::StateCore(utxo_root, state) == core);
    BOOST_CHECK(lotus::v2::StateRoot(chain_id, 0, utxo_root, state) != genesis);
    BOOST_CHECK(lotus::v2::VerifyHistoryOpening(
        chain_id, 7, lotus::v2::StateRoot(chain_id, 7, utxo_root, state), core,
        state.history_root));
}

BOOST_AUTO_TEST_CASE(inclusion_proofs_carry_sums_across_boundary_counts) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x22);
    HeaderHistoryTree tree;
    std::vector<uint64_t> prefix_work{0};
    for (uint64_t h = 0; h < 300; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
        prefix_work.push_back(prefix_work.back() + LeafWork(h));
    }

    const std::vector<uint64_t> boundary_counts = {
        1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 300};
    for (const uint64_t target_count : boundary_counts) {
        const lotus::v2::Hash256 expected_root =
            tree.GetRootAt(chain_id, target_count);
        BOOST_REQUIRE(expected_root != lotus::v2::Hash256{});
        for (uint64_t leaf_height = 0; leaf_height < target_count; ++leaf_height) {
            HeaderInclusionProof proof{};
            BOOST_REQUIRE(tree.BuildInclusionProofAt(
                chain_id, leaf_height, target_count, proof));
            BOOST_CHECK_EQUAL(proof.leaf_height, leaf_height);
            BOOST_CHECK_EQUAL(proof.total_count, target_count);
            BOOST_CHECK(proof.block_hash == MakeDeterministicBlockHash(leaf_height));
            HistoryWork prefix, total;
            BOOST_REQUIRE(lotus::v2::VerifyHeaderInclusionProof(
                chain_id, proof, expected_root, prefix, total));
            // The work of the chain before the leaf, and of the whole tree.
            BOOST_CHECK_EQUAL(Low64(prefix), prefix_work[leaf_height]);
            BOOST_CHECK_EQUAL(Low64(total), prefix_work[target_count]);

            // The prefix check: the left siblings are the tree that block
            // leaf_height itself committed.
            BOOST_CHECK(lotus::v2::VerifyHistoryPrefix(
                chain_id, proof, tree.GetRootAt(chain_id, leaf_height)));
            if (leaf_height > 0) {
                BOOST_CHECK(!lotus::v2::VerifyHistoryPrefix(
                    chain_id, proof, tree.GetRootAt(chain_id, leaf_height - 1)));
            }
            BOOST_CHECK(!lotus::v2::VerifyHistoryPrefix(
                chain_id, proof, tree.GetRootAt(chain_id, leaf_height + 1)));
        }
        HeaderInclusionProof invalid_proof{};
        BOOST_CHECK(!tree.BuildInclusionProofAt(
            chain_id, target_count, target_count, invalid_proof));
    }
}

// A block that committed a different past than the one it sits in fails the
// prefix check even though its own inclusion proof is good.
BOOST_AUTO_TEST_CASE(prefix_check_rejects_a_block_that_committed_another_past) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x23);
    HeaderHistoryTree honest, other;
    for (uint64_t h = 0; h < 100; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, honest, h));
        BOOST_REQUIRE(AppendLeaf(chain_id, other, h, h == 40 ? 1 : 0));
    }
    HeaderInclusionProof proof;
    BOOST_REQUIRE(honest.BuildInclusionProof(chain_id, 77, proof));
    BOOST_CHECK(lotus::v2::VerifyHistoryPrefix(chain_id, proof,
                                               honest.GetRootAt(chain_id, 77)));
    BOOST_CHECK(!lotus::v2::VerifyHistoryPrefix(chain_id, proof,
                                                other.GetRootAt(chain_id, 77)));
    // A proof too short to hold the siblings the height needs.
    proof.siblings.resize(3);
    BOOST_CHECK(!lotus::v2::VerifyHistoryPrefix(chain_id, proof,
                                                honest.GetRootAt(chain_id, 77)));
}

// Exact windows: for each level i >= 4 the work of leaves [b_i, h),
// b_i = ((h >> i) - 1) << i.
BOOST_AUTO_TEST_CASE(windows_sum_exactly_the_leaves_they_name) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x24);
    HeaderHistoryTree tree;
    std::vector<uint64_t> prefix_work{0};
    for (uint64_t h = 0; h < 700; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
        prefix_work.push_back(prefix_work.back() + LeafWork(h));
    }
    for (const uint64_t count : {uint64_t{700}, uint64_t{512}, uint64_t{333}}) {
        const lotus::v2::Hash256 root = tree.GetRootAt(chain_id, count);
        for (uint64_t h = 0; h < count; h += 13) {
            HeaderInclusionProof leaf;
            BOOST_REQUIRE(tree.BuildInclusionProofAt(chain_id, h, count, leaf));
            for (uint8_t level = 4; level < 12; ++level) {
                HeaderNodeProof neighbour;
                uint64_t begin = 0;
                HistoryWork work;
                if ((h >> level) == 0) {
                    // No left neighbour at this level, so no window.
                    if (tree.BuildNodeProofAt(chain_id, level, 0, count,
                                              neighbour)) {
                        BOOST_CHECK(!lotus::v2::VerifyHistoryWindow(
                            chain_id, leaf, neighbour, level, root, begin,
                            work));
                    }
                    continue;
                }
                const uint64_t index = (h >> level) - 1;
                BOOST_REQUIRE(tree.BuildNodeProofAt(chain_id, level, index,
                                                    count, neighbour));
                BOOST_REQUIRE(lotus::v2::VerifyHistoryWindow(
                    chain_id, leaf, neighbour, level, root, begin, work));
                BOOST_CHECK_EQUAL(begin, index << level);
                BOOST_CHECK_EQUAL(Low64(work),
                                  prefix_work[h] - prefix_work[begin]);

                // The neighbour must be the named node, proved, with its sum.
                HeaderNodeProof wrong = neighbour;
                wrong.node.w = Work(Low64(wrong.node.w) + 1);
                BOOST_CHECK(!lotus::v2::VerifyHistoryWindow(
                    chain_id, leaf, wrong, level, root, begin, work));
                if (index > 0) {
                    BOOST_REQUIRE(tree.BuildNodeProofAt(chain_id, level,
                                                        index - 1, count, wrong));
                    BOOST_CHECK(!lotus::v2::VerifyHistoryWindow(
                        chain_id, leaf, wrong, level, root, begin, work));
                }
                BOOST_CHECK(!lotus::v2::VerifyHistoryWindow(
                    chain_id, leaf, neighbour, level + 1, root, begin, work));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(tampered_proofs_are_rejected) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x33);
    HeaderHistoryTree tree;
    for (uint64_t h = 0; h < 100; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
    }
    const lotus::v2::Hash256 root = tree.GetRoot(chain_id);
    const auto ok = [&](const HeaderInclusionProof &proof) {
        return lotus::v2::VerifyHeaderInclusionProof(chain_id, proof, root);
    };

    // Leaf 37 has left and right siblings; leaf 99 sits on the padded edge.
    for (const uint64_t height : {uint64_t{37}, uint64_t{99}, uint64_t{0}, uint64_t{96}}) {
        HeaderInclusionProof good;
        BOOST_REQUIRE(tree.BuildInclusionProof(chain_id, height, good));
        BOOST_REQUIRE(ok(good));
        BOOST_CHECK_EQUAL(good.siblings.size(), 7U);

        HeaderInclusionProof bad = good;
        bad.block_hash[0] ^= 1;
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.w = Work(Low64(bad.w) + 1); // wrong leaf work
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.mtp += 1; // wrong leaf time
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.leaf_height ^= 1; // wrong position
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.total_count += 1; // wrong count
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.total_count -= 1;
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.siblings.pop_back(); // wrong depth
        BOOST_CHECK(!ok(bad));
        bad = good;
        bad.siblings.push_back(HistoryNode{});
        BOOST_CHECK(!ok(bad));
        BOOST_CHECK(!lotus::v2::VerifyHeaderInclusionProof(
            MakeTestChainId(0x34), good, root));

        for (size_t k = 0; k < good.siblings.size(); ++k) {
            const bool padded = good.siblings[k].IsEmpty();
            bad = good;
            bad.siblings[k].hash[3] ^= 1;
            BOOST_CHECK(!ok(bad));
            bad = good;
            bad.siblings[k].w[0] ^= 1; // wrong sum, or non-empty padding
            BOOST_CHECK(!ok(bad));
            bad = good;
            bad.siblings[k].mtp += 1; // wrong time, or non-empty padding
            BOOST_CHECK(!ok(bad));
            if (!padded) {
                // A real sibling replaced by padding.
                bad = good;
                bad.siblings[k] = HistoryNode{};
                BOOST_CHECK(!ok(bad));
            }
        }
    }

    // Padding is exactly (zero, 0, 0): the verifier does not accept a
    // sibling with a zero hash and a sum, even one whose root it could
    // recompute, because the hash commits the sibling's three fields.
    HeaderInclusionProof edge;
    BOOST_REQUIRE(tree.BuildInclusionProof(chain_id, 99, edge));
    size_t padded = 0;
    for (const HistoryNode &sibling : edge.siblings) {
        padded += sibling.IsEmpty();
    }
    BOOST_CHECK_GT(padded, 0U);

    // A node proof with the wrong level or index.
    HeaderNodeProof node;
    BOOST_REQUIRE(tree.BuildNodeProofAt(chain_id, 4, 2, 100, node));
    BOOST_REQUIRE(lotus::v2::VerifyHeaderNodeProof(chain_id, node, root));
    HeaderNodeProof bad_node = node;
    bad_node.level = 3; // wrong level
    BOOST_CHECK(!lotus::v2::VerifyHeaderNodeProof(chain_id, bad_node, root));
    bad_node = node;
    bad_node.level = 5;
    BOOST_CHECK(!lotus::v2::VerifyHeaderNodeProof(chain_id, bad_node, root));
    bad_node = node;
    bad_node.index = 3;
    BOOST_CHECK(!lotus::v2::VerifyHeaderNodeProof(chain_id, bad_node, root));
    bad_node = node;
    bad_node.total_count = 101;
    BOOST_CHECK(!lotus::v2::VerifyHeaderNodeProof(chain_id, bad_node, root));
    // A node that is not complete in this tree: leaves 96 to 111 of 100.
    BOOST_CHECK(!tree.BuildNodeProofAt(chain_id, 4, 6, 100, node));
}

// The level is committed: the same two children joined at another height
// are another node.
BOOST_AUTO_TEST_CASE(internal_node_commits_level_sums_and_times) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x35);
    const HistoryNode left = Leaf(chain_id, 0);
    const HistoryNode right = Leaf(chain_id, 1);
    const auto node = lotus::v2::HeaderInternalNode(chain_id, 0, left, &right);
    BOOST_REQUIRE(node);
    BOOST_CHECK_EQUAL(Low64(node->w), LeafWork(0) + LeafWork(1));
    BOOST_CHECK_EQUAL(node->mtp, right.mtp);
    BOOST_CHECK(lotus::v2::HeaderInternalNode(chain_id, 1, left, &right)->hash !=
                node->hash);

    HistoryNode changed = right;
    changed.w = Work(LeafWork(1) + 1);
    BOOST_CHECK(lotus::v2::HeaderInternalNode(chain_id, 0, left, &changed)->hash !=
                node->hash);
    changed = right;
    changed.mtp += 1;
    BOOST_CHECK(lotus::v2::HeaderInternalNode(chain_id, 0, left, &changed)->hash !=
                node->hash);

    // Padding: the parent keeps the left child's sum and time, and is not
    // the parent of the left child and a real node.
    const auto padded = lotus::v2::HeaderInternalNode(chain_id, 0, left, nullptr);
    BOOST_REQUIRE(padded);
    BOOST_CHECK(padded->w == left.w);
    BOOST_CHECK_EQUAL(padded->mtp, left.mtp);
    BOOST_CHECK(padded->hash != node->hash);
}

BOOST_AUTO_TEST_CASE(decreasing_times_make_the_append_invalid) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x36);
    for (const uint64_t at : {uint64_t{1}, uint64_t{2}, uint64_t{3}, uint64_t{4},
                              uint64_t{7}, uint64_t{8}, uint64_t{21}}) {
        HeaderHistoryFrontier frontier{};
        HeaderHistoryTree tree;
        for (uint64_t h = 0; h < at; ++h) {
            frontier = lotus::v2::AppendHeaderToFrontier(
                           chain_id, frontier, MakeDeterministicBlockHash(h),
                           Work(2), 1000)
                           .value();
            BOOST_REQUIRE(tree.Append(chain_id, MakeDeterministicBlockHash(h),
                                      Work(2), 1000));
        }
        // An equal time is in order; an earlier one is not, wherever the
        // new leaf lands in the tree.
        BOOST_CHECK(lotus::v2::AppendHeaderToFrontier(
            chain_id, frontier, MakeDeterministicBlockHash(at), Work(2), 1000));
        BOOST_CHECK(!lotus::v2::AppendHeaderToFrontier(
            chain_id, frontier, MakeDeterministicBlockHash(at), Work(2), 999));
        const HeaderHistoryFrontier before = tree.GetFrontier();
        BOOST_CHECK(!tree.Append(chain_id, MakeDeterministicBlockHash(at),
                                 Work(2), 999));
        BOOST_CHECK(tree.GetFrontier() == before);
        BOOST_CHECK_EQUAL(tree.Count(), at);
    }

    const HistoryNode later = lotus::v2::HeaderLeafNode(
        chain_id, 0, MakeDeterministicBlockHash(0), Work(2), 1000);
    const HistoryNode earlier = lotus::v2::HeaderLeafNode(
        chain_id, 1, MakeDeterministicBlockHash(1), Work(2), 999);
    BOOST_CHECK(!lotus::v2::HeaderInternalNode(chain_id, 0, later, &earlier));

    // A verifier rejects a proof whose sibling's time is out of order.
    HeaderHistoryTree tree;
    for (uint64_t h = 0; h < 8; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
    }
    HeaderInclusionProof proof;
    BOOST_REQUIRE(tree.BuildInclusionProof(chain_id, 5, proof));
    proof.siblings[2].mtp = proof.mtp + 100'000; // left sibling after the leaf
    BOOST_CHECK(!lotus::v2::VerifyHeaderInclusionProof(chain_id, proof,
                                                       tree.GetRoot(chain_id)));
}

BOOST_AUTO_TEST_CASE(work_reaching_two_to_the_256_is_invalid) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x37);
    HistoryWork half{};
    half[31] = 0x80; // 2^255
    HistoryWork below_half{};
    below_half.fill(0xff);
    below_half[31] = 0x7f; // 2^255 - 1

    HistoryWork sum;
    BOOST_CHECK(!lotus::v2::AddHistoryWork(half, half, sum));
    BOOST_REQUIRE(lotus::v2::AddHistoryWork(half, below_half, sum));
    HistoryWork max;
    max.fill(0xff);
    BOOST_CHECK(sum == max);
    BOOST_CHECK(!lotus::v2::AddHistoryWork(max, Work(1), sum));
    BOOST_CHECK(sum == max);

    // 2^255 + (2^255 - 1) is the largest sum; one more leaf of any work
    // overflows, at the merge or when the peaks are joined for the root.
    HeaderHistoryFrontier frontier{};
    frontier = lotus::v2::AppendHeaderToFrontier(
                   chain_id, frontier, MakeDeterministicBlockHash(0), half, 1)
                   .value();
    BOOST_CHECK(!lotus::v2::AppendHeaderToFrontier(
        chain_id, frontier, MakeDeterministicBlockHash(1), half, 1));
    frontier = lotus::v2::AppendHeaderToFrontier(
                   chain_id, frontier, MakeDeterministicBlockHash(1),
                   below_half, 1)
                   .value();
    BOOST_CHECK(lotus::v2::HeaderHistoryTop(chain_id, frontier)->w == max);
    // Leaf 2 starts a new peak: nothing merges, and the root still cannot
    // be formed.
    BOOST_CHECK(!lotus::v2::AppendHeaderToFrontier(
        chain_id, frontier, MakeDeterministicBlockHash(2), Work(1), 1));
    BOOST_CHECK(lotus::v2::AppendHeaderToFrontier(
        chain_id, frontier, MakeDeterministicBlockHash(2), Work(0), 1));

    // A frontier holding such peaks has no root, and a proof whose siblings
    // overflow does not verify.
    HeaderHistoryFrontier forged = frontier;
    forged.count = 3;
    forged.peaks[0] = lotus::v2::HeaderLeafNode(
        chain_id, 2, MakeDeterministicBlockHash(2), Work(1), 1);
    BOOST_CHECK(!lotus::v2::HeaderHistoryRoot(chain_id, forged));
    BOOST_CHECK(!lotus::v2::HeaderHistoryTop(chain_id, forged));
}

BOOST_AUTO_TEST_CASE(reorg_popback_restores_the_frontier_exactly) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x44);
    HeaderHistoryTree tree;
    std::vector<HeaderHistoryFrontier> frontiers{HeaderHistoryFrontier{}};
    for (uint64_t h = 0; h < 300; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
        frontiers.push_back(tree.GetFrontier());
    }
    // Disconnect across many heights, through every kind of boundary, then
    // connect another branch and come back.
    for (const uint64_t fork : {uint64_t{299}, uint64_t{256}, uint64_t{255},
                                uint64_t{129}, uint64_t{64}, uint64_t{1},
                                uint64_t{0}}) {
        while (tree.Count() > fork) {
            BOOST_REQUIRE(tree.PopBack());
            BOOST_CHECK(tree.GetFrontier() == frontiers[tree.Count()]);
        }
        for (uint64_t h = fork; h < 300; ++h) {
            BOOST_REQUIRE(AppendLeaf(chain_id, tree, h, 1));
        }
        BOOST_CHECK(tree.GetFrontier() != frontiers[300]);
        HeaderHistoryFrontier at_fork;
        BOOST_REQUIRE(tree.GetFrontierAt(fork, at_fork));
        BOOST_CHECK(at_fork == frontiers[fork]);
        while (tree.Count() > fork) {
            BOOST_REQUIRE(tree.PopBack());
        }
        BOOST_CHECK(tree.GetFrontier() == frontiers[fork]);
        for (uint64_t h = fork; h < 300; ++h) {
            BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
            BOOST_CHECK(tree.GetFrontier() == frontiers[h + 1]);
        }
        BOOST_CHECK(tree.GetRoot(chain_id) ==
                    lotus::v2::HeaderHistoryRoot(chain_id, frontiers[300]));
    }
    while (tree.Count() > 0) {
        BOOST_REQUIRE(tree.PopBack());
    }
    BOOST_CHECK(!tree.PopBack());
    BOOST_CHECK(tree.GetFrontier() == HeaderHistoryFrontier{});
}

// A node that starts from a frontier alone (a snapshot) computes the roots
// a node that built the whole tree computes.
BOOST_AUTO_TEST_CASE(a_frontier_alone_continues_the_chain) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x45);
    HeaderHistoryTree full;
    for (uint64_t h = 0; h < 137; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, full, h));
    }
    // What a snapshot carries: the encoded frontier.
    const std::vector<uint8_t> carried =
        lotus::v2::EncodeHeaderHistoryFrontier(full.GetFrontier());
    BOOST_CHECK_EQUAL(carried.size(), 8U + 3 * lotus::v2::HISTORY_NODE_BYTES);
    HeaderHistoryFrontier started;
    BOOST_REQUIRE(lotus::v2::DecodeHeaderHistoryFrontier(carried, started));
    BOOST_CHECK(started == full.GetFrontier());
    for (uint64_t h = 137; h < 400; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, full, h));
        started = lotus::v2::AppendHeaderToFrontier(
                      chain_id, started, MakeDeterministicBlockHash(h),
                      Work(LeafWork(h)), LeafMtp(h))
                      .value();
        BOOST_CHECK(lotus::v2::HeaderHistoryRoot(chain_id, started) ==
                    full.GetRoot(chain_id));
    }

    // A carried frontier with a changed sum or time has another root, so
    // the snapshot block's header does not match it.
    for (size_t offset : {size_t{8 + 32}, size_t{8 + 64}, size_t{8 + 72 + 40}}) {
        std::vector<uint8_t> changed = carried;
        changed[offset] ^= 1;
        HeaderHistoryFrontier other;
        BOOST_REQUIRE(lotus::v2::DecodeHeaderHistoryFrontier(changed, other));
        const auto root = lotus::v2::HeaderHistoryRoot(chain_id, other);
        BOOST_CHECK(!root || *root != full.GetRootAt(chain_id, 137));
    }
    std::vector<uint8_t> truncated = carried;
    truncated.pop_back();
    BOOST_CHECK(!lotus::v2::DecodeHeaderHistoryFrontier(truncated, started));
}

BOOST_AUTO_TEST_CASE(total_count_is_authenticated_by_the_root) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x77);
    HeaderHistoryTree tree;
    for (uint64_t h = 0; h < 48; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
    }
    // Leaf 0's path in the tree of 33 leaves crosses only complete
    // subtrees and padding; the count still cannot be restated.
    const lotus::v2::Hash256 root = tree.GetRootAt(chain_id, 33);
    HeaderInclusionProof proof{};
    BOOST_REQUIRE(tree.BuildInclusionProofAt(chain_id, 0, 33, proof));
    BOOST_REQUIRE(lotus::v2::VerifyHeaderInclusionProof(chain_id, proof, root));
    for (uint64_t forged = 34; forged <= 64; ++forged) {
        HeaderInclusionProof restated = proof;
        restated.total_count = forged;
        BOOST_CHECK(!lotus::v2::VerifyHeaderInclusionProof(chain_id, restated,
                                                           root));
    }
}

BOOST_AUTO_TEST_CASE(proof_wire_encoding_roundtrip_and_bounds) {
    const lotus::v2::ChainId chain_id = MakeTestChainId(0x66);
    HeaderHistoryTree tree;
    for (uint64_t h = 0; h < 21; ++h) {
        BOOST_REQUIRE(AppendLeaf(chain_id, tree, h));
    }
    HeaderInclusionProof proof{};
    BOOST_REQUIRE(tree.BuildInclusionProof(chain_id, 13, proof));
    const std::vector<uint8_t> encoded =
        lotus::v2::EncodeHeaderInclusionProof(proof);
    BOOST_CHECK_EQUAL(encoded.size(),
                      89U + proof.siblings.size() * lotus::v2::HISTORY_NODE_BYTES);
    HeaderInclusionProof decoded{};
    BOOST_REQUIRE(lotus::v2::DecodeHeaderInclusionProof(encoded, decoded));
    BOOST_CHECK(decoded == proof);

    std::vector<uint8_t> truncated(encoded.begin(), encoded.end() - 1);
    BOOST_CHECK(!lotus::v2::DecodeHeaderInclusionProof(truncated, decoded));
    std::vector<uint8_t> trailing = encoded;
    trailing.push_back(0x01);
    BOOST_CHECK(!lotus::v2::DecodeHeaderInclusionProof(trailing, decoded));
    std::vector<uint8_t> bad_count = encoded;
    bad_count[88] = 65;
    BOOST_CHECK(!lotus::v2::DecodeHeaderInclusionProof(bad_count, decoded));
}

BOOST_FIXTURE_TEST_SUITE(lotus_v2_header_history_chain_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(blocks_commit_root_of_all_ancestors_and_tree_rebuilds) {
    const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
    LOCK(::cs_main);
    Chainstate &cs = m_node.chainman->ActiveChainstate();
    BOOST_REQUIRE_EQUAL(cs.m_chain.Height(), 100);
    BOOST_REQUIRE_EQUAL(cs.m_header_history_tree.Count(), 101U);

    // Genesis commits the root of the empty tree, 32 zero bytes, and each
    // block H in 1..100 commits the root over blocks 0..H-1. The tree's sum
    // is the chain work block selection uses, and its time is the parent's
    // median-time-past.
    for (int h = 0; h <= 100; ++h) {
        CBlockIndex *pindex = cs.m_chain[h];
        BOOST_REQUIRE(pindex != nullptr);
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState mon{};
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
            pindex->GetBlockHash(), static_cast<uint64_t>(h), coins, mon));
        BOOST_CHECK(mon.history_root ==
                    cs.m_header_history_tree.GetRootAt(
                        chain_id, static_cast<uint64_t>(h)));
        BOOST_CHECK_EQUAL(mon.history_root == lotus::v2::Hash{}, h == 0);
        // The header's state root opens to that history root with the core.
        lotus::v2::UtxoSet utxo;
        for (const auto &coin : coins) {
            BOOST_REQUIRE(utxo.Insert(coin));
        }
        BOOST_CHECK(lotus::v2::VerifyHistoryOpening(
            chain_id, h, pindex->GetBlockHeader().ToV2Header().state_root,
            lotus::v2::StateCore(utxo.Root(), mon), mon.history_root));
        if (h == 0) {
            continue;
        }
        lotus::v2::HeaderHistoryFrontier frontier;
        BOOST_REQUIRE(cs.m_header_history_tree.GetFrontierAt(h, frontier));
        const auto top = lotus::v2::HeaderHistoryTop(chain_id, frontier);
        BOOST_REQUIRE(top);
        const uint256 before = ArithToUint256(pindex->pprev->nChainWork);
        BOOST_CHECK(std::equal(top->w.begin(), top->w.end(), before.begin()));
        const uint256 through = ArithToUint256(pindex->nChainWork);
        lotus::v2::HistoryWork sum;
        BOOST_REQUIRE(lotus::v2::AddHistoryWork(
            top->w, V2HistoryWorkOfBits(pindex->nBits), sum));
        BOOST_CHECK(std::equal(sum.begin(), sum.end(), through.begin()));
        BOOST_CHECK_EQUAL(top->mtp,
                          uint64_t(pindex->pprev->GetMedianTimePast()));
    }

    // Startup has nothing but m_chain to work from. Rebuilding from it, with no
    // block data involved, must reproduce the same tree, and nothing gets written.
    const lotus::v2::HeaderHistoryFrontier expected =
        cs.m_header_history_tree.GetFrontier();
    cs.m_header_history_tree.Clear();
    cs.SyncHeaderHistoryTreeToChain();
    BOOST_CHECK(cs.m_header_history_tree.GetFrontier() == expected);
    BlockValidationState state;
    BOOST_REQUIRE(cs.FlushStateToDisk(state, FlushStateMode::ALWAYS));

    // A stale tree left on another fork is corrected to the active chain.
    cs.m_header_history_tree.PopBack();
    cs.m_header_history_tree.PopBack();
    BOOST_REQUIRE(cs.m_header_history_tree.Append(
        chain_id, lotus::v2::Hash256{1}, Work(2), uint64_t{1} << 40));
    cs.SyncHeaderHistoryTreeToChain();
    BOOST_CHECK(cs.m_header_history_tree.GetFrontier() == expected);
}

// Disconnecting many blocks and connecting another branch leaves every
// block committing the tree of its own ancestors, and coming back restores
// the frontier exactly.
BOOST_AUTO_TEST_CASE(reorg_across_many_heights_restores_the_frontier) {
    const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
    Chainstate &cs = m_node.chainman->ActiveChainstate();
    const auto frontier_of_tip = [&] {
        LOCK(::cs_main);
        return cs.m_header_history_tree.GetFrontier();
    };
    const auto committed_root = [&](const CBlockIndex *pindex) {
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState mon{};
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(
            pindex->GetBlockHash(), pindex->nHeight, coins, mon));
        return mon.history_root;
    };
    const lotus::v2::HeaderHistoryFrontier original = frontier_of_tip();
    lotus::v2::HeaderHistoryFrontier at_fork;
    CBlockIndex *first_disconnected = nullptr;
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(cs.m_header_history_tree.GetFrontierAt(61, at_fork));
        first_disconnected = cs.m_chain[61];
    }
    BlockValidationState state;
    BOOST_REQUIRE(cs.InvalidateBlock(state, first_disconnected));
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return cs.m_chain.Height()), 60);
    BOOST_CHECK(frontier_of_tip() == at_fork);

    // Another branch, long enough to cross the 64-leaf boundary.
    for (int i = 0; i < 9; ++i) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE << OP_DROP << OP_TRUE);
    }
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(cs.m_chain.Height(), 69);
        BOOST_CHECK(cs.m_header_history_tree.GetFrontier() != original);
        for (int h = 55; h <= 69; ++h) {
            BOOST_CHECK(committed_root(cs.m_chain[h]) ==
                        cs.m_header_history_tree.GetRootAt(chain_id, h));
        }
        cs.ResetBlockFailureFlags(first_disconnected);
    }
    BOOST_REQUIRE(cs.ActivateBestChain(state));
    LOCK(::cs_main);
    BOOST_REQUIRE_EQUAL(cs.m_chain.Height(), 100);
    BOOST_CHECK(cs.m_header_history_tree.GetFrontier() == original);
    for (int h = 55; h <= 100; ++h) {
        BOOST_CHECK(committed_root(cs.m_chain[h]) ==
                    cs.m_header_history_tree.GetRootAt(chain_id, h));
    }
}

BOOST_AUTO_TEST_CASE(template_overlay_and_block_paths_agree_on_the_root) {
    Chainstate &cs = m_node.chainman->ActiveChainstate();
    CBlock block = CreateBlock({}, CScript() << OP_TRUE, cs);
    const uint256 declared = block.hashStateRoot;
    BOOST_REQUIRE(!declared.IsNull());
    const BlockHash parent = block.hashPrevBlock;
    const uint64_t height = block.nHeight;
    const uint64_t parent_mtp = WITH_LOCK(
        cs_main, return cs.m_chain.Tip()->GetMedianTimePast());

    BOOST_CHECK_EQUAL(ComputeV2BlockStateRoot(block, parent, height, parent_mtp,
                                              false),
                      declared);

    const V2TemplateBaseState base =
        BuildV2TemplateBaseState({}, parent, height, parent_mtp);
    BOOST_CHECK_EQUAL(ComputeV2StateRootFromTemplate(base, block.nBits),
                      declared);

    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2ChildBaseState(parent, root, monetary));
    // Each reader needs a hold independent of the cached child and of
    // other readers. Both still see the same immutable root.
    BOOST_REQUIRE(root);
    BOOST_REQUIRE(root.get() == base.utxo_root.get());
    BOOST_CHECK(root.owner_before(base.utxo_root) ||
                base.utxo_root.owner_before(root));
    std::shared_ptr<const lotus::v2::SmtNode> second;
    BOOST_REQUIRE(GetV2ChildBaseState(parent, second, monetary));
    BOOST_CHECK(root.owner_before(second) || second.owner_before(root));
    lotus::v2::Hash parent_id{};
    std::copy_n(parent.begin(), 32, parent_id.begin());
    lotus::v2::MempoolOverlayLayer overlay(parent_id, root, monetary, height,
                                           parent_mtp);
    BOOST_CHECK_EQUAL(ComputeV2StateRootFromOverlay(overlay, block.nBits),
                      declared);

    // A template whose frontier doesn't cover exactly its height's ancestors
    // refuses to produce a root.
    V2TemplateBaseState short_frontier = base;
    short_frontier.history_frontier.count -= 1;
    BOOST_CHECK(
        ComputeV2StateRootFromTemplate(short_frontier, block.nBits).IsNull());
}

BOOST_AUTO_TEST_CASE(stored_state_keeps_its_history_frontier) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-history-stored-" +
         std::to_string(std::chrono::steady_clock::now()
                            .time_since_epoch()
                            .count()));
    OpenBlockStateStore(dir.string());
    lotus::v2::HeaderHistoryFrontier frontier{};
    frontier = lotus::v2::AppendHeaderToFrontier(GetActiveV2ChainId(), frontier,
                                                 lotus::v2::Hash256{7}, Work(2),
                                                 5)
                   .value();
    lotus::v2::MonetaryState monetary{};
    monetary.prev_work = lotus::v2::Hash{2};
    // A monetary record with no reference work does not decode.
    monetary.ref_work_acc = lotus::v2::ReferenceWork{3};
    const BlockHash hash{uint256::ONE};
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(hash, {}, monetary, frontier,
                                                     {}, 0x207fffff));
    FlushBlockStates(dir.string(), hash, 1, 0);

    // What a restart finds: the stored state alone.
    CloseBlockStateStore(dir.string());
    ForgetBlockStatesForTest();
    OpenBlockStateStore(dir.string());
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState loaded{};
    BOOST_REQUIRE(GetV2BlockStateSnapshot(hash, root, loaded));
    BOOST_CHECK(loaded.history_root ==
                lotus::v2::HeaderHistoryRoot(GetActiveV2ChainId(), frontier));
    lotus::v2::HeaderHistoryFrontier loaded_frontier{};
    BOOST_REQUIRE(GetRecordedBlockState(hash, loaded, loaded_frontier));
    BOOST_CHECK(lotus::v2::EncodeHeaderHistoryFrontier(loaded_frontier) ==
                lotus::v2::EncodeHeaderHistoryFrontier(frontier));

    // A stored state that lost its frontier, or gained a byte, is damage:
    // reported as a storage failure, never read as "no state" or as a state
    // with an empty history.
    CloseBlockStateStore(dir.string());
    ForgetBlockStatesForTest();
    const size_t frontier_size =
        4 + lotus::v2::EncodeHeaderHistoryFrontier(frontier).size();
    uint256 two, three;
    two.begin()[0] = 2;
    three.begin()[0] = 3;
    const BlockHash truncated{two};
    const BlockHash extended{three};
    lotus::v2::Hash key{};
    std::copy(hash.begin(), hash.end(), key.begin());
    {
        lotus::v2::UtxoTreeStore store(dir, GetActiveV2ChainId());
        const auto good = store.ReadBlockState(key);
        BOOST_REQUIRE(good);
        lotus::v2::UtxoTreeStore::Flush flush(store);
        lotus::v2::Hash other{};
        std::vector<uint8_t> shorter(good->state.begin(),
                                     good->state.end() - frontier_size);
        std::copy(truncated.begin(), truncated.end(), other.begin());
        flush.PutBlockState(other, 1, shorter);
        std::vector<uint8_t> longer = good->state;
        longer.push_back(0);
        std::copy(extended.begin(), extended.end(), other.begin());
        flush.PutBlockState(other, 1, longer);
        flush.Commit(key);
    }
    OpenBlockStateStore(dir.string());
    BOOST_CHECK_THROW(GetRecordedBlockState(truncated, loaded, loaded_frontier),
                      V2StateCacheError);
    BOOST_CHECK_THROW(GetRecordedBlockState(extended, loaded, loaded_frontier),
                      V2StateCacheError);
    BOOST_CHECK(GetV2BlockStateSnapshot(hash, root, loaded));
    CloseBlockStateStore(dir.string());
    // A store whose own block has a damaged state does not open.
    {
        lotus::v2::UtxoTreeStore store(dir, GetActiveV2ChainId());
        lotus::v2::UtxoTreeStore::Flush flush(store);
        lotus::v2::Hash other{};
        std::copy(truncated.begin(), truncated.end(), other.begin());
        flush.Commit(other);
    }
    BOOST_CHECK_THROW(OpenBlockStateStore(dir.string()), V2StateCacheError);
    BOOST_CHECK(!GetBlockStateStoreInfo(dir.string()).open);
    ForgetBlockStatesForTest();
    std::filesystem::remove_all(dir);
}

// The store's reader refuses a monetary record with no previous work or no
// reference work. The importer and the store's writer refuse the same
// states, so no record is stored that cannot be read back.
BOOST_AUTO_TEST_CASE(state_that_does_not_decode_is_not_imported_or_written) {
    const auto dir = std::filesystem::temp_directory_path() /
        ("lotus-undecodable-state-" +
         std::to_string(std::chrono::steady_clock::now()
                            .time_since_epoch()
                            .count()));
    lotus::v2::HeaderHistoryFrontier frontier{};
    frontier = lotus::v2::AppendHeaderToFrontier(GetActiveV2ChainId(), frontier,
                                                 lotus::v2::Hash256{7}, Work(2),
                                                 5)
                   .value();
    lotus::v2::MonetaryState good{};
    good.prev_work = lotus::v2::Hash{2};
    good.ref_work_acc = lotus::v2::ReferenceWork{3};
    BOOST_CHECK(lotus::v2::MonetaryStateDecodes(good));

    lotus::v2::MonetaryState no_reference_work = good;
    no_reference_work.ref_work_acc = lotus::v2::ReferenceWork{};
    lotus::v2::MonetaryState no_previous_work = good;
    no_previous_work.prev_work = lotus::v2::Hash{};

    const auto stored = [&](const lotus::v2::MonetaryState &monetary) {
        return StoredBlockState{nullptr, monetary, frontier, BlockHash{}, 5,
                                0x207fffff};
    };
    const BlockHash good_hash{uint256{0x20}};
    {
        BlockStateStore store(dir.string(), GetActiveV2ChainId());
        uint8_t n = 0x21;
        for (const auto &bad : {no_reference_work, no_previous_work}) {
            // The reader's rule and the writer's are one function.
            BOOST_CHECK(!lotus::v2::MonetaryStateDecodes(bad));
            const auto record = lotus::v2::EncodeMonetaryState(bad);
            BOOST_CHECK_THROW(
                lotus::v2::DecodeMonetaryState(
                    std::vector<uint8_t>(record.begin(), record.end())),
                std::invalid_argument);

            const BlockHash hash{uint256{n++}};
            // The importer refuses it, and holds nothing for the block.
            BOOST_CHECK(!ImportV2BlockStateCoinsAndMonetary(
                hash, {}, bad, frontier, {}, 0x207fffff));
            std::shared_ptr<const lotus::v2::SmtNode> root;
            lotus::v2::MonetaryState held{};
            BOOST_CHECK(!GetV2BlockStateSnapshot(hash, root, held));

            // The store refuses it as the flushed block's state, and as a
            // record written beside another block's, and writes nothing.
            BOOST_CHECK_THROW(store.Flush(hash, stored(bad), {}, 0),
                              lotus::v2::UtxoTreeStoreError);
            const std::vector<std::pair<BlockHash, StoredBlockState>> beside{
                {hash, stored(bad)}};
            BOOST_CHECK_THROW(
                store.Flush(good_hash, stored(good), beside, 0),
                lotus::v2::UtxoTreeStoreError);
            BOOST_CHECK(!store.Flushed());
            BOOST_CHECK(!store.ReadState(hash));
            BOOST_CHECK(!store.ReadState(good_hash));
            BOOST_CHECK_EQUAL(store.StateCount(), 0U);
        }
        // The same call with a state that decodes is stored.
        store.Flush(good_hash, stored(good), {}, 0);
        BOOST_CHECK_EQUAL(store.StateCount(), 1U);
    }
    {
        // And it is read back by a store opened anew.
        BlockStateStore store(dir.string(), GetActiveV2ChainId());
        BOOST_REQUIRE(store.Flushed());
        BOOST_CHECK(store.Flushed()->first == good_hash);
        const auto read = store.ReadState(good_hash);
        BOOST_REQUIRE(read);
        BOOST_CHECK(read->mon_state.ref_work_acc == good.ref_work_acc);
        BOOST_CHECK(read->mon_state.prev_work == good.prev_work);
    }
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(pivot_must_commit_the_locally_derived_history_root) {
    LOCK(cs_main);
    Chainstate &cs = m_node.chainman->ActiveChainstate();
    CBlockIndex *tip = cs.m_chain.Tip();
    const BlockHash best = cs.CoinsTip().GetBestBlock();

    // A header can have proof of work and still commit a history root that
    // full validation would reject. Fast-sync has to reject both forms.
    std::vector<lotus::v2::Coin> coins;
    lotus::v2::MonetaryState honest{};
    BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(),
                                                  tip->nHeight, coins, honest));
    lotus::v2::UtxoSet utxo;
    for (const auto &coin : coins) {
        BOOST_REQUIRE(utxo.Insert(coin));
    }

    lotus::v2::Hash256 wrong_root = honest.history_root;
    wrong_root[0] ^= 1;
    uint32_t nonce = 0x4d00;
    for (const lotus::v2::Hash256 &committed :
         {lotus::v2::Hash256{}, wrong_root}) {
        lotus::v2::MonetaryState forged = honest;
        forged.history_root = committed;
        CBlockHeader header = tip->GetBlockHeader();
        const lotus::v2::Hash forged_root = lotus::v2::StateRoot(
            GetActiveV2ChainId(), tip->nHeight, utxo.Root(), forged);
        std::memcpy(header.hashStateRoot.begin(), forged_root.data(), 32);
        header.nNonce = ++nonce;
        CBlockIndex *best_header = tip;
        CBlockIndex *forged_index =
            m_node.chainman->m_blockman.AddToBlockIndex(header, best_header);
        BOOST_REQUIRE(forged_index != nullptr);

        std::string error;
        BOOST_CHECK(!cs.ActivateVerifiedFastSyncPivot(forged_index, coins,
                                                      forged, error));
        BOOST_CHECK(cs.CoinsTip().GetBestBlock() == best);
        BOOST_CHECK(cs.m_chain.Tip() == tip);
        BOOST_CHECK(!cs.CoinsDB().GetFastSyncSnapshot());
    }
}

BOOST_AUTO_TEST_CASE(missing_parent_frontier_fails_instead_of_a_wrong_root) {
    Chainstate &cs = m_node.chainman->ActiveChainstate();
    CBlock block = CreateBlock({}, CScript() << OP_TRUE, cs);
    uint256 unknown_parent;
    unknown_parent.begin()[0] = 0x4d;
    BOOST_CHECK(ComputeV2BlockStateRoot(block, BlockHash{unknown_parent},
                                        block.nHeight, 0, false)
                    .IsNull());

    // A parent's state that is no longer in memory is derived again from
    // the blocks: a block that may be perfectly valid is not refused for it.
    ForgetBlockStatesForTest();
    LOCK(cs_main);
    CBlockIndex *tip = cs.m_chain.Tip();
    BlockValidationState state;
    BOOST_CHECK_MESSAGE(
        TestBlockValidity(state, m_node.chainman->GetParams(), cs, block, tip,
                          GetAdjustedTime,
                          BlockValidationOptions(m_node.chainman->GetConfig())
                              .withCheckPoW(false)
                              .withCheckMerkleRoot(false)),
        state.ToString());
    BOOST_CHECK(cs.NativeBlockStateMatchesHeader(tip));
}

BOOST_AUTO_TEST_SUITE_END()
BOOST_AUTO_TEST_SUITE_END()
