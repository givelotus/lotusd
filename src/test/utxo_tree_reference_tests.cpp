// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The UTXO commitment tree against vectors computed by the Python reference
// implementation. test/data/utxo_tree_reference.json is written by
// src/lotus_v2/generate_utxo_tree_reference_vectors.py; every tree
// implementation in the node must reproduce it.

#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/sparse_state.h>

#include <test/data/utxo_tree_reference.json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

using lotus::v2::CoinProof;
using lotus::v2::DecodeCoinBytes;
using lotus::v2::EmptyUtxoRoot;
using lotus::v2::EncodeCoin;
using lotus::v2::Outpoint;
using lotus::v2::ProofPresence;
using lotus::v2::SmtBatchUpdateParallel;
using lotus::v2::SmtErase;
using lotus::v2::SmtInsert;
using lotus::v2::SmtNode;
using lotus::v2::SmtRoot;
using lotus::v2::UtxoLeaf;
using lotus::v2::UtxoOverlayArena;
using lotus::v2::UtxoProofNode;
using lotus::v2::UtxoSet;
using lotus::v2::VerifyCoinProof;
using TreeCoin = lotus::v2::Coin;
using TreeHash = lotus::v2::Hash;

namespace {

UniValue ReferenceVectors() {
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::utxo_tree_reference) &&
                  vectors.isObject());
    return vectors;
}

TreeHash HashOf(const UniValue &hex) {
    const std::vector<uint8_t> bytes = ParseHex(hex.get_str());
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    TreeHash out;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

// A coin record of the reference; the node must give back the same bytes.
TreeCoin CoinOf(const UniValue &hex) {
    const std::vector<uint8_t> bytes = ParseHex(hex.get_str());
    TreeCoin coin;
    BOOST_REQUIRE(DecodeCoinBytes(bytes, coin));
    std::vector<uint8_t> encoded;
    BOOST_REQUIRE(EncodeCoin(coin, encoded));
    BOOST_REQUIRE(encoded == bytes);
    return coin;
}

std::vector<TreeCoin> CoinsOf(const UniValue &list) {
    std::vector<TreeCoin> coins;
    for (size_t i = 0; i < list.size(); ++i) {
        coins.push_back(CoinOf(list[i]));
    }
    return coins;
}

Outpoint OutpointOf(const UniValue &hex) {
    const std::vector<uint8_t> bytes = ParseHex(hex.get_str());
    BOOST_REQUIRE_EQUAL(bytes.size(), 36U);
    Outpoint out;
    std::copy(bytes.begin(), bytes.begin() + 32, out.tx_id.begin());
    out.index = uint32_t{bytes[32]} | uint32_t{bytes[33]} << 8 |
                uint32_t{bytes[34]} << 16 | uint32_t{bytes[35]} << 24;
    return out;
}

CoinProof ProofOf(const UniValue &v) {
    CoinProof proof;
    proof.presence = static_cast<ProofPresence>(v["presence"].getInt<int>());
    if (!v["coin"].isNull()) {
        proof.coin = CoinOf(v["coin"]);
    }
    if (!v["node"].isNull()) {
        const UniValue &node = v["node"];
        proof.node = UtxoProofNode{
            static_cast<uint16_t>(node["depth"].getInt<int>()),
            HashOf(node["prefix"]), HashOf(node["left"]),
            HashOf(node["right"])};
    }
    proof.bitmap = HashOf(v["bitmap"]);
    for (size_t i = 0; i < v["siblings"].size(); ++i) {
        proof.siblings.push_back(HashOf(v["siblings"][i]));
    }
    return proof;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(utxo_tree_reference_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(leaves_match_the_reference) {
    const UniValue vectors = ReferenceVectors();
    BOOST_CHECK(EmptyUtxoRoot() == HashOf(vectors["empty_root"]));
    const UniValue &leaves = vectors["leaves"];
    BOOST_REQUIRE_EQUAL(leaves.size(), 2U);
    for (size_t i = 0; i < leaves.size(); ++i) {
        TreeHash leaf;
        BOOST_REQUIRE(UtxoLeaf(CoinOf(leaves[i]["coin"]), leaf));
        BOOST_CHECK_MESSAGE(leaf == HashOf(leaves[i]["leaf"]),
                            leaves[i]["name"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(every_tree_implementation_matches_the_reference) {
    const UniValue vectors = ReferenceVectors();
    const UniValue &trees = vectors["trees"];
    BOOST_REQUIRE_EQUAL(trees.size(), 5U);
    for (size_t i = 0; i < trees.size(); ++i) {
        const std::string name = trees[i]["name"].get_str();
        const std::vector<TreeCoin> coins = CoinsOf(trees[i]["coins"]);
        const TreeHash root = HashOf(trees[i]["root"]);

        // The scalar model, built from the definition.
        UtxoSet set;
        for (const TreeCoin &coin : coins) {
            BOOST_REQUIRE(set.Insert(coin));
        }
        BOOST_CHECK_MESSAGE(set.Root() == root, name);

        // The persistent tree, one coin at a time, in both orders.
        std::shared_ptr<const SmtNode> forward, backward;
        for (const TreeCoin &coin : coins) {
            BOOST_REQUIRE(SmtInsert(forward, coin));
        }
        for (auto it = coins.rbegin(); it != coins.rend(); ++it) {
            BOOST_REQUIRE(SmtInsert(backward, *it));
        }
        BOOST_CHECK_MESSAGE(SmtRoot(forward) == root, name);
        BOOST_CHECK_MESSAGE(SmtRoot(backward) == root, name);

        // The persistent tree, as one parallel batch.
        std::shared_ptr<const SmtNode> batched;
        BOOST_CHECK_EQUAL(SmtBatchUpdateParallel(batched, {}, coins), 0U);
        BOOST_CHECK_MESSAGE(SmtRoot(batched) == root, name);

        // The overlay arena, serially and as one batch.
        UtxoOverlayArena serial_arena, batch_arena;
        for (const TreeCoin &coin : coins) {
            BOOST_REQUIRE(serial_arena.InsertCoin(coin));
        }
        BOOST_CHECK_EQUAL(batch_arena.BatchUpdateParallel({}, coins), 0U);
        BOOST_CHECK_MESSAGE(serial_arena.RootDigest() == root, name);
        BOOST_CHECK_MESSAGE(batch_arena.RootDigest() == root, name);
        BOOST_CHECK_MESSAGE(SmtRoot(serial_arena.GetSmtRoot()) == root, name);

        // Erasing down to the first coin lifts the survivors unchanged.
        if (coins.size() > 1) {
            TreeHash first_leaf;
            BOOST_REQUIRE(UtxoLeaf(coins[0], first_leaf));
            for (size_t c = 1; c < coins.size(); ++c) {
                SmtErase(forward, coins[c].outpoint);
                serial_arena.EraseOutpoint(coins[c].outpoint);
                BOOST_REQUIRE(set.Erase(coins[c].outpoint));
                BOOST_REQUIRE(SmtRoot(forward) == set.Root());
                BOOST_REQUIRE(serial_arena.RootDigest() == set.Root());
            }
            BOOST_CHECK_MESSAGE(SmtRoot(forward) == first_leaf, name);
        }
    }
}

BOOST_AUTO_TEST_CASE(proofs_match_the_reference) {
    const UniValue vectors = ReferenceVectors();
    const UniValue &proofs = vectors["proofs"];
    BOOST_REQUIRE_EQUAL(proofs.size(), 6U);
    bool saw_rejected = false;
    for (size_t i = 0; i < proofs.size(); ++i) {
        const UniValue &v = proofs[i];
        const std::string name = v["name"].get_str();
        UtxoSet set;
        for (const TreeCoin &coin : CoinsOf(v["coins"])) {
            BOOST_REQUIRE(set.Insert(coin));
        }
        const Outpoint query = OutpointOf(v["query"]);
        const CoinProof proof = ProofOf(v);
        const bool valid = v["valid"].get_bool();
        BOOST_CHECK_MESSAGE(VerifyCoinProof(query, proof, set.Root()) == valid,
                            name);
        if (!valid) {
            saw_rejected = true;
            continue;
        }
        // The node proves the same query with the same proof.
        const CoinProof own = set.Prove(query);
        BOOST_CHECK_MESSAGE(own.presence == proof.presence, name);
        BOOST_CHECK_MESSAGE(own.coin.has_value() == proof.coin.has_value() &&
                                (!own.coin || own.coin->outpoint ==
                                                  proof.coin->outpoint),
                            name);
        BOOST_CHECK_MESSAGE(own.node == proof.node, name);
        BOOST_CHECK_MESSAGE(own.bitmap == proof.bitmap, name);
        BOOST_CHECK_MESSAGE(own.siblings == proof.siblings, name);
    }
    BOOST_CHECK(saw_rejected);
}

BOOST_AUTO_TEST_SUITE_END()
