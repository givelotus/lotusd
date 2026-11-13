// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Durability of the node's per-block V2 state files: a state is either
// reconstructed exactly from its files, or not at all.

#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/commitment.h>
#include <primitives/block.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <string>
#include <vector>

namespace {

// Records a block at `height` on `parent` and returns its hash.
BlockHash RecordChild(const BlockHash &parent, uint64_t height, uint32_t nonce) {
    CBlock block;
    block.nBits = 0x207fffff;
    block.nHeight = height;
    block.nNonce = nonce;
    block.hashPrevBlock = parent;
    block.hashStateRoot = ComputeV2BlockStateRoot(block, parent, height, 0, false);
    const auto hash = block.GetHash();
    RecordV2BlockState(block, hash, parent, height, 0);
    return hash;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_state_checkpoint_tests, BasicTestingSetup)

// A state whose ancestor file is gone cannot be rebuilt. Loading it must fail
// rather than replay the remaining deltas over an empty tree, which would
// publish a state that matches no block.
BOOST_AUTO_TEST_CASE(missing_ancestor_file_fails_the_load) {
    const auto dir = m_path_root / "missing-ancestor";
    SetV2StatePersistDir(fs::PathToString(dir));
    // Height 1 sits on a genesis that has no state of its own.
    const BlockHash genesis{uint256::ONE};
    const auto one = RecordChild(genesis, 1, 0x7101);
    const auto two = RecordChild(one, 2, 0x7102);
    const auto three = RecordChild(two, 3, 0x7103);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());

    // Every file present: the chain down to height 1 loads.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_CHECK(GetV2BlockStateSnapshot(three, root, monetary));

    // Height 2's file removed: height 3 has no way back to a known state.
    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(fs::remove(dir / fs::u8path(two.GetHex() + ".bin")));
    BOOST_CHECK(!GetV2BlockStateSnapshot(three, root, monetary));
    // Height 1's own parent is genesis, which may legitimately have no file.
    BOOST_CHECK(GetV2BlockStateSnapshot(one, root, monetary));

    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

// A fast-sync pivot holds the whole coin set, which passes a million coins
// long before the chain is old. Its state file must load again after a
// restart; the reader may only refuse counts the file is too short to hold.
BOOST_AUTO_TEST_CASE(state_above_a_million_coins_reloads) {
    const auto dir = m_path_root / "large-state";
    SetV2StatePersistDir(fs::PathToString(dir));
    const BlockHash genesis{uint256::ONE};
    const auto one = RecordChild(genesis, 1, 0x7201);
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    BOOST_REQUIRE(GetV2BlockStateSnapshot(one, root, monetary));
    const auto frontier = GetV2NextBlockHistoryFrontier(one, 2);
    BOOST_REQUIRE(frontier);
    std::vector<lotus::v2::Coin> coins(1'000'500);
    for (uint32_t i = 0; i < coins.size(); ++i) {
        auto &coin = coins[i];
        coin.outpoint.tx_id[0] = 0xcc;
        std::memcpy(coin.outpoint.tx_id.data() + 1, &i, sizeof(i));
        coin.output.value = 1000;
        coin.output.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e})};
        coin.output.paths = {{0}};
        coin.creation_height = 1;
    }
    const BlockHash pivot{uint256S("aa00000000000000000000000000000000000000000000000000000000000002")};
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(pivot, coins, monetary, *frontier, {}));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot, root, monetary));
    const auto expected = lotus::v2::SmtRoot(root);
    BOOST_REQUIRE(FlushV2BlockStatesToDisk());

    SetV2StatePersistDir("");
    SetV2StatePersistDir(fs::PathToString(dir));
    BOOST_REQUIRE(GetV2BlockStateSnapshot(pivot, root, monetary));
    BOOST_CHECK_EQUAL(root->count, coins.size());
    BOOST_CHECK(lotus::v2::SmtRoot(root) == expected);

    SetV2StatePersistDir("");
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()
