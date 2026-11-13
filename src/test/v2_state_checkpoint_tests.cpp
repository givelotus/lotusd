// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Durability of the node's per-block V2 state files: a state is either
// reconstructed exactly from its files, or not at all.

#include <primitives/block.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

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

BOOST_AUTO_TEST_SUITE_END()
