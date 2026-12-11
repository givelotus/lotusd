// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Each block's state root commits the cumulative work of the chain through
// that block. These tests check that the committed number is the one chain
// selection uses, across a change of difficulty and across a reorganisation,
// and that it can be proved from a later header with a fixed-size opening.

#include <arith_uint256.h>
#include <chain.h>
#include <lotus_v2/header_history.h>
#include <lotus_v2/mempool_overlay.h>
#include <lotus_v2/monetary.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

namespace {
uint256 WorkOf(const lotus::v2::MonetaryState &state) {
    uint256 work;
    std::memcpy(work.begin(), state.chain_work.data(), 32);
    return work;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_chain_work_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(chain_work_adds_each_blocks_work_across_a_retarget) {
    // Three blocks at three targets. Each adds floor(2^256 / (target + 1)),
    // the work GetBlockProof gives a block index with those bits.
    lotus::v2::MonetaryState state = lotus::v2::GetInitialV2MonetaryState();
    arith_uint256 expected = UintToArith256(WorkOf(state));
    BOOST_CHECK(expected != 0);
    for (const uint32_t bits : {0x207fffffU, 0x1d00ffffU, 0x1a280830U}) {
        CBlock block;
        block.nBits = bits;
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        arith_uint256 target;
        target.SetCompact(bits);
        const arith_uint256 work = (~target / (target + 1)) + 1;
        BOOST_CHECK(work == GetBlockProof(bits));
        CBlockIndex index;
        index.nBits = bits;
        BOOST_CHECK(work == GetBlockProof(index));
        state = AdvanceV2BlockMonetaryState(block, state, {1});
        expected += work;
        BOOST_CHECK(UintToArith256(WorkOf(state)) == expected);
        // The record carries it as its last 32 bytes, little-endian.
        const lotus::v2::MonetaryBytes record =
            lotus::v2::EncodeMonetaryState(state);
        BOOST_CHECK(std::equal(record.end() - 32, record.end(),
                               ArithToUint256(expected).begin()));
    }
}

BOOST_AUTO_TEST_CASE(committed_chain_work_is_the_block_index_chain_work) {
    ChainstateManager &chainman = *m_node.chainman;
    const auto check_chain = [&] {
        LOCK(cs_main);
        for (const CBlockIndex *index = chainman.ActiveTip();
             index != nullptr && index->nHeight > 0; index = index->pprev) {
            lotus::v2::MonetaryState state;
            if (!GetV2CommittedMonetaryState(index->GetBlockHash(),
                                             uint64_t(index->nHeight),
                                             state)) {
                break; // Older states are not held in memory.
            }
            BOOST_CHECK_MESSAGE(WorkOf(state) ==
                                    ArithToUint256(index->nChainWork),
                                "height " << index->nHeight);
        }
    };
    check_chain();

    // Reorganise: drop the last two blocks and build three others.
    const CScript script = CScript() << OP_TRUE;
    CBlockIndex *old_tip =
        WITH_LOCK(cs_main, return chainman.ActiveTip());
    const uint256 old_work = ArithToUint256(old_tip->nChainWork);
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        state, old_tip->pprev));
    for (int i = 0; i < 3; ++i) {
        CreateAndProcessBlock({}, script);
    }
    const CBlockIndex *new_tip =
        WITH_LOCK(cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE(new_tip != old_tip);
    BOOST_REQUIRE_EQUAL(new_tip->nHeight, old_tip->nHeight + 1);
    BOOST_CHECK(ArithToUint256(new_tip->nChainWork) != old_work);
    check_chain();
}

BOOST_AUTO_TEST_CASE(chain_work_of_an_ancestor_is_provable_from_the_tip) {
    ChainstateManager &chainman = *m_node.chainman;
    const lotus::v2::ChainId chain_id = GetActiveV2ChainId();
    LOCK(cs_main);
    const CBlockIndex *tip = chainman.ActiveTip();
    const CBlockIndex *block = tip->GetAncestor(tip->nHeight - 3);

    // The prover: a node holding the chain.
    lotus::v2::HeaderHistoryTree tree;
    for (int h = 0; h < tip->nHeight; ++h) {
        lotus::v2::Hash hash{};
        std::memcpy(hash.data(), tip->GetAncestor(h)->GetBlockHash().begin(),
                    32);
        tree.Append(chain_id, hash);
    }
    const auto open = [&](const CBlockIndex *index,
                          lotus::v2::StateOpening &opening,
                          lotus::v2::Hash &history_root) {
        std::shared_ptr<const lotus::v2::SmtNode> utxo_root;
        lotus::v2::MonetaryState state;
        BOOST_REQUIRE(GetV2BlockStateSnapshot(index->GetBlockHash(),
                                              utxo_root, state));
        opening =
            lotus::v2::MakeStateOpening(lotus::v2::SmtRoot(utxo_root), state);
        history_root = state.history_root;
    };
    V2ChainWorkProof proof;
    open(tip, proof.tip_opening, proof.tip_history_root);
    BOOST_CHECK(proof.tip_history_root == tree.GetRoot(chain_id));
    BOOST_REQUIRE(tree.BuildInclusionProof(chain_id, uint64_t(block->nHeight),
                                           proof.inclusion));
    proof.header = block->GetBlockHeader();
    open(block, proof.opening, proof.history_root);

    // The opening is the coin tree's root and the record: one fixed size.
    BOOST_CHECK_EQUAL(32 + proof.opening.record.size(),
                      32 + lotus::v2::MonetaryRecordBytes(
                               lotus::v2::GetDefaultV2MonetaryProfile()));

    // The verifier: the tip's header and the proof, nothing else.
    const CBlockHeader tip_header = tip->GetBlockHeader();
    BlockHash hash;
    uint64_t height = 0;
    uint256 work;
    BOOST_REQUIRE(VerifyV2ChainWorkProof(chain_id, tip_header, proof, hash,
                                         height, work));
    BOOST_CHECK(hash == block->GetBlockHash());
    BOOST_CHECK_EQUAL(height, uint64_t(block->nHeight));
    BOOST_CHECK(work == ArithToUint256(block->nChainWork));

    // Any other claim fails.
    const auto fails = [&](const V2ChainWorkProof &bad) {
        return !VerifyV2ChainWorkProof(chain_id, tip_header, bad, hash,
                                       height, work);
    };
    {
        V2ChainWorkProof bad = proof; // more work than the block has
        bad.opening.record[bad.opening.record.size() - 1] ^= 1;
        BOOST_CHECK(fails(bad));
    }
    {
        V2ChainWorkProof bad = proof; // another height
        bad.header.nHeight += 1;
        BOOST_CHECK(fails(bad));
    }
    {
        V2ChainWorkProof bad = proof; // a block that is not an ancestor
        bad.header.nNonce += 1;
        BOOST_CHECK(fails(bad));
    }
    {
        V2ChainWorkProof bad = proof; // another history
        bad.tip_history_root[0] ^= 1;
        BOOST_CHECK(fails(bad));
    }
    {
        V2ChainWorkProof bad = proof;
        bad.opening.utxo_root[0] ^= 1;
        BOOST_CHECK(fails(bad));
    }
    {
        V2ChainWorkProof bad = proof; // the tip is not its own ancestor
        bad.header = tip_header;
        bad.opening = proof.tip_opening;
        bad.history_root = proof.tip_history_root;
        BOOST_CHECK(fails(bad));
    }
    CBlockHeader other_tip = tip_header;
    other_tip.hashStateRoot = uint256::ONE;
    BOOST_CHECK(!VerifyV2ChainWorkProof(chain_id, other_tip, proof, hash,
                                        height, work));
}

BOOST_AUTO_TEST_CASE(the_genesis_state_root_is_unchanged) {
    // Its preimage leaves chain_work out, so the root is what it was before
    // the field existed and no network's genesis block changes.
    lotus::v2::MonetaryState state = lotus::v2::GetInitialV2MonetaryState();
    const lotus::v2::Hash utxo_root{};
    const lotus::v2::Hash at_genesis =
        lotus::v2::StateRoot(GetActiveV2ChainId(), 0, utxo_root, state);
    state.chain_work[5] ^= 0x40;
    BOOST_CHECK(lotus::v2::StateRoot(GetActiveV2ChainId(), 0, utxo_root,
                                     state) == at_genesis);
    BOOST_CHECK(lotus::v2::StateRoot(GetActiveV2ChainId(), 1, utxo_root,
                                     state) !=
                lotus::v2::StateRoot(GetActiveV2ChainId(), 1, utxo_root,
                                     lotus::v2::GetInitialV2MonetaryState()));
    lotus::v2::Hash work{};
    BOOST_CHECK(!lotus::v2::VerifyStateOpening(
        GetActiveV2ChainId(), 0, at_genesis,
        lotus::v2::MakeStateOpening(utxo_root, state), state.history_root,
        work));
}

BOOST_AUTO_TEST_SUITE_END()
