// Copyright (c) 2011-2015 The Bitcoin Core developers
// Copyright (c) 2018-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//
// Unit tests for block-chain checkpoints
//

#include <checkpoints.h>

#include <chain.h>
#include <chainparams.h>
#include <config.h>
#include <consensus/validation.h>
#include <streams.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <memory>

BOOST_FIXTURE_TEST_SUITE(checkpoints_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(sanity) {
    const auto params = CreateChainParams(*m_node.args, ChainType::MAIN);
    const CCheckpointData &checkpoints = params->Checkpoints();
    BlockHash p11111 = *BlockHash::FromHex(
        "0000000069e244f73d78e8fd29ba2fd2ed618bd6fa2ee92559f542fdb26e7c1d");
    BlockHash p134444 = *BlockHash::FromHex(
        "00000000000005b12ffd4cd315cd34ffd4a594f430ac814c91184a0d42d2b0fe");
    BOOST_CHECK(Checkpoints::CheckBlock(checkpoints, 11111, p11111));
    BOOST_CHECK(Checkpoints::CheckBlock(checkpoints, 134444, p134444));

    // Wrong hashes at checkpoints should fail:
    BOOST_CHECK(!Checkpoints::CheckBlock(checkpoints, 11111, p134444));
    BOOST_CHECK(!Checkpoints::CheckBlock(checkpoints, 134444, p11111));

    // ... but any hash not at a checkpoint should succeed:
    BOOST_CHECK(Checkpoints::CheckBlock(checkpoints, 11111 + 1, p134444));
    BOOST_CHECK(Checkpoints::CheckBlock(checkpoints, 134444 + 1, p11111));
}

/**
 * This test has 4 precomputed blocks mined ontop of the genesis block:
 *  G ---> A ---> AA (checkpointed)
 *   \       \
 *    \--> B  \-> AB
 * After the node has accepted only A and AA, these rejects should occur:
 *  * B should be rejected for forking prior to an accepted checkpoint
 *  * AB should be rejected for forking at an accepted checkpoint
 */
BOOST_FIXTURE_TEST_CASE(ban_fork_prior_to_and_at_checkpoints, RegTestingSetup) {
    const CCheckpointData test_checkpoints = {
        .mapCheckpoints = {{2, *BlockHash::FromHex(
                                   "1c4e166290b2d71ad14840c293c1bfe4b216cfe"
                                   "a5efa7e7d952ae7481e2569c8")}},
    };
    const CBlockIndex *pindex = nullptr;

    CBlockHeader headerG = Assert(m_node.chainman)->GetParams().GenesisBlock();
    BOOST_CHECK(headerG.GetHash() ==
                uint256S("3a29b73ef594a8b18358a1e099795aed2df4e9617d5477fe2c6e9ba076964179"));

    {
        BlockValidationState state;
        BOOST_CHECK(m_node.chainman->ProcessNewBlockHeaders(
            {headerG}, true, state, &pindex, test_checkpoints));
        pindex = nullptr;
    }

    CBlockHeader headerA, headerB, headerAA, headerAB;
    headerA.nHeaderVersion = 2;
    headerA.hashPrevBlock = headerG.GetHash();
    headerA.nBits = headerG.nBits;
    headerA.SetBlockTime(headerG.GetBlockTime() + 120);
    headerA.nHeight = 1;
    headerA.nNonce = 10000;
    BOOST_CHECK(headerA.GetHash() ==
                uint256S("4518cc8783baba3ec5394a1e4384d1fc47ba39b05bed5eca8b44ceb52b1fa77d"));

    headerAA.nHeaderVersion = 2;
    headerAA.hashPrevBlock = headerA.GetHash();
    headerAA.nBits = headerA.nBits;
    headerAA.SetBlockTime(headerA.GetBlockTime() + 120);
    headerAA.nHeight = 2;
    headerAA.nNonce = 10001;
    BOOST_CHECK(headerAA.GetHash() ==
                uint256S("1c4e166290b2d71ad14840c293c1bfe4b216cfea5efa7e7d952ae7481e2569c8"));

    headerB.nHeaderVersion = 2;
    headerB.hashPrevBlock = headerG.GetHash();
    headerB.nBits = headerG.nBits;
    headerB.SetBlockTime(headerG.GetBlockTime() + 1);
    headerB.nHeight = 1;
    headerB.nNonce = 20002;
    BOOST_CHECK(headerB.GetHash() ==
                uint256S("58620d480c97f90d58f1db9af0c6fe436c3d96910f541903ca820ec242fddb78"));

    headerAB.nHeaderVersion = 2;
    headerAB.hashPrevBlock = headerA.GetHash();
    headerAB.nBits = headerA.nBits;
    headerAB.SetBlockTime(headerG.GetBlockTime() + 2);
    headerAB.nHeight = 2;
    headerAB.nNonce = 20003;
    BOOST_CHECK(headerAB.GetHash() ==
                uint256S("4087083d6164fdebf0334c50726232a681cbee85f5a8c2a27babc221f7c8fcb3"));

    // Headers A and AA should be accepted
    {
        BlockValidationState state;
        BOOST_CHECK(m_node.chainman->ProcessNewBlockHeaders(
            {headerA}, true, state, &pindex, test_checkpoints));
        BOOST_CHECK(state.IsValid());
        BOOST_CHECK(pindex != nullptr);
        pindex = nullptr;
    }

    {
        BlockValidationState state;
        BOOST_CHECK(m_node.chainman->ProcessNewBlockHeaders(
            {headerAA}, true, state, &pindex, test_checkpoints));
        BOOST_CHECK(state.IsValid());
        BOOST_CHECK(pindex != nullptr);
        pindex = nullptr;
    }

    // Header B should be rejected
    {
        BlockValidationState state;
        BOOST_CHECK(!m_node.chainman->ProcessNewBlockHeaders(
            {headerB}, true, state, &pindex, test_checkpoints));
        BOOST_CHECK(state.IsInvalid());
        BOOST_CHECK(state.GetRejectReason() == "bad-fork-prior-to-checkpoint");
        BOOST_CHECK(pindex == nullptr);
    }

    // Sanity check to ensure header was not saved in memory
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->m_blockman.LookupBlockIndex(
                        headerB.GetHash()) == nullptr);
    }

    // Header AB should be rejected
    {
        BlockValidationState state;
        BOOST_CHECK(!m_node.chainman->ProcessNewBlockHeaders(
            {headerAB}, true, state, &pindex, test_checkpoints));
        BOOST_CHECK(state.IsInvalid());
        BOOST_CHECK(state.GetRejectReason() == "checkpoint mismatch");
        BOOST_CHECK(pindex == nullptr);
    }

    // Sanity check to ensure header was not saved in memory
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->m_blockman.LookupBlockIndex(
                        headerAB.GetHash()) == nullptr);
    }
}

BOOST_AUTO_TEST_SUITE_END()
