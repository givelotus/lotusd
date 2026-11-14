// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <avalanche/treasury.h>

#include <avalanche/avalanche.h>
#include <avalanche/peermanager.h>
#include <avalanche/processor.h>
#include <avalanche/test/util.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/validation.h>
#include <net_processing.h>
#include <policy/block/parkingpolicy.h>
#include <policy/block/treasury.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <random.h>
#include <script/script.h>
#include <validation.h>

#include <test/util/net.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

using namespace avalanche;

BOOST_AUTO_TEST_SUITE(treasury_tests)

BOOST_FIXTURE_TEST_CASE(treasury_contender_id_and_inv, BasicTestingSetup) {
    const BlockHash prevHash1(uint256S(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"));
    const BlockHash prevHash2(uint256S(
        "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201"));

    const CScript script1 = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0xaa)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript script2 = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0xbb)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;

    const std::vector<CTxOut> outputs1{CTxOut(65 * COIN, script1)};
    const std::vector<CTxOut> outputs2{CTxOut(65 * COIN, script2)};

    // Deterministic BLAKE3 keyed hash ("lotus.v2.ava.treasury_contender")
    const TreasuryContenderId id1a(prevHash1, outputs1);
    const TreasuryContenderId id1b(prevHash1, outputs1);
    BOOST_CHECK(id1a == id1b);
    BOOST_CHECK(!id1a.IsNull());

    // Different prevblockhash or outputs yield distinct IDs
    const TreasuryContenderId id2(prevHash2, outputs1);
    const TreasuryContenderId id3(prevHash1, outputs2);
    BOOST_CHECK(id1a != id2);
    BOOST_CHECK(id1a != id3);
    BOOST_CHECK(id2 != id3);

    // Verify CInv wiring for MSG_AVA_TREASURY_CONTENDER
    CInv inv(MSG_AVA_TREASURY_CONTENDER, id1a);
    BOOST_CHECK_EQUAL(inv.type, uint32_t(0x20000005));
    BOOST_CHECK(inv.IsMsgTreasuryContender());
    BOOST_CHECK_EQUAL(inv.GetKind(), uint32_t(MSG_AVA_TREASURY_CONTENDER));
    BOOST_CHECK_EQUAL(inv.GetMessageType(), "treasurycontender");
}

BOOST_FIXTURE_TEST_CASE(treasury_contender_cache_operations, BasicTestingSetup) {
    TreasuryContenderCache cache;
    const BlockHash prevHash1(uint256S("01"));
    const BlockHash prevHash2(uint256S("02"));

    const CScript script1 = CScript() << OP_1;
    const CScript script2 = CScript() << OP_2;
    const std::vector<CTxOut> outputs1{CTxOut(25 * COIN, script1)};
    const std::vector<CTxOut> outputs2{CTxOut(25 * COIN, script2)};

    BOOST_CHECK(cache.add(prevHash1, 1, outputs1));
    BOOST_CHECK(cache.add(prevHash1, 1, outputs2));
    const TreasuryContenderId id1(prevHash1, outputs1);
    const TreasuryContenderId id2(prevHash1, outputs2);

    // Contenders are pending until the block's tally is known
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id1), -2);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id2), -2);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(TreasuryContenderId(uint256S("ff"))),
                      -1);

    std::vector<CTxOut> winner;
    BOOST_CHECK(!cache.getWinner(prevHash1, winner));

    // Accepting is not enough to be a winner
    BOOST_CHECK(cache.accept(id1));
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id1), -2);
    BOOST_CHECK(!cache.getWinner(prevHash1, winner));

    // The tally makes id1, with the most stake, the local winner
    std::vector<TreasuryContenderId> pollable;
    BOOST_CHECK(cache.setTally(prevHash1, 1, {{outputs1, 10}, {outputs2, 5}},
                               12, pollable));
    BOOST_CHECK(cache.hasTally(prevHash1));
    BOOST_CHECK_EQUAL(pollable.size(), 2U);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id1), 0);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id2), 1);
    BOOST_CHECK(cache.getWinner(prevHash1, winner));
    BOOST_REQUIRE_EQUAL(winner.size(), 1U);
    BOOST_CHECK(winner[0].scriptPubKey == script1);

    // Finalize id2 -> a winner finalized by polling is preferred over the
    // local winner
    BOOST_CHECK(cache.finalize(id2));
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id2), 0);
    winner.clear();
    BOOST_CHECK(cache.getWinner(prevHash1, winner));
    BOOST_REQUIRE_EQUAL(winner.size(), 1U);
    BOOST_CHECK(winner[0].scriptPubKey == script2);

    // Cleanup removes entries other than keepBlockHash
    BOOST_CHECK(cache.add(prevHash2, 2, outputs1));
    cache.cleanup(prevHash2);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id1), -1);
    BOOST_CHECK(!cache.hasTally(prevHash1));
    BOOST_CHECK(cache.getWinner(prevHash1, winner) == false);
}

BOOST_FIXTURE_TEST_CASE(treasury_policy_and_voting,
                        AvalancheTestChain100Setup) {
    gArgs.ForceSetArg("-avalanchetreasury", "1");

    ChainstateManager &chainman = *Assert(m_node.chainman);
    Chainstate &active_chainstate = chainman.ActiveChainstate();
    const Consensus::Params &consensusParams = Params().GetConsensus();
    CBlockIndex *chaintip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());

    const Amount blockSubsidy =
        GetBlockSubsidy(chaintip);
    const Amount treasuryReward = GetTreasuryRewardsAmount(blockSubsidy);
    BOOST_CHECK_EQUAL(treasuryReward, (25 * blockSubsidy) / 100);

    const CScript minerScript = CScript() << OP_TRUE;
    const CScript treasuryScript = CScript() << OP_DUP << OP_HASH160
                                             << std::vector<uint8_t>(20, 0x55)
                                             << OP_EQUALVERIFY << OP_CHECKSIG;
    const std::vector<CTxOut> expectedTreasuryOutputs{
        CTxOut(treasuryReward, treasuryScript)};

    // A manual winner for the block after the tip
    BOOST_CHECK(m_node.avalanche->setTreasuryRewardWinner(
        chaintip, expectedTreasuryOutputs));
    std::vector<CTxOut> winner;
    BOOST_CHECK(
        m_node.avalanche->getTreasuryRewardWinner(chaintip->GetBlockHash(),
                                                  winner));
    BOOST_CHECK(winner == expectedTreasuryOutputs);

    // Establish quorum so TreasuryPolicy and voting are active
    auto proof = buildRandomProof(active_chainstate, MIN_VALID_PROOF_SCORE);
    m_node.avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
        BOOST_CHECK(pm.registerProof(proof));
        for (NodeId n = 0; n < 8; n++) {
            BOOST_CHECK(pm.addNode(n, proof->getId(),
                                   DEFAULT_AVALANCHE_MAX_ELEMENT_POLL));
        }
    });
    BOOST_CHECK(m_node.avalanche->isQuorumEstablished());

    const BlockHash dummyBlockHash(uint256S("01"));
    CBlockIndex blockIdx;
    blockIdx.phashBlock = &dummyBlockHash;
    blockIdx.nHeight = chaintip->nHeight + 1;
    blockIdx.pprev = chaintip;

    // 1. Block missing treasury output is rejected by TreasuryPolicy
    {
        CBlock blockMissingTreasury;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(blockSubsidy, minerScript);
        blockMissingTreasury.vtx.push_back(MakeTransactionRef(cb));

        BlockPolicyValidationState policyState;
        TreasuryPolicy policy(*m_node.avalanche, consensusParams, policyState,
                              &blockIdx, blockMissingTreasury, blockSubsidy);
        BOOST_CHECK(!policy(policyState));
        BOOST_CHECK(!policyState.IsValid());
        BOOST_CHECK_EQUAL(policyState.GetRejectReason(),
                          "bad-cb-treasury-reward");
    }

    // 2. Block with insufficient treasury output value is rejected
    {
        CBlock blockUnderpaidTreasury;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(blockSubsidy - treasuryReward + SATOSHI,
                             minerScript);
        cb.vout.emplace_back(treasuryReward - SATOSHI, treasuryScript);
        blockUnderpaidTreasury.vtx.push_back(MakeTransactionRef(cb));

        BlockPolicyValidationState policyState;
        TreasuryPolicy policy(*m_node.avalanche, consensusParams, policyState,
                              &blockIdx, blockUnderpaidTreasury, blockSubsidy);
        BOOST_CHECK(!policy(policyState));
        BOOST_CHECK(!policyState.IsValid());
    }

    // 3. Block with valid 25% treasury output passes TreasuryPolicy
    {
        CBlock blockValidTreasury;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(blockSubsidy - treasuryReward, minerScript);
        cb.vout.emplace_back(treasuryReward, treasuryScript);
        blockValidTreasury.vtx.push_back(MakeTransactionRef(cb));

        BlockPolicyValidationState policyState;
        TreasuryPolicy policy(*m_node.avalanche, consensusParams, policyState,
                              &blockIdx, blockValidTreasury, blockSubsidy);
        BOOST_CHECK(policy(policyState));
        BOOST_CHECK(policyState.IsValid());

        // Exercise null pprev and unfinalized prev block in TreasuryPolicy
        CBlockIndex genesisIdx;
        genesisIdx.phashBlock = &dummyBlockHash;
        genesisIdx.nHeight = 0;
        genesisIdx.pprev = nullptr;
        BlockPolicyValidationState genState;
        TreasuryPolicy genPolicy(*m_node.avalanche, consensusParams, genState,
                                 &genesisIdx, blockValidTreasury, blockSubsidy);
        BOOST_CHECK(genPolicy(genState));

        const BlockHash unfinalizedHash(uint256S("02"));
        CBlockIndex prevNoWinner;
        prevNoWinner.phashBlock = &unfinalizedHash;
        // Manual winners are unique per height, as for staking rewards, and
        // the tip has one.
        prevNoWinner.nHeight = chaintip->nHeight - 1;
        CBlockIndex childNoWinner;
        childNoWinner.phashBlock = &dummyBlockHash;
        childNoWinner.nHeight = chaintip->nHeight + 1;
        childNoWinner.pprev = &prevNoWinner;
        BlockPolicyValidationState nwState;
        TreasuryPolicy nwPolicy(*m_node.avalanche, consensusParams, nwState,
                                &childNoWinner, blockValidTreasury, blockSubsidy);
        BOOST_CHECK(nwPolicy(nwState));

        // Exercise used[i] skip on duplicate treasury script outputs and IsTreasuryActivated fallbacks
        const std::vector<CTxOut> twoSameScriptOutputs{
            CTxOut(SATOSHI, treasuryScript),
            CTxOut(SATOSHI, treasuryScript)};
        BOOST_CHECK(m_node.avalanche->setTreasuryRewardWinner(
            &prevNoWinner, twoSameScriptOutputs));
        CBlock blockTwoSmall;
        CMutableTransaction cbTwo;
        cbTwo.vin.resize(1);
        cbTwo.vout.emplace_back(SATOSHI, treasuryScript);
        cbTwo.vout.emplace_back(SATOSHI, treasuryScript);
        blockTwoSmall.vtx.push_back(MakeTransactionRef(cbTwo));
        BlockPolicyValidationState twoState;
        TreasuryPolicy twoPolicy(*m_node.avalanche, consensusParams, twoState,
                                 &childNoWinner, blockTwoSmall, blockSubsidy);
        BOOST_CHECK(!twoPolicy(twoState));
        BOOST_CHECK_EQUAL(twoState.GetRejectReason(), "bad-cb-treasury-reward");

        BOOST_CHECK(!IsTreasuryActivated(consensusParams, nullptr));
        gArgs.ClearForcedArg("-avalanchetreasury");
        gArgs.ForceSetArg("-avalanchestakingrewards", "1");
        BOOST_CHECK(IsTreasuryActivated(consensusParams, chaintip));
        gArgs.ClearForcedArg("-avalanchestakingrewards");
        BOOST_CHECK(IsTreasuryActivated(consensusParams, chaintip));
    }

    gArgs.ClearForcedArg("-avalanchetreasury");
}


BOOST_FIXTURE_TEST_CASE(treasury_contender_validation_and_bounded_eviction,
                        BasicTestingSetup) {
    TreasuryContenderCache cache;
    const BlockHash prevHash(uint256S("11"));
    const CScript validScript = CScript() << OP_1;

    // 1. Reject empty outputs
    BOOST_CHECK(!cache.add(prevHash, 1, {}));

    // 2. Reject > MAX_TREASURY_OUTPUTS (65 outputs)
    std::vector<CTxOut> tooManyOutputs(MAX_TREASURY_OUTPUTS + 1,
                                       CTxOut(1 * COIN, validScript));
    BOOST_CHECK(!cache.add(prevHash, 1, tooManyOutputs));

    // 3. Reject zero or negative output amounts
    BOOST_CHECK(!cache.add(prevHash, 1, {CTxOut(Amount::zero(), validScript)}));
    BOOST_CHECK(!cache.add(prevHash, 1, {CTxOut(-1 * SATOSHI, validScript)}));

    // 4. Reject empty or oversized scriptPubKey
    BOOST_CHECK(!cache.add(prevHash, 1, {CTxOut(10 * COIN, CScript())}));
    const std::vector<uint8_t> rawOversized(MAX_SCRIPT_SIZE + 1, 0x6a);
    const CScript oversizedScript(rawOversized.begin(), rawOversized.end());
    BOOST_CHECK(!cache.add(prevHash, 1, {CTxOut(10 * COIN, oversizedScript)}));

    // 5. Reject mismatched sum(out.nValue) != totalReward
    BOOST_CHECK(
        !IsValidTreasuryOutputs({CTxOut(10 * COIN, validScript)}, 11 * COIN));
    BOOST_CHECK(
        IsValidTreasuryOutputs({CTxOut(10 * COIN, validScript)}, 10 * COIN));

    // 6. Accept valid MAX_TREASURY_OUTPUTS (64 outputs) with matching totalReward
    std::vector<CTxOut> maxValidOutputs(MAX_TREASURY_OUTPUTS,
                                        CTxOut(1 * COIN, validScript));
    BOOST_CHECK(IsValidTreasuryOutputs(maxValidOutputs, 64 * COIN));
    BOOST_CHECK(cache.add(prevHash, 1, maxValidOutputs));
    const TreasuryContenderId validMaxId(prevHash, maxValidOutputs);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(validMaxId), -2);

    // 7. Enforce bounded cache eviction at MAX_TRACKED_TREASURY_BLOCKS (128)
    TreasuryContenderCache boundedCache;
    std::vector<TreasuryContenderId> addedIds;
    for (size_t i = 0; i < MAX_TRACKED_TREASURY_BLOCKS + 16; ++i) {
        uint256 h{};
        h.begin()[0] = static_cast<uint8_t>((i + 1) & 0xFF);
        h.begin()[1] = static_cast<uint8_t>(((i + 1) >> 8) & 0xFF);
        const BlockHash bh(h);
        const std::vector<CTxOut> outs{CTxOut(5 * COIN, validScript)};
        BOOST_REQUIRE(boundedCache.add(bh, int(i + 1), outs));
        addedIds.emplace_back(bh, outs);
    }

    BOOST_CHECK_EQUAL(boundedCache.getTrackedBlockCount(),
                      MAX_TRACKED_TREASURY_BLOCKS);
    // Oldest 16 block contenders must have been evicted
    for (size_t i = 0; i < 16; ++i) {
        BOOST_CHECK_EQUAL(boundedCache.getVoteStatus(addedIds[i]), -1);
    }
    // Newest 128 block contenders must remain tracked
    for (size_t i = 16; i < addedIds.size(); ++i) {
        BOOST_CHECK_EQUAL(boundedCache.getVoteStatus(addedIds[i]), -2);
    }

    // 8. Exercise CBlockIndex overloads, setWinner,
    // reject, getContender, getOutputs, getPollableContenders, cleanup(height),
    // and cleanupBounded.
    boundedCache.cleanupBounded(64);
    BOOST_CHECK_EQUAL(boundedCache.getTrackedBlockCount(), 64U);

    BOOST_CHECK(!cache.add(BlockHash(), 1, maxValidOutputs));

    const BlockHash bh2(uint256S("22"));
    const std::vector<CTxOut> outsA{CTxOut(5 * COIN, CScript() << OP_2)};
    const std::vector<CTxOut> outsB{CTxOut(5 * COIN, CScript() << OP_3)};
    BOOST_CHECK(cache.add(bh2, 50, outsA));
    const TreasuryContenderId outCid(bh2, outsA);

    std::vector<CTxOut> fetchedOuts;
    BOOST_CHECK(cache.getOutputs(outCid, fetchedOuts));
    BOOST_CHECK(fetchedOuts == outsA);
    BOOST_CHECK(!cache.getOutputs(TreasuryContenderId(uint256S("99")), fetchedOuts));

    BOOST_CHECK(cache.accept(outCid));
    BOOST_CHECK(cache.getContender(outCid)->isAccepted());
    BOOST_CHECK(cache.reject(outCid));
    BOOST_CHECK(!cache.getContender(outCid)->isAccepted());
    BOOST_CHECK(!cache.reject(TreasuryContenderId(uint256S("99"))));

    CBlockIndex idx2;
    idx2.phashBlock = &bh2;
    idx2.nHeight = 50;
    BOOST_CHECK(!cache.add(static_cast<const CBlockIndex *>(nullptr), outsB));
    BOOST_CHECK(cache.add(&idx2, outsB,
                          avalanche::TreasuryContenderStatus::TREASURY_ACCEPTED));

    std::vector<TreasuryContenderId> pollable;
    BOOST_CHECK_EQUAL(cache.getPollableContenders(bh2, 10, pollable), 2U);
    BOOST_CHECK_EQUAL(pollable[0], TreasuryContenderId(bh2, outsB));
    BOOST_CHECK_EQUAL(pollable[1], outCid);

    BOOST_CHECK(!cache.setWinner(static_cast<const CBlockIndex *>(nullptr), outsA));
    BOOST_CHECK(!cache.setWinner(BlockHash(), 50, outsA));
    BOOST_CHECK(cache.setWinner(&idx2, outsA));
    BOOST_CHECK(cache.setWinner(bh2, 50, outsA));
    BOOST_CHECK_EQUAL(cache.getVoteStatus(outCid), 0);
    std::vector<CTxOut> winnerOuts;
    BOOST_CHECK(cache.getWinner(bh2, winnerOuts));
    BOOST_CHECK(winnerOuts == outsA);

    const BlockHash bh3(uint256S("33"));
    CBlockIndex idx3;
    idx3.phashBlock = &bh3;
    idx3.nHeight = 100;
    BOOST_CHECK(cache.setWinner(&idx3, outsB));
    cache.cleanup(/*requestedMinHeight=*/80);
    BOOST_CHECK(!cache.getWinner(bh2, winnerOuts));
    BOOST_CHECK(cache.getWinner(bh3, winnerOuts));

    // Exercise sum overflow in IsValidTreasuryOutputs, non-existent accept/finalize,
    // equal-status tie-breaking in getPollableContenders and getWinner, and cleanup(keepBlockHash)
    BOOST_CHECK(!avalanche::IsValidTreasuryOutputs(
        {CTxOut(MAX_MONEY, validScript), CTxOut(SATOSHI, validScript)}));
    BOOST_CHECK(!cache.accept(TreasuryContenderId(uint256S("98"))));
    BOOST_CHECK(!cache.finalize(TreasuryContenderId(uint256S("98"))));

    const BlockHash bh4(uint256S("44"));
    BOOST_CHECK(cache.add(
        bh4, 110, outsA,
        avalanche::TreasuryContenderStatus::TREASURY_ACCEPTED));
    BOOST_CHECK(cache.add(
        bh4, 110, outsB,
        avalanche::TreasuryContenderStatus::TREASURY_ACCEPTED));
    BOOST_CHECK_EQUAL(cache.getPollableContenders(bh4, 10, pollable), 2U);
    // Accepted contenders are not winners until finalized
    BOOST_CHECK(!cache.getWinner(bh4, winnerOuts));
    // Both in winner set, one rejected -> accepted contender wins tie-breaker
    BOOST_CHECK(cache.finalize(TreasuryContenderId(bh4, outsA)));
    BOOST_CHECK(cache.finalize(TreasuryContenderId(bh4, outsB)));
    BOOST_CHECK(cache.reject(TreasuryContenderId(bh4, outsA)));
    BOOST_CHECK(cache.getWinner(bh4, winnerOuts));
    BOOST_CHECK(winnerOuts == outsB);

    const BlockHash bh5(uint256S("55"));
    BOOST_CHECK(cache.setWinner(bh5, 120, outsA));
    cache.cleanup(bh5);
    BOOST_CHECK(!cache.getWinner(bh3, winnerOuts));
    BOOST_CHECK(cache.getWinner(bh5, winnerOuts));
}

BOOST_FIXTURE_TEST_CASE(treasury_tally_cache, BasicTestingSetup) {
    TreasuryContenderCache cache;
    auto slate = [](uint8_t tag) {
        return std::vector<CTxOut>{CTxOut(
            10 * COIN, CScript() << OP_DUP << OP_HASH160
                                 << std::vector<uint8_t>(20, tag)
                                 << OP_EQUALVERIFY << OP_CHECKSIG)};
    };
    std::vector<TreasuryContenderId> pollable;
    std::vector<CTxOut> winner;

    // Without eligible stake there is no winner, and contenders stay pending
    const BlockHash prev1(uint256S("a1"));
    const auto outs1 = slate(1);
    const auto outs2 = slate(2);
    const TreasuryContenderId id1(prev1, outs1);
    const TreasuryContenderId id2(prev1, outs2);
    BOOST_CHECK(!cache.setTally(BlockHash(), 1, {{outs1, 5}}, 12, pollable));
    BOOST_CHECK(!cache.setTally(prev1, 1, {{outs1, 0}, {outs2, 0}}, 12,
                                pollable));
    BOOST_CHECK(pollable.empty());
    BOOST_CHECK(!cache.hasTally(prev1));
    BOOST_CHECK_EQUAL(cache.getVoteStatus(id1), -2);
    BOOST_CHECK(!cache.getWinner(prev1, winner));

    // A tie goes to the lowest contender id
    BOOST_CHECK(cache.setTally(prev1, 1, {{outs1, 7}, {outs2, 7}}, 12,
                               pollable));
    BOOST_CHECK(cache.hasTally(prev1));
    const bool oneIsLower = id1 < id2;
    BOOST_CHECK(cache.getWinner(prev1, winner));
    BOOST_CHECK(winner == (oneIsLower ? outs1 : outs2));
    BOOST_CHECK_EQUAL(cache.getVoteStatus(oneIsLower ? id1 : id2), 0);
    BOOST_CHECK_EQUAL(cache.getVoteStatus(oneIsLower ? id2 : id1), 1);
    BOOST_CHECK(cache.getContender(oneIsLower ? id1 : id2)->isLocalWinner());

    // At most maxPollable contenders are polled, the local winner and then
    // the most stake first
    const BlockHash prev2(uint256S("a2"));
    std::vector<std::pair<std::vector<CTxOut>, uint64_t>> slates;
    for (uint8_t i = 1; i <= 14; ++i) {
        slates.emplace_back(slate(i), i);
    }
    BOOST_CHECK(cache.setTally(prev2, 2, slates, 12, pollable));
    BOOST_REQUIRE_EQUAL(pollable.size(), 12U);
    for (size_t i = 0; i < pollable.size(); ++i) {
        BOOST_CHECK_EQUAL(pollable[i],
                          TreasuryContenderId(prev2, slate(14 - i)));
    }
    BOOST_CHECK(cache.getWinner(prev2, winner));
    BOOST_CHECK(winner == slate(14));
}

BOOST_FIXTURE_TEST_CASE(treasury_stake_tally, AvalancheTestChain100Setup) {
    gArgs.ForceSetArg("-avalanchetreasury", "1");
    ChainstateManager &chainman = *Assert(m_node.chainman);
    Chainstate &active_chainstate = chainman.ActiveChainstate();
    const Consensus::Params &params = Params().GetConsensus();
    CBlockIndex *chaintip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    const BlockHash tipHash = chaintip->GetBlockHash();
    const Amount reward = GetTreasuryRewardsAmount(
        GetBlockSubsidy(chaintip));

    const CScript scriptA = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0xaa)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript scriptB = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0xbb)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;
    const std::vector<TreasuryPayout> voteA{{scriptA, 1}};
    const std::vector<TreasuryPayout> voteB{{scriptB, 1}};
    const auto outsA =
        ComputeProportionalTreasuryOutputs({{scriptA, 1}}, reward);
    const auto outsB =
        ComputeProportionalTreasuryOutputs({{scriptB, 1}}, reward);
    const auto outsDefault = ComputeProportionalTreasuryOutputs(
        params.defaultTreasuryOutputs, reward);
    const TreasuryContenderId idA(tipHash, outsA);
    const TreasuryContenderId idB(tipHash, outsB);
    const TreasuryContenderId idDefault(tipHash, outsDefault);

    // No quorum, no tally
    BOOST_CHECK(!m_node.avalanche->computeTreasuryWinner(chaintip));
    BOOST_CHECK_EQUAL(m_node.avalanche->getTreasuryContenderStatus(idA), -1);

    // Register the stakers long enough before the tip to be eligible. Two
    // small stakes vote for A, one larger for B and one for the built-in
    // slate. The largest stake votes for B, but is not finalized.
    struct Staker {
        uint32_t score;
        std::vector<TreasuryPayout> vote;
        bool finalized;
    };
    const std::vector<Staker> stakers{
        {30000, voteA, true},  {30000, voteA, true}, {50000, voteB, true},
        {40000, {}, true},     {100000, voteB, false},
    };
    const int64_t tipTime = chaintip->GetBlockTime();
    SetMockTime(tipTime - 2 * 60 * 60);
    m_node.avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
        NodeId nodeid = 0;
        for (const Staker &staker : stakers) {
            const ProofRef proof =
                buildRandomProof(active_chainstate, staker.score, 100,
                                 CKey::MakeCompressedKey(), staker.vote);
            BOOST_REQUIRE(pm.registerProof(proof));
            if (staker.finalized) {
                PeerId peerid = NO_PEER;
                pm.forPeer(proof->getId(), [&](const Peer &peer) {
                    peerid = peer.peerid;
                    return true;
                });
                BOOST_CHECK(pm.setFinalized(peerid));
            }
            for (int i = 0; i < 2; ++i) {
                BOOST_CHECK(pm.addNode(nodeid++, proof->getId(),
                                       DEFAULT_AVALANCHE_MAX_ELEMENT_POLL));
            }
        }
    });
    SetMockTime(tipTime);
    BOOST_REQUIRE(m_node.avalanche->isQuorumEstablished());

    // A's split stake (60000) beats B's eligible stake (50000) and the
    // built-in slate's (40000).
    BOOST_CHECK(m_node.avalanche->computeTreasuryWinner(chaintip));
    std::vector<CTxOut> winner;
    BOOST_CHECK(m_node.avalanche->getTreasuryRewardWinner(tipHash, winner));
    BOOST_CHECK(winner == outsA);
    BOOST_CHECK_EQUAL(m_node.avalanche->getTreasuryContenderStatus(idA), 0);
    BOOST_CHECK_EQUAL(m_node.avalanche->getTreasuryContenderStatus(idB), 1);
    // An empty vote is a vote for the built-in slate
    BOOST_CHECK_EQUAL(m_node.avalanche->getTreasuryContenderStatus(idDefault),
                      1);
    for (const auto &cid : {idA, idB, idDefault}) {
        BOOST_CHECK(m_node.avalanche->isPolled(cid));
    }
    // The tally is done once per block
    BOOST_CHECK(m_node.avalanche->computeTreasuryWinner(chaintip));

    // A slate finalized by polling is paid ahead of the local winner, and the
    // local winner remains an alternative
    BOOST_CHECK(m_node.avalanche->finalizeTreasuryContender(idB));
    std::vector<std::vector<CTxOut>> winners;
    BOOST_CHECK(m_node.avalanche->getTreasuryRewardWinners(tipHash, winners));
    BOOST_REQUIRE_EQUAL(winners.size(), 2U);
    BOOST_CHECK(winners[0] == outsB);
    BOOST_CHECK(winners[1] == outsA);

    SetMockTime(0);
    gArgs.ClearForcedArg("-avalanchetreasury");
}

BOOST_FIXTURE_TEST_CASE(treasury_no_default_slate_outside_regtest,
                        BasicTestingSetup) {
    // Mainnet and testnet have no default slate yet. A staker's empty vote
    // must then count for nothing rather than pay any script.
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET}) {
        const auto chainParams = CreateChainParams(*m_node.args, chain);
        const Consensus::Params &params = chainParams->GetConsensus();
        BOOST_CHECK(params.defaultTreasuryOutputs.empty());
        BOOST_CHECK(ComputeProportionalTreasuryOutputs(
                        params.defaultTreasuryOutputs, 1000 * SATOSHI)
                        .empty());
    }
}

BOOST_FIXTURE_TEST_CASE(treasury_proportional_outputs,
                        AvalancheTestChain100Setup) {
    const Consensus::Params &consensusParams = Params().GetConsensus();
    CBlockIndex *chaintip =
        WITH_LOCK(m_node.chainman->GetMutex(),
                  return m_node.chainman->ActiveTip());
    BOOST_REQUIRE(chaintip != nullptr);

    const Amount blockSubsidy =
        GetBlockSubsidy(chaintip);
    const Amount treasuryReward = GetTreasuryRewardsAmount(blockSubsidy);

    const CScript scriptA = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0x11)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript scriptB = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0x22)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript scriptC = CScript() << OP_DUP << OP_HASH160
                                      << std::vector<uint8_t>(20, 0x33)
                                      << OP_EQUALVERIFY << OP_CHECKSIG;

    // 1. ComputeProportionalTreasuryOutputs: single, multi-recipient, and
    // exact integer division remainder handling (1..63 satoshis on output 0).
    {
        const auto singleOut = ComputeProportionalTreasuryOutputs(
            {{scriptA, 100}}, treasuryReward);
        BOOST_REQUIRE_EQUAL(singleOut.size(), 1U);
        BOOST_CHECK_EQUAL(singleOut[0].nValue, treasuryReward);
        BOOST_CHECK(singleOut[0].scriptPubKey == scriptA);

        // 3 equal weights splitting 100 satoshis -> 34, 33, 33 satoshis
        const auto threeWay = ComputeProportionalTreasuryOutputs(
            {{scriptA, 100}, {scriptB, 100}, {scriptC, 100}}, 100 * SATOSHI);
        BOOST_REQUIRE_EQUAL(threeWay.size(), 3U);
        BOOST_CHECK_EQUAL(threeWay[0].nValue, 34 * SATOSHI);
        BOOST_CHECK_EQUAL(threeWay[1].nValue, 33 * SATOSHI);
        BOOST_CHECK_EQUAL(threeWay[2].nValue, 33 * SATOSHI);
        BOOST_CHECK(IsValidTreasuryOutputs(threeWay, 100 * SATOSHI));

        // 64 equal weights splitting (64 * 10 + 63) satoshis -> remainder of
        // 63 satoshis placed on output 0
        std::vector<std::pair<CScript, uint32_t>> maxTemplate;
        for (size_t i = 0; i < MAX_TREASURY_OUTPUTS; ++i) {
            maxTemplate.emplace_back(scriptA, 10);
        }
        const Amount oddTotal = (64 * 10 + 63) * SATOSHI;
        const auto maxSplit =
            ComputeProportionalTreasuryOutputs(maxTemplate, oddTotal);
        BOOST_REQUIRE_EQUAL(maxSplit.size(), MAX_TREASURY_OUTPUTS);
        BOOST_CHECK_EQUAL(maxSplit[0].nValue, (10 + 63) * SATOSHI);
        for (size_t i = 1; i < MAX_TREASURY_OUTPUTS; ++i) {
            BOOST_CHECK_EQUAL(maxSplit[i].nValue, 10 * SATOSHI);
        }
        BOOST_CHECK(IsValidTreasuryOutputs(maxSplit, oddTotal));

        // Invalid templates return empty
        BOOST_CHECK(
            ComputeProportionalTreasuryOutputs({}, treasuryReward).empty());
        BOOST_CHECK(ComputeProportionalTreasuryOutputs({{scriptA, 0}},
                                                       treasuryReward)
                        .empty());
        BOOST_CHECK(ComputeProportionalTreasuryOutputs({{CScript(), 100}},
                                                       treasuryReward)
                        .empty());
    }
}

static CScript TreasuryTestScript(uint8_t tag) {
    return CScript() << OP_DUP << OP_HASH160 << std::vector<uint8_t>(20, tag)
                     << OP_EQUALVERIFY << OP_CHECKSIG;
}

// A winning slate's committed outputs fix only its proportions: a block pays
// floor(v_i * share / sum v) to each, the remainder to the first output.
BOOST_FIXTURE_TEST_CASE(treasury_outputs_scale_to_the_block_share,
                        BasicTestingSetup) {
    const CScript a = TreasuryTestScript(0xa1);
    const CScript b = TreasuryTestScript(0xb2);
    const Amount dust = 546 * SATOSHI;

    const std::vector<CTxOut> slate{CTxOut(300 * SATOSHI, a),
                                    CTxOut(100 * SATOSHI, b)};
    const std::vector<CTxOut> scaled{CTxOut(3'000'001 * SATOSHI, a),
                                     CTxOut(1'000'000 * SATOSHI, b)};
    BOOST_CHECK(ScaleTreasuryOutputs(slate, 4'000'001 * SATOSHI, dust) ==
                scaled);
    // The committed amounts don't matter, only their ratio.
    const std::vector<CTxOut> sameRatio{CTxOut(3 * COIN, a),
                                        CTxOut(1 * COIN, b)};
    BOOST_CHECK(ScaleTreasuryOutputs(sameRatio, 4'000'001 * SATOSHI, dust) ==
                scaled);
}

// An output that would scale below the dust limit is left out and its
// amount goes to the first output kept; with none kept, the share stays with
// the miner.
BOOST_FIXTURE_TEST_CASE(treasury_outputs_below_dust_fold_into_the_first,
                        BasicTestingSetup) {
    const CScript a = TreasuryTestScript(0xa1);
    const CScript b = TreasuryTestScript(0xb2);
    const CScript c = TreasuryTestScript(0xc3);
    const Amount dust = 546 * SATOSHI;
    const Amount share = 100'000 * SATOSHI;

    // b gets floor(100000 / 1001) = 99 atoms: folded into a.
    BOOST_CHECK(ScaleTreasuryOutputs({CTxOut(1000 * SATOSHI, a),
                                      CTxOut(1 * SATOSHI, b)},
                                     share, dust) ==
                std::vector<CTxOut>{CTxOut(share, a)});
    // The first output itself is too small: the next one kept takes it.
    // a gets floor(100000 / 2001) = 49 atoms plus the 1-atom remainder, and
    // folds into b's 49,975.
    BOOST_CHECK(ScaleTreasuryOutputs({CTxOut(1 * SATOSHI, a),
                                      CTxOut(1000 * SATOSHI, b),
                                      CTxOut(1000 * SATOSHI, c)},
                                     share, dust) ==
                (std::vector<CTxOut>{CTxOut(50'025 * SATOSHI, b),
                                     CTxOut(49'975 * SATOSHI, c)}));
    // Exactly the dust limit is kept.
    BOOST_CHECK(ScaleTreasuryOutputs({CTxOut(1 * SATOSHI, a),
                                      CTxOut(1 * SATOSHI, b)},
                                     2 * dust, dust) ==
                (std::vector<CTxOut>{CTxOut(dust, a), CTxOut(dust, b)}));
    // One atom less: a's 545 and the 1-atom remainder reach the limit, and
    // b's 545 folds into it.
    BOOST_CHECK(ScaleTreasuryOutputs({CTxOut(1 * SATOSHI, a),
                                      CTxOut(1 * SATOSHI, b)},
                                     2 * dust - SATOSHI, dust) ==
                std::vector<CTxOut>{CTxOut(2 * dust - SATOSHI, a)});
    // No output reaches the dust limit: 544 each, and 545 with the remainder.
    BOOST_CHECK(ScaleTreasuryOutputs({CTxOut(1 * SATOSHI, a),
                                      CTxOut(1 * SATOSHI, b)},
                                     2 * dust - 3 * SATOSHI, dust)
                    .empty());
    BOOST_CHECK(
        ScaleTreasuryOutputs({CTxOut(1 * SATOSHI, a)}, Amount::zero(), dust)
            .empty());
}

// An empty slate, or one whose values don't sum to a positive amount, never
// becomes a contender or a winner, so a block never has to scale it.
BOOST_FIXTURE_TEST_CASE(treasury_slate_without_weight_never_wins,
                        BasicTestingSetup) {
    const CScript a = TreasuryTestScript(0xa1);
    const BlockHash prev(uint256S("03"));
    const std::vector<std::vector<CTxOut>> invalid{
        {}, {CTxOut(Amount::zero(), a)}, {CTxOut(Amount::zero(), a),
                                           CTxOut(Amount::zero(), a)}};
    for (const std::vector<CTxOut> &slate : invalid) {
        TreasuryContenderCache cache;
        BOOST_CHECK(!cache.add(prev, 1, slate));
        BOOST_CHECK(!cache.setWinner(prev, 1, slate));
        std::vector<TreasuryContenderId> pollable;
        cache.setTally(prev, 1, {{slate, 100}}, 8, pollable);
        BOOST_CHECK(pollable.empty());
        std::vector<CTxOut> winner;
        BOOST_CHECK(!cache.getWinner(prev, winner));
        BOOST_CHECK(
            ScaleTreasuryOutputs(slate, 1'000'000 * SATOSHI, 546 * SATOSHI)
                .empty());
    }
}

// The builder and the policy run the same split: a coinbase paying
// ScaleTreasuryOutputs of the share passes TreasuryPolicy for any slate and
// any share basis R, including R below the subsidy; an atom less does not.
BOOST_FIXTURE_TEST_CASE(treasury_scaled_outputs_pass_the_policy,
                        AvalancheTestChain100Setup) {
    gArgs.ForceSetArg("-avalanchetreasury", "1");
    ChainstateManager &chainman = *Assert(m_node.chainman);
    Chainstate &active_chainstate = chainman.ActiveChainstate();
    const Consensus::Params &consensusParams = Params().GetConsensus();
    CBlockIndex *chaintip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    const Amount subsidy = GetBlockSubsidy(chaintip);
    const Amount dust = 546 * SATOSHI;

    auto proof = buildRandomProof(active_chainstate, MIN_VALID_PROOF_SCORE);
    m_node.avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
        BOOST_CHECK(pm.registerProof(proof));
        for (NodeId n = 0; n < 8; n++) {
            BOOST_CHECK(pm.addNode(n, proof->getId(),
                                   DEFAULT_AVALANCHE_MAX_ELEMENT_POLL));
        }
    });
    BOOST_REQUIRE(m_node.avalanche->isQuorumEstablished());

    const BlockHash blockHash(uint256S("04"));
    CBlockIndex blockIdx;
    blockIdx.phashBlock = &blockHash;
    blockIdx.nHeight = chaintip->nHeight + 1;
    blockIdx.pprev = chaintip;
    const CScript minerScript = CScript() << OP_TRUE;

    FastRandomContext rng(/*fDeterministic=*/true);
    for (int round = 0; round < 200; ++round) {
        const size_t count = 1 + rng.randrange(MAX_TREASURY_OUTPUTS);
        std::vector<CTxOut> slate;
        for (size_t i = 0; i < count; ++i) {
            // Mostly balanced slates, some with tiny outputs.
            const int64_t value = rng.randbool()
                                      ? 1 + int64_t(rng.randrange(1'000'000))
                                      : 1 + int64_t(rng.randrange(10));
            slate.emplace_back(value * SATOSHI,
                               TreasuryTestScript(uint8_t(i)));
        }
        BOOST_REQUIRE(m_node.avalanche->setTreasuryRewardWinner(chaintip,
                                                                 slate));
        // R from a few atoms to twice the subsidy.
        const Amount R =
            round % 4 == 0
                ? int64_t(rng.randrange(4 * 546 * MAX_TREASURY_OUTPUTS)) *
                      SATOSHI
                : int64_t(rng.randrange(uint64_t(2 * subsidy / SATOSHI))) *
                      SATOSHI;
        const Amount share = GetTreasuryRewardsAmount(R);
        const std::vector<CTxOut> paid =
            ScaleTreasuryOutputs(slate, share, dust);
        BOOST_CHECK(paid == ScaleTreasuryOutputs(slate, share, dust));

        Amount total = Amount::zero();
        for (const CTxOut &out : paid) {
            BOOST_CHECK(out.nValue >= dust);
            total += out.nValue;
        }
        BOOST_CHECK(paid.empty() ? share < int64_t(count) * dust
                                 : total == share);

        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(R - total, minerScript);
        for (const CTxOut &out : paid) {
            cb.vout.push_back(out);
        }
        CBlock block;
        block.vtx.push_back(MakeTransactionRef(cb));
        BlockPolicyValidationState state;
        BOOST_CHECK(TreasuryPolicy(*m_node.avalanche, consensusParams,
                                   blockIdx, block, R)(state));

        if (!paid.empty()) {
            const size_t shorted = 1 + rng.randrange(paid.size());
            cb.vout[shorted].nValue -= SATOSHI;
            cb.vout[0].nValue += SATOSHI;
            CBlock shortBlock;
            shortBlock.vtx.push_back(MakeTransactionRef(cb));
            BlockPolicyValidationState shortState;
            BOOST_CHECK(!TreasuryPolicy(*m_node.avalanche, consensusParams,
                                        blockIdx, shortBlock, R)(shortState));
        }
    }
    gArgs.ClearForcedArg("-avalanchetreasury");
}

BOOST_AUTO_TEST_SUITE_END()

