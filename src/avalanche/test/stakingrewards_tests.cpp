// Copyright (c) 2023 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_outputs.h>
#include <avalanche/avalanche.h>
#include <avalanche/peermanager.h>
#include <avalanche/processor.h>
#include <avalanche/stakecontender.h>
#include <avalanche/test/util.h>
#include <avalanche/treasury.h>
#include <chainparams.h>
#include <common/args.h>
#include <config.h>
#include <consensus/validation.h>
#include <net_processing.h>
#include <lotus_v2/address.h>
#include <node/miner.h>
#include <node/mining_pool.h>
#include <policy/block/parkingpolicy.h>
#include <policy/block/stakingrewards.h>
#include <policy/block/treasury.h>
#include <pow/pow.h>
#include <util/chaintype.h>
#include <validation.h>

#include <test/util/blockindex.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>

using namespace avalanche;

struct StakingRewardsActivationTestingSetup : public TestingSetup {
    void checkStakingRewardsActivation(const ChainType chain_type,
                                       const bool expectActivation) {
        SelectParams(chain_type);
        const Consensus::Params &params = Params().GetConsensus();

        BOOST_CHECK(!IsStakingRewardsActivated(params, nullptr));

        // Staking rewards are controlled by the network default and explicit
        // runtime override; there is no longer a height activation boundary.
        CBlockIndex block;
        for (const int height : {0, 1, std::numeric_limits<int>::max()}) {
            block.nHeight = height;
            BOOST_CHECK_EQUAL(IsStakingRewardsActivated(params, &block),
                              expectActivation);
        }
        for (const bool enabled : {false, true}) {
            gArgs.ForceSetArg("-avalanchestakingrewards", enabled ? "1" : "0");
            BOOST_CHECK(!IsStakingRewardsActivated(params, nullptr));
            BOOST_CHECK_EQUAL(IsStakingRewardsActivated(params, &block), enabled);
        }
        gArgs.ClearForcedArg("-avalanchestakingrewards");
    }
};

BOOST_AUTO_TEST_SUITE(stakingrewards_tests)

BOOST_FIXTURE_TEST_CASE(isstakingrewardsactivated,
                        StakingRewardsActivationTestingSetup) {
    checkStakingRewardsActivation(ChainType::REGTEST, false);
    checkStakingRewardsActivation(ChainType::TESTNET, true);
    checkStakingRewardsActivation(ChainType::MAIN, true);
}

BOOST_FIXTURE_TEST_CASE(staking_rewards_amount_is_25_percent, BasicTestingSetup) {
    BOOST_CHECK_EQUAL(GetStakingRewardsAmount(Amount::zero()), Amount::zero());
    BOOST_CHECK_EQUAL(GetStakingRewardsAmount(100 * COIN), 25 * COIN);
    BOOST_CHECK_EQUAL(GetStakingRewardsAmount(260 * COIN), 65 * COIN);
}

BOOST_FIXTURE_TEST_CASE(stakecontender_computeid, TestChain100Setup) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const CBlockIndex *chaintip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());

    ProofId proofid1 = ProofId::fromHex(
        "979dbc3b1351ee12f91f537e04e61fdf93a73d5ebfc317bccd12643b8be87b02");
    BOOST_CHECK_EQUAL(
        "9b64e8669b7611bfd62faaf7c8fcdc1d17cf2e4cb0d5ee6716bcf3d166886729",
        StakeContenderId(chaintip->GetAncestor(0)->GetBlockHash(), proofid1)
            .ToString());

    // Keep the identity vector independent of mined fixture header changes.
    // Independent SHA256d over the explicit LE block/proof bytes.
    const BlockHash other_block{uint256S("0101010101010101010101010101010101010101010101010101010101010101")};
    // Different prevblock should give different hash
    BOOST_CHECK_EQUAL(
        "0739e297f2c71bcb78a28a4043ca095f15125cf12db4829a4434bc5f9d66149e",
        StakeContenderId(other_block, proofid1).ToString());

    // So should a different proof id
    ProofId proofid2 = ProofId::fromHex(
        "e01bac293ed39e8d5e06214e7fe0bceb9646ef253ce501dcd7a475f802ab07f1");
    BOOST_CHECK_EQUAL(
        "e2689332e48406a5bd0da4202a4c39b4c37092131d165380ada3a46709cc0c82",
        StakeContenderId(other_block, proofid2).ToString());
}

// The built-in miner and the built-in pool in both states of the network.
// Without an Avalanche quorum the miner keeps the stakers' quarter and pays
// the treasury's quarter to the default slate. With a quorum and a winner
// the coinbase is half the miner's, a quarter the staker's and a quarter the
// treasury's, at whatever slate the stakers voted.
BOOST_FIXTURE_TEST_CASE(staking_rewards_policy_and_coinbase_split,
                        AvalancheTestChain100Setup) {
    gArgs.ForceSetArg("-avalanchestakingrewards", "1");
    gArgs.ForceSetArg("-avalanchetreasury", "1");

    ChainstateManager &chainman = *Assert(m_node.chainman);
    Chainstate &active_chainstate = chainman.ActiveChainstate();
    const Consensus::Params &consensusParams = Params().GetConsensus();
    CBlockIndex *chaintip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());

    const auto key_program = [](uint8_t fill) {
        lotus::v2::Hash32 hash;
        hash.fill(fill);
        const auto program = lotus::v2::KeyHashProgram(hash);
        return CScript(program.begin(), program.end());
    };
    const CScript minerScript = key_program(0x33);
    const CScript stakerScript = key_program(0x11);
    const CScript votedTreasury = key_program(0x22);
    BOOST_REQUIRE_EQUAL(consensusParams.defaultTreasuryOutputs.size(), 1U);
    const CScript defaultTreasury =
        consensusParams.defaultTreasuryOutputs[0].first;
    const CTxOut minerPayout = V0LeafOutput(Amount::zero(), minerScript);

    const BlockHash dummyBlockHash(uint256S("01"));
    CBlockIndex blockIdx;
    blockIdx.phashBlock = &dummyBlockHash;
    blockIdx.nHeight = chaintip->nHeight + 1;
    blockIdx.pprev = chaintip;
    const auto policies_accept = [&](const CBlock &block) {
        const Amount claim = block.vtx[0]->GetValueOut();
        BlockPolicyValidationState stakingState, treasuryState;
        StakingRewardsPolicy staking(*m_node.avalanche, consensusParams,
                                     blockIdx, block, claim);
        TreasuryPolicy treasury(*m_node.avalanche, consensusParams, blockIdx,
                                block);
        return staking(stakingState) && treasury(treasuryState);
    };
    const auto new_template = [&] {
        auto tmpl =
            node::BlockAssembler(GetConfig(), active_chainstate,
                                 m_node.mempool.get(), m_node.avalanche.get())
                .CreateNewBlock(minerPayout);
        BOOST_REQUIRE(tmpl != nullptr);
        return tmpl;
    };
    const auto paid_to = [](const CTransaction &tx, const CScript &script) {
        Amount paid = Amount::zero();
        for (const CTxOut &out : tx.vout) {
            if (CoinbaseOutputPaysScript(out, script)) {
                paid += out.nValue;
            }
        }
        return paid;
    };

    // The winners are known before the quorum is: they change nothing yet.
    BOOST_CHECK(m_node.avalanche->setStakingRewardWinners(
        chaintip, std::vector<CScript>{stakerScript}));
    BOOST_CHECK(m_node.avalanche->setTreasuryRewardWinner(
        chaintip->GetBlockHash(),
        std::vector<CTxOut>{CTxOut(SATOSHI, votedTreasury)}));

    // 1. No quorum: 75% miner, 25% default treasury.
    BOOST_CHECK(!m_node.avalanche->isQuorumEstablished());
    const auto noQuorum = new_template();
    Amount claim;
    {
        const CTransaction &cb = *noQuorum->block.vtx[0];
        claim = cb.GetValueOut();
        BOOST_CHECK(claim > Amount::zero());
        BOOST_REQUIRE_EQUAL(cb.vout.size(), 2U);
        BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), (25 * claim) / 100);
        BOOST_CHECK_EQUAL(paid_to(cb, minerScript),
                          claim - (25 * claim) / 100);
        BOOST_CHECK_EQUAL(paid_to(cb, stakerScript), Amount::zero());
        BOOST_CHECK_EQUAL(paid_to(cb, votedTreasury), Amount::zero());
        // A node without a quorum enforces nothing, whatever the block pays.
        BOOST_CHECK(policies_accept(noQuorum->block));
    }

    // The pool in the same state: its fee is 5% of the miners' 75%, paid to
    // the pool's fee destination. By default that is the same address as the
    // default treasury, in an output of its own.
    const auto pool_job = [&](const ArgsManager &args) {
        node::MiningPoolManager pool;
        pool.Configure(args, GetConfig());
        lotus::v2::node::PoolJob job;
        pool.GetMiningJobJSON(GetConfig(), m_node, "default", &job);
        return job;
    };
    const std::string poolAddress = lotus::v2::EncodeKeyHashAddress(
        lotus::v2::AddressNetwork::REGTEST, [] {
            lotus::v2::Hash32 hash;
            hash.fill(0x44);
            return hash;
        }());
    const CScript poolScript = key_program(0x44);
    ArgsManager poolArgs;
    poolArgs.ForceSetArg("-pooladdress", poolAddress);
    {
        const auto job = pool_job(poolArgs);
        const CTransaction &cb = *job.coinbase_tx;
        const Amount total = cb.GetValueOut();
        BOOST_CHECK_EQUAL(total, job.block_reward);
        const Amount treasury = (25 * total) / 100;
        const Amount fee = (5 * (total - treasury)) / 100;
        BOOST_CHECK_EQUAL(job.operator_fee_bps, 500);
        BOOST_CHECK_EQUAL(job.operator_commission, fee);
        BOOST_REQUIRE_EQUAL(cb.vout.size(), 3U);
        BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), treasury + fee);
        // Nothing is lost to rounding: the workers get the rest.
        BOOST_CHECK_EQUAL(paid_to(cb, poolScript), total - treasury - fee);
    }

    // 2. Establish the quorum.
    auto proof = buildRandomProof(active_chainstate, MIN_VALID_PROOF_SCORE);
    m_node.avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
        BOOST_CHECK(pm.registerProof(proof));
        for (NodeId n = 0; n < 8; n++) {
            BOOST_CHECK(pm.addNode(n, proof->getId(),
                                   DEFAULT_AVALANCHE_MAX_ELEMENT_POLL));
        }
    });
    BOOST_CHECK(m_node.avalanche->isQuorumEstablished());

    // 3. Quorum and winners: 50% miner, 25% staker, 25% voted treasury.
    const auto withQuorum = new_template();
    {
        const CTransaction &cb = *withQuorum->block.vtx[0];
        BOOST_CHECK_EQUAL(cb.GetValueOut(), claim);
        BOOST_REQUIRE_EQUAL(cb.vout.size(), 3U);
        BOOST_CHECK_EQUAL(paid_to(cb, stakerScript), (25 * claim) / 100);
        BOOST_CHECK_EQUAL(paid_to(cb, votedTreasury), (25 * claim) / 100);
        BOOST_CHECK_EQUAL(paid_to(cb, minerScript),
                          claim - 2 * ((25 * claim) / 100));
        BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), Amount::zero());
        BOOST_CHECK(policies_accept(withQuorum->block));
        // The block built before the quorum no longer passes.
        BOOST_CHECK(!policies_accept(noQuorum->block));
    }

    // The pool with a quorum: the fee is 5% of the miners' 50% and still
    // goes to the pool's fee destination, though the treasury's moved.
    {
        const auto job = pool_job(poolArgs);
        const CTransaction &cb = *job.coinbase_tx;
        const Amount total = cb.GetValueOut();
        const Amount quarter = (25 * total) / 100;
        const Amount fee = (5 * (total - 2 * quarter)) / 100;
        BOOST_CHECK_EQUAL(job.operator_commission, fee);
        BOOST_REQUIRE_EQUAL(cb.vout.size(), 4U);
        BOOST_CHECK_EQUAL(paid_to(cb, stakerScript), quarter);
        BOOST_CHECK_EQUAL(paid_to(cb, votedTreasury), quarter);
        BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), fee);
        BOOST_CHECK_EQUAL(paid_to(cb, poolScript), total - 2 * quarter - fee);
        CBlock block;
        block.vtx.push_back(job.coinbase_tx);
        BOOST_CHECK(policies_accept(block));
    }
    // A miner's message in a coinbase full of payouts takes room from the
    // workers alone: staker, treasury and pool fee are paid as without it.
    {
        namespace pool_ns = lotus::v2::node;
        pool_ns::PoolUnpaidState owed;
        for (int i = 0; i < 230; ++i) {
            pool_ns::PoolPayee payee{};
            payee.fill(0x77);
            payee[0] = uint8_t(i);
            pool_ns::AddPoolShare(owed.unpaid, 0, payee, 1'000'000);
        }
        const fs::path path =
            m_args.GetDataDirBase() / "pool_unpaid_with_message.dat";
        BOOST_REQUIRE(pool_ns::WritePoolUnpaid(
            path, GetConfig().GetChainParams().DiskMagic(), owed));
        node::MiningPoolManager pool;
        pool.Configure(poolArgs, GetConfig(), path);
        const std::string message(pool_ns::POOL_MAX_MESSAGE_BYTES, 'm');
        pool_ns::PoolJob full, with;
        pool.GetMiningJobJSON(GetConfig(), m_node, "default", &full);
        const UniValue reply = pool.GetMiningJobJSON(
            GetConfig(), m_node, "default", &with, nullptr, message);
        BOOST_CHECK(reply.find_value("message_included").get_bool());
        BOOST_CHECK_LT(with.coinbase_tx->vout.size(),
                       full.coinbase_tx->vout.size());
        BOOST_CHECK_LE(full.coinbase_tx->vout.size() -
                           with.coinbase_tx->vout.size(),
                       23U);
        for (const pool_ns::PoolJob &job : {full, with}) {
            const CTransaction &cb = *job.coinbase_tx;
            BOOST_CHECK_LE(::GetSerializeSize(cb),
                           lotus::v2::MAX_COINBASE_BYTES);
            const Amount total = cb.GetValueOut();
            BOOST_CHECK_EQUAL(total, job.block_reward);
            const Amount quarter = (25 * total) / 100;
            const Amount fee = (5 * (total - 2 * quarter)) / 100;
            BOOST_CHECK_EQUAL(job.operator_commission, fee);
            BOOST_CHECK_EQUAL(job.worker_reward, total - 2 * quarter - fee);
            BOOST_CHECK_EQUAL(paid_to(cb, stakerScript), quarter);
            BOOST_CHECK_EQUAL(paid_to(cb, votedTreasury), quarter);
            BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), fee);
            CBlock block;
            block.vtx.push_back(job.coinbase_tx);
            BOOST_CHECK(policies_accept(block));
        }
        BOOST_CHECK_EQUAL(with.block_reward, full.block_reward);
    }
    // An operator sets their own fee and destination.
    {
        const CScript feeScript = key_program(0x66);
        lotus::v2::Hash32 feeHash;
        feeHash.fill(0x66);
        poolArgs.ForceSetArg("-poolfeepercent", "2.5");
        poolArgs.ForceSetArg(
            "-poolfeeaddress",
            lotus::v2::EncodeKeyHashAddress(lotus::v2::AddressNetwork::REGTEST,
                                            feeHash));
        const auto job = pool_job(poolArgs);
        const CTransaction &cb = *job.coinbase_tx;
        const Amount total = cb.GetValueOut();
        const Amount quarter = (25 * total) / 100;
        const Amount fee = (25 * (total - 2 * quarter)) / 1000;
        BOOST_CHECK_EQUAL(paid_to(cb, feeScript), fee);
        BOOST_CHECK_EQUAL(paid_to(cb, defaultTreasury), Amount::zero());
        BOOST_CHECK_EQUAL(paid_to(cb, votedTreasury), quarter);
        BOOST_CHECK_EQUAL(paid_to(cb, poolScript), total - 2 * quarter - fee);
    }

    // 4. A block that pays neither is parked by a node that has a quorum.
    {
        CBlock badBlock = CreateBlock({}, CScript() << OP_TRUE,
                                      active_chainstate);
        auto sharedBadBlock = std::make_shared<const CBlock>(badBlock);
        BOOST_CHECK(chainman.ProcessNewBlock(sharedBadBlock, true, true,
                                             /*new_block=*/nullptr,
                                             m_node.avalanche.get()));
        CBlockIndex *pindexBad = WITH_LOCK(
            cs_main,
            return chainman.m_blockman.LookupBlockIndex(badBlock.GetHash()));
        BOOST_REQUIRE(pindexBad != nullptr);
        WITH_LOCK(cs_main, BOOST_CHECK(pindexBad->nStatus.isOnParkedChain()));
        WITH_LOCK(cs_main, BOOST_CHECK(chainman.ActiveTip() == chaintip));

        WITH_LOCK(cs_main, active_chainstate.UnparkBlock(pindexBad));
        WITH_LOCK(cs_main, BOOST_CHECK(!pindexBad->nStatus.isOnParkedChain()));
    }

    gArgs.ClearForcedArg("-avalanchestakingrewards");
    gArgs.ClearForcedArg("-avalanchetreasury");
}

BOOST_AUTO_TEST_SUITE_END()
