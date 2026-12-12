// Copyright (c) 2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <config.h>
#include <dbwrapper.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <logging.h>
#include <lotus_v2/commitment.h>
#include <node/blockstorage.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <undo.h>
#include <univalue.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>

struct CoinStatsIndexTestAccess {
    template <typename Check>
    static void CheckLoggingFailures(TestingSetup &fixture, Check check) {
        CoinStatsIndex index{interfaces::MakeChain(fixture.m_node, Params()),
                             1 << 20, true};
        BOOST_REQUIRE(index.Init());
        // Real deserialization failure through CustomInit; the unrelated key
        // subsequently ensures an absent V2 format marker is not a new DB.
        index.m_db->Write(uint8_t{'M'}, uint8_t{1});
        check(
            "coinstats_state_read_failed",
            "CustomInit: Cannot read current coinstatsindex state; index may be corrupted",
            [&] { return index.CustomInit(std::nullopt); }, false);
        index.m_db->Erase(uint8_t{'M'});
        index.m_db->Erase(uint8_t{'V'});
        index.m_db->Write(uint8_t{'X'}, uint8_t{1});
        check(
            "coinstats_native_accounting_format_missing",
            "CustomInit: Native coinstats index predates paid-lifetime/expiry accounting; restart with -reindex to rebuild it",
            [&] { return index.CustomInit(std::nullopt); }, false);
        index.m_db->Write(uint8_t{'V'}, uint32_t{0xffffffffU});
        check(
            "coinstats_native_format_unsupported",
            "CustomInit: Unsupported native coinstats index version 4294967295; restart with -reindex to rebuild it",
            [&] { return index.CustomInit(std::nullopt); }, true);
        // Restoring the known format keeps the pre-existing success path.
        index.m_db->Write(uint8_t{'V'}, uint32_t{4});
        BOOST_CHECK(index.CustomInit(std::nullopt));
        index.Stop();
    }
};

BOOST_AUTO_TEST_SUITE(coinstatsindex_tests)

static void IndexWaitSynced(BaseIndex &index) {
    // Allow the CoinStatsIndex to catch up with the block index that is syncing
    // in a background thread.
    const auto timeout = GetTime<std::chrono::seconds>() + 120s;
    while (!index.BlockUntilSyncedToCurrentChain()) {
        BOOST_REQUIRE(timeout > GetTime<std::chrono::milliseconds>());
        UninterruptibleSleep(100ms);
    }
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_initial_sync, TestChain100Setup) {
    CoinStatsIndex coin_stats_index{interfaces::MakeChain(m_node, Params()),
                                    1 << 20, true};
    BOOST_REQUIRE(coin_stats_index.Init());

    const CBlockIndex *block_index;
    {
        LOCK(cs_main);
        block_index = m_node.chainman->ActiveTip();
    }

    // CoinStatsIndex should not be found before it is started.
    BOOST_CHECK(!coin_stats_index.LookUpStats(block_index));

    // BlockUntilSyncedToCurrentChain should return false before CoinStatsIndex
    // is started.
    BOOST_CHECK(!coin_stats_index.BlockUntilSyncedToCurrentChain());

    BOOST_REQUIRE(coin_stats_index.StartBackgroundSync());

    IndexWaitSynced(coin_stats_index);

    // Check that CoinStatsIndex works for genesis block.
    const CBlockIndex *genesis_block_index;
    {
        LOCK(cs_main);
        genesis_block_index = m_node.chainman->ActiveChain().Genesis();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(genesis_block_index));

    // Check that CoinStatsIndex updates with new blocks.
    BOOST_CHECK(coin_stats_index.LookUpStats(block_index));

    const CScript script_pub_key{
        CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    std::vector<CMutableTransaction> noTxns;
    CreateAndProcessBlock(noTxns, script_pub_key);

    // Let the CoinStatsIndex to catch up again.
    BOOST_CHECK(coin_stats_index.BlockUntilSyncedToCurrentChain());

    const CBlockIndex *new_block_index;
    {
        LOCK(cs_main);
        new_block_index = m_node.chainman->ActiveTip();
    }
    BOOST_CHECK(coin_stats_index.LookUpStats(new_block_index));

    BOOST_CHECK(block_index != new_block_index);

    // It is not safe to stop and destroy the index until it finishes handling
    // the last BlockConnected notification. The
    // BlockUntilSyncedToCurrentChain() call above is sufficient to ensure this,
    // but the SyncWithValidationInterfaceQueue() call below is also needed to
    // ensure TSAN always sees the test thread waiting for the notification
    // thread, and avoid potential false positive reports.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // Shutdown sequence (c.f. Shutdown() in init.cpp)
    coin_stats_index.Stop();
}

// Test shutdown between BlockConnected and ChainStateFlushed notifications,
// make sure index is not corrupted and is able to reload.
// The genesis block issues nothing: its coinbase claims nothing and the block
// is never connected. The index must not count a subsidy for it, on the
// launch rules or on regtest's development rules.
static void CheckGenesisIssuesNothing(TestChain100Setup &setup) {
    CoinStatsIndex index{interfaces::MakeChain(setup.m_node, Params()), 1 << 20,
                         true};
    BOOST_REQUIRE(index.Init());
    BOOST_REQUIRE(index.StartBackgroundSync());
    IndexWaitSynced(index);
    const CBlockIndex *genesis = WITH_LOCK(
        cs_main, return setup.m_node.chainman->ActiveChain().Genesis());
    BOOST_CHECK(GetBlockSubsidy(nullptr, Params().GetConsensus()) ==
                Amount::zero());
    const auto stats = index.LookUpStats(genesis);
    BOOST_REQUIRE(stats);
    BOOST_CHECK(stats->total_subsidy == AmountTotal{});
    BOOST_CHECK(stats->total_unspendable_amount == AmountTotal{});
    BOOST_CHECK(stats->total_unspendables_genesis_block == AmountTotal{});
    index.Stop();
}

struct LaunchRulesChain100Setup : TestChain100Setup {
    LaunchRulesChain100Setup()
        : TestChain100Setup(ChainType::REGTEST, {"-regtestlaunchissuance"}) {}
};

BOOST_FIXTURE_TEST_CASE(genesis_issues_nothing_on_the_launch_rules,
                        LaunchRulesChain100Setup) {
    CheckGenesisIssuesNothing(*this);
}

BOOST_FIXTURE_TEST_CASE(genesis_issues_nothing_on_the_development_rules,
                        TestChain100Setup) {
    CheckGenesisIssuesNothing(*this);
}

BOOST_FIXTURE_TEST_CASE(coinstatsindex_unclean_shutdown, TestChain100Setup) {
    Chainstate &chainstate = Assert(m_node.chainman)->ActiveChainstate();
    const Config &config = m_node.chainman->GetConfig();
    {
        CoinStatsIndex index{interfaces::MakeChain(m_node, Params()), 1 << 20};
        BOOST_REQUIRE(index.Init());
        BOOST_REQUIRE(index.StartBackgroundSync());
        IndexWaitSynced(index);
        std::shared_ptr<const CBlock> new_block;
        CBlockIndex *new_block_index = nullptr;
        {
            const CScript script_pub_key{
                CScript() << ToByteVector(coinbaseKey.GetPubKey())
                          << OP_CHECKSIG};
            const CBlock block =
                this->CreateBlock({}, script_pub_key, chainstate);

            new_block = std::make_shared<CBlock>(block);

            LOCK(cs_main);
            BlockValidationState state;
            BlockValidationOptions options{config};
            BOOST_CHECK(CheckBlock(
                block, state, config.GetChainParams().GetConsensus(), options));
            BOOST_CHECK(m_node.chainman->AcceptBlock(new_block, state, true,
                                                     nullptr, nullptr, true));

            // Get the block index (not returned by AcceptBlock since D2127)
            auto it{m_node.chainman->m_blockman.m_block_index.find(
                new_block->GetHash())};
            if (it != m_node.chainman->m_blockman.m_block_index.end()) {
                new_block_index = &(it->second);
            }

            CCoinsViewCache view(&chainstate.CoinsTip());
            BOOST_CHECK(chainstate.ConnectBlock(block, state, new_block_index,
                                                view, options));
        }
        // Send block connected notification, then stop the index without
        // sending a chainstate flushed notification. Prior to #24138, this
        // would cause the index to be corrupted and fail to reload.
        ValidationInterfaceTest::BlockConnected(ChainstateRole::NORMAL, index,
                                                new_block, new_block_index);
        index.Stop();
    }

    {
        CoinStatsIndex index{interfaces::MakeChain(m_node, Params()), 1 << 20};
        BOOST_REQUIRE(index.Init());
        // Make sure the index can be loaded.
        BOOST_REQUIRE(index.StartBackgroundSync());
        index.Stop();
    }
}

BOOST_FIXTURE_TEST_CASE(logging_native_format_and_state_failures,
                        TestingSetup) {
    struct ScopedFormat {
        BCLog::LogFormat previous{LogInstance().m_log_format};
        ScopedFormat() {
            LogInstance().Flush();
            LogInstance().m_log_format = BCLog::LogFormat::JSON;
        }
        ~ScopedFormat() {
            LogInstance().Flush();
            LogInstance().m_log_format = previous;
        }
    } format;
    const auto check = [](const char *event, const char *expected_message,
                          auto operation, bool has_version) {
        std::string captured;
        {
            DebugLogHelper helper(event, [&](const std::string *line) {
                if (line) captured = *line;
                return false; // Inspect JSON only after the logger Flush.
            });
            BOOST_CHECK(!operation());
        }
        UniValue row;
        BOOST_REQUIRE(!captured.empty());
        BOOST_REQUIRE(row.read(captured));
        BOOST_CHECK_EQUAL(row["event"].get_str(), event);
        BOOST_CHECK_EQUAL(row["level"].get_str(), "error");
        BOOST_CHECK_EQUAL(row["source_function"].get_str(), "CustomInit");
        BOOST_CHECK_EQUAL(row["message"].get_str(), expected_message);
        BOOST_CHECK(row["fields_truncated"].isNull());
        if (has_version) {
            BOOST_REQUIRE(row["version"].isNum());
            BOOST_CHECK_EQUAL(row["version"].getInt<int64_t>(),
                              int64_t{4294967295});
        }
        if (std::string{event} == "coinstats_state_read_failed") {
            BOOST_CHECK_EQUAL(row["name"].get_str(), "coinstatsindex");
        }
    };
    CoinStatsIndexTestAccess::CheckLoggingFailures(*this, check);
}

BOOST_AUTO_TEST_SUITE_END()
