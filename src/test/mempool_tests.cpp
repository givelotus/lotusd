// Copyright (c) 2011-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_outputs.h>
#include <txmempool.h>
#include <test/util/logging.h>
#include <node/snapshot.h>

#include <chainparams.h>
#include <common/args.h>
#include <common/system.h>
#include <mempool_args.h>
#include <consensus/tx_verify.h>
#include <kernel/disconnected_transactions.h>
#include <kernel/mempool_entry.h>
#include <logging.h>
#include <policy/settings.h>
#include <reverse_iterator.h>
#include <univalue.h>
#include <util/time.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <future>
#include <future>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(mempool_tests, TestingSetup)

static constexpr auto REMOVAL_REASON_DUMMY = MemPoolRemovalReason::CONFLICT;

static CTransactionRef RelaySuffixTx(uint32_t tag) {
    CMutableTransaction tx;
    tx.vin.emplace_back(TxId{uint256::ONE}, tag, CScript() << OP_TRUE);
    tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
    return MakeTransactionRef(tx);
}

BOOST_AUTO_TEST_CASE(relay_admission_suffix_initial_incremental_and_metadata) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{}};
    LOCK2(cs_main, pool.cs);
    const auto empty = pool.ReadRelayAdmissionsAfter(0);
    BOOST_CHECK_EQUAL(empty.watermark, 0U);
    BOOST_CHECK(empty.entries.empty());
    BOOST_CHECK_THROW(pool.ReadRelayAdmissionsAfter(1), std::invalid_argument);

    TestMemPoolEntryHelper helper;
    const auto first = helper.Fee(100 * SATOSHI).FromTx(RelaySuffixTx(1));
    const auto second = helper.Fee(200 * SATOSHI).FromTx(RelaySuffixTx(2));
    pool.addUnchecked(first);
    const auto first_read = pool.ReadRelayAdmissionsAfter(0);
    BOOST_REQUIRE_EQUAL(first_read.entries.size(), 1U);
    BOOST_CHECK_EQUAL(first_read.watermark, first->GetEntryId());
    BOOST_CHECK(first_read.entries[0].txid == first->GetTx().GetId());
    BOOST_CHECK(first_read.entries[0].fee == 100 * SATOSHI);
    BOOST_CHECK_EQUAL(first_read.entries[0].vsize, first->GetTxSize());
    pool.addUnchecked(second);
    const auto suffix = pool.ReadRelayAdmissionsAfter(first_read.watermark);
    BOOST_REQUIRE_EQUAL(suffix.entries.size(), 1U);
    BOOST_CHECK_EQUAL(suffix.watermark, second->GetEntryId());
    BOOST_CHECK(suffix.entries[0].txid == second->GetTx().GetId());
    BOOST_CHECK_EQUAL(suffix.entries[0].entry_id, second->GetEntryId());
    const auto all = pool.ReadRelayAdmissionsAfter(0);
    BOOST_REQUIRE_EQUAL(all.entries.size(), 2U);
    BOOST_CHECK_EQUAL(all.entries[0].entry_id, first->GetEntryId());
    BOOST_CHECK_EQUAL(all.entries[1].entry_id, second->GetEntryId());

    pool.PrioritiseTransaction(first->GetTx().GetId(), 999 * SATOSHI);
    const auto reprioritised = pool.ReadRelayAdmissionsAfter(0);
    BOOST_REQUIRE_EQUAL(reprioritised.entries.size(), 2U);
    // Existing relay filters base fee, not its mutable prioritisation delta.
    const auto info = pool.info(first->GetTx().GetId());
    BOOST_CHECK(reprioritised.entries[0].fee == info.fee);
    BOOST_CHECK(info.nFeeDelta == 999 * SATOSHI);
    BOOST_CHECK_EQUAL(reprioritised.entries[0].vsize, info.vsize);
    const auto unchanged = pool.ReadRelayAdmissionsAfter(suffix.watermark);
    BOOST_CHECK(unchanged.entries.empty());
    BOOST_CHECK_EQUAL(unchanged.watermark, suffix.watermark);
}

BOOST_AUTO_TEST_CASE(relay_admission_suffix_removed_gaps_clear_and_readd) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{}};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper helper;
    const auto first_tx = RelaySuffixTx(10);
    const auto first = helper.Fee(100 * SATOSHI).FromTx(first_tx);
    pool.addUnchecked(first);
    const auto original = pool.ReadRelayAdmissionsAfter(0);
    const auto second_tx = RelaySuffixTx(11);
    const auto second = helper.Fee(200 * SATOSHI).FromTx(second_tx);
    pool.addUnchecked(second);
    const uint64_t removed_id = second->GetEntryId();
    pool.removeRecursive(*second_tx, REMOVAL_REASON_DUMMY);
    // The allocated upper ID is now a permanent gap, not an unpublished
    // reservation. The watermark must advance even with an empty live suffix.
    const auto gap = pool.ReadRelayAdmissionsAfter(original.watermark);
    BOOST_CHECK(gap.entries.empty());
    BOOST_CHECK_EQUAL(gap.watermark, removed_id);
    pool.clear();
    const auto cleared = pool.ReadRelayAdmissionsAfter(0);
    BOOST_CHECK(cleared.entries.empty());
    BOOST_CHECK_EQUAL(cleared.watermark, removed_id);

    const auto replacement = helper.Fee(700 * SATOSHI).FromTx(first_tx);
    pool.addUnchecked(replacement);
    const auto readded = pool.ReadRelayAdmissionsAfter(gap.watermark);
    BOOST_REQUIRE_EQUAL(readded.entries.size(), 1U);
    BOOST_CHECK_GT(readded.entries[0].entry_id, removed_id);
    BOOST_CHECK_EQUAL(readded.watermark, replacement->GetEntryId());
    BOOST_CHECK(readded.entries[0].txid == first_tx->GetId());
    BOOST_CHECK(readded.entries[0].fee == 700 * SATOSHI);
    // An old cursor inside the removed-ID gap still finds the new admission.
    const auto from_gap = pool.ReadRelayAdmissionsAfter(removed_id - 1);
    BOOST_REQUIRE_EQUAL(from_gap.entries.size(), 1U);
    BOOST_CHECK_EQUAL(from_gap.entries[0].entry_id, replacement->GetEntryId());
    // Copied facts survive removal/clear and cannot alias the new incarnation.
    BOOST_REQUIRE_EQUAL(original.entries.size(), 1U);
    BOOST_CHECK(original.entries[0].fee == 100 * SATOSHI);
    BOOST_CHECK_EQUAL(original.entries[0].entry_id, first->GetEntryId());
    BOOST_CHECK_THROW(pool.ReadRelayAdmissionsAfter(readded.watermark + 1),
                      std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(relay_admission_suffix_seeks_past_existing_prefix) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{}};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper helper;
    constexpr uint32_t prefix_size = 4096;
    {
        CTxMemPool::ScopedSnapshotDefer defer(pool);
        for (uint32_t i = 0; i < prefix_size; ++i) {
            pool.addUnchecked(helper.Fee(SATOSHI).FromTx(RelaySuffixTx(i)));
        }
    }
    const auto prefix = pool.ReadRelayAdmissionsAfter(0);
    BOOST_REQUIRE_EQUAL(prefix.entries.size(), prefix_size);
    const auto first = helper.Fee(10 * SATOSHI).FromTx(RelaySuffixTx(prefix_size));
    const auto second = helper.Fee(20 * SATOSHI).FromTx(RelaySuffixTx(prefix_size + 1));
    pool.addUnchecked(first);
    pool.addUnchecked(second);
    const auto suffix = pool.ReadRelayAdmissionsAfter(prefix.watermark);
    BOOST_REQUIRE_EQUAL(suffix.entries.size(), 2U);
    BOOST_CHECK_EQUAL(suffix.entries[0].entry_id, first->GetEntryId());
    BOOST_CHECK_EQUAL(suffix.entries[1].entry_id, second->GetEntryId());
    BOOST_CHECK(suffix.entries[0].txid == first->GetTx().GetId());
    BOOST_CHECK(suffix.entries[1].txid == second->GetTx().GetId());
    // Result storage is proportional to returned facts, not the old prefix.
    BOOST_CHECK_LT(suffix.entries.capacity(), prefix_size);
    const auto empty = pool.ReadRelayAdmissionsAfter(suffix.watermark);
    BOOST_CHECK(empty.entries.empty());
    BOOST_CHECK_EQUAL(empty.entries.capacity(), 0U);
    BOOST_CHECK_EQUAL(empty.watermark, suffix.watermark);
}

BOOST_AUTO_TEST_CASE(optional_consistency_check_default_and_override) {
    // Native fixtures deliberately keep checking every mutation. Startup's
    // mempool-specific default must not change the block-index diagnostic.
    BOOST_CHECK_EQUAL(m_node.mempool->m_opts.check_ratio, 1);
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        ArgsManager args;
        args.AddArg("-checkmempool=<n>", "", ArgsManager::ALLOW_ANY,
                    OptionsCategory::DEBUG_TEST);
        const auto params{CreateChainParams(args, chain)};
        BOOST_CHECK_EQUAL(params->DefaultConsistencyChecks(), chain == ChainType::REGTEST);
        CTxMemPool::Options options;
        BOOST_CHECK_EQUAL(options.check_ratio, 0);
        BOOST_CHECK(!ApplyArgsManOptions(args, *params, options));
        BOOST_CHECK_EQUAL(options.check_ratio, 0);
        for (const int ratio : {1, 17, 0}) {
            args.ForceSetArg("-checkmempool", std::to_string(ratio));
            BOOST_CHECK(!ApplyArgsManOptions(args, *params, options));
            BOOST_CHECK_EQUAL(options.check_ratio, ratio);
        }
    }
}

BOOST_AUTO_TEST_CASE(optional_consistency_check_long_chain_repeated_parent_inputs) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{.check_ratio = 1}};
    LOCK2(cs_main, pool.cs);
    CCoinsView view;
    CCoinsViewCache coins{&view};
    const COutPoint funding{TxId{uint256{uint8_t(1)}}, 0};
    coins.AddCoin(funding, Coin{CTxOut{100000 * SATOSHI, CScript() << OP_TRUE},
                              1, false}, false);
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);
    std::vector<CTransactionRef> chain;
    CMutableTransaction tx;
    tx.vin.emplace_back(funding);
    Amount value{100000 * SATOSHI};
    for (size_t i{0}; i < 512; ++i) {
        value -= SATOSHI;
        tx.vout = {CTxOut{value - SATOSHI, CScript() << OP_TRUE},
                   CTxOut{SATOSHI, CScript() << OP_TRUE}};
        chain.push_back(MakeTransactionRef(tx));
        pool.addUnchecked(entry.Fee(SATOSHI).FromTx(chain.back()));
        tx.vin.clear();
        tx.vin.emplace_back(chain.back()->GetId(), 0);
        tx.vin.emplace_back(chain.back()->GetId(), 1);
    }
    BOOST_REQUIRE_EQUAL(pool.size(), chain.size());
    for (const auto &item : pool.mapTx.get<entry_id>()) {
        if (item->GetTx().GetId() == chain.front()->GetId()) continue;
        BOOST_CHECK_EQUAL(item->GetMemPoolParentsConst().size(), 1U);
    }
    // Direct calls execute the real checker independently of startup defaults.
    pool.check(coins, 2);
    pool.removeRecursive(*chain[256], REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(pool.size(), 256U);
    pool.check(coins, 2);
    for (size_t i{256}; i < chain.size(); ++i)
        pool.addUnchecked(entry.Fee(SATOSHI).FromTx(chain[i]));
    pool.check(coins, 2);
    pool.removeRecursive(*chain.front(), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    pool.check(coins, 2);
}

BOOST_AUTO_TEST_CASE(optional_consistency_check_diamond_mined_parent_and_reaccept) {
    CTxMemPool pool{GetConfig(), CTxMemPool::Options{.check_ratio = 1}};
    LOCK2(cs_main, pool.cs);
    CCoinsView view;
    CCoinsViewCache coins{&view};
    const COutPoint funding{TxId{uint256{uint8_t(2)}}, 0};
    const CTxOut funded{100000 * SATOSHI, CScript() << OP_TRUE};
    coins.AddCoin(funding, Coin{CTxOut{funded}, 1, false}, false);
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);
    const auto make_tx = [&](std::vector<COutPoint> inputs,
                             std::vector<Amount> amounts) {
        CMutableTransaction tx;
        for (const auto &input : inputs) tx.vin.emplace_back(input);
        for (const auto amount : amounts)
            tx.vout.emplace_back(amount, CScript() << OP_TRUE);
        return MakeTransactionRef(tx);
    };
    const auto root{make_tx({funding}, {60000 * SATOSHI, 39000 * SATOSHI})};
    const auto left{make_tx({COutPoint{root->GetId(), 0}},
                            {20000 * SATOSHI, 39000 * SATOSHI})};
    const auto right{make_tx({COutPoint{root->GetId(), 1}}, {38000 * SATOSHI})};
    const auto join{make_tx({COutPoint{left->GetId(), 0}, COutPoint{left->GetId(), 1},
                             COutPoint{right->GetId(), 0}}, {96000 * SATOSHI})};
    const std::vector<CTransactionRef> graph{root, left, right, join};
    for (const auto &tx : graph) pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
    BOOST_CHECK_EQUAL((*pool.mapTx.find(join->GetId()))->GetMemPoolParentsConst().size(), 2U);
    pool.check(coins, 2);
    pool.removeRecursive(*left, REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(pool.size(), 2U); // root and right survive the diamond cut.
    pool.check(coins, 2);
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(left));
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(join));
    pool.check(coins, 2);

    // Actual block-removal API changes a mempool parent into confirmed coins.
    DisconnectedBlockTransactions disconnected;
    disconnected.removeForBlock({root}, pool);
    BOOST_CHECK_EQUAL(pool.size(), 3U);
    BOOST_CHECK(coins.SpendCoin(funding));
    AddCoins(coins, *root, 2);
    pool.check(coins, 3);

    // Recreate the disconnected coin view and reaccept in parent-first order.
    // This checks graph rebuilding, not transaction admission or chain consensus.
    for (const auto &tx : graph) pool.removeRecursive(*tx, REMOVAL_REASON_DUMMY);
    BOOST_CHECK(coins.SpendCoin(COutPoint{root->GetId(), 0}));
    BOOST_CHECK(coins.SpendCoin(COutPoint{root->GetId(), 1}));
    coins.AddCoin(funding, Coin{CTxOut{funded}, 1, false}, false);
    for (const auto &tx : graph) pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
    BOOST_CHECK_EQUAL(pool.size(), 4U);
    pool.check(coins, 2);
}

BOOST_AUTO_TEST_CASE(
    logging_finalization_missing_transaction_keeps_id_and_state) {
    LogInstance().Flush();
    struct RestoreFormat {
        BCLog::LogFormat previous{LogInstance().m_log_format};
        ~RestoreFormat() {
            LogInstance().Flush();
            LogInstance().m_log_format = previous;
        }
    } restore;
    LogInstance().m_log_format = BCLog::LogFormat::JSON;
    CTxMemPool &pool = *Assert(m_node.mempool);
    ChainstateManager &chainman = *Assert(m_node.chainman);
    CMutableTransaction tx;
    tx.vin.emplace_back(TxId{uint256{uint8_t(41)}}, 0);
    tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
    const auto transaction{MakeTransactionRef(tx)};
    const auto entry{TestMemPoolEntryHelper().FromTx(transaction)};
    std::string rendered;
    {
        DebugLogHelper capture("mempool_finalization_transaction_missing",
                               [&](const std::string *line) {
                                   if (line) rendered = *line;
                                   return false; // Check missing capture as a
                                                 // normal test assertion.
                               });
        LOCK2(cs_main, pool.cs);
        std::vector<TxId> finalized;
        BOOST_CHECK(!pool.setAvalancheFinalized(
            entry, chainman.GetConsensus(), *Assert(chainman.ActiveTip()),
            chainman.ActiveChainstate(), finalized));
        BOOST_CHECK(finalized.empty());
        BOOST_CHECK_EQUAL(pool.size(), 0U);
    } // DebugLogHelper flushes the async consumer before inspecting its result.
    UniValue row;
    BOOST_REQUIRE(row.read(rendered));
    BOOST_CHECK_EQUAL(row["event"].get_str(),
                      "mempool_finalization_transaction_missing");
    BOOST_CHECK_EQUAL(row["txid"].get_str(), transaction->GetId().ToString());
    BOOST_CHECK_EQUAL(row["message"].get_str(),
                      "Trying to finalize tx " +
                          transaction->GetId().ToString() +
                          " that is not in the mempool");
    BOOST_CHECK_EQUAL(row["level"].get_str(), "info");
    BOOST_CHECK(row["fields_truncated"].isNull());
}

// A transaction's outputs are judged against the dust limit of the block
// that includes it. When the next block's limit rises, the pool drops every
// transaction with a native output below it, with its descendants, and keeps
// the rest; a limit that falls or stays removes nothing.
BOOST_AUTO_TEST_CASE(a_rising_dust_limit_removes_what_no_block_can_hold) {
    TestMemPoolEntryHelper entry;
    const auto tx7 = [](const COutPoint &prev, Amount value) {
        lotus::v2::Transaction tx;
        lotus::v2::Input input;
        std::copy_n(prev.GetTxId().begin(), 32, input.prev_txid.begin());
        input.prev_index = prev.GetN();
        input.sequence = CTxIn::SEQUENCE_FINAL;
        input.flags = 1;
        input.witnesses.push_back({{0x51}, {}, {}});
        tx.inputs.push_back(input);
        lotus::v2::Output output;
        output.value = uint64_t(value / SATOSHI);
        output.branches.push_back(lotus::v2::Hash32{});
        output.branches[0].fill(0x33);
        output.paths.push_back({0});
        tx.outputs = {output};
        return CMutableTransaction::FromV2Transaction(tx);
    };
    // low holds 600 atoms and has a child holding plenty; high stands alone.
    const CMutableTransaction low = tx7(COutPoint(TxId(uint256S("11")), 0),
                                        600 * SATOSHI);
    const CMutableTransaction child =
        tx7(COutPoint(low.GetId(), 0), 5000 * SATOSHI);
    const CMutableTransaction high = tx7(COutPoint(TxId(uint256S("22")), 0),
                                         5000 * SATOSHI);
    // The same amounts in the inherited format are not judged by this rule.
    CMutableTransaction legacy;
    legacy.vin.resize(1);
    legacy.vin[0].prevout = COutPoint(TxId(uint256S("33")), 0);
    legacy.vout.resize(1);
    legacy.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    legacy.vout[0].nValue = 600 * SATOSHI;

    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(::cs_main, pool.cs);
    pool.RemoveBelowDustLimit(546);
    for (const CMutableTransaction &tx : {low, child, high, legacy}) {
        pool.addUnchecked(entry.FromTx(tx));
    }
    BOOST_CHECK_EQUAL(pool.size(), 4U);
    // The limit moves below and up to what the outputs hold.
    for (const uint64_t limit : {546U, 300U, 600U}) {
        pool.RemoveBelowDustLimit(limit);
        BOOST_CHECK_EQUAL(pool.size(), 4U);
    }
    pool.RemoveBelowDustLimit(601);
    BOOST_CHECK_EQUAL(pool.size(), 2U);
    BOOST_CHECK(!pool.exists(low.GetId()));
    BOOST_CHECK(!pool.exists(child.GetId()));
    BOOST_CHECK(pool.exists(high.GetId()));
    BOOST_CHECK(pool.exists(legacy.GetId()));
    // A transaction admitted while the limit was lower is caught when the
    // limit comes back up.
    pool.RemoveBelowDustLimit(546);
    pool.addUnchecked(entry.FromTx(low));
    pool.RemoveBelowDustLimit(600);
    BOOST_CHECK(pool.exists(low.GetId()));
    pool.RemoveBelowDustLimit(601);
    BOOST_CHECK(!pool.exists(low.GetId()));
    BOOST_CHECK_EQUAL(pool.size(), 2U);
}

BOOST_AUTO_TEST_CASE(MempoolRemoveTest) {
    // Test CTxMemPool::remove functionality

    TestMemPoolEntryHelper entry;
    // Parent transaction with three children, and three grand-children:
    CMutableTransaction txParent;
    txParent.vin.resize(1);
    txParent.vin[0].scriptSig = CScript() << OP_11;
    txParent.vout.resize(3);
    for (int i = 0; i < 3; i++) {
        txParent.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txParent.vout[i].nValue = 33000 * SATOSHI;
    }
    CMutableTransaction txChild[3];
    for (int i = 0; i < 3; i++) {
        txChild[i].vin.resize(1);
        txChild[i].vin[0].scriptSig = CScript() << OP_11;
        txChild[i].vin[0].prevout = COutPoint(txParent.GetId(), i);
        txChild[i].vout.resize(1);
        txChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txChild[i].vout[0].nValue = 11000 * SATOSHI;
    }
    CMutableTransaction txGrandChild[3];
    for (int i = 0; i < 3; i++) {
        txGrandChild[i].vin.resize(1);
        txGrandChild[i].vin[0].scriptSig = CScript() << OP_11;
        txGrandChild[i].vin[0].prevout = COutPoint(txChild[i].GetId(), 0);
        txGrandChild[i].vout.resize(1);
        txGrandChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txGrandChild[i].vout[0].nValue = 11000 * SATOSHI;
    }

    CTxMemPool &testPool = *Assert(m_node.mempool);
    LOCK2(::cs_main, testPool.cs);

    // Nothing in pool, remove should do nothing:
    unsigned int poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);

    // Just the parent:
    testPool.addUnchecked(entry.FromTx(txParent));
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 1);

    // Parent, children, grandchildren:
    testPool.addUnchecked(entry.FromTx(txParent));
    for (int i = 0; i < 3; i++) {
        testPool.addUnchecked(entry.FromTx(txChild[i]));
        testPool.addUnchecked(entry.FromTx(txGrandChild[i]));
    }
    // Remove Child[0], GrandChild[0] should be removed:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txChild[0]), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 2);
    // ... make sure grandchild and child are gone:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txGrandChild[0]),
                             REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txChild[0]), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    // Remove parent, all children/grandchildren should go:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 5);
    BOOST_CHECK_EQUAL(testPool.size(), 0UL);

    // Add children and grandchildren, but NOT the parent (simulate the parent
    // being in a block)
    for (int i = 0; i < 3; i++) {
        testPool.addUnchecked(entry.FromTx(txChild[i]));
        testPool.addUnchecked(entry.FromTx(txGrandChild[i]));
    }

    // Now remove the parent, as might happen if a block-re-org occurs but the
    // parent cannot be put into the mempool (maybe because it is non-standard):
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 6);
    BOOST_CHECK_EQUAL(testPool.size(), 0UL);
}

BOOST_AUTO_TEST_CASE(MempoolClearTest) {
    // Test CTxMemPool::clear functionality

    TestMemPoolEntryHelper entry;
    // Create a transaction
    CMutableTransaction txParent;
    txParent.vin.resize(1);
    txParent.vin[0].scriptSig = CScript() << OP_11;
    txParent.vout.resize(3);
    for (int i = 0; i < 3; i++) {
        txParent.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txParent.vout[i].nValue = 33000 * SATOSHI;
    }

    CTxMemPool &testPool = *Assert(m_node.mempool);
    LOCK2(cs_main, testPool.cs);

    // Nothing in pool, clear should do nothing:
    testPool.clear();
    BOOST_CHECK_EQUAL(testPool.size(), 0UL);

    // Add the transaction
    testPool.addUnchecked(entry.FromTx(txParent));
    BOOST_CHECK_EQUAL(testPool.size(), 1UL);
    BOOST_CHECK_EQUAL(testPool.mapTx.size(), 1UL);
    BOOST_CHECK_EQUAL(testPool.mapNextTx.size(), 1UL);

    // CTxMemPool's members should be empty after a clear
    testPool.clear();
    BOOST_CHECK_EQUAL(testPool.size(), 0UL);
    BOOST_CHECK_EQUAL(testPool.mapTx.size(), 0UL);
    BOOST_CHECK_EQUAL(testPool.mapNextTx.size(), 0UL);
}

template <typename name>
static void CheckSort(CTxMemPool &pool, std::vector<std::string> &sortedOrder,
                      const std::string &testcase)
    EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
    BOOST_CHECK_EQUAL(pool.size(), sortedOrder.size());
    typename CTxMemPool::indexed_transaction_set::index<name>::type::iterator
        it = pool.mapTx.get<name>().begin();
    int count = 0;
    for (; it != pool.mapTx.get<name>().end(); ++it, ++count) {
        BOOST_CHECK_MESSAGE((*it)->GetTx().GetId().ToString() ==
                                sortedOrder[count],
                            (*it)->GetTx().GetId().ToString()
                                << " != " << sortedOrder[count] << " in test "
                                << testcase << ":" << count);
    }
}

BOOST_AUTO_TEST_CASE(MempoolIndexingTest) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    /**
     * Remove the default nonzero sigChecks, since the below tests are
     * focussing on fee-based ordering and involve some artificially very tiny
     * 21-byte transactions without any inputs.
     */
    entry.SigChecks(0);

    /* 3rd highest fee */
    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;

    /* highest fee */
    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx2.vout[0].nValue = 2 * COIN;
    pool.addUnchecked(entry.Fee(20000 * SATOSHI).FromTx(tx2));

    /* lowest fee */
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx3.vout[0].nValue = 5 * COIN;
    pool.addUnchecked(entry.Fee(Amount::zero()).FromTx(tx3));

    /* 2nd highest fee */
    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vout.resize(1);
    tx4.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx4.vout[0].nValue = 6 * COIN;
    pool.addUnchecked(entry.Fee(15000 * SATOSHI).FromTx(tx4));

    /* equal fee rate to tx1, but arrived later to the mempool */
    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vout.resize(1);
    tx5.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx5.vout[0].nValue = 11 * COIN;
    pool.addUnchecked(entry.Fee(10000 * SATOSHI).Time(100).FromTx(tx1));
    pool.addUnchecked(entry.Fee(10000 * SATOSHI).Time(200).FromTx(tx5));
    BOOST_CHECK_EQUAL(pool.size(), 5UL);

    std::vector<std::string> sortedOrder;
    sortedOrder.resize(5);
    sortedOrder[0] = tx2.GetId().ToString(); // 20000
    sortedOrder[1] = tx4.GetId().ToString(); // 15000
    sortedOrder[3] = tx5.GetId().ToString(); // 10000
    sortedOrder[2] = tx1.GetId().ToString(); // 10000
    sortedOrder[4] = tx3.GetId().ToString(); // 0
    CheckSort<modified_feerate>(pool, sortedOrder, "MempoolIndexingTest1");
}

BOOST_AUTO_TEST_CASE(MempoolSizeLimitTest) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    Amount feeIncrement = MEMPOOL_FULL_FEE_INCREMENT.GetFeePerK();
    // Fee-eviction ratios apply to removable per-transaction memory. Slab
    // chunks/bucket arrays are real retained storage, not a per-node expense;
    // a fraction of the whole arena can be below the cost of even one node.
    auto fraction_limit = [&pool](size_t numerator, size_t denominator)
        EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
        const size_t retained =
            pool.mapTx.get_allocator().resource()->TotalAllocatedBytes() +
            pool.mapNextTx.nodeCount() *
                CTxMemPool::NextTxMap::Tree::NodeBytes() +
            pool.m_tx_tree.nodeMemoryUsage();
        const size_t usage = pool.DynamicMemoryUsage();
        BOOST_REQUIRE_GE(usage, retained);
        return retained + (usage - retained) * numerator / denominator;
    };

    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vin.resize(1);
    tx1.vin[0].scriptSig = CScript() << OP_1;
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_1 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(20000 * SATOSHI).FromTx(tx1));

    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vin.resize(1);
    tx2.vin[0].scriptSig = CScript() << OP_2;
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_2 << OP_EQUAL;
    tx2.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(4000 * SATOSHI).FromTx(tx2));

    // should do nothing
    pool.TrimToSize(pool.DynamicMemoryUsage());
    BOOST_CHECK(pool.exists(tx1.GetId()));
    BOOST_CHECK(pool.exists(tx2.GetId()));

    // should remove the lower-feerate transaction
    pool.TrimToSize(fraction_limit(3, 4));
    BOOST_CHECK(pool.exists(tx1.GetId()));
    BOOST_CHECK(!pool.exists(tx2.GetId()));

    pool.addUnchecked(entry.FromTx(tx2));
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vin.resize(1);
    tx3.vin[0].prevout = COutPoint(tx2.GetId(), 0);
    tx3.vin[0].scriptSig = CScript() << OP_2;
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_3 << OP_EQUAL;
    tx3.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(16000 * SATOSHI).FromTx(tx3));

    // tx2 should be removed, tx3 is a child of tx2, so it should be removed
    // even though it has highest fee.
    pool.TrimToSize(fraction_limit(3, 4));
    BOOST_CHECK(pool.exists(tx1.GetId()));
    BOOST_CHECK(!pool.exists(tx2.GetId()));
    BOOST_CHECK(!pool.exists(tx3.GetId()));

    // mempool is limited to tx1's size in memory usage, so nothing fits
    std::vector<COutPoint> vNoSpendsRemaining;
    pool.TrimToSize(CTransaction(tx1).GetTotalSize(), &vNoSpendsRemaining);
    BOOST_CHECK(!pool.exists(tx1.GetId()));
    BOOST_CHECK(!pool.exists(tx2.GetId()));
    BOOST_CHECK(!pool.exists(tx3.GetId()));
    // This vector should only contain 'root' (not unconfirmed) outpoints
    // Though both tx2 and tx3 were removed, tx3's input came from tx2.
    BOOST_CHECK_EQUAL(vNoSpendsRemaining.size(), 1);
    BOOST_CHECK(vNoSpendsRemaining == std::vector<COutPoint>{COutPoint()});

    // maxFeeRateRemoved was set by the transaction with the highest fee,
    // that was not removed because it was a child of another tx.
    CFeeRate maxFeeRateRemoved(20000 * SATOSHI,
                               CTransaction(tx1).GetTotalSize());
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(),
                      maxFeeRateRemoved.GetFeePerK() + feeIncrement);

    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vin.resize(2);
    tx4.vin[0].prevout = COutPoint();
    tx4.vin[0].scriptSig = CScript() << OP_4;
    tx4.vin[1].prevout = COutPoint();
    tx4.vin[1].scriptSig = CScript() << OP_4;
    tx4.vout.resize(2);
    tx4.vout[0].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[0].nValue = 10 * COIN;
    tx4.vout[1].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vin.resize(2);
    tx5.vin[0].prevout = COutPoint(tx4.GetId(), 0);
    tx5.vin[0].scriptSig = CScript() << OP_4;
    tx5.vin[1].prevout = COutPoint();
    tx5.vin[1].scriptSig = CScript() << OP_5;
    tx5.vout.resize(2);
    tx5.vout[0].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[0].nValue = 10 * COIN;
    tx5.vout[1].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vin.resize(2);
    tx6.vin[0].prevout = COutPoint(tx4.GetId(), 1);
    tx6.vin[0].scriptSig = CScript() << OP_4;
    tx6.vin[1].prevout = COutPoint();
    tx6.vin[1].scriptSig = CScript() << OP_6;
    tx6.vout.resize(2);
    tx6.vout[0].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[0].nValue = 10 * COIN;
    tx6.vout[1].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(2);
    tx7.vin[0].prevout = COutPoint(tx5.GetId(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_5;
    tx7.vin[1].prevout = COutPoint(tx6.GetId(), 0);
    tx7.vin[1].scriptSig = CScript() << OP_6;
    tx7.vout.resize(2);
    tx7.vout[0].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    tx7.vout[1].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[1].nValue = 10 * COIN;

    pool.addUnchecked(entry.Fee(7000 * SATOSHI).FromTx(tx4));
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx5));
    pool.addUnchecked(entry.Fee(1100 * SATOSHI).FromTx(tx6));
    pool.addUnchecked(entry.Fee(9000 * SATOSHI).FromTx(tx7));

    // we only require this to remove, at max, 2 txn, because it's not clear
    // what we're really optimizing for aside from that
    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(pool.exists(tx4.GetId()));
    BOOST_CHECK(pool.exists(tx6.GetId()));
    BOOST_CHECK(!pool.exists(tx7.GetId()));

    if (!pool.exists(tx5.GetId())) {
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx5));
    }
    pool.addUnchecked(entry.Fee(9000 * SATOSHI).FromTx(tx7));

    // should maximize mempool size by only removing 5/7
    pool.TrimToSize(fraction_limit(1, 2));
    BOOST_CHECK(pool.exists(tx4.GetId()));
    BOOST_CHECK(!pool.exists(tx5.GetId()));
    BOOST_CHECK(pool.exists(tx6.GetId()));
    BOOST_CHECK(!pool.exists(tx7.GetId()));

    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx5));
    pool.addUnchecked(entry.Fee(9000 * SATOSHI).FromTx(tx7));

    std::vector<CTransactionRef> vtx;
    SetMockTime(42);
    SetMockTime(42 + CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(),
                      maxFeeRateRemoved.GetFeePerK() + feeIncrement);
    // ... we should keep the same min fee until we get a block
    DisconnectedBlockTransactions disconnectedBlockTxs;
    disconnectedBlockTxs.removeForBlock(vtx, pool);
    SetMockTime(42 + 2 * CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(),
                      (maxFeeRateRemoved.GetFeePerK() + feeIncrement) / 2);
    // ... then feerate should drop 1/2 each halflife

    SetMockTime(42 + 2 * CTxMemPool::ROLLING_FEE_HALFLIFE +
                CTxMemPool::ROLLING_FEE_HALFLIFE / 2);

    BOOST_CHECK_EQUAL(
        pool.GetMinFee(pool.DynamicMemoryUsage() * 5 / 2).GetFeePerK(),
        (maxFeeRateRemoved.GetFeePerK() + feeIncrement) / 4);
    // ... with a 1/2 halflife when mempool is < 1/2 its target size

    SetMockTime(42 + 2 * CTxMemPool::ROLLING_FEE_HALFLIFE +
                CTxMemPool::ROLLING_FEE_HALFLIFE / 2 +
                CTxMemPool::ROLLING_FEE_HALFLIFE / 4);
    BOOST_CHECK_EQUAL(
        pool.GetMinFee(pool.DynamicMemoryUsage() * 9 / 2).GetFeePerK(),
        (maxFeeRateRemoved.GetFeePerK() + feeIncrement) / 8 + SATOSHI);
    // ... with a 1/4 halflife when mempool is < 1/4 its target size
}

// expectedSize can be smaller than correctlyOrderedIds.size(), since we
// might be testing intermediary states. Just avoiding some slice operations,
void CheckDisconnectPoolOrder(DisconnectedBlockTransactions &disconnectPool,
                              std::vector<TxId> correctlyOrderedIds,
                              unsigned int expectedSize) {
    int i = 0;
    BOOST_CHECK_EQUAL(disconnectPool.GetQueuedTx().size(), expectedSize);
    // Txns in queuedTx's insertion_order index are sorted from children to
    // parent txn
    for (const CTransactionRef &tx :
         reverse_iterate(disconnectPool.GetQueuedTx().get<insertion_order>())) {
        BOOST_CHECK(tx->GetId() == correctlyOrderedIds[i]);
        i++;
    }
}

typedef std::vector<CMutableTransaction *> vecptx;

BOOST_AUTO_TEST_CASE(TestImportMempool) {
    CMutableTransaction chainedTxn[5];
    std::vector<TxId> correctlyOrderedIds;
    COutPoint lastOutpoint;

    // Construct a chain of 5 transactions
    for (int i = 0; i < 5; i++) {
        chainedTxn[i].vin.emplace_back(lastOutpoint);
        chainedTxn[i].vout.emplace_back(10 * SATOSHI, CScript() << OP_TRUE);
        correctlyOrderedIds.push_back(chainedTxn[i].GetId());
        lastOutpoint = COutPoint(correctlyOrderedIds[i], 0);
    }

    // The first 3 txns simulate once confirmed transactions that have been
    // disconnected. We test 3 different orders: in order, one case of mixed
    // order and inverted order.
    vecptx disconnectedTxnsInOrder = {&chainedTxn[0], &chainedTxn[1],
                                      &chainedTxn[2]};
    vecptx disconnectedTxnsMixedOrder = {&chainedTxn[1], &chainedTxn[2],
                                         &chainedTxn[0]};
    vecptx disconnectedTxnsInvertedOrder = {&chainedTxn[2], &chainedTxn[1],
                                            &chainedTxn[0]};

    // The last 2 txns simulate a chain of unconfirmed transactions in the
    // mempool. We test 2 different orders: in and out of order.
    vecptx unconfTxnsInOrder = {&chainedTxn[3], &chainedTxn[4]};
    vecptx unconfTxnsOutOfOrder = {&chainedTxn[4], &chainedTxn[3]};

    // Now we test all combinations of the previously defined orders for
    // disconnected and unconfirmed txns. The expected outcome is to have these
    // transactions in the correct order in queuedTx, as defined in
    // correctlyOrderedIds.
    for (auto &disconnectedTxns :
         {disconnectedTxnsInOrder, disconnectedTxnsMixedOrder,
          disconnectedTxnsInvertedOrder}) {
        for (auto &unconfTxns : {unconfTxnsInOrder, unconfTxnsOutOfOrder}) {
            CTxMemPool &testPool = *Assert(m_node.mempool);
            // addForBlock inserts disconnectTxns in disconnectPool. They
            // simulate transactions that were once confirmed in a block
            std::vector<CTransactionRef> vtx;
            vtx.reserve(disconnectedTxns.size());
            for (auto tx : disconnectedTxns) {
                vtx.push_back(MakeTransactionRef(*tx));
            }
            DisconnectedBlockTransactions disconnectPool;
            LOCK2(cs_main, testPool.cs);
            {
                disconnectPool.addForBlock(vtx, testPool);
                CheckDisconnectPoolOrder(disconnectPool, correctlyOrderedIds,
                                         disconnectedTxns.size());

                // If the mempool is empty, importMempool doesn't change
                // disconnectPool
                disconnectPool.importMempool(testPool);
                CheckDisconnectPoolOrder(disconnectPool, correctlyOrderedIds,
                                         disconnectedTxns.size());

                // Add all unconfirmed transactions in testPool
                for (auto tx : unconfTxns) {
                    TestMemPoolEntryHelper entry;
                    testPool.addUnchecked(entry.FromTx(*tx));
                }

                // Now we test importMempool with a non empty mempool
                disconnectPool.importMempool(testPool);
            }
            CheckDisconnectPoolOrder(disconnectPool, correctlyOrderedIds,
                                     disconnectedTxns.size() +
                                         unconfTxns.size());
            // We must clear disconnectPool to not trigger the assert in its
            // destructor
            disconnectPool.clear();
        }
    }
}

inline CTransactionRef
make_tx(std::vector<Amount> &&output_values,
        std::vector<CTransactionRef> &&inputs = std::vector<CTransactionRef>(),
        std::vector<uint32_t> &&input_indices = std::vector<uint32_t>()) {
    CMutableTransaction tx = CMutableTransaction();
    tx.vin.resize(inputs.size());
    tx.vout.resize(output_values.size());
    for (size_t i = 0; i < inputs.size(); ++i) {
        tx.vin[i].prevout =
            COutPoint(inputs[i]->GetId(),
                      input_indices.size() > i ? input_indices[i] : 0);
    }
    for (size_t i = 0; i < output_values.size(); ++i) {
        tx.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        tx.vout[i].nValue = output_values[i];
    }
    return MakeTransactionRef(tx);
}

BOOST_AUTO_TEST_CASE(GetModifiedFeeRateTest) {
    CMutableTransaction tx = CMutableTransaction();
    tx.vin.resize(1);

    // Make tx exactly 1000 bytes.
    const size_t dummyDataSize =
        1000 - (GetSerializeSize(tx) + 5 /* OP_PUSHDATA2 and ?? */);

    tx.vin[0].scriptSig << std::vector<uint8_t>(dummyDataSize);
    assert(GetSerializeSize(tx) == 1000);

    TestMemPoolEntryHelper entry;

    auto entryNormal = entry.Fee(1000 * SATOSHI).FromTx(tx);
    BOOST_CHECK_EQUAL(1000 * SATOSHI,
                      entryNormal->GetModifiedFeeRate().GetFee(1000));

    // Add modified fee
    CTxMemPoolEntryRef entryFeeModified = entry.Fee(1000 * SATOSHI).FromTx(tx);
    entryFeeModified->UpdateModifiedFee(1000 * SATOSHI);
    BOOST_CHECK_EQUAL(2000 * SATOSHI,
                      entryFeeModified->GetModifiedFeeRate().GetFee(1000));

    // Excessive sigop count "modifies" size
    CTxMemPoolEntryRef entrySizeModified =
        entry.Fee(1000 * SATOSHI)
            .SigChecks(2000 / DEFAULT_BYTES_PER_SIGCHECK)
            .FromTx(tx);
    BOOST_CHECK_EQUAL(500 * SATOSHI,
                      entrySizeModified->GetModifiedFeeRate().GetFee(1000));
}

BOOST_AUTO_TEST_CASE(CompareTxMemPoolEntryByModifiedFeeRateTest) {
    CTransactionRef a = make_tx(/* output_values */ {1 * COIN});
    CTransactionRef b = make_tx(/* output_values */ {2 * COIN});

    // For this test, we want b to have lower txid.
    if (a->GetId() < b->GetId()) {
        std::swap(a, b);
    }
    BOOST_CHECK_GT(a->GetId(), b->GetId());

    TestMemPoolEntryHelper entry;
    CompareTxMemPoolEntryByModifiedFeeRate compare;

    auto checkOrdering = [&compare](const auto &a, const auto &b) {
        BOOST_CHECK(compare(a, b));
        BOOST_CHECK(!compare(b, a));
    };

    // If the fees and entryId are the same, lower TxId should sort before
    checkOrdering(entry.Fee(100 * SATOSHI).FromTx(b),
                  entry.Fee(100 * SATOSHI).FromTx(a));
    // Earlier entryId, same fee, should sort before
    checkOrdering(entry.Fee(100 * SATOSHI).EntryId(1).FromTx(a),
                  entry.Fee(100 * SATOSHI).EntryId(2).FromTx(b));
    // Higher fee, earlier entryId should sort before
    checkOrdering(entry.Fee(101 * SATOSHI).EntryId(1).FromTx(a),
                  entry.Fee(100 * SATOSHI).EntryId(2).FromTx(b));
    // Higher fee, same entryId should sort before
    checkOrdering(entry.Fee(101 * SATOSHI).FromTx(a),
                  entry.Fee(100 * SATOSHI).FromTx(b));

    // Same with fee delta.
    {
        CTxMemPoolEntryRef entryA = entry.Fee(100 * SATOSHI).FromTx(a);
        CTxMemPoolEntryRef entryB = entry.Fee(200 * SATOSHI).FromTx(b);
        // .. A and B have same modified fee, ordering is by lowest txid
        entryA->UpdateModifiedFee(100 * SATOSHI);
        checkOrdering(entryB, entryA);
    }
    // .. A is first entering the mempool
    CTxMemPoolEntryRef entryA = entry.Fee(100 * SATOSHI).EntryId(1).FromTx(a);
    CTxMemPoolEntryRef entryB = entry.Fee(100 * SATOSHI).EntryId(2).FromTx(b);
    checkOrdering(entryA, entryB);
    // .. B has higher modified fee.
    entryB->UpdateModifiedFee(1 * SATOSHI);
    checkOrdering(entryB, entryA);
}

// On regtest: the transactions are legacy ones, which no other network
// accepts.
BOOST_FIXTURE_TEST_CASE(remove_for_finalized_block, RegTestingSetup) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const Consensus::Params &params = chainman.GetConsensus();
    TestMemPoolEntryHelper entry;

    LOCK2(cs_main, pool.cs);
    const CBlockIndex &tip = *Assert(chainman.ActiveTip());

    Package txs;
    txs.reserve(100);
    for (size_t i = 0; i < 100; i++) {
        CMutableTransaction mtx(*make_tx({int64_t(i + 1) * COIN}));
        mtx.vout[0].scriptPubKey << std::vector<uint8_t>(MIN_TX_SIZE, 0);
        CTransactionRef tx = MakeTransactionRef(std::move(mtx));
        const TxId &txid = tx->GetId();
        auto mempoolEntry = entry.Fee(1000 * SATOSHI).FromTx(tx);

        pool.addUnchecked(mempoolEntry);
        BOOST_CHECK(pool.exists(txid));

        std::vector<TxId> finalizedTxIds;
        BOOST_CHECK(pool.setAvalancheFinalized(mempoolEntry, params, tip,
                                               chainman.ActiveChainstate(),
                                               finalizedTxIds));
        BOOST_CHECK(pool.isAvalancheFinalizedPreConsensus(txid));
        BOOST_CHECK_EQUAL(finalizedTxIds.size(), 1);
        BOOST_CHECK_EQUAL(finalizedTxIds[0], txid);

        txs.push_back(std::move(tx));
    }

    // Mine the first 50 transactions and assume the block is finalized
    Package minedTxsInFinalBlock(txs.begin(), txs.begin() + 50);
    DisconnectedBlockTransactions disconnectedBlockTxs;
    disconnectedBlockTxs.removeForBlock(minedTxsInFinalBlock, pool);
    disconnectedBlockTxs.clear();

    pool.removeForFinalizedBlock({});

    for (const auto &tx : minedTxsInFinalBlock) {
        // No longer in the radix tree
        BOOST_CHECK(!pool.isAvalancheFinalizedPreConsensus(tx->GetId()));
    }
    // Other txs are still there
    for (size_t i = 50; i < 100; i++) {
        BOOST_CHECK(pool.isAvalancheFinalizedPreConsensus(txs[i]->GetId()));
    }

    // Repeat is no op
    pool.removeForFinalizedBlock({});
    for (const auto &tx : minedTxsInFinalBlock) {
        // No longer in the radix tree
        BOOST_CHECK(!pool.isAvalancheFinalizedPreConsensus(tx->GetId()));
    }
    // Other txs are still there
    for (size_t i = 50; i < 100; i++) {
        BOOST_CHECK(pool.isAvalancheFinalizedPreConsensus(txs[i]->GetId()));
    }

    // Mine 20 more txs but assume the block is not finalized
    Package minedTxsInNonFinalBlock(txs.begin() + 50, txs.begin() + 70);
    disconnectedBlockTxs.removeForBlock(minedTxsInNonFinalBlock, pool);
    disconnectedBlockTxs.clear();

    std::unordered_set<TxId, SaltedTxIdHasher> minedTxIdsInNonFinalBlock;
    for (const auto &tx : minedTxsInNonFinalBlock) {
        minedTxIdsInNonFinalBlock.insert(tx->GetId());
    }
    pool.removeForFinalizedBlock(minedTxIdsInNonFinalBlock);

    for (const auto &tx : minedTxsInFinalBlock) {
        // No longer in the radix tree
        BOOST_CHECK(!pool.isAvalancheFinalizedPreConsensus(tx->GetId()));
    }
    // Check that the 50 last txs including the mined ones are still in the
    // radix tree
    for (size_t i = 50; i < 100; i++) {
        BOOST_CHECK(pool.isAvalancheFinalizedPreConsensus(txs[i]->GetId()));
    }

    // Remove them all
    disconnectedBlockTxs.removeForBlock(txs, pool);
    disconnectedBlockTxs.clear();
    pool.removeForFinalizedBlock({});
    for (const auto &tx : txs) {
        // No longer in the radix tree
        BOOST_CHECK(!pool.isAvalancheFinalizedPreConsensus(tx->GetId()));
    }
}

// On regtest: the transactions are legacy ones.
BOOST_FIXTURE_TEST_CASE(setAvalancheFinalized_ContextualCheckTransactionFailures, TestChain100Setup) {
    CTxMemPool &mempool = *Assert(m_node.mempool);
    const Consensus::Params &params = Assert(m_node.chainman)->GetConsensus();
    TestMemPoolEntryHelper entry;

    // The tip of the fixture's chain. The check reads the next block's dust
    // limit from the state the tip committed, so the tip has to be a block
    // the node holds; an invented block index has no state to read.
    const CBlockIndex *const tip =
        WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    BOOST_REQUIRE(tip != nullptr);
    const CBlockIndex &active_chain_tip = *tip;
    BOOST_CHECK_EQUAL(active_chain_tip.nHeight, 100);
    BOOST_CHECK_GE(active_chain_tip.GetMedianTimePast(), LOCKTIME_THRESHOLD);

    // Create a base transaction
    CMutableTransaction good_tx;
    good_tx.vin.resize(1);
    good_tx.vin[0].prevout = COutPoint(TxId{FastRandomContext().rand256()}, 0);
    CScript scriptSig;
    for (int i = 0; i < 100; ++i) {
        scriptSig << OP_1;
    }
    good_tx.vin[0].scriptSig = scriptSig;
    good_tx.vout.resize(1);
    good_tx.vout[0].nValue = 1000 * SATOSHI;
    good_tx.nLockTime = 0;
    BOOST_CHECK_GE(entry.Fee(1000 * SATOSHI).FromTx(good_tx)->GetTxSize(),
                   MIN_TX_SIZE);

    LOCK2(cs_main, mempool.cs);

    auto checkTx = [&](const CMutableTransaction &bad,
                       const CMutableTransaction &good,
                       const std::string &&reason) NO_THREAD_SAFETY_ANALYSIS {
        auto bad_entry = entry.Fee(1000 * SATOSHI).FromTx(bad);
        // Add the entry to the mempool
        mempool.addUnchecked(bad_entry);
        BOOST_CHECK(mempool.exists(bad.GetId()));

        // Check it fails for the expected reasons
        TxValidationState state;
        BOOST_CHECK(!ContextualCheckTransactionForCurrentBlock(
            active_chain_tip, params, bad_entry->GetTx(), state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);

        // Check it can't be finalized
        std::vector<TxId> finalizedTxIds;
        BOOST_CHECK(!mempool.setAvalancheFinalized(
            bad_entry, params, active_chain_tip,
            m_node.chainman->ActiveChainstate(), finalizedTxIds));
        BOOST_CHECK(finalizedTxIds.empty());

        mempool.clear(/*include_finalized_txs=*/true);

        // Check the good transaction can be finalized
        auto good_entry = entry.Fee(1000 * SATOSHI).FromTx(good);
        mempool.addUnchecked(good_entry);
        BOOST_CHECK(mempool.exists(good.GetId()));

        BOOST_CHECK(mempool.setAvalancheFinalized(
            good_entry, params, active_chain_tip,
            m_node.chainman->ActiveChainstate(), finalizedTxIds));
        BOOST_CHECK_EQUAL(finalizedTxIds.size(), 1);

        mempool.clear(/*include_finalized_txs=*/true);
    };

    // Locked by a higher block height
    {
        CMutableTransaction bad_tx{good_tx};
        // Next block is at height + 1, so we lock for the subsequent block
        bad_tx.nLockTime = active_chain_tip.nHeight + 1;
        bad_tx.vin[0].nSequence = 0;
        checkTx(bad_tx, good_tx, "bad-txns-nonfinal");
    }

    // Locked by a time in the future
    {
        CMutableTransaction bad_tx{good_tx};
        bad_tx.nLockTime = active_chain_tip.GetMedianTimePast() + 1;
        bad_tx.vin[0].nSequence = 0;
        checkTx(bad_tx, good_tx, "bad-txns-nonfinal");
    }

    // Transaction size is below 100 bytes
    {
        CMutableTransaction bad_tx{good_tx};
        bad_tx.vin.clear();
        bad_tx.vin.resize(1);
        BOOST_CHECK_LT(entry.Fee(1000 * SATOSHI).FromTx(bad_tx)->GetTxSize(),
                       MIN_TX_SIZE);
        checkTx(bad_tx, good_tx, "bad-txns-undersize");
    }

    // A transaction of version 3 does not exist: it has no serialization, so
    // it never reaches the mempool.
    {
        CMutableTransaction bad_tx{good_tx};
        bad_tx.nVersion = 3;
        BOOST_CHECK_EXCEPTION(CTransaction{bad_tx}, std::ios_base::failure,
                              HasReason("bad-txns-version"));
    }
}

// On regtest: the transactions are legacy ones.
BOOST_FIXTURE_TEST_CASE(setAvalancheFinalized_chained_txs, RegTestingSetup) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const Consensus::Params &params = chainman.GetConsensus();
    TestMemPoolEntryHelper entry;

    LOCK2(cs_main, pool.cs);
    const CBlockIndex &tip = *Assert(chainman.ActiveTip());

    CScript scriptSig;
    for (int i = 0; i < 100; ++i) {
        scriptSig << OP_1;
    }

    std::vector<CTxMemPoolEntryRef> entries;
    entries.reserve(100);
    TxId prevId{FastRandomContext().rand256()};
    for (size_t i = 0; i < 100; ++i) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(prevId, 0);
        mtx.vin[0].scriptSig = scriptSig;
        mtx.vout.emplace_back((100000 - int64_t(i) * 1000) * SATOSHI,
                              CScript() << OP_TRUE);
        CTransactionRef tx = MakeTransactionRef(mtx);
        prevId = tx->GetId();

        auto mempoolEntry = entry.Fee(1000 * SATOSHI).FromTx(tx);
        pool.addUnchecked(mempoolEntry);
        entries.push_back(mempoolEntry);
    }

    // Finalize the 50th transaction in the chain: all 50 ancestors (0..49)
    // should finalize together.
    std::vector<TxId> finalizedTxIds;
    BOOST_CHECK(pool.setAvalancheFinalized(
        entries[49], params, tip, chainman.ActiveChainstate(), finalizedTxIds));
    BOOST_CHECK_EQUAL(finalizedTxIds.size(), 50U);
    BOOST_CHECK_EQUAL(pool.GetFinalizedTxCount(), 50U);
    for (size_t i = 0; i < 50; ++i) {
        BOOST_CHECK(
            pool.isAvalancheFinalizedPreConsensus(entries[i]->GetTx().GetId()));
    }
    for (size_t i = 50; i < 100; ++i) {
        BOOST_CHECK(!pool.isAvalancheFinalizedPreConsensus(
            entries[i]->GetTx().GetId()));
    }

    // Verify CalculateMemPoolAncestors stops at already-finalized ancestors
    // when unfinalizedOnly is true.
    CTxMemPool::setEntries unfinalizedAncestors;
    pool.CalculateMemPoolAncestors(entries[52], unfinalizedAncestors,
                                   /*unfinalizedOnly=*/true);
    BOOST_CHECK_EQUAL(unfinalizedAncestors.size(), 2U);

    CTxMemPool::setEntries allAncestors;
    pool.CalculateMemPoolAncestors(entries[52], allAncestors,
                                   /*unfinalizedOnly=*/false);
    BOOST_CHECK_EQUAL(allAncestors.size(), 52U);

    // Re-finalizing an already-finalized transaction is a no-op that succeeds
    // with an empty newly-finalized list.
    BOOST_CHECK(pool.setAvalancheFinalized(
        entries[25], params, tip, chainman.ActiveChainstate(), finalizedTxIds));
    BOOST_CHECK(finalizedTxIds.empty());
    BOOST_CHECK_EQUAL(pool.GetFinalizedTxCount(), 50U);

    // Finalizing the remaining descendants one by one should only finalize the
    // new child each time without re-walking or re-reporting finalized parents.
    for (size_t i = 50; i < 100; ++i) {
        BOOST_CHECK(pool.setAvalancheFinalized(entries[i], params, tip,
                                               chainman.ActiveChainstate(),
                                               finalizedTxIds));
        BOOST_CHECK_EQUAL(finalizedTxIds.size(), 1U);
        BOOST_CHECK_EQUAL(finalizedTxIds[0], entries[i]->GetTx().GetId());
        BOOST_CHECK_EQUAL(pool.GetFinalizedTxCount(), i + 1);
        BOOST_CHECK(
            pool.isAvalancheFinalizedPreConsensus(entries[i]->GetTx().GetId()));
    }
}

BOOST_AUTO_TEST_CASE(unchecked_long_chain_storage) {
    // Exercise the unchecked mempool container with a 100-transaction chain.
    // addUnchecked bypasses input/script checks and admission policy; this is
    // not evidence that ProcessTransaction accepts such a chain. No consensus
    // or ancestor/descendant admission limit is changed by this fixture.
    // Each transaction references the preceding transaction's single output.
    // Verify all entries remain present in the container.
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);
    LOCK2(cs_main, m_node.mempool->cs);

    CMutableTransaction first;
    first.vin.resize(1);
    first.vin[0].scriptSig = CScript();
    first.vout.emplace_back(10000 * SATOSHI, CScript() << OP_TRUE);
    m_node.mempool->addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(first));

    TxId prevId = first.GetId();
    for (int i = 1; i < 100; i++) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(prevId, 0);
        tx.vout.emplace_back(9000 * SATOSHI, CScript() << OP_TRUE);
        m_node.mempool->addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
        prevId = tx.GetId();
    }

    BOOST_CHECK_EQUAL(m_node.mempool->size(), 100UL);
}

BOOST_AUTO_TEST_CASE(bulk_clear_requires_exact_unique_transaction_set) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 2; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256{uint8_t(i + 1)}}, 0);
        tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        txs.push_back(MakeTransactionRef(tx));
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(txs.back()));
    }
    const auto updates = pool.GetTransactionsUpdated();
    const auto sequence = pool.GetSequence();
    BOOST_CHECK(!pool.TryClearAllForConnectedBlock({txs[0], txs[0], txs[0]}));
    BOOST_CHECK_EQUAL(pool.size(), 2U);
    BOOST_CHECK_EQUAL(pool.GetTransactionsUpdated(), updates);
    BOOST_CHECK_EQUAL(pool.GetSequence(), sequence);
}

BOOST_AUTO_TEST_CASE(bulk_clear_preserves_fee_history_and_frozen_epochs) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    CMutableTransaction tx;
    tx.vin.emplace_back(TxId{uint256{uint8_t(1)}}, 0);
    tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
    auto ref = MakeTransactionRef(tx);
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(ref));
    pool.TrimToSize(0);
    BOOST_REQUIRE_GT(pool.GetRollingMinimumFeeRate(), 0);
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(ref));
    pool.FreezeEpochBatch();
    const auto fee = pool.GetRollingMinimumFeeRate();
    const auto updates = pool.GetTransactionsUpdated();
    const auto sequence = pool.GetSequence();
    BOOST_REQUIRE(pool.TryClearAllForConnectedBlock({ref, ref}));
    BOOST_CHECK_EQUAL(pool.GetRollingMinimumFeeRate(), fee);
    BOOST_CHECK_EQUAL(pool.GetTransactionsUpdated(), updates + 1);
    BOOST_CHECK_EQUAL(pool.GetSequence(), sequence + 1);
    BOOST_CHECK_EQUAL(pool.GetMerklixOverlay().GetFrozenEpochs().size(), 1U);
    BOOST_CHECK_EQUAL(pool.GetMerklixOverlay().GetSpeculativeOverlay().GetTxCount(), 0U);
}

BOOST_AUTO_TEST_CASE(bulk_clear_matches_staged_block_removal_state) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper helper;
    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 3; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256{uint8_t(i + 1)}}, 0);
        tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        txs.push_back(MakeTransactionRef(tx));
    }
    const auto exercise = [&](bool bulk) EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs) {
        pool.clear(true);
        pool.GetUtxoFastFilter().ClearAll();
        pool.addUnchecked(helper.Fee(1000 * SATOSHI).FromTx(txs[0]));
        pool.TrimToSize(0);
        for (const auto &tx : txs) {
            pool.addUnchecked(helper.Fee(1000 * SATOSHI).FromTx(tx));
            pool.AddUnbroadcastTx(tx->GetId());
        }
        pool.FreezeEpochBatch();
        const auto updates = pool.GetTransactionsUpdated();
        const auto sequence = pool.GetSequence();
        const auto before = node::GetGlobalSnapshotPublisher().Load();
        before->EnsureMiningTemplate();
        const auto before_template = before->mining_template.template_id;
        {
            CTxMemPool::ScopedSnapshotDefer defer(pool);
            if (bulk) {
                auto block_txs = txs;
                block_txs.insert(block_txs.begin(), txs[0]);
                BOOST_REQUIRE(pool.TryClearAllForConnectedBlock(block_txs));
            } else {
                CTxMemPool::setEntries all;
                for (auto it = pool.mapTx.begin(); it != pool.mapTx.end(); ++it) all.insert(it);
                pool.RemoveStaged(all, MemPoolRemovalReason::BLOCK);
                pool.updateFeeForBlock();
            }
        }
        const auto after = node::GetGlobalSnapshotPublisher().Load();
        after->EnsureMiningTemplate();
        const auto &overlay = pool.GetMerklixOverlay();
        return std::make_tuple(pool.size(), pool.mapNextTx.size(),
            pool.GetTotalTxSize(), pool.GetTotalFee(), pool.DynamicMemoryUsage(),
            pool.GetTransactionsUpdated() - updates, pool.GetSequence() - sequence,
            pool.GetRollingMinimumFeeRate(), pool.GetUnbroadcastTxCount(),
            pool.GetUtxoFastFilter().MempoolSpentCount(),
            pool.GetUtxoFastFilter().UnspentCount(), overlay.GetFrozenEpochs().size(),
            overlay.GetSpeculativeOverlay().GetTxCount(), after->mempool_size,
            after->mining_template.template_id - before_template);
    };
    const auto staged = exercise(false);
    const auto bulk = exercise(true);
    BOOST_CHECK(staged == bulk);
}

BOOST_AUTO_TEST_CASE(deferred_overlay_remove_readd_matches_authoritative_pool) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 3; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256{uint8_t(i + 1)}}, 0);
        tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        txs.push_back(MakeTransactionRef(tx));
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(txs.back()));
    }
    const auto before = pool.GetMerklixOverlay().GetSpeculativeOverlay().GetSubtreeARoot();
    {
        CTxMemPool::ScopedSnapshotDefer defer(pool);
        pool.removeRecursive(*txs[0], MemPoolRemovalReason::MANUAL);
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(txs[0]));
    }
    BOOST_CHECK_EQUAL(pool.size(), 3U);
    const auto &spec = pool.GetMerklixOverlay().GetSpeculativeOverlay();
    BOOST_CHECK_EQUAL(spec.GetTxCount(), pool.size());
    BOOST_CHECK(spec.GetSubtreeARoot() == before);
}

BOOST_AUTO_TEST_CASE(deferred_overlay_randomized_operations_match_full_rebuild) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    FastRandomContext random(uint256{uint8_t(9)});
    std::vector<CTransactionRef> txs;
    for (uint32_t i = 0; i < 8; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256{uint8_t(i + 1)}}, 0);
        tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
        txs.push_back(MakeTransactionRef(tx));
    }
    for (size_t round = 0; round < 64; ++round) {
        {
            CTxMemPool::ScopedSnapshotDefer defer(pool);
            for (size_t op = 0; op < 8; ++op) {
                const auto &tx = txs[random.randrange(txs.size())];
                if (pool.exists(tx->GetId())) {
                    pool.removeRecursive(*tx, MemPoolRemovalReason::MANUAL);
                } else {
                    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
                }
            }
        }
        lotus::v2::MerklixOverlayManager rebuilt;
        std::vector<std::tuple<CTransactionRef, int64_t, int64_t>> current;
        for (const auto &item : pool.mapTx.get<entry_id>()) {
            current.emplace_back(item->GetSharedTx(), item->GetFee() / SATOSHI,
                                 item->GetSigChecks());
        }
        AddTransactionsToOverlayBatch(rebuilt, current);
        const auto &actual = pool.GetMerklixOverlay().GetSpeculativeOverlay();
        const auto &expected = rebuilt.GetSpeculativeOverlay();
        BOOST_CHECK_EQUAL(actual.GetTxCount(), expected.GetTxCount());
        BOOST_CHECK(actual.GetSubtreeARoot() == expected.GetSubtreeARoot());
    }
}

BOOST_AUTO_TEST_CASE(contended_overlay_warm_reports_skip_and_reader_flushes) {
    CTxMemPool &pool = *m_node.mempool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    CMutableTransaction tx;
    tx.vin.emplace_back(TxId{uint256{uint8_t(1)}}, 0);
    tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
    auto ref = MakeTransactionRef(tx);
    pool.addUnchecked(entry.FromTx(ref));
    bool logged = false;
    const bool was_enabled = LogInstance().WillLogCategory(BCLog::MEMPOOL);
    LogInstance().EnableCategory(BCLog::MEMPOOL);
    {
        DebugLogHelper capture("Merklix overlay warm deferred: mempool lock busy",
            [&](const std::string *line) { if (line) logged = true; return false; });
        std::thread warmer([&] {
            pool.WarmMerklixOverlayIfNeeded(BlockHash(uint256{uint8_t(1)}), 1, 0);
        });
        warmer.join();
    }
    if (!was_enabled) LogInstance().DisableCategory(BCLog::MEMPOOL);
    BOOST_CHECK(logged);
    BOOST_CHECK_EQUAL(pool.GetMerklixOverlay().GetSpeculativeOverlay().GetTxCount(), 1U);
}

BOOST_AUTO_TEST_CASE(mempool_slab_allocator_churn) {
    // 1. Direct ChunkedSlabAllocator unit tests: single-slot bump allocation,
    // multi-chunk growth, LIFO intrusive freelist reuse, rebind sharing, and
    // n > 1 array allocation fallback.
    {
        ChunkedSlabAllocator<uint64_t, 4> alloc;
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 0U);

        uint64_t *p0 = alloc.allocate(1);
        uint64_t *p1 = alloc.allocate(1);
        uint64_t *p2 = alloc.allocate(1);
        uint64_t *p3 = alloc.allocate(1);
        *p0 = 10;
        *p1 = 20;
        *p2 = 30;
        *p3 = 40;
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 1U);
        BOOST_CHECK_EQUAL(alloc.arena()->FreeListCount(), 0U);
        // Contiguous bump slots within the same chunk:
        BOOST_CHECK_EQUAL(reinterpret_cast<std::byte *>(p1) -
                              reinterpret_cast<std::byte *>(p0),
                          static_cast<std::ptrdiff_t>(sizeof(uint64_t)));

        // 5th allocation triggers a 2nd chunk when SlotsPerChunk == 4:
        uint64_t *p4 = alloc.allocate(1);
        *p4 = 50;
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 2U);

        // Return p1 and p3 to the intrusive freelist and verify LIFO reuse:
        alloc.deallocate(p1, 1);
        alloc.deallocate(p3, 1);
        BOOST_CHECK_EQUAL(alloc.arena()->FreeListCount(), 2U);

        uint64_t *r1 = alloc.allocate(1);
        uint64_t *r2 = alloc.allocate(1);
        BOOST_CHECK_EQUAL(r1, p3);
        BOOST_CHECK_EQUAL(r2, p1);
        BOOST_CHECK_EQUAL(alloc.arena()->FreeListCount(), 0U);
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 2U);

        // Rebind to a larger node type and verify shared resource:
        struct DummyNode {
            uint64_t a;
            uint64_t b;
            uint64_t c;
        };
        ChunkedSlabAllocator<uint64_t, 4>::rebind<DummyNode>::other rebound(
            alloc);
        BOOST_CHECK(rebound == alloc);
        DummyNode *dn = rebound.allocate(1);
        dn->a = 1;
        dn->b = 2;
        dn->c = 3;
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 3U);
        rebound.deallocate(dn, 1);
        BOOST_CHECK_EQUAL(rebound.arena()->FreeListCount(), 1U);

        // Multi-element (n > 1) bucket-array fallback does not allocate slab
        // chunks:
        uint64_t *arr = alloc.allocate(32);
        for (size_t i = 0; i < 32; ++i) {
            arr[i] = i;
        }
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 3U);
        alloc.deallocate(arr, 32);

        alloc.deallocate(p0, 1);
        alloc.deallocate(r2, 1);
        alloc.deallocate(p2, 1);
        alloc.deallocate(r1, 1);
        alloc.deallocate(p4, 1);
        BOOST_CHECK_EQUAL(alloc.arena()->FreeListCount(), 5U);
    }

    // A live sentinel must pin only its own chunk, rather than the whole
    // high-water allocation. Regrowth must not reuse freed chunk pointers.
    {
        ChunkedSlabAllocator<uint64_t, 4> alloc;
        std::vector<uint64_t *> nodes;
        for (uint64_t i = 0; i < 13; ++i) {
            auto *node = alloc.allocate(1);
            *node = i;
            nodes.push_back(node);
        }
        for (size_t i = 1; i < nodes.size(); ++i) alloc.deallocate(nodes[i], 1);
        alloc.resource()->ReleaseUnusedChunks();
        BOOST_CHECK_EQUAL(alloc.resource()->NumAllocatedChunks(), 1U);
        BOOST_CHECK_EQUAL(*nodes[0], 0U);
        nodes.resize(1);
        for (uint64_t i = 1; i < 13; ++i) {
            auto *node = alloc.allocate(1);
            *node = i;
            nodes.push_back(node);
        }
        for (size_t i = 0; i < nodes.size(); ++i) {
            BOOST_CHECK_EQUAL(*nodes[i], i);
            alloc.deallocate(nodes[i], 1);
        }
        alloc.resource()->ReleaseUnusedChunks();
        BOOST_CHECK_EQUAL(alloc.resource()->TotalAllocatedChunkBytes(), 0U);
    }

    // 2. CTxMemPool mapTx and mapNextTx insertion/removal churn test:
    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    pool.clear(/*include_finalized_txs=*/true);

    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);

    constexpr size_t BATCH_SIZE = 64;
    std::vector<CTransactionRef> active_txs;
    active_txs.reserve(BATCH_SIZE);

    auto makeChurnTx = [](int64_t round, int64_t idx) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.resize(2);
        mtx.vin[0].prevout = COutPoint(TxId{FastRandomContext().rand256()}, 0);
        mtx.vin[1].prevout = COutPoint(TxId{FastRandomContext().rand256()}, 1);
        mtx.vout.emplace_back((10000 + round * 100 + idx) * SATOSHI,
                              CScript() << OP_TRUE);
        mtx.vout.emplace_back((20000 + round * 100 + idx) * SATOSHI,
                              CScript() << OP_TRUE);
        return MakeTransactionRef(mtx);
    };

    for (size_t i = 0; i < BATCH_SIZE; ++i) {
        CTransactionRef tx = makeChurnTx(0, static_cast<int64_t>(i));
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
        active_txs.push_back(std::move(tx));
    }

    BOOST_CHECK_EQUAL(pool.size(), BATCH_SIZE);
    BOOST_CHECK_EQUAL(pool.mapNextTx.size(), BATCH_SIZE * 2);

    const size_t tx_chunks_initial =
        pool.mapTx.get_allocator().resource()->NumAllocatedChunks();
    BOOST_CHECK_GE(tx_chunks_initial, 1U);

    const size_t slab_bytes =
        pool.mapTx.get_allocator().resource()->TotalAllocatedChunkBytes() +
        pool.mapNextTx.DynamicMemoryUsage();
    BOOST_CHECK_GE(pool.DynamicMemoryUsage(), slab_bytes);
    const size_t peak_usage = pool.DynamicMemoryUsage();

    // Churn through 3 rounds of evicting half the mempool and refilling back to
    // BATCH_SIZE, verifying slab freelist slot reuse without new chunk growth.
    for (int64_t round = 1; round <= 3; ++round) {
        for (size_t i = 0; i < BATCH_SIZE / 2; ++i) {
            pool.removeRecursive(*active_txs[i], REMOVAL_REASON_DUMMY);
        }
        active_txs.erase(active_txs.begin(),
                         active_txs.begin() + (BATCH_SIZE / 2));
        BOOST_CHECK_EQUAL(pool.size(), BATCH_SIZE / 2);
        BOOST_CHECK_EQUAL(pool.mapNextTx.size(), BATCH_SIZE);

        for (size_t i = 0; i < BATCH_SIZE / 2; ++i) {
            CTransactionRef tx = makeChurnTx(round, static_cast<int64_t>(i));
            pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
            active_txs.push_back(std::move(tx));
        }
        BOOST_CHECK_EQUAL(pool.size(), BATCH_SIZE);
        BOOST_CHECK_EQUAL(pool.mapNextTx.size(), BATCH_SIZE * 2);
        BOOST_CHECK_EQUAL(
            pool.mapTx.get_allocator().resource()->NumAllocatedChunks(),
            tx_chunks_initial);
        // Interior nodes stay bounded by the entries ever live, not by history.
        BOOST_CHECK_LE(pool.mapNextTx.nodeCount(), 256U);
    }

    pool.clear(/*include_finalized_txs=*/true);
    BOOST_CHECK_EQUAL(pool.size(), 0UL);
    BOOST_CHECK(pool.mapNextTx.empty());
    BOOST_CHECK_LT(pool.DynamicMemoryUsage(), peak_usage);
    BOOST_CHECK_EQUAL(pool.mapNextTx.DynamicMemoryUsage(), 0U);
    BOOST_CHECK_EQUAL(pool.mapNextTx.nodeCount(), 0U);
}

BOOST_FIXTURE_TEST_CASE(sibling_spends_leave_no_permanent_memory,
                        TestingSetup) {
    // A parent with two outputs spent in the pool used to pin a spine of about 67
    // interior nodes per parent, invisible to -maxmempool and never recovered.
    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    pool.clear(/*include_finalized_txs=*/true);
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);

    const auto cycle{[&](const TxId &parent) EXCLUSIVE_LOCKS_REQUIRED(pool.cs) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.resize(2);
        mtx.vin[0].prevout = COutPoint(parent, 0);
        mtx.vin[1].prevout = COutPoint(parent, 1);
        mtx.vout.emplace_back(10000 * SATOSHI, CScript() << OP_TRUE);
        const CTransactionRef child{MakeTransactionRef(mtx)};
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(child));
        BOOST_CHECK(pool.mapNextTx.contains(COutPoint(parent, 1)));
        pool.removeRecursive(*child, REMOVAL_REASON_DUMMY);
    }};

    const size_t empty_usage{pool.DynamicMemoryUsage()};
    constexpr size_t PARENTS{5000};
    FastRandomContext rng{/*fDeterministic=*/true};
    for (size_t i = 0; i < PARENTS; ++i) {
        cycle(TxId{rng.rand256()});
    }
    BOOST_CHECK(pool.mapNextTx.empty());
    BOOST_CHECK_LE(pool.mapNextTx.nodeCount(), 1024U);
    BOOST_CHECK_LE(pool.DynamicMemoryUsage(),
                   empty_usage + 1024 * CTxMemPool::NextTxMap::Tree::NodeBytes());

    // The conflict lookup still finds the claimant, and a spender is only ever
    // recorded once per outpoint.
    const TxId parent{rng.rand256()};
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(parent, 7);
    mtx.vout.emplace_back(10000 * SATOSHI, CScript() << OP_TRUE);
    const CTransactionRef spender{MakeTransactionRef(mtx)};
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(spender));
    BOOST_CHECK(pool.GetConflictTx(COutPoint(parent, 7)) == spender);
    BOOST_CHECK(pool.GetConflictTx(COutPoint(parent, 6)) == nullptr);
    BOOST_CHECK(pool.isSpent(COutPoint(parent, 7)));
    pool.clear(/*include_finalized_txs=*/true);
}

BOOST_AUTO_TEST_CASE(MakeTransactionRefConcurrentChurn) {
    // CTransactionRefs are created on network/RPC threads and released on
    // validation threads. Churn them through a bounded queue from 8
    // producers to 4 consumers and check every transaction arrives intact.
    constexpr uint32_t PRODUCERS{8};
    constexpr uint32_t CONSUMERS{4};
    constexpr uint32_t PER_PRODUCER{20000};
    constexpr size_t QUEUE_CAPACITY{1024};

    std::mutex mutex;
    std::condition_variable cv_not_full, cv_not_empty;
    std::deque<CTransactionRef> queue;
    uint32_t producers_done{0};

    std::vector<std::thread> threads;
    for (uint32_t p = 0; p < PRODUCERS; ++p) {
        threads.emplace_back([&, p] {
            for (uint32_t i = 0; i < PER_PRODUCER; ++i) {
                CMutableTransaction mtx;
                mtx.nLockTime = p;
                mtx.vin.emplace_back(TxId{uint256{uint8_t(p + 1)}}, i);
                mtx.vout.emplace_back(int64_t(p) * PER_PRODUCER * SATOSHI +
                                          int64_t(i) * SATOSHI,
                                      CScript() << OP_TRUE);
                CTransactionRef tx = MakeTransactionRef(std::move(mtx));
                std::unique_lock lock(mutex);
                cv_not_full.wait(
                    lock, [&] { return queue.size() < QUEUE_CAPACITY; });
                queue.push_back(std::move(tx));
                cv_not_empty.notify_one();
            }
            std::lock_guard lock(mutex);
            ++producers_done;
            cv_not_empty.notify_all();
        });
    }

    std::vector<uint64_t> consumed(CONSUMERS, 0);
    std::vector<uint64_t> errors(CONSUMERS, 0);
    std::vector<std::unordered_set<const CTransaction *>> addresses(CONSUMERS);
    for (uint32_t c = 0; c < CONSUMERS; ++c) {
        threads.emplace_back([&, c] {
            while (true) {
                CTransactionRef tx;
                {
                    std::unique_lock lock(mutex);
                    cv_not_empty.wait(lock, [&] {
                        return !queue.empty() || producers_done == PRODUCERS;
                    });
                    if (queue.empty()) {
                        return;
                    }
                    tx = std::move(queue.front());
                    queue.pop_front();
                    cv_not_full.notify_one();
                }
                const Amount expected{
                    int64_t(tx->nLockTime) * PER_PRODUCER * SATOSHI +
                    int64_t(tx->vin[0].prevout.GetN()) * SATOSHI};
                if (tx->vin.size() != 1 || tx->vout.size() != 1 ||
                    tx->vout[0].nValue != expected ||
                    (consumed[c] % 64 == 0 &&
                     tx->GetId() != CMutableTransaction(*tx).GetId())) {
                    ++errors[c];
                }
                addresses[c].insert(tx.get());
                ++consumed[c];
                // tx is released here, on a different thread than the one
                // that allocated it.
            }
        });
    }
    for (auto &thread : threads) {
        thread.join();
    }

    uint64_t total{0};
    std::unordered_set<const CTransaction *> distinct;
    for (uint32_t c = 0; c < CONSUMERS; ++c) {
        BOOST_CHECK_EQUAL(errors[c], 0U);
        total += consumed[c];
        distinct.insert(addresses[c].begin(), addresses[c].end());
    }
    BOOST_CHECK_EQUAL(total, uint64_t{PRODUCERS} * PER_PRODUCER);
    // At most QUEUE_CAPACITY + a few in-flight transactions and per-thread
    // magazines are live at once, so slots must be recycled.
    BOOST_CHECK_LT(distinct.size(), total / 8);

    // References created after the churn still work normally.
    CMutableTransaction mtx;
    mtx.vout.emplace_back(SATOSHI, CScript() << OP_TRUE);
    const CTransactionRef tx = MakeTransactionRef(mtx);
    BOOST_CHECK(tx->GetId() == mtx.GetId());
}

BOOST_AUTO_TEST_CASE(DeserializeTransactionRef) {
    // CTransactionRefs read from the network or from blocks are deserialized
    // through the slab-backed Unserialize overload.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(TxId{uint256{uint8_t(7)}}, 3);
    mtx.vout.emplace_back(42 * SATOSHI, CScript() << OP_TRUE);
    const CTransactionRef expected = MakeTransactionRef(mtx);

    DataStream ss{};
    ss << expected;
    CTransactionRef ptx;
    ss >> ptx;
    BOOST_REQUIRE(ptx);
    BOOST_CHECK(ptx->GetHash() == expected->GetHash());

    std::vector<CTransactionRef> vtx{expected, expected};
    DataStream block_ss{};
    block_ss << vtx;
    std::vector<CTransactionRef> decoded;
    block_ss >> decoded;
    BOOST_REQUIRE_EQUAL(decoded.size(), 2U);
    BOOST_CHECK(decoded[0]->GetHash() == expected->GetHash());
    BOOST_CHECK(decoded[0] != decoded[1]);
}

BOOST_AUTO_TEST_CASE(lock_free_tx_tree_lookups) {
    CTxMemPool &pool = *m_node.mempool;
    TestMemPoolEntryHelper entry;
    CMutableTransaction mtx;
    mtx.vin.emplace_back(TxId{uint256{uint8_t(42)}}, 0);
    mtx.vout.emplace_back(5000 * SATOSHI, CScript() << OP_TRUE);
    const CTransactionRef tx = MakeTransactionRef(mtx);
    const TxId txid = tx->GetId();

    {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(entry.Fee(1200 * SATOSHI).Time(777).FromTx(tx));
    }

    // Exercise lock-free exists, get, info, and getEntry without pool.cs
    BOOST_CHECK(pool.exists(txid));
    BOOST_CHECK(!pool.exists(TxId{uint256{uint8_t(99)}}));
    const CTransactionRef got = pool.get(txid);
    BOOST_REQUIRE(got != nullptr);
    BOOST_CHECK(got->GetId() == txid);
    const TxMempoolInfo info = pool.info(txid);
    BOOST_REQUIRE(info.tx != nullptr);
    BOOST_CHECK(info.tx->GetId() == txid);
    BOOST_CHECK_EQUAL(info.fee, 1200 * SATOSHI);
    BOOST_CHECK_EQUAL(info.m_time.count(), 777);
    const auto rcu_entry = pool.getEntry(txid);
    BOOST_REQUIRE(rcu_entry != nullptr);
    BOOST_CHECK(rcu_entry->GetTx().GetId() == txid);
    const uint64_t sequence = rcu_entry->GetSequence();
    BOOST_CHECK(pool.info_for_relay(txid, sequence + 1).tx != nullptr);
    BOOST_CHECK(pool.info_for_relay(txid, sequence).tx == nullptr);

    // None of these may wait for a thread that holds the pool lock.
    {
        LOCK(pool.cs);
        auto reader = std::async(std::launch::async, [&] {
            return pool.exists(txid) && pool.get(txid) != nullptr &&
                   pool.info(txid).tx != nullptr &&
                   pool.getEntry(txid) != nullptr &&
                   pool.info_for_relay(txid, UINT64_MAX).tx != nullptr &&
                   pool.isSpent(mtx.vin[0].prevout);
        });
        BOOST_REQUIRE(reader.wait_for(std::chrono::seconds{30}) ==
                      std::future_status::ready);
        BOOST_CHECK(reader.get());
    }

    {
        LOCK2(cs_main, pool.cs);
        pool.removeRecursive(*tx, MemPoolRemovalReason::MANUAL);
    }
    BOOST_CHECK(!pool.exists(txid));
    BOOST_CHECK(pool.get(txid) == nullptr);
    BOOST_CHECK(pool.info(txid).tx == nullptr);
    BOOST_CHECK(pool.getEntry(txid) == nullptr);
    BOOST_CHECK(pool.info_for_relay(txid, UINT64_MAX).tx == nullptr);
}

BOOST_FIXTURE_TEST_CASE(unbroadcast_flag_count_and_log_stay_coherent,
                        TestingSetup) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);
    {
        LOCK2(cs_main, pool.cs);
        pool.clear(/*include_finalized_txs=*/true);
    }
    FastRandomContext rng{/*fDeterministic=*/true};
    const auto make_tx{[&] {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(TxId{rng.rand256()}, 0);
        mtx.vout.emplace_back(10000 * SATOSHI, CScript() << OP_TRUE);
        return MakeTransactionRef(mtx);
    }};
    const auto add_to_pool{[&](const CTransactionRef &tx) {
        LOCK2(cs_main, pool.cs);
        pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
    }};

    // A transaction that isn't in the pool can't become unbroadcast, and the flag
    // doesn't survive removal and re-admission.
    const CTransactionRef tx{make_tx()};
    pool.AddUnbroadcastTx(tx->GetId());
    BOOST_CHECK_EQUAL(pool.GetUnbroadcastTxCount(), 0U);
    add_to_pool(tx);
    pool.AddUnbroadcastTx(tx->GetId());
    pool.AddUnbroadcastTx(tx->GetId());
    BOOST_CHECK_EQUAL(pool.GetUnbroadcastTxCount(), 1U);
    BOOST_CHECK(pool.IsUnbroadcastTx(tx->GetId()));
    BOOST_CHECK_EQUAL(pool.GetUnbroadcastTxs().size(), 1U);
    {
        LOCK2(cs_main, pool.cs);
        pool.removeRecursive(*tx, REMOVAL_REASON_DUMMY);
    }
    BOOST_CHECK_EQUAL(pool.GetUnbroadcastTxCount(), 0U);
    add_to_pool(tx);
    BOOST_CHECK(!pool.IsUnbroadcastTx(tx->GetId()));
    BOOST_CHECK(pool.GetUnbroadcastTxs().empty());

    // Racing submissions against removal must leave the count equal to the flags.
    constexpr size_t RACE_TXS{4000};
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < RACE_TXS; ++i) {
        txs.push_back(make_tx());
        add_to_pool(txs.back());
    }
    std::thread submitter{[&] {
        for (const auto &racing : txs) {
            pool.AddUnbroadcastTx(racing->GetId());
        }
    }};
    size_t removed{0};
    for (const auto &racing : txs) {
        LOCK2(cs_main, pool.cs);
        pool.removeRecursive(*racing, REMOVAL_REASON_DUMMY);
        ++removed;
    }
    submitter.join();
    BOOST_CHECK_EQUAL(removed, RACE_TXS);
    BOOST_CHECK_EQUAL(pool.GetUnbroadcastTxCount(), 0U);
    BOOST_CHECK(pool.GetUnbroadcastTxs().empty());
    {
        LOCK2(cs_main, pool.cs);
        pool.clear(/*include_finalized_txs=*/true);
    }
}

BOOST_FIXTURE_TEST_CASE(relay_watermark_and_removal_sequence, TestingSetup) {
    CTxMemPool &pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    entry.SigChecks(0);
    LOCK2(cs_main, pool.cs);
    pool.clear(/*include_finalized_txs=*/true);

    const uint64_t first_watermark{pool.GetRelayAdmissionWatermark()};
    const uint64_t first_sequence{pool.GetRemovalSequence()};
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.emplace_back(TxId{uint256::ONE}, 0);
    mtx.vout.emplace_back(10000 * SATOSHI, CScript() << OP_TRUE);
    const CTransactionRef tx{MakeTransactionRef(mtx)};

    // An admission moves only the watermark, and to the id the entry was given.
    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
    BOOST_CHECK_EQUAL(pool.GetRelayAdmissionWatermark(), first_watermark + 1);
    BOOST_CHECK_EQUAL(pool.getEntry(tx->GetId())->GetEntryId(),
                      pool.GetRelayAdmissionWatermark());
    BOOST_CHECK_EQUAL(pool.GetRemovalSequence(), first_sequence);

    // A removal moves only the sequence, and the entry is gone once it has moved.
    pool.removeRecursive(*tx, REMOVAL_REASON_DUMMY);
    BOOST_CHECK(!pool.exists(tx->GetId()));
    BOOST_CHECK_EQUAL(pool.GetRemovalSequence(), first_sequence + 1);
    BOOST_CHECK_EQUAL(pool.GetRelayAdmissionWatermark(), first_watermark + 1);

    pool.addUnchecked(entry.Fee(1000 * SATOSHI).FromTx(tx));
    pool.clear(/*include_finalized_txs=*/true);
    BOOST_CHECK_GT(pool.GetRemovalSequence(), first_sequence + 1);
}

BOOST_AUTO_TEST_CASE(size_reads_do_not_wait_for_the_mempool_lock) {
    CTxMemPool &pool{*Assert(m_node.mempool)};
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vout.resize(1);
    tx.vout[0].scriptPubKey = CScript() << OP_1 << OP_EQUAL;
    tx.vout[0].nValue = 1 * COIN;
    const CTransactionRef ref{MakeTransactionRef(tx)};
    pool.addUnchecked(entry.FromTx(ref));

    // On another thread, as this one holds the recursive cs.
    auto add_result = std::async(std::launch::async, [&] { return pool.size(); });
    BOOST_REQUIRE(add_result.wait_for(std::chrono::seconds{10}) ==
                  std::future_status::ready);
    BOOST_CHECK_EQUAL(add_result.get(), 1U);

    // The count follows removal and clearing as well as additions.
    pool.removeRecursive(*ref, MemPoolRemovalReason::MANUAL);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    pool.addUnchecked(entry.FromTx(ref));
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    pool.clear();
    BOOST_CHECK_EQUAL(pool.size(), 0U);
}

BOOST_AUTO_TEST_CASE(limit_size_acts_only_when_there_is_something_to_do) {
    CTxMemPool &pool{*Assert(m_node.mempool)};
    LOCK2(cs_main, pool.cs);
    Assert(pool.size() == 0);
    CCoinsViewCache &coins{m_node.chainman->ActiveChainstate().CoinsTip()};
    TestMemPoolEntryHelper entry;

    const auto make_tx = [](int n) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].scriptSig = CScript() << OP_1;
        tx.vin[0].prevout = COutPoint(TxId{ArithToUint256(n)}, 0);
        tx.vout.resize(1);
        tx.vout[0].scriptPubKey = CScript() << OP_1 << OP_EQUAL;
        tx.vout[0].nValue = 1 * COIN;
        return MakeTransactionRef(tx);
    };

    // Nothing is expired and the pool is under its limit: no change.
    const int64_t now{GetTime()};
    pool.addUnchecked(entry.Time(now).FromTx(make_tx(1)));
    pool.LimitSize(coins);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK_EQUAL(pool.Expire(std::chrono::seconds{now}), 0);
    BOOST_CHECK_EQUAL(pool.size(), 1U);

    // An expired entry goes, though the pool is under its limit.
    const auto expiry{std::chrono::duration_cast<std::chrono::seconds>(
        pool.m_opts.expiry)};
    const CTransactionRef old_tx{make_tx(2)};
    pool.addUnchecked(entry.Time(now - expiry.count() - 1).FromTx(old_tx));
    BOOST_CHECK_EQUAL(pool.size(), 2U);
    pool.LimitSize(coins);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK(!pool.exists(old_tx->GetId()));

    // Over the limit with nothing expired: trimmed.
    pool.TrimToSize(pool.DynamicMemoryUsageLocked());
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    pool.TrimToSize(0);
    BOOST_CHECK_EQUAL(pool.size(), 0U);

    // A fee delta is still applied once there is one.
    const CTransactionRef prioritised{make_tx(3)};
    pool.PrioritiseTransaction(prioritised->GetId(), 7 * SATOSHI);
    pool.addUnchecked(entry.Fee(100 * SATOSHI).Time(now).FromTx(prioritised));
    BOOST_CHECK_EQUAL(
        pool.info(prioritised->GetId()).nFeeDelta, 7 * SATOSHI);
    pool.ClearPrioritisation(prioritised->GetId());
    pool.removeRecursive(*prioritised, MemPoolRemovalReason::MANUAL);
}

BOOST_AUTO_TEST_CASE(a_mint_input_claims_and_releases_no_outpoint) {
    // A mint input names its token: (token id, 0) is no coin, and a pool
    // entry claims no outpoint for it. Removing the entry, or connecting a
    // block that holds a mint, must then leave the claims of other entries
    // alone.
    //
    // Nothing but equal identifiers shows the difference, so this test makes
    // them equal: a payment spends output 0 of a transaction whose id has the
    // bytes of the token's id. On the network that takes a hash collision.
    const TxId shared{uint256S("5a")};
    const auto payment_of{[&](int64_t value) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(shared, 0);
        tx.vin[0].scriptSig = CScript() << OP_11;
        tx.vout.resize(1);
        tx.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        tx.vout[0].nValue = value * SATOSHI;
        return tx;
    }};
    const auto mint_of{[&](int64_t value) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        tx.vin.resize(2);
        tx.vin[0].prevout = COutPoint(TxId(uint256S("77")), 1);
        tx.vin[0].nFlags = 1;
        tx.vin[1].prevout = COutPoint(shared, 0);
        tx.vin[1].nFlags = 3;
        lotus::v2::BranchWitness witness;
        witness.script = {0x51};
        tx.vin[0].vWitnesses = {witness};
        tx.vin[1].vWitnesses = {witness};
        tx.vout = {V0LeafOutput(value * SATOSHI, CScript() << OP_11)};
        return tx;
    }};
    const CTransaction payment{payment_of(1000)};
    const CTransaction mint{mint_of(2000)};
    const COutPoint coin{shared, 0};

    TestMemPoolEntryHelper entry;
    CTxMemPool &pool = *Assert(m_node.mempool);
    LOCK2(::cs_main, pool.cs);
    const auto claimant{[&]() -> const CTransaction * {
        return pool.mapNextTx.get(coin).value_or(nullptr).get();
    }};

    // A mint leaves the pool for a reason other than a block (here, as a
    // conflict would remove it): the payment keeps its claim on the coin.
    pool.addUnchecked(entry.FromTx(CMutableTransaction(payment)));
    pool.addUnchecked(entry.FromTx(CMutableTransaction(mint)));
    BOOST_REQUIRE(claimant() != nullptr);
    BOOST_CHECK(*claimant() == payment);
    pool.removeRecursive(mint, MemPoolRemovalReason::CONFLICT);
    BOOST_CHECK(!pool.exists(mint.GetId()));
    BOOST_REQUIRE(pool.exists(payment.GetId()));
    BOOST_REQUIRE(claimant() != nullptr);
    BOOST_CHECK(*claimant() == payment);

    // The same when the mint leaves because a block held it.
    pool.addUnchecked(entry.FromTx(CMutableTransaction(mint)));
    pool.removeConflicts(mint);
    BOOST_CHECK(pool.exists(payment.GetId()));
    pool.removeRecursive(mint, MemPoolRemovalReason::BLOCK);
    BOOST_CHECK(!pool.exists(mint.GetId()));
    BOOST_REQUIRE(pool.exists(payment.GetId()));
    BOOST_REQUIRE(claimant() != nullptr);
    BOOST_CHECK(*claimant() == payment);

    // A block's mint that was never in the pool evicts nothing.
    pool.removeConflicts(CTransaction{mint_of(3000)});
    BOOST_CHECK(pool.exists(payment.GetId()));

    // The claim still does its work: a block that spends the coin evicts the
    // payment.
    pool.removeConflicts(CTransaction{payment_of(4000)});
    BOOST_CHECK(!pool.exists(payment.GetId()));
}

BOOST_AUTO_TEST_SUITE_END()
