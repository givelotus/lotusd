// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <policy/policy.h>
#include <core_io.h>
#include <kernel/disconnected_transactions.h>
#include <key_io.h>
#include <lotus_v2/commitment.h>
#include <node/snapshot.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <rpc/blockchain.h>
#include <rpc/server.h>
#include <addresstype.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <test/util/native_snapshot_setup.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/task_runner.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <memory>
#include <set>
#include <thread>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(rpc_batch_snapshot_tests, NativeSnapshotChainSetup)

BOOST_AUTO_TEST_CASE(testrawtxbatch_and_submitrawtxbatch_all_or_nothing) {
    GlobalConfig config;
    const Amount value = m_coinbase_txns[0]->vout[0].nValue;
    const auto parent_mtx = CreateNativeMempoolTransaction(
        m_coinbase_txns[0], 0, value - 20'000 * SATOSHI);
    const auto parent_tx = MakeTransactionRef(parent_mtx);
    const auto child_mtx = CreateNativeMempoolTransaction(
        parent_tx, 0, value - 40'000 * SATOSHI);
    const auto child_tx = MakeTransactionRef(child_mtx);
    // Both genuine coinbase-funded spends passed admission. Reset only the
    // fixture pool before exercising the RPC's all-or-nothing transitions.
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 2U);
    m_node.mempool->clear(true);
    // Also create an invalid transaction spending a nonexistent outpoint.
    CMutableTransaction invalid_mtx = child_mtx;
    invalid_mtx.vin[0].prevout = COutPoint(TxId(uint256::ONE), 0);
    CTransactionRef invalid_tx = MakeTransactionRef(invalid_mtx);

    const std::string parent_hex = EncodeHexTx(*parent_tx);
    const std::string child_hex = EncodeHexTx(*child_tx);
    const std::string invalid_hex = EncodeHexTx(*invalid_tx);

    // 1. testrawtxbatch([parent, child]) should succeed without mutating mempool.
    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "testrawtxbatch";
        UniValue arr(UniValue::VARR);
        arr.push_back(parent_hex);
        arr.push_back(child_hex);
        req.params = UniValue(UniValue::VARR);
        req.params.push_back(std::move(arr));

        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK_MESSAGE(res.find_value("allowed").get_bool(), res.write());
        const UniValue &results = res.find_value("results").get_array();
        BOOST_REQUIRE_EQUAL(results.size(), 2U);
        BOOST_CHECK_EQUAL(results[0].find_value("allowed").get_bool(), true);
        BOOST_CHECK_EQUAL(results[1].find_value("allowed").get_bool(), true);
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }

    // 2. submitrawtxbatch([parent, invalid]) must reject the entire batch
    // (all-or-nothing) and leave mempool empty.
    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "submitrawtxbatch";
        UniValue arr(UniValue::VARR);
        arr.push_back(parent_hex);
        arr.push_back(invalid_hex);
        req.params = UniValue(UniValue::VARR);
        req.params.push_back(std::move(arr));

        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK_EQUAL(res.find_value("accepted").get_bool(), false);
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }

    // 3. submitrawtxbatch([parent, child]) must accept both transactions and
    // update the RCU mempool snapshot.
    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "submitrawtxbatch";
        UniValue arr(UniValue::VARR);
        arr.push_back(parent_hex);
        arr.push_back(child_hex);
        req.params = UniValue(UniValue::VARR);
        req.params.push_back(std::move(arr));

        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK_EQUAL(res.find_value("accepted").get_bool(), true);
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 2U);

        JSONRPCRequest mp_req;
        mp_req.context = &m_node;
        mp_req.strMethod = "getrawmempool";
        mp_req.params = UniValue(UniValue::VARR);
        UniValue raw_mp = tableRPC.execute(config, mp_req);
        BOOST_CHECK_EQUAL(raw_mp.get_array().size(), 2U);
    }

}

BOOST_AUTO_TEST_CASE(atomic_batch_rejects_capacity_without_partial_admission) {
    const Amount value = m_coinbase_txns[0]->vout[0].nValue;
    const auto parent = MakeTransactionRef(CreateNativeMempoolTransaction(
        m_coinbase_txns[0], 0, value - 20'000 * SATOSHI));
    const auto child = MakeTransactionRef(CreateNativeMempoolTransaction(
        parent, 0, value - 40'000 * SATOSHI));
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 2U);
    m_node.mempool->clear(true);
    auto options = m_node.mempool->m_opts;
    const auto ordinary_capacity = options.max_size_bytes;
    options.max_size_bytes = 1;
    CTxMemPool small_pool(GetConfig(), options);
    {
        LOCK(cs_main);
        const auto result = ProcessRawTxBatch(m_node.chainman->ActiveChainstate(),
                                              small_pool, {parent, child}, false);
        BOOST_CHECK(!result.m_state.IsValid());
        BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "mempool full");
    }
    BOOST_CHECK_EQUAL(small_pool.size(), 0U);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);

    // The same batch must actually validate/admit when capacity is available.
    options.max_size_bytes = ordinary_capacity;
    options.signals = nullptr;
    CTxMemPool roomy_pool(GetConfig(), options);
    {
        LOCK(cs_main);
        const auto control = ProcessRawTxBatch(m_node.chainman->ActiveChainstate(),
                                               roomy_pool, {parent, child}, false);
        BOOST_REQUIRE_MESSAGE(control.m_state.IsValid(), control.m_state.ToString());
        BOOST_CHECK_EQUAL(roomy_pool.size(), 2U);
    }
}

BOOST_AUTO_TEST_CASE(atomic_batch_capacity_accounts_for_parent_child_links) {
    CMutableTransaction parent;
    parent.vin.emplace_back(COutPoint(TxId(uint256S("1234")), 0));
    parent.vout.emplace_back(10'000 * SATOSHI, CScript() << OP_TRUE);
    parent.vout.emplace_back(10'000 * SATOSHI, CScript() << OP_TRUE);
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint(parent.GetId(), 0));
    child.vin.emplace_back(COutPoint(parent.GetId(), 1));
    child.vout.emplace_back(10'000 * SATOSHI, CScript() << OP_TRUE);
    auto options = m_node.mempool->m_opts;
    options.signals = nullptr;
    size_t measured_usage;
    size_t next_tx_growth;
    {
        CTxMemPool measured(GetConfig(), options);
        LOCK2(cs_main, measured.cs);
        measured.addUnchecked(TestMemPoolEntryHelper().FromTx(parent));
        const size_t next_tx_before{measured.mapNextTx.DynamicMemoryUsage()};
        measured.addUnchecked(TestMemPoolEntryHelper().FromTx(child));
        measured_usage = measured.DynamicMemoryUsage();
        next_tx_growth = measured.mapNextTx.DynamicMemoryUsage() - next_tx_before;
    }
    // CanFitRawTxBatch reserves NextTxMap::EntryUsageUpperBound() per input: the
    // entry and one interior node. The outpoint salt is drawn per process, so in
    // some runs a route shares more nibbles and the child's inputs add more nodes;
    // then the estimate falls short by exactly those, and by nothing else.
    const size_t reserved =
        child.vin.size() * CTxMemPool::NextTxMap::EntryUsageUpperBound();
    const size_t short_by = next_tx_growth > reserved ? next_tx_growth - reserved : 0;
    for (const bool exact_fit : {false, true}) {
        options.max_size_bytes = exact_fit ? (measured_usage + reserved)
                                           : (measured_usage - 1 - short_by);
        CTxMemPool bounded(GetConfig(), options);
        LOCK2(cs_main, bounded.cs);
        bounded.addUnchecked(TestMemPoolEntryHelper().FromTx(parent));
        auto entry = TestMemPoolEntryHelper().FromTx(child);
        BOOST_CHECK_EQUAL(bounded.CanFitRawTxBatch({entry.get()}), exact_fit);
        BOOST_CHECK_EQUAL(bounded.size(), 1U);
        if (exact_fit) {
            bounded.addUnchecked(entry);
            BOOST_CHECK_EQUAL(bounded.DynamicMemoryUsage(), measured_usage);
        }
    }
}

// The capacity check is an estimate. When a batch passes it and still takes the
// pool over its limit, the pool is trimmed, and what is evicted is not accepted.
BOOST_AUTO_TEST_CASE(a_batch_over_the_estimate_trims_the_pool) {
    struct Events final : public CValidationInterface {
        std::vector<TxId> added;
        std::set<TxId> removed;
        void TransactionsAddedToMempoolBatch(
            const std::vector<MempoolAddedBatchItem> &items, int64_t) override {
            BOOST_CHECK(removed.empty());
            for (const auto &item : items) {
                added.push_back(item.tx->GetId());
            }
        }
        void TransactionRemovedFromMempool(const CTransactionRef &tx,
                                           MemPoolRemovalReason reason,
                                           uint64_t) override {
            BOOST_CHECK(reason == MemPoolRemovalReason::SIZELIMIT);
            removed.insert(tx->GetId());
        }
    };
    struct Case {
        Amount filler_fee, parent_fee, child_fee;
        bool parent_stays, child_stays;
    };
    constexpr size_t FILLED{300};
    const Amount value = m_coinbase_txns[0]->vout[0].nValue;
    Chainstate &chainstate = m_node.chainman->ActiveChainstate();
    GlobalConfig config;
    int tries{0};

    for (const Case &c :
         {Case{Amount::zero(), 20'000 * SATOSHI, 40'000 * SATOSHI, true, true},
          Case{COIN, 160'000 * SATOSHI, 20'000 * SATOSHI, true, false},
          Case{COIN, 20'000 * SATOSHI, 40'000 * SATOSHI, false, false}}) {
        const auto fill = [&](CTxMemPool &pool, size_t first) {
            LOCK2(cs_main, pool.cs);
            for (size_t k = 0; k < FILLED; ++k) {
                CMutableTransaction tx;
                tx.vin.emplace_back(
                    COutPoint(TxId(uint256S(strprintf("%x", first + k))), 0));
                tx.vout.emplace_back(1000 * SATOSHI, CScript() << OP_TRUE);
                pool.addUnchecked(TestMemPoolEntryHelper()
                                      .Time(GetTime())
                                      .Fee(c.filler_fee)
                                      .FromTx(tx));
            }
        };
        // Repeat until the estimate falls short.
        bool trimmed{false};
        for (int i = 0; i < 2000 && !trimmed; ++i, ++tries) {
            const size_t first{0x1000 + tries * FILLED};
            const Amount parent_value =
                value - c.parent_fee - tries * SATOSHI;
            const auto parent = MakeTransactionRef(CreateNativeMempoolTransaction(
                m_coinbase_txns[0], 0, parent_value));
            const auto child = MakeTransactionRef(CreateNativeMempoolTransaction(
                parent, 0, parent_value - c.child_fee));
            m_node.mempool->clear(true);
            auto options = m_node.mempool->m_opts;
            options.signals = nullptr;
            size_t needed;
            {
                CTxMemPool pool(GetConfig(), options);
                fill(pool, first);
                LOCK(cs_main);
                BOOST_REQUIRE(
                    ProcessRawTxBatch(chainstate, pool, {parent, child}, false)
                        .m_state.IsValid());
                needed = pool.DynamicMemoryUsage();
            }
            ValidationSignals signals(
                std::make_unique<util::ImmediateTaskRunner>());
            Events events;
            signals.RegisterValidationInterface(&events);
            options.signals = &signals;
            options.max_size_bytes = needed - 1;
            auto limited = std::make_unique<CTxMemPool>(GetConfig(), options);
            CTxMemPool &pool = *limited;
            fill(pool, first);

            JSONRPCRequest req;
            req.context = &m_node;
            req.strMethod = "submitrawtxbatch";
            UniValue batch(UniValue::VARR);
            batch.push_back(EncodeHexTx(*parent));
            batch.push_back(EncodeHexTx(*child));
            req.params = UniValue(UniValue::VARR);
            req.params.push_back(std::move(batch));
            std::swap(m_node.mempool, limited);
            const UniValue res = tableRPC.execute(config, req);
            std::swap(m_node.mempool, limited);

            BOOST_CHECK_LE(pool.DynamicMemoryUsage(), needed - 1);
            if (events.added.empty()) {
                BOOST_CHECK(!res.find_value("accepted").get_bool());
                BOOST_CHECK_EQUAL(res.find_value("package-error").get_str(),
                                  "mempool full");
                BOOST_CHECK(events.removed.empty());
                BOOST_CHECK_EQUAL(pool.size(), FILLED);
            } else {
                trimmed = true;
                BOOST_CHECK(events.added == std::vector<TxId>({parent->GetId(),
                                                               child->GetId()}));
                BOOST_CHECK(!events.removed.empty());
                BOOST_CHECK_EQUAL(pool.size() + events.removed.size(),
                                  FILLED + 2);
                BOOST_CHECK_EQUAL(res.find_value("accepted").get_bool(),
                                  c.parent_stays && c.child_stays);
                const UniValue &results = res.find_value("results").get_array();
                BOOST_REQUIRE_EQUAL(results.size(), 2U);
                const auto check = [&](const CTransactionRef &tx,
                                       const UniValue &result, bool stays) {
                    const TxId txid = tx->GetId();
                    BOOST_CHECK_EQUAL(pool.exists(txid), stays);
                    BOOST_CHECK_EQUAL(events.removed.count(txid), !stays);
                    BOOST_CHECK_EQUAL(
                        WITH_LOCK(pool.cs, return pool.IsUnbroadcastTx(txid)),
                        stays);
                    BOOST_CHECK_EQUAL(result.find_value("allowed").get_bool(),
                                      stays);
                    if (!stays) {
                        BOOST_CHECK_EQUAL(
                            result.find_value("reject-reason").get_str(),
                            "mempool full");
                    }
                };
                check(parent, results[0], c.parent_stays);
                check(child, results[1], c.child_stays);
            }
            signals.UnregisterAllValidationInterfaces();
        }
        BOOST_CHECK(trimmed);
    }
    BOOST_TEST_MESSAGE("the estimate fell short three times in " << tries
                                                                 << " tries");
}

BOOST_AUTO_TEST_CASE(parallel_batch_decode_reports_earliest_error_without_admission) {
    GlobalConfig config;
    const auto tx = CreateNativeMempoolTransaction(m_coinbase_txns[0], 0,
        m_coinbase_txns[0]->vout[0].nValue - 20'000 * SATOSHI);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 1U);
    m_node.mempool->clear(true);
    JSONRPCRequest req;
    req.context = &m_node; req.strMethod = "submitrawtxbatch";
    req.params = UniValue(UniValue::VARR);
    UniValue batch(UniValue::VARR);
    for (size_t i = 0; i < 40; ++i) {
        batch.push_back(i == 7 ? "badhex-at-seven" :
                       i == 35 ? "badhex-at-thirtyfive" : EncodeHexTx(CTransaction(tx)));
    }
    req.params.push_back(std::move(batch));
    BOOST_CHECK_EXCEPTION(tableRPC.execute(config, req), UniValue, [](const UniValue &e) {
        return e.find_value("message").get_str() == "TX decode failed: badhex-at-seven";
    });
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}


BOOST_AUTO_TEST_CASE(batch_decode_preserves_order_after_reused_worker_failures) {
    GlobalConfig config;
    std::vector<std::string> hexes, ids;
    for (size_t i = 0; i < 40; ++i) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.emplace_back(COutPoint(TxId(uint256::ONE), uint32_t(i)));
        tx.vout.emplace_back(10'000 * SATOSHI, CScript() << OP_TRUE);
        const auto immutable = MakeTransactionRef(std::move(tx));
        hexes.push_back(EncodeHexTx(*immutable));
        ids.push_back(immutable->GetId().GetHex());
    }
    for (const auto *method : {"testrawtxbatch", "submitrawtxbatch"}) {
        for (unsigned pass = 0; pass < 4; ++pass) {
            JSONRPCRequest req;
            req.context = &m_node;
            req.strMethod = method;
            req.params = UniValue(UniValue::VARR);
            UniValue batch(UniValue::VARR);
            for (size_t i = 0; i < hexes.size(); ++i) {
                batch.push_back(pass % 2 && i == 3 ? "bad-first" :
                                pass % 2 && i == 35 ? "bad-later" : hexes[i]);
            }
            req.params.push_back(std::move(batch));
            if (pass % 2) {
                BOOST_CHECK_EXCEPTION(tableRPC.execute(config, req), UniValue,
                    [](const UniValue &error) {
                        return error.find_value("message").get_str() ==
                               "TX decode failed: bad-first";
                    });
            } else {
                const auto result = tableRPC.execute(config, req);
                const auto &rows = result.find_value("results").get_array();
                BOOST_REQUIRE_EQUAL(rows.size(), ids.size());
                for (size_t i = 0; i < ids.size(); ++i) {
                    BOOST_CHECK_EQUAL(rows[i].find_value("txid").get_str(), ids[i]);
                }
            }
            BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
        }
    }
}

// The eCash resolved-input/BIP68 differential belongs to the legacy V2
// transaction interface. Native V7 admission uses authenticated disk/overlay
// inputs and is covered by the native admission/VM suites; do not retain a
// legacy CCoinsTip fixture here as an empty or systematically rejected pass.

BOOST_AUTO_TEST_SUITE_END()
