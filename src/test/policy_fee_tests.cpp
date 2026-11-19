// Copyright (c) 2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config.h>
#include <core_io.h>
#include <protocol.h>
#include <streams.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <addresstype.h>
#include <script/solver.h>
#include <common/args.h>
#include <consensus/consensus.h>
#include <validation.h>
#include <consensus/amount.h>
#include <feerate.h>
#include <key.h>
#include <lotus_v2/fee_hysteresis.h>
#include <lotus_v2/vm.h>
#include <policy/fees.h>
#include <primitives/v2_outputs.h>
#include <rpc/server.h>
#include <rpc/protocol.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <test/util/setup_common.h>
#include <test/util/native_snapshot_setup.h>
#include <test/util/transaction_utils.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(policy_fee_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(FeeRounder) {
    FastRandomContext rng{/*fDeterministic=*/true};
    FeeFilterRounder fee_rounder{CFeeRate{1000 * SATOSHI}, rng};

    // check that 1000 rounds to 974 or 1071
    std::set<Amount> results;
    while (results.size() < 2) {
        results.emplace(fee_rounder.round(1000 * SATOSHI));
    }
    BOOST_CHECK_EQUAL(*results.begin(), 974 * SATOSHI);
    BOOST_CHECK_EQUAL(*++results.begin(), 1071 * SATOSHI);

    // check that negative amounts rounds to 0
    BOOST_CHECK_EQUAL(fee_rounder.round(-0 * SATOSHI), Amount::zero());
    BOOST_CHECK_EQUAL(fee_rounder.round(-1 * SATOSHI), Amount::zero());

    // check that MAX_MONEY rounds to 9170997
    BOOST_CHECK_EQUAL(fee_rounder.round(MAX_MONEY), 9170997 * SATOSHI);
}

BOOST_AUTO_TEST_CASE(VmEnumerateConstantBoundAndExecutedCost) {
    const lotus::v2::VmProfile profile{4096, 16, 1024, 128, 32, 8192, 16, 1000};
    lotus::v2::VmCostProfile schedule{};
    schedule.max_invocation_cost = 1'000'000;
    schedule.structural_byte_cost = 1;
    for (auto &op : schedule.opcode) {
        op = {1, 1, 1};
    }

    auto eval_script = [&](const std::string &hex,
                           const std::vector<lotus::v2::VmBytes> &args = {}) {
        const auto code = ParseHex(hex);
        return lotus::v2::EvaluateVmCharged(code, args, profile, schedule);
    };

    // <1> ENUMERATE DROP ENDENUMERATE <1>: constant k = 1 charges 1 iteration (74 CU),
    // not 256 iterations (4,664 CU).
    const auto enum1 = eval_script("4e69796a4e");
    BOOST_CHECK(enum1.charged);
    BOOST_CHECK_EQUAL(static_cast<int>(enum1.invocation.status),
                      static_cast<int>(lotus::v2::VmStatus::Success));
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum1.accounting_cost), 74ULL);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum1.invocation.executed_cost), 74ULL);

    // <5> ENUMERATE DROP ENDENUMERATE <1>: constant k = 5 charges 5 iterations (146 CU).
    const auto enum5 = eval_script("5269796a4e");
    BOOST_CHECK(enum5.charged);
    BOOST_CHECK_EQUAL(static_cast<int>(enum5.invocation.status),
                      static_cast<int>(lotus::v2::VmStatus::Success));
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum5.accounting_cost), 56ULL + 5ULL * 18ULL);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum5.invocation.executed_cost), 56ULL + 5ULL * 18ULL);

    // Dynamic ENUMERATE (top of stack is runtime value 1, not a literal opcode)
    // retains the worst-case 256 bound for accounting_cost (4,646 CU) while reporting
    // exact runtime executed_cost (56 CU).
    const lotus::v2::VmBytes one_arg(lotus::v2::VM_MIN_NUMERIC_BYTES, 0);
    std::vector<lotus::v2::VmBytes> dyn_args{one_arg};
    dyn_args[0][0] = 1;
    const auto enum_dyn = eval_script("69796a4e", dyn_args);
    BOOST_CHECK(enum_dyn.charged);
    BOOST_CHECK_EQUAL(static_cast<int>(enum_dyn.invocation.status),
                      static_cast<int>(lotus::v2::VmStatus::Success));
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum_dyn.accounting_cost), 4646ULL);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(enum_dyn.invocation.executed_cost), 56ULL);
    BOOST_CHECK_LT(static_cast<uint64_t>(enum_dyn.invocation.executed_cost),
                   static_cast<uint64_t>(enum_dyn.accounting_cost));

    // Early BREAK inside <5> ENUMERATE DROP <1> BREAK ENDENUMERATE <1>
    // (depth 1): static accounting_cost charges all 5 iterations, while
    // executed_cost charges only 1.
    const auto enum_break = eval_script("5269794e6b6a4e");
    BOOST_CHECK(enum_break.charged);
    BOOST_CHECK_EQUAL(static_cast<int>(enum_break.invocation.status),
                      static_cast<int>(lotus::v2::VmStatus::Success));
    BOOST_CHECK_GT(static_cast<uint64_t>(enum_break.invocation.executed_cost), 0ULL);
    BOOST_CHECK_LT(static_cast<uint64_t>(enum_break.invocation.executed_cost),
                   static_cast<uint64_t>(enum_break.accounting_cost));
}

BOOST_FIXTURE_TEST_CASE(GetFeeRateInfoAndTestRawTxBatchRpc, NativeSnapshotChainSetup) {
    GlobalConfig config;
    auto &fee_ctrl = lotus::v2::GetGlobalFeeHysteresisController();
    fee_ctrl.Reset(TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));

    // 1. getfeerateinfo reports the adaptive block size state and no fee tier.
    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "getfeerateinfo";
        req.params = UniValue(UniValue::VARR);
        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK(res.find_value("rpc_admission_feerate_per_kcu").isNull());
        BOOST_CHECK(res.find_value("recommended_sdk_feerate_per_kcu").isNull());
        BOOST_CHECK_EQUAL(res.find_value("ema_block_size_bytes").getInt<uint64_t>(),
                          lotus::v2::DEFAULT_MIN_ADAPTIVE_TARGET_BYTES);
        BOOST_CHECK_EQUAL(res.find_value("adaptive_target_block_size").getInt<uint64_t>(),
                          lotus::v2::DEFAULT_MIN_ADAPTIVE_TARGET_BYTES);
        BOOST_CHECK_EQUAL(res.find_value("adaptive_max_block_size").getInt<uint64_t>(),
                          32'000'000ULL);
        BOOST_CHECK_EQUAL(res.find_value("adaptive_max_generated_block_size").getInt<uint64_t>(),
                          16'000'000ULL);
    }

    // 2. testrawtxbatch accepts a legacy transaction spending a legacy coin
    // and a version 7 transaction, and reports no tier fee for either.
    const std::vector<uint8_t> v2_op_true_script{0x4e};
    const lotus::v2::Hash v2_op_true_leaf = lotus::v2::BranchLeaf(v2_op_true_script);
    const Amount cb_val = m_coinbase_txns[0]->vout[0].nValue;
    // This fixture mines V2 coinbases only. The legacy payment spends a legacy
    // coin: a legacy (version 2) coinbase paying a P2PKH key, matured before
    // the native funding enters the mempool.
    CKey legacy_key;
    legacy_key.MakeNewKey(true);
    const CScript legacy_spk =
        GetScriptForDestination(PKHash(legacy_key.GetPubKey()));
    CTransactionRef legacy_coinbase;
    for (int i = 0; i <= COINBASE_MATURITY; ++i) {
        node::BlockAssembler::Options options;
        options.coinbase_version = i == 0 ? 2 : 7;
        auto block =
            node::BlockAssembler{node::BlockFitter(config),
                                 m_node.chainman->ActiveChainstate(), nullptr,
                                 options}
                .CreateNewBlock(i == 0 ? CTxOut(Amount::zero(), legacy_spk)
                                       : V0LeafOutput(Amount::zero(),
                                                      CScript(program.begin(),
                                                              program.end())))
                ->block;
        while (!CheckProofOfWork(block.GetHash(), block.nBits,
                                 config.GetChainParams().GetConsensus())) {
            ++block.nNonce;
        }
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            std::make_shared<const CBlock>(block), true, true, nullptr));
        if (i == 0) legacy_coinbase = block.vtx[0];
        SetMockTime(GetTime() + 1);
    }
    BOOST_REQUIRE(legacy_coinbase->vout[0].IsLegacy());

    const CMutableTransaction funding = CreateNativeMempoolTransaction(
        m_coinbase_txns[0], 0, cb_val - 2000 * SATOSHI);
    const CTransactionRef funding_tx = MakeTransactionRef(funding);
    CMutableTransaction legacy_mtx;
    legacy_mtx.nVersion = 2;
    legacy_mtx.vin.emplace_back(COutPoint(legacy_coinbase->GetId(), 0));
    legacy_mtx.vout.emplace_back(
        legacy_coinbase->vout[0].nValue - 2000 * SATOSHI,
        GetScriptForDestination(PKHash(legacy_key.GetPubKey())));
    {
        FillableSigningProvider keystore;
        BOOST_REQUIRE(keystore.AddKey(legacy_key));
        BOOST_REQUIRE(SignSignature(keystore, legacy_spk, legacy_mtx, 0,
                                    legacy_coinbase->vout[0].nValue,
                                    SigHashType().withForkId()));
    }
    const CTransactionRef legacy_tx = MakeTransactionRef(legacy_mtx);
    const std::string legacy_tx_hex = EncodeHexTx(*legacy_tx);

    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "testrawtxbatch";
        UniValue arr(UniValue::VARR);
        arr.push_back(legacy_tx_hex);
        req.params = UniValue(UniValue::VARR);
        req.params.push_back(std::move(arr));

        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK_MESSAGE(res.find_value("allowed").get_bool(), res.write());
        const UniValue &tx_res = res.find_value("results").get_array()[0];
        BOOST_CHECK(tx_res.find_value("allowed").get_bool());
    }

    // Confirm genuinely admitted native funding before evaluating the candidate.
    auto block =
        node::BlockAssembler(config, m_node.chainman->ActiveChainstate(),
                             m_node.mempool.get())
            .CreateNewBlock(V0LeafOutput(
                Amount::zero(), CScript(program.begin(), program.end())))
            ->block;
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 2U);
    BOOST_REQUIRE(block.vtx[1]->GetId() == funding_tx->GetId());
    while (!CheckProofOfWork(block.GetHash(), block.nBits,
                             config.GetChainParams().GetConsensus())) {
        ++block.nNonce;
    }
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(block), true, true, nullptr));
    BOOST_REQUIRE(m_node.chainman->ActiveTip()->GetBlockHash() == block.GetHash());
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);

    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.nV2Lock = 0;
    mtx.nLockTime = 0;
    CTxIn txin(COutPoint(funding_tx->GetId(), 0), CScript(), CTxIn::SEQUENCE_FINAL);
    txin.nFlags = 1;
    txin.nPathIndex = 0;
    lotus::v2::BranchWitness wit;
    wit.script = v2_op_true_script;
    txin.vWitnesses = {wit};
    mtx.vin.push_back(std::move(txin));
    lotus::v2::Output v2_out;
    v2_out.flags = 0;
    v2_out.value = static_cast<uint64_t>((funding.vout[0].nValue - 2000 * SATOSHI) / SATOSHI);
    v2_out.branches = {v2_op_true_leaf};
    v2_out.paths = {{0}};
    mtx.vout.push_back(CTxOut::FromV2Output(v2_out));
    CTransactionRef tx = MakeTransactionRef(mtx);
    const std::string tx_hex = EncodeHexTx(*tx);

    {
        JSONRPCRequest req;
        req.context = &m_node;
        req.strMethod = "testrawtxbatch";
        UniValue arr(UniValue::VARR);
        arr.push_back(tx_hex);
        req.params = UniValue(UniValue::VARR);
        req.params.push_back(std::move(arr));

        UniValue res = tableRPC.execute(config, req);
        BOOST_CHECK(res.find_value("allowed").get_bool());
        const UniValue &tx_res = res.find_value("results").get_array()[0];
        BOOST_CHECK(tx_res.find_value("allowed").get_bool());
        BOOST_CHECK(tx_res.find_value("required_fee_sats").isNull());
        BOOST_CHECK(tx_res.find_value("recommended_sdk_fee_sats").isNull());
    }
    fee_ctrl.Reset(
        TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));
}

BOOST_AUTO_TEST_CASE(AdaptiveBlockSize) {
    lotus::v2::FeeHysteresisController ctrl{};

    // At idle baseline with 0 backlog, generated block size is 16 MB and max block size is 32 MB
    BOOST_CHECK_EQUAL(ctrl.GetEmaBlockSizeBytes(),
                      lotus::v2::DEFAULT_MIN_ADAPTIVE_TARGET_BYTES);
    BOOST_CHECK_EQUAL(ctrl.GetAdaptiveMaxGeneratedBlockSize(), 16'000'000ULL);
    BOOST_CHECK_EQUAL(ctrl.GetAdaptiveMaxBlockSize(), 32'000'000ULL);

    // Recording a 40 MB mempool backlog expands adaptive max generated block size
    // while accepted block capacity remains independent of local demand.
    ctrl.RecordMempoolBacklog(40'000'000ULL, 1000);
    BOOST_CHECK_GE(ctrl.GetAdaptiveMaxGeneratedBlockSize(), 41'000'000ULL);
    BOOST_CHECK_EQUAL(ctrl.GetAdaptiveMaxBlockSize(), 32'000'000ULL);

    // Recording connected 64 MB blocks raises the EMA block size and adaptive target.
    for (int i = 0; i < 32; ++i) {
        ctrl.RecordConnectedBlock(64'000'000ULL, 2000 + i * 100);
    }
    BOOST_CHECK_GT(ctrl.GetEmaBlockSizeBytes(), 32'000'000ULL);
    const auto info = ctrl.GetFeeRateInfo(6000);
    BOOST_CHECK_EQUAL(info.ema_block_size_bytes, ctrl.GetEmaBlockSizeBytes());
    BOOST_CHECK_GT(info.adaptive_target_block_size,
                   lotus::v2::DEFAULT_MIN_ADAPTIVE_TARGET_BYTES);
    BOOST_CHECK_LE(info.adaptive_max_block_size,
                   lotus::v2::DEFAULT_ADAPTIVE_MAX_BLOCK_CEILING);
}

BOOST_AUTO_TEST_CASE(adaptive_history_reorg_cache_eviction_and_unavailable_ancestry) {
    std::vector<CBlockIndex> chain(4098);
    std::vector<BlockHash> hashes(chain.size());
    for (size_t i = 0; i < chain.size(); ++i) {
        uint256 value;
        WriteLE64(value.begin(), i + 1);
        hashes[i] = BlockHash(value);
        chain[i].phashBlock = &hashes[i];
        chain[i].pprev = i ? &chain[i - 1] : nullptr;
        chain[i].nHeight = i;
        chain[i].nSize = 17'000'000;
    }
    lotus::v2::FeeHysteresisController a, b;
    a.SyncActiveTip(&chain.back(), 1000);
    b.SyncActiveTip(&chain[1], 1000);
    // Ancestor 1 has been evicted: rollback must reconstruct, not retain the tip EMA.
    a.SyncActiveTip(&chain[1], 2000);
    BOOST_CHECK_EQUAL(a.GetEmaBlockSizeBytes(), b.GetEmaBlockSizeBytes());
    BOOST_CHECK(a.HasCompleteAdaptiveHistory());
    chain[2].nSize = 0;
    a.Reset(3000);
    a.SyncActiveTip(&chain.back(), 3000);
    BOOST_CHECK(!a.HasCompleteAdaptiveHistory());
    BOOST_CHECK(!a.GetFeeRateInfo(3000).adaptive_history_available);
    BOOST_CHECK_EQUAL(a.GetAdaptiveMaxBlockSize(), 32'000'000);
    BOOST_CHECK_EQUAL(a.GetEmaBlockSizeBytes(), 16'000'000);
    // Restoring complete ancestry and rebuilding (as at restart) recovers history.
    chain[2].nSize = 17'000'000;
    a.Reset(4000);
    a.SyncActiveTip(&chain.back(), 4000);
    BOOST_CHECK(a.HasCompleteAdaptiveHistory());
    BOOST_CHECK_GT(a.GetAdaptiveMaxBlockSize(), 32'000'000);
}

BOOST_AUTO_TEST_CASE(adaptive_ancestry_size_survives_pruned_index_roundtrip) {
    LOCK(cs_main);
    CBlockIndex index;
    index.nHeight = 123;
    index.nSize = 17'000'000;
    index.nStatus = index.nStatus.withData(false);
    CDiskBlockIndex stored(&index), loaded;
    DataStream stream;
    stream << stored;
    stream >> loaded;
    BOOST_CHECK_EQUAL(loaded.nSize, index.nSize);

    // Legacy unpruned records have the same payload with the old version tag.
    index.nStatus = index.nStatus.withData(true);
    CDiskBlockIndex unpruned(&index), legacy_loaded;
    DataStream legacy, old_tag;
    legacy << unpruned;
    int old_version = 320400;
    old_tag << VARINT_MODE(old_version, VarIntMode::NONNEGATIVE_SIGNED);
    std::copy(old_tag.begin(), old_tag.end(), legacy.begin());
    legacy >> legacy_loaded;
    BOOST_CHECK_EQUAL(legacy_loaded.nSize, index.nSize);

    // Legacy native records omitted the redundant cache size when pruned,
    // but retain nSize in the 134-byte header; decode the old layout exactly.
    index.nStatus = index.nStatus.withData(false);
    CDiskBlockIndex pruned(&index), old_pruned;
    DataStream old_pruned_bytes, prefix, encoded_size;
    old_pruned_bytes << pruned;
    int version = 320401;
    prefix << VARINT_MODE(version, VarIntMode::NONNEGATIVE_SIGNED)
           << pruned.nStatus << VARINT(pruned.nTx);
    encoded_size << VARINT(pruned.nSize);
    old_pruned_bytes.erase(old_pruned_bytes.begin() + prefix.size(),
                           old_pruned_bytes.begin() + prefix.size() + encoded_size.size());
    std::copy(old_tag.begin(), old_tag.end(), old_pruned_bytes.begin());
    old_pruned_bytes >> old_pruned;
    BOOST_CHECK_EQUAL(old_pruned.nSize, index.nSize);
    BOOST_CHECK(old_pruned_bytes.empty());

    DataStream future, future_tag;
    future << unpruned;
    version = 320402;
    future_tag << VARINT_MODE(version, VarIntMode::NONNEGATIVE_SIGNED);
    std::copy(future_tag.begin(), future_tag.end(), future.begin());
    BOOST_CHECK_THROW(future >> legacy_loaded, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(adaptive_block_message_bound_tracks_current_capacity) {
    GlobalConfig config;
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    controller.Reset(0);
    const auto size = controller.GetAdaptiveMaxBlockSize() + 256 * 1024 + 1;
    CMessageHeader header(config.GetChainParams().NetMagic(), NetMsgType::BLOCK, size);
    BOOST_CHECK(header.IsOversized(config));
    for (int i = 0; i < 32; ++i) controller.RecordConnectedBlock(64'000'000, i);
    BOOST_CHECK(!header.IsOversized(config));
    controller.Reset(0);
}

BOOST_AUTO_TEST_CASE(adaptive_policy_native_capacity_hook) {
    GlobalConfig config;
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    controller.Reset(0);
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), DEFAULT_MAX_BLOCK_SIZE);
    controller.RecordConnectedBlock(64'000'000, 1000);
    BOOST_CHECK_GT(controller.GetAdaptiveMaxBlockSize(), DEFAULT_MAX_BLOCK_SIZE);
    // This is a V2-only consensus/config hook. The shared eCash owner tests
    // the opposite invariant: local adaptive policy never expands ABC validity.
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), controller.GetAdaptiveMaxBlockSize());
    BOOST_CHECK_EQUAL(lotus::v2::GetBlockPayloadLimit(config),
                      config.GetMaxBlockSize() + 256 * 1024);
    controller.Reset(0);
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), DEFAULT_MAX_BLOCK_SIZE);
}

BOOST_AUTO_TEST_CASE(native_validity_ignores_the_node_block_bound) {
    GlobalConfig config;
    auto &controller = lotus::v2::GetGlobalFeeHysteresisController();
    controller.Reset(0);
    // G capacity follows connected block history, not a synthetic backlog.
    controller.RecordConnectedBlock(64'000'000, 1000);
    BOOST_CHECK_GT(controller.GetAdaptiveMaxBlockSize(), DEFAULT_MAX_BLOCK_SIZE);
    BOOST_CHECK_EQUAL(config.GetMaxBlockSize(), controller.GetAdaptiveMaxBlockSize());
    // Lotus V2 has no block size limit (constants audit X1): neither the
    // adaptive size nor an explicit node bound makes a header claiming a
    // larger block invalid. This block has no transactions, so it fails, but
    // not on its size.
    CBlock block;
    block.nHeaderVersion = lotus::v2::kHeaderVersion;
    block.nBits = 0x207fffff;
    block.nSize = DEFAULT_MAX_BLOCK_SIZE + 1;
    BlockValidationState state;
    const BlockValidationOptions options(DEFAULT_MAX_BLOCK_SIZE, false, false);
    BOOST_CHECK(!CheckBlock(block, state, config.GetChainParams().GetConsensus(), options));
    BOOST_CHECK_NE(state.GetRejectReason(), "bad-blk-size");
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-missing");
    controller.Reset(0);
}

BOOST_AUTO_TEST_SUITE_END()
