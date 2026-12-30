// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/snapshot_serving.h>
#include <net/v2_protocol_handler.h>

#include <avalanche/processor.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/utxo_tree_store.h>
#include <node/snapshot.h>

#include <blockencodings.h>
#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <net/txrelay_index.h>
#include <config.h>
#include <consensus/merkle.h>
#include <logging.h>
#include <net.h>
#include <net_processing.h>
#include <node/kernel_notifications.h>
#include <node/txadmission.h>
#include <netmessagemaker.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <primitives/v2_outputs.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>
#include <warnings.h>

#include <test/util/logging.h>
#include <test/util/metrics.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <thread>
#include <vector>

#include <script/signingprovider.h>
#include <addresstype.h>

using namespace lotus::v2::net;

namespace {

/** Mock the transaction relay tick clock for the duration of a test */
struct MockRelayTick {
    explicit MockRelayTick(std::chrono::milliseconds t) { Set(t); }
    ~MockRelayTick() { MockableSteadyClock::ClearMockTime(); }
    void Set(std::chrono::milliseconds t) {
        MockableSteadyClock::SetMockTime(t);
    }
};

/** Keep the test's raw validation subscriber alive until its callbacks drain. */
struct ScopedPeerValidationInterface {
    ValidationSignals &signals;
    PeerManager *manager;

    ScopedPeerValidationInterface(ValidationSignals &signals_in,
                                  PeerManager &manager_in)
        : signals{signals_in}, manager{&manager_in} {
        signals.RegisterValidationInterface(manager);
    }

    void Finish() {
        if (manager) {
            signals.SyncWithValidationInterfaceQueue();
            signals.UnregisterValidationInterface(manager);
            manager = nullptr;
        }
    }

    ~ScopedPeerValidationInterface() { Finish(); }
};

CService MakeTestIp(uint32_t i) {
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

CScript MakeRedeemScriptForAttempt(uint32_t attempt) {
    const std::vector<uint8_t> pad(48, 0x42);
    return CScript() << int64_t(attempt) << pad << OP_2DROP << OP_TRUE;
}

CTransactionRef MakeNonCoinbaseTx(FastRandomContext &rng, uint8_t target_byte0,
                                  Amount value = 10000 * SATOSHI) {
    const CScript out_spk =
        GetScriptForDestination(ScriptHash(CScript() << OP_TRUE));
    for (uint32_t attempt = 0; attempt < 100000; ++attempt) {
        const CScript redeem_script = MakeRedeemScriptForAttempt(attempt);
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(TxId(rng.rand256()), attempt);
        mtx.vin[0].scriptSig = CScript() << ToByteVector(redeem_script);
        mtx.vout.resize(1);
        mtx.vout[0].nValue = value;
        mtx.vout[0].scriptPubKey = out_spk;
        CTransactionRef tx = MakeTransactionRef(std::move(mtx));
        if (tx->GetId().begin()[0] == target_byte0) {
            return tx;
        }
    }
    return nullptr;
}

void FundTxInputInCoinsTip(ChainstateManager &chainman,
                           const CTransaction &tx) {
    LOCK(cs_main);
    CCoinsViewCache &coins = chainman.ActiveChainstate().CoinsTip();
    const auto *tip = chainman.ActiveTip();
    std::vector<lotus::v2::Coin> state_coins;
    auto monetary = lotus::v2::GetInitialV2MonetaryState();
    // These tests inject synthetic funding rather than mining it. Keep both
    // controlled UTXO views identical so full and overlay fee derivation agree.
    (void)GetV2BlockStateCoinsAndMonetary(tip->GetBlockHash(),
        std::max(1, tip->nHeight), state_coins, monetary);
    for (const CTxIn &txin : tx.vin) {
        const CScript redeem_script =
            MakeRedeemScriptForAttempt(txin.prevout.GetN());
        const CScript p2sh_spk =
            GetScriptForDestination(ScriptHash(redeem_script));
        coins.AddCoin(
            txin.prevout,
            Coin(CTxOut(tx.GetValueOut() + 10000 * SATOSHI, p2sh_spk),
                 /*nHeightIn=*/1, /*Coinbase=*/false),
            /*possible_overwrite=*/true);
        lotus::v2::Coin native;
        std::copy_n(txin.prevout.GetTxId().begin(), 32, native.outpoint.tx_id.begin());
        native.outpoint.index = txin.prevout.GetN();
        native.output = CTxOut(tx.GetValueOut() + 10000 * SATOSHI, p2sh_spk).ToV2Output();
        native.creation_height = 1;
        state_coins.erase(std::remove_if(state_coins.begin(), state_coins.end(),
            [&](const auto &old) { return old.outpoint == native.outpoint; }), state_coins.end());
        state_coins.push_back(std::move(native));
    }
    lotus::v2::HeaderHistoryFrontier tip_frontier{};
    BOOST_REQUIRE(chainman.ActiveChainstate().m_header_history_tree.GetFrontierAt(
        tip->nHeight, tip_frontier));
    // The tip's own coinbase coins stay beside its tree, as they were.
    std::vector<lotus::v2::Coin> tip_pending;
    BOOST_REQUIRE(GetV2BlockPendingCoinbase(tip->GetBlockHash(), tip_pending));
    BOOST_REQUIRE(ImportV2BlockStateCoinsAndMonetary(
        tip->GetBlockHash(), state_coins, monetary, tip_frontier, tip_pending,
        tip->nBits));
    if (auto *pool = chainman.ActiveChainstate().GetMempool()) {
        LOCK(pool->cs);
        pool->ConnectBlockReset(tip->GetBlockHash(), tip->nHeight + 1,
                                tip->GetMedianTimePast());
        node::PublishMempoolSnapshot(*pool);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(v2_protocol_handler_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(shorttx_with_no_admission_capacity_is_not_processed_inline) {
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    const auto &config{chainman.GetConfig()};
    auto connman = std::make_unique<ConnmanTestMsg>(config, 123, 456,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.parallel_admission = true;
    peer_opts.parallel_admission_threads = 1;
    peer_opts.tx_admission_retained_bytes = 0;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     chainman, *m_node.mempool, nullptr,
                                     peer_opts);
    CConnman::Options conn_opts;
    conn_opts.m_msgproc = {peerman.get()};
    connman->Init(conn_opts);
    CNode peer{1401, nullptr, CAddress(MakeTestIp(0xa0b0c2a1), NODE_NONE),
               0, 0, 0, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY,
               false};
    FastRandomContext rng{uint256{0x83}};
    const auto tx{MakeNonCoinbaseTx(rng, 0x83)};
    BOOST_REQUIRE(tx);
    FundTxInputInCoinsTip(chainman, *tx);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        connman->Handshake(peer, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        peerman->ProcessShortTxResponse(peer, {&tx, 1});
        BOOST_CHECK(!m_node.mempool->exists(tx->GetId()));
    }

    // With the worker disabled the same transaction succeeds serially.
    peerman->StopTxAdmission();
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        peerman->ProcessShortTxResponse(peer, {&tx, 1});
        BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
        peerman->FinalizeNode(config, peer);
    }
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(snapshot_reply_size_budget) {
    BOOST_CHECK_EQUAL(AdditionalReplyUnits(0), 0U);
    BOOST_CHECK_EQUAL(AdditionalReplyUnits(16384), 0U);
    BOOST_CHECK_EQUAL(AdditionalReplyUnits(16385), 1U);
    BOOST_CHECK_EQUAL(AdditionalReplyUnits(4 * 1024 * 1024), 255U);
}

BOOST_AUTO_TEST_CASE(snapshot_serving_uses_only_nearby_states) {
    constexpr int tip = 3000;
    constexpr int target = tip - BLOCK_STATE_RETENTION;
    BOOST_CHECK(!ServingSource(target, tip, [](int h) { return h == tip; }));
    const auto source = ServingSource(target, tip, [](int h) {
        return h == target + MAX_SERVING_REWIND;
    });
    BOOST_REQUIRE(source);
    BOOST_CHECK_EQUAL(*source, target + MAX_SERVING_REWIND);
    BOOST_CHECK(!ServingSource(target, tip, [](int h) { return h == 0; }));
}

BOOST_AUTO_TEST_CASE(undo_requires_retained_active_parent) {
    constexpr int tip = BLOCK_STATE_RETENTION + 10;
    BOOST_CHECK(CanServeUndo(true, tip, 11));
    BOOST_CHECK(!CanServeUndo(true, tip, 10));
    BOOST_CHECK(!CanServeUndo(false, tip, 11));
    BOOST_CHECK(!CanServeUndo(true, tip, 0));
}

BOOST_AUTO_TEST_CASE(shorttx_parallel_decode_matches_serial_wire) {
    ShortTxResponse response;
    response.context_id = uint256::ONE;
    for (size_t i = 0; i < 16; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(TxId{uint256::ONE}, uint32_t(i), CScript() << OP_TRUE);
        tx.vout.emplace_back((1000 + int64_t(i)) * SATOSHI, CScript() << OP_TRUE);
        if (i == 1) {
            tx.vin[0].scriptSig = CScript{} << std::vector<uint8_t>(253, 0x42);
        }
        response.txs.push_back(MakeTransactionRef(tx));
    }
    auto check_same = [](const DataStream &input) {
        DataStream serial = input;
        DataStream parallel = input;
        ShortTxResponse expected;
        bool serial_valid = true;
        bool serial_io_failure = false;
        try {
            serial >> expected;
            serial_valid = expected.txs.size() <= ShortTxResponse::MAX_TXS;
        } catch (const std::ios_base::failure &) {
            serial_valid = false;
            serial_io_failure = true;
        } catch (const std::exception &) {
            serial_valid = false;
        }
        bool parallel_valid = true;
        bool parallel_io_failure = false;
        ShortTxResponse actual;
        try {
            actual = DecodeShortTxResponse(parallel);
        } catch (const std::ios_base::failure &) {
            parallel_valid = false;
            parallel_io_failure = true;
        } catch (const std::exception &) {
            parallel_valid = false;
        }
        BOOST_REQUIRE_EQUAL(serial_valid, parallel_valid);
        BOOST_CHECK_EQUAL(serial_io_failure, parallel_io_failure);
        if (!serial_valid) return;
        BOOST_CHECK_EQUAL(actual.scope, expected.scope);
        BOOST_CHECK(actual.context_id == expected.context_id);
        BOOST_REQUIRE_EQUAL(actual.txs.size(), expected.txs.size());
        for (size_t i = 0; i < actual.txs.size(); ++i) {
            BOOST_REQUIRE(actual.txs[i]);
            BOOST_CHECK(actual.txs[i]->GetId() == expected.txs[i]->GetId());
            DataStream a, b;
            a << actual.txs[i];
            b << expected.txs[i];
            BOOST_CHECK(a.str() == b.str());
            const auto &cached = actual.txs[i]->GetPrecomputedData();
            const auto &reference = expected.txs[i]->GetPrecomputedData();
            BOOST_CHECK(cached.hashPrevouts == reference.hashPrevouts);
            BOOST_CHECK(cached.hashSequence == reference.hashSequence);
            BOOST_CHECK(cached.hashOutputs == reference.hashOutputs);
        }
        BOOST_CHECK(serial.str() == parallel.str());
    };
    // Exercise both sides of the dispatch threshold, the maximum count,
    // repeated bodies and null transactions (handler eligibility is separate).
    for (size_t count : {size_t{0}, size_t{1}, size_t{7}, size_t{8},
                         size_t{16}, ShortTxResponse::MAX_TXS}) {
        auto batch = response;
        batch.txs.resize(count, response.txs[0]);
        DataStream wire;
        wire << batch;
        check_same(wire);
    }
    {
        auto batch = response;
        batch.txs[5] = MakeTransactionRef();
        DataStream wire;
        wire << batch;
        check_same(wire);
    }
    DataStream wire;
    wire << response;
    check_same(wire);
    // Every truncated field/script/transaction boundary must reject.
    const auto bytes = wire.str();
    for (size_t end = 0; end < bytes.size(); ++end) {
        DataStream truncated = wire;
        truncated.resize(end);
        check_same(truncated);
    }
    // Existing SHORTTX parsing leaves trailing bytes to its caller.
    wire << uint32_t{0xdeadbeef};
    check_same(wire);

    // Count and every nested legacy CompactSize use the canonical reader.
    // One input/output with one-byte scripts: offsets within the first tx.
    const size_t tx_start = 1 + 32 + 1;
    for (size_t offset : {size_t{33}, tx_start + 4, tx_start + 41,
                          tx_start + 47, tx_start + 56}) {
        auto malformed = bytes;
        const char value = malformed[offset];
        malformed.replace(offset, 1, std::string{char(253), value, char(0)});
        DataStream stream{Span<const uint8_t>{
            reinterpret_cast<const uint8_t *>(malformed.data()), malformed.size()}};
        check_same(stream);
        DataStream excessive_size;
        WriteCompactSize(excessive_size, uint64_t{MAX_SIZE} + 1);
        malformed = bytes;
        malformed.replace(offset, 1, excessive_size.str());
        DataStream excessive{Span<const uint8_t>{
            reinterpret_cast<const uint8_t *>(malformed.data()), malformed.size()}};
        check_same(excessive);
        for (uint8_t marker : {uint8_t{253}, uint8_t{254}, uint8_t{255}}) {
            malformed = bytes.substr(0, offset);
            malformed.push_back(char(marker));
            DataStream partial{Span<const uint8_t>{
                reinterpret_cast<const uint8_t *>(malformed.data()), malformed.size()}};
            check_same(partial);
        }
    }
    for (uint64_t count : {uint64_t{4097}, uint64_t{MAX_SIZE} + 1}) {
        DataStream oversized;
        oversized << response.scope << response.context_id;
        WriteCompactSize(oversized, count);
        BOOST_CHECK_THROW(DecodeShortTxResponse(oversized), std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_CASE(v2_protocol_message_types_and_headers) {
    BOOST_CHECK_EQUAL(std::string(NetMsgType::MINEDHEADER), "minedheader");
    BOOST_CHECK_EQUAL(std::string(NetMsgType::SEALEDHEADER), "sealedheader");
    BOOST_CHECK_EQUAL(std::string(NetMsgType::SEALEDBLOCK), "sealedblock");
    BOOST_CHECK_EQUAL(std::string(NetMsgType::GETSHORTTX), "getshorttx");
    BOOST_CHECK_EQUAL(std::string(NetMsgType::SHORTTX), "shorttx");

    const auto &all_types = getAllNetMessageTypes();
    for (const char *msg :
         {NetMsgType::MINEDHEADER, NetMsgType::SEALEDHEADER,
          NetMsgType::SEALEDBLOCK, NetMsgType::GETSHORTTX,
          NetMsgType::SHORTTX}) {
        BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                              std::string(msg)) != all_types.end());

        CMessageHeader hdr(Params().NetMagic(), msg, 42);
        BOOST_CHECK(hdr.IsMessageTypeValid());
        BOOST_CHECK_EQUAL(hdr.GetMessageType(), std::string(msg));
    }
}

BOOST_AUTO_TEST_CASE(sealedheader_fast_path_and_fallback_getdata) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ScopedNodeMetrics metrics;
    using node::SealedHeaderOutcome;

    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x1337, 0x1337,
                                                    *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, /*avalanche=*/nullptr, {});

    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(options);

    CAddress addr(MakeTestIp(0xa0b0c010), NODE_NONE);
    CNode peer_node(/*id=*/101, /*sock=*/nullptr, addr,
                    /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                    /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false);
    connman->Handshake(
        /*node=*/peer_node,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK),
        /*local_services=*/ServiceFlags(NODE_NETWORK),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);

    V2PeerProtocolHandler *v2_handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(v2_handler != nullptr);

    // The block is only requested from the peer when our tip is recent.
    SetMockTime(WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockTime()));

    // 1. Fallback path: send a sealedheader whose merkle root involves a missing
    // transaction not in the local mempool or candidate overlay.
    FastRandomContext rng(uint256{123});
    std::shared_ptr<CBlock> fallback_block =
        PrepareBlock(config, m_node, CScript() << OP_TRUE);
    CTransactionRef missing_tx = MakeNonCoinbaseTx(rng, 0x12);
    BOOST_REQUIRE(missing_tx != nullptr);
    fallback_block->vtx.push_back(missing_tx);
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        fallback_block->hashMerkleRoot = BlockMerkleRoot(*fallback_block);
        fallback_block->hashStateRoot = ComputeV2BlockStateRoot(
            *fallback_block, fallback_block->hashPrevBlock,
            fallback_block->nHeight, uint64_t(tip->GetMedianTimePast()), false);
        fallback_block->SetSize(::GetSerializeSize(*fallback_block));
    }
    while (!CheckProofOfWork(fallback_block->GetHash(), fallback_block->nBits,
                             config.GetChainParams().GetConsensus())) {
        ++fallback_block->nNonce;
    }

    {
        LOCK(peer_node.cs_vSend);
        peer_node.vSendMsg.clear();
    }

    SealedHeader fallback_sealed(*fallback_block);
    DataStream fallback_stream{};
    fallback_stream << fallback_sealed;
    std::atomic<bool> interrupt{false};
    peerman->ProcessMessage(config, peer_node, NetMsgType::SEALEDHEADER,
                            fallback_stream, NodeClock::time_point{1000us}, interrupt);

    const auto stats_after_miss = v2_handler->GetStats();
    BOOST_CHECK_EQUAL(stats_after_miss.sealedheader_received, 1U);
    BOOST_CHECK_EQUAL(stats_after_miss.sealedheader_reconstructed, 0U);
    BOOST_CHECK_EQUAL(stats_after_miss.sealedheader_fallback_getdata, 1U);
    BOOST_CHECK(!peer_node.fDisconnect);

    auto last_inv = v2_handler->GetLastFallbackInv();
    BOOST_REQUIRE(last_inv.has_value());
    BOOST_CHECK_EQUAL(last_inv->type, uint32_t(MSG_CMPCT_BLOCK));
    BOOST_CHECK_EQUAL(last_inv->hash, fallback_block->GetHash());
    // Review R2: the fallback request is bounded by the size the sealed
    // header commits to, so a block above 2 MiB can be fetched this way.
    BOOST_CHECK_EQUAL(peer_node.m_solicited
                          .KnownBlockSize(uint256{fallback_block->GetHash()})
                          .value_or(0),
                      fallback_block->GetSize());

    {
        LOCK(peer_node.cs_vSend);
        BOOST_CHECK(!peer_node.vSendMsg.empty());
        peer_node.vSendMsg.clear();
    }

    // Resending a known header is free for the peer, so it must not buy another
    // walk over the mempool.
    BOOST_CHECK_EQUAL(stats_after_miss.sealedheader_mempool_scans, 1U);
    for (int resend = 0; resend < 3; ++resend) {
        DataStream again{};
        again << fallback_sealed;
        peerman->ProcessMessage(config, peer_node, NetMsgType::SEALEDHEADER,
                                again, NodeClock::time_point{1000us + 1s + resend * 1s}, interrupt);
    }
    BOOST_CHECK_EQUAL(v2_handler->GetStats().sealedheader_mempool_scans, 1U);
    // Nor another request: the block is in flight from this peer.
    BOOST_CHECK_EQUAL(v2_handler->GetStats().sealedheader_fallback_getdata, 1U);
    // The repeats are valid headers that needed no request, not rejections.
    BOOST_CHECK_EQUAL(v2_handler->GetStats().sealedheader_not_requested, 3U);
    BOOST_CHECK_EQUAL(v2_handler->GetStats().sealedheader_rejected, 0U);
    {
        LOCK(peer_node.cs_vSend);
        BOOST_CHECK(peer_node.vSendMsg.empty());
        peer_node.vSendMsg.clear();
    }

    // 2. Fast-path O(1) reconstruction: prepare a valid V2 block on top of
    // ActiveTip(), send only SealedHeader (header + coinbase_tx), and
    // verify the chain tip advances by 1 without any getdata round trip.
    int height_before = 0;
    {
        LOCK(cs_main);
        height_before = m_node.chainman->ActiveChain().Height();
    }

    std::shared_ptr<CBlock> valid_block =
        PrepareBlock(config, m_node, CScript() << OP_TRUE);
    while (!CheckProofOfWork(valid_block->GetHash(), valid_block->nBits,
                             config.GetChainParams().GetConsensus())) {
        ++valid_block->nNonce;
    }

    SealedHeader valid_sealed(*valid_block);
    DataStream valid_stream{};
    valid_stream << valid_sealed;
    peerman->ProcessMessage(config, peer_node, NetMsgType::SEALEDHEADER,
                            valid_stream, NodeClock::time_point{2000us}, interrupt);

    const auto stats_after_hit = v2_handler->GetStats();
    BOOST_CHECK_EQUAL(stats_after_hit.sealedheader_received, 5U);
    BOOST_CHECK_EQUAL(stats_after_hit.sealedheader_reconstructed, 1U);
    BOOST_CHECK_EQUAL(stats_after_hit.sealedheader_fallback_getdata, 1U);
    // The metrics count the same outcomes
    BOOST_CHECK_EQUAL(
        metrics.m.sealed_headers.Value(size_t(SealedHeaderOutcome::FALLBACK)),
        1U);
    BOOST_CHECK_EQUAL(
        metrics.m.sealed_headers.Value(
            size_t(SealedHeaderOutcome::NOT_REQUESTED)),
        3U);
    BOOST_CHECK_EQUAL(
        metrics.m.sealed_headers.Value(size_t(SealedHeaderOutcome::REJECTED)),
        0U);
    BOOST_CHECK_EQUAL(
        metrics.m.sealed_headers.Value(size_t(SealedHeaderOutcome::REBUILT)),
        1U);
    BOOST_CHECK_EQUAL(
        metrics.m.sealed_headers.Value(size_t(SealedHeaderOutcome::INVALID)),
        0U);
    // The rebuild sources split the same outcomes: no frozen overlay here,
    // and the block holds nothing but its coinbase
    {
        using node::BlockRebuildSource;
        const auto rebuilds{[&](BlockRebuildSource source) {
            const auto &c{metrics.m.block_rebuilds};
            const std::array<size_t, 2> no{size_t(source), 0};
            const std::array<size_t, 2> yes{size_t(source), 1};
            BOOST_CHECK_EQUAL(c.Value(c.SeriesIndex(yes)), 0U);
            return c.Value(c.SeriesIndex(no));
        }};
        BOOST_CHECK_EQUAL(rebuilds(BlockRebuildSource::FALLBACK), 1U);
        BOOST_CHECK_EQUAL(rebuilds(BlockRebuildSource::NOT_REQUESTED), 3U);
        BOOST_CHECK_EQUAL(rebuilds(BlockRebuildSource::EMPTY), 1U);
        BOOST_CHECK_EQUAL(rebuilds(BlockRebuildSource::MEMPOOL), 0U);
        BOOST_CHECK_EQUAL(rebuilds(BlockRebuildSource::FROZEN_NEWEST), 0U);
    }

    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(),
                          height_before + 1);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveTip()->GetBlockHash(),
                          valid_block->GetHash());
    }

    // A requested compact header must be served through the public GETDATA path.
    {
        LOCK(peer_node.cs_vSend);
        peer_node.vSendMsg.clear();
    }
    BOOST_REQUIRE(!peer_node.fPauseSend);
    DataStream request{};
    request << std::vector<CInv>{CInv(MSG_SEALED_HEADER, valid_block->GetHash())};
    peerman->ProcessMessage(config, peer_node, NetMsgType::GETDATA,
                            request, NodeClock::time_point{3000us}, interrupt);
    size_t served_headers = 0;
    {
        V1TransportDeserializer decoder(config, peer_node.GetId());
        LOCK(peer_node.cs_vSend);
        for (const auto &chunk : peer_node.vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(decoder.Read(config, bytes), 0);
                if (decoder.Complete()) {
                    bool reject = false;
                    auto message = decoder.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    if (message.m_type == NetMsgType::SEALEDHEADER) {
                        SealedHeader served;
                        message.m_recv >> served;
                        BOOST_CHECK_EQUAL(served.header.GetHash(), valid_block->GetHash());
                        ++served_headers;
                    }
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(served_headers, 1U);

    peerman->FinalizeNode(config, peer_node);
}

// A sealed header reaches the block index and the mempool, so what it may do has
// to depend on the work behind it.
BOOST_FIXTURE_TEST_CASE(sealedheader_work_gates, TestChain100Setup) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x1337, 0x1337,
                                                    *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, /*avalanche=*/nullptr, {});
    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(options);
    CAddress addr(MakeTestIp(0xa0b0c011), NODE_NONE);
    CNode peer(/*id=*/102, /*sock=*/nullptr, addr, /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0, /*nLocalExtraEntropyIn=*/0, CAddress(),
               /*pszDest=*/"", ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false);
    connman->Handshake(peer, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    V2PeerProtocolHandler *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler != nullptr);

    for (int i = 0; i < 50; ++i) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE);
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // A sibling of the active block at this height: valid proof of work and
    // context, no body known.
    const auto sibling = [&](int height) {
        const CBlockIndex *index = WITH_LOCK(
            cs_main, return m_node.chainman->ActiveChain()[height]);
        CBlock block;
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *index));
        do {
            ++block.nNonce;
        } while (!CheckProofOfWork(block.GetHash(), block.nBits,
                                   config.GetChainParams().GetConsensus()));
        return block;
    };
    const auto send = [&](const CBlock &block,
                          std::chrono::microseconds time) {
        SealedHeader sealed(block);
        DataStream stream{};
        stream << sealed;
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, peer, NetMsgType::SEALEDHEADER, stream,
                                NodeClock::time_point{time}, interrupt);
    };
    const auto known = [&](const CBlock &block) {
        LOCK(cs_main);
        return m_node.chainman->m_blockman.LookupBlockIndex(block.GetHash()) !=
               nullptr;
    };

    // Cheap headers low in the chain never reach the block index.
    const CBlock low = sibling(1);
    send(low, 1s);
    BOOST_CHECK(!known(low));
    BOOST_CHECK_EQUAL(handler->GetStats().sealedheader_rejected, 1U);

    // A fork near the tip is recorded, as a header message would have been, but
    // it can't be the next tip, so it costs no mempool walk and no request.
    const CBlock fork =
        sibling(WITH_LOCK(cs_main, return m_node.chainman->ActiveHeight()));
    send(fork, 2s);
    BOOST_CHECK(known(fork));
    auto stats = handler->GetStats();
    BOOST_CHECK_EQUAL(stats.sealedheader_rejected, 2U);
    BOOST_CHECK_EQUAL(stats.sealedheader_mempool_scans, 0U);
    BOOST_CHECK_EQUAL(stats.sealedheader_fallback_getdata, 0U);

    // A message too long to hold a permitted coinbase isn't decoded at all, so
    // it counts as refused rather than as malformed.
    {
        DataStream stream{};
        stream << std::vector<uint8_t>(1 << 20, 0xaa);
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, peer, NetMsgType::SEALEDHEADER, stream,
                                NodeClock::time_point{3s}, interrupt);
    }
    stats = handler->GetStats();
    BOOST_CHECK_EQUAL(stats.sealedheader_rejected, 3U);
    BOOST_CHECK_EQUAL(stats.malformed_messages, 0U);

    // Past the per-peer limit, further messages aren't even looked at.
    const uint64_t received_before = stats.sealedheader_received;
    for (int i = 0; i < 100; ++i) {
        send(fork, 4s);
    }
    stats = handler->GetStats();
    BOOST_CHECK_GT(stats.rate_limited_messages, 0U);
    BOOST_CHECK_LT(stats.sealedheader_received, received_before + 100);

    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    peerman->FinalizeNode(config, peer);
}

// A sealed header is the only announcement a sealed-header peer gets of a new
// block. One refused because its coinbase is too large may have announced a
// valid block, so either way of refusing it leaves the node asking that peer
// for headers.
BOOST_FIXTURE_TEST_CASE(oversized_sealedheader_asks_for_headers,
                        TestChain100Setup) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x1337, 0x1337,
                                                    *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, /*avalanche=*/nullptr, {});
    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(options);
    CAddress addr(MakeTestIp(0xa0b0c012), NODE_NONE);
    CNode peer(/*id=*/103, /*sock=*/nullptr, addr, /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0, /*nLocalExtraEntropyIn=*/0, CAddress(),
               /*pszDest=*/"", ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false);
    connman->Handshake(peer, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    V2PeerProtocolHandler *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler != nullptr);

    // Let the requests the node makes of any new peer go out first.
    BOOST_REQUIRE(peerman->SendMessages(config, &peer));

    const auto getheaders_sent = [&] {
        size_t count = 0;
        V1TransportDeserializer decoder(config, peer.GetId());
        LOCK(peer.cs_vSend);
        for (const auto &chunk : peer.vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(decoder.Read(config, bytes), 0);
                if (decoder.Complete()) {
                    bool reject = false;
                    const auto message =
                        decoder.GetMessage(NodeClock::time_point{}, reject);
                    count += message.m_type == NetMsgType::GETHEADERS;
                }
            }
        }
        peer.vSendMsg.clear();
        return count;
    };
    // A refused sealed header marks the peer, and the next pass over the
    // peer asks it for headers and clears the mark.
    const auto expect_headers_request = [&](DataStream stream,
                                            std::chrono::microseconds time) {
        // Let the wait for a response to an earlier request run out.
        SetMockTime(GetTime<std::chrono::seconds>() + 3min);
        BOOST_REQUIRE(peerman->SendMessages(config, &peer));
        getheaders_sent();
        const uint64_t rejected = handler->GetStats().sealedheader_rejected;
        BOOST_CHECK(!handler->PeerHasSealedHeaderGap(peer.GetId()));
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, peer, NetMsgType::SEALEDHEADER, stream,
                                NodeClock::time_point{time}, interrupt);
        BOOST_CHECK_EQUAL(handler->GetStats().sealedheader_rejected,
                          rejected + 1);
        BOOST_CHECK(handler->PeerHasSealedHeaderGap(peer.GetId()));
        SetMockTime(GetTime<std::chrono::seconds>() + 3min);
        BOOST_REQUIRE(peerman->SendMessages(config, &peer));
        BOOST_CHECK(!handler->PeerHasSealedHeaderGap(peer.GetId()));
        BOOST_CHECK_EQUAL(getheaders_sent(), 1U);
    };

    // A message too long to hold a permitted coinbase, refused before it is
    // decoded.
    {
        DataStream stream{};
        stream << std::vector<uint8_t>(1 << 20, 0xaa);
        expect_headers_request(std::move(stream), 1s);
    }

    // A message short enough to decode whose coinbase is one byte over what
    // a sealed header may carry.
    {
        CBlock block;
        const CBlockIndex *tip =
            WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(block, *tip));
        CMutableTransaction coinbase(*block.vtx[0]);
        const size_t limit = lotus::v2::MAX_COINBASE_BYTES;
        coinbase.vout.emplace_back(Amount::zero(), CScript() << OP_RETURN);
        while (::GetSerializeSize(CTransaction(coinbase)) <= limit) {
            coinbase.vout.back().scriptPubKey << std::vector<uint8_t>(
                std::min<size_t>(
                    500, limit + 1 - ::GetSerializeSize(CTransaction(coinbase))),
                0x00);
        }
        const SealedHeader sealed(block.GetBlockHeader(),
                                  MakeTransactionRef(coinbase));
        BOOST_REQUIRE(sealed.IsValid());
        BOOST_REQUIRE_GT(::GetSerializeSize(*sealed.coinbase_tx), limit);
        DataStream stream{};
        stream << sealed;
        BOOST_REQUIRE_LE(
            stream.size(),
            limit + V2PeerProtocolHandler::MAX_SEALEDHEADER_OTHER_BYTES);
        expect_headers_request(std::move(stream), 2s);
    }

    SetMockTime(0);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    peerman->FinalizeNode(config, peer);
}

BOOST_AUTO_TEST_CASE(native_accepts_matching_v2_commitment_and_rejects_mismatch) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 91, 92,
                                                   *m_node.addrman);
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
        *m_node.chainman, *m_node.mempool, nullptr, {});
    auto *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler != nullptr);
    FastRandomContext rng(uint256{91});
    const auto tx = MakeNonCoinbaseTx(rng, 0x45);
    BOOST_REQUIRE(tx != nullptr);
    auto block = PrepareBlock(config, m_node, CScript() << OP_TRUE);
    block->vtx.push_back(tx);
    handler->RegisterCandidateOverlay(block->hashPrevBlock, {tx});
    const auto root = ComputeScopedMerklixRoot({tx});
    lotus::v2::Hash subtree{};
    std::copy(root.begin(), root.end(), subtree.begin());
    block->hashMerkleRoot = lotus::v2::net::ComputeV2TxRootFromSubtreeA(
        *block->vtx[0], subtree);
    {
        LOCK(cs_main);
        block->hashStateRoot = ComputeV2BlockStateRoot(*block, block->hashPrevBlock,
            block->nHeight, m_node.chainman->ActiveTip()->GetMedianTimePast(), false);
        block->SetSize(::GetSerializeSize(*block));
    }
    BOOST_REQUIRE(block->hashMerkleRoot == BlockMerkleRoot(*block));
    BOOST_CHECK(handler->MatchCandidateOverlay(*block, block->vtx[0]) != nullptr);
    block->hashMerkleRoot.begin()[0] ^= 1;
    BOOST_CHECK(handler->MatchCandidateOverlay(*block, block->vtx[0]) == nullptr);

    // Exercise the speculative-overlay path independently of explicit candidates.
    handler->ClearCandidateOverlays();
    {
        LOCK(m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.FromTx(tx));
        block->hashMerkleRoot = lotus::v2::net::ComputeV2TxRootFromSubtreeA(
            *block->vtx[0], m_node.mempool->GetMerklixOverlay()
                                .GetSpeculativeOverlay().GetSubtreeARoot());
    }
    BOOST_REQUIRE(block->hashMerkleRoot == BlockMerkleRoot(*block));
    BOOST_CHECK(handler->MatchCandidateOverlay(*block, block->vtx[0]) != nullptr);
    block->hashMerkleRoot.begin()[0] ^= 1;
    BOOST_CHECK(handler->MatchCandidateOverlay(*block, block->vtx[0]) == nullptr);
}

BOOST_AUTO_TEST_CASE(outbound_inv_queue_suppression_window) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockRelayTick tick{std::chrono::milliseconds{7'000'001}};

    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x3559, 0x3559,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool,
                                     /*avalanche=*/nullptr, peer_opts);

    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(options);

    const int64_t base_time = 1'700'000'000;
    SetMockTime(base_time);

    CAddress addr(MakeTestIp(0xa0b0c030), NODE_NONE);
    CNode peer_node(/*id=*/303, /*sock=*/nullptr, addr,
                    /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                    /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false);
    connman->Handshake(
        /*node=*/peer_node,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK),
        /*local_services=*/ServiceFlags(NODE_NETWORK),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);

    // Prime the outbound inv send timer via an initial SendMessages call.
    BOOST_CHECK(peerman->SendMessages(config, &peer_node));
    {
        LOCK(peer_node.cs_vSend);
        peer_node.vSendMsg.clear();
    }

    // Add two transactions to the mempool and queue both for relay to peer_node.
    FastRandomContext rng(uint256{55});
    CTransactionRef tx_suppressed = MakeNonCoinbaseTx(rng, 0x31);
    CTransactionRef tx_unsuppressed = MakeNonCoinbaseTx(rng, 0x32);
    BOOST_REQUIRE(tx_suppressed && tx_unsuppressed);

    TestMemPoolEntryHelper entry;
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(entry.FromTx(tx_suppressed));
        m_node.mempool->addUnchecked(entry.FromTx(tx_unsuppressed));
    }

    peerman->RelayTransaction(tx_suppressed->GetId());
    peerman->RelayTransaction(tx_unsuppressed->GetId());

    // Simulate receiving a remote INV for tx_suppressed during the outbound
    // suppression window (before mocktime advances).
    {
        std::vector<CInv> remote_invs{CInv(MSG_TX, tx_suppressed->GetId())};
        DataStream inv_stream{};
        inv_stream << remote_invs;
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, peer_node, NetMsgType::INV, inv_stream,
                                NodeClock::time_point{std::chrono::seconds{base_time}},
                                interrupt);
    }

    // Advance to the next relay tick so the queue flushes; an INV received
    // before then still suppresses the announcement.
    SetMockTime(base_time + 5);
    tick.Set(std::chrono::milliseconds{7'000'010});
    BOOST_CHECK(peerman->SendMessages(config, &peer_node));

    // Inspect sent INV messages: tx_unsuppressed must be announced, while
    // tx_suppressed must have been suppressed by the incoming INV.
    bool saw_suppressed = false;
    bool saw_unsuppressed = false;
    V1TransportDeserializer deserializer(config, peer_node.GetId());
    {
        LOCK(peer_node.cs_vSend);
        for (const auto &chunk : peer_node.vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deserializer.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deserializer.Complete()) {
                    bool reject_message = false;
                    CNetMessage msg = deserializer.GetMessage(NodeClock::time_point{}, reject_message);
                    BOOST_CHECK(!reject_message);
                    if (msg.m_type == NetMsgType::INV) {
                        std::vector<CInv> sent_invs;
                        msg.m_recv >> sent_invs;
                        for (const CInv &inv : sent_invs) {
                            if (inv.IsMsgTx()) {
                                if (inv.hash == tx_suppressed->GetId()) {
                                    saw_suppressed = true;
                                }
                                if (inv.hash == tx_unsuppressed->GetId()) {
                                    saw_unsuppressed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    BOOST_CHECK(!saw_suppressed);
    BOOST_CHECK(saw_unsuppressed);

    SetMockTime(0);
    peerman->FinalizeNode(config, peer_node);
}

// READY0035 permission matrix retained under the new fixed-tick policy.
// Same frozen clocks, actual SendMessages,
// permissions and serialized INV/SHORTTX output; transaction admission is
// deliberately outside this relay-scheduling component test.
BOOST_AUTO_TEST_CASE(permissions_follow_fixed_relay_tick) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    for (unsigned scenario = 0; scenario < 8; ++scenario) {
        const bool high_bandwidth = scenario & 1;
        const bool local = scenario & 2;
        const bool noban = scenario & 4;
        auto connman = std::make_unique<ConnmanTestMsg>(
            config, 123, 456, *m_node.addrman);
        PeerManager::Options peer_opts;
        peer_opts.deterministic_rng = true;
        auto peerman = PeerManager::make(
            *connman, *m_node.addrman, nullptr, *m_node.chainman,
            *m_node.mempool, nullptr, peer_opts);
        CConnman::Options opts;
        opts.m_msgproc = {peerman.get()};
        opts.nSendBufferMaxSize = 1024 * 1024;
        connman->Init(opts);
        SetMockTime(1'700'000'000);
        MockRelayTick tick{std::chrono::milliseconds{8'000'001}};
        CAddress addr(MakeTestIp(0xa0b0c080 + scenario), NODE_NONE);
        CNodeOptions node_opts;
        if (noban) node_opts.permission_flags = NetPermissionFlags::NoBan;
        CNode node(800 + scenario, nullptr, addr, 0, 0, 0, CAddress(), "",
                   ConnectionType::OUTBOUND_FULL_RELAY, false,
                   std::move(node_opts));
        connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        DataStream capability{};
        capability << txrelay::SENDINVSHORT_VERSION
                   << (high_bandwidth
                           ? uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH}
                           : uint64_t{0});
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, node, NetMsgType::SENDINVSHORT,
                                capability, NodeClock::time_point{}, interrupt);
        // Prime both clocks before any transaction exists. A single relay
        // cannot trigger the 16-item fast-burst threshold.
        BOOST_REQUIRE(peerman->SendMessages(config, &node));
        WITH_LOCK(node.cs_vSend, node.vSendMsg.clear());
        FastRandomContext rng(uint256{static_cast<uint8_t>(150 + scenario)});
        auto tx = MakeNonCoinbaseTx(rng, 0x90 + scenario);
        BOOST_REQUIRE(tx);
        {
            LOCK2(cs_main, m_node.mempool->cs);
            TestMemPoolEntryHelper entry;
            m_node.mempool->addUnchecked(entry.FromTx(tx));
            if (local) m_node.mempool->AddUnbroadcastTx(tx->GetId());
        }
        peerman->RelayTransaction(tx->GetId());
        auto count_announced = [&]() {
            size_t count = 0;
            V1TransportDeserializer deser(config, node.GetId());
            LOCK(node.cs_vSend);
            for (const auto &chunk : node.vSendMsg) {
                Span<const uint8_t> bytes{chunk};
                while (!bytes.empty()) {
                    BOOST_REQUIRE_GE(deser.Read(config, bytes), 0);
                    if (!deser.Complete()) continue;
                    bool rejected = false;
                    auto msg = deser.GetMessage(NodeClock::time_point{}, rejected);
                    BOOST_REQUIRE(!rejected);
                    if (msg.m_type == NetMsgType::INV) {
                        std::vector<CInv> invs;
                        msg.m_recv >> invs;
                        for (const auto &inv : invs)
                            count += inv.IsMsgTx() && inv.hash == tx->GetId();
                    } else if (msg.m_type == NetMsgType::SHORTTX) {
                        ShortTxResponse response;
                        msg.m_recv >> response;
                        for (const auto &sent : response.txs)
                            count += sent->GetId() == tx->GetId();
                    }
                }
            }
            node.vSendMsg.clear();
            return count;
        };
        BOOST_REQUIRE(peerman->SendMessages(config, &node));
        BOOST_CHECK_EQUAL(count_announced(), 0U);
        // Advancing the relay tick serves every permission class exactly once.
        SetMockTime(1'700'000'060);
        tick.Set(std::chrono::milliseconds{8'000'010});
        BOOST_REQUIRE(peerman->SendMessages(config, &node));
        BOOST_CHECK_EQUAL(count_announced(), 1U);
        peerman->FinalizeNode(config, node);
        WITH_LOCK(m_node.mempool->cs, m_node.mempool->clear());
    }
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(single_tx_relays_wait_for_the_relay_tick) {
    // Transactions relayed one at a time, local or not, are announced at
    // the next relay tick; a high-bandwidth peer gets the burst pushed.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        const bool high_bandwidth = scenario & 1;
        const bool local = scenario & 2;
        auto connman =
            std::make_unique<ConnmanTestMsg>(config, 123, 456, *m_node.addrman);
        PeerManager::Options peer_opts;
        peer_opts.deterministic_rng = true;
        peer_opts.txrelay_push_hb = true;
        auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                         *m_node.chainman, *m_node.mempool,
                                         nullptr, peer_opts);
        CConnman::Options opts;
        opts.m_msgproc = {peerman.get()};
        opts.nSendBufferMaxSize = 1024 * 1024;
        connman->Init(opts);
        SetMockTime(1'700'000'000);
        MockRelayTick tick{std::chrono::milliseconds{6'000'001}};
        CAddress addr(MakeTestIp(0xa0b0c040 + scenario), NODE_NONE);
        CNode node(400 + scenario, nullptr, addr, 0, 0, 0, CAddress(), "",
                   ConnectionType::OUTBOUND_FULL_RELAY, false);
        connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        BOOST_CHECK(peerman->SendMessages(config, &node));
        WITH_LOCK(node.cs_vSend, node.vSendMsg.clear());
        // Exercise the real private-wire negotiation. Local permission or
        // compact-block bandwidth does not advertise SHORTTX support.
        DataStream capability{};
        capability << txrelay::SENDINVSHORT_VERSION
                   << (high_bandwidth
                           ? uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH}
                           : uint64_t{0});
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, node, NetMsgType::SENDINVSHORT,
                                capability, NodeClock::time_point{}, interrupt);
        FastRandomContext rng(uint256{static_cast<uint8_t>(100 + scenario)});
        std::vector<CTransactionRef> txs;
        TestMemPoolEntryHelper entry;
        for (unsigned i = 0; i < 17; ++i) {
            auto tx = MakeNonCoinbaseTx(rng, 0x60 + i);
            BOOST_REQUIRE(tx);
            {
                LOCK2(cs_main, m_node.mempool->cs);
                m_node.mempool->addUnchecked(entry.FromTx(tx));
                if (local) m_node.mempool->AddUnbroadcastTx(tx->GetId());
            }
            txs.push_back(tx);
        }
        for (const auto &tx : txs)
            peerman->RelayTransaction(tx->GetId());
        // The fast path must retain known-inventory suppression as well.
        peerman->MarkPeerKnownTx(node.GetId(), txs.back()->GetId());
        tick.Set(std::chrono::milliseconds{6'000'010});
        BOOST_CHECK(peerman->SendMessages(config, &node));
        size_t announced = 0;
        size_t pushed = 0;
        std::vector<TxId> announced_ids;
        V1TransportDeserializer deserializer(config, node.GetId());
        {
            LOCK(node.cs_vSend);
            for (const auto &chunk : node.vSendMsg) {
                Span<const uint8_t> bytes{chunk};
                while (!bytes.empty()) {
                    BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                    if (!deserializer.Complete()) continue;
                    bool rejected = false;
                    auto msg = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                    BOOST_CHECK(!rejected);
                    if (msg.m_type == NetMsgType::INV) {
                        std::vector<CInv> invs;
                        msg.m_recv >> invs;
                        for (const auto &inv : invs) {
                            if (inv.IsMsgTx()) {
                                ++announced;
                                announced_ids.push_back(TxId(inv.hash));
                            }
                        }
                    } else if (msg.m_type == NetMsgType::SHORTTX) {
                        ShortTxResponse response;
                        msg.m_recv >> response;
                        announced += response.txs.size();
                        pushed += response.txs.size();
                        for (const auto &tx : response.txs) {
                            BOOST_CHECK(tx->GetId() != txs.back()->GetId());
                            announced_ids.push_back(tx->GetId());
                        }
                    }
                }
            }
        }
        BOOST_CHECK_EQUAL(announced, 16U);
        BOOST_CHECK_EQUAL(pushed, high_bandwidth ? 16U : 0U);
        BOOST_REQUIRE_EQUAL(announced_ids.size(), 16U);
        for (size_t i = 0; i < announced_ids.size(); ++i) {
            BOOST_CHECK(announced_ids[i] == txs[i]->GetId());
        }
        // Unbroadcast transactions are offered to each new peer; keep them
        // out of the next scenario.
        for (const auto &tx : txs) {
            LOCK(m_node.mempool->cs);
            m_node.mempool->RemoveUnbroadcastTx(tx->GetId());
        }
        peerman->FinalizeNode(config, node);
    }
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(shorttx_uses_bounded_admission_and_orders_following_ping,
                        TestChain100Setup) {
    struct ResetMockTime {
        ~ResetMockTime() { SetMockTime(0); }
    } reset_mock_time;
    const Config &config = m_node.chainman->GetConfig();
    SetMockTime(m_node.chainman->ActiveChain().Tip()->GetBlockTime());
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    constexpr size_t count = 768; // More than an active batch plus a peer FIFO.
    for (const bool parallel : {false, true}) {
        const std::vector<uint8_t> program{0x4e}; // Native OP_1.
        lotus::v2::Output output;
        output.value = 100000;
        output.branches = {lotus::v2::BranchLeaf(program)};
        output.paths = {{0}};
        const CTxOut funding = CTxOut::FromV2Output(output);
        std::vector<CTransactionRef> txs;
        {
            LOCK(cs_main);
            for (size_t i = 0; i < count; ++i) {
                uint256 id;
                WriteLE64(id.begin(), 10000 + size_t(parallel) * count + i);
                const COutPoint previous(TxId(id), 0);
                m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(
                    previous, Coin(funding, 100, false), false);
                CMutableTransaction tx;
                tx.nVersion = 7;
                tx.nV2Lock = 0;
                CTxIn input(previous);
                input.nFlags = 1;
                input.nPathIndex = 0;
                lotus::v2::BranchWitness witness;
                witness.script = program;
                input.vWitnesses = {witness};
                tx.vin.push_back(std::move(input));
                auto next = output;
                next.value -= 10000;
                tx.vout.push_back(CTxOut::FromV2Output(next));
                txs.push_back(MakeTransactionRef(std::move(tx)));
            }
            const auto control = ProcessRawTxBatch(
                m_node.chainman->ActiveChainstate(), *m_node.mempool, txs, true);
            BOOST_REQUIRE_MESSAGE(control.m_state.IsValid(), control.m_state.ToString());
            BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
        }
        auto connman = std::make_unique<ConnmanTestMsg>(
            config, 123, 456, *m_node.addrman);
        auto node = std::make_unique<CNode>(
            1200 + parallel, nullptr, CAddress(), 0, 0, 0, CAddress(), "",
            ConnectionType::OUTBOUND_FULL_RELAY, false);
        PeerManager::Options peer_options;
        peer_options.deterministic_rng = true;
        peer_options.parallel_admission = parallel;
        peer_options.parallel_admission_threads = 2;
        auto peerman = PeerManager::make(
            *connman, *m_node.addrman, nullptr, *m_node.chainman,
            *m_node.mempool, nullptr, peer_options);
        CConnman::Options options;
        options.m_msgproc = {peerman.get()};
        options.nSendBufferMaxSize = 1024 * 1024;
        connman->Init(options);
        {
            LOCK(NetEventsInterface::g_msgproc_mutex);
            connman->Handshake(*node, true, NODE_NETWORK, NODE_NETWORK,
                               PROTOCOL_VERSION, true);
            WITH_LOCK(node->cs_vSend, node->vSendMsg.clear());
            auto received = txs;
            received.push_back(txs.front()); // An in-flight duplicate is harmless.
            {
                LOCK(cs_main);
                // With the chain lock pinned, queued work cannot commit yet.
                // The serial control still admits through its recursive lock.
                peerman->ProcessShortTxResponse(*node, received);
                BOOST_CHECK_EQUAL(m_node.mempool->size(), parallel ? 0U : count);
            }
            auto ping = NetMsg::Make(NetMsgType::PING, uint64_t{12345});
            BOOST_REQUIRE(connman->ReceiveMsgFrom(*node, ping));
            const auto deadline = SteadyClock::now() + std::chrono::seconds{15};
            bool pong = false;
            while (!pong && SteadyClock::now() < deadline) {
                connman->ProcessMessagesOnce(*node);
                V1TransportDeserializer decoder(config, node->GetId());
                {
                    LOCK(node->cs_vSend);
                    for (const auto &chunk : node->vSendMsg) {
                        Span<const uint8_t> bytes{chunk};
                        while (!bytes.empty()) {
                            BOOST_REQUIRE_GE(decoder.Read(config, bytes), 0);
                            if (!decoder.Complete()) continue;
                            bool rejected = false;
                            auto message = decoder.GetMessage(NodeClock::time_point{}, rejected);
                            BOOST_REQUIRE(!rejected);
                            if (message.m_type == NetMsgType::PONG) {
                                uint64_t nonce;
                                message.m_recv >> nonce;
                                BOOST_CHECK_EQUAL(nonce, 12345U);
                                pong = true;
                            }
                        }
                    }
                }
                if (!pong) std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            BOOST_REQUIRE(pong);
            BOOST_CHECK_EQUAL(m_node.mempool->size(), count);
            for (const auto &tx : txs) BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
            BOOST_CHECK(!node->fDisconnect);
            peerman->FinalizeNode(config, *node);
        }
        // Stop/join the worker before releasing the node, outside g_msgproc_mutex.
        peerman.reset();
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->clear();
    }
}

BOOST_FIXTURE_TEST_CASE(bad_witness_copy_does_not_block_its_transaction,
                        TestChain100Setup) {
    struct ResetMockTime {
        ~ResetMockTime() { SetMockTime(0); }
    } reset_mock_time;
    const Config &config = m_node.chainman->GetConfig();
    SetMockTime(m_node.chainman->ActiveChain().Tip()->GetBlockTime());
    const std::vector<uint8_t> program{0x4e}; // Native OP_1.
    lotus::v2::Output output;
    output.value = 100000;
    output.branches = {lotus::v2::BranchLeaf(program)};
    output.paths = {{0}};
    uint256 id;
    WriteLE64(id.begin(), 77000);
    const COutPoint previous(TxId(id), 0);
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(
            previous, Coin(CTxOut::FromV2Output(output), 100, false), false);
    }
    const auto make = [&](const std::vector<std::vector<uint8_t>> &arguments) {
        CMutableTransaction tx;
        tx.nVersion = 7;
        tx.nV2Lock = 0;
        CTxIn input(previous);
        input.nFlags = 1;
        input.nPathIndex = 0;
        lotus::v2::BranchWitness witness;
        witness.script = program;
        witness.arguments = arguments;
        input.vWitnesses = {witness};
        tx.vin.push_back(std::move(input));
        auto next = output;
        next.value -= 10000;
        tx.vout.push_back(CTxOut::FromV2Output(next));
        return MakeTransactionRef(std::move(tx));
    };
    // Witness arguments aren't part of a native TxId. The script leaves these
    // extra arguments on the stack, so this copy fails.
    const CTransactionRef honest{make({})};
    const CTransactionRef bad{make({{1, 2, 3}})};
    BOOST_REQUIRE(honest->GetId() == bad->GetId());
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 123, 456, *m_node.addrman);
    PeerManager::Options peer_options;
    peer_options.deterministic_rng = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool, nullptr,
                                     peer_options);
    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(options);
    auto attacker = std::make_unique<CNode>(
        1500, nullptr, CAddress(), 0, 0, 0, CAddress(), "",
        ConnectionType::OUTBOUND_FULL_RELAY, false);
    auto honest_peer = std::make_unique<CNode>(
        1501, nullptr, CAddress(), 0, 0, 0, CAddress(), "",
        ConnectionType::OUTBOUND_FULL_RELAY, false);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        for (CNode *node : {attacker.get(), honest_peer.get()}) {
            connman->Handshake(*node, true, NODE_NETWORK, NODE_NETWORK,
                               PROTOCOL_VERSION, true);
        }
        peerman->ProcessShortTxResponse(*attacker, {&bad, 1});
        BOOST_CHECK(!m_node.mempool->exists(honest->GetId()));
        peerman->ProcessShortTxResponse(*honest_peer, {&honest, 1});
        BOOST_CHECK(m_node.mempool->exists(honest->GetId()));
        peerman->FinalizeNode(config, *attacker);
        peerman->FinalizeNode(config, *honest_peer);
    }
    peerman.reset();
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(malformed_later_tx_does_not_discard_decoded_prefix) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 987, 654, *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, nullptr, {});
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(opts);
    WITH_LOCK(cs_main, SetMockTime(m_node.chainman->ActiveChain().Tip()->GetBlockTime()));
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    CAddress addr(MakeTestIp(0xa0b0c050), NODE_NONE);
    CNode node(500, nullptr, addr, 0, 0, 0, CAddress(), "",
               ConnectionType::OUTBOUND_FULL_RELAY, false);
    connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK, PROTOCOL_VERSION,
                       true);
    FastRandomContext rng(uint256{57});
    auto tx = MakeNonCoinbaseTx(rng, 0x51);
    BOOST_REQUIRE(tx);
    FundTxInputInCoinsTip(*m_node.chainman, *tx);
    auto good = NetMsg::Make(NetMsgType::TX, tx);
    CSerializedNetMsg malformed;
    malformed.m_type = NetMsgType::TX;
    malformed.data = {0xff};
    BOOST_REQUIRE(connman->ReceiveMsgFrom(node, good));
    BOOST_REQUIRE(connman->ReceiveMsgFrom(node, malformed));
    connman->ProcessMessagesOnce(node);
    BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
    peerman->FinalizeNode(config, node);
    SetMockTime(0);
}

// The steady clock can start at boot. A machine just started, here 1 ms ago,
// must report the first refused transaction at once, then once per minute.
BOOST_AUTO_TEST_CASE(first_refused_transaction_after_boot_is_reported) {
    MockRelayTick clock(MockableSteadyClock::INITIAL_MOCK_TIME);
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 987, 656, *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, nullptr, {});
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(opts);
    WITH_LOCK(cs_main, SetMockTime(m_node.chainman->ActiveChain().Tip()->GetBlockTime()));
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    CAddress addr(MakeTestIp(0xa0b0c052), NODE_NONE);
    CNode node(502, nullptr, addr, 0, 0, 0, CAddress(), "",
               ConnectionType::OUTBOUND_FULL_RELAY, false);
    connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK, PROTOCOL_VERSION,
                       true);
    FastRandomContext rng(uint256{65});
    unsigned index{0};
    const auto refusal_is_reported = [&]() NO_THREAD_SAFETY_ANALYSIS {
        auto tx = MakeNonCoinbaseTx(rng, index++);
        BOOST_REQUIRE(tx);
        FundTxInputInCoinsTip(*m_node.chainman, *tx);
        CMutableTransaction invalid(*tx);
        invalid.vin[0].scriptSig = CScript() << OP_FALSE;
        auto msg = NetMsg::Make(NetMsgType::TX,
                                MakeTransactionRef(std::move(invalid)));
        BOOST_REQUIRE(connman->ReceiveMsgFrom(node, msg));
        bool reported{false};
        DebugLogHelper log("transactions from peers (last from",
                           [&](const std::string *line) {
                               reported |= line != nullptr;
                               return false;
                           });
        connman->ProcessMessagesOnce(node);
        LogInstance().Flush();
        return reported;
    };
    BOOST_CHECK(refusal_is_reported());
    clock.Set(59s);
    BOOST_CHECK(!refusal_is_reported());
    clock.Set(61s);
    BOOST_CHECK(refusal_is_reported());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0);
    peerman->FinalizeNode(config, node);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(invalid_last_member_does_not_double_burst_admission_work) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 987, 655, *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, nullptr, {});
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(opts);
    WITH_LOCK(cs_main, SetMockTime(m_node.chainman->ActiveChain().Tip()->GetBlockTime()));
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    CAddress addr(MakeTestIp(0xa0b0c051), NODE_NONE);
    CNode node(501, nullptr, addr, 0, 0, 0, CAddress(), "",
               ConnectionType::OUTBOUND_FULL_RELAY, false);
    connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK, PROTOCOL_VERSION,
                       true);
    FastRandomContext rng(uint256{64});
    std::vector<TxId> valid_ids;
    for (unsigned i = 0; i < 256; ++i) {
        auto tx = MakeNonCoinbaseTx(rng, i);
        BOOST_REQUIRE(tx);
        FundTxInputInCoinsTip(*m_node.chainman, *tx);
        if (i == 255) {
            CMutableTransaction invalid(*tx);
            invalid.vin[0].scriptSig = CScript() << OP_FALSE;
            tx = MakeTransactionRef(std::move(invalid));
        } else
            valid_ids.push_back(tx->GetId());
        auto msg = NetMsg::Make(NetMsgType::TX, tx);
        BOOST_REQUIRE(connman->ReceiveMsgFrom(node, msg));
    }
    const bool logged_before = LogInstance().WillLogCategory(BCLog::TXPACKAGES);
    LogInstance().EnableCategory(BCLog::TXPACKAGES);
    std::atomic<size_t> checks{0};
    auto callback =
        LogInstance().PushBackCallback([&](const std::string &line) {
            if (line.find("tx-admission-precheck txid=") != std::string::npos)
                ++checks;
        });
    const auto started_at = std::chrono::steady_clock::now();
    connman->ProcessMessagesOnce(node);
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started_at);
    // The logger thread runs the callback: deliver queued lines first.
    LogInstance().Flush();
    BOOST_TEST_MESSAGE("256-TX burst admission_prechecks=" << checks.load()
                       << " diagnostic_elapsed_us=" << elapsed.count());
    LogInstance().DeleteCallback(callback);
    if (!logged_before) LogInstance().DisableCategory(BCLog::TXPACKAGES);
    BOOST_CHECK_GT(checks.load(), 0);
    BOOST_CHECK_LE(checks.load(), 257);
    for (const auto &id : valid_ids)
        BOOST_CHECK(m_node.mempool->exists(id));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 255);
    peerman->FinalizeNode(config, node);    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(bursts_wait_for_the_relay_tick) {
    // Since Nucleation relay every transaction, local or relayed, waits for
    // the fixed relay tick; high-bandwidth peers then get the burst pushed.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const Config &config = m_node.chainman->GetConfig();
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        const bool high_bandwidth = scenario & 1;
        const bool local = scenario & 2;
        auto connman =
            std::make_unique<ConnmanTestMsg>(config, 123, 456, *m_node.addrman);
        PeerManager::Options peer_opts;
        peer_opts.deterministic_rng = true;
        peer_opts.txrelay_push_hb = true;
        auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                         *m_node.chainman, *m_node.mempool,
                                         nullptr, peer_opts);
        CConnman::Options opts;
        opts.m_msgproc = {peerman.get()};
        opts.nSendBufferMaxSize = 1024 * 1024;
        connman->Init(opts);
        SetMockTime(1'700'000'000);
        MockRelayTick tick{std::chrono::milliseconds{5'000'001}};
        CAddress addr(MakeTestIp(0xa0b0c040 + scenario), NODE_NONE);
        CNode node(400 + scenario, nullptr, addr, 0, 0, 0, CAddress(), "",
                   ConnectionType::OUTBOUND_FULL_RELAY, false);
        connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        BOOST_CHECK(peerman->SendMessages(config, &node));
        WITH_LOCK(node.cs_vSend, node.vSendMsg.clear());
        DataStream capability{};
        capability << txrelay::SENDINVSHORT_VERSION
                   << (high_bandwidth
                           ? uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH}
                           : uint64_t{0});
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, node, NetMsgType::SENDINVSHORT,
                                capability, NodeClock::time_point{}, interrupt);
        FastRandomContext rng(uint256{static_cast<uint8_t>(100 + scenario)});
        std::vector<CTransactionRef> txs;
        TestMemPoolEntryHelper entry;
        for (unsigned i = 0; i < 17; ++i) {
            auto tx = MakeNonCoinbaseTx(rng, 0x60 + i);
            BOOST_REQUIRE(tx);
            {
                LOCK2(cs_main, m_node.mempool->cs);
                m_node.mempool->addUnchecked(entry.FromTx(tx));
                if (local) m_node.mempool->AddUnbroadcastTx(tx->GetId());
            }
            txs.push_back(tx);
        }
        peerman->RelayTransactionBatch(txs);
        // The fast path must retain known-inventory suppression as well.
        peerman->MarkPeerKnownTx(node.GetId(), txs.back()->GetId());
        // (Nothing is sent before the tick; see txrelay_tests.)
        tick.Set(std::chrono::milliseconds{5'000'010});
        BOOST_CHECK(peerman->SendMessages(config, &node));
        size_t announced = 0;
        size_t pushed = 0;
        V1TransportDeserializer deserializer(config, node.GetId());
        {
            LOCK(node.cs_vSend);
            for (const auto &chunk : node.vSendMsg) {
                Span<const uint8_t> bytes{chunk};
                while (!bytes.empty()) {
                    BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                    if (!deserializer.Complete()) continue;
                    bool rejected = false;
                    auto msg = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                    BOOST_CHECK(!rejected);
                    if (msg.m_type == NetMsgType::INV) {
                        std::vector<CInv> invs;
                        msg.m_recv >> invs;
                        for (const auto &inv : invs)
                            announced += inv.IsMsgTx();
                    } else if (msg.m_type == NetMsgType::SHORTTX) {
                        ShortTxResponse response;
                        msg.m_recv >> response;
                        announced += response.txs.size();
                        pushed += response.txs.size();
                        for (const auto &tx : response.txs)
                            BOOST_CHECK(tx->GetId() != txs.back()->GetId());
                    }
                }
            }
        }
        BOOST_CHECK_EQUAL(announced, 16U);
        BOOST_CHECK_EQUAL(pushed, high_bandwidth ? 16U : 0U);
        // Unbroadcast transactions are offered to each new peer; keep them
        // out of the next scenario.
        for (const auto &tx : txs) {
            LOCK(m_node.mempool->cs);
            m_node.mempool->RemoveUnbroadcastTx(tx->GetId());
        }
        peerman->FinalizeNode(config, node);
    }
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(live_mempool_short_ids_are_not_served_from_a_mempool_scan) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockRelayTick tick{std::chrono::milliseconds{13'000'001}};
    const Config &config = m_node.chainman->GetConfig();
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 0x97, 0x98, *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, nullptr, peer_opts);
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 1024 * 1024;
    connman->Init(opts);
    SetMockTime(1'700'000'000);

    CAddress addr(MakeTestIp(0xa0b0c0b0), NODE_NONE);
    CNode node(/*id=*/960, nullptr, addr, 0, 0, 0, CAddress(), "",
               ConnectionType::OUTBOUND_FULL_RELAY, false);
    connman->Handshake(node, true, NODE_NETWORK, NODE_NETWORK, PROTOCOL_VERSION,
                       /*relay_txs=*/true);
    // A block-relay-only peer gets no transactions from us at all.
    CNode blocks_only(/*id=*/961, nullptr,
                      CAddress(MakeTestIp(0xa0b0c0b1), NODE_NONE), 0, 0, 0,
                      CAddress(), "", ConnectionType::BLOCK_RELAY, false);
    connman->Handshake(blocks_only, true, NODE_NETWORK, NODE_NETWORK,
                       PROTOCOL_VERSION, /*relay_txs=*/false);
    BOOST_REQUIRE(peerman->SendMessages(config, &node));
    BOOST_REQUIRE(peerman->SendMessages(config, &blocks_only));
    WITH_LOCK(node.cs_vSend, node.vSendMsg.clear());

    FastRandomContext rng(uint256{78});
    auto tx = MakeNonCoinbaseTx(rng, 0xb1);
    BOOST_REQUIRE(tx);
    {
        // Give the entry a mempool sequence as validation does.
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(
            entry.Sequence(m_node.mempool->GetAndIncrementSequence())
                .FromTx(tx));
    }
    peerman->RelayTransaction(tx->GetId());

    auto *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler);
    const auto [k0, k1] =
        DeriveReconSipHashKey(ReconScope::LIVE_MEMPOOL, uint256{}, 0);
    auto served = [&](const CNode &peer) {
        return handler->GetScopedTransactions(ReconScope::LIVE_MEMPOOL,
                                              uint256{}, peer.GetId());
    };
    std::chrono::microseconds recv_time{GetTime<std::chrono::microseconds>()};
    auto request = [&]() {
        WITH_LOCK(node.cs_vSend, node.vSendMsg.clear());
        ShortTxRequest req;
        req.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        req.salt_k0 = k0;
        req.salt_k1 = k1;
        req.short_ids = {ComputeMerklixShortId(k0, k1, tx->GetId())};
        DataStream ss{};
        ss << req;
        std::atomic<bool> interrupt{false};
        // Stay clear of the per-peer rate limit window.
        recv_time += 2s;
        peerman->ProcessMessage(config, node, NetMsgType::GETSHORTTX, ss,
                                NodeClock::time_point{recv_time}, interrupt);
        std::vector<TxId> got;
        V1TransportDeserializer deser(config, node.GetId());
        LOCK(node.cs_vSend);
        for (const auto &chunk : node.vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(deser.Read(config, bytes), 0);
                if (!deser.Complete()) {
                    continue;
                }
                bool rejected = false;
                auto msg =
                    deser.GetMessage(NodeClock::time_point{0us}, rejected);
                BOOST_REQUIRE(!rejected);
                if (msg.m_type == NetMsgType::SHORTTX) {
                    ShortTxResponse response;
                    msg.m_recv >> response;
                    for (const auto &sent_tx : response.txs) {
                        got.push_back(sent_tx->GetId());
                    }
                }
            }
        }
        node.vSendMsg.clear();
        return got;
    };

    // The whole mempool, as our own view, has it.
    BOOST_CHECK_EQUAL(handler
                          ->GetScopedTransactions(ReconScope::LIVE_MEMPOOL,
                                                  uint256{})
                          .size(),
                      1U);
    // Not announced to the peer yet: a short-id request may not
    // hand it out.
    BOOST_CHECK(served(node).empty());
    BOOST_CHECK(request().empty());

    // Announced at the next relay tick, it is still not served from a copy
    // of the whole mempool, which every such request would cost: a peer
    // fetches live-mempool bodies by short id under a relay epoch, at the
    // cost of its request (ResolveRelayShortIds).
    tick.Set(std::chrono::milliseconds{13'000'020});
    BOOST_REQUIRE(peerman->SendMessages(config, &node));
    BOOST_REQUIRE(peerman->SendMessages(config, &blocks_only));
    BOOST_CHECK(served(node).empty());
    BOOST_CHECK(request().empty());
    BOOST_CHECK(served(blocks_only).empty());

    peerman->FinalizeNode(config, node);
    peerman->FinalizeNode(config, blocks_only);
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->clear());
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(inventory_broadcast_constants) {
    // Verify Stage H1 inventory broadcast constants
    static_assert(INBOUND_INVENTORY_BROADCAST_INTERVAL ==
                  std::chrono::milliseconds{5000});
    static_assert(OUTBOUND_INVENTORY_BROADCAST_INTERVAL ==
                  std::chrono::milliseconds{2000});
    BOOST_CHECK_EQUAL(INBOUND_INVENTORY_BROADCAST_INTERVAL.count(), 5000);
    BOOST_CHECK_EQUAL(OUTBOUND_INVENTORY_BROADCAST_INTERVAL.count(), 2000);
}


BOOST_AUTO_TEST_CASE(tachyon_avalanche_snapsync_reverse_peel_and_opt_out) {
    gArgs.ForceSetArg("-reversesynchorizon", "0");
    LOCK(NetEventsInterface::g_msgproc_mutex);

    // 1. Verify wire message types and MSG_AVA_STATE_ANCHOR inventory type
    const auto &all_types = getAllNetMessageTypes();
    for (const char *msg :
         {NetMsgType::GETUTXOROOTS, NetMsgType::UTXOROOTS,
          NetMsgType::GETUTXOSHARD, NetMsgType::UTXOSHARD,
          NetMsgType::GETBLOCKUNDO, NetMsgType::BLOCKUNDO}) {
        BOOST_CHECK(std::find(all_types.begin(), all_types.end(),
                              std::string(msg)) != all_types.end());
        CMessageHeader hdr(Params().NetMagic(), msg, 64);
        BOOST_CHECK(hdr.IsMessageTypeValid());
    }
    // Native outputs bind program branches and extension metadata; legacy
    // arbitrary-script roundtrips remain covered at the eCash prefix.
    for (size_t length : {size_t(1), size_t(25), size_t(10000)}) {
        lotus::v2::Output output;
        output.value = 12345678;
        output.branches = {lotus::v2::BranchLeaf(std::vector<uint8_t>(length, 0x4e))};
        output.paths = {{0}};
        BOOST_CHECK(CTxOut::FromV2Output(output).ToV2Output() == output);
    }
    const Config &config = m_node.chainman->GetConfig();
    const Consensus::Params &params = config.GetChainParams().GetConsensus();
    const std::vector<uint8_t> program{0x4e};
    const CScript funding_program(program.begin(), program.end());
    auto spend = [&](const COutPoint &prevout, Amount value) {
        CMutableTransaction tx;
        tx.nVersion = 7; tx.nV2Lock = 0;
        CTxIn input(prevout);
        input.nFlags = 1; input.nPathIndex = 0;
        lotus::v2::BranchWitness witness; witness.script = program;
        input.vWitnesses = {witness}; tx.vin.push_back(std::move(input));
        lotus::v2::Output output;
        output.value = value / SATOSHI;
        output.branches = {lotus::v2::BranchLeaf(program)}; output.paths = {{0}};
        tx.vout.push_back(CTxOut::FromV2Output(output));
        return MakeTransactionRef(std::move(tx));
    };
    TxId block1_cb_txid, block101_txid;
    Amount funding_value, split_value;
    std::map<TxId, uint64_t> expected_fees;
    for (int height = 1; height <= 102; ++height) {
        auto block = PrepareBlock(config, m_node, funding_program);
        if (height == 1) {
            block1_cb_txid = block->vtx[0]->GetId();
            funding_value = block->vtx[0]->GetValueOut();
        } else if (height == 101) {
            // Two outputs stay unspent. Siblings share their txid prefix, which
            // the shard cap check below relies on.
            split_value = (funding_value - 65000 * SATOSHI) / 67;
            CMutableTransaction split(*spend(COutPoint(block1_cb_txid, 0), split_value));
            for (size_t index = 1; index < 67; ++index) split.vout.push_back(split.vout[0]);
            auto tx = MakeTransactionRef(std::move(split));
            block101_txid = tx->GetId(); block->vtx.push_back(tx);
        } else if (height == 102) {
            // More than64transactions must retain paid lifetime metadata.
            for (uint32_t index = 0; index < 64; ++index) {
                auto tx = spend(COutPoint(block101_txid, index), split_value - 1000 * SATOSHI);
                expected_fees.emplace(tx->GetId(), 1000);
                block->vtx.push_back(tx);
            }
            auto parent = spend(COutPoint(block101_txid, 64), split_value - 1000 * SATOSHI);
            CTransactionRef child;
            for (uint64_t extra_fee = 0; extra_fee < 10000; ++extra_fee) {
                auto candidate = spend(COutPoint(parent->GetId(), 0),
                    parent->GetValueOut() - int64_t(1000 + extra_fee) * SATOSHI);
                if (candidate->GetId() < parent->GetId()) {
                    child = candidate;
                    expected_fees.emplace(child->GetId(), 1000 + extra_fee);
                    break;
                }
            }
            BOOST_REQUIRE(child != nullptr);
            BOOST_REQUIRE(child->GetId() < parent->GetId());
            expected_fees.emplace(parent->GetId(), 1000);
            block->vtx.push_back(parent); block->vtx.push_back(child);
            std::sort(block->vtx.begin() + 1, block->vtx.end(),
                [](const auto &left, const auto &right) { return left->GetId() < right->GetId(); });
        }
        {
            LOCK(cs_main);
            block->hashMerkleRoot = BlockMerkleRoot(*block);
            block->hashStateRoot = ComputeV2BlockStateRoot(*block, block->hashPrevBlock,
                block->nHeight, m_node.chainman->ActiveTip()->GetMedianTimePast(), false);
            block->SetSize(::GetSerializeSize(*block));
        }
        while (!CheckProofOfWork(block->GetHash(), block->nBits, params)) ++block->nNonce;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(block, true, true, nullptr));
    }
    CBlockIndex *pivot_index;
    BlockHash pivot_hash;
    {
        LOCK(cs_main);
        pivot_index = m_node.chainman->ActiveTip();
        BOOST_REQUIRE_EQUAL(pivot_index->nHeight, 102);
        pivot_hash = pivot_index->GetBlockHash();
        std::vector<lotus::v2::Coin> paid_coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(pivot_hash, 102, paid_coins, monetary));
        size_t checked_paid_outputs = 0;
        for (const auto &coin : paid_coins) {
            if (coin.creation_height != 102 || coin.coinbase) continue;
            uint256 id; std::copy(coin.outpoint.tx_id.begin(), coin.outpoint.tx_id.end(), id.begin());
            const auto expected = expected_fees.find(TxId{id});
            BOOST_REQUIRE(expected != expected_fees.end());
            BOOST_CHECK_EQUAL(coin.fee_per_output, expected->second);
            BOOST_CHECK_EQUAL(lotus::v2::ComputeUtxoExpirationHeight(coin),
                lotus::v2::ComputeUtxoExpirationHeight(102, false, expected->second));
            ++checked_paid_outputs;
        }
        BOOST_CHECK_EQUAL(checked_paid_outputs, 65U);
        auto header = pivot_index->GetBlockHeader().ToV2Header();
        auto conflicting = header; conflicting.state_root[0] ^= 1;
        BOOST_CHECK(header.state_root != conflicting.state_root);
        lotus::v2::Hash original_id, conflicting_id;
        BOOST_REQUIRE(lotus::v2::BlockId(GetActiveV2ChainId(), header, original_id));
        BOOST_REQUIRE(lotus::v2::BlockId(GetActiveV2ChainId(), conflicting, conflicting_id));
        BOOST_CHECK(original_id != conflicting_id);
    }

    // Set up PeerManager + V2PeerProtocolHandler with two peers:
    // - peer_bad (sends Byzantine/corrupted shards & undo coins)
    // - peer_honest (serves valid UTXOROOTS, UTXOSHARD, and BLOCKUNDO)
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x7788, 0x7788,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool,
                                     /*avalanche=*/nullptr, peer_opts);
    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    connman->Init(options);

    V2PeerProtocolHandler *v2_handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(v2_handler != nullptr);

    CAddress addr_legacy(MakeTestIp(0xa0b0c05f), NODE_NONE);
    CNode peer_legacy(/*id=*/959, /*sock=*/nullptr, addr_legacy,
                      /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                      /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false);
    connman->Handshake(peer_legacy, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    v2_handler->RegisterPeerNode(peer_legacy);

    CAddress addr_bad(MakeTestIp(0xa0b0c060), NODE_NONE);
    CNode peer_bad(/*id=*/960, /*sock=*/nullptr, addr_bad,
                   /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                   /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false);
    connman->Handshake(peer_bad, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    v2_handler->RegisterPeerNode(peer_bad);

    CAddress addr_honest(MakeTestIp(0xa0b0c061), NODE_NONE);
    CNode peer_honest(/*id=*/961, /*sock=*/nullptr, addr_honest,
                      /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                      /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false);
    connman->Handshake(peer_honest, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    v2_handler->RegisterPeerNode(peer_honest);

    // 5. Verify opt-out to traditional sync (-snapsync=0 and -reversesync=0) and
    //    NODE_UTXO_SHARD service capability filtering
    {
        std::string cap_err;
        BOOST_CHECK(!v2_handler->StartFastSyncSwarm(
            pivot_hash, {peer_legacy.GetId()}, /*auto_peel=*/false, cap_err));
        BOOST_CHECK(cap_err.find("NODE_UTXO_SHARD") != std::string::npos);

        v2_handler->SetSnapSyncEnabled(false);
        BOOST_CHECK(!v2_handler->IsSnapSyncEnabled());
        {
            LOCK(cs_main);
            BOOST_CHECK(!m_node.chainman->ActiveChainstate().IsSnapSyncEnabled());
        }
        std::string opt_out_err;
        BOOST_CHECK(!v2_handler->StartFastSyncSwarm(
            pivot_hash, {peer_honest.GetId()}, /*auto_peel=*/false,
            opt_out_err));
        BOOST_CHECK(opt_out_err.find("disabled") != std::string::npos);

        v2_handler->SetSnapSyncEnabled(true);
        v2_handler->SetReverseSyncEnabled(false);
        BOOST_CHECK(!v2_handler->IsReverseSyncEnabled());
        BOOST_CHECK(!v2_handler->IsSnapSyncEnabled());
        BOOST_CHECK(!v2_handler->StartReversePeelSwarm(
            {peer_honest.GetId()}, opt_out_err));
        BOOST_CHECK(opt_out_err.find("disabled") != std::string::npos);

        // Re-enable SnapSync and ReverseSync
        v2_handler->SetSnapSyncEnabled(true);
        v2_handler->SetReverseSyncEnabled(true);
        BOOST_CHECK(v2_handler->IsSnapSyncEnabled());
        BOOST_CHECK(v2_handler->IsReverseSyncEnabled());
    }

    // 6. Export valid UtxoRootsMessage and non-empty depth-8 UtxoShardMessages for the pivot
    //    and verify O(256) ExportUtxoRootsFromSmt / O(k+|shard|) ExportUtxoShardFromSmt
    //    match full UtxoSet exports bit-for-bit, and VerifyUtxoRootsAgainstAnchor
    //    rejects missing (std::nullopt) state anchors!
    lotus::v2::Hash pivot_v2_hash{};
    std::memcpy(pivot_v2_hash.data(), pivot_hash.begin(), 32);
    lotus::v2::UtxoRootsMessage valid_roots_msg;
    std::vector<lotus::v2::UtxoShardMessage> valid_shards;
    {
        LOCK(cs_main);
        std::vector<lotus::v2::Coin> coins;
        lotus::v2::MonetaryState monetary;
        BOOST_REQUIRE(GetV2BlockStateCoinsAndMonetary(pivot_hash, pivot_index->nHeight, coins, monetary));
        lotus::v2::UtxoSet utxo;
        for (const auto &coin : coins) BOOST_REQUIRE(utxo.Insert(coin));
        std::string err;
        auto header = pivot_index->GetBlockHeader().ToV2Header();
        BOOST_REQUIRE(lotus::v2::ExportUtxoRoots(utxo, GetActiveV2ChainId(), header,
                                              monetary, valid_roots_msg, err));
        bool found = false;
        const auto root = GetV2BlockUtxoRoot(pivot_hash, &found);
        BOOST_REQUIRE(found);
        BOOST_CHECK(lotus::v2::SmtRoot(root) == utxo.Root());
        auto unauthenticated = header; unauthenticated.state_root.fill(0);
        BOOST_CHECK(!lotus::v2::VerifyUtxoRootsAgainstHeader(unauthenticated,
            GetActiveV2ChainId(), valid_roots_msg, err));
        std::vector<lotus::v2::UtxoShardMessage> adaptive_shards;
        // The direct OutpointKey keeps the transaction ID's first 16 bits:
        // sibling outputs cannot be split by the depth-16 wire shard limit.
        // Derive the smallest feasible cap from those raw transaction ID bits,
        // independently of the exporter and OutpointKey implementation.
        std::array<size_t, 65536> prefix_counts{};
        size_t minimum_shard_cap = 0;
        for (const auto &coin : coins) {
            const auto &id = coin.outpoint.tx_id;
            const uint16_t prefix = uint16_t(id[0]) | (uint16_t(id[1]) << 8);
            minimum_shard_cap = std::max(minimum_shard_cap, ++prefix_counts[prefix]);
        }
        BOOST_REQUIRE_GT(minimum_shard_cap, 1U);
        BOOST_CHECK(!lotus::v2::ExportAdaptiveUtxoShards(utxo, pivot_v2_hash,
            adaptive_shards, err, minimum_shard_cap - 1));
        BOOST_CHECK_EQUAL(err, "sub-shard at maximum depth 16 still exceeds leaf limit");
        BOOST_CHECK(adaptive_shards.empty());
        BOOST_REQUIRE_MESSAGE(lotus::v2::ExportAdaptiveUtxoShards(utxo, pivot_v2_hash,
            adaptive_shards, err, minimum_shard_cap), err);
        size_t exported_coins = 0;
        for (const auto &shard : adaptive_shards) {
            BOOST_CHECK_LE(shard.coins.size(), minimum_shard_cap);
            exported_coins += shard.coins.size();
        }
        BOOST_CHECK_EQUAL(exported_coins, coins.size());
        BOOST_CHECK(!adaptive_shards.empty());
        for (uint16_t prefix = 0; prefix < 256; ++prefix) {
            if (valid_roots_msg.shards[prefix].cardinality_tag == 0) continue;
            lotus::v2::UtxoShardMessage shard;
            BOOST_REQUIRE(lotus::v2::ExportUtxoShard(utxo, pivot_v2_hash, 8, prefix, shard, err));
            BOOST_REQUIRE(lotus::v2::VerifyAndBuildUtxoShard(valid_roots_msg.shards[prefix],
                pivot_index->nHeight, shard, nullptr, err));
            valid_shards.push_back(std::move(shard));
        }
        BOOST_REQUIRE(!valid_shards.empty());
    }

    // 7. Start FastSyncSwarm across [peer_bad, peer_honest]:
    //    - peer_bad is queried first for GETUTXOROOTS; we send a forged UTXOROOTS
    //      from peer_bad and verify peer_bad is banned/disconnected and the swarm
    //      fails over to peer_honest!
    std::atomic<bool> interrupt{false};
    auto cur_time = NodeClock::time_point{500'000us};
    {
        LOCK(peer_bad.cs_vSend);
        peer_bad.vSendMsg.clear();
    }
    {
        LOCK(peer_honest.cs_vSend);
        peer_honest.vSendMsg.clear();
    }

    std::string swarm_err;
    BOOST_REQUIRE(v2_handler->StartFastSyncSwarm(
        pivot_hash, {peer_bad.GetId(), peer_honest.GetId()},
        /*auto_peel=*/false, swarm_err));

    // A silent supplier must fail over through the normal SendMessages tick,
    // even when no incoming message calls the swarm handler.
    const auto timeout_start = GetTime<std::chrono::seconds>();
    SetMockTime(timeout_start + 31s);
    BOOST_CHECK(peerman->SendMessages(config, &peer_bad));
    BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().banned_swarm_peers, 1U);
    BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().active_peers, 1U);
    BOOST_CHECK(peerman->SendMessages(config, &peer_honest));
    BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().banned_swarm_peers, 1U);
    SetMockTime(0s);
    // A late first shard is still useful. Silence is not a bad proof.
    const auto start_shards = [&](const std::vector<NodeId> &peers)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        SetMockTime(timeout_start);
        BOOST_REQUIRE(v2_handler->StartFastSyncSwarm(
            pivot_hash, peers, /*auto_peel=*/false, swarm_err));
        const auto roots = lotus::v2::EncodeUtxoRootsMessage(valid_roots_msg);
        DataStream stream{roots};
        peerman->ProcessMessage(config, peer_honest, NetMsgType::UTXOROOTS,
                                stream, cur_time, interrupt);
    };
    const auto deliver = [&](size_t index)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        std::vector<uint8_t> bytes;
        BOOST_REQUIRE(lotus::v2::EncodeUtxoShardMessage(
            valid_shards.at(index), bytes, swarm_err));
        DataStream stream{bytes};
        peerman->ProcessMessage(config, peer_honest, NetMsgType::UTXOSHARD,
                                stream, cur_time, interrupt);
    };
    const auto tick = [&](std::chrono::seconds delta) {
        SetMockTime(timeout_start + delta);
        v2_handler->CheckFastSyncTimeouts(peer_honest.GetId(),
                                          timeout_start + delta);
        return v2_handler->GetFastSyncSwarmStatus();
    };
    start_shards({peer_honest.GetId()});
    BOOST_REQUIRE_EQUAL(tick(0s).in_flight_shards, 16U);
    BOOST_CHECK_EQUAL(tick(31s).banned_swarm_peers, 0U);
    deliver(0);
    BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().verified_shards, 1U);

    BOOST_CHECK_EQUAL(tick(60s).in_flight_shards, 0U);
    BOOST_CHECK_EQUAL(tick(61s).in_flight_shards, 8U);

    // Each reply frees one slot. At 31s only the replacement issued at
    // 29s is young enough to remain outstanding during the backoff.
    start_shards({peer_honest.GetId()});
    tick(29s);
    deliver(0);
    BOOST_CHECK_EQUAL(tick(31s).in_flight_shards, 1U);
    tick(58s);
    deliver(1);
    BOOST_CHECK_EQUAL(tick(62s).verified_shards, 2U);
    BOOST_CHECK_EQUAL(tick(62s).banned_swarm_peers, 0U);
    SetMockTime(0s);

    // Restart the session to retain the independent forged-root regression.
    BOOST_REQUIRE(v2_handler->StartFastSyncSwarm(
        pivot_hash, {peer_bad.GetId(), peer_honest.GetId()},
        /*auto_peel=*/false, swarm_err));

    // Deliver forged UTXOROOTS from peer_bad -> must disconnect peer_bad and
    // fail over to peer_honest!
    {
        lotus::v2::UtxoRootsMessage forged_roots = valid_roots_msg;
        forged_roots.shards[valid_shards[0].prefix_bits & 0xFFu].subtree_root[0] ^= 0xff;
        const std::vector<uint8_t> encoded_forged =
            lotus::v2::EncodeUtxoRootsMessage(forged_roots);
        DataStream ss{encoded_forged};
        peerman->ProcessMessage(config, peer_bad, NetMsgType::UTXOROOTS, ss,
                                cur_time, interrupt);
        BOOST_CHECK(peer_bad.fDisconnect);
    }

    // Deliver valid UTXOROOTS from peer_honest -> schedules non-empty shards!
    cur_time += 100us;
    {
        const std::vector<uint8_t> encoded_roots =
            lotus::v2::EncodeUtxoRootsMessage(valid_roots_msg);
        DataStream ss{encoded_roots};
        peerman->ProcessMessage(config, peer_honest, NetMsgType::UTXOROOTS, ss,
                                cur_time, interrupt);
    }
    auto swarm_status = v2_handler->GetFastSyncSwarmStatus();
    BOOST_CHECK(swarm_status.state == FastSyncSwarmState::FETCHING_SHARDS);
    BOOST_CHECK_EQUAL(swarm_status.total_non_empty_shards, valid_shards.size());

    // Deliver all non-empty valid UTXOSHARD messages from peer_honest -> activates
    // the verified pivot!
    for (const auto &shard_msg : valid_shards) {
        cur_time += 2'000'000us;
        std::vector<uint8_t> encoded_shard;
        std::string enc_err;
        BOOST_REQUIRE(lotus::v2::EncodeUtxoShardMessage(
            shard_msg, encoded_shard, enc_err));
        DataStream ss{encoded_shard};
        peerman->ProcessMessage(config, peer_honest, NetMsgType::UTXOSHARD, ss,
                                cur_time, interrupt);
    }

    swarm_status = v2_handler->GetFastSyncSwarmStatus();
    BOOST_CHECK(swarm_status.state == FastSyncSwarmState::COMPLETED);
    BOOST_CHECK_EQUAL(swarm_status.verified_shards, valid_shards.size());
    {
        LOCK(cs_main);
        m_node.chainman->CheckBlockIndex();
        BOOST_CHECK(m_node.chainman->ActiveChainstate().IsFastSyncActive());
        BOOST_CHECK_EQUAL(
            m_node.chainman->ActiveChainstate().GetEarliestVerifiedHeight(),
            pivot_index->nHeight);
        // Allow peeling all 102 blocks down to genesis in this test:
        // Native reverse verification continues to genesis without a shallow horizon.
    }
    const auto snap_after_pivot = node::GetGlobalSnapshotPublisher().Load();
    BOOST_REQUIRE(snap_after_pivot != nullptr);
    BOOST_CHECK(snap_after_pivot->fast_sync_active);
    BOOST_CHECK_EQUAL(snap_after_pivot->earliest_verified_height,
                      pivot_index->nHeight);

    // 8. Verify ReverseSyncCoordinator peels all blocks from pivot_index->nHeight
    //    down to Genesis (height 0) without any Merklix state root in the 80-byte
    //    block header!
    //    - Add a second peer (peer_bad2) to test Byzantine forged undo coin
    //      rejection and failover during reverse peeling.
    CAddress addr_bad2(MakeTestIp(0xa0b0c062), NODE_NONE);
    CNode peer_bad2(/*id=*/962, /*sock=*/nullptr, addr_bad2,
                    /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/0,
                    /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false);
    connman->Handshake(peer_bad2, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                       PROTOCOL_VERSION, /*relay_txs=*/true);
    v2_handler->RegisterPeerNode(peer_bad2);
    // Two more peers send undos whose spent-coin count is not the block's:
    // one coin too many, and one too few.
    const auto make_peer{[&](NodeId id, uint32_t ip) {
        auto node{std::make_unique<CNode>(
            id, /*sock=*/nullptr, CAddress(MakeTestIp(ip), NODE_NONE),
            /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/0,
            /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
            ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false)};
        connman->Handshake(*node, /*successfully_connected=*/true,
                           ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                           ServiceFlags(NODE_NETWORK | NODE_UTXO_SHARD),
                           PROTOCOL_VERSION, /*relay_txs=*/true);
        v2_handler->RegisterPeerNode(*node);
        return node;
    }};
    const auto peer_extra{make_peer(963, 0xa0b0c063)};
    const auto peer_short{make_peer(964, 0xa0b0c064)};
    // A third swarm peer, so that one may miss an undo (notfound) and the
    // peel still has two others.
    const auto peer_spare{make_peer(965, 0xa0b0c065)};

    // A peer present in both lookup tables should receive just one request
    // for the missing block alongside the undo request.
    auto *dual_peer = make_peer(966, 0xa0b0c066).release();
    connman->AddTestNode(*dual_peer);
    const auto original_status{WITH_LOCK(cs_main, return pivot_index->nStatus)};
    WITH_LOCK(cs_main, pivot_index->nStatus = original_status.withData(false));
    const bool started{v2_handler->StartReversePeelSwarm(
        {dual_peer->GetId()}, swarm_err)};
    WITH_LOCK(cs_main, pivot_index->nStatus = original_status);
    BOOST_REQUIRE(started);
    size_t requests{0};
    {
        V1TransportDeserializer decoder(config, dual_peer->GetId());
        LOCK(dual_peer->cs_vSend);
        for (const auto &chunk : dual_peer->vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(decoder.Read(config, bytes), 0);
                if (!decoder.Complete()) continue;
                bool reject{false};
                auto msg = decoder.GetMessage(NodeClock::time_point{}, reject);
                BOOST_REQUIRE(!reject);
                if (msg.m_type == NetMsgType::GETDATA) ++requests;
            }
        }
    }
    BOOST_CHECK_EQUAL(requests, 1U);
    peerman->FinalizeNode(config, *dual_peer);
    connman->ClearTestNodes();

    BOOST_REQUIRE(v2_handler->StartReversePeelSwarm(
        {peer_bad2.GetId(), peer_honest.GetId(), peer_spare->GetId()},
        swarm_err));

    // Pump GETBLOCKUNDO / BLOCKUNDO until earliest_verified_height reaches 0
    bool injected_forged_undo = false;
    for (int step = 0; step < 110; ++step) {
        int cur_earliest = 0;
        CBlockIndex *cur_pindex = nullptr;
        {
            LOCK(cs_main);
            cur_earliest =
                m_node.chainman->ActiveChainstate().GetEarliestVerifiedHeight();
            cur_pindex = m_node.chainman->ActiveChain()[cur_earliest];
        }
        if (cur_earliest <= 0) {
            break;
        }
        BOOST_REQUIRE(cur_pindex != nullptr);
        // Review R2: the undo request for each peeled block (the first from
        // StartReversePeelSwarm, the rest as the peel continues) is bounded
        // by the size its header commits to.
        {
            const uint256 peel_hash{cur_pindex->GetBlockHash()};
            const auto noted_bad{
                peer_bad2.m_solicited.KnownBlockSize(peel_hash)};
            const auto noted_honest{
                peer_honest.m_solicited.KnownBlockSize(peel_hash)};
            const auto noted_spare{
                peer_spare->m_solicited.KnownBlockSize(peel_hash)};
            BOOST_CHECK_EQUAL(noted_bad.value_or(noted_honest.value_or(
                                  noted_spare.value_or(0))),
                              cur_pindex->nSize);
        }

        // Build the authentic BlockUndoMessage for cur_pindex using HandleGetBlockUndo
        // on peer_honest.
        lotus::v2::GetBlockUndoRequest ureq{};
        std::memcpy(ureq.block_id.data(),
                    cur_pindex->GetBlockHash().begin(), 32);
        {
            LOCK(peer_honest.cs_vSend);
            peer_honest.vSendMsg.clear();
        }
        {
            const std::vector<uint8_t> encoded_ureq =
                lotus::v2::EncodeGetBlockUndoRequest(ureq);
            DataStream getundo_ss{encoded_ureq};
            cur_time += 2'000'000us;
            peerman->ProcessMessage(config, peer_honest,
                                    NetMsgType::GETBLOCKUNDO, getundo_ss,
                                    cur_time, interrupt);
        }

        lotus::v2::BlockUndoMessage valid_undo_msg;
        bool decoded_undo = false;
        {
            V1TransportDeserializer deser(config, peer_honest.GetId());
            LOCK(peer_honest.cs_vSend);
            for (const auto &chunk : peer_honest.vSendMsg) {
                Span<const uint8_t> sp{chunk};
                while (!sp.empty()) {
                    const int ret = deser.Read(config, sp);
                    BOOST_REQUIRE_GE(ret, 0);
                    if (deser.Complete()) {
                        bool reject = false;
                        CNetMessage msg = deser.GetMessage(NodeClock::time_point{}, reject);
                        BOOST_REQUIRE(!reject);
                        if (msg.m_type == NetMsgType::BLOCKUNDO) {
                            const auto u_span = MakeUCharSpan(msg.m_recv);
                            const std::vector<uint8_t> u_bytes(u_span.begin(),
                                                               u_span.end());
                            std::string dec_err;
                            decoded_undo = lotus::v2::DecodeBlockUndoMessage(
                                u_bytes, UINT64_MAX, valid_undo_msg, dec_err);
                        }
                    }
                }
            }
            peer_honest.vSendMsg.clear();
        }
        BOOST_REQUIRE(decoded_undo);

        // On the first block with spent coins, first send a forged BlockUndoMessage
        // from peer_bad2 and verify it is rejected & peer_bad2 is disconnected!
        if (!injected_forged_undo &&
            !valid_undo_msg.prior_spent_coins.empty()) {
            injected_forged_undo = true;
            lotus::v2::BlockUndoMessage forged_undo = valid_undo_msg;
            forged_undo.prior_spent_coins[0].output.value += 1000;
            std::vector<uint8_t> encoded_forged_undo;
            std::string enc_err;
            BOOST_REQUIRE(lotus::v2::EncodeBlockUndoMessage(
                forged_undo, forged_undo.prior_spent_coins.size(), encoded_forged_undo, enc_err));
            DataStream bad_ss{encoded_forged_undo};
            cur_time += 100us;
            peerman->ProcessMessage(config, peer_bad2, NetMsgType::BLOCKUNDO,
                                    bad_ss, cur_time, interrupt);
            BOOST_CHECK(peer_bad2.fDisconnect);

            // The count must be the block's exactly, more or fewer.
            const auto send_count{[&](CNode &node, size_t coins) {
                lotus::v2::BlockUndoMessage undo = valid_undo_msg;
                undo.prior_spent_coins.resize(
                    coins, valid_undo_msg.prior_spent_coins[0]);
                std::vector<uint8_t> wire;
                std::string err;
                BOOST_REQUIRE(lotus::v2::EncodeBlockUndoMessage(
                    undo, coins, wire, err));
                DataStream ss{wire};
                cur_time += 100us;
                peerman->ProcessMessage(config, node, NetMsgType::BLOCKUNDO,
                                        ss, cur_time, interrupt);
            }};
            const size_t spent{valid_undo_msg.prior_spent_coins.size()};
            const uint64_t peeled{
                v2_handler->GetFastSyncSwarmStatus().blocks_peeled};
            send_count(*peer_extra, spent + 1);
            BOOST_CHECK(peer_extra->fDisconnect);
            send_count(*peer_short, spent - 1);
            BOOST_CHECK(peer_short->fDisconnect);
            BOOST_CHECK_EQUAL(
                v2_handler->GetFastSyncSwarmStatus().blocks_peeled, peeled);
        }

        // Exercise undo-before-body ordering once. Hide an already stored
        // historical body (as after pruning), then deliver it through the real
        // BLOCK message path. The undo must wait for ABC to accept the body.
        const bool missing_body = (step == 1);
        CBlock pending_body;
        if (missing_body) {
            LOCK(cs_main);
            BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlock(pending_body, *cur_pindex));
            m_node.chainman->m_blockman.m_have_pruned = true;
            cur_pindex->nStatus = cur_pindex->nStatus.withData(false).withUndo(false);
        }

        // Now deliver the authentic BlockUndoMessage from peer_honest
        {
            std::vector<uint8_t> encoded_ok_undo;
            std::string enc_err;
            BOOST_REQUIRE(lotus::v2::EncodeBlockUndoMessage(
                valid_undo_msg, valid_undo_msg.prior_spent_coins.size(), encoded_ok_undo, enc_err));
            DataStream ok_ss{encoded_ok_undo};
            cur_time += 100us;
            peerman->ProcessMessage(config, peer_honest, NetMsgType::BLOCKUNDO,
                                    ok_ss, cur_time, interrupt);
        }
        if (missing_body) {
            BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().blocks_peeled, 1U);
            BOOST_CHECK(v2_handler->IsFastSyncBlockRequested(cur_pindex->GetBlockHash()));
            // Same header, invalid body: no storage and no reverse progress.
            CBlock corrupt_body = pending_body;
            corrupt_body.vtx.clear();
            DataStream corrupt_stream{};
            corrupt_stream << corrupt_body;
            peerman->ProcessMessage(config, peer_honest, NetMsgType::BLOCK,
                                    corrupt_stream, cur_time, interrupt);
            BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().blocks_peeled, 1U);
            { LOCK(cs_main); BOOST_CHECK(!cur_pindex->nStatus.hasData()); }
            DataStream body_stream{};
            body_stream << pending_body;
            peerman->ProcessMessage(config, peer_honest, NetMsgType::BLOCK,
                                    body_stream, cur_time, interrupt);
            { LOCK(cs_main); BOOST_CHECK(cur_pindex->nStatus.hasData()); }
            BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().blocks_peeled, 2U);
        }
    }

    BOOST_CHECK(injected_forged_undo);
    swarm_status = v2_handler->GetFastSyncSwarmStatus();
    BOOST_CHECK(swarm_status.state == FastSyncSwarmState::COMPLETED);
    BOOST_CHECK_EQUAL(swarm_status.blocks_peeled, 102U);
    {
        LOCK(cs_main);
        m_node.chainman->CheckBlockIndex();
        BOOST_CHECK(!m_node.chainman->ActiveChainstate().IsFastSyncActive());
        BOOST_CHECK_EQUAL(
            m_node.chainman->ActiveChainstate().GetEarliestVerifiedHeight(), 0);
    }
    const auto snap_after_peel = node::GetGlobalSnapshotPublisher().Load();
    BOOST_REQUIRE(snap_after_peel != nullptr);
    BOOST_CHECK(!snap_after_peel->fast_sync_active);
    BOOST_CHECK_EQUAL(snap_after_peel->earliest_verified_height, 0);

    peerman->FinalizeNode(config, peer_legacy);
    peerman->FinalizeNode(config, peer_bad);
    peerman->FinalizeNode(config, peer_bad2);
    peerman->FinalizeNode(config, *peer_extra);
    peerman->FinalizeNode(config, *peer_short);
    peerman->FinalizeNode(config, *peer_spare);
    peerman->FinalizeNode(config, peer_honest);
    // Disconnected peers must not remain eligible through the fallback node map.
    BOOST_CHECK(!v2_handler->StartFastSyncSwarm(
        pivot_hash, {peer_honest.GetId()}, false, swarm_err));
    BOOST_CHECK(swarm_err.find("no NODE_UTXO_SHARD") != std::string::npos);
}


BOOST_AUTO_TEST_CASE(short_id_announcements_outlive_the_body_in_flight) {
    struct ResetClock {
        ~ResetClock() {
            SetMockTime(0);
            gArgs.ClearForcedArg("-highbandwidthtx");
        }
    } reset_clock;
    gArgs.ForceSetArg("-highbandwidthtx", "0");
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    const Config &config{chainman.GetConfig()};
    std::atomic<bool> interrupt{false};
    FastRandomContext rng{uint256{0x81}};
    NodeId next_id{1300};
    int64_t now{1'700'000'000};

    enum class Case { REJECTED, ACCEPTED, DROPPED, QUEUED_THEN_ACCEPTED };
    for (const Case test_case : {Case::REJECTED, Case::ACCEPTED, Case::DROPPED,
                                 Case::QUEUED_THEN_ACCEPTED}) {
        const bool parallel{test_case == Case::DROPPED ||
                            test_case == Case::QUEUED_THEN_ACCEPTED};
        BOOST_TEST_MESSAGE("case " << int(test_case));
        now += 1000;
        SetMockTime(now);
        MockRelayTick tick{std::chrono::seconds{now}};
        auto connman = std::make_unique<ConnmanTestMsg>(config, 123, 456,
                                                        *m_node.addrman);
        PeerManager::Options peer_opts;
        peer_opts.deterministic_rng = true;
        peer_opts.parallel_admission = parallel;
        peer_opts.parallel_admission_threads = 2;
        auto peerman =
            PeerManager::make(*connman, *m_node.addrman, nullptr, chainman,
                              *m_node.mempool, nullptr, peer_opts);
        // Deletes the test nodes before peerman is destroyed, also when a
        // check throws: the CConnman destructor would otherwise finalize them
        // through a destroyed PeerManager.
        struct ClearNodesOnExit {
            ConnmanTestMsg &connman;
            PeerManager &peerman;
            ~ClearNodesOnExit() {
                // A queued transaction or verdict retains its sender.
                peerman.StopTxAdmission();
                connman.ClearTestNodes();
            }
        } clear_nodes_on_exit{*connman, *peerman};
        CConnman::Options opts;
        opts.m_msgproc = {peerman.get()};
        opts.nSendBufferMaxSize = 16 * 1024 * 1024;
        connman->Init(opts);
        std::vector<CNode *> peers;
        CTransactionRef tx;
        {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        for (int i = 0; i < 2; ++i) {
            CAddress addr(MakeTestIp(0xa0b0c1a0 + next_id), NODE_NONE);
            auto *peer = new CNode(next_id++, nullptr, addr, 0, 0, 0,
                                   CAddress(), "",
                                   ConnectionType::OUTBOUND_FULL_RELAY, false);
            connman->Handshake(*peer, true, NODE_NETWORK, NODE_NETWORK,
                               PROTOCOL_VERSION, true);
            connman->AddTestNode(*peer);
            peers.push_back(peer);
            DataStream offer{};
            offer << txrelay::SENDINVSHORT_VERSION
                  << uint64_t{txrelay::TXRELAY_INVSHORT};
            peerman->ProcessMessage(config, *peer, NetMsgType::SENDINVSHORT,
                                    offer, NodeClock::time_point{}, interrupt);
            peer->m_bip152_highbandwidth_to = false;
            peer->m_bip152_highbandwidth_from = false;
            WITH_LOCK(peer->cs_vSend, peer->vSendMsg.clear());
        }
        CNode &sender{*peers[0]};
        CNode &announcer{*peers[1]};
        const auto tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
        const auto epoch{
            txrelay::MakeEpochKey(tip->GetBlockHash(), tip->nHeight)};
        tx = MakeNonCoinbaseTx(rng, uint8_t(rng.randbits(8)));
        BOOST_REQUIRE(tx);
        if (test_case == Case::REJECTED) {
            // Zero fee: refused by policy, so this copy gets a non-valid verdict
            // that says nothing about what another peer could send.
            LOCK(cs_main);
            const CTxIn &in{tx->vin[0]};
            chainman.ActiveChainstate().CoinsTip().AddCoin(
                in.prevout,
                Coin(CTxOut(tx->GetValueOut(),
                            GetScriptForDestination(
                                ScriptHash(MakeRedeemScriptForAttempt(
                                    in.prevout.GetN())))),
                     /*nHeightIn=*/1, /*Coinbase=*/false),
                /*possible_overwrite=*/true);
        } else {
            FundTxInputInCoinsTip(chainman, *tx);
        }
        const uint64_t sid{
            txrelay::ComputeShortId(epoch.k0, epoch.k1, tx->GetId(), 64)};
        DataStream inv{};
        inv << epoch.epoch_id << std::vector<uint64_t>{sid};
        peerman->ProcessMessage(config, announcer, NetMsgType::INVSHORT, inv,
                                NodeClock::time_point{}, interrupt);
        const auto requests_from_announcer =
            [&]() EXCLUSIVE_LOCKS_REQUIRED(
                NetEventsInterface::g_msgproc_mutex) {
            BOOST_REQUIRE(peerman->SendMessages(config, &announcer));
            bool requested{false};
            V1TransportDeserializer deserializer(config, announcer.GetId());
            LOCK(announcer.cs_vSend);
            for (const auto &chunk : announcer.vSendMsg) {
                Span<const uint8_t> bytes{chunk};
                while (!bytes.empty()) {
                    BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                    if (!deserializer.Complete()) continue;
                    bool rejected{false};
                    auto message = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                    BOOST_REQUIRE(!rejected);
                    if (message.m_type != NetMsgType::GETSHORTTX) continue;
                    ShortTxRequest request;
                    message.m_recv >> request;
                    requested |= std::count(request.short_ids.begin(),
                                            request.short_ids.end(), sid) > 0;
                }
            }
            announcer.vSendMsg.clear();
            return requested;
        };
        const auto advance_past_request_delay = [&] {
            now += 60;
            SetMockTime(now);
            tick.Set(std::chrono::seconds{now});
        };
        const std::vector<CTransactionRef> body{tx};
        switch (test_case) {
            case Case::REJECTED: {
                peerman->ProcessShortTxResponse(sender, body);
                BOOST_CHECK(!m_node.mempool->exists(tx->GetId()));
                advance_past_request_delay();
                BOOST_CHECK(requests_from_announcer());
                break;
            }
            case Case::ACCEPTED: {
                peerman->ProcessShortTxResponse(sender, body);
                BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
                advance_past_request_delay();
                BOOST_CHECK(!requests_from_announcer());
                break;
            }
            case Case::DROPPED: {
                // A sender that disconnected never gets a verdict for its
                // queued bodies. The other announcer is still asked.
                sender.fDisconnect = true;
                peerman->ProcessShortTxResponse(sender, body);
                advance_past_request_delay();
                bool requested{false};
                const auto deadline{SteadyClock::now() +
                                    std::chrono::seconds{10}};
                while (!requested && SteadyClock::now() < deadline) {
                    connman->ProcessMessagesOnce(announcer);
                    requested = requests_from_announcer();
                    std::this_thread::yield();
                }
                BOOST_CHECK(requested);
                BOOST_CHECK(!m_node.mempool->exists(tx->GetId()));
                break;
            }
            case Case::QUEUED_THEN_ACCEPTED: {
                {
                    // With cs_main pinned the verdict cannot arrive, so the
                    // body is known to be in flight: no second copy is fetched.
                    LOCK(cs_main);
                    peerman->ProcessShortTxResponse(sender, body);
                    advance_past_request_delay();
                    BOOST_CHECK(!requests_from_announcer());
                }
                const auto deadline{SteadyClock::now() +
                                    std::chrono::seconds{10}};
                while (!m_node.mempool->exists(tx->GetId()) &&
                       SteadyClock::now() < deadline) {
                    connman->ProcessMessagesOnce(announcer);
                    std::this_thread::yield();
                }
                BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
                // The verdict is delivered on the message thread: wait for it
                // to clear the announcement before checking for a request.
                for (int i = 0; i < 1000; ++i) {
                    connman->ProcessMessagesOnce(announcer);
                    std::this_thread::yield();
                }
                advance_past_request_delay();
                BOOST_CHECK(!requests_from_announcer());
                break;
            }
        }
        }
        peerman->StopTxAdmission();
        for (CNode *peer : peers) {
            peerman->FinalizeNode(config, *peer);
        }
        connman->ClearTestNodes();
        if (m_node.mempool->exists(tx->GetId())) {
            LOCK2(cs_main, m_node.mempool->cs);
            m_node.mempool->_clear();
        }
    }
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(rejected_transaction_checks_do_not_need_the_chain_lock) {
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    const Config &config{chainman.GetConfig()};
    auto connman =
        std::make_unique<ConnmanTestMsg>(config, 123, 456, *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, chainman,
                          *m_node.mempool, nullptr, peer_opts);
    // Deletes the test nodes before peerman is destroyed, also when a
    // check throws: the CConnman destructor would otherwise finalize them
    // through a destroyed PeerManager.
    struct ClearNodesOnExit {
        ConnmanTestMsg &connman;
        ~ClearNodesOnExit() { connman.ClearTestNodes(); }
    } clear_nodes_on_exit{*connman};
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 16 * 1024 * 1024;
    connman->Init(opts);
    ScopedPeerValidationInterface validation{*m_node.validation_signals,
                                             *peerman};
    CNode *peer = new CNode(1400, nullptr, CAddress(MakeTestIp(0xa0b0c2a0), NODE_NONE),
                            0, 0, 0, CAddress(), "",
                            ConnectionType::OUTBOUND_FULL_RELAY, false);
    FastRandomContext rng{uint256{0x82}};
    const CTransactionRef rejected{MakeNonCoinbaseTx(rng, 0x82)};
    BOOST_REQUIRE(rejected);
    {
        // Zero fee: refused by policy, which puts it in the rejects filter.
        LOCK(cs_main);
        const COutPoint &prevout{rejected->vin[0].prevout};
        chainman.ActiveChainstate().CoinsTip().AddCoin(
            prevout,
            Coin(CTxOut(rejected->GetValueOut(),
                        GetScriptForDestination(ScriptHash(
                            MakeRedeemScriptForAttempt(prevout.GetN())))),
                 /*nHeightIn=*/1, /*Coinbase=*/false),
            /*possible_overwrite=*/true);
    }
    std::atomic<bool> interrupt{false};
    const auto announce = [&]() EXCLUSIVE_LOCKS_REQUIRED(
                              NetEventsInterface::g_msgproc_mutex) {
        DataStream inv{};
        inv << std::vector<CInv>{CInv{MSG_TX, rejected->GetId()}};
        peerman->ProcessMessage(config, *peer, NetMsgType::INV, inv, NodeClock::time_point{},
                                interrupt);
    };
    const auto requested = [&]() EXCLUSIVE_LOCKS_REQUIRED(
                               NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(peerman->SendMessages(config, peer));
        bool found{false};
        V1TransportDeserializer deserializer(config, peer->GetId());
        LOCK(peer->cs_vSend);
        for (const auto &chunk : peer->vSendMsg) {
            Span<const uint8_t> bytes{chunk.data(), chunk.size()};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                if (!deserializer.Complete()) continue;
                bool bad{false};
                auto message = deserializer.GetMessage(NodeClock::time_point{}, bad);
                if (message.m_type != NetMsgType::GETDATA) continue;
                std::vector<CInv> invs;
                message.m_recv >> invs;
                for (const CInv &inv : invs) {
                    found |= inv.hash == rejected->GetId();
                }
            }
        }
        peer->vSendMsg.clear();
        return found;
    };
    int64_t now{1'700'000'000};
    SetMockTime(now);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        connman->Handshake(*peer, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        connman->AddTestNode(*peer);
        WITH_LOCK(peer->cs_vSend, peer->vSendMsg.clear());
        peerman->ProcessShortTxResponse(*peer, {&rejected, 1});
        BOOST_CHECK(!m_node.mempool->exists(rejected->GetId()));

        // Another thread sits on cs_main, as the admission thread does while it
        // commits a batch and looks up this same filter. Before this thread
        // read the tip under the filter's lock, that was a lock inversion.
        std::atomic<bool> done{false};
        std::atomic<bool> pinned{false};
        std::thread holder{[&] {
            LOCK(cs_main);
            pinned = true;
            const auto deadline{SteadyClock::now() + std::chrono::seconds{20}};
            while (!done && SteadyClock::now() < deadline) {
                std::this_thread::yield();
            }
        }};
        while (!pinned) {
            std::this_thread::yield();
        }
        const auto begin{SteadyClock::now()};
        announce();
        const auto elapsed{SteadyClock::now() - begin};
        done = true;
        holder.join();
        BOOST_CHECK(elapsed < std::chrono::seconds{15});

        // Known rejected: never requested, until the tip moves.
        now += 60;
        SetMockTime(now);
        BOOST_CHECK(!requested());
    }
    const CBlockIndex *tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    m_node.validation_signals->ActiveTipChange(*tip, /*is_ibd=*/false);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        announce();
        now += 60;
        SetMockTime(now);
        BOOST_CHECK(requested());
    }
    validation.Finish();
    peerman->FinalizeNode(config, *peer);
    connman->ClearTestNodes();
    SetMockTime(0);
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(retained_budget_reports_room_as_reserve_would) {
    node::TxAdmissionRetainedBudget budget{100};
    BOOST_CHECK(budget.HasRoom(100));
    BOOST_CHECK(!budget.HasRoom(101));
    auto reservation{budget.TryReserve(60)};
    BOOST_REQUIRE(reservation);
    BOOST_CHECK(budget.HasRoom(40));
    BOOST_CHECK(!budget.HasRoom(41));
    reservation.reset();
    BOOST_CHECK(budget.HasRoom(100));
}

BOOST_AUTO_TEST_CASE(relay_epoch_responses_use_authoritative_requests) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct ResetClock {
        ~ResetClock() {
            SetMockTime(0);
            gArgs.ClearForcedArg("-highbandwidthtx");
        }
    } reset_clock;
    gArgs.ForceSetArg("-highbandwidthtx", "0");
    SetMockTime(1'700'000'000);
    auto &chainman{static_cast<TestChainstateManager &>(*m_node.chainman)};
    chainman.JumpOutOfIbd();
    const Config &config{chainman.GetConfig()};
    auto connman = std::make_unique<ConnmanTestMsg>(
        config, 123, 456, *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    peer_opts.txrelay_shortid_bits = 6; // deterministic collision coverage
    auto peerman = PeerManager::make(
        *connman, *m_node.addrman, nullptr, chainman, *m_node.mempool,
        nullptr, peer_opts);
    // Deletes the test nodes before peerman is destroyed, also when a
    // check throws: the CConnman destructor would otherwise finalize them
    // through a destroyed PeerManager.
    struct ClearNodesOnExit {
        ConnmanTestMsg &connman;
        ~ClearNodesOnExit() { connman.ClearTestNodes(); }
    } clear_nodes_on_exit{*connman};
    CConnman::Options opts;
    opts.m_msgproc = {peerman.get()};
    opts.nSendBufferMaxSize = 16 * 1024 * 1024;
    connman->Init(opts);
    MockRelayTick tick{12'000'000ms};
    std::vector<CNode *> peers;
    std::atomic<bool> interrupt{false};
    for (int i = 0; i < 2; ++i) {
        CAddress addr(MakeTestIp(0xa0b0c0a0 + i), NODE_NONE);
        auto *peer = new CNode(960 + i, nullptr, addr, 0, 0, 0,
                              CAddress(), "",
                              ConnectionType::OUTBOUND_FULL_RELAY, false);
        connman->Handshake(*peer, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        connman->AddTestNode(*peer);
        peers.push_back(peer);
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION
              << uint64_t{txrelay::TXRELAY_INVSHORT};
        peerman->ProcessMessage(config, *peer, NetMsgType::SENDINVSHORT,
                                offer, NodeClock::time_point{}, interrupt);
        peer->m_bip152_highbandwidth_to = false;
        peer->m_bip152_highbandwidth_from = false;
        WITH_LOCK(peer->cs_vSend, peer->vSendMsg.clear());
    }
    auto *handler{peerman->GetV2ProtocolHandler()};
    BOOST_REQUIRE(!handler->IsHighBandwidthShortTxPeer(peers[0]->GetId()));
    const auto tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    const auto epoch{txrelay::MakeEpochKey(tip->GetBlockHash(), tip->nHeight)};
    const auto short_id = [&](const CTransactionRef &tx) {
        return txrelay::ComputeShortId(epoch.k0, epoch.k1, tx->GetId(), 6);
    };
    FastRandomContext rng{uint256{0x71}};
    auto requested_tx{MakeNonCoinbaseTx(rng, 0x71)};
    BOOST_REQUIRE(requested_tx);
    const auto sid{short_id(requested_tx)};
    CTransactionRef colliding_tx, unrequested_tx, late_tx;
    for (unsigned attempt = 0; attempt < 1024 && !colliding_tx; ++attempt) {
        const auto tx{MakeNonCoinbaseTx(rng, 0x74)};
        BOOST_REQUIRE(tx);
        if (short_id(tx) == sid) colliding_tx = tx;
    }
    for (unsigned attempt = 0; attempt < 1024 && !unrequested_tx; ++attempt) {
        const auto tx{MakeNonCoinbaseTx(rng, 0x72)};
        BOOST_REQUIRE(tx);
        if (short_id(tx) != sid) unrequested_tx = tx;
    }
    BOOST_REQUIRE(colliding_tx && unrequested_tx);
    for (unsigned attempt = 0; attempt < 1024 && !late_tx; ++attempt) {
        const auto tx{MakeNonCoinbaseTx(rng, 0x73)};
        BOOST_REQUIRE(tx);
        if (short_id(tx) != sid && short_id(tx) != short_id(unrequested_tx)) {
            late_tx = tx;
        }
    }
    BOOST_REQUIRE(late_tx);
    for (const auto &tx : {requested_tx, colliding_tx, unrequested_tx, late_tx}) {
        FundTxInputInCoinsTip(chainman, *tx);
    }
    std::vector<uint64_t> ids;
    for (uint64_t i = 1; ids.size() < 4999; ++i) {
        if (i != sid && i != short_id(unrequested_tx) && i != short_id(late_tx)) {
            ids.push_back(i);
        }
    }
    ids.push_back(sid);
    auto announce = [&](const std::vector<uint64_t> &announced) {
        DataStream message{};
        message << epoch.epoch_id << announced;
        peerman->ProcessMessage(config, *peers[0], NetMsgType::INVSHORT,
                                message, NodeClock::time_point{}, interrupt);
    };
    auto send_requests = [&] {
        BOOST_REQUIRE(peerman->SendMessages(config, peers[0]));
        std::vector<uint64_t> requested;
        V1TransportDeserializer deserializer(config, peers[0]->GetId());
        LOCK(peers[0]->cs_vSend);
        for (const auto &chunk : peers[0]->vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                if (!deserializer.Complete()) continue;
                bool rejected{false};
                auto message = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                BOOST_REQUIRE(!rejected);
                if (message.m_type == NetMsgType::GETSHORTTX) {
                    ShortTxRequest request;
                    message.m_recv >> request;
                    requested.insert(requested.end(), request.short_ids.begin(),
                                     request.short_ids.end());
                }
            }
        }
        peers[0]->vSendMsg.clear();
        return requested;
    };
    auto respond = [&](CNode &peer, const uint256 &context,
                       const CTransactionRef &tx) {
        ShortTxResponse response;
        response.context_id = context;
        response.txs = {tx};
        DataStream message{};
        message << response;
        peerman->ProcessMessage(config, peer, NetMsgType::SHORTTX,
                                message, NodeClock::time_point{1us}, interrupt);
    };
    announce(ids);
    const auto requested{send_requests()};
    BOOST_REQUIRE_EQUAL(requested.size(), 5000U);
    BOOST_CHECK_EQUAL(requested.back(), sid);
    // The authoritative request exists beyond the old duplicate 4096-ID cap.
    // A different peer, epoch or unrequested body still cannot answer it.
    respond(*peers[1], epoch.epoch_id, requested_tx);
    BOOST_CHECK(!m_node.mempool->exists(requested_tx->GetId()));
    respond(*peers[0], epoch.epoch_id, unrequested_tx);
    BOOST_CHECK(!m_node.mempool->exists(unrequested_tx->GetId()));
    respond(*peers[0], rng.rand256(), requested_tx);
    BOOST_CHECK(!m_node.mempool->exists(requested_tx->GetId()));
    {
        // Both valid transactions match the requested short ID. Selection must
        // precede consuming that request while admitting the first body.
        ShortTxResponse response;
        response.context_id = epoch.epoch_id;
        response.txs = {requested_tx, colliding_tx};
        DataStream message{};
        message << response;
        peerman->ProcessMessage(config, *peers[0], NetMsgType::SHORTTX,
                                message, NodeClock::time_point{1us}, interrupt);
    }
    BOOST_CHECK(m_node.mempool->exists(requested_tx->GetId()));
    BOOST_CHECK(m_node.mempool->exists(colliding_tx->GetId()));
    const auto late_sid{short_id(late_tx)};
    announce({late_sid});
    BOOST_REQUIRE_EQUAL(send_requests().size(), 1U);
    SetMockTime(1'700'000'003);
    tick.Set(12'003'000ms);
    // Past the short interval, but the only announcer's request has not
    // expired, and a request answered late is still answered.
    send_requests();
    respond(*peers[0], epoch.epoch_id, late_tx);
    BOOST_CHECK(m_node.mempool->exists(late_tx->GetId()));
    for (CNode *peer : peers) {
        peerman->FinalizeNode(config, *peer);
    }
    connman->ClearTestNodes();
    chainman.ResetIbd();
}

BOOST_AUTO_TEST_CASE(shorttx_batch_admission_fallback_and_proactive_push) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    MockRelayTick tick{std::chrono::milliseconds{9'000'001}};
    // Live-mempool bodies enter as every peer transaction does, which takes
    // none during initial block download.
    static_cast<TestChainstateManager &>(*m_node.chainman).JumpOutOfIbd();

    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x3560, 0x3560,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    peer_opts.txrelay_push_hb = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool,
                                     /*avalanche=*/nullptr, peer_opts);

    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    connman->Init(options);

    V2PeerProtocolHandler *v2_handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(v2_handler != nullptr);

    const int64_t base_time = 1'700'000'000;
    SetMockTime(base_time);

    CAddress addr_from(MakeTestIp(0xa0b0c040), NODE_NONE);
    CNode peer_from(/*id=*/910, /*sock=*/nullptr, addr_from,
                    /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                    /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false);
    connman->Handshake(
        /*node=*/peer_from,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK),
        /*local_services=*/ServiceFlags(NODE_NETWORK),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);

    CAddress addr_to(MakeTestIp(0xa0b0c041), NODE_NONE);
    CNode peer_to(/*id=*/911, /*sock=*/nullptr, addr_to,
                  /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                  /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false);
    connman->Handshake(
        /*node=*/peer_to,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK),
        /*local_services=*/ServiceFlags(NODE_NETWORK),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);

    CAddress addr_hb(MakeTestIp(0xa0b0c042), NODE_NONE);
    CNode peer_hb(/*id=*/912, /*sock=*/nullptr, addr_hb,
                  /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/0,
                  /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false);
    connman->Handshake(
        /*node=*/peer_hb,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK),
        /*local_services=*/ServiceFlags(NODE_NETWORK),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);
    peer_hb.m_bip152_highbandwidth_from = true;

    BOOST_CHECK(peerman->SendMessages(config, &peer_from));
    BOOST_CHECK(peerman->SendMessages(config, &peer_to));
    BOOST_CHECK(peerman->SendMessages(config, &peer_hb));
    {
        LOCK(peer_from.cs_vSend);
        peer_from.vSendMsg.clear();
    }
    {
        LOCK(peer_to.cs_vSend);
        peer_to.vSendMsg.clear();
    }
    {
        LOCK(peer_hb.cs_vSend);
        peer_hb.vSendMsg.clear();
    }

    FastRandomContext rng(uint256{88});
    std::atomic<bool> interrupt{false};
    auto cur_time = NodeClock::time_point{std::chrono::seconds{base_time}};

    // BIP152 high bandwidth alone does not opt into private body pushes.
    // Negotiate the actual remote capability before checking outgoing SHORTTX.
    BOOST_CHECK(!v2_handler->IsHighBandwidthShortTxPeer(peer_hb.GetId()));
    DataStream hb_offer{};
    hb_offer << txrelay::SENDINVSHORT_VERSION
             << uint64_t{txrelay::TXRELAY_HIGH_BANDWIDTH};
    peerman->ProcessMessage(config, peer_hb, NetMsgType::SENDINVSHORT,
                            hb_offer, cur_time, interrupt);
    BOOST_CHECK(v2_handler->IsHighBandwidthShortTxPeer(peer_hb.GetId()));

    // 1. Batch of 20 valid transactions in SHORTTX (including a parent-child
    //    pair placed out of topological order: child before parent):
    std::vector<CTransactionRef> valid_batch;
    for (int i = 0; i < 18; ++i) {
        CTransactionRef tx = MakeNonCoinbaseTx(rng, static_cast<uint8_t>(0x10 + i));
        BOOST_REQUIRE(tx != nullptr);
        FundTxInputInCoinsTip(*m_node.chainman, *tx);
        valid_batch.push_back(tx);
    }

    // Create a parent tx and a child tx spending parent's output 0, and place
    // child BEFORE parent in the SHORTTX payload to test topological sorting.
    const CScript parent_redeem = MakeRedeemScriptForAttempt(8);
    const CScript parent_spk =
        GetScriptForDestination(ScriptHash(parent_redeem));
    CMutableTransaction parent_mtx;
    parent_mtx.nVersion = 2;
    parent_mtx.vin.resize(1);
    parent_mtx.vin[0].prevout = COutPoint(TxId(rng.rand256()), 7);
    parent_mtx.vin[0].scriptSig =
        CScript() << ToByteVector(MakeRedeemScriptForAttempt(7));
    parent_mtx.vout.resize(1);
    parent_mtx.vout[0].nValue = 50000 * SATOSHI;
    parent_mtx.vout[0].scriptPubKey = parent_spk;
    CTransactionRef parent_tx = MakeTransactionRef(std::move(parent_mtx));
    FundTxInputInCoinsTip(*m_node.chainman, *parent_tx);

    CMutableTransaction child_mtx;
    child_mtx.nVersion = 2;
    child_mtx.vin.resize(1);
    child_mtx.vin[0].prevout = COutPoint(parent_tx->GetId(), 0);
    child_mtx.vin[0].scriptSig = CScript() << ToByteVector(parent_redeem);
    child_mtx.vout.resize(1);
    child_mtx.vout[0].nValue = 40000 * SATOSHI;
    child_mtx.vout[0].scriptPubKey = parent_spk;
    CTransactionRef child_tx = MakeTransactionRef(std::move(child_mtx));

    // Put child_tx before parent_tx!
    valid_batch.push_back(child_tx);
    valid_batch.push_back(parent_tx);
    BOOST_REQUIRE_EQUAL(valid_batch.size(), 20U);

    // 1a. Unsolicited SHORTTX from a non-HB peer without a preceding GETSHORTTX
    //     MUST be dropped with 0 transactions admitted to the mempool!
    {
        ShortTxResponse resp;
        resp.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        resp.context_id = uint256::ZERO;
        resp.txs = valid_batch;
        DataStream ss{};
        ss << resp;
        peerman->ProcessMessage(config, peer_from, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
    }
    BOOST_CHECK_EQUAL(v2_handler->GetStats().unsolicited_shorttx_dropped, 1U);
    for (const auto &tx : valid_batch) {
        BOOST_CHECK(!m_node.mempool->exists(tx->GetId()));
    }

    // A peer that asks us for compact blocks in high-bandwidth mode has said
    // what it wants to receive. That is its setting, not ours: it must not
    // make this node take bodies it never asked for, nor move the peer to
    // the larger relay rate limit.
    {
        DataStream wants_blocks{};
        wants_blocks << true << uint64_t{1};
        peerman->ProcessMessage(config, peer_from, NetMsgType::SENDCMPCT,
                                wants_blocks, cur_time, interrupt);
        BOOST_REQUIRE(peer_from.m_bip152_highbandwidth_from);
        ShortTxResponse resp;
        resp.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        resp.context_id = uint256::ZERO;
        resp.txs = valid_batch;
        DataStream ss{};
        ss << resp;
        peerman->ProcessMessage(config, peer_from, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
    }
    BOOST_CHECK_EQUAL(v2_handler->GetStats().unsolicited_shorttx_dropped, 2U);
    for (const auto &tx : valid_batch) {
        BOOST_CHECK(!m_node.mempool->exists(tx->GetId()));
    }

    // A message over the rate limit is dropped before its transactions are
    // decoded: the stream still holds every body.
    {
        for (size_t i = 0;
             i < V2PeerProtocolHandler::MAX_SYNC_MESSAGES_PER_WINDOW; ++i) {
            DataStream junk{};
            peerman->ProcessMessage(config, peer_to, NetMsgType::SEALEDHEADER,
                                    junk, cur_time, interrupt);
        }
        const uint64_t limited_before =
            v2_handler->GetStats().rate_limited_messages;
        ShortTxResponse resp;
        resp.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        resp.context_id = uint256::ZERO;
        resp.txs = valid_batch;
        DataStream ss{};
        ss << resp;
        const size_t sent{ss.size()};
        peerman->ProcessMessage(config, peer_to, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
        BOOST_CHECK_EQUAL(v2_handler->GetStats().rate_limited_messages,
                          limited_before + 1);
        BOOST_CHECK_EQUAL(ss.size(), sent);
    }

    // 1b. Solicited SHORTTX (matching a recorded GETSHORTTX request) for the
    //     first 2 transactions is accepted and batch-admitted!
    cur_time += 2'000'000us;
    {
        const auto [k0, k1] = DeriveReconSipHashKey(
            ReconScope::LIVE_MEMPOOL, uint256::ZERO, 0);
        v2_handler->RecordPendingShortTxRequest(
            peer_from.GetId(), ReconScope::LIVE_MEMPOOL, uint256::ZERO, k0, k1,
            {ComputeMerklixShortId(k0, k1, valid_batch[0]->GetId()),
             ComputeMerklixShortId(k0, k1, valid_batch[1]->GetId())});

        ShortTxResponse solicited_resp;
        solicited_resp.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        solicited_resp.context_id = uint256::ZERO;
        solicited_resp.txs = {valid_batch[0], valid_batch[1], valid_batch[2]};
        DataStream ss{};
        ss << solicited_resp;
        peerman->ProcessMessage(config, peer_from, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
    }
    BOOST_CHECK(m_node.mempool->exists(valid_batch[0]->GetId()));
    BOOST_CHECK(m_node.mempool->exists(valid_batch[1]->GetId()));
    // A peer without high-bandwidth opt-in cannot smuggle an unrequested body
    // beside the two bodies we solicited.
    BOOST_CHECK(!m_node.mempool->exists(valid_batch[2]->GetId()));

    // 1c. Preemptive SHORTTX from an opted-in High-Bandwidth peer
    //     (m_bip152_highbandwidth_to = true or SetHighBandwidthShortTxPeer) is
    //     accepted and batch-ingested without needing a prior GETSHORTTX!
    cur_time += 2'000'000us;
    peer_from.m_bip152_highbandwidth_to = true;
    v2_handler->SetHighBandwidthShortTxPeer(peer_from.GetId(), true);
    BOOST_CHECK(v2_handler->IsHighBandwidthShortTxPeer(peer_from.GetId()));
    // A delayed solicited response and a proactive body batch can overlap.
    // One pending match must not discard the other bodies we opted to accept.
    {
        const auto [k0, k1] = DeriveReconSipHashKey(
            ReconScope::LIVE_MEMPOOL, uint256::ZERO, 0);
        v2_handler->RecordPendingShortTxRequest(
            peer_from.GetId(), ReconScope::LIVE_MEMPOOL, uint256::ZERO, k0, k1,
            {ComputeMerklixShortId(k0, k1, valid_batch[0]->GetId())});
    }
    // The push comes once per relay tick and the sender marks its bodies as
    // known to us, so it has no second copy to send. A burst of block
    // announcements in the same second (here, undecodable ones, which count
    // the same) uses up the reconciliation limit; the push must still land.
    {
        const uint64_t limited_before =
            v2_handler->GetStats().rate_limited_messages;
        for (size_t i = 0;
             i <= V2PeerProtocolHandler::MAX_SYNC_MESSAGES_PER_WINDOW; ++i) {
            DataStream junk{};
            peerman->ProcessMessage(config, peer_from, NetMsgType::SEALEDHEADER,
                                    junk, cur_time, interrupt);
        }
        BOOST_CHECK_EQUAL(v2_handler->GetStats().rate_limited_messages,
                          limited_before + 1);
    }
    const uint64_t limited_before_push =
        v2_handler->GetStats().rate_limited_messages;
    {
        ShortTxResponse resp;
        resp.scope = static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL);
        resp.context_id = uint256::ZERO;
        resp.txs = valid_batch;
        DataStream ss{};
        ss << resp;
        peerman->ProcessMessage(config, peer_from, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
    }
    BOOST_CHECK_EQUAL(v2_handler->GetStats().rate_limited_messages,
                      limited_before_push);
    // The child came before its parent: it waited as an orphan and is taken
    // at the peer's next turn, as for any transaction from a peer.
    peerman->ProcessMessages(config, &peer_from, interrupt);

    // All 20 transactions must be admitted through ordinary transaction validation.
    for (const auto &tx : valid_batch) {
        BOOST_CHECK(m_node.mempool->exists(tx->GetId()));
    }

    // 2. Verify outgoing relay:
    //    - peer_from (originator) receives neither SHORTTX nor INV
    //    - peer_to (normal low-bandwidth peer) receives INV (and NEVER
    //    unsolicited SHORTTX)
    //    - peer_hb (opted-in High-Bandwidth peer) receives preemptive SHORTTX!
    // Every peer announces at the next relay tick.
    tick.Set(std::chrono::milliseconds{9'000'100});
    BOOST_CHECK(peerman->SendMessages(config, &peer_from));
    BOOST_CHECK(peerman->SendMessages(config, &peer_hb));
    SetMockTime(base_time + 60);
    BOOST_CHECK(peerman->SendMessages(config, &peer_to));

    {
        V1TransportDeserializer deser_from(config, peer_from.GetId());
        LOCK(peer_from.cs_vSend);
        for (const auto &chunk : peer_from.vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser_from.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser_from.Complete()) {
                    bool reject = false;
                    CNetMessage msg = deser_from.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    BOOST_CHECK_NE(msg.m_type, NetMsgType::SHORTTX);
                    BOOST_CHECK_NE(msg.m_type, NetMsgType::INV);
                }
            }
        }
    }

    size_t inv_relayed_to_normal_peer = 0;
    {
        V1TransportDeserializer deser_to(config, peer_to.GetId());
        LOCK(peer_to.cs_vSend);
        for (const auto &chunk : peer_to.vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser_to.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser_to.Complete()) {
                    bool reject = false;
                    CNetMessage msg = deser_to.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    BOOST_CHECK_NE(msg.m_type, NetMsgType::SHORTTX);
                    if (msg.m_type == NetMsgType::INV) {
                        std::vector<CInv> vInv;
                        msg.m_recv >> vInv;
                        inv_relayed_to_normal_peer += vInv.size();
                    }
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(inv_relayed_to_normal_peer, 20U);

    size_t shorttx_relayed_to_hb_peer = 0;
    {
        V1TransportDeserializer deser_hb(config, peer_hb.GetId());
        LOCK(peer_hb.cs_vSend);
        for (const auto &chunk : peer_hb.vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser_hb.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser_hb.Complete()) {
                    bool reject = false;
                    CNetMessage msg = deser_hb.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    if (msg.m_type == NetMsgType::SHORTTX) {
                        ShortTxResponse relayed_resp;
                        msg.m_recv >> relayed_resp;
                        shorttx_relayed_to_hb_peer += relayed_resp.txs.size();
                    }
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(shorttx_relayed_to_hb_peer, 20U);

    // 3. Partial-valid fallback when one transaction in a SHORTTX batch is invalid:
    cur_time += 2'000'000us;
    CTransactionRef mixed_valid_1 = MakeNonCoinbaseTx(rng, 0x41);
    CTransactionRef mixed_valid_2 = MakeNonCoinbaseTx(rng, 0x42);
    CTransactionRef mixed_invalid = MakeNonCoinbaseTx(rng, 0x43); // unfunded!
    BOOST_REQUIRE(mixed_valid_1 && mixed_valid_2 && mixed_invalid);
    FundTxInputInCoinsTip(*m_node.chainman, *mixed_valid_1);
    FundTxInputInCoinsTip(*m_node.chainman, *mixed_valid_2);

    const uint256 mixed_ctx = rng.rand256();
    {
        // Bodies for a set other than the live mempool are taken only when
        // this node asked for them.
        const auto [k0, k1] =
            DeriveReconSipHashKey(ReconScope::BLOCK_RECON, mixed_ctx, 0);
        v2_handler->RecordPendingShortTxRequest(
            peer_from.GetId(), ReconScope::BLOCK_RECON, mixed_ctx, k0, k1,
            {ComputeMerklixShortId(k0, k1, mixed_valid_1->GetId()),
             ComputeMerklixShortId(k0, k1, mixed_invalid->GetId()),
             ComputeMerklixShortId(k0, k1, mixed_valid_2->GetId())});
        ShortTxResponse mixed_resp;
        mixed_resp.scope = static_cast<uint8_t>(ReconScope::BLOCK_RECON);
        mixed_resp.context_id = mixed_ctx;
        mixed_resp.txs = {mixed_valid_1, mixed_invalid, mixed_valid_2};
        DataStream ss{};
        ss << mixed_resp;
        peerman->ProcessMessage(config, peer_from, NetMsgType::SHORTTX, ss,
                                cur_time, interrupt);
    }

    BOOST_CHECK(m_node.mempool->exists(mixed_valid_1->GetId()));
    BOOST_CHECK(m_node.mempool->exists(mixed_valid_2->GetId()));
    BOOST_CHECK(!m_node.mempool->exists(mixed_invalid->GetId()));

    const auto scoped_mixed =
        v2_handler->GetScopedTransactions(ReconScope::BLOCK_RECON, mixed_ctx);
    BOOST_CHECK_EQUAL(scoped_mixed.size(), 2U);

    SetMockTime(0);
    peerman->FinalizeNode(config, peer_from);
    peerman->FinalizeNode(config, peer_to);
    peerman->FinalizeNode(config, peer_hb);
}

BOOST_AUTO_TEST_CASE(high_bandwidth_sealedheader_push_and_peer_cleanup) {
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct ResetArgs {
        ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
    } reset_args;
    gArgs.ForceSetArg("-highbandwidthtx", "1");
    SetMockTime(
        WITH_LOCK(cs_main, return m_node.chainman->ActiveTip()->GetBlockTime()));

    const Config &config = m_node.chainman->GetConfig();
    const Consensus::Params &params = config.GetChainParams().GetConsensus();

    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x3570, 0x3570,
                                                    *m_node.addrman);
    PeerManager::Options peer_opts;
    peer_opts.deterministic_rng = true;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, *m_node.mempool,
                                     /*avalanche=*/nullptr, peer_opts);

    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    options.m_max_outbound_full_relay = 8;
    connman->Init(options);
    m_node.validation_signals->RegisterValidationInterface(peerman.get());

    V2PeerProtocolHandler *v2_handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(v2_handler != nullptr);

    CAddress addr_sender(MakeTestIp(0xa0b0c050), NODE_NONE);
    CNode *peer_sender = new CNode(
        /*id=*/920, /*sock=*/nullptr, addr_sender,
        /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
        ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false);
    connman->Handshake(*peer_sender, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);

    CAddress addr_hb(MakeTestIp(0xa0b0c051), NODE_NONE);
    CNode *peer_hb = new CNode(
        /*id=*/921, /*sock=*/nullptr, addr_hb,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
        ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false);
    connman->Handshake(*peer_hb, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);

    CAddress addr_normal(MakeTestIp(0xa0b0c052), NODE_NONE);
    CNode *peer_normal = new CNode(
        /*id=*/922, /*sock=*/nullptr, addr_normal,
        /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/0,
        /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
        ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false);
    connman->Handshake(*peer_normal, /*successfully_connected=*/true,
                       ServiceFlags(NODE_NETWORK), ServiceFlags(NODE_NETWORK),
                       PROTOCOL_VERSION, /*relay_txs=*/true);

    for (CNode *p : {peer_sender, peer_hb, peer_normal}) {
        BOOST_CHECK(peerman->SendMessages(config, p));
        LOCK(p->cs_vSend);
        p->vSendMsg.clear();
    }
    for (CNode *p : {peer_sender, peer_hb, peer_normal}) {
        connman->AddTestNode(*p);
    }

    // Only an explicit remote private-format offer enables sealed relay.
    // Stock peers can request BIP152 high bandwidth without supporting it.
    auto offer = [&](CNode &node, uint64_t flags) {
        DataStream message{};
        message << txrelay::SENDINVSHORT_VERSION << flags;
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, node, NetMsgType::SENDINVSHORT,
                                message, NodeClock::time_point{}, interrupt);
    };
    BOOST_CHECK(!v2_handler->IsHighBandwidthShortTxPeer(peer_hb->GetId()));
    offer(*peer_sender, txrelay::TXRELAY_HIGH_BANDWIDTH);
    offer(*peer_hb, txrelay::TXRELAY_HIGH_BANDWIDTH | (1ULL << 40));
    BOOST_CHECK(v2_handler->IsHighBandwidthShortTxPeer(peer_hb->GetId()));
    peer_normal->m_bip152_highbandwidth_to = true;
    peer_normal->m_bip152_highbandwidth_from = true;
    BOOST_CHECK(!v2_handler->IsHighBandwidthShortTxPeer(peer_normal->GetId()));

    // 1. Build a valid V2 block containing tx1 on top of the current tip, and
    //    add tx1 to the mempool WITHOUT manually calling SyncMerklixOverlayToTip
    //    first (simulating a peer whose tip just advanced and received mempool
    //    transactions via SHORTTX).
    FastRandomContext rng(uint256{99});
    CTransactionRef tx1 = MakeNonCoinbaseTx(rng, 0x51);
    BOOST_REQUIRE(tx1 != nullptr);
    FundTxInputInCoinsTip(*m_node.chainman, *tx1);

    std::shared_ptr<CBlock> v2_block =
        PrepareBlock(config, m_node, CScript() << OP_TRUE);
    v2_block->vtx.push_back(tx1);
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        v2_block->hashMerkleRoot = BlockMerkleRoot(*v2_block);
        v2_block->hashStateRoot = ComputeV2BlockStateRoot(
            *v2_block, v2_block->hashPrevBlock, v2_block->nHeight,
            uint64_t(tip->GetMedianTimePast()), false);
        v2_block->SetSize(::GetSerializeSize(*v2_block));
    }
    while (!CheckProofOfWork(v2_block->GetHash(), v2_block->nBits, params)) {
        ++v2_block->nNonce;
    }

    {
        TestMemPoolEntryHelper entry;
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->addUnchecked(entry.Fee(10000 * SATOSHI).FromTx(tx1));
    }

    // 2. Deliver SEALEDHEADER from peer_sender.
    //    Verify:
    //    - MatchCandidateOverlay re-anchors the speculative overlay to the active
    //      tip and hits the O(1) ComputeV2StateRootFromOverlay fast path
    //      (sealedheader_overlay_fastpath increments).
    //    - peer_sender is recorded as knowing v2_block->GetHash() and does NOT
    //      receive a redundant SEALEDHEADER or CMPCTBLOCK back.
    //    - peer_hb receives a direct SEALEDHEADER push via NewPoWValidBlock!
    const auto stats_before = v2_handler->GetStats();
    std::atomic<bool> interrupt{false};
    std::chrono::microseconds cur_time{100'000};
    {
        SealedHeader sealed(*v2_block);
        DataStream ss{};
        ss << sealed;
        peerman->ProcessMessage(config, *peer_sender, NetMsgType::SEALEDHEADER,
                                ss, NodeClock::time_point{cur_time}, interrupt);
    }

    const auto stats_after = v2_handler->GetStats();
    BOOST_CHECK_EQUAL(stats_after.sealedheader_received,
                      stats_before.sealedheader_received + 1);
    BOOST_CHECK_EQUAL(stats_after.sealedheader_invalid,
                      stats_before.sealedheader_invalid);
    BOOST_CHECK_EQUAL(stats_after.sealedheader_rejected,
                      stats_before.sealedheader_rejected);
    BOOST_CHECK_EQUAL(stats_after.sealedheader_fallback_getdata,
                      stats_before.sealedheader_fallback_getdata);
    BOOST_CHECK_EQUAL(stats_after.sealedheader_reconstructed,
                      stats_before.sealedheader_reconstructed + 1);
    BOOST_CHECK_EQUAL(stats_after.sealedheader_overlay_fastpath,
                      stats_before.sealedheader_overlay_fastpath + 1);
    BOOST_CHECK(
        v2_handler->PeerKnowsBlock(peer_sender->GetId(), v2_block->GetHash()));

    // Verify peer_sender received NO redundant block announcement for v2_block.
    {
        V1TransportDeserializer deser_sender(config, peer_sender->GetId());
        LOCK(peer_sender->cs_vSend);
        for (const auto &chunk : peer_sender->vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser_sender.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser_sender.Complete()) {
                    bool reject = false;
                    CNetMessage msg = deser_sender.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    BOOST_CHECK_NE(msg.m_type, NetMsgType::SEALEDHEADER);
                    BOOST_CHECK_NE(msg.m_type, NetMsgType::CMPCTBLOCK);
                }
            }
        }
    }

    // Verify peer_hb received SEALEDHEADER directly during NewPoWValidBlock!
    size_t hb_sealedheader_count = 0;
    {
        V1TransportDeserializer deser_hb(config, peer_hb->GetId());
        LOCK(peer_hb->cs_vSend);
        for (const auto &chunk : peer_hb->vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser_hb.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser_hb.Complete()) {
                    bool reject = false;
                    CNetMessage msg = deser_hb.GetMessage(NodeClock::time_point{}, reject);
                    BOOST_CHECK(!reject);
                    if (msg.m_type == NetMsgType::SEALEDHEADER) {
                        SealedHeader pushed_sh;
                        msg.m_recv >> pushed_sh;
                        BOOST_CHECK_EQUAL(pushed_sh.header.GetHash(),
                                          v2_block->GetHash());
                        ++hb_sealedheader_count;
                    }
                }
            }
        }
    }
    BOOST_CHECK_EQUAL(hb_sealedheader_count, 1U);

    {
        V1TransportDeserializer deserializer(config, peer_normal->GetId());
        LOCK(peer_normal->cs_vSend);
        for (const auto &chunk : peer_normal->vSendMsg) {
            Span<const uint8_t> bytes{chunk};
            while (!bytes.empty()) {
                BOOST_REQUIRE_GE(deserializer.Read(config, bytes), 0);
                if (deserializer.Complete()) {
                    bool rejected{false};
                    const auto message = deserializer.GetMessage(NodeClock::time_point{}, rejected);
                    BOOST_CHECK(!rejected);
                    BOOST_CHECK_NE(message.m_type, NetMsgType::SEALEDHEADER);
                }
            }
        }
    }

    // 3. Verify duplicate SEALEDHEADER from peer_hb for an already-connected
    //    block is a no-op (no fallback GETDATA(MSG_CMPCT_BLOCK) emitted).
    {
        LOCK(peer_hb->cs_vSend);
        peer_hb->vSendMsg.clear();
    }
    {
        SealedHeader dup_sealed(*v2_block);
        DataStream ss{};
        ss << dup_sealed;
        peerman->ProcessMessage(config, *peer_hb, NetMsgType::SEALEDHEADER, ss,
                                NodeClock::time_point{cur_time + 100us}, interrupt);
    }
    BOOST_CHECK_EQUAL(v2_handler->GetStats().sealedheader_fallback_getdata,
                      stats_after.sealedheader_fallback_getdata);

    // 4. Verify FinalizeNode calls RemovePeer and cleans up all per-peer state.
    {
        const auto [k0, k1] =
            DeriveReconSipHashKey(ReconScope::LIVE_MEMPOOL, uint256::ZERO, 0);
        v2_handler->RecordPendingShortTxRequest(
            peer_hb->GetId(), ReconScope::LIVE_MEMPOOL, uint256::ZERO, k0, k1,
            {111ULL, 222ULL});
    }
    BOOST_CHECK(v2_handler->HasPendingShortTxRequests(peer_hb->GetId()));
    BOOST_CHECK(v2_handler->IsHighBandwidthShortTxPeer(peer_hb->GetId()));
    BOOST_CHECK(
        v2_handler->PeerKnowsBlock(peer_hb->GetId(), v2_block->GetHash()));

    // Raw callback registration does not own peerman or wait for an active
    // callback on unregister. Drain after producers stop, before destruction.
    AssertLockNotHeld(cs_main);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    m_node.validation_signals->UnregisterValidationInterface(peerman.get());
    SetMockTime(0);
    peerman->FinalizeNode(config, *peer_sender);
    peerman->FinalizeNode(config, *peer_hb);
    peerman->FinalizeNode(config, *peer_normal);

    BOOST_CHECK(!v2_handler->IsHighBandwidthShortTxPeer(peer_hb->GetId()));
    BOOST_CHECK(!v2_handler->HasPendingShortTxRequests(peer_hb->GetId()));
    BOOST_CHECK(
        !v2_handler->PeerKnowsBlock(peer_hb->GetId(), v2_block->GetHash()));

    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(
    fast_sync_swarm_multi_peer_fault_injection_and_forward_mining) {
    LOCK(NetEventsInterface::g_msgproc_mutex);

    const Config &config = m_node.chainman->GetConfig();
    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x2448, 0x2448,
                                                    *m_node.addrman);
    auto peerman =
        PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman,
                          *m_node.mempool, /*avalanche=*/nullptr, {});

    CConnman::Options options;
    options.m_msgproc = {peerman.get()};
    connman->Init(options);

    V2PeerProtocolHandler *v2_handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(v2_handler != nullptr);

    // 1. Mine 6 V2 blocks so we have an authenticated pivot at height 6 with
    //    multiple non-empty depth-8 UTXO shards.
    for (int i = 0; i < 6; ++i) {
        std::shared_ptr<CBlock> blk =
            PrepareBlock(config, m_node, CScript() << OP_TRUE);
        BOOST_REQUIRE(blk != nullptr);
        {
            LOCK(cs_main);
            const CBlockIndex *tip = m_node.chainman->ActiveTip();
            blk->hashMerkleRoot = BlockMerkleRoot(*blk);
            blk->hashStateRoot = ComputeV2BlockStateRoot(
                *blk, blk->hashPrevBlock, blk->nHeight,
                uint64_t(tip->GetMedianTimePast()), /*record=*/false);
            blk->SetSize(::GetSerializeSize(*blk));
        }
        while (!CheckProofOfWork(blk->GetHash(), blk->nBits,
                                 config.GetChainParams().GetConsensus())) {
            ++blk->nNonce;
        }
        bool new_block = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            blk, /*force_processing=*/true, /*min_pow_checked=*/true,
            &new_block));
        BOOST_CHECK(new_block);
    }

    BlockHash pivot_hash{};
    CBlockHeader pivot_hdr{};
    std::vector<BlockHash> chain_hashes(7);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 6);
        for (int h = 0; h <= 6; ++h) {
            chain_hashes[h] =
                m_node.chainman->ActiveChain()[h]->GetBlockHash();
        }
        pivot_hash = chain_hashes[6];
        pivot_hdr = m_node.chainman->ActiveChain()[6]->GetBlockHeader();
    }

    // Export ground-truth UTXOROOTS, UTXOSHARDs, and BLOCKUNDOs for heights 6..1
    // via a server-side P2P request to v2_handler before clearing CoinsTip.
    CAddress addr_srv(MakeTestIp(0xa0b0c050), NODE_NONE);
    CNode peer_srv(/*id=*/500, /*sock=*/nullptr, addr_srv,
                   /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                   /*nLocalExtraEntropyIn=*/0, CAddress(), /*pszDest=*/"",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false);
    v2_handler->RegisterPeerNode(peer_srv);

    auto pop_sent_messages = [&](CNode &node) {
        std::vector<CNetMessage> out;
        V1TransportDeserializer deser(config, node.GetId());
        LOCK(node.cs_vSend);
        for (const auto &chunk : node.vSendMsg) {
            Span<const uint8_t> sp{chunk};
            while (!sp.empty()) {
                const int ret = deser.Read(config, sp);
                BOOST_REQUIRE_GE(ret, 0);
                if (deser.Complete()) {
                    bool reject = false;
                    out.push_back(deser.GetMessage(NodeClock::time_point{}, reject));
                    BOOST_CHECK(!reject);
                }
            }
        }
        node.vSendMsg.clear();
        return out;
    };

    lotus::v2::Hash pivot_v2_id{};
    std::memcpy(pivot_v2_id.data(), pivot_hash.begin(), 32);
    std::chrono::microseconds cur_time{1'000'000};

    // Request UTXOROOTS via HandleGetUtxoRoots
    lotus::v2::UtxoRootsMessage valid_roots{};
    std::vector<uint8_t> valid_roots_wire;
    {
        const auto req_bytes = lotus::v2::EncodeGetUtxoRootsRequest(
            lotus::v2::GetUtxoRootsRequest{pivot_v2_id});
        DataStream ss{req_bytes};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_srv, NetMsgType::GETUTXOROOTS, ss, cur_time));
        auto msgs = pop_sent_messages(peer_srv);
        BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
        BOOST_CHECK_EQUAL(msgs[0].m_type, NetMsgType::UTXOROOTS);
        const auto sp = MakeUCharSpan(msgs[0].m_recv);
        valid_roots_wire.assign(sp.begin(), sp.end());
        std::string err;
        BOOST_REQUIRE(lotus::v2::DecodeUtxoRootsMessage(valid_roots_wire,
                                                        valid_roots, err));
    }

    // Collect all non-empty depth-8 shards and also depth-9 sub-shards for the
    // first non-empty shard.
    std::vector<uint16_t> non_empty_d8;
    std::map<std::pair<uint8_t, uint16_t>, std::vector<uint8_t>> shard_wires;
    for (uint16_t s = 0; s < lotus::v2::kFastSyncShardCount; ++s) {
        if (valid_roots.shards[s].cardinality_tag != 0) {
            non_empty_d8.push_back(s);
            std::vector<uint8_t> req_bytes;
            std::string err;
            BOOST_REQUIRE(lotus::v2::EncodeGetUtxoShardRequest(
                lotus::v2::GetUtxoShardRequest{pivot_v2_id, 8, s}, req_bytes,
                err));
            DataStream ss{req_bytes};
            cur_time += std::chrono::milliseconds{10};
            BOOST_CHECK(v2_handler->TryHandleMessage(
                peer_srv, NetMsgType::GETUTXOSHARD, ss, cur_time));
            auto msgs = pop_sent_messages(peer_srv);
            BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
            BOOST_CHECK_EQUAL(msgs[0].m_type, NetMsgType::UTXOSHARD);
            const auto sp = MakeUCharSpan(msgs[0].m_recv);
            shard_wires[{8, s}] = std::vector<uint8_t>(sp.begin(), sp.end());
        }
    }
    BOOST_REQUIRE_GE(non_empty_d8.size(), 2U);
    const uint16_t split_shard = non_empty_d8[0];
    for (uint16_t sub_bits :
         {split_shard, static_cast<uint16_t>(split_shard | (1U << 8))}) {
        std::vector<uint8_t> req_bytes;
        std::string err;
        BOOST_REQUIRE(lotus::v2::EncodeGetUtxoShardRequest(
            lotus::v2::GetUtxoShardRequest{pivot_v2_id, 9, sub_bits}, req_bytes,
            err));
        DataStream ss{req_bytes};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_srv, NetMsgType::GETUTXOSHARD, ss, cur_time));
        auto msgs = pop_sent_messages(peer_srv);
        BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
        const auto sp = MakeUCharSpan(msgs[0].m_recv);
        shard_wires[{9, sub_bits}] =
            std::vector<uint8_t>(sp.begin(), sp.end());
    }

    // Also export BLOCKUNDO messages for heights 6..1 via HandleGetBlockUndo
    std::map<int, std::vector<uint8_t>> undo_wires;
    for (int h = 6; h >= 1; --h) {
        lotus::v2::GetBlockUndoRequest ureq{};
        std::memcpy(ureq.block_id.data(), chain_hashes[h].begin(), 32);
        const auto req_bytes = lotus::v2::EncodeGetBlockUndoRequest(ureq);
        DataStream ss{req_bytes};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_srv, NetMsgType::GETBLOCKUNDO, ss, cur_time));
        auto msgs = pop_sent_messages(peer_srv);
        BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
        BOOST_CHECK_EQUAL(msgs[0].m_type, NetMsgType::BLOCKUNDO);
        const auto sp = MakeUCharSpan(msgs[0].m_recv);
        undo_wires[h] = std::vector<uint8_t>(sp.begin(), sp.end());
    }
    v2_handler->RemovePeer(peer_srv);

    // 2. Spend/clear all coins in CoinsTip() before starting the fast-sync swarm
    //    so we prove ActivateVerifiedFastSyncPivot reconstructs CoinsTip() and
    //    MerklixOverlayManager from the verified shards!
    std::vector<COutPoint> expected_outpoints;
    {
        LOCK(cs_main);
        Chainstate &cs = m_node.chainman->ActiveChainstate();
        CCoinsViewCache &coins_tip = cs.CoinsTip();
        coins_tip.Flush();
        std::unique_ptr<CCoinsViewCursor> cursor(cs.CoinsDB().Cursor());
        while (cursor && cursor->Valid()) {
            COutPoint op;
            if (cursor->GetKey(op)) {
                expected_outpoints.push_back(op);
            }
            cursor->Next();
        }
        BOOST_REQUIRE_EQUAL(expected_outpoints.size(), 6U);
        for (const COutPoint &op : expected_outpoints) {
            BOOST_CHECK(coins_tip.SpendCoin(op));
        }
        coins_tip.Flush();
        for (const COutPoint &op : expected_outpoints) {
            BOOST_CHECK(!coins_tip.HaveCoin(op));
        }
    }

    // 3. Register 3 swarm peers:
    //    - peer_bad_roots (201): sends corrupted UTXOROOTS
    //    - peer_bad_shard (202): sends valid UTXOROOTS, then corrupted UTXOSHARD
    //    - peer_honest    (203): serves valid UTXOSHARDs and BLOCKUNDOs
    CAddress addr1(MakeTestIp(0xa0b0c051), NODE_NONE);
    CAddress addr2(MakeTestIp(0xa0b0c052), NODE_NONE);
    CAddress addr3(MakeTestIp(0xa0b0c053), NODE_NONE);
    CNode peer_bad_roots(/*id=*/201, /*sock=*/nullptr, addr1, 0, 0, 0,
                         CAddress(), "", ConnectionType::OUTBOUND_FULL_RELAY,
                         false);
    CNode peer_bad_shard(/*id=*/202, /*sock=*/nullptr, addr2, 0, 0, 0,
                         CAddress(), "", ConnectionType::OUTBOUND_FULL_RELAY,
                         false);
    CNode peer_honest(/*id=*/203, /*sock=*/nullptr, addr3, 0, 0, 0, CAddress(),
                      "", ConnectionType::OUTBOUND_FULL_RELAY, false);
    v2_handler->RegisterPeerNode(peer_bad_roots);
    v2_handler->RegisterPeerNode(peer_bad_shard);
    v2_handler->RegisterPeerNode(peer_honest);
    v2_handler->SetPeerServices(peer_bad_roots.GetId(), NODE_UTXO_SHARD);
    v2_handler->SetPeerServices(peer_bad_shard.GetId(), NODE_UTXO_SHARD);
    v2_handler->SetPeerServices(peer_honest.GetId(), NODE_UTXO_SHARD);

    std::string err;
    // With another supplier available, reassign the expired requests
    // without treating a timeout as evidence of corrupt data.
    {
        const auto start = GetTime<std::chrono::seconds>();
        SetMockTime(start);
        BOOST_REQUIRE(v2_handler->StartFastSyncSwarm(
            pivot_hash, {202, 203}, /*auto_peel=*/false, err));
        (void)pop_sent_messages(peer_bad_shard);
        DataStream roots{valid_roots_wire};
        BOOST_REQUIRE(v2_handler->TryHandleMessage(
            peer_bad_shard, NetMsgType::UTXOROOTS, roots, cur_time));
        auto expired = pop_sent_messages(peer_bad_shard);
        BOOST_REQUIRE(!expired.empty());
        (void)pop_sent_messages(peer_honest);
        SetMockTime(start + 31s);
        v2_handler->CheckFastSyncTimeouts(202, start + 31s);
        auto retries = pop_sent_messages(peer_honest);
        BOOST_REQUIRE_EQUAL(retries.size(), expired.size());
        for (size_t i = 0; i < retries.size(); ++i) {
            BOOST_CHECK_EQUAL(retries[i].m_type, NetMsgType::GETUTXOSHARD);
            BOOST_CHECK(std::ranges::equal(MakeUCharSpan(retries[i].m_recv),
                                           MakeUCharSpan(expired[i].m_recv)));
        }
        BOOST_CHECK_EQUAL(v2_handler->GetFastSyncSwarmStatus().banned_swarm_peers, 0U);
        SetMockTime(0s);
    }

    BOOST_REQUIRE(v2_handler->StartFastSyncSwarm(
        pivot_hash, {201, 202, 203}, /*auto_peel=*/true, err));
    {
        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::FETCHING_ROOTS);
        BOOST_CHECK_EQUAL(st.active_peers, 3U);
        auto msgs_201 = pop_sent_messages(peer_bad_roots);
        BOOST_REQUIRE_EQUAL(msgs_201.size(), 1U);
        BOOST_CHECK_EQUAL(msgs_201[0].m_type, NetMsgType::GETUTXOROOTS);
    }

    // 4. Fault Injection 1: peer_bad_roots (201) sends tampered UTXOROOTS.
    //    Verify it is rejected, peer 201 is banned from the swarm, and
    //    GETUTXOROOTS is automatically re-sent to peer_bad_shard (202).
    {
        std::vector<uint8_t> tampered_roots = valid_roots_wire;
        // The shard's digest; its tag alone is not committed by the root.
        tampered_roots[96 + split_shard * 33 + 1] ^= 0x01;
        DataStream ss{tampered_roots};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_bad_roots, NetMsgType::UTXOROOTS, ss, cur_time));

        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::FETCHING_ROOTS);
        BOOST_CHECK_EQUAL(st.corrupted_roots_rejected, 1U);
        BOOST_CHECK_EQUAL(st.banned_swarm_peers, 1U);
        BOOST_CHECK_EQUAL(st.active_peers, 2U);

        auto msgs_202 = pop_sent_messages(peer_bad_shard);
        BOOST_REQUIRE_EQUAL(msgs_202.size(), 1U);
        BOOST_CHECK_EQUAL(msgs_202[0].m_type, NetMsgType::GETUTXOROOTS);
    }

    // 5. peer_bad_shard (202) sends valid UTXOROOTS -> swarm transitions to
    //    FETCHING_SHARDS and dispatches GETUTXOSHARD across peers 202 and 203.
    {
        DataStream ss{valid_roots_wire};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_bad_shard, NetMsgType::UTXOROOTS, ss, cur_time));

        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::FETCHING_SHARDS);
        BOOST_CHECK_EQUAL(st.total_non_empty_shards, non_empty_d8.size());
        BOOST_CHECK_EQUAL(st.in_flight_shards, non_empty_d8.size());
        (void)pop_sent_messages(peer_bad_shard);
        (void)pop_sent_messages(peer_honest);
    }

    // 6. Test adaptive sub-shard splitting on split_shard (depth 8 -> depth 9).
    BOOST_REQUIRE(
        v2_handler->SplitSwarmShardToSubShards(8, split_shard, err));
    {
        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.total_non_empty_shards, non_empty_d8.size() + 1);
        (void)pop_sent_messages(peer_bad_shard);
        (void)pop_sent_messages(peer_honest);
    }

    // 7. Fault Injection 2: peer_bad_shard (202) sends a corrupted UTXOSHARD
    //    for non_empty_d8[1]. Verify it is rejected, peer 202 is banned from
    //    the swarm, and all shards assigned to peer 202 are automatically
    //    re-requested from peer_honest (203)!
    {
        std::vector<uint8_t> bad_shard = shard_wires.at({8, non_empty_d8[1]});
        bad_shard.back() ^= 0x01;
        DataStream ss{bad_shard};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_bad_shard, NetMsgType::UTXOSHARD, ss, cur_time));

        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::FETCHING_SHARDS);
        BOOST_CHECK_EQUAL(st.corrupted_shards_rejected, 1U);
        BOOST_CHECK_EQUAL(st.banned_swarm_peers, 2U);
        BOOST_CHECK_EQUAL(st.active_peers, 1U);

        auto re_dispatched = pop_sent_messages(peer_honest);
        BOOST_CHECK(!re_dispatched.empty());
    }

    // 8. peer_honest (203) delivers the two depth-9 sub-shards for split_shard
    //    and the depth-8 shards for the remaining non-empty shards.
    for (uint16_t sub_bits :
         {split_shard, static_cast<uint16_t>(split_shard | (1U << 8))}) {
        DataStream ss{shard_wires.at({9, sub_bits})};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_honest, NetMsgType::UTXOSHARD, ss, cur_time));
    }
    for (size_t i = 1; i < non_empty_d8.size(); ++i) {
        DataStream ss{shard_wires.at({8, non_empty_d8[i]})};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_honest, NetMsgType::UTXOSHARD, ss, cur_time));
    }

    // 9. Verify pivot activation populated CoinsTip(), V2BlockStateSnapshot,
    //    and MerklixOverlayManager, and transitioned the swarm to
    //    PIVOT_ACTIVE_PEELING!
    {
        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::PIVOT_ACTIVE_PEELING);
        BOOST_CHECK_EQUAL(st.verified_shards, non_empty_d8.size() + 1);
        // The pivot's tree: the coinbase coins of blocks 1 to 5. Block 6's
        // own enters with block 7 and came from the pivot block.
        BOOST_CHECK_EQUAL(st.coins_imported, 5U);

        LOCK(cs_main);
        Chainstate &cs = m_node.chainman->ActiveChainstate();
        BOOST_CHECK(cs.IsFastSyncActive());
        BOOST_CHECK_EQUAL(cs.GetEarliestVerifiedHeight(), 6);
        for (const COutPoint &op : expected_outpoints) {
            BOOST_CHECK(cs.CoinsTip().HaveCoin(op));
        }

        LOCK(m_node.mempool->cs);
        const lotus::v2::Hash overlay_parent =
            m_node.mempool->GetOverlayManager()
                .GetSpeculativeOverlay()
                .GetParentBlockId();
        BOOST_CHECK(overlay_parent == pivot_v2_id);
    }

    // 10. Mine and connect Block 7 on top of the fast-synced pivot at height 6!
    {
        std::shared_ptr<CBlock> blk7 =
            PrepareBlock(config, m_node, CScript() << OP_TRUE);
        BOOST_REQUIRE(blk7 != nullptr);
        BOOST_CHECK_EQUAL(blk7->nHeight, 7U);
        {
            LOCK(cs_main);
            const CBlockIndex *tip = m_node.chainman->ActiveTip();
            blk7->hashMerkleRoot = BlockMerkleRoot(*blk7);
            blk7->hashStateRoot = ComputeV2BlockStateRoot(
                *blk7, blk7->hashPrevBlock, blk7->nHeight,
                uint64_t(tip->GetMedianTimePast()), /*record=*/false);
            blk7->SetSize(::GetSerializeSize(*blk7));
        }
        while (!CheckProofOfWork(blk7->GetHash(), blk7->nBits,
                                 config.GetChainParams().GetConsensus())) {
            ++blk7->nNonce;
        }
        bool new_block = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            blk7, /*force_processing=*/true, /*min_pow_checked=*/true,
            &new_block));
        BOOST_CHECK(new_block);
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(), 7);
    }

    // 11. Complete reverse block peeling 6 -> 0 via BLOCKUNDO messages from
    //     peer_honest (203) and verify Hole 16 completion!
    for (int h = 6; h >= 1; --h) {
        auto msgs = pop_sent_messages(peer_honest);
        BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
        BOOST_CHECK_EQUAL(msgs[0].m_type, NetMsgType::GETBLOCKUNDO);

        DataStream ss{undo_wires.at(h)};
        cur_time += std::chrono::milliseconds{10};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_honest, NetMsgType::BLOCKUNDO, ss, cur_time));
    }

    {
        const auto st = v2_handler->GetFastSyncSwarmStatus();
        BOOST_CHECK_EQUAL(st.state, FastSyncSwarmState::COMPLETED);
        BOOST_CHECK_EQUAL(st.blocks_peeled, 6U);

        LOCK(cs_main);
        Chainstate &cs = m_node.chainman->ActiveChainstate();
        BOOST_CHECK(!cs.IsFastSyncActive());
        BOOST_CHECK_EQUAL(cs.GetEarliestVerifiedHeight(), 0);
        BOOST_CHECK(cs.FastSyncPivotBase() == nullptr);
        for (int h = 1; h <= 6; ++h) {
            const CBlockIndex *pidx = cs.m_chain[h];
            BOOST_REQUIRE(pidx != nullptr);
            BOOST_CHECK(pidx->nStatus.hasUndo());
            BOOST_CHECK_GT(pidx->m_chain_tx_count, 0U);
        }
    }

    // 12. Verify -serveutxoshards=0 (SetServeUtxoShards(false)) drops
    //     GETUTXOROOTS / GETUTXOSHARD / GETBLOCKUNDO without serving payloads,
    //     and SetPeerServices tracks NODE_UTXO_SHARD.
    {
        v2_handler->SetPeerServices(peer_honest.GetId(), NODE_UTXO_SHARD);
        BOOST_CHECK_EQUAL(v2_handler->GetPeerServices(peer_honest.GetId()),
                          NODE_UTXO_SHARD);

        v2_handler->SetServeUtxoShards(false);
        BOOST_CHECK(!v2_handler->IsServeUtxoShardsEnabled());
        const auto stats_before = v2_handler->GetStats();
        lotus::v2::GetUtxoRootsRequest req{pivot_v2_id};
        DataStream ss{lotus::v2::EncodeGetUtxoRootsRequest(req)};
        BOOST_CHECK(v2_handler->TryHandleMessage(
            peer_honest, NetMsgType::GETUTXOROOTS, ss, cur_time));
        const auto stats_after = v2_handler->GetStats();
        BOOST_CHECK_EQUAL(stats_after.getutxoroots_received,
                          stats_before.getutxoroots_received);
        BOOST_CHECK(pop_sent_messages(peer_honest).empty());
        v2_handler->SetServeUtxoShards(true);
        BOOST_CHECK(v2_handler->IsServeUtxoShardsEnabled());
    }

    v2_handler->RemovePeer(peer_bad_roots);
    v2_handler->RemovePeer(peer_bad_shard);
    v2_handler->RemovePeer(peer_honest);
}

BOOST_AUTO_TEST_CASE(
    snowstorm_frozen_overlay_sealedheader_search_and_default_negotiation) {
    LOCK(NetEventsInterface::g_msgproc_mutex);

    struct TestFrozenPolicy final : MempoolPolicy {
        BlockHash active_tip;
        std::shared_ptr<const TemplateLayer> latest_head;
        std::shared_ptr<const TemplateLayer>
        LatestFrozenOverlay(const BlockHash &tip) const override {
            return tip == active_tip ? latest_head : nullptr;
        }
    };

    const Config &config = m_node.chainman->GetConfig();
    BlockHash tip_hash{};
    int tip_height{0};
    {
        LOCK(cs_main);
        const CBlockIndex *tip = m_node.chainman->ActiveTip();
        BOOST_REQUIRE(tip != nullptr);
        tip_hash = tip->GetBlockHash();
        tip_height = tip->nHeight;
    }

    auto policy = std::make_shared<TestFrozenPolicy>();
    policy->active_tip = tip_hash;
    auto *policy_raw = policy.get();
    CTxMemPool::Options mp_opts = MemPoolOptionsForTest(m_node);
    mp_opts.policy = policy;
    CTxMemPool mempool{config, mp_opts};

    auto connman = std::make_unique<ConnmanTestMsg>(config, 0x7711, 0x7712,
                                                    *m_node.addrman);
    PeerManager::Options opts;
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                     *m_node.chainman, mempool, nullptr, opts);
    CConnman::Options conn_opts;
    conn_opts.m_msgproc = {peerman.get()};
    connman->Init(conn_opts);

    V2PeerProtocolHandler *handler = peerman->GetV2ProtocolHandler();
    BOOST_REQUIRE(handler != nullptr);

    // 1. Default negotiation: TXRELAY_SEALEDHEADER is enabled without
    //    -highbandwidthtx, while IsHighBandwidthShortTxPeer remains false.
    {
        struct ResetArgs {
            ~ResetArgs() { gArgs.ClearForcedArg("-highbandwidthtx"); }
        } reset_args;
        gArgs.ForceSetArg("-highbandwidthtx", "0");

        CAddress addr(MakeTestIp(0x0a112233), NODE_NONE);
        CNode peer(/*id=*/701, nullptr, addr, 0, 0, 0, CAddress(), "",
                   ConnectionType::OUTBOUND_FULL_RELAY, false);
        connman->Handshake(peer, true, NODE_NETWORK, NODE_NETWORK,
                           PROTOCOL_VERSION, true);
        DataStream offer{};
        offer << txrelay::SENDINVSHORT_VERSION
              << uint64_t{txrelay::TXRELAY_INVSHORT |
                          txrelay::TXRELAY_SEALEDHEADER};
        std::atomic<bool> interrupt{false};
        peerman->ProcessMessage(config, peer, NetMsgType::SENDINVSHORT, offer,
                                NodeClock::time_point{}, interrupt);
        BOOST_CHECK(handler->IsSealedHeaderPeer(peer.GetId()));
        BOOST_CHECK(!handler->IsHighBandwidthShortTxPeer(peer.GetId()));
        const auto views = handler->GetPeerAnnounceViews();
        auto vit = views.find(peer.GetId());
        BOOST_REQUIRE(vit != views.end());
        BOOST_CHECK(vit->second.sealed_header);
        BOOST_CHECK(!vit->second.high_bandwidth);
        peerman->FinalizeNode(config, peer);
    }

    // 2. Multi-layer Snowstorm frozen prefix search:
    //    Create 3 successive frozen cuts (layer1 -> layer2 -> layer3) on
    //    tip_hash while an extra unfrozen tx sits in the live mempool so
    //    the speculative overlay does not match any of the 3 cuts.
    FastRandomContext rng(uint256{0x55});
    CTransactionRef tx1 = MakeNonCoinbaseTx(rng, 0x11);
    CTransactionRef tx2 = MakeNonCoinbaseTx(rng, 0x22);
    CTransactionRef tx3 = MakeNonCoinbaseTx(rng, 0x33);
    CTransactionRef tx_unfrozen = MakeNonCoinbaseTx(rng, 0x44);

    auto layer1 = std::make_shared<TemplateLayer>();
    layer1->batch = {tx1};
    layer1->cumulative_size = 1;

    auto layer2 = std::make_shared<TemplateLayer>();
    layer2->prev = layer1;
    layer2->batch = {tx2};
    layer2->cumulative_size = 2;

    auto layer3 = std::make_shared<TemplateLayer>();
    layer3->prev = layer2;
    layer3->batch = {tx3};
    layer3->cumulative_size = 3;
    policy_raw->latest_head = layer3;

    {
        LOCK2(cs_main, mempool.cs);
        TestMemPoolEntryHelper entry;
        for (const auto &tx : {tx1, tx2, tx3, tx_unfrozen}) {
            mempool.addUnchecked(entry.FromTx(tx));
        }
    }

    CMutableTransaction cb;
    cb.nVersion = 2;
    cb.vin.resize(1);
    cb.vin[0].prevout = COutPoint();
    cb.vin[0].scriptSig = CScript() << (tip_height + 1) << OP_0;
    cb.vout.resize(1);
    cb.vout[0].nValue = 1000 * SATOSHI;
    cb.vout[0].scriptPubKey = CScript() << OP_TRUE;
    CTransactionRef cb_ref = MakeTransactionRef(cb);

    auto verify_cut = [&](const std::vector<CTransactionRef> &expected_txs) {
        CBlockHeader hdr;
        hdr.hashPrevBlock = tip_hash;
        hdr.nHeight = tip_height + 1;
        hdr.nBits = 0x207fffff;
        const uint256 sub_root = ComputeScopedMerklixRoot(expected_txs);
        lotus::v2::Hash sub_hash{};
        std::memcpy(sub_hash.data(), sub_root.begin(), 32);
        hdr.hashMerkleRoot =
            lotus::v2::net::ComputeV2TxRootFromSubtreeA(*cb_ref, sub_hash);

        const uint64_t before = handler->GetStats().sealedheader_overlay_fastpath;
        auto rebuilt = handler->MatchCandidateOverlay(hdr, cb_ref,
                                                      /*include_mempool=*/false);
        BOOST_REQUIRE(rebuilt != nullptr);
        BOOST_CHECK_EQUAL(rebuilt->vtx.size(), 1U + expected_txs.size());
        BOOST_CHECK_EQUAL(rebuilt->vtx[0]->GetId(), cb_ref->GetId());
        BOOST_CHECK_EQUAL(handler->GetStats().sealedheader_overlay_fastpath,
                          before + 1);
    };

    // Match oldest cut (layer1), middle cut (layer2), and newest cut (layer3).
    verify_cut({tx1});
    verify_cut({tx1, tx2});
    verify_cut({tx1, tx2, tx3});
    // Repeat to exercise the cached SubtreeARoot fast path.
    verify_cut({tx1, tx2});
}

BOOST_AUTO_TEST_CASE(block_relay_tracker) {
    using Part = BlockRelayTracker::Part;
    BlockRelayTracker tracker;
    const auto t0{std::chrono::steady_clock::time_point{} + 1s};
    const BlockHash a{uint256{1}}, b{uint256{2}};
    // Untracked: nothing is kept
    tracker.AddPart(a, Part::COMPACT, 100);
    BOOST_CHECK(!tracker.Connected(a, t0));
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);

    tracker.Start(a, /*source=*/6, t0, /*bytes=*/120, /*block_size=*/5000);
    // A second header: its bytes count, the first outcome stays
    tracker.Start(a, /*source=*/7, t0 + 1s, 120, 5000);
    tracker.AddPart(a, Part::COMPACT, 300);
    tracker.AddMissing(a, 2);
    tracker.AddPart(a, Part::TXNS, 400);
    tracker.AddPart(b, Part::FULL, 9999);
    const auto done{tracker.Connected(a, t0 + 3s)};
    BOOST_REQUIRE(done);
    BOOST_CHECK_EQUAL(done->source, 6U);
    BOOST_CHECK(done->elapsed == std::chrono::seconds{3});
    BOOST_CHECK_EQUAL(done->bytes, 120U + 120U + 300U + 400U);
    BOOST_CHECK_EQUAL(done->block_size, 5000U);
    BOOST_CHECK(done->compact && done->txns && !done->full);
    BOOST_CHECK_EQUAL(done->missing, 2U);
    // Forgotten once connected
    BOOST_CHECK(!tracker.Connected(a, t0 + 4s));
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);

    // Bounded: the oldest goes first
    for (size_t i = 0; i < BlockRelayTracker::MAX_BLOCKS + 1; ++i) {
        tracker.Start(BlockHash{uint256{uint8_t(10 + i)}}, 0, t0, 1, 1);
    }
    BOOST_CHECK_EQUAL(tracker.Size(), BlockRelayTracker::MAX_BLOCKS);
    BOOST_CHECK(!tracker.Connected(BlockHash{uint256{uint8_t(10)}}, t0));
    BOOST_CHECK(tracker.Connected(BlockHash{uint256{uint8_t(11)}}, t0));
}

BOOST_AUTO_TEST_CASE(only_a_real_store_failure_while_serving_stops_the_node) {
    m_node.notifications->m_shutdown_on_fatal_error = false;
    lotus::v2::net::StopServingOnTreeStoreFailure(
        *m_node.notifications,
        lotus::v2::UtxoTreeStaleReadError("the tree read is old"),
        "getutxoshard");
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_SUCCESS);
    lotus::v2::net::StopServingOnTreeStoreFailure(
        *m_node.notifications, lotus::v2::UtxoTreeStoreError("a node is missing"),
        "getutxoshard");
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_FAILURE);
    m_node.exit_status.store(EXIT_SUCCESS);
    SetMiscWarning(Untranslated(""));
}

BOOST_AUTO_TEST_SUITE_END()
