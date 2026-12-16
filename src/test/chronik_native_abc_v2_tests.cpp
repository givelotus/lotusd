// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Lotus V2 node input of the native V2 service (V2 tier): the node block
// conversion (port of bridge_v2_native_block) and the service's chain
// lifecycle (port of the V2 parts of chronik-lib bridge.rs).

#include <hosts/abc/abc_host.h>
#include <hosts/abc/abc_v2.h>

#include <chronik/native/http.h>
#include <chronik/native/proto.h>
#include <chronik/native/types.h>
#include <ext/lotus_v2/db/branch.h>
#include <ext/lotus_v2/service/service.h>

#include <chainparams.h>
#include <crypto/sha256.h>
#include <lotus_v2/header.h>
#include <node/blockstorage.h>
#include <primitives/v2_outputs.h>
#include <streams.h>
#include <util/strencodings.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <filesystem>

namespace cn = chronik::native;
namespace ffi = chronik::native::lotus_v2::ffi;

namespace {

ffi::Bytes32 Bytes(const uint256 &h) {
    ffi::Bytes32 out;
    std::memcpy(out.data(), h.begin(), 32);
    return out;
}

ffi::Anchor AnchorOf(const CBlockIndex &bindex) {
    return ffi::Anchor{.block_id = Bytes(bindex.GetBlockHash()),
                       .height = uint64_t(bindex.nHeight)};
}

const CBlockIndex &Tip(ChainstateManager &chainman) {
    return *WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
}

/** The core's Block of an index: only its info drives the V2 extension. */
cn::Block InfoBlock(const CBlockIndex &bindex) {
    cn::Block block;
    std::memcpy(block.info.hash.b.data(), bindex.GetBlockHash().begin(), 32);
    block.info.height = bindex.nHeight;
    return block;
}

} // namespace

BOOST_AUTO_TEST_SUITE(chronik_native_abc_v2_tests)

BOOST_FIXTURE_TEST_CASE(test_legacy_facts_preserve_wire_and_coin_kind,
                        BasicTestingSetup) {
    for (int version : {1, 2}) {
        CMutableTransaction mtx;
        mtx.nVersion = version;
        mtx.nLockTime = 123;
        mtx.vin.emplace_back(COutPoint(::TxId(uint256::ONE), 5),
                             CScript() << OP_1, 0x80000001);
        mtx.vout.emplace_back(123 * SATOSHI,
                              CScript() << OP_DUP << OP_HASH160
                                        << std::vector<uint8_t>(20, 7)
                                        << OP_EQUALVERIFY << OP_CHECKSIG);
        const CTransaction ctx(mtx);
        DataStream ss;
        ss << ctx;
        const auto raw = MakeUCharSpan(ss);
        const auto tx = cn::abc::ConvertV2NativeTx(ctx, false, 2, 3, 4, raw);
        BOOST_CHECK(tx.txid == Bytes(ctx.GetId()));
        BOOST_CHECK(tx.txhash == Bytes(ctx.GetHash()));
        BOOST_CHECK_EQUAL_COLLECTIONS(tx.wire.begin(), tx.wire.end(),
                                      raw.begin(), raw.end());
        BOOST_REQUIRE_EQUAL(tx.full_inputs.size(), 1);
        BOOST_CHECK_EQUAL(tx.full_inputs[0].flags, 4);
        BOOST_CHECK_EQUAL(tx.full_inputs[0].sequence, 0x80000001);
        BOOST_CHECK(tx.full_inputs[0].witnesses.empty());
        BOOST_REQUIRE_EQUAL(tx.inputs.size(), 1);
        BOOST_REQUIRE_EQUAL(tx.outputs.size(), 1);
        const auto output = cn::lotus_v2::Output::Decode(tx.outputs[0].wire);
        BOOST_REQUIRE(output);
        BOOST_REQUIRE(output->legacy_script);
        BOOST_CHECK(output->branches.empty());
        BOOST_CHECK_EQUAL_COLLECTIONS(
            output->legacy_script->begin(), output->legacy_script->end(),
            mtx.vout[0].scriptPubKey.begin(), mtx.vout[0].scriptPubKey.end());
    }
}

BOOST_FIXTURE_TEST_CASE(test_mainnet_genesis_v2_conversion_no_prevout,
                        BasicTestingSetup) {
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const CBlock &genesis = params->GenesisBlock();
    const BlockHash genesis_hash = genesis.GetHash();

    DataStream stream{};
    stream << genesis;
    const auto raw = MakeUCharSpan(stream);

    CBlockIndex bindex(genesis);
    bindex.phashBlock = &genesis_hash;
    bindex.pprev = nullptr;
    bindex.nHeight = 0;
    bindex.nTx = uint32_t(genesis.vtx.size());
    {
        LOCK(::cs_main);
        bindex.nFile = 0;
        bindex.nDataPos = 0;
    }

    const ffi::NativeBlock native =
        cn::abc::ConvertV2NativeBlock(genesis, bindex, raw);
    BOOST_REQUIRE_EQUAL(native.transactions.size(), 2U);

    // Tx 0: version 7 coinbase paying 50 coins.
    const ffi::NativeTx &cb = native.transactions[0];
    BOOST_CHECK(cb.txid == Bytes(genesis.vtx[0]->GetId()));
    BOOST_CHECK(cb.inputs.empty());
    BOOST_REQUIRE_EQUAL(cb.full_inputs.size(), 1U);
    BOOST_CHECK_EQUAL(cb.full_inputs[0].flags, 2);
    BOOST_REQUIRE_EQUAL(cb.outputs.size(), 1U);

    // Tx 1: version 1 symbolic spend of Bitcoin's genesis coinbase, treated as
    // having no prevout (flags = 5, empty spends).
    const ffi::NativeTx &ret = native.transactions[1];
    BOOST_CHECK(ret.txid == Bytes(genesis.vtx[1]->GetId()));
    BOOST_CHECK(ret.inputs.empty());
    BOOST_REQUIRE_EQUAL(ret.full_inputs.size(), 1U);
    BOOST_CHECK_EQUAL(ret.full_inputs[0].flags, 5);
    BOOST_REQUIRE_EQUAL(ret.outputs.size(), 1U);
    const auto out = cn::lotus_v2::Output::Decode(ret.outputs[0].wire);
    BOOST_REQUIRE(out);
    BOOST_CHECK(out->legacy_script.has_value());
    BOOST_CHECK_EQUAL(out->value, uint64_t(50 * COIN / SATOSHI));
}

BOOST_FIXTURE_TEST_CASE(test_mainnet_genesis_excluded_from_spendable_utxos,
                        BasicTestingSetup) {
    const auto params = CreateChainParams(ArgsManager{}, ChainType::MAIN);
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    const CBlock &genesis = params->GenesisBlock();
    const BlockHash genesis_hash = genesis.GetHash();

    DataStream stream{};
    stream << genesis;
    const auto raw = MakeUCharSpan(stream);

    CBlockIndex bindex(genesis);
    bindex.phashBlock = &genesis_hash;
    bindex.pprev = nullptr;
    bindex.nHeight = 0;
    bindex.nTx = uint32_t(genesis.vtx.size());
    {
        LOCK(::cs_main);
        bindex.nFile = 0;
        bindex.nDataPos = 0;
    }

    const ffi::NativeBlock native =
        cn::abc::ConvertV2NativeBlock(genesis, bindex, raw);
    BOOST_REQUIRE_EQUAL(native.transactions.size(), 2U);

    ffi::Binding binding{};
    binding.genesis = Bytes(genesis_hash);
    binding.profile = Bytes(uint256::ONE);
    auto sha256 = [](std::span<const uint8_t> data, uint8_t out[32]) {
        CSHA256().Write(data.data(), data.size()).Finalize(out);
    };

    const std::filesystem::path dir = m_path_root / "v2-mainnet-genesis";
    const uint64_t block_bytes = 32 * 1024 * 1024;
    const cn::lotus_v2::Bounds bounds(block_bytes);
    const ffi::ServiceLimits limits{
        .block_bytes = block_bytes,
        .transactions = bounds.Transactions(),
        .changes = bounds.Changes(),
        .roots = 256,
        .clauses = cn::lotus_v2::MAX_OUTPUT_BRANCHES,
        .page_size = 1000,
        .posting_reads = 65536,
        .work = 131072,
        .response_bytes = 1024 * 1024,
    };
    auto service = cn::lotus_v2::V2Service::Open(
        dir.string(), binding, /*fresh=*/true, limits, sha256);
    service->InitializeGenesis(native);
    service->PublishAuthority(native.anchor);

    const cn::lotus_v2::TxId cb_txid{
        cn::lotus_v2::Hash32{Bytes(genesis.vtx[0]->GetId())}};
    const cn::lotus_v2::TxId ret_txid{
        cn::lotus_v2::Hash32{Bytes(genesis.vtx[1]->GetId())}};
    const cn::lotus_v2::OutPoint cb_op{cb_txid, 0};
    const cn::lotus_v2::OutPoint ret_op{ret_txid, 0};

    // Full block data, transaction history, and output records remain
    // queryable so the explorer displays genesis and both transactions.
    const auto db = service->SharedDatabase();
    {
        const cn::lotus_v2::ReadSnapshot snap = db->db.Snapshot();
        const auto blk = snap.ExplorerBlockAtHeight(0);
        BOOST_REQUIRE(blk);
        BOOST_CHECK_EQUAL(blk->tx_count, 2U);
        BOOST_CHECK(snap.ExplorerTx(cb_txid).has_value());
        BOOST_CHECK(snap.ExplorerTx(ret_txid).has_value());
        BOOST_REQUIRE(snap.GetOutput(cb_op).has_value());
        BOOST_REQUIRE(snap.GetOutput(ret_op).has_value());

        // Spendable UTXO lookups must exclude both symbolic genesis outputs.
        BOOST_CHECK(!snap.Utxo(cb_op).has_value());
        BOOST_CHECK(!snap.Utxo(ret_op).has_value());
    }

    // Branch history keeps the symbolic coinbase output, while spendable
    // branch UTXOs exclude it.
    const auto cb_out =
        cn::lotus_v2::Output::Decode(native.transactions[0].outputs[0].wire);
    BOOST_REQUIRE(cb_out);
    BOOST_REQUIRE_EQUAL(cb_out->branches.size(), 1U);

    ffi::BranchRequest hist_req{};
    hist_req.any_branch = {ffi::Root{cb_out->branches[0].b}};
    hist_req.utxos = false;
    hist_req.cursor = cn::lotus_v2::EmptyContinuation();
    const ffi::BranchPage hist_page = service->QueryBranches(hist_req);
    BOOST_CHECK_EQUAL(hist_page.matches.size(), 1U);

    ffi::BranchRequest utxo_req = hist_req;
    utxo_req.utxos = true;
    const ffi::BranchPage utxo_page = service->QueryBranches(utxo_req);
    BOOST_CHECK_EQUAL(utxo_page.matches.size(), 0U);
}

BOOST_FIXTURE_TEST_CASE(test_v2_native_block_conversion, TestChain100Setup) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const CBlockIndex &tip = Tip(chainman);
    for (const CBlockIndex *bindex : {&tip, tip.GetAncestor(0)}) {
        CBlock block;
        BOOST_REQUIRE(chainman.m_blockman.ReadBlock(block, *bindex));
        std::vector<uint8_t> raw;
        BOOST_REQUIRE(chainman.m_blockman.ReadRawBlock(
            raw, WITH_LOCK(::cs_main, return FlatFilePos(bindex->nFile,
                                                         bindex->nDataPos))));
        const ffi::NativeBlock native =
            cn::abc::ConvertV2NativeBlock(block, *bindex, raw);
        // The header is the block's own.
        BOOST_CHECK(std::equal(native.header_wire.begin(),
                               native.header_wire.end(), raw.begin()));
        BOOST_CHECK(native.anchor == AnchorOf(*bindex));
        if (bindex->nHeight == 0) {
            BOOST_CHECK(native.parent == native.anchor);
            BOOST_CHECK(std::all_of(native.header_wire.begin(),
                                    native.header_wire.begin() + 32,
                                    [](uint8_t b) { return b == 0; }));
        } else {
            BOOST_CHECK(native.parent == AnchorOf(*bindex->pprev));
            BOOST_CHECK(std::equal(native.parent.block_id.begin(),
                                   native.parent.block_id.end(),
                                   native.header_wire.begin()));
        }
        uint64_t height = 0;
        for (size_t i = 0; i < 8; ++i) {
            height |= uint64_t(native.header_wire[62 + i]) << (8 * i);
        }
        BOOST_CHECK_EQUAL(height, uint64_t(bindex->nHeight));
        BOOST_REQUIRE_EQUAL(native.transactions.size(), block.vtx.size());
        for (size_t n = 0; n < block.vtx.size(); ++n) {
            const ffi::NativeTx &tx = native.transactions[n];
            BOOST_CHECK(tx.txid == Bytes(block.vtx[n]->GetId()));
            BOOST_CHECK(tx.txhash == Bytes(block.vtx[n]->GetHash()));
            BOOST_CHECK_EQUAL(tx.index, n);
            BOOST_CHECK_EQUAL(tx.outputs.size(), block.vtx[n]->vout.size());
            BOOST_CHECK(!tx.wire.empty());
        }
        // The coinbase input spends nothing, and is shown as mined.
        const ffi::NativeTx &cb = native.transactions[0];
        BOOST_REQUIRE_EQUAL(cb.full_inputs.size(), 1u);
        if (block.vtx[0]->nVersion == 7) {
            const CTxIn &in = block.vtx[0]->vin[0];
            BOOST_CHECK(std::equal(cb.full_inputs[0].prev_txid.begin(),
                                   cb.full_inputs[0].prev_txid.end(),
                                   in.prevout.GetTxId().begin()));
            BOOST_CHECK_EQUAL(cb.full_inputs[0].prev_index,
                              in.prevout.GetN());
        }
        BOOST_CHECK_EQUAL(cb.full_inputs[0].flags,
                          block.vtx[0]->nVersion == 7 ? 2 : 5);
        BOOST_CHECK(cb.inputs.empty());
        BOOST_CHECK_EQUAL(cb.lock, 0u);
    }
}

namespace {
CMutableTransaction V7Coinbase(const std::vector<uint8_t> &data) {
    CMutableTransaction mtx;
    mtx.nVersion = 7;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(::TxId(uint256::ONE), 7);
    mtx.vin[0].nFlags = 2;
    mtx.vin[0].fHasCoinbaseData = !data.empty();
    mtx.vin[0].vCoinbaseData = data;
    lotus::v2::Output out;
    out.value = 5;
    out.branches = {lotus::v2::Hash32{}};
    out.paths = {{0}};
    mtx.vout.push_back(CTxOut::FromV2Output(out));
    return mtx;
}
} // namespace

// A coinbase is indexed as it is: its parent id and height, its coinbase
// data (none, or the most the codec allows, 8192 bytes) and its bytes.
// Bytes that are not the transaction's, or do not parse, are an error that
// names the transaction.
BOOST_FIXTURE_TEST_CASE(test_v2_tx_is_its_own_bytes, BasicTestingSetup) {
    for (const size_t size : {size_t(0), size_t(3), size_t(8192)}) {
        const CTransaction ctx(V7Coinbase(std::vector<uint8_t>(size, 0x5a)));
        DataStream ss;
        ss << ctx;
        const auto raw = MakeUCharSpan(ss);
        const auto tx = cn::abc::ConvertV2NativeTx(ctx, true, 0, 0, 0, raw);
        BOOST_CHECK(tx.txid == Bytes(ctx.GetId()));
        BOOST_CHECK_EQUAL_COLLECTIONS(tx.wire.begin(), tx.wire.end(),
                                      raw.begin(), raw.end());
        BOOST_REQUIRE_EQUAL(tx.full_inputs.size(), 1u);
        const auto &in = tx.full_inputs[0];
        BOOST_CHECK(in.prev_txid == Bytes(uint256::ONE));
        BOOST_CHECK_EQUAL(in.prev_index, 7u);
        BOOST_CHECK_EQUAL(in.sequence, 0xffffffffu);
        BOOST_CHECK_EQUAL(in.has_coinbase_data, size > 0);
        if (size > 0) {
            BOOST_CHECK_EQUAL(in.coinbase_data.length, size);
            BOOST_CHECK(std::all_of(raw.begin() + in.coinbase_data.offset,
                                    raw.begin() + in.coinbase_data.offset +
                                        size,
                                    [](uint8_t b) { return b == 0x5a; }));
        }
        BOOST_REQUIRE_EQUAL(tx.outputs.size(), 1u);
        BOOST_CHECK(std::equal(tx.outputs[0].wire.begin(),
                               tx.outputs[0].wire.end(),
                               raw.end() - tx.outputs[0].wire.size()));
    }
    const CTransaction ctx(V7Coinbase({1, 2, 3}));
    const CTransaction other(V7Coinbase({1, 2, 4}));
    DataStream ss;
    ss << other;
    const auto names_it = [&](const std::runtime_error &e) {
        return std::string(e.what()).find(ctx.GetId().GetHex()) !=
               std::string::npos;
    };
    BOOST_CHECK_EXCEPTION(
        cn::abc::ConvertV2NativeTx(ctx, true, 0, 0, 0, MakeUCharSpan(ss)),
        std::runtime_error, names_it);
    const std::vector<uint8_t> junk{7, 0, 0, 0};
    BOOST_CHECK_EXCEPTION(cn::abc::ConvertV2NativeTx(ctx, true, 0, 0, 0, junk),
                          std::runtime_error, names_it);
}

BOOST_FIXTURE_TEST_CASE(test_v2_service_lifecycle, TestChain100Setup) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const cn::abc::AbcHost host(m_node, cn::HostCapabilities{});
    const std::filesystem::path indexes = m_path_root / "indexes";
    const std::filesystem::path v2_dir = indexes / "chronik" / "branch_index";

    cn::abc::AbcV2ServiceExtension ext(m_node, host);
    BOOST_CHECK(ext.TxnMode() == cn::Extension::Txn::OwnEnv);
    ext.Open(indexes, /*wipe=*/false);
    BOOST_CHECK(std::filesystem::is_regular_file(v2_dir / "mdbx.dat"));
    BOOST_REQUIRE(ext.Service());
    BOOST_CHECK(!ext.Service()->Checkpoint());

    // Resync replays the active chain from genesis.
    ext.Resync();
    const CBlockIndex &tip100 = Tip(chainman);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip100));

    // Disconnect expects the checkpoint's block; Connect reads it back.
    ext.Disconnect(InfoBlock(tip100), nullptr);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(*tip100.pprev));
    ext.Connect(InfoBlock(tip100), nullptr);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip100));
    // A disconnect of a block that is not the checkpoint is ignored.
    ext.Disconnect(InfoBlock(*tip100.pprev), nullptr);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip100));

    // Reopening keeps the env; resync connects only the new block.
    ext.Close();
    BOOST_CHECK(!ext.Service());
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    const CBlockIndex &tip101 = Tip(chainman);
    BOOST_REQUIRE_EQUAL(tip101.nHeight, 101);
    ext.Open(indexes, /*wipe=*/false);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip100));
    ext.Resync();
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip101));

    // Resync rolls back checkpoints that left the active chain.
    ext.Disconnect(InfoBlock(tip101), nullptr);
    ext.Disconnect(InfoBlock(tip100), nullptr);
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(*tip100.pprev));
    ext.Resync();
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip101));

    // A wipe starts a fresh env.
    ext.Close();
    ext.Open(indexes, /*wipe=*/true);
    BOOST_CHECK(!ext.Service()->Checkpoint());
    ext.Resync();
    BOOST_CHECK(ext.Service()->Checkpoint() == AnchorOf(tip101));

    // A data file cut short is refused and left as it is. It is not taken
    // for a new index and written over.
    ext.Close();
    std::filesystem::resize_file(v2_dir / "mdbx.dat", 16);
    BOOST_CHECK_EXCEPTION(
        ext.Open(indexes, /*wipe=*/false), cn::ChronikError,
        [](const cn::ChronikError &e) {
            return std::string(e.what()).find("Truncated MDBX data file") !=
                   std::string::npos;
        });
    BOOST_CHECK(!ext.Service());
    BOOST_CHECK_EQUAL(std::filesystem::file_size(v2_dir / "mdbx.dat"), 16);
    // The operator's wipe replaces it.
    ext.Open(indexes, /*wipe=*/true);
    BOOST_CHECK(!ext.Service()->Checkpoint());
    ext.Close();
}

// The extension serves the unified bare-root confirmed-index routes over its
// current service (Protobuf default + canonical Proto3 JSON on Accept).
BOOST_FIXTURE_TEST_CASE(test_v2_service_routes, TestChain100Setup) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const cn::abc::AbcHost host(m_node, cn::HostCapabilities{});
    cn::abc::AbcV2ServiceExtension ext(m_node, host);
    cn::Router router;
    ext.RegisterRoutes(router, /*indexer=*/nullptr);
    auto get = [&](const std::string &path,
                   std::vector<cn::HttpHeader> headers = {}) {
        cn::HttpRequest req;
        req.method = "GET";
        req.path = path;
        req.headers = std::move(headers);
        return router.Handle(req);
    };
    auto body = [](const cn::HttpResponse &r) {
        return std::string(r.body.begin(), r.body.end());
    };
    // Legacy prefixes are absent.
    BOOST_CHECK_EQUAL(get("/v2/status").status, 404);
    BOOST_CHECK_EQUAL(get("/v2/explorer/v1/status").status, 404);
    // Not opened yet: unavailable.
    BOOST_CHECK_EQUAL(get("/status").status, 503);

    ext.Open(m_path_root / "indexes", /*wipe=*/false);
    ext.Resync();
    const CBlockIndex &tip = Tip(chainman);

    // Default binary Protobuf.
    const cn::HttpResponse status = get("/status");
    BOOST_CHECK_EQUAL(status.status, 200);
    BOOST_CHECK_EQUAL(status.ContentType(),
                      std::string(cn::CONTENT_TYPE_PROTOBUF));
    cn::proto::LotusStatusResponse status_pb;
    BOOST_REQUIRE(status_pb.ParseFromArray(status.body.data(),
                                           int(status.body.size())));
    BOOST_CHECK(status_pb.ready());
    BOOST_CHECK_EQUAL(status_pb.reason(), "ready");
    // The status carries the node's indexed fee rate.
    BOOST_CHECK(status_pb.has_fee_rate());
    BOOST_CHECK(host.GetIndexedFeeRate());

    const cn::HttpResponse block =
        get("/explorer/blocks/by-height/" + std::to_string(tip.nHeight));
    BOOST_CHECK_EQUAL(block.status, 200);
    BOOST_CHECK_EQUAL(block.ContentType(),
                      std::string(cn::CONTENT_TYPE_PROTOBUF));
    cn::proto::LotusBlockResponse block_pb;
    BOOST_REQUIRE(
        block_pb.ParseFromArray(block.body.data(), int(block.body.size())));
    BOOST_CHECK_EQUAL(block_pb.block().summary().height(), 100u);
    BOOST_CHECK_EQUAL(block_pb.block().summary().tx_count(), 1u);

    // Canonical Proto3 JSON via Accept: application/json.
    const cn::HttpResponse status_json =
        get("/status", {{"Accept", "application/json"}});
    BOOST_CHECK_EQUAL(status_json.status, 200);
    BOOST_CHECK_EQUAL(status_json.ContentType(),
                      std::string(cn::CONTENT_TYPE_JSON));
    BOOST_CHECK(body(status_json).find("\"ready\":true") != std::string::npos);
    BOOST_CHECK(body(status_json).find("\"reason\":\"ready\"") !=
                std::string::npos);

    ext.Close();
    BOOST_CHECK_EQUAL(get("/status").status, 503);
}

namespace {
// Regtest under the launch rule set, whose relay fee follows the subsidy
// index.
struct LaunchChain100Setup : public TestChain100Setup {
    LaunchChain100Setup()
        : TestChain100Setup(ChainType::REGTEST) {}
};
} // namespace

// GET /status publishes the node's relay fee rate with the height of the tip
// it was computed on, and follows the tip.
BOOST_FIXTURE_TEST_CASE(test_v2_status_fee_rate, LaunchChain100Setup) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const cn::abc::AbcHost host(m_node, cn::HostCapabilities{});
    cn::abc::AbcV2ServiceExtension ext(m_node, host);
    cn::Router router;
    ext.RegisterRoutes(router, /*indexer=*/nullptr);
    auto status = [&](std::vector<cn::HttpHeader> headers = {}) {
        cn::HttpRequest req;
        req.method = "GET";
        req.path = "/status";
        req.headers = std::move(headers);
        return router.Handle(req);
    };
    ext.Open(m_path_root / "indexes", /*wipe=*/false);
    ext.Resync();

    for (int round = 0; round < 2; ++round) {
        const V2IndexedFeeRate node_rate = WITH_LOCK(
            cs_main, return GetV2IndexedFeeRate(chainman.ActiveTip()));
        BOOST_CHECK_EQUAL(node_rate.height, 100 + round);
        BOOST_CHECK_GT(node_rate.atoms_per_kcu, 14'780U);
        BOOST_CHECK_LE(node_rate.atoms_per_kcu, 14'800U);

        const std::optional<cn::IndexedFeeRate> host_rate =
            host.GetIndexedFeeRate();
        BOOST_REQUIRE(host_rate);
        BOOST_CHECK_EQUAL(host_rate->atoms_per_kcu, node_rate.atoms_per_kcu);
        BOOST_CHECK_EQUAL(host_rate->height, uint64_t(node_rate.height));
        BOOST_CHECK_EQUAL(host_rate->floor_atoms_per_kcu,
                          node_rate.floor_atoms_per_kcu);

        const cn::HttpResponse response = status();
        BOOST_REQUIRE_EQUAL(response.status, 200);
        cn::proto::LotusStatusResponse pb;
        BOOST_REQUIRE(
            pb.ParseFromArray(response.body.data(), int(response.body.size())));
        BOOST_REQUIRE(pb.has_fee_rate());
        BOOST_CHECK_EQUAL(pb.fee_rate().atoms_per_kcu(),
                          node_rate.atoms_per_kcu);
        BOOST_CHECK_EQUAL(pb.fee_rate().height(), uint64_t(node_rate.height));
        // The floor rate of the same tip, which a transaction that removes
        // coins pays at least.
        BOOST_CHECK_EQUAL(pb.fee_rate().floor_atoms_per_kcu(),
                          node_rate.floor_atoms_per_kcu);
        BOOST_CHECK_GT(pb.fee_rate().floor_atoms_per_kcu(), 0U);
        // The block the quote prices: the tip it was read from.
        const BlockHash tip_hash =
            WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash());
        BOOST_CHECK(std::equal(host_rate->block_id.begin(),
                               host_rate->block_id.end(), tip_hash.begin()));
        BOOST_CHECK(pb.fee_rate().block_id() ==
                    std::string(tip_hash.begin(), tip_hash.end()));

        // The size limit of the next block is the node's own number.
        const lotus::v2::BlockSizeLimitInfo node_limit{
            WITH_LOCK(cs_main, return chainman.m_blockman.NextBlockSizeLimit(
                                   chainman.ActiveTip()))};
        BOOST_REQUIRE(pb.has_block_size_limit());
        BOOST_CHECK_EQUAL(pb.block_size_limit().limit(), node_limit.limit);
        BOOST_CHECK_EQUAL(pb.block_size_limit().median(), node_limit.median);
        BOOST_CHECK_EQUAL(pb.block_size_limit().window(),
                          node_limit.window_blocks);
        BOOST_CHECK_EQUAL(pb.block_size_limit().height(),
                          uint64_t(node_rate.height));
        BOOST_CHECK_EQUAL(node_limit.limit, 32'000'000U);

        const cn::HttpResponse json = status({{"Accept", "application/json"}});
        const std::string text(json.body.begin(), json.body.end());
        std::array<uint8_t, 32> tip_hash_rev{};
        std::reverse_copy(tip_hash.begin(), tip_hash.end(),
                          tip_hash_rev.begin());
        BOOST_CHECK(
            text.find(strprintf("\"fee_rate\":{\"atoms_per_kcu\":\"%d\","
                                "\"height\":\"%d\","
                                "\"floor_atoms_per_kcu\":\"%d\","
                                "\"block_id\":\"%s\"}",
                                node_rate.atoms_per_kcu, node_rate.height,
                                node_rate.floor_atoms_per_kcu,
                                EncodeBase64(tip_hash_rev))) !=
            std::string::npos);

        mineBlocks(1);
        ext.Resync();
    }
    ext.Close();
}

BOOST_FIXTURE_TEST_CASE(test_v2_decode_raw_tx, TestChain100Setup) {
    // validate-tx and broadcast checks decode a native V2 (v7) tx with the
    // node's decoding: its own inputs, outputs and txid, which differ per
    // tx (the legacy decoder sees no inputs or outputs in v7 bytes).
    const cn::abc::AbcHost host(m_node, cn::HostCapabilities{});
    std::vector<uint256> txids;
    for (const int64_t sats : {1000, 2000}) {
        CMutableTransaction mtx;
        mtx.nVersion = 7;
        mtx.nV2Lock = 0;
        mtx.vin = {CTxIn(COutPoint(m_coinbase_txns[0]->GetId(), 1),
                         CScript(), 0xffffffff)};
        mtx.vin[0].nFlags = 1;
        mtx.vin[0].nPathIndex = 0;
        lotus::v2::BranchWitness witness;
        witness.script = {V2_OP_TRUE};
        mtx.vin[0].vWitnesses = {witness};
        mtx.vout = {V0LeafOutput(sats * SATOSHI, CScript() << OP_TRUE)};
        const CTransaction tx(mtx);
        BOOST_REQUIRE_EQUAL(tx.nVersion, 7);
        DataStream ss{};
        ss << tx;
        const auto span = MakeUCharSpan(ss);
        const cn::Bytes raw(span.begin(), span.end());

        const cn::DecodedTx decoded = host.DecodeRawTx(raw);
        BOOST_REQUIRE_MESSAGE(decoded.ok, decoded.error);
        const cn::Tx expected = cn::abc::ConvertTx(
            false, tx, {::Coin(CTxOut(sats * SATOSHI, CScript()), 1, true)});
        BOOST_CHECK(std::equal(decoded.tx.txid.b.begin(),
                               decoded.tx.txid.b.end(), tx.GetId().begin()));
        BOOST_CHECK_EQUAL(decoded.tx.version, 7);
        BOOST_REQUIRE_EQUAL(decoded.tx.inputs.size(), 1u);
        BOOST_CHECK(decoded.tx.inputs[0].prev_out.txid ==
                    expected.inputs[0].prev_out.txid);
        BOOST_CHECK_EQUAL(decoded.tx.inputs[0].prev_out.out_idx, 1u);
        BOOST_CHECK(decoded.tx.inputs[0].script == expected.inputs[0].script);
        BOOST_CHECK_EQUAL(decoded.tx.inputs[0].sequence, 0xffffffffu);
        BOOST_CHECK(!decoded.tx.inputs[0].coin);
        BOOST_REQUIRE_EQUAL(decoded.tx.outputs.size(), 1u);
        BOOST_CHECK_EQUAL(decoded.tx.outputs[0].sats, sats);
        BOOST_CHECK(decoded.tx.outputs[0].script ==
                    expected.outputs[0].script);
        BOOST_CHECK_EQUAL(decoded.tx.locktime, tx.nLockTime);
        BOOST_CHECK_EQUAL(decoded.tx.wire_size, expected.wire_size);
        BOOST_CHECK(decoded.tx.raw == raw);

        // Looking up the spent coins keeps the txid.
        cn::Tx looked_up = decoded.tx;
        (void)host.LookupSpentCoins(looked_up);
        BOOST_CHECK(looked_up.txid == decoded.tx.txid);
        txids.push_back(tx.GetId());
    }
    BOOST_CHECK(txids[0] != txids[1]);
}

BOOST_AUTO_TEST_SUITE_END()
