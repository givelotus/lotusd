// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Golden values pinned before the legacy bridge (T1) changes transaction
// formats. Later commits change these only where their plan says so, and
// say why in the test that changes.

#include <chainparams.h>
#include <coins.h>
#include <hash.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <util/strencodings.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(t1_baseline_tests, BasicTestingSetup)

namespace {
/** A pure v7 transaction: one OP_TRUE spend, one V0-leaf output. */
lotus::v2::Transaction PureV7Fixture() {
    lotus::v2::Transaction tx;
    tx.lock = 0;
    lotus::v2::Input in;
    in.prev_txid.fill(0x11);
    in.prev_index = 3;
    in.sequence = 0xffffffff;
    in.flags = 1;
    in.witnesses.push_back({{0x4e}, {}, {}});
    tx.inputs.push_back(in);
    lotus::v2::Output out;
    out.value = 12345;
    out.branches.push_back(lotus::v2::BranchLeaf(std::vector<uint8_t>{0x4e}));
    out.paths.push_back({0});
    tx.outputs.push_back(out);
    return tx;
}

/** A legacy (eCash-format) version 2 P2PKH spend. */
CMutableTransaction LegacyFixture() {
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.emplace_back(
        COutPoint(TxId(NumericUint256S("0000000000000000000000000000000000000000000"
                                "000000000000000000001")),
                  1),
        CScript() << std::vector<uint8_t>(72, 0x30)
                  << std::vector<uint8_t>(33, 0x02),
        0xfffffffe);
    mtx.vout.emplace_back(
        int64_t(4'999'000'000) * SATOSHI,
        CScript() << OP_DUP << OP_HASH160 << std::vector<uint8_t>(20, 0xab)
                  << OP_EQUALVERIFY << OP_CHECKSIG);
    mtx.nLockTime = 100;
    return mtx;
}

const std::string kLegacyBytes =
    "0200000001010000000000000000000000000000000000000000000000000000000000"
    "0000010000006b48303030303030303030303030303030303030303030303030303030"
    "3030303030303030303030303030303030303030303030303030303030303030303030"
    "3030303030303030303021020202020202020202020202020202020202020202020202"
    "020202020202020202feffffff01c0aff629010000001976a914ababababababababab"
    "ababababababababababab88ac64000000";

std::string LegacyBytes(const CMutableTransaction &mtx) {
    // The eCash grammar, written field by field so this does not depend on
    // the transaction serializer under test.
    DataStream s{};
    s << mtx.nVersion;
    WriteCompactSize(s, mtx.vin.size());
    for (const CTxIn &in : mtx.vin) s << in.prevout << in.scriptSig << in.nSequence;
    WriteCompactSize(s, mtx.vout.size());
    for (const CTxOut &out : mtx.vout) s << out.nValue << out.scriptPubKey;
    s << mtx.nLockTime;
    return HexStr(s);
}
} // namespace

BOOST_AUTO_TEST_CASE(regtest_genesis) {
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    const CBlock &genesis = params->GenesisBlock();
    // A block id commits to its network's chain id.
    const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
    BOOST_TEST_MESSAGE("regtest genesis " << genesis.GetHash().GetHex()
                                          << " merkle "
                                          << genesis.hashMerkleRoot.GetHex());
    // The coinbase is a version 7 transaction whose only output is a burn
    // over the classic genesis script.
    BOOST_CHECK_EQUAL(genesis.GetHash().GetHex(), "fe7a9139937396ffbc37b1fdf51b58a37460d23c1dce73dc6f0a1fd031af7419");
    BOOST_CHECK_EQUAL(genesis.hashMerkleRoot.GetHex(), "6b15cfe4630e9efc6c2bfcbc584c1f1a635a69500204fc4d3293bd11a1ed6bd8");
}

BOOST_AUTO_TEST_CASE(placeholder_genesis_wires) {
    // The temporary genesis blocks predate the RPC display change. These
    // vectors reconstruct their original wire bytes, including the V1
    // anchor as it was decoded before the change.
    struct Fixture {
        ChainType chain;
        const char *anchor;
        const char *coinbase_id;
        const char *coinbase_hash;
        const char *block_id;
        const char *wire_hash;
    };
    const Fixture fixtures[] = {
        {ChainType::MAIN,
         "70f458d989ac4e4bd1d51fdd4a84e683e14d3d9d917eee58de0cbc0a00000000",
         "06044233cdc50df24700416f5120028e22e0a215bd7a56f4dea90cfa98f92acd",
         "f1d0c47ee1e7cdf9d1bfbe7921e03d80003fa46d808c36f55b1008a8016a621e",
         "4460bed52366538fefcd88b1999f19e44f391f062710b4211eb5e7e796efd390",
         "4e9694de5feb257e98203fd4d582ec5c506dbfe907fe013e88a6315bc567ee8e"},
        {ChainType::TESTNET,
         "d1baa78cd198970614a77a8e026b7e0da1cd9a4bd2e9aa33966c0a0800000000",
         "3d8ab34b7d2c24272fdeb0dda576f3639f267f2fbe81696b489d90ae8638d1c0",
         "d37c58cbf7c41325fc436ea738e1e9c85d99bd27294888f1ed95316728376082",
         "ca975b1bc94f0fe562e328c72afc71db85d0806031e0e88edcb1a2f7655677e8",
         "d76f5850d9aa8c4d57b732975948e0c3f0fc7453b9f1d8ff6757f9ed769cbd32"},
    };
    constexpr char LEGACY_TX_ID[] =
        "aab0549a364feb0ed0cf49eaea8fc7b2d1dcaad866e76f4e1a18b11e2bfd46dd";

    for (const auto &fixture : fixtures) {
        const auto params = CreateChainParams(*m_node.args, fixture.chain);
        const ScopedV2ChainId scoped_chain_id(params->V2ChainId());
        const auto &genesis = params->GenesisBlock();
        BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 2);
        BOOST_REQUIRE_EQUAL(genesis.vtx[0]->vin.size(), 1);
        const auto &coinbase_data = genesis.vtx[0]->vin[0].vCoinbaseData;
        BOOST_REQUIRE_GE(coinbase_data.size(), 33);
        BOOST_CHECK_EQUAL(coinbase_data[coinbase_data.size() - 33], 32);
        BOOST_CHECK_EQUAL(HexStr(Span{coinbase_data}.last(32)), fixture.anchor);
        BOOST_CHECK_EQUAL(genesis.vtx[0]->GetId().GetHex(), fixture.coinbase_id);
        BOOST_CHECK_EQUAL(genesis.vtx[0]->GetHash().GetHex(), fixture.coinbase_hash);
        BOOST_CHECK_EQUAL(genesis.vtx[1]->GetId().GetHex(), LEGACY_TX_ID);
        BOOST_CHECK_EQUAL(genesis.vtx[1]->GetHash().GetHex(), LEGACY_TX_ID);
        BOOST_CHECK_EQUAL(genesis.GetHash().GetHex(), fixture.block_id);

        DataStream wire{};
        wire << genesis;
        BOOST_CHECK_EQUAL(Hash(wire).GetHex(), fixture.wire_hash);
    }
}

BOOST_AUTO_TEST_CASE(pure_v7_identities) {
    const CTransaction tx(CMutableTransaction::FromV2Transaction(PureV7Fixture()));
    BOOST_TEST_MESSAGE("v7 txid " << tx.GetId().GetHex() << " txhash "
                                  << tx.GetHash().GetHex());
    BOOST_CHECK_EQUAL(tx.GetId().GetHex(), "42e4f9611b51be20b5f8e839066fa5c6cc74faedc4f6a5569a533fb3a6c422de");
    BOOST_CHECK_EQUAL(tx.GetHash().GetHex(), "8c342cc5f377479f626174df6bbfd44f1289457d64990cd8b59c2f9c11a19e8c");
}

BOOST_AUTO_TEST_CASE(legacy_serialization_and_sha256d) {
    const CMutableTransaction mtx = LegacyFixture();
    const std::string bytes = LegacyBytes(mtx);
    const uint256 sha256d = Hash(ParseHex(bytes));
    BOOST_TEST_MESSAGE("legacy bytes " << bytes << " sha256d "
                                       << sha256d.GetHex());
    BOOST_CHECK_EQUAL(bytes, kLegacyBytes);
    // The node writes a version 2 transaction in the same grammar.
    DataStream node_bytes{};
    node_bytes << mtx;
    BOOST_CHECK_EQUAL(HexStr(node_bytes), kLegacyBytes);
    BOOST_CHECK_EQUAL(sha256d.GetHex(), "68c332d5dda1ddd21a6950f1717a241a541d656b4a8822c1240dc41edf06971a");
}

BOOST_AUTO_TEST_CASE(legacy_state_coin_encoding) {
    lotus::v2::Coin coin;
    coin.outpoint.tx_id.fill(0x22);
    coin.outpoint.index = 1;
    coin.output.value = 5000;
    const CMutableTransaction mtx = LegacyFixture();
    coin.output.legacy_script.emplace(mtx.vout[0].scriptPubKey.begin(),
                                      mtx.vout[0].scriptPubKey.end());
    coin.creation_height = 7;
    coin.creation_parent_mtp = 1'700'000'000;
    coin.coinbase = true;
    std::vector<uint8_t> encoded;
    BOOST_REQUIRE(lotus::v2::EncodeCoin(coin, encoded));
    BOOST_TEST_MESSAGE("legacy state coin " << HexStr(encoded));
    // The record ends with the coin provenance trailer of this stack's coin
    // format (native_coin_provenance_tests).
    BOOST_CHECK_EQUAL(HexStr(encoded), "222222222222222222222222222222222222222222222222222222222222222201000000238088130000000000001976a914abababababababababababababababababababab88ac070000000000000000f15365000000000102000000000000000007cd400100000000");
}

BOOST_AUTO_TEST_CASE(coin_serialization) {
    const CMutableTransaction mtx = LegacyFixture();
    const Coin coin(mtx.vout[0], 4096, true);
    DataStream s{};
    s << coin;
    BOOST_TEST_MESSAGE("coin " << HexStr(s));
    // This stack's coins-database record: format magic, the compressed
    // height/coinbase code and output, then the coin provenance fields.
    BOOST_CHECK_EQUAL(HexStr(s), "58504932bf0181de4500abababababababababababababababababababab000000000000000000dd400100000000");
}

BOOST_AUTO_TEST_SUITE_END()
