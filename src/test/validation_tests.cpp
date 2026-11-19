// Copyright (c) 2011-2019 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <lotus_v2/mempool_overlay.h>
#include <validation.h>

#include <chainparams.h>
#include <common/system.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <hash.h>
#include <net.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/signals2/signal.hpp>
#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)

// The subsidy follows the parent's MonetaryState, not the height; regtest
// pays a flat 5,000 XPI and has no bootstrap reserve. Set A's issuance is
// checked against the reference in lotus_v2_network_profile_tests, and the
// 2^62-atom issuance bound replaces a supply cap.
BOOST_FIXTURE_TEST_CASE(block_subsidy_test, RegTestingSetup) {
    BOOST_CHECK(GetBlockSubsidy(nullptr) == Amount::zero());
    const CBlockIndex *tip =
        WITH_LOCK(cs_main, return m_node.chainman->ActiveTip());
    BOOST_REQUIRE(tip != nullptr);
    BOOST_CHECK(GetBlockSubsidy(tip) == 5000 * COIN);
    BOOST_CHECK(GetBlockSubsidy(lotus::v2::GetInitialV2MonetaryState()) ==
                5000 * COIN);
}

static CBlock makeLargeDummyBlock(const size_t num_tx) {
    CBlock block;
    block.vtx.reserve(num_tx);

    for (size_t i = 0; i < num_tx; i++) {
        block.vtx.push_back(MakeTransactionRef());
    }
    return block;
}

/**
 * Test that LoadExternalBlockFile works with the buffer size set below the
 * size of a large block. Currently, LoadExternalBlockFile has the buffer size
 * for BufferedFile set to 2 * MAX_TX_SIZE. Test with a value of
 * 10 * MAX_TX_SIZE.
 */
BOOST_AUTO_TEST_CASE(validation_load_external_block_file) {
    fs::path tmpfile_name = gArgs.GetDataDirNet() / "block.dat";

    FILE *fp = fopen(fs::PathToString(tmpfile_name).c_str(), "wb+");

    BOOST_CHECK(fp != nullptr);

    const CChainParams &chainparams = m_node.chainman->GetParams();

    // serialization format is:
    // message start magic, u64 size of block, block

    size_t nwritten = fwrite(std::begin(chainparams.DiskMagic()),
                             CMessageHeader::MESSAGE_START_SIZE, 1, fp);

    BOOST_CHECK_EQUAL(nwritten, 1UL);

    CTransaction empty_tx;
    size_t empty_tx_size = GetSerializeSize(empty_tx);

    size_t num_tx = (10 * MAX_TX_SIZE) / empty_tx_size;

    CBlock block = makeLargeDummyBlock(num_tx);

    BOOST_CHECK(GetSerializeSize(block) > 2 * MAX_TX_SIZE);

    const uint64_t size = GetSerializeSize(block);
    AutoFile outs{fp};
    outs << size;
    outs << block;

    BOOST_CHECK_NO_THROW(
        { m_node.chainman->LoadExternalBlockFile(outs, nullptr); });
}

//! Test retrieval of valid assumeutxo values.
BOOST_AUTO_TEST_CASE(test_assumeutxo) {
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);

    // These heights don't have assumeutxo configurations associated, per the
    // contents of chainparams.cpp.
    std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    for (auto empty : bad_heights) {
        const auto out = params->AssumeutxoForHeight(empty);
        BOOST_CHECK(!out);
    }

    const auto out110 = *params->AssumeutxoForHeight(110);
    BOOST_CHECK_EQUAL(
        out110.hash_serialized.ToString(),
        "9f41ce5346967a32a7f973fe7251a9b1c91bcab34ce946ab544f5a15b846b96b");
    BOOST_CHECK_EQUAL(out110.m_chain_tx_count, 111U);

    const auto by_hash = params->AssumeutxoForBlockhash(out110.blockhash);
    BOOST_REQUIRE(by_hash);
    const auto out110_2 = *by_hash;
    BOOST_CHECK_EQUAL(
        out110_2.hash_serialized.ToString(),
        "9f41ce5346967a32a7f973fe7251a9b1c91bcab34ce946ab544f5a15b846b96b");
    BOOST_CHECK_EQUAL(out110_2.m_chain_tx_count, 111U);
}

BOOST_AUTO_TEST_CASE(block_malleation) {
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock &block) {
        bool mutated{IsBlockMutated(block)};
        block.fChecked = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock &block) {
        return !is_mutated(block);
    };

    // Test utilities to create coinbase transactions
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(38);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the block's V2 transaction root.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(BlockMerkleRoot(block) != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block));

        // Block with two transactions is mutated if the merkle root does not
        // match the V2 transaction root.
        {
            block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
            BOOST_CHECK(is_mutated(block));
            block.hashMerkleRoot = BlockMerkleRoot(block);
            BOOST_CHECK(is_not_mutated(block));
        }

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            BOOST_CHECK(is_mutated(block));
            block.hashMerkleRoot = BlockMerkleRoot(block);
            BOOST_CHECK(is_mutated(block));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.nVersion = 1;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = BlockMerkleRoot(block);
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(block.vtx.back()) == 64);
        }
        BOOST_CHECK(is_not_mutated(block));
    }

    {
        // Test 64-byte non-coinbase transaction mutation detection. A legacy
        // transaction has version 1 or 2, so upstream's random versions
        // (ff204bd0, 8ae53c92, cdaf22d0) are replaced; the rest is upstream's.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "01000000000000000000"));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "02000000000000000000"));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(
            tx3,
            "010000000002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc1"
            "0032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06"));
        {
            // Verify that tx3 is 64 bytes in size.
            assert(GetSerializeSize(tx3) == 64);
        }

        CBlock block;
        block.vtx.push_back(create_coinbase_tx());
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block));

        // Replacing the block with a single 64-byte non-coinbase transaction
        // is detected as mutated by IsBlockMutated.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(is_mutated(block));
    }
}

BOOST_AUTO_TEST_CASE(native_assumeutxo_requires_native_snapshot_evidence) {
    BOOST_CHECK(CChainParams::Main({})->GetAvailableSnapshotHeights().empty());
    BOOST_CHECK(CChainParams::TestNet({})->GetAvailableSnapshotHeights().empty());
}


BOOST_AUTO_TEST_SUITE_END()
