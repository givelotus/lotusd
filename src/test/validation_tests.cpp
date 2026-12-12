// Copyright (c) 2011-2019 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <validation.h>

#include <chainparams.h>
#include <common/system.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <hash.h>
#include <net.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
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

static void TestBlockSubsidyHalvings(const Consensus::Params &consensusParams) {
    int maxHalvings = 64;
    Amount nInitialSubsidy = 5'000 * COIN;

    // for height == 0
    Amount nPreviousSubsidy = 2 * nInitialSubsidy;
    BOOST_CHECK_EQUAL(nPreviousSubsidy, 2 * nInitialSubsidy);
    for (int nHalvings = 0; nHalvings < maxHalvings; nHalvings++) {
        int nHeight = nHalvings * consensusParams.nSubsidyHalvingInterval;
        Amount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
        BOOST_CHECK(nSubsidy <= nInitialSubsidy);
        BOOST_CHECK_EQUAL(nSubsidy, nPreviousSubsidy / 2);
        nPreviousSubsidy = nSubsidy;
    }
    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(maxHalvings * consensusParams.nSubsidyHalvingInterval,
                        consensusParams),
        Amount::zero());
}

static void TestBlockSubsidyHalvings(int nSubsidyHalvingInterval) {
    Consensus::Params consensusParams;
    consensusParams.nSubsidyHalvingInterval = nSubsidyHalvingInterval;
    TestBlockSubsidyHalvings(consensusParams);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test) {
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    // As in main
    TestBlockSubsidyHalvings(chainParams->GetConsensus());
    // As in regtest
    TestBlockSubsidyHalvings(150);
    // Just another interval
    TestBlockSubsidyHalvings(1000);
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test) {
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    Amount nSum = Amount::zero();
    for (int nHeight = 0; nHeight < 14000000; nHeight += 1000) {
        Amount nSubsidy = GetBlockSubsidy(nHeight, chainParams->GetConsensus());
        BOOST_CHECK(nSubsidy <= 5'000 * COIN);
        nSum += 1000 * nSubsidy;
        BOOST_CHECK(MoneyRange(nSum));
    }
    BOOST_CHECK_EQUAL(nSum, int64_t(2099999997690000LL) * SATOSHI);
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
 * Test that LoadExternalBlockFile works with a block larger than its
 * buffer (BLOCK_FILE_SCAN_BUFFER): one of five times that size.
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

    size_t num_tx = (5 * BLOCK_FILE_SCAN_BUFFER) / empty_tx_size;

    CBlock block = makeLargeDummyBlock(num_tx);

    BOOST_CHECK(GetSerializeSize(block) > 2 * BLOCK_FILE_SCAN_BUFFER);

    const uint64_t size = GetSerializeSize(block);
    AutoFile outs{fp};
    outs << size;
    outs << block;

    BOOST_CHECK_NO_THROW(
        { m_node.chainman->LoadExternalBlockFile(outs, nullptr); });
}

// A transaction of exactly `size` serialized bytes: one input, one output
// whose script is padding.
static CTransactionRef TransactionOfSize(const size_t size) {
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(TxId(uint256::ONE), 0);
    tx.vout.resize(1);
    tx.vout[0].nValue = Amount::zero();
    const size_t empty = GetSerializeSize(tx);
    // The script's length prefix is 5 bytes at this size, not 1.
    const std::vector<uint8_t> script(size - empty - 4, uint8_t(OP_RETURN));
    tx.vout[0].scriptPubKey = CScript(script.begin(), script.end());
    CTransactionRef ref = MakeTransactionRef(tx);
    BOOST_REQUIRE_EQUAL(GetSerializeSize(*ref), size);
    BOOST_REQUIRE_EQUAL(ref->GetTotalSize(), size);
    return ref;
}

// The largest transaction is MAX_TX_SIZE bytes: one byte more is refused by
// the transaction checks and cannot be read out of a block.
BOOST_AUTO_TEST_CASE(transaction_size_limit) {
    BOOST_CHECK_EQUAL(MAX_TX_SIZE, 33'554'432U);

    const CTransactionRef largest = TransactionOfSize(MAX_TX_SIZE);
    const CTransactionRef oversize = TransactionOfSize(MAX_TX_SIZE + 1);

    TxValidationState ok;
    BOOST_CHECK(CheckRegularTransaction(*largest, ok));
    TxValidationState refused;
    BOOST_CHECK(!CheckRegularTransaction(*oversize, refused));
    BOOST_CHECK_EQUAL(refused.GetRejectReason(), "bad-txns-oversize");
    BOOST_CHECK(refused.GetResult() == TxValidationResult::TX_CONSENSUS);

    for (const auto &[tx, decodes] :
         {std::pair{largest, true}, std::pair{oversize, false}}) {
        CBlock block;
        block.vtx.push_back(tx);
        DataStream stream{};
        stream << block;
        CBlock read;
        if (decodes) {
            BOOST_CHECK_NO_THROW(stream >> read);
            BOOST_REQUIRE_EQUAL(read.vtx.size(), 1U);
            BOOST_CHECK(read.vtx[0]->GetId() == tx->GetId());
        } else {
            BOOST_CHECK_EXCEPTION(
                stream >> read, std::ios_base::failure,
                HasReason("block transaction larger than MAX_TX_SIZE"));
        }
    }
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
        "93b74610dac9c87e5d99c30eba2f45d974dc054a45201e028131e6d34f084d12");
    BOOST_CHECK_EQUAL(out110.m_chain_tx_count, 111U);

    const auto by_hash = params->AssumeutxoForBlockhash(out110.blockhash);
    BOOST_REQUIRE(by_hash);
    const auto out110_2 = *by_hash;
    BOOST_CHECK_EQUAL(
        out110_2.hash_serialized.ToString(),
        "93b74610dac9c87e5d99c30eba2f45d974dc054a45201e028131e6d34f084d12");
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
        if (block.vtx[2]->GetId() < block.vtx[1]->GetId()) {
            std::swap(block.vtx[1], block.vtx[2]);
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block));

        // The transaction root does not depend on the order of the
        // transactions after the coinbase, so a reordered block has the same
        // hash. It is a mutation, not an invalid block.
        {
            CBlock reordered{block};
            std::swap(reordered.vtx[1], reordered.vtx[2]);
            BOOST_CHECK(reordered.GetHash() == block.GetHash());
            BOOST_CHECK(BlockMerkleRoot(reordered) == block.hashMerkleRoot);
            BOOST_CHECK(is_mutated(reordered));
        }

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
