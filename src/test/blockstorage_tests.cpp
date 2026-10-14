// Copyright (c) 2023 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <config.h>
#include <node/blockstorage.h>
#include <streams.h>
#include <undo.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

using node::BlockManager;

BOOST_FIXTURE_TEST_SUITE(blockstorage_tests, TestChain100Setup)

static void CheckReadTx(const BlockManager &blockman, FlatFilePos pos,
                        const CTransaction &expected) {
    CMutableTransaction tx;
    BOOST_CHECK(blockman.ReadTxFromDisk(tx, pos));
    BOOST_CHECK_EQUAL(tx.GetId(), expected.GetId());
    BOOST_CHECK_EQUAL(tx.GetHash(), expected.GetHash());
}

static void CheckReadTxUndo(const BlockManager &blockman, FlatFilePos pos,
                            const std::vector<Coin> &expected) {
    CTxUndo txundo;
    BOOST_CHECK(blockman.ReadTxUndoFromDisk(txundo, pos));
    BOOST_CHECK_EQUAL(txundo.vprevout.size(), expected.size());
    for (size_t idx = 0; idx < expected.size(); ++idx) {
        const Coin &expectedCoin = expected[idx];
        const Coin &actualCoin = txundo.vprevout.at(idx);
        BOOST_CHECK(actualCoin.GetTxOut() == expectedCoin.GetTxOut());
        BOOST_CHECK_EQUAL(actualCoin.GetHeight(), expectedCoin.GetHeight());
        BOOST_CHECK_EQUAL(actualCoin.IsCoinBase(), expectedCoin.IsCoinBase());
    }
}

BOOST_AUTO_TEST_CASE(read_raw_block_record_boundaries) {
    const auto &chainman = *Assert(m_node.chainman);
    const BlockManager &blockman = chainman.m_blockman;
    const auto disk_magic = chainman.GetParams().DiskMagic();
    const std::vector<uint8_t> first{0x11, 0x22, 0x33};
    const std::vector<uint8_t> second{0x44, 0x55, 0x66, 0x77, 0x88};
    constexpr int file_number = 42;
    constexpr auto header_size = node::BLOCK_SERIALIZATION_HEADER_SIZE;

    // Use a separate file from the fixture's mined blocks.
    AutoFile file{blockman.OpenBlockFile({file_number, 0})};
    BOOST_REQUIRE(!file.IsNull());
    file << disk_magic << static_cast<uint32_t>(first.size());
    file.write(MakeByteSpan(first));
    file << disk_magic << static_cast<uint32_t>(second.size());
    file.write(MakeByteSpan(second));
    BOOST_REQUIRE_EQUAL(file.fclose(), 0);

    std::vector<uint8_t> payload;
    BOOST_REQUIRE(blockman.ReadRawBlock(
        payload, {file_number, 2 * header_size + first.size()}));
    BOOST_CHECK(payload == second);
    BOOST_REQUIRE(blockman.ReadRawBlock(payload, {file_number, header_size}));
    BOOST_CHECK(payload == first);
}

static size_t FirstTxOffset(const CBlock &block) {
    return GetSerializeSize(block.GetBlockHeader()) +
           GetSerializeSize(block.vMetadata) + GetSizeOfCompactSize(block.vtx.size());
}

BOOST_AUTO_TEST_CASE(read_tx_data_from_disk) {
    ChainstateManager &chainman = *Assert(m_node.chainman);

    // Read 100 existing coinbase txs
    auto active_tip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    for (int32_t height = 0; height < 100; ++height) {
        CBlockIndex *pindex = active_tip->GetAncestor(height);
        CBlock block;
        BOOST_CHECK(chainman.m_blockman.ReadBlock(block, *pindex));
        // Lotus header + serialized metadata + transaction count
        CheckReadTx(
            chainman.m_blockman,
            WITH_LOCK(cs_main,
                      return FlatFilePos(pindex->nFile, pindex->nDataPos + FirstTxOffset(block))),
            *block.vtx[0]);
    }

    // Test with undo data
    CBlock coinsBlock = CreateAndProcessBlock({}, CScript() << OP_1,
                                              &chainman.ActiveChainstate());
    mineBlocks(100);
    CMutableTransaction tx;
    tx.nVersion = 1;
    tx.vin = {CTxIn(coinsBlock.vtx[0]->GetId(), 1)};
    tx.vout = {CTxOut(coinsBlock.vtx[0]->vout[1].nValue - 10000 * SATOSHI,
                      CScript() << OP_RETURN << std::vector<uint8_t>(100))};
    CBlock testBlock = CreateAndProcessBlock({tx}, CScript() << OP_1,
                                             &chainman.ActiveChainstate());

    CBlockIndex *ptest =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    BOOST_CHECK_EQUAL(ptest->GetBlockHash(), testBlock.GetHash());

    // Check coinbase tx
    CheckReadTx(chainman.m_blockman,
                WITH_LOCK(cs_main, return FlatFilePos(ptest->nFile,
                                                      ptest->nDataPos + FirstTxOffset(testBlock))),
                *testBlock.vtx[0]);
    // Check 2nd tx
    CheckReadTx(
        chainman.m_blockman,
        WITH_LOCK(cs_main,
                  return FlatFilePos(ptest->nFile,
                                     ptest->nDataPos + FirstTxOffset(testBlock) +
                                         ::GetSerializeSize(testBlock.vtx[0]))),
        *testBlock.vtx[1]);
    // Check undo data of 2nd tx
    // + 1 = CompactSize
    CheckReadTxUndo(chainman.m_blockman,
                    WITH_LOCK(cs_main, return FlatFilePos(ptest->nFile,
                                                          ptest->nUndoPos + 1)),
                    {Coin(coinsBlock.vtx[0]->vout[1], 101, true)});
}

BOOST_AUTO_TEST_CASE(read_tx_data_from_disk_bad) {
    CMutableTransaction tx;
    CTxUndo txundo;
    ChainstateManager &chainman = *Assert(m_node.chainman);
    BOOST_CHECK(
        !chainman.m_blockman.ReadTxFromDisk(tx, FlatFilePos(0x7fffffff, 0)));
    BOOST_CHECK(
        !chainman.m_blockman.ReadTxFromDisk(tx, FlatFilePos(0, 0x7fffffff)));
    BOOST_CHECK(!chainman.m_blockman.ReadTxUndoFromDisk(
        txundo, FlatFilePos(0x7fffffff, 0)));
    BOOST_CHECK(!chainman.m_blockman.ReadTxUndoFromDisk(
        txundo, FlatFilePos(0, 0x7fffffff)));
}

BOOST_AUTO_TEST_SUITE_END()
