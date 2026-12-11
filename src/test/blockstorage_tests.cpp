// Copyright (c) 2023 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <config.h>
#include <lotus_v2/commitment.h>
#include <node/blockstorage.h>
#include <streams.h>
#include <undo.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <cstring>
#include <vector>

using node::BlockManager;

BOOST_FIXTURE_TEST_SUITE(blockstorage_tests, TestChain100Setup)

static void CheckReadTx(const BlockManager &blockman, FlatFilePos pos,
                        const CTransaction &expected) {
    CMutableTransaction tx;
    BOOST_REQUIRE(blockman.ReadTxFromDisk(tx, pos));
    BOOST_CHECK_EQUAL(tx.GetId(), expected.GetId());
    BOOST_CHECK_EQUAL(tx.GetHash(), expected.GetHash());
    DataStream actual_bytes, expected_bytes;
    actual_bytes << tx;
    expected_bytes << expected;
    BOOST_CHECK_EQUAL_COLLECTIONS(actual_bytes.begin(), actual_bytes.end(),
                                  expected_bytes.begin(), expected_bytes.end());
}

static void CheckReadTxUndo(const BlockManager &blockman, FlatFilePos pos,
                            const std::vector<Coin> &expected) {
    CTxUndo txundo;
    BOOST_REQUIRE(blockman.ReadTxUndoFromDisk(txundo, pos));
    BOOST_REQUIRE_EQUAL(txundo.vprevout.size(), expected.size());
    for (size_t idx = 0; idx < expected.size(); ++idx) {
        const Coin &expectedCoin = expected[idx];
        const Coin &actualCoin = txundo.vprevout.at(idx);
        BOOST_CHECK(actualCoin.GetTxOut() == expectedCoin.GetTxOut());
        BOOST_CHECK_EQUAL(actualCoin.GetHeight(), expectedCoin.GetHeight());
        BOOST_CHECK_EQUAL(actualCoin.IsCoinBase(), expectedCoin.IsCoinBase());
        // Compare the complete codec, including any native lifetime/fee
        // metadata, without assuming a legacy Coin layout.
        DataStream actual_bytes, expected_bytes;
        actual_bytes << actualCoin;
        expected_bytes << expectedCoin;
        BOOST_CHECK_EQUAL_COLLECTIONS(actual_bytes.begin(), actual_bytes.end(),
                                      expected_bytes.begin(), expected_bytes.end());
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
    file << disk_magic << uint64_t{first.size()};
    file.write(MakeByteSpan(first));
    file << disk_magic << uint64_t{second.size()};
    file.write(MakeByteSpan(second));
    BOOST_REQUIRE_EQUAL(file.fclose(), 0);

    std::vector<uint8_t> payload;
    BOOST_REQUIRE(blockman.ReadRawBlock(
        payload, {file_number, 2 * header_size + first.size()}));
    BOOST_CHECK(payload == second);
    BOOST_REQUIRE(blockman.ReadRawBlock(payload, {file_number, header_size}));
    BOOST_CHECK(payload == first);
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
        // The header, the u32 count and the coinbase's frame length.
        const uint32_t header_and_count =
            uint32_t(::GetSerializeSize(block.GetBlockHeader()) +
                     BLOCK_TX_COUNT_SIZE +
                     GetSizeOfCompactSize(::GetSerializeSize(*block.vtx[0])));
        CheckReadTx(
            chainman.m_blockman,
            WITH_LOCK(cs_main, return FlatFilePos(pindex->nFile,
                                                  pindex->nDataPos +
                                                      header_and_count)),
            *block.vtx[0]);
    }

    // Test with undo data
    const std::vector<uint8_t> program{0x4e}; // Native OP_1.
    const CScript destination(program.begin(), program.end());
    // A native spend needs a V2 coinbase; this fixture mines legacy ones by
    // default.
    m_coinbase_version = 7;
    CBlock coinsBlock = CreateAndProcessBlock({}, destination,
                                              &chainman.ActiveChainstate());
    const COutPoint prevout(coinsBlock.vtx[0]->GetId(), 0);
    const auto spent_coin = WITH_LOCK(cs_main,
        return chainman.ActiveChainstate().CoinsTip().GetCoin(prevout));
    BOOST_REQUIRE(spent_coin.has_value());
    BOOST_REQUIRE_EQUAL(spent_coin->GetHeight(), 101U);
    BOOST_REQUIRE(spent_coin->GetTxOut() == coinsBlock.vtx[0]->vout[0]);
    BOOST_REQUIRE(spent_coin->IsCoinBase());
    mineBlocks(100);
    CMutableTransaction tx;
    tx.nVersion = 7;
    tx.nV2Lock = 0;
    CTxIn input(prevout);
    input.nFlags = 1;
    input.nPathIndex = 0;
    lotus::v2::BranchWitness witness;
    witness.script = program;
    input.vWitnesses = {witness};
    tx.vin.push_back(std::move(input));
    lotus::v2::Output output;
    output.value = (spent_coin->GetTxOut().nValue - 10000 * SATOSHI) / SATOSHI;
    output.branches = {lotus::v2::BranchLeaf(program)};
    output.paths = {{0}};
    tx.vout.push_back(CTxOut::FromV2Output(output));
    CBlock testBlock = CreateAndProcessBlock({tx}, destination,
                                             &chainman.ActiveChainstate());

    CBlockIndex *ptest =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(ptest->GetBlockHash(), testBlock.GetHash());

    // The header and the u32 count; each transaction then follows its
    // frame length.
    const uint32_t header_and_count =
        uint32_t(::GetSerializeSize(testBlock.GetBlockHeader()) +
                 BLOCK_TX_COUNT_SIZE);
    const uint32_t cb_size = ::GetSerializeSize(testBlock.vtx[0]);
    BOOST_CHECK_EQUAL(::GetSerializeSize(testBlock.GetBlockHeader()), 134U);
    BOOST_REQUIRE_EQUAL(testBlock.vtx.size(), 2U);
    // Check coinbase tx
    CheckReadTx(chainman.m_blockman,
                WITH_LOCK(cs_main,
                          return FlatFilePos(ptest->nFile,
                                             ptest->nDataPos + header_and_count +
                                                 GetSizeOfCompactSize(cb_size))),
                *testBlock.vtx[0]);
    // Check 2nd tx
    CheckReadTx(
        chainman.m_blockman,
        WITH_LOCK(cs_main,
                  return FlatFilePos(
                      ptest->nFile,
                      ptest->nDataPos + header_and_count +
                          BlockFramedTxSize(cb_size) +
                          GetSizeOfCompactSize(
                              ::GetSerializeSize(testBlock.vtx[1])))),
        *testBlock.vtx[1]);
    // Check undo data of 2nd tx
    // + 1 = CompactSize
    CheckReadTxUndo(chainman.m_blockman,
                    WITH_LOCK(cs_main, return FlatFilePos(ptest->nFile,
                                                          ptest->nUndoPos + 1)),
                    {*spent_coin});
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

// A token mint input resolves no coin. The block undo still holds one record
// per input, the mint's a placeholder, and disconnecting and reconnecting the
// block round-trips through it.
BOOST_AUTO_TEST_CASE(token_mint_block_undo_round_trips) {
    ChainstateManager &chainman = *Assert(m_node.chainman);
    const std::vector<uint8_t> program{0x4e};         // OP_1
    const std::vector<uint8_t> mint_script{0x79, 0x4e}; // DROP the delta, OP_1
    const CScript destination(program.begin(), program.end());
    m_coinbase_version = 7;
    CBlock coinsBlock = CreateAndProcessBlock({}, destination,
                                              &chainman.ActiveChainstate());
    const COutPoint prevout(coinsBlock.vtx[0]->GetId(), 0);
    const auto spent_coin = WITH_LOCK(cs_main,
        return chainman.ActiveChainstate().CoinsTip().GetCoin(prevout));
    BOOST_REQUIRE(spent_coin.has_value());
    mineBlocks(100);

    const lotus::v2::Hash token = lotus::v2::BranchLeaf(mint_script);
    CMutableTransaction tx;
    tx.nVersion = 7;
    CTxIn spend(prevout);
    spend.nFlags = 1;
    spend.vWitnesses = {lotus::v2::BranchWitness{program, {}, {}}};
    tx.vin.push_back(std::move(spend));
    uint256 token_id;
    std::memcpy(token_id.begin(), token.data(), 32);
    CTxIn mint(COutPoint(TxId(token_id), 0));
    mint.nFlags = 3;
    mint.nSequence = CTxIn::SEQUENCE_FINAL;
    mint.vWitnesses = {lotus::v2::BranchWitness{mint_script, {}, {}}};
    tx.vin.push_back(std::move(mint));
    lotus::v2::Output native;
    native.value = (spent_coin->GetTxOut().nValue - 100000 * SATOSHI) / SATOSHI;
    native.branches = {lotus::v2::BranchLeaf(program)};
    native.paths = {{0}};
    lotus::v2::Output minted = native;
    minted.flags = lotus::v2::OUTPUT_FLAG_HAS_TOKEN;
    minted.value = 1000;
    minted.token_id = token;
    tx.vout.push_back(CTxOut::FromV2Output(native));
    tx.vout.push_back(CTxOut::FromV2Output(minted));
    const TxId mint_txid = CTransaction(tx).GetId();

    const CBlock block = CreateAndProcessBlock({tx}, destination,
                                               &chainman.ActiveChainstate());
    CBlockIndex *tip =
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(tip->GetBlockHash(), block.GetHash());

    CBlockUndo undo;
    BOOST_REQUIRE(chainman.m_blockman.ReadBlockUndo(undo, *tip));
    BOOST_REQUIRE_EQUAL(undo.vtxundo.size(), 1U);
    BOOST_REQUIRE_EQUAL(undo.vtxundo[0].vprevout.size(), 2U);
    BOOST_CHECK(undo.vtxundo[0].vprevout[0].GetTxOut() ==
                spent_coin->GetTxOut());
    BOOST_CHECK(!undo.vtxundo[0].vprevout[1].IsSpent());
    BOOST_CHECK(undo.vtxundo[0].vprevout[1].GetTxOut().nValue ==
                Amount::zero());
    auto have = [&](const COutPoint &out) {
        return WITH_LOCK(cs_main,
                         return chainman.ActiveChainstate().CoinsTip().HaveCoin(
                             out));
    };
    BOOST_CHECK(!have(prevout));
    BOOST_CHECK(have(COutPoint(mint_txid, 1)));

    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, tip));
    BOOST_CHECK(have(prevout));
    BOOST_CHECK(!have(COutPoint(mint_txid, 1)));
    BOOST_CHECK(!have(COutPoint(TxId(token_id), 0)));

    WITH_LOCK(cs_main, chainman.ActiveChainstate().ResetBlockFailureFlags(tip));
    BOOST_REQUIRE(chainman.ActiveChainstate().ActivateBestChain(state));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip())
            ->GetBlockHash(),
        block.GetHash());
    BOOST_CHECK(!have(prevout));
    BOOST_CHECK(have(COutPoint(mint_txid, 1)));
}

BOOST_AUTO_TEST_SUITE_END()
