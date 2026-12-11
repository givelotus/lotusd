// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <clientversion.h>
#include <lotus_v2/fee_hysteresis.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <primitives/block.h>
#include <script/script.h>
#include <script/solver.h>
#include <streams.h>
#include <undo.h>
#include <util/chaintype.h>
#include <validation.h>

#include <arith_uint256.h>

#include <boost/test/unit_test.hpp>
#include <test/util/logging.h>
#include <test/util/setup_common.h>

using node::BLOCK_SERIALIZATION_HEADER_SIZE;
using node::BlockManager;
using node::KernelNotifications;
using node::MAX_BLOCKFILE_SIZE;

// use BasicTestingSetup here for the data directory configuration, setup, and
// cleanup
BOOST_FIXTURE_TEST_SUITE(blockmanager_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(blockmanager_find_block_pos) {
    const auto params{CreateChainParams(*m_node.args, ChainType::MAIN)};
    KernelNotifications notifications{m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};
    // simulate adding a genesis block normally
    BOOST_CHECK_EQUAL(blockman.WriteBlock(params->GenesisBlock(), 0).nPos,
                      BLOCK_SERIALIZATION_HEADER_SIZE);
    // simulate what happens during reindex
    // simulate a well-formed genesis block being found at offset 8 in the
    // blk00000.dat file the block is found at offset 8 because there is an 8
    // byte serialization header consisting of 4 magic bytes + 4 length bytes
    // before each block in a well-formed blk file.
    const FlatFilePos pos{0, BLOCK_SERIALIZATION_HEADER_SIZE};
    blockman.UpdateBlockInfo(params->GenesisBlock(), 0, pos);
    // now simulate what happens after reindex for the first new block processed
    // the actual block contents don't matter, just that it's a block.
    // verify that the write position is at offset 0x12d.
    // this is a check to make sure that
    // https://github.com/bitcoin/bitcoin/issues/21379 does not recur 8 bytes
    // (for serialization header) + 285 (for serialized genesis block) = 293 add
    // another 8 bytes for the second block's serialization header and we get
    // 293 + 8 = 301
    FlatFilePos actual{blockman.WriteBlock(params->GenesisBlock(), 1)};
    BOOST_CHECK_EQUAL(actual.nPos,
                      BLOCK_SERIALIZATION_HEADER_SIZE +
                          ::GetSerializeSize(params->GenesisBlock()) +
                          BLOCK_SERIALIZATION_HEADER_SIZE);
}

BOOST_FIXTURE_TEST_CASE(blockmanager_unlink_files_callback,
                        TestChain100Setup) {
    auto &blockman = Assert(m_node.chainman)->m_blockman;
    const CBlockIndex *tip{WITH_LOCK(
        ::cs_main, return Assert(m_node.chainman)->ActiveChain().Tip())};
    const int file_number{WITH_LOCK(::cs_main, return tip->GetBlockPos().nFile)};
    const FlatFilePos pos(file_number, 0);

    std::vector<std::set<int>> calls;
    bool existed_during_call{false};
    const uint64_t handle = blockman.RegisterUnlinkFilesCallback(
        [&](const std::set<int> &files) {
            calls.push_back(files);
            // Runs before the files are deleted.
            existed_during_call = fs::exists(blockman.GetBlockPosFilename(pos)) &&
                                  fs::exists(blockman.GetUndoPosFilename(pos));
        });
    int other_calls{0};
    const uint64_t other = blockman.RegisterUnlinkFilesCallback(
        [&](const std::set<int> &) { ++other_calls; });
    BOOST_CHECK(handle != other);

    {
        LOCK(::cs_main);
        blockman.PruneOneBlockFile(file_number);
    }
    blockman.UnlinkPrunedFiles({file_number});
    BOOST_REQUIRE_EQUAL(calls.size(), 1U);
    BOOST_CHECK(calls[0] == std::set<int>{file_number});
    BOOST_CHECK(existed_during_call);
    BOOST_CHECK_EQUAL(other_calls, 1);
    BOOST_CHECK(!fs::exists(blockman.GetBlockPosFilename(pos)));
    BOOST_CHECK(!fs::exists(blockman.GetUndoPosFilename(pos)));

    // Unregistered callbacks don't run again.
    blockman.UnregisterUnlinkFilesCallback(handle);
    blockman.UnlinkPrunedFiles({file_number});
    BOOST_CHECK_EQUAL(calls.size(), 1U);
    BOOST_CHECK_EQUAL(other_calls, 2);
    blockman.UnregisterUnlinkFilesCallback(other);
    blockman.UnlinkPrunedFiles({file_number});
    BOOST_CHECK_EQUAL(other_calls, 2);
}

BOOST_FIXTURE_TEST_CASE(blockmanager_scan_unlink_already_pruned_files,
                        TestChain100Setup) {
    // Cap last block file size, and mine new block in a new block file.
    const auto &chainman = Assert(m_node.chainman);
    auto &blockman = chainman->m_blockman;
    const CBlockIndex *old_tip{
        WITH_LOCK(chainman->GetMutex(), return chainman->ActiveChain().Tip())};
    WITH_LOCK(chainman->GetMutex(),
              blockman.GetBlockFileInfo(old_tip->GetBlockPos().nFile)->nSize =
                  MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    // Prune the older block file, but don't unlink it
    int file_number;
    {
        LOCK(chainman->GetMutex());
        file_number = old_tip->GetBlockPos().nFile;
        blockman.PruneOneBlockFile(file_number);
    }

    const FlatFilePos pos(file_number, 0);

    // Check that the file is not unlinked after ScanAndUnlinkAlreadyPrunedFiles
    // if m_have_pruned is not yet set
    WITH_LOCK(chainman->GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());
    BOOST_CHECK(!blockman.OpenBlockFile(pos, true).IsNull());

    // Check that the file is unlinked after ScanAndUnlinkAlreadyPrunedFiles
    // once m_have_pruned is set
    blockman.m_have_pruned = true;
    WITH_LOCK(chainman->GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());
    BOOST_CHECK(blockman.OpenBlockFile(pos, true).IsNull());

    // Check that calling with already pruned files doesn't cause an error
    WITH_LOCK(chainman->GetMutex(), blockman.ScanAndUnlinkAlreadyPrunedFiles());

    // Check that the new tip file has not been removed
    const CBlockIndex *new_tip{
        WITH_LOCK(chainman->GetMutex(), return chainman->ActiveChain().Tip())};
    BOOST_CHECK_NE(old_tip, new_tip);
    const int new_file_number{
        WITH_LOCK(chainman->GetMutex(), return new_tip->GetBlockPos().nFile)};
    const FlatFilePos new_pos(new_file_number, 0);
    BOOST_CHECK(!blockman.OpenBlockFile(new_pos, true).IsNull());
}

BOOST_FIXTURE_TEST_CASE(blockmanager_block_data_availability,
                        TestChain100Setup) {
    // The goal of the function is to return the first not pruned block in the
    // range [upper_block, lower_block].
    LOCK(::cs_main);
    auto &chainman = m_node.chainman;
    auto &blockman = chainman->m_blockman;
    const CBlockIndex &tip = *chainman->ActiveTip();

    // Function to prune all blocks from 'last_pruned_block' down to the genesis
    // block
    const auto &func_prune_blocks = [&](CBlockIndex *last_pruned_block) {
        LOCK(::cs_main);
        CBlockIndex *it = last_pruned_block;
        while (it != nullptr && it->nStatus.hasData()) {
            it->nStatus = it->nStatus.withData(false);
            it = it->pprev;
        }
    };

    // 1) Return genesis block when all blocks are available
    BOOST_CHECK_EQUAL(
        blockman.GetFirstBlock(
            tip, [](const BlockStatus &status) { return status.hasData(); }),
        chainman->ActiveChain()[0]);
    BOOST_CHECK(
        blockman.CheckBlockDataAvailability(tip, *chainman->ActiveChain()[0]));

    // 2) Check lower_block when all blocks are available
    CBlockIndex *lower_block = chainman->ActiveChain()[tip.nHeight / 2];
    BOOST_CHECK(blockman.CheckBlockDataAvailability(tip, *lower_block));

    // Prune half of the blocks
    int height_to_prune = tip.nHeight / 2;
    CBlockIndex *first_available_block =
        chainman->ActiveChain()[height_to_prune + 1];
    CBlockIndex *last_pruned_block = first_available_block->pprev;
    func_prune_blocks(last_pruned_block);

    // 3) The last block not pruned is in-between upper-block and the genesis
    // block
    BOOST_CHECK_EQUAL(
        blockman.GetFirstBlock(
            tip, [](const BlockStatus &status) { return status.hasData(); }),
        first_available_block);
    BOOST_CHECK(
        blockman.CheckBlockDataAvailability(tip, *first_available_block));
    BOOST_CHECK(!blockman.CheckBlockDataAvailability(tip, *last_pruned_block));
}

BOOST_AUTO_TEST_CASE(blockmanager_flush_block_file) {
    KernelNotifications notifications{m_node.exit_status};
    node::BlockManager::Options blockman_opts{
        .chainparams = Params(),
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};

    // Test blocks with no transactions, not even a coinbase
    CBlock block1;
    block1.nHeaderVersion = 1;
    CBlock block2;
    block2.nHeaderVersion = 2;
    CBlock block3;
    block3.nHeaderVersion = 3;

    // They are 134 bytes header + 1 byte 0x00 for vtx length
    constexpr int TEST_BLOCK_SIZE{135};

    // Blockstore is empty
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), 0);

    // Write the first block to a new location.
    FlatFilePos pos1{blockman.WriteBlock(block1, /*nHeight=*/1)};

    // Write second block
    FlatFilePos pos2{blockman.WriteBlock(block2, /*nHeight=*/2)};

    // Two blocks in the file
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(),
                      (TEST_BLOCK_SIZE + BLOCK_SERIALIZATION_HEADER_SIZE) * 2);

    // First two blocks are written as expected
    // Errors are expected because block data is junk, thrown AFTER successful
    // read
    CBlock read_block;
    BOOST_CHECK_EQUAL(read_block.nHeaderVersion, 0U);
    {
        ASSERT_DEBUG_LOG("ReadBlock: Errors in block header");
        BOOST_CHECK(!blockman.ReadBlock(read_block, pos1));
        BOOST_CHECK_EQUAL(read_block.nHeaderVersion, 1U);
    }
    {
        ASSERT_DEBUG_LOG("ReadBlock: Errors in block header");
        BOOST_CHECK(!blockman.ReadBlock(read_block, pos2));
        BOOST_CHECK_EQUAL(read_block.nHeaderVersion, 2U);
    }

    // During reindex, the flat file block storage will not be written to.
    // UpdateBlockInfo will, however, update the blockfile metadata.
    // Verify this behavior by attempting (and failing) to write block 3 data
    // to block 2 location.
    CBlockFileInfo *block_data = blockman.GetBlockFileInfo(0);
    BOOST_CHECK_EQUAL(block_data->nBlocks, 2);
    blockman.UpdateBlockInfo(block3, /*nHeight=*/3, /*pos=*/pos2);
    // Metadata is updated...
    BOOST_CHECK_EQUAL(block_data->nBlocks, 3);
    // ...but there are still only two blocks in the file
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(),
                      (TEST_BLOCK_SIZE + BLOCK_SERIALIZATION_HEADER_SIZE) * 2);

    // Block 2 was not overwritten:
    blockman.ReadBlock(read_block, pos2);
    BOOST_CHECK_EQUAL(read_block.nHeaderVersion, 2U);
}

BOOST_AUTO_TEST_CASE(blockmap_slab_pointer_stability) {
    // BlockMap nodes are carved from 16384-slot slab chunks. Inserting enough
    // entries to force several rehashes must not move any CBlockIndex, since
    // validation holds raw CBlockIndex pointers into the map.
    constexpr size_t NUM_ENTRIES{3 * 16384 + 100};
    node::BlockMap map;
    std::vector<std::pair<BlockHash, const CBlockIndex *>> first_entries;
    for (size_t i = 0; i < NUM_ENTRIES; ++i) {
        const BlockHash hash{ArithToUint256(arith_uint256{i + 1})};
        auto [it, inserted] = map.try_emplace(hash);
        BOOST_REQUIRE(inserted);
        it->second.nHeight = int(i);
        if (i < 100) {
            first_entries.emplace_back(hash, &it->second);
        }
    }
    BOOST_CHECK_EQUAL(map.size(), NUM_ENTRIES);
    for (size_t i = 0; i < first_entries.size(); ++i) {
        const auto &[hash, pindex] = first_entries[i];
        const auto it = map.find(hash);
        BOOST_REQUIRE(it != map.end());
        BOOST_CHECK_EQUAL(&it->second, pindex);
        BOOST_CHECK_EQUAL(pindex->nHeight, int(i));
    }
    // Four node chunks hold all entries; bucket arrays use operator new.
    const size_t chunks = map.get_allocator().resource()->NumAllocatedChunks();
    BOOST_CHECK_GE(chunks, 4U);
    BOOST_CHECK_LE(chunks, 5U);

    // Erased slots are recycled before a new chunk is carved.
    for (size_t i = 0; i < 16384; ++i) {
        map.erase(BlockHash{ArithToUint256(arith_uint256{i + 1})});
    }
    for (size_t i = 0; i < 16384; ++i) {
        map.try_emplace(
            BlockHash{ArithToUint256(arith_uint256{NUM_ENTRIES + i + 1})});
    }
    BOOST_CHECK_EQUAL(map.get_allocator().resource()->NumAllocatedChunks(),
                      chunks);
}


namespace {

/** An unspendable script of exactly `size` bytes. */
CScript PaddingScript(size_t size) {
    std::vector<uint8_t> bytes(size, OP_NOP);
    bytes[0] = OP_RETURN;
    return CScript(bytes.begin(), bytes.end());
}

/**
 * A block of at least `payload` bytes that only has to be stored: its
 * transactions are padding and its header proves no work.
 */
CBlock PaddingBlock(size_t payload, uint32_t tag) {
    CBlock block;
    block.nHeaderVersion = tag;
    while (payload > 0) {
        const size_t part{std::min<size_t>(payload, 900'000)};
        CMutableTransaction tx;
        tx.vout.emplace_back(Amount::zero(), PaddingScript(part));
        block.vtx.push_back(MakeTransactionRef(tx));
        payload -= part;
    }
    return block;
}

std::vector<uint8_t> Serialized(const CBlock &block) {
    DataStream stream{};
    stream << block;
    const auto bytes{MakeUCharSpan(stream)};
    return {bytes.begin(), bytes.end()};
}

uint64_t RecordSize(const CBlock &block) {
    return ::GetSerializeSize(block) + BLOCK_SERIALIZATION_HEADER_SIZE;
}

/**
 * Store blocks around two whose records are as large as a block file or
 * larger, then read them back and prune one. `nominal` is the size at which
 * this block manager leaves a file and `chunk` is its preallocation step.
 * Returns where the first large block was put.
 */
FlatFilePos StoreBlocksLargerThanAFile(BlockManager &blockman, uint64_t nominal,
                                       uint64_t chunk) {
    const uint64_t usage_before{blockman.CalculateCurrentUsage()};
    const CBlock small_before{PaddingBlock(200, 1)};
    // One whose record is exactly the nominal size, and one well past it.
    const CBlock large{
        PaddingBlock(nominal - BLOCK_SERIALIZATION_HEADER_SIZE - 140, 2)};
    const CBlock larger{PaddingBlock(nominal + nominal / 100, 3)};
    const CBlock small_after{PaddingBlock(200, 4)};
    const CBlock small_last{PaddingBlock(200, 5)};
    BOOST_REQUIRE_GE(RecordSize(large), nominal);
    BOOST_REQUIRE_LT(RecordSize(large), nominal + 100'000);
    BOOST_REQUIRE_GT(RecordSize(larger), nominal);

    const FlatFilePos pos_before{blockman.WriteBlock(small_before, 1)};
    const FlatFilePos pos_large{blockman.WriteBlock(large, 2)};
    BOOST_REQUIRE(!pos_before.IsNull());
    BOOST_REQUIRE(!pos_large.IsNull());

    // The large block opens a file and is the only thing in it.
    BOOST_CHECK_GT(pos_large.nFile, pos_before.nFile);
    BOOST_CHECK_EQUAL(pos_large.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);
    {
        const CBlockFileInfo *info{blockman.GetBlockFileInfo(pos_large.nFile)};
        BOOST_CHECK_EQUAL(info->nBlocks, 1U);
        BOOST_CHECK_EQUAL(info->nSize, RecordSize(large));
    }
    // Space is set aside for the record and no more than a step beyond it.
    const fs::path large_path{blockman.GetBlockPosFilename(pos_large)};
    BOOST_CHECK_GE(fs::file_size(large_path), RecordSize(large));
    BOOST_CHECK_LT(fs::file_size(large_path), RecordSize(large) + chunk);

    // The next one, large as well, does not join it.
    const FlatFilePos pos_larger{blockman.WriteBlock(larger, 3)};
    BOOST_REQUIRE(!pos_larger.IsNull());
    BOOST_CHECK_EQUAL(pos_larger.nFile, pos_large.nFile + 1);
    BOOST_CHECK_EQUAL(pos_larger.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);
    // A file that has been left is cut to what was written to it.
    BOOST_CHECK_EQUAL(fs::file_size(large_path), RecordSize(large));

    // Small blocks afterwards share a file again, and not with a large one.
    const FlatFilePos pos_after{blockman.WriteBlock(small_after, 4)};
    const FlatFilePos pos_last{blockman.WriteBlock(small_last, 5)};
    BOOST_CHECK_EQUAL(pos_after.nFile, pos_larger.nFile + 1);
    BOOST_CHECK_EQUAL(pos_after.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);
    BOOST_CHECK_EQUAL(pos_last.nFile, pos_after.nFile);
    BOOST_CHECK_EQUAL(pos_last.nPos,
                      RecordSize(small_after) +
                          BLOCK_SERIALIZATION_HEADER_SIZE);
    BOOST_CHECK_EQUAL(
        blockman.GetBlockFileInfo(pos_larger.nFile)->nBlocks, 1U);
    BOOST_CHECK_EQUAL(blockman.GetBlockFileInfo(pos_larger.nFile)->nSize,
                      RecordSize(larger));

    // Disk use is the sum of the records.
    const uint64_t all{RecordSize(small_before) + RecordSize(large) +
                       RecordSize(larger) + RecordSize(small_after) +
                       RecordSize(small_last)};
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(), usage_before + all);

    // Every block reads back as it was written.
    std::vector<uint8_t> raw;
    for (const auto &[block, pos] :
         {std::pair{&small_before, pos_before}, std::pair{&large, pos_large},
          std::pair{&larger, pos_larger}, std::pair{&small_after, pos_after},
          std::pair{&small_last, pos_last}}) {
        BOOST_REQUIRE(blockman.ReadRawBlock(raw, pos));
        BOOST_CHECK(raw == Serialized(*block));
    }

    // Pruning the first large block's file frees exactly its record and
    // leaves the others readable.
    {
        LOCK(::cs_main);
        blockman.PruneOneBlockFile(pos_large.nFile);
    }
    blockman.UnlinkPrunedFiles({pos_large.nFile});
    BOOST_CHECK(!fs::exists(large_path));
    BOOST_CHECK_EQUAL(blockman.CalculateCurrentUsage(),
                      usage_before + all - RecordSize(large));
    BOOST_CHECK(!blockman.ReadRawBlock(raw, pos_large));
    BOOST_REQUIRE(blockman.ReadRawBlock(raw, pos_larger));
    BOOST_CHECK(raw == Serialized(larger));
    BOOST_REQUIRE(blockman.ReadRawBlock(raw, pos_last));
    BOOST_CHECK(raw == Serialized(small_last));
    return pos_larger;
}

/** A chain whose block files are the small ones of -fastprune, so that a
 * block of a few megabytes is larger than a file. */
struct FastPruneChainSetup : public TestChain100Setup {
    FastPruneChainSetup()
        : TestChain100Setup(ChainType::REGTEST, {"-fastprune"}) {}
};

} // namespace

// The small files of -fastprune take the same path as a block larger than
// an ordinary block file: one test in the file-selection code, with a
// different nominal size.
BOOST_AUTO_TEST_CASE(blockmanager_block_larger_than_a_file) {
    KernelNotifications notifications{m_node.exit_status};
    node::BlockManager::Options blockman_opts{
        .chainparams = Params(),
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    blockman_opts.fast_prune = true;
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};
    StoreBlocksLargerThanAFile(blockman, node::FAST_PRUNE_BLOCKFILE_SIZE,
                               /*chunk=*/0x4000);
}

// The same with ordinary 128 MiB files and blocks of 128 and 129 MiB, and a
// scan of the stored file as -reindex makes it. Slow and heavy on disk and
// memory, so it runs only when named:
//   test_bitcoin --run_test=blockmanager_tests/blockmanager_block_larger_than_128_mib
BOOST_FIXTURE_TEST_CASE(blockmanager_block_larger_than_128_mib,
                        TestChain100Setup,
                        *boost::unit_test::label("extended") *
                            boost::unit_test::disabled()) {
    auto &controller{lotus::v2::GetGlobalFeeHysteresisController()};
    // Reading refuses records larger than any block the chain has allowed.
    controller.ObserveBlockSizeLimit(2 * uint64_t{MAX_BLOCKFILE_SIZE});
    ChainstateManager &chainman{*Assert(m_node.chainman)};
    BlockManager &blockman{chainman.m_blockman};
    const FlatFilePos pos{StoreBlocksLargerThanAFile(
        blockman, MAX_BLOCKFILE_SIZE, node::BLOCKFILE_CHUNK_SIZE)};

    // The scan reads through a two-megabyte buffer. It finds the record
    // where it is and reaches the end of the file. The block's parent is
    // unknown, so the scan sets it aside by position.
    AutoFile file{blockman.OpenBlockFile(FlatFilePos(pos.nFile, 0), true)};
    BOOST_REQUIRE(!file.IsNull());
    FlatFilePos scanned(pos.nFile, 0);
    std::multimap<BlockHash, FlatFilePos> unknown_parent;
    chainman.LoadExternalBlockFile(file, &scanned, &unknown_parent);
    BOOST_REQUIRE_EQUAL(unknown_parent.size(), 1U);
    BOOST_CHECK(unknown_parent.begin()->second == pos);
    controller.Reset();
}

// A block larger than a block file, on the chain: stored alone with its undo
// data, disconnected and connected again by a reorganisation, and found by
// the scan that -reindex makes. The blocks are valid and near three
// megabytes, more than the scan's buffer holds.
BOOST_FIXTURE_TEST_CASE(blockmanager_chain_with_block_larger_than_a_file,
                        FastPruneChainSetup) {
    ChainstateManager &chainman{*Assert(m_node.chainman)};
    Chainstate &chainstate{chainman.ActiveChainstate()};
    BlockManager &blockman{chainman.m_blockman};
    const CScript pay{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    const auto tip{[&] {
        return WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip());
    }};
    // Three transactions of about 950,000 bytes each.
    const auto large_txs{[&](size_t first_coinbase) {
        std::vector<CMutableTransaction> txs;
        for (size_t i = first_coinbase; i < first_coinbase + 3; ++i) {
            txs.push_back(CreateValidMempoolTransaction(
                m_coinbase_txns[i], 0, int(i) + 1, coinbaseKey,
                PaddingScript(950'000),
                m_coinbase_txns[i]->vout[0].nValue / 2, /*submit=*/false));
        }
        return txs;
    }};

    // Let the coinbases the large transactions spend mature.
    mineBlocks(10);
    const CBlockIndex *parent{tip()};
    const CBlock large{CreateAndProcessBlock(large_txs(0), pay)};
    BOOST_REQUIRE_GT(::GetSerializeSize(large), 2'800'000U);
    CBlockIndex *large_index{WITH_LOCK(
        chainman.GetMutex(),
        return blockman.LookupBlockIndex(large.GetHash()))};
    BOOST_REQUIRE(large_index);
    BOOST_REQUIRE_EQUAL(tip(), large_index);

    // Alone in its block file, and its undo data alone in the undo file.
    FlatFilePos large_pos, large_undo_pos;
    {
        LOCK(chainman.GetMutex());
        large_pos = large_index->GetBlockPos();
        large_undo_pos = large_index->GetUndoPos();
        BOOST_CHECK_GT(large_pos.nFile, parent->GetBlockPos().nFile);
        const CBlockFileInfo *info{blockman.GetBlockFileInfo(large_pos.nFile)};
        BOOST_CHECK_EQUAL(info->nBlocks, 1U);
        BOOST_CHECK_EQUAL(info->nSize, RecordSize(large));
        BOOST_CHECK_GT(info->nUndoSize, 0U);
    }
    BOOST_CHECK_EQUAL(large_pos.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);
    BOOST_CHECK_EQUAL(large_undo_pos.nFile, large_pos.nFile);
    BOOST_CHECK_EQUAL(large_undo_pos.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);

    const CBlock after{CreateAndProcessBlock({}, pay)};
    CBlockIndex *after_index{tip()};
    BOOST_REQUIRE(after_index->GetBlockHash() == after.GetHash());
    BOOST_CHECK_GT(
        WITH_LOCK(chainman.GetMutex(), return after_index->GetBlockPos().nFile),
        large_pos.nFile);

    const auto check_reads{[&] {
        CBlock read;
        BOOST_REQUIRE(blockman.ReadBlock(read, *large_index));
        BOOST_CHECK(Serialized(read) == Serialized(large));
        CBlockUndo undo;
        BOOST_REQUIRE(blockman.ReadBlockUndo(undo, *large_index));
        BOOST_CHECK_EQUAL(undo.vtxundo.size(), 3U);
    }};
    check_reads();

    // Reorganise away from the large block: it is disconnected with the undo
    // data read from its own file.
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, large_index));
    }
    BOOST_REQUIRE_EQUAL(tip(), parent);
    const CBlock other{CreateAndProcessBlock({}, pay)};
    CreateAndProcessBlock({}, pay);
    CreateAndProcessBlock({}, pay);
    BOOST_REQUIRE_EQUAL(tip()->nHeight, parent->nHeight + 3);
    BOOST_REQUIRE(tip()->GetAncestor(parent->nHeight + 1)->GetBlockHash() ==
                  other.GetHash());

    // And back onto it: it is read from its own file and connected again.
    {
        BlockValidationState state;
        CBlockIndex *other_index{WITH_LOCK(
            chainman.GetMutex(),
            return blockman.LookupBlockIndex(other.GetHash()))};
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, other_index));
        WITH_LOCK(chainman.GetMutex(),
                  chainstate.ResetBlockFailureFlags(large_index));
        BOOST_REQUIRE(chainstate.ActivateBestChain(state, nullptr));
    }
    BOOST_REQUIRE_EQUAL(tip(), after_index);
    check_reads();

    // A second such block reaches the node only as a record in a block
    // file, as every block does under -reindex.
    const CBlock scanned{CreateBlock(large_txs(3), pay, chainstate)};
    BOOST_REQUIRE_GT(::GetSerializeSize(scanned), 2'800'000U);
    const FlatFilePos scanned_pos{
        blockman.WriteBlock(scanned, after_index->nHeight + 1)};
    BOOST_REQUIRE(!scanned_pos.IsNull());
    BOOST_CHECK_EQUAL(scanned_pos.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);
    BOOST_REQUIRE(WITH_LOCK(chainman.GetMutex(),
                            return blockman.LookupBlockIndex(
                                       scanned.GetHash())) == nullptr);
    {
        AutoFile file{
            blockman.OpenBlockFile(FlatFilePos(scanned_pos.nFile, 0), true)};
        BOOST_REQUIRE(!file.IsNull());
        FlatFilePos dbp(scanned_pos.nFile, 0);
        std::multimap<BlockHash, FlatFilePos> unknown_parent;
        chainman.LoadExternalBlockFile(file, &dbp, &unknown_parent);
        BOOST_CHECK(unknown_parent.empty());
    }
    const CBlockIndex *scanned_index{WITH_LOCK(
        chainman.GetMutex(),
        return blockman.LookupBlockIndex(scanned.GetHash()))};
    BOOST_REQUIRE(scanned_index);
    {
        LOCK(chainman.GetMutex());
        BOOST_CHECK(scanned_index->nStatus.hasData());
        BOOST_CHECK(scanned_index->GetBlockPos() == scanned_pos);
    }
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.ActivateBestChain(state, nullptr));
    }
    BOOST_CHECK_EQUAL(tip(), scanned_index);

    // Pruning the first large block's file removes it and its undo data and
    // nothing else.
    {
        LOCK(chainman.GetMutex());
        blockman.PruneOneBlockFile(large_pos.nFile);
    }
    blockman.UnlinkPrunedFiles({large_pos.nFile});
    BOOST_CHECK(!fs::exists(blockman.GetBlockPosFilename(large_pos)));
    BOOST_CHECK(!fs::exists(blockman.GetUndoPosFilename(large_pos)));
    {
        LOCK(chainman.GetMutex());
        BOOST_CHECK(!large_index->nStatus.hasData());
        BOOST_CHECK(after_index->nStatus.hasData());
    }
    CBlock read;
    BOOST_CHECK(blockman.ReadBlock(read, *after_index));
    BOOST_CHECK(blockman.ReadBlock(read, *scanned_index));
}

BOOST_AUTO_TEST_SUITE_END()
