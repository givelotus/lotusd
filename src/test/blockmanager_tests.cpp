// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <clientversion.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <lotus_v2/header.h>
#include <lotus_v2/transaction.h>
#include <pow/pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/solver.h>
#include <protocol.h>
#include <streams.h>
#include <util/fs.h>
#include <util/chaintype.h>
#include <validation.h>

#include <arith_uint256.h>

#include <cstdio>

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
    // simulate a well-formed genesis block being found at offset 12 in the
    // blk00000.dat file the block is found at offset 12 because there is a 12
    // byte serialization header consisting of 4 magic bytes + 8 length bytes
    // before each block in a well-formed blk file.
    const FlatFilePos pos{0, BLOCK_SERIALIZATION_HEADER_SIZE};
    blockman.UpdateBlockInfo(params->GenesisBlock(), 0, pos);
    // now simulate what happens after reindex for the first new block processed
    // the actual block contents don't matter, just that it's a block.
    // verify that the write position is just past the first record and the
    // second record's header. This is a check to make sure that
    // https://github.com/bitcoin/bitcoin/issues/21379 does not recur: one
    // serialization header, the serialized genesis block, then another
    // serialization header for the second block.
    FlatFilePos actual{blockman.WriteBlock(params->GenesisBlock(), 1)};
    BOOST_CHECK_EQUAL(actual.nPos,
                      BLOCK_SERIALIZATION_HEADER_SIZE +
                          ::GetSerializeSize(params->GenesisBlock()) +
                          BLOCK_SERIALIZATION_HEADER_SIZE);
}

namespace {
/**
 * A block whose serialization is at least min_bytes long: V2 spends of about
 * 16 MiB each, whose witnesses carry max-size arguments. Storage does not
 * validate, so only the encoding and the proof of work have to be right.
 */
CBlock MakeLargeBlock(const CChainParams &params, uint64_t min_bytes) {
    // Transactions of about 16 MiB each, so the block is large without any
    // one transaction being large.
    const size_t arg_bytes = lotus::v2::DefaultTxProfile.max_argument_bytes;
    const uint64_t tx_bytes{uint64_t{16} << 20};
    CBlock block;
    for (uint64_t total = 0; total < min_bytes; total += tx_bytes) {
        lotus::v2::Transaction tx;
        lotus::v2::Input in;
        in.prev_txid.fill(0x11);
        in.prev_txid[0] = uint8_t(block.vtx.size());
        in.sequence = CTxIn::SEQUENCE_FINAL;
        in.flags = 1;
        in.witnesses.push_back({{0x51}, {}, {}});
        in.witnesses[0].arguments.assign(
            tx_bytes / arg_bytes, std::vector<uint8_t>(arg_bytes, 0xab));
        tx.inputs.push_back(in);
        lotus::v2::Output out;
        out.value = 1000;
        out.branches.push_back(lotus::v2::Hash32{});
        out.branches[0].fill(0x33);
        out.paths.push_back({0});
        tx.outputs.push_back(out);
        block.vtx.push_back(
            MakeTransactionRef(CMutableTransaction::FromV2Transaction(tx)));
    }

    block.nHeaderVersion = lotus::v2::kHeaderVersion;
    block.nSize = ::GetSerializeSize(block);
    block.nBits =
        UintToArith256(params.GetConsensus().powLimit).GetCompact();
    while (!CheckProofOfWork(block.GetHash(), block.nBits,
                             params.GetConsensus())) {
        ++block.nNonce;
    }
    return block;
}
} // namespace

// A block of 128 MiB or more is valid in V2 (no consensus size cap), so the
// block store must write it and read it back instead of aborting.
BOOST_AUTO_TEST_CASE(blockmanager_large_block_round_trip) {
    const auto params{CreateChainParams(*m_node.args, ChainType::REGTEST)};
    KernelNotifications notifications{m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};

    // A small block first, so the large one cannot fit the current file.
    const FlatFilePos small_pos{blockman.WriteBlock(params->GenesisBlock(), 0)};
    BOOST_CHECK_EQUAL(small_pos.nFile, 0);

    const CBlock large{MakeLargeBlock(*params, MAX_BLOCKFILE_SIZE + 1)};
    const uint64_t large_size{::GetSerializeSize(large)};
    BOOST_REQUIRE_GT(large_size, MAX_BLOCKFILE_SIZE);

    const FlatFilePos large_pos{blockman.WriteBlock(large, 1)};
    BOOST_REQUIRE(!large_pos.IsNull());
    // It starts a file of its own.
    BOOST_CHECK_EQUAL(large_pos.nFile, 1);
    BOOST_CHECK_EQUAL(large_pos.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);

    // The next block goes to a new file again.
    const FlatFilePos next_pos{blockman.WriteBlock(params->GenesisBlock(), 2)};
    BOOST_CHECK_EQUAL(next_pos.nFile, 2);

    CBlock read_back;
    BOOST_REQUIRE(blockman.ReadBlock(read_back, large_pos));
    BOOST_CHECK_EQUAL(read_back.GetHash(), large.GetHash());
    BOOST_REQUIRE_EQUAL(read_back.vtx.size(), large.vtx.size());
    for (size_t i = 0; i < large.vtx.size(); ++i) {
        BOOST_CHECK(read_back.vtx[i]->GetHash() == large.vtx[i]->GetHash());
    }
    BOOST_CHECK_EQUAL(::GetSerializeSize(read_back), large_size);

    // The P2P serving path reads the record raw, bounded by its length.
    std::vector<uint8_t> raw;
    BOOST_REQUIRE(blockman.ReadRawBlock(raw, large_pos));
    BOOST_CHECK_EQUAL(raw.size(), large_size);
    {
        DataStream ss{};
        ss << large;
        BOOST_CHECK(std::equal(raw.begin(), raw.end(),
                               UCharCast(ss.data())));
    }

    CBlock small_back;
    BOOST_REQUIRE(blockman.ReadBlock(small_back, small_pos));
    BOOST_CHECK_EQUAL(small_back.GetHash(),
                      params->GenesisBlock().GetHash());
}

// Block file sizes and positions are 64-bit: a file holding one block of 4 GiB
// or more must not wrap its recorded size, or the next block would be written
// over it.
BOOST_AUTO_TEST_CASE(blockmanager_positions_past_u32) {
    const auto params{CreateChainParams(*m_node.args, ChainType::REGTEST)};
    KernelNotifications notifications{m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};
    const CBlock &genesis{params->GenesisBlock()};
    const uint64_t genesis_size{::GetSerializeSize(genesis)};

    // As after writing a block that ends just past 4 GiB in file 0.
    FlatFilePos far{};
    far.nFile = 0;
    far.nPos = uint64_t{0xffffff00};
    blockman.UpdateBlockInfo(genesis, 0, far);
    BOOST_CHECK_EQUAL(uint64_t{blockman.GetBlockFileInfo(0)->nSize},
                      uint64_t{0xffffff00} + genesis_size);

    // The file is full, so the next block starts file 1.
    const FlatFilePos next{blockman.WriteBlock(genesis, 1)};
    BOOST_CHECK_EQUAL(next.nFile, 1);
    BOOST_CHECK_EQUAL(next.nPos, BLOCK_SERIALIZATION_HEADER_SIZE);

    // Positions past 4 GiB survive the block index's disk encoding.
    CBlockIndex index{genesis};
    const BlockHash hash{genesis.GetHash()};
    index.phashBlock = &hash;
    {
        LOCK(::cs_main);
        index.nFile = 3;
        index.nDataPos = uint64_t{5} << 30;
        index.nUndoPos = (uint64_t{6} << 30) + 7;
        index.nStatus = index.nStatus.withData().withUndo();
    }
    DataStream ss{};
    ss << CDiskBlockIndex{&index};
    CDiskBlockIndex decoded;
    ss >> decoded;
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(uint64_t{decoded.GetBlockPos().nPos},
                          uint64_t{5} << 30);
        BOOST_CHECK_EQUAL(uint64_t{decoded.GetUndoPos().nPos},
                          (uint64_t{6} << 30) + 7);
    }
}

// The length of a block record is 64-bit, so a block of 4 GiB or more has a
// representable record. A length whose high half is set must be read as such:
// here it claims more than the file holds, so the read fails instead of
// returning the bytes its low half would select.
BOOST_AUTO_TEST_CASE(blockmanager_record_length_u64) {
    const auto params{CreateChainParams(*m_node.args, ChainType::REGTEST)};
    KernelNotifications notifications{m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};
    const CBlock &genesis{params->GenesisBlock()};
    const uint64_t genesis_size{::GetSerializeSize(genesis)};

    const FlatFilePos pos{blockman.WriteBlock(genesis, 0)};
    // WriteBlock closes the file, so its bytes are on disk.
    BOOST_REQUIRE(!pos.IsNull());

    // The record is the disk magic and a little-endian u64 length.
    const fs::path path{blockman.GetBlockPosFilename(pos)};
    {
        AutoFile file{fsbridge::fopen(path, "rb")};
        BOOST_REQUIRE(!file.IsNull());
        CMessageHeader::MessageMagic magic;
        uint64_t length;
        file >> magic >> length;
        BOOST_CHECK(magic == params->DiskMagic());
        BOOST_CHECK_EQUAL(length, genesis_size);
    }
    CBlock read_back;
    BOOST_REQUIRE(blockman.ReadBlock(read_back, pos));

    // Set the length's high half: 4 GiB more than the file holds.
    {
        AutoFile file{fsbridge::fopen(path, "rb+")};
        BOOST_REQUIRE(!file.IsNull());
        BOOST_REQUIRE_EQUAL(
            std::fseek(file.Get(), CMessageHeader::MESSAGE_START_SIZE,
                       SEEK_SET),
            0);
        file << uint64_t{genesis_size + (uint64_t{1} << 32)};
    }
    std::vector<uint8_t> raw;
    BOOST_CHECK(!blockman.ReadRawBlock(raw, pos));
}

// A block directory written with the old 8-byte record header (magic, u32
// length) is detected, so the node stops instead of reading every record
// wrong.
BOOST_AUTO_TEST_CASE(blockmanager_detects_old_record_header) {
    const auto params{CreateChainParams(*m_node.args, ChainType::REGTEST)};
    KernelNotifications notifications{m_node.exit_status};
    const BlockManager::Options blockman_opts{
        .chainparams = *params,
        .blocks_dir = m_args.GetBlocksDirPath(),
        .notifications = notifications,
    };
    BlockManager blockman{m_node.kernel->interrupt, blockman_opts};
    const CBlock &genesis{params->GenesisBlock()};

    // Current records, one block and then two.
    const FlatFilePos pos{blockman.WriteBlock(genesis, 0)};
    BOOST_REQUIRE(!pos.IsNull());
    BOOST_CHECK(!blockman.HasOldBlockRecords());
    BOOST_REQUIRE(!blockman.WriteBlock(genesis, 1).IsNull());
    BOOST_CHECK(!blockman.HasOldBlockRecords());

    // The same blocks with the old header.
    DataStream block{};
    block << genesis;
    const fs::path path{blockman.GetBlockPosFilename(pos)};
    {
        AutoFile file{fsbridge::fopen(path, "wb")};
        BOOST_REQUIRE(!file.IsNull());
        for (int i = 0; i < 2; ++i) {
            file << params->DiskMagic() << uint32_t(block.size());
            file.write(MakeByteSpan(block));
        }
    }
    BOOST_CHECK(blockman.HasOldBlockRecords());
    // Followed by zero-filled preallocation.
    {
        AutoFile file{fsbridge::fopen(path, "ab")};
        file.write(MakeByteSpan(std::vector<uint8_t>(4096, 0)));
    }
    BOOST_CHECK(blockman.HasOldBlockRecords());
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

    // They are 134 bytes header + a four-byte transaction count of zero
    constexpr int TEST_BLOCK_SIZE{138};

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

BOOST_AUTO_TEST_SUITE_END()
