// Copyright (c) 2011-2022 The Bitcoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockstorage.h>

#include <avalanche/processor.h>
#include <blockindexcomparators.h>
#include <chain.h>
#include <common/system.h>
#include <config.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <logging.h>
#include <pow/pow.h>
#include <reverse_iterator.h>
#include <streams.h>
#include <undo.h>
#include <util/batchpriority.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/signalinterrupt.h>
#include <validation.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <new>
#include <unordered_map>

#ifndef WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace node {

BlockManager::~BlockManager() {
    (void)FlushCachedUndoFile(-1, /*close_file=*/true);
#ifndef WIN32
    LOCK(m_read_fd_mutex);
    for (auto &slot : m_read_fds) {
        slot.file_num = -1;
        slot.fd.reset();
    }
#endif
}

#ifndef WIN32
std::shared_ptr<int> BlockManager::GetCachedBlockReadFd(int file_num) const {
    if (file_num < 0) return nullptr;
    {
        LOCK(m_read_fd_mutex);
        for (size_t i = 0; i < m_read_fds.size(); ++i) {
            if (m_read_fds[i].file_num == file_num && m_read_fds[i].fd) {
                if (i != 0) {
                    auto hit = m_read_fds[i];
                    for (size_t j = i; j > 0; --j) {
                        m_read_fds[j] = std::move(m_read_fds[j - 1]);
                    }
                    m_read_fds[0] = std::move(hit);
                }
                return m_read_fds[0].fd;
            }
        }
    }
    const fs::path path = BlockFileSeq().FileName(FlatFilePos{file_num, 0});
    const int raw_fd = ::open(path.c_str(), O_RDONLY);
    if (raw_fd < 0) {
        return nullptr;
    }
    std::shared_ptr<int> fd_holder(new int(raw_fd), [](int *p) {
        if (p) {
            if (*p >= 0) ::close(*p);
            delete p;
        }
    });
    {
        LOCK(m_read_fd_mutex);
        for (size_t i = 0; i < m_read_fds.size(); ++i) {
            if (m_read_fds[i].file_num == file_num && m_read_fds[i].fd) {
                return m_read_fds[i].fd;
            }
        }
        for (size_t j = m_read_fds.size() - 1; j > 0; --j) {
            m_read_fds[j] = std::move(m_read_fds[j - 1]);
        }
        m_read_fds[0] = CachedReadFd{file_num, fd_holder};
    }
    return fd_holder;
}

void BlockManager::EvictCachedBlockReadFds(const std::set<int> &files) const {
    LOCK(m_read_fd_mutex);
    for (auto &slot : m_read_fds) {
        if (slot.file_num >= 0 && files.count(slot.file_num)) {
            slot.file_num = -1;
            slot.fd.reset();
        }
    }
}
#endif

bool BlockManager::FlushCachedUndoFile(int file_num, bool close_file) const {
    LOCK(m_undo_write_mutex);
    if (!m_cached_undo_fp) return true;
    if (file_num != -1 && m_cached_undo_file != file_num) return true;
    bool ok = (std::fflush(m_cached_undo_fp) == 0);
    if (close_file) {
        if (std::fclose(m_cached_undo_fp) != 0) ok = false;
        m_cached_undo_fp = nullptr;
        m_cached_undo_file = -1;
        m_cached_undo_pos = 0;
    }
    return ok;
}

std::vector<CBlockIndex *> BlockManager::GetAllBlockIndices() {
    AssertLockHeld(cs_main);
    std::vector<CBlockIndex *> rv;
    rv.reserve(m_block_index.size());
    for (auto &[_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

CBlockIndex *BlockManager::LookupBlockIndex(const BlockHash &hash) {
    AssertLockHeld(cs_main);
    BlockMap::iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const CBlockIndex *BlockManager::LookupBlockIndex(const BlockHash &hash) const {
    AssertLockHeld(cs_main);
    BlockMap::const_iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

CBlockIndex *BlockManager::AddToBlockIndex(const CBlockHeader &block,
                                           CBlockIndex *&best_header) {
    AssertLockHeld(cs_main);

    const auto [mi, inserted] =
        m_block_index.try_emplace(block.GetHash(), block);
    if (!inserted) {
        return &mi->second;
    }
    CBlockIndex *pindexNew = &(*mi).second;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = 0;

    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = m_block_index.find(block.hashPrevBlock);
    if (miPrev != m_block_index.end()) {
        pindexNew->pprev = &(*miPrev).second;
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeReceived = GetTime();
    pindexNew->nTimeMax =
        (pindexNew->pprev
             ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime)
             : pindexNew->nTime);
    pindexNew->nChainWork =
        (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) +
        GetBlockProof(*pindexNew);
    pindexNew->RaiseValidity(BlockValidity::TREE);
    if (best_header == nullptr ||
        best_header->nChainWork < pindexNew->nChainWork) {
        best_header = pindexNew;
    }

    m_dirty_blockindex.insert(pindexNew);
    return pindexNew;
}

void BlockManager::PruneOneBlockFile(const int fileNumber) {
    AssertLockHeld(cs_main);
    m_prune_height_cache.reset();
    LOCK(cs_LastBlockFile);

    for (auto &entry : m_block_index) {
        CBlockIndex *pindex = &entry.second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus = pindex->nStatus.withData(false).withUndo(false);
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            m_dirty_blockindex.insert(pindex);

            // Prune from m_blocks_unlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // m_blocks_unlinked or setBlockIndexCandidates.
            auto range = m_blocks_unlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex *, CBlockIndex *>::iterator _it =
                    range.first;
                range.first++;
                if (_it->second == pindex) {
                    m_blocks_unlinked.erase(_it);
                }
            }
        }
    }

    m_blockfile_info[fileNumber].SetNull();
    m_dirty_fileinfo.insert(fileNumber);
}

void BlockManager::FindFilesToPruneManual(std::set<int> &setFilesToPrune,
                                          int nManualPruneHeight,
                                          const Chainstate &chain,
                                          ChainstateManager &chainman) {
    assert(IsPruneMode() && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chain.m_chain.Height() < 0) {
        return;
    }

    // last block to prune is the lesser of (user-specified height,
    // MIN_BLOCKS_TO_KEEP from the tip)
    const auto [min_block_to_prune, last_block_can_prune] =
        chainman.GetPruneRange(chain, nManualPruneHeight);
    int count = 0;
    for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum();
         fileNumber++) {
        const auto &fileinfo = m_blockfile_info[fileNumber];
        if (fileinfo.nSize == 0 ||
            fileinfo.nHeightLast > (unsigned)last_block_can_prune ||
            fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
            continue;
        }

        PruneOneBlockFile(fileNumber);
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogPrintf("[%s] Prune (Manual): prune_height=%d removed %d blk/rev pairs\n",
              chain.GetRole(), last_block_can_prune, count);
}

void BlockManager::FindFilesToPrune(std::set<int> &setFilesToPrune,
                                    int last_prune, const Chainstate &chain,
                                    ChainstateManager &chainman) {
    LOCK2(cs_main, cs_LastBlockFile);
    // Distribute our -prune budget over all chainstates.
    const auto target = std::max(MIN_DISK_SPACE_FOR_BLOCK_FILES,
                                 GetPruneTarget() / chainman.GetAll().size());

    if (chain.m_chain.Height() < 0 || target == 0) {
        return;
    }
    if (static_cast<uint64_t>(chain.m_chain.Height()) <=
        chainman.GetParams().PruneAfterHeight()) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] =
        chainman.GetPruneRange(chain, last_prune);

    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files,
    // so we should leave a buffer under our target to account for another
    // allocation before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count = 0;

    if (nCurrentUsage + nBuffer >= target) {
        // On a prune event, the chainstate DB is flushed.
        // To avoid excessive prune events negating the benefit of high dbcache
        // values, we should not prune too rapidly.
        // So when pruning in IBD, increase the buffer a bit to avoid a re-prune
        // too soon.
        if (chainman.IsInitialBlockDownload()) {
            // Since this is only relevant during IBD, we use a fixed 10%
            nBuffer += target / 10;
        }

        for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum();
             fileNumber++) {
            const auto &fileinfo = m_blockfile_info[fileNumber];
            nBytesToPrune = fileinfo.nSize + fileinfo.nUndoSize;

            if (fileinfo.nSize == 0) {
                continue;
            }

            if (nCurrentUsage + nBuffer < target) { // are we below our target?
                break;
            }

            // don't prune files that could have a block that's not within the
            // allowable prune range for the chain being pruned.
            if (fileinfo.nHeightLast > (unsigned)last_block_can_prune ||
                fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
                continue;
            }

            PruneOneBlockFile(fileNumber);
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    LogDebug(BCLog::PRUNE,
             "[%s] target=%dMiB actual=%dMiB diff=%dMiB min_height=%d "
             "max_prune_height=%d removed %d blk/rev pairs\n",
             chain.GetRole(), target / 1024 / 1024, nCurrentUsage / 1024 / 1024,
             (int64_t(target) - int64_t(nCurrentUsage)) / 1024 / 1024,
             min_block_to_prune, last_block_can_prune, count);
}

void BlockManager::UpdatePruneLock(const std::string &name,
                                   const PruneLockInfo &lock_info) {
    AssertLockHeld(::cs_main);
    m_prune_locks[name] = lock_info;
}

CBlockIndex *BlockManager::InsertBlockIndex(const BlockHash &hash) {
    AssertLockHeld(cs_main);

    if (hash.IsNull()) {
        return nullptr;
    }

    const auto [mi, inserted] = m_block_index.try_emplace(hash);
    CBlockIndex *pindex = &(*mi).second;
    if (inserted) {
        pindex->phashBlock = &((*mi).first);
    }
    return pindex;
}

bool BlockManager::LoadBlockIndex(
    const std::optional<BlockHash> &snapshot_blockhash) {
    AssertLockHeld(cs_main);
    if (!m_block_tree_db->LoadBlockIndexGuts(
            GetConsensus(),
            [this](const BlockHash &hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                return this->InsertBlockIndex(hash);
            },
            m_interrupt)) {
        return false;
    }

    if (snapshot_blockhash) {
        const AssumeutxoData au_data =
            *Assert(GetParams().AssumeutxoForBlockhash(*snapshot_blockhash));
        m_snapshot_height = au_data.height;
        CBlockIndex *base{LookupBlockIndex(*snapshot_blockhash)};

        // Since m_chain_tx_count (responsible for estimated progress) isn't
        // persisted to disk, we must bootstrap the value for assumedvalid
        // chainstates from the hardcoded assumeutxo chainparams.
        base->m_chain_tx_count = au_data.m_chain_tx_count;
        LogInfoEvent(
            BCLog::ALL, "snapshot_chain_tx_count_restored",
            "[snapshot] set m_chain_tx_count={chain_tx_count} for {block_hash}")
            .Field(BCLog::LogField::ChainTxCount, au_data.m_chain_tx_count)
            .Field(BCLog::LogField::BlockHash, *snapshot_blockhash);
    } else {
        // If this isn't called with a snapshot blockhash, make sure the cached
        // snapshot height is null. This is relevant during snapshot
        // completion, when the blockman may be loaded with a height that then
        // needs to be cleared after the snapshot is fully validated.
        m_snapshot_height.reset();
    }

    Assert(m_snapshot_height.has_value() == snapshot_blockhash.has_value());

    // Calculate nChainWork
    std::vector<CBlockIndex *> vSortedByHeight{GetAllBlockIndices()};
    std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
              CBlockIndexHeightOnlyComparator());

    CBlockIndex *previous_index{nullptr};
    for (CBlockIndex *pindex : vSortedByHeight) {
        if (m_interrupt) {
            return false;
        }
        if (previous_index && pindex->nHeight > previous_index->nHeight + 1) {
            LogError("%s: block index is non-contiguous, index of height %d "
                     "missing\n",
                     __func__, previous_index->nHeight + 1);
            return false;
        }
        previous_index = pindex;

        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) +
                             GetBlockProof(*pindex);
        pindex->nTimeMax =
            (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime)
                           : pindex->nTime);

        // We can link the chain of blocks for which we've received
        // transactions at some point, or blocks that are assumed-valid on the
        // basis of snapshot load (see PopulateAndValidateSnapshot()).
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            const uint64_t prevNChainTx =
                pindex->pprev ? pindex->pprev->m_chain_tx_count : 0;
            if (m_snapshot_height && pindex->nHeight == *m_snapshot_height &&
                pindex->GetBlockHash() == *snapshot_blockhash) {
                // Should have been set above; don't disturb it with code below.
                Assert(pindex->m_chain_tx_count > 0);
            } else if (prevNChainTx == 0 && pindex->pprev) {
                pindex->m_chain_tx_count = 0;
                m_blocks_unlinked.insert(std::make_pair(pindex->pprev, pindex));
            } else {
                pindex->m_chain_tx_count = prevNChainTx + pindex->nTx;
            }
        }

        if (!pindex->nStatus.hasFailed() && pindex->pprev &&
            pindex->pprev->nStatus.hasFailed()) {
            pindex->nStatus = pindex->nStatus.withFailedParent();
            m_dirty_blockindex.insert(pindex);
        }

        if (pindex->pprev) {
            pindex->BuildSkip();
        }
    }

    return true;
}

void BlockManager::WriteBlockIndexDB() {
    std::vector<std::pair<int, const CBlockFileInfo *>> vFiles;
    vFiles.reserve(m_dirty_fileinfo.size());
    for (int i : m_dirty_fileinfo) {
        vFiles.push_back(std::make_pair(i, &m_blockfile_info[i]));
    }

    m_dirty_fileinfo.clear();

    std::vector<const CBlockIndex *> vBlocks;
    vBlocks.reserve(m_dirty_blockindex.size());
    for (const CBlockIndex *cbi : m_dirty_blockindex) {
        vBlocks.push_back(cbi);
    }

    m_dirty_blockindex.clear();

    int max_blockfile =
        WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    m_block_tree_db->WriteBatchSync(
        vFiles, max_blockfile, vBlocks,
        m_dirty_finalized_block ? &m_finalized_block : nullptr);
    m_dirty_finalized_block = false;
}

void BlockManager::SetFinalizedBlock(const std::optional<BlockHash> &hash) {
    AssertLockHeld(::cs_main);
    if (m_finalized_block != hash) {
        m_finalized_block = hash;
        m_dirty_finalized_block = true;
    }
}

bool BlockManager::HasOldBlockRecords() const {
    const fs::path path{GetBlockPosFilename(FlatFilePos{0, 0})};
    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) {
        return false;
    }
    std::FILE *f{file.Get()};
    if (std::fseek(f, 0, SEEK_END) != 0) {
        return false;
    }
    const long end{std::ftell(f)};
    std::array<uint8_t, 12> head{};
    if (end < long(head.size()) || std::fseek(f, 0, SEEK_SET) != 0 ||
        std::fread(head.data(), 1, head.size(), f) != head.size()) {
        return false;
    }
    const auto &magic{GetParams().DiskMagic()};
    if (!std::equal(magic.begin(), magic.end(), head.begin())) {
        return false;
    }
    const uint64_t size{uint64_t(end)};
    // A record ends at the end of the file, at the next record's magic, or
    // where the file's zero-filled preallocation begins.
    const auto ends_at{[&](uint64_t pos) {
        if (pos == size) {
            return true;
        }
        std::array<uint8_t, 4> next{};
        if (pos > size - next.size() || std::fseek(f, long(pos), SEEK_SET) != 0 ||
            std::fread(next.data(), 1, next.size(), f) != next.size()) {
            return false;
        }
        return std::equal(magic.begin(), magic.end(), next.begin()) ||
               next == std::array<uint8_t, 4>{};
    }};
    const uint64_t length64{ReadLE64(head.data() + 4)};
    const uint64_t length32{ReadLE32(head.data() + 4)};
    const bool current{length64 <= size - BLOCK_SERIALIZATION_HEADER_SIZE &&
                       ends_at(BLOCK_SERIALIZATION_HEADER_SIZE + length64)};
    const bool old{length32 <= size - 8 && ends_at(8 + length32)};
    return old && !current;
}

bool BlockManager::LoadBlockIndexDB(
    const std::optional<BlockHash> &snapshot_blockhash) {
    if (!LoadBlockIndex(snapshot_blockhash)) {
        return false;
    }
    if (HasOldBlockRecords()) {
        LogError("%s: the block files use the old 8-byte record header, "
                 "which this version does not read. Remove the blocks "
                 "directory and sync again.\n",
                 __func__);
        return false;
    }
    int max_blockfile_num{0};

    if (BlockHash finalized; m_block_tree_db->ReadFinalizedBlock(finalized)) {
        m_finalized_block = finalized;
    }

    // Load block file info
    m_block_tree_db->ReadLastBlockFile(max_blockfile_num);
    m_blockfile_info.resize(max_blockfile_num + 1);
    LogInfoEvent(BCLog::ALL, "block_file_last_number",
                 "{source_function}: last block file = {file_number}")
        .Field(BCLog::LogField::SourceFunction, __func__)
        .Field(BCLog::LogField::FileNumber, max_blockfile_num);
    for (int nFile = 0; nFile <= max_blockfile_num; nFile++) {
        m_block_tree_db->ReadBlockFileInfo(nFile, m_blockfile_info[nFile]);
    }
    LogInfoEvent(BCLog::ALL, "block_file_last_info",
                 "{source_function}: last block file info: {block_file_info}")
        .Field(BCLog::LogField::SourceFunction, __func__)
        .Field(BCLog::LogField::BlockFileInfo,
               m_blockfile_info[max_blockfile_num].ToString())
        .Field(BCLog::LogField::FileNumber, max_blockfile_num)
        .Field(BCLog::LogField::FileBlocks,
               m_blockfile_info[max_blockfile_num].nBlocks)
        .Field(BCLog::LogField::BlockFileBytes,
               m_blockfile_info[max_blockfile_num].nSize)
        .Field(BCLog::LogField::UndoFileBytes,
               m_blockfile_info[max_blockfile_num].nUndoSize)
        .Field(BCLog::LogField::FileFirstHeight,
               m_blockfile_info[max_blockfile_num].nHeightFirst)
        .Field(BCLog::LogField::FileLastHeight,
               m_blockfile_info[max_blockfile_num].nHeightLast)
        .Field(BCLog::LogField::FileFirstTimeSeconds,
               m_blockfile_info[max_blockfile_num].nTimeFirst)
        .Field(BCLog::LogField::FileLastTimeSeconds,
               m_blockfile_info[max_blockfile_num].nTimeLast);
    for (int nFile = max_blockfile_num + 1; true; nFile++) {
        CBlockFileInfo info;
        if (m_block_tree_db->ReadBlockFileInfo(nFile, info)) {
            m_blockfile_info.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogInfoEvent(BCLog::ALL, "block_files_checking",
                 "Checking all blk files are present...");
    std::set<int> setBlkDataFiles;
    for (const auto &[_, block_index] : m_block_index) {
        if (block_index.nStatus.hasData()) {
            setBlkDataFiles.insert(block_index.nFile);
        }
    }

    for (const int i : setBlkDataFiles) {
        FlatFilePos pos(i, 0);
        if (OpenBlockFile(pos, true).IsNull()) {
            return false;
        }
    }

    {
        // Initialize the blockfile cursors.
        LOCK(cs_LastBlockFile);
        for (size_t i = 0; i < m_blockfile_info.size(); ++i) {
            const auto last_height_in_file = m_blockfile_info[i].nHeightLast;
            m_blockfile_cursors[BlockfileTypeForHeight(last_height_in_file)] = {
                static_cast<int>(i), 0};
        }
    }

    // Check whether we have ever pruned block & undo files
    m_block_tree_db->ReadFlag("prunedblockfiles", m_have_pruned);
    if (m_have_pruned) {
        LogInfoEvent(
            BCLog::ALL, "block_files_previously_pruned",
            "LoadBlockIndexDB(): Block files have previously been pruned");
    }

    // Check whether we need to continue reindexing
    if (m_block_tree_db->IsReindexing()) {
        m_blockfiles_indexed = false;
    }

    return true;
}

void BlockManager::ScanAndUnlinkAlreadyPrunedFiles() {
    AssertLockHeld(::cs_main);
    int max_blockfile =
        WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_have_pruned) {
        return;
    }

    std::set<int> block_files_to_prune;
    for (int file_number = 0; file_number < max_blockfile; file_number++) {
        if (m_blockfile_info[file_number].nSize == 0) {
            block_files_to_prune.insert(file_number);
        }
    }

    UnlinkPrunedFiles(block_files_to_prune);
}

const CBlockIndex *
BlockManager::GetLastCheckpoint(const CCheckpointData &data) {
    const MapCheckpoints &checkpoints = data.mapCheckpoints;

    for (const MapCheckpoints::value_type &i : reverse_iterate(checkpoints)) {
        const BlockHash &hash = i.second;
        const CBlockIndex *pindex = LookupBlockIndex(hash);
        if (pindex) {
            return pindex;
        }
    }

    return nullptr;
}

bool BlockManager::IsBlockPruned(const CBlockIndex &block) const {
    AssertLockHeld(::cs_main);
    return (m_have_pruned && !block.nStatus.hasData() && block.nTx > 0);
}

const CBlockIndex *
BlockManager::GetFirstBlock(const CBlockIndex &upper_block,
                            std::function<bool(BlockStatus)> status_test,
                            const CBlockIndex *lower_block) const {
    AssertLockHeld(::cs_main);
    const CBlockIndex *last_block = &upper_block;
    // 'upper_block' satisfy the test
    assert(status_test(last_block->nStatus));
    while (last_block->pprev && status_test(last_block->pprev->nStatus)) {
        if (lower_block) {
            // Return if we reached the lower_block
            if (last_block == lower_block) {
                return lower_block;
            }
            // if range was surpassed, means that 'lower_block' is not part of
            // the 'upper_block' chain and so far this is not allowed.
            assert(last_block->nHeight >= lower_block->nHeight);
        }
        last_block = last_block->pprev;
    }
    assert(last_block != nullptr);
    return last_block;
}

std::optional<int> BlockManager::GetPruneHeight(const CBlockIndex *tip) const {
    AssertLockHeld(::cs_main);
    if (!tip || tip->nHeight == 0) return std::nullopt;

    // Between prunes, block and undo data can only become available. On the
    // shared part of the old and new chains, skip the verified suffix and
    // recheck its old boundary in case background validation filled a gap.
    const CBlockIndex *shared = nullptr;
    int last_missing = 0;
    if (m_prune_height_cache) {
        const CBlockIndex *previous = LookupBlockIndex(m_prune_height_cache->tip);
        if (previous) {
            shared = LastCommonAncestor(tip, previous);
            last_missing = m_prune_height_cache->last_missing_height;
        }
    }

    const CBlockIndex *block = tip;
    while (block->nHeight > 0 && block->nStatus.hasData() && block->nStatus.hasUndo()) {
        if (block == shared && block->nHeight > last_missing) {
            block = block->GetAncestor(last_missing);
        } else {
            block = block->pprev;
        }
    }
    m_prune_height_cache = PruneHeightCache{tip->GetBlockHash(), block->nHeight};
    return block->nHeight > 0 ? std::optional<int>(block->nHeight) : std::nullopt;
}

bool BlockManager::CheckBlockDataAvailability(const CBlockIndex &upper_block,
                                              const CBlockIndex &lower_block) {
    if (!(upper_block.nStatus.hasData())) {
        return false;
    }
    return GetFirstBlock(
               upper_block,
               [](const BlockStatus &status) { return status.hasData(); },
               &lower_block) == &lower_block;
}

// If we're using -prune with -reindex, then delete block files that will be
// ignored by the reindex.  Since reindexing works by starting at block file 0
// and looping until a blockfile is missing, do the same here to delete any
// later block files after a gap. Also delete all rev files since they'll be
// rewritten by the reindex anyway. This ensures that m_blockfile_info is in
// sync with what's actually on disk by the time we start downloading, so that
// pruning works correctly.
void BlockManager::CleanupBlockRevFiles() const {
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogInfoEvent(BCLog::ALL, "block_files_prune_reindex_cleaning",
                 "Removing unusable blk?????.dat and rev?????.dat files for "
                 "-reindex with -prune");
    for (const auto &file : fs::directory_iterator{m_opts.blocks_dir}) {
        const std::string path = fs::PathToString(file.path().filename());
        if (fs::is_regular_file(file) && path.length() == 12 &&
            path.ends_with(".dat")) {
            if (path.starts_with("blk")) {
                mapBlockFiles[path.substr(3, 5)] = file.path();
            } else if (path.starts_with("rev")) {
                remove(file.path());
            }
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by keeping
    // a separate counter. Once we hit a gap (or if 0 doesn't exist) start
    // removing block files.
    int contiguousCounter = 0;
    for (const auto &item : mapBlockFiles) {
        if (LocaleIndependentAtoi<int>(item.first) == contiguousCounter) {
            contiguousCounter++;
            continue;
        }
        remove(item.second);
    }
}

CBlockFileInfo *BlockManager::GetBlockFileInfo(size_t n) {
    LOCK(cs_LastBlockFile);

    return &m_blockfile_info.at(n);
}

bool BlockManager::ReadBlockUndo(CBlockUndo &blockundo,
                                 const CBlockIndex &index) const {
    const FlatFilePos pos{WITH_LOCK(::cs_main, return index.GetUndoPos())};

    if (pos.IsNull()) {
        LogError("%s: no undo data available\n", __func__);
        return false;
    }

    // Ensure any buffered undo writes to this file are visible before reading
    (void)FlushCachedUndoFile(pos.nFile, /*close_file=*/false);

    // Open history file to read
    AutoFile filein{OpenUndoFile(pos, true)};
    if (filein.IsNull()) {
        LogError("OpenUndoFile failed for %s\n", pos.ToString());
        return false;
    }

    // Read block
    uint256 hashChecksum;
    // Use HashVerifier as reserializing may lose data
    // c.f. commit 80df982ab2f63e60edc1033d1ef8929c837d00c5
    HashVerifier verifier{filein};
    try {
        verifier << index.pprev->GetBlockHash();
        verifier >> blockundo;
        filein >> hashChecksum;
    } catch (const std::exception &e) {
        LogError("%s: Deserialize or I/O error - %s\n", __func__, e.what());
        return false;
    }

    // Verify checksum
    if (hashChecksum != verifier.GetHash()) {
        LogError("%s: Checksum mismatch\n", __func__);
        return false;
    }

    return true;
}

bool BlockManager::FlushUndoFile(int block_file, bool finalize) {
    if (!FlushCachedUndoFile(block_file, /*close_file=*/true)) {
        m_opts.notifications.flushError(
            "Flushing undo file to disk failed. This is likely the "
            "result of an I/O error.");
        return false;
    }
    FlatFilePos undo_pos_old(block_file,
                             m_blockfile_info[block_file].nUndoSize);
    if (!UndoFileSeq().Flush(undo_pos_old, finalize)) {
        m_opts.notifications.flushError(
            "Flushing undo file to disk failed. This is likely the "
            "result of an I/O error.");
        return false;
    }
    return true;
}

bool BlockManager::FlushBlockFile(int blockfile_num, bool fFinalize,
                                  bool finalize_undo) {
    bool success = true;
    LOCK(cs_LastBlockFile);

    if (m_blockfile_info.empty()) {
        // Return if we haven't loaded any blockfiles yet. This happens during
        // chainstate init, when we call
        // ChainstateManager::MaybeRebalanceCaches() (which then calls
        // FlushStateToDisk()), resulting in a call to this function before we
        // have populated `m_blockfile_info` via LoadBlockIndexDB().
        return true;
    }
    assert(static_cast<int>(m_blockfile_info.size()) > blockfile_num);

    FlatFilePos block_pos_old(blockfile_num,
                              m_blockfile_info[blockfile_num].nSize);
    if (!BlockFileSeq().Flush(block_pos_old, fFinalize)) {
        m_opts.notifications.flushError(
            "Flushing block file to disk failed. This is likely the "
            "result of an I/O error.");
        success = false;
    }
    // we do not always flush the undo file, as the chain tip may be lagging
    // behind the incoming blocks,
    // e.g. during IBD or a sync after a node going offline
    if (!fFinalize || finalize_undo) {
        if (!FlushUndoFile(blockfile_num, finalize_undo)) {
            success = false;
        }
    }
    return success;
}

BlockfileType BlockManager::BlockfileTypeForHeight(int height) {
    if (!m_snapshot_height) {
        return BlockfileType::NORMAL;
    }
    return (height >= *m_snapshot_height) ? BlockfileType::ASSUMED
                                          : BlockfileType::NORMAL;
}

bool BlockManager::FlushChainstateBlockFile(int tip_height) {
    LOCK(cs_LastBlockFile);
    auto &cursor = m_blockfile_cursors[BlockfileTypeForHeight(tip_height)];
    // If the cursor does not exist, it means an assumeutxo snapshot is loaded,
    // but no blocks past the snapshot height have been written yet, so there
    // is no data associated with the chainstate, and it is safe not to flush.
    if (cursor) {
        return FlushBlockFile(cursor->file_num, /*fFinalize=*/false,
                              /*finalize_undo=*/false);
    }
    // No need to log warnings in this case.
    return true;
}

uint64_t BlockManager::CalculateCurrentUsage() {
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo &file : m_blockfile_info) {
        retval += file.nSize + file.nUndoSize;
    }

    return retval;
}

uint64_t
BlockManager::RegisterUnlinkFilesCallback(UnlinkFilesCallback callback) {
    LOCK(m_unlink_callbacks_mutex);
    const uint64_t handle = m_next_unlink_callback++;
    m_unlink_callbacks.emplace(handle, std::move(callback));
    return handle;
}

void BlockManager::UnregisterUnlinkFilesCallback(uint64_t handle) {
    LOCK(m_unlink_callbacks_mutex);
    m_unlink_callbacks.erase(handle);
}

bool BlockManager::MayAppendToBlockFile(int file_num) {
    LOCK(cs_LastBlockFile);
    for (const auto &cursor : m_blockfile_cursors) {
        if (cursor && cursor->file_num == file_num) {
            return true;
        }
    }
    return file_num > MaxBlockfileNum();
}

void BlockManager::UnlinkPrunedFiles(
    const std::set<int> &setFilesToPrune) const {
    for (const int i : setFilesToPrune) {
        (void)FlushCachedUndoFile(i, /*close_file=*/true);
    }
#ifndef WIN32
    EvictCachedBlockReadFds(setFilesToPrune);
#endif
    {
        // Under the mutex, so no callback runs after its unregistration.
        LOCK(m_unlink_callbacks_mutex);
        for (const auto &[handle, callback] : m_unlink_callbacks) {
            callback(setFilesToPrune);
        }
    }
    std::error_code error_code;
    for (const int i : setFilesToPrune) {
        FlatFilePos pos(i, 0);
        const bool removed_blockfile{
            fs::remove(BlockFileSeq().FileName(pos), error_code)};
        const bool removed_undofile{
            fs::remove(UndoFileSeq().FileName(pos), error_code)};
        if (removed_blockfile || removed_undofile) {
            LogDebug(BCLog::BLOCKSTORE, "Prune: %s deleted blk/rev (%05u)\n",
                     __func__, i);
        }
    }
}

FlatFileSeq BlockManager::BlockFileSeq() const {
    return FlatFileSeq(m_opts.blocks_dir, "blk",
                       m_opts.fast_prune ? 0x4000 /* 16kb */
                                         : BLOCKFILE_CHUNK_SIZE);
}

FlatFileSeq BlockManager::UndoFileSeq() const {
    return FlatFileSeq(m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE);
}

AutoFile BlockManager::OpenBlockFile(const FlatFilePos &pos,
                                     bool fReadOnly) const {
    return AutoFile{BlockFileSeq().Open(pos, fReadOnly)};
}

/** Open an undo file (rev?????.dat) */
AutoFile BlockManager::OpenUndoFile(const FlatFilePos &pos,
                                    bool fReadOnly) const {
    return AutoFile{UndoFileSeq().Open(pos, fReadOnly)};
}

fs::path BlockManager::GetBlockPosFilename(const FlatFilePos &pos) const {
    return BlockFileSeq().FileName(pos);
}

fs::path BlockManager::GetUndoPosFilename(const FlatFilePos &pos) const {
    return UndoFileSeq().FileName(pos);
}

FlatFilePos BlockManager::FindNextBlockPos(uint64_t nAddSize,
                                           unsigned int nHeight,
                                           uint64_t nTime) {
    LOCK(cs_LastBlockFile);

    const BlockfileType chain_type = BlockfileTypeForHeight(nHeight);

    if (!m_blockfile_cursors[chain_type]) {
        // If a snapshot is loaded during runtime, we may not have initialized
        // this cursor yet.
        assert(chain_type == BlockfileType::ASSUMED);
        const auto new_cursor = BlockfileCursor{this->MaxBlockfileNum() + 1};
        m_blockfile_cursors[chain_type] = new_cursor;
        LogDebug(BCLog::BLOCKSTORE,
                 "[%s] initializing blockfile cursor to %s\n", chain_type,
                 new_cursor);
    }
    const int last_blockfile = m_blockfile_cursors[chain_type]->file_num;

    int nFile = last_blockfile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }

    bool finalize_undo = false;
    uint64_t max_blockfile_size{MAX_BLOCKFILE_SIZE};
    // Use smaller blockfiles in test-only -fastprune mode - but avoid
    // the possibility of having a block not fit into the block file.
    if (m_opts.fast_prune) {
        max_blockfile_size = 0x10000; // 64kiB
    }
    // A block larger than a block file is valid: consensus does not cap block
    // size. It gets a file of its own, which may exceed the usual maximum, and
    // the next block starts a new file.
    if (nAddSize >= max_blockfile_size) {
        max_blockfile_size = nAddSize + 1;
    }

    while (m_blockfile_info[nFile].nSize + nAddSize >= max_blockfile_size) {
        // when the undo file is keeping up with the block file, we want to
        // flush it explicitly when it is lagging behind (more blocks arrive
        // than are being connected), we let the undo block write case
        // handle it
        finalize_undo =
            (static_cast<int>(m_blockfile_info[nFile].nHeightLast) ==
             Assert(m_blockfile_cursors[chain_type])->undo_height);

        // Try the next unclaimed blockfile number
        nFile = this->MaxBlockfileNum() + 1;
        // Set to increment MaxBlockfileNum() for next iteration
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};

        if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
            m_blockfile_info.resize(nFile + 1);
        }
    }
    FlatFilePos pos;
    pos.nFile = nFile;
    pos.nPos = m_blockfile_info[nFile].nSize;

    if (nFile != last_blockfile) {
        LogDebug(BCLog::BLOCKSTORE,
                 "Leaving block file %i: %s (onto %i) (height %i)\n",
                 last_blockfile, m_blockfile_info[last_blockfile].ToString(),
                 nFile, nHeight);

        // Do not propagate the return code. The flush concerns a previous
        // block and undo file that has already been written to. If a flush
        // fails here, and we crash, there is no expected additional block
        // data inconsistency arising from the flush failure here. However,
        // the undo data may be inconsistent after a crash if the flush is
        // called during a reindex. A flush error might also leave some of
        // the data files untrimmed.
        if (!FlushBlockFile(last_blockfile, /*fFinalize=*/true,
                            finalize_undo)) {
            LogPrintLevel(
                BCLog::BLOCKSTORE, BCLog::Level::Warning,
                "Failed to flush previous block file %05i (finalize=1, "
                "finalize_undo=%i) before opening new block file %05i\n",
                last_blockfile, finalize_undo, nFile);
        }
        // No undo data yet in the new file, so reset our undo-height tracking.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    m_blockfile_info[nFile].AddBlock(nHeight, nTime);
    m_blockfile_info[nFile].nSize += nAddSize;

    bool out_of_space;
    size_t bytes_allocated =
        BlockFileSeq().Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        m_opts.notifications.fatalError("Disk space is too low!",
                                        _("Disk space is too low!"));
        return {};
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    m_dirty_fileinfo.insert(nFile);
    return pos;
}

void BlockManager::UpdateBlockInfo(const CBlock &block, unsigned int nHeight,
                                   const FlatFilePos &pos) {
    LOCK(cs_LastBlockFile);

    // Update the cursor so it points to the last file.
    const BlockfileType chain_type{BlockfileTypeForHeight(nHeight)};
    auto &cursor{m_blockfile_cursors[chain_type]};
    if (!cursor || cursor->file_num < pos.nFile) {
        m_blockfile_cursors[chain_type] = BlockfileCursor{pos.nFile};
    }

    // Update the file information with the current block.
    const uint64_t added_size = ::GetSerializeSize(block);
    const int nFile = pos.nFile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }
    m_blockfile_info[nFile].AddBlock(nHeight, block.GetBlockTime());
    m_blockfile_info[nFile].nSize =
        std::max(pos.nPos + added_size, m_blockfile_info[nFile].nSize);
    m_dirty_fileinfo.insert(nFile);
}

bool BlockManager::FindUndoPos(BlockValidationState &state, int nFile,
                               FlatFilePos &pos, uint64_t nAddSize) {
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    pos.nPos = m_blockfile_info[nFile].nUndoSize;
    m_blockfile_info[nFile].nUndoSize += nAddSize;
    m_dirty_fileinfo.insert(nFile);

    bool out_of_space;
    size_t bytes_allocated =
        UndoFileSeq().Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        return FatalError(m_opts.notifications, state, "Disk space is too low!",
                          _("Disk space is too low!"));
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    return true;
}

std::optional<PreparedBlockUndo> PrepareBoundedBlockUndo(
    const CBlockUndo &undo, const BlockHash &parent_hash) {
    // Each vector count fits in nine bytes. For each input 32 bytes covers
    // the height, legacy version, compressed amount and script length prefix.
    constexpr size_t limit = 2 * 1024 * 1024;
    size_t bound = 9;
    for (const auto &tx : undo.vtxundo) {
        if (limit - bound < 9) return std::nullopt;
        bound += 9;
        for (const auto &coin : tx.vprevout) {
            const size_t script_size = coin.GetTxOut().scriptPubKey.size();
            if (limit - bound < 32 || script_size > limit - bound - 32) {
                return std::nullopt;
            }
            bound += 32 + script_size;
        }
    }
    try {
        PreparedBlockUndo result;
        result.payload.reserve(bound);
        result.payload << undo;
        HashWriter hasher;
        hasher << parent_hash;
        hasher.write(MakeByteSpan(result.payload));
        result.checksum = hasher.GetHash();
        return result;
    } catch (const std::bad_alloc &) {
        return std::nullopt;
    }
}

bool BlockManager::WriteBlockUndo(const CBlockUndo &blockundo,
                                  BlockValidationState &state,
                                  CBlockIndex &block,
                                  const PreparedBlockUndo *prepared) {
    AssertLockHeld(::cs_main);
    const BlockfileType type = BlockfileTypeForHeight(block.nHeight);
    auto &cursor =
        *Assert(WITH_LOCK(cs_LastBlockFile, return m_blockfile_cursors[type]));

    // Write undo information to disk
    if (block.GetUndoPos().IsNull()) {
        FlatFilePos pos;
        DataStream undo_stream{};
        if (!prepared) {
            undo_stream.reserve(blockundo.vtxundo.size() * 64 + 32);
            undo_stream << blockundo;
        }
        const auto &payload = prepared ? prepared->payload : undo_stream;
        const uint64_t blockundo_size{payload.size()};
        if (!FindUndoPos(state, block.nFile, pos,
                         blockundo_size + UNDO_DATA_DISK_OVERHEAD)) {
            LogErrorEvent(BCLog::ALL, "undo_position_failed",
                          "FindUndoPos failed");
            return false;
        }
        // Compute checksum (if not already prepared) before taking undo write lock
        uint256 computed_checksum;
        const uint256 *checksum_ptr = nullptr;
        if (prepared) {
            checksum_ptr = &prepared->checksum;
        } else {
            HashWriter hasher{};
            hasher << block.pprev->GetBlockHash();
            hasher.write(MakeByteSpan(payload));
            computed_checksum = hasher.GetHash();
            checksum_ptr = &computed_checksum;
        }

        // Write header, payload, and checksum via cached buffered undo file
        {
            LOCK(m_undo_write_mutex);
            if (!m_cached_undo_fp || m_cached_undo_file != pos.nFile) {
                if (m_cached_undo_fp) {
                    const bool ok = (std::fflush(m_cached_undo_fp) == 0);
                    const bool closed = (std::fclose(m_cached_undo_fp) == 0);
                    m_cached_undo_fp = nullptr;
                    m_cached_undo_file = -1;
                    m_cached_undo_pos = 0;
                    if (!ok || !closed) {
                        LogErrorEvent(BCLog::ALL, "undo_file_flush_failed",
                                      "Flushing cached undo file failed");
                        return FatalError(m_opts.notifications, state,
                                          "Failed to write undo data");
                    }
                }
                AutoFile opened{OpenUndoFile(pos)};
                if (opened.IsNull()) {
                    LogErrorEvent(BCLog::ALL, "undo_file_open_failed",
                                  "OpenUndoFile failed");
                    return FatalError(m_opts.notifications, state,
                                      "Failed to write undo data");
                }
                m_cached_undo_fp = opened.release();
                if (m_cached_undo_buf.empty()) {
                    m_cached_undo_buf.resize(256 * 1024);
                }
                (void)std::setvbuf(m_cached_undo_fp, m_cached_undo_buf.data(),
                                   _IOFBF, m_cached_undo_buf.size());
                m_cached_undo_file = pos.nFile;
                m_cached_undo_pos = pos.nPos;
            } else if (m_cached_undo_pos != pos.nPos) {
                if (FileSeek64(m_cached_undo_fp, pos.nPos, SEEK_SET) != 0) {
                    LogErrorEvent(BCLog::ALL, "undo_file_seek_failed",
                                  "FileSeek64 on cached undo file failed");
                    return FatalError(m_opts.notifications, state,
                                      "Failed to write undo data");
                }
                m_cached_undo_pos = pos.nPos;
            }

            uint8_t header[BLOCK_SERIALIZATION_HEADER_SIZE];
            const auto &magic = GetParams().DiskMagic();
            std::memcpy(header, magic.data(), 4);
            WriteLE64(header + 4, blockundo_size);

            const bool write_ok =
                (std::fwrite(header, 1, sizeof(header), m_cached_undo_fp) ==
                 sizeof(header)) &&
                (payload.empty() ||
                 std::fwrite(payload.data(), 1, payload.size(),
                             m_cached_undo_fp) == payload.size()) &&
                (std::fwrite(checksum_ptr->data(), 1, checksum_ptr->size(),
                             m_cached_undo_fp) == checksum_ptr->size());
            if (!write_ok) {
                LogErrorEvent(BCLog::ALL, "undo_file_write_failed",
                              "Writing cached undo file failed");
                return FatalError(m_opts.notifications, state,
                                  "Failed to write undo data");
            }
            m_cached_undo_pos +=
                sizeof(header) + payload.size() + checksum_ptr->size();
        }
        pos.nPos += BLOCK_SERIALIZATION_HEADER_SIZE;

        // rev files are written in block height order, whereas blk files are
        // written as blocks come in (often out of order) we want to flush the
        // rev (undo) file once we've written the last block, which is indicated
        // by the last height in the block file info as below; note that this
        // does not catch the case where the undo writes are keeping up with the
        // block writes (usually when a synced up node is getting newly mined
        // blocks) -- this case is caught in the FindNextBlockPos function
        if (pos.nFile < cursor.file_num &&
            static_cast<uint32_t>(block.nHeight) ==
                m_blockfile_info[pos.nFile].nHeightLast) {
            // Do not propagate the return code, a failed flush here should not
            // be an indication for a failed write. If it were propagated here,
            // the caller would assume the undo data not to be written, when in
            // fact it is. Note though, that a failed flush might leave the data
            // file untrimmed.
            if (!FlushUndoFile(pos.nFile, true)) {
                LogPrintLevel(BCLog::BLOCKSTORE, BCLog::Level::Warning,
                              "Failed to flush undo file %05i\n", pos.nFile);
            }
        } else if (pos.nFile == cursor.file_num &&
                   block.nHeight > cursor.undo_height) {
            cursor.undo_height = block.nHeight;
        }
        // update nUndoPos in block index
        block.nUndoPos = pos.nPos;
        block.nStatus = block.nStatus.withUndo();
        m_dirty_blockindex.insert(&block);
    }

    return true;
}

bool BlockManager::ReadBlock(CBlock &block, const FlatFilePos &pos) const {
    block.SetNull();

    // Read the whole block with one read, then deserialize it from memory so
    // its transactions are built straight from these bytes.
    std::vector<uint8_t> block_data;
    if (!ReadRawBlock(block_data, pos)) {
        return false;
    }

    try {
        SpanReader{block_data} >> block;
    } catch (const std::exception &e) {
        LogError("%s: Deserialize or I/O error - %s at %s\n", __func__,
                 e.what(), pos.ToString());
        return false;
    }

    // Check the header
    if (!CheckProofOfWork(block.GetHash(), block.nBits, GetConsensus())) {
        LogError("ReadBlock: Errors in block header at %s\n", pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadBlock(CBlock &block, const CBlockIndex &index) const {
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return index.GetBlockPos())};

    if (!ReadBlock(block, block_pos)) {
        return false;
    }

    if (block.GetHash() != index.GetBlockHash()) {
        LogError("ReadBlock(CBlock&, CBlockIndex*): GetHash() "
                 "doesn't match index for %s at %s\n",
                 index.ToString(), block_pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadRawBlock(std::vector<uint8_t> &block,
                                const FlatFilePos &pos) const {
    FlatFilePos hpos = pos;
    // A position inside the record header is null: there is no block data.
    // Return early to prevent unsigned underflow.
    if (hpos.nPos < BLOCK_SERIALIZATION_HEADER_SIZE) {
        LogError("%s: OpenBlockFile failed for %s\n", __func__, pos.ToString());
        return false;
    }
    // Seek back to the record header.
    hpos.nPos -= BLOCK_SERIALIZATION_HEADER_SIZE;

#ifndef WIN32
    if (auto fd_holder = GetCachedBlockReadFd(hpos.nFile)) {
        const int fd = *fd_holder;
        constexpr size_t INITIAL_READ = 64 * 1024;
        uint8_t stack_buf[INITIAL_READ];
        size_t got = 0;
        while (got < BLOCK_SERIALIZATION_HEADER_SIZE) {
            const ssize_t n = ::pread(fd, stack_buf + got, INITIAL_READ - got,
                                      static_cast<off_t>(hpos.nPos) + got);
            if (n < 0) {
                if (errno == EINTR) continue;
                LogError("%s: Read from block file failed for %s\n", __func__,
                         pos.ToString());
                return false;
            }
            if (n == 0) {
                LogError("%s: Unexpected EOF reading block header for %s\n",
                         __func__, pos.ToString());
                return false;
            }
            got += static_cast<size_t>(n);
        }

        CMessageHeader::MessageMagic blk_start;
        std::memcpy(blk_start.data(), stack_buf, 4);
        const uint64_t blk_size = ReadLE64(stack_buf + 4);

        if (blk_start != GetParams().DiskMagic()) {
            LogError("%s: Block magic mismatch for %s: %s versus expected %s\n",
                     __func__, pos.ToString(), HexStr(blk_start),
                     HexStr(GetParams().DiskMagic()));
            return false;
        }

        // The record must fit in its file. This bounds the allocation below
        // by what is on disk, not by any block-size setting.
        struct stat file_stat;
        if (::fstat(fd, &file_stat) != 0 || file_stat.st_size < 0 ||
            pos.nPos > uint64_t(file_stat.st_size) ||
            blk_size > uint64_t(file_stat.st_size) - pos.nPos) {
            LogError("%s: Block data of %s bytes does not fit in its file "
                     "for %s\n",
                     __func__, blk_size, pos.ToString());
            return false;
        }

        block.resize(blk_size);
        const size_t avail_body = got - BLOCK_SERIALIZATION_HEADER_SIZE;
        const size_t copy_now = std::min<size_t>(avail_body, blk_size);
        if (copy_now > 0) {
            std::memcpy(block.data(),
                        stack_buf + BLOCK_SERIALIZATION_HEADER_SIZE, copy_now);
        }
        size_t body_read = copy_now;
        while (body_read < blk_size) {
            const ssize_t n = ::pread(
                fd, block.data() + body_read, blk_size - body_read,
                static_cast<off_t>(pos.nPos) + static_cast<off_t>(body_read));
            if (n < 0) {
                if (errno == EINTR) continue;
                LogError("%s: Read from block file failed for %s\n", __func__,
                         pos.ToString());
                return false;
            }
            if (n == 0) {
                LogError("%s: Unexpected EOF reading block body for %s\n",
                         __func__, pos.ToString());
                return false;
            }
            body_read += static_cast<size_t>(n);
        }
        return true;
    }
#endif

    AutoFile filein{OpenBlockFile(FlatFilePos{hpos.nFile, 0}, true)};
    if (filein.IsNull()) {
        LogError("%s: OpenBlockFile failed for %s\n", __func__, pos.ToString());
        return false;
    }

    // A buffered seek may already read part of the block. Read the metadata
    // and payload explicitly because this stream is used for one block.
    // Keep the stream's default buffering if unbuffered mode is unavailable.
    (void)std::setvbuf(filein.Get(), nullptr, _IONBF, 0);
    if (FileSeek64(filein.Get(), hpos.nPos, SEEK_SET) != 0) {
        LogError("%s: Cannot position block file for %s\n", __func__,
                 pos.ToString());
        return false;
    }

    try {
        CMessageHeader::MessageMagic blk_start;
        uint64_t blk_size;

        std::array<uint8_t, BLOCK_SERIALIZATION_HEADER_SIZE> metadata;
        filein.read(MakeWritableByteSpan(metadata));
        SpanReader{metadata} >> blk_start >> blk_size;

        if (blk_start != GetParams().DiskMagic()) {
            LogError("%s: Block magic mismatch for %s: %s versus expected %s\n",
                     __func__, pos.ToString(), HexStr(blk_start),
                     HexStr(GetParams().DiskMagic()));
            return false;
        }

        // The record must fit in its file. This bounds the allocation below
        // by what is on disk, not by any block-size setting.
        std::error_code ec;
        const uint64_t file_size{
            fs::file_size(GetBlockPosFilename(pos), ec)};
        if (ec || pos.nPos > file_size || blk_size > file_size - pos.nPos) {
            LogError("%s: Block data of %s bytes does not fit in its file "
                     "for %s\n",
                     __func__, blk_size, pos.ToString());
            return false;
        }

        // Zeroing of memory is intentional here
        block.resize(blk_size);
        filein.read(MakeWritableByteSpan(block));
    } catch (const std::exception &e) {
        LogError("%s: Read from block file failed: %s for %s\n", __func__,
                 e.what(), pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadTxFromDisk(CMutableTransaction &tx,
                                  const FlatFilePos &pos) const {
    // Open history file to read
    AutoFile filein{OpenBlockFile(pos, true)};
    if (filein.IsNull()) {
        LogError("ReadTxFromDisk: OpenBlockFile failed for %s\n",
                 pos.ToString());
        return false;
    }

    // Read tx
    try {
        filein >> tx;
    } catch (const std::exception &e) {
        LogError("%s: Deserialize or I/O error - %s at %s\n", __func__,
                 e.what(), pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadTxUndoFromDisk(CTxUndo &tx_undo,
                                      const FlatFilePos &pos) const {
    (void)FlushCachedUndoFile(pos.nFile, /*close_file=*/false);
    // Open undo file to read
    AutoFile filein{
        OpenUndoFile(pos, true),
    };
    if (filein.IsNull()) {
        LogError("ReadTxUndoFromDisk: OpenUndoFile failed for %s\n",
                 pos.ToString());
        return false;
    }

    // Read undo data
    try {
        filein >> tx_undo;
    } catch (const std::exception &e) {
        LogError("%s: Deserialize or I/O error - %s at %s\n", __func__,
                 e.what(), pos.ToString());
        return false;
    }

    return true;
}

FlatFilePos BlockManager::WriteBlock(const CBlock &block, int nHeight) {
    const uint64_t block_size{GetSerializeSize(block)};
    FlatFilePos pos{
        FindNextBlockPos(block_size + BLOCK_SERIALIZATION_HEADER_SIZE, nHeight,
                         block.GetBlockTime())};
    if (pos.IsNull()) {
        LogErrorEvent(BCLog::ALL, "block_position_failed",
                      "FindNextBlockPos failed");
        return FlatFilePos();
    }
    AutoFile fileout{OpenBlockFile(pos)};
    if (fileout.IsNull()) {
        LogErrorEvent(BCLog::ALL, "block_file_open_failed",
                      "OpenBlockFile failed");
        m_opts.notifications.fatalError("Failed to write block");
        return FlatFilePos();
    }

    // Write index header and block in a single buffered write
    pos.nPos += BLOCK_SERIALIZATION_HEADER_SIZE;
    DataStream block_stream{};
    block_stream.reserve(block_size + BLOCK_SERIALIZATION_HEADER_SIZE);
    block_stream << GetParams().DiskMagic() << block_size << block;
    fileout.write(MakeByteSpan(block_stream));
    return pos;
}

class ImportingNow {
    std::atomic<bool> &m_importing;

public:
    ImportingNow(std::atomic<bool> &importing) : m_importing{importing} {
        assert(m_importing == false);
        m_importing = true;
    }
    ~ImportingNow() {
        assert(m_importing == true);
        m_importing = false;
    }
};

void ImportBlocks(ChainstateManager &chainman,
                  avalanche::Processor *const avalanche,
                  std::vector<fs::path> vImportFiles) {
    ScheduleBatchPriority();

    {
        ImportingNow imp{chainman.m_blockman.m_importing};

        // -reindex
        if (!chainman.m_blockman.m_blockfiles_indexed) {
            if (chainman.m_blockman.HasOldBlockRecords()) {
                chainman.GetNotifications().fatalError(
                    "The block files use the old 8-byte record header, which "
                    "this version does not read. Remove the blocks directory "
                    "and sync again.");
                return;
            }
            int nFile = 0;
            // Map of disk positions for blocks with unknown parent (only used
            // for reindex);  parent hash -> child disk position, multiple
            // children can have the same parent.
            std::multimap<BlockHash, FlatFilePos> blocks_with_unknown_parent;
            while (true) {
                FlatFilePos pos(nFile, 0);
                if (!fs::exists(chainman.m_blockman.GetBlockPosFilename(pos))) {
                    // No block files left to reindex
                    break;
                }
                AutoFile file{chainman.m_blockman.OpenBlockFile(pos, true)};
                if (file.IsNull()) {
                    // This error is logged in OpenBlockFile
                    break;
                }
                LogInfoEvent(
                    BCLog::ALL, "block_file_reindexing",
                    "Reindexing block file blk{file_number:05u}.dat...")
                    .Field(BCLog::LogField::FileNumber, (unsigned int)nFile);
                chainman.LoadExternalBlockFile(
                    file, &pos, &blocks_with_unknown_parent, avalanche);
                if (chainman.m_interrupt) {
                    LogInfoEvent(BCLog::ALL, "block_file_import_interrupted",
                                 "Interrupt requested. Exit {source_function}")
                        .Field(BCLog::LogField::SourceFunction, __func__);
                    return;
                }
                nFile++;
            }
            WITH_LOCK(
                ::cs_main,
                chainman.m_blockman.m_block_tree_db->WriteReindexing(false));
            chainman.m_blockman.m_blockfiles_indexed = true;
            LogInfoEvent(BCLog::ALL, "block_reindex_finished",
                         "Reindexing finished");
            // To avoid ending up in a situation without genesis block, re-try
            // initializing (no-op if reindexing worked):
            chainman.ActiveChainstate().LoadGenesisBlock();
        }

        // -loadblock=
        for (const fs::path &path : vImportFiles) {
            AutoFile file{fsbridge::fopen(path, "rb")};
            if (!file.IsNull()) {
                LogInfoEvent(BCLog::ALL, "block_file_import_started",
                             "Importing blocks file {path}...")
                    .Field(BCLog::LogField::Path, fs::PathToString(path));
                chainman.LoadExternalBlockFile(
                    file, /*dbp=*/nullptr,
                    /*blocks_with_unknown_parent=*/nullptr, avalanche);
                if (chainman.m_interrupt) {
                    LogInfoEvent(BCLog::ALL, "block_file_import_interrupted",
                                 "Interrupt requested. Exit {source_function}")
                        .Field(BCLog::LogField::SourceFunction, __func__);
                    return;
                }
            } else {
                LogInfoEvent(BCLog::ALL, "block_file_import_open_failed",
                             "Warning: Could not open blocks file {path}")
                    .Field(BCLog::LogField::Path, fs::PathToString(path));
            }
        }

        // Reconsider blocks we know are valid. They may have been marked
        // invalid by, for instance, running an outdated version of the node
        // software.
        const MapCheckpoints &checkpoints =
            chainman.GetParams().Checkpoints().mapCheckpoints;
        for (const MapCheckpoints::value_type &i : checkpoints) {
            const BlockHash &hash = i.second;

            LOCK(cs_main);
            CBlockIndex *pblockindex =
                chainman.m_blockman.LookupBlockIndex(hash);
            if (pblockindex && !pblockindex->nStatus.isValid()) {
                LogInfoEvent(
                    BCLog::ALL, "checkpoint_block_reconsidering",
                    "Reconsidering checkpointed block {block_hash} ...")
                    .Field(BCLog::LogField::BlockHash, hash);
                chainman.ActiveChainstate().ResetBlockFailureFlags(pblockindex);
            }

            if (pblockindex && pblockindex->nStatus.isOnParkedChain()) {
                LogInfoEvent(BCLog::ALL, "checkpoint_block_unparking",
                             "Unparking checkpointed block {block_hash} ...")
                    .Field(BCLog::LogField::BlockHash, hash);
                chainman.ActiveChainstate().UnparkBlockAndChildren(pblockindex);
            }
        }

        // scan for better chains in the block chain database, that are not yet
        // connected in the active best chain

        // We can't hold cs_main during ActivateBestChain even though we're
        // accessing the chainman unique_ptrs since ABC requires us not to be
        // holding cs_main, so retrieve the relevant pointers before the ABC
        // call.
        for (Chainstate *chainstate :
             WITH_LOCK(::cs_main, return chainman.GetAll())) {
            BlockValidationState state;
            if (!chainstate->ActivateBestChain(state, nullptr, avalanche)) {
                chainman.GetNotifications().fatalError(strprintf(
                    "Failed to connect best block (%s)", state.ToString()));
                return;
            }
        }
    } // End scope of ImportingNow
}

std::ostream &operator<<(std::ostream &os, const BlockfileType &type) {
    switch (type) {
        case BlockfileType::NORMAL:
            os << "normal";
            break;
        case BlockfileType::ASSUMED:
            os << "assumed";
            break;
        default:
            os.setstate(std::ios_base::failbit);
    }
    return os;
}

std::ostream &operator<<(std::ostream &os, const BlockfileCursor &cursor) {
    os << strprintf("BlockfileCursor(file_num=%d, undo_height=%d)",
                    cursor.file_num, cursor.undo_height);
    return os;
}
} // namespace node
