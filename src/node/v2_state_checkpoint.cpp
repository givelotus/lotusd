// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_state_checkpoint.h>

#include <chain.h>
#include <lotus_v2/header.h>
#include <validation.h>
#include <lotus_v2/sparse_state.h>
#include <primitives/block.h>
#include <primitives/v2_header_roots.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

// The marker that a state file holds one block's changes rather than a
// complete state (primitives/block.cpp writes and reads both forms).
constexpr uint64_t kDeltaMagic = 0xFFFFFFFFFFFFFFFEULL;

fs::path StateFile(const fs::path &dir, const BlockHash &hash) {
    return dir / fs::u8path(hash.GetHex() + ".bin");
}

uint64_t ReadLE(const uint8_t *p, unsigned bytes) {
    uint64_t v = 0;
    for (unsigned i = 0; i < bytes; ++i) v |= uint64_t(p[i]) << (8 * i);
    return v;
}

void PutLE(std::vector<uint8_t> &buf, uint64_t v, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) buf.push_back(uint8_t(v >> (8 * i)));
}

class Writer {
public:
    explicit Writer(FILE *file) : m_file{file} { m_buf.reserve(kChunk + 16 * 1024); }
    std::vector<uint8_t> &Buf() { return m_buf; }
    bool MaybeFlush() { return m_buf.size() < kChunk || Flush(); }
    bool Flush() {
        if (!m_buf.empty() && std::fwrite(m_buf.data(), 1, m_buf.size(), m_file) != m_buf.size())
            return false;
        m_written += m_buf.size();
        m_buf.clear();
        return true;
    }
    uint64_t Written() const { return m_written; }

private:
    static constexpr size_t kChunk = 1 << 20;
    FILE *m_file;
    std::vector<uint8_t> m_buf;
    uint64_t m_written{0};
};

bool WriteCoins(const lotus::v2::SmtNode *node, Writer &out, std::vector<uint8_t> &scratch,
                uint64_t &count) {
    if (!node) return true;
    if (node->IsLeaf()) {
        scratch.clear();
        if (!lotus::v2::EncodeCoin(*node->coin, scratch)) return false;
        PutLE(out.Buf(), scratch.size(), 4);
        out.Buf().insert(out.Buf().end(), scratch.begin(), scratch.end());
        ++count;
        return out.MaybeFlush();
    }
    return WriteCoins(node->child[0].get(), out, scratch, count) &&
           WriteCoins(node->child[1].get(), out, scratch, count);
}

} // namespace

V2StateFileInfo InspectV2StateFile(const fs::path &dir, const BlockHash &hash) {
    V2StateFileInfo info;
    const auto path = StateFile(dir, hash);
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec) return info;
    FILE *file = fsbridge::fopen(path, "rb");
    if (!file) return info;
    uint8_t head[56 + 8 + 32];
    const size_t got = std::fread(head, 1, sizeof(head), file);
    std::fclose(file);
    if (got < 64) return info;
    info.exists = true;
    info.bytes = size;
    if (ReadLE(head + 56, 8) != kDeltaMagic) {
        info.complete = true;
        return info;
    }
    if (got < sizeof(head)) return info;
    std::memcpy(info.parent.begin(), head + 64, 32);
    // A change file with no parent (an imported state) is complete too.
    info.complete = info.parent.IsNull();
    return info;
}

bool WriteV2StateCheckpoint(const fs::path &dir, const BlockHash &hash,
                            const std::shared_ptr<const lotus::v2::SmtNode> &root,
                            const lotus::v2::MonetaryState &monetary,
                            const lotus::v2::HeaderHistoryFrontier &frontier,
                            const std::vector<lotus::v2::Coin> &pending,
                            uint64_t &bytes_out, bool (*before_rename)()) {
    const auto final_path = StateFile(dir, hash);
    const auto tmp_path = dir / fs::u8path(hash.GetHex() + ".bin.checkpoint.tmp");
    FILE *file = fsbridge::fopen(tmp_path, "wb");
    if (!file) return false;
    Writer out{file};
    const auto mon = lotus::v2::EncodeMonetaryState(monetary);
    out.Buf().insert(out.Buf().end(), mon.begin(), mon.end());
    const uint64_t expected = root ? root->count : 0;
    PutLE(out.Buf(), expected, 8);
    std::vector<uint8_t> scratch;
    uint64_t count = 0;
    bool ok = WriteCoins(root.get(), out, scratch, count) && count == expected;
    if (ok) {
        const auto frontier_bytes = lotus::v2::EncodeHeaderHistoryFrontier(frontier);
        PutLE(out.Buf(), frontier_bytes.size(), 4);
        out.Buf().insert(out.Buf().end(), frontier_bytes.begin(), frontier_bytes.end());
        PutLE(out.Buf(), pending.size(), 4);
        for (const auto &coin : pending) {
            scratch.clear();
            ok = ok && lotus::v2::EncodeCoin(coin, scratch);
            PutLE(out.Buf(), scratch.size(), 4);
            out.Buf().insert(out.Buf().end(), scratch.begin(), scratch.end());
        }
        ok = ok && out.Flush() && std::fflush(file) == 0 && FileCommit(file);
    }
    ok = (std::fclose(file) == 0) && ok;
    if (ok && before_rename && !before_rename()) return false;
    if (!ok || !RenameOver(tmp_path, final_path)) {
        std::error_code ec;
        fs::remove(tmp_path, ec);
        return false;
    }
    DirectoryCommit(dir);
    bytes_out = out.Written();
    return true;
}

void V2StateCheckpointer::Open(const fs::path &dir) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_dir = dir;
    if (m_dir.empty()) return;
    std::error_code ec;
    for (fs::directory_iterator it(m_dir, ec), end; !ec && it != end; it.increment(ec)) {
        const auto name = fs::PathToString(it->path().filename());
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".tmp") == 0) {
            std::error_code remove_ec;
            fs::remove(it->path(), remove_ec);
        }
    }
}

V2StateCheckpointer::Walk V2StateCheckpointer::WalkToCheckpoint(const CBlockIndex &tip) const {
    fs::path dir;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        dir = m_dir;
    }
    Walk walk;
    if (dir.empty()) return walk;
    // A chain written by this code has a complete file within max_blocks;
    // stop well past that on older or damaged directories.
    const uint64_t limit = std::max<uint64_t>(4 * m_policy.max_blocks, 64);
    for (const CBlockIndex *index = &tip; index && walk.blocks <= limit; index = index->pprev) {
        const auto info = InspectV2StateFile(dir, index->GetBlockHash());
        if (!info.exists) break;
        if (info.complete) {
            walk.reached_complete = true;
            walk.complete_bytes = info.bytes;
            break;
        }
        ++walk.blocks;
        walk.delta_bytes += info.bytes;
    }
    return walk;
}

bool V2StateCheckpointer::AfterFlush(const CBlockIndex &tip) {
    fs::path dir;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        dir = m_dir;
    }
    if (dir.empty() || !tip.pprev) return true;
    const auto walk = WalkToCheckpoint(tip);
    // Nothing flushed for the tip yet, or the tip is itself complete.
    if (walk.blocks == 0) return true;
    const bool due = walk.blocks >= m_policy.max_blocks ||
                     walk.delta_bytes >= std::max(m_policy.min_bytes, walk.complete_bytes);
    if (!due) return true;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateSnapshot(tip.GetBlockHash(), root, monetary)) return false;
    const auto frontier =
        GetV2NextBlockHistoryFrontier(tip.pprev->GetBlockHash(), uint64_t(tip.nHeight));
    if (!frontier) return false;
    std::vector<lotus::v2::Coin> pending;
    if (!GetV2BlockPendingCoinbase(tip.GetBlockHash(), pending)) return false;
    uint64_t bytes = 0;
    return WriteV2StateCheckpoint(dir, tip.GetBlockHash(), root, monetary, *frontier, pending,
                                  bytes, m_before_rename);
}

V2StateCheckpointer &GetV2StateCheckpointer() {
    static V2StateCheckpointer checkpointer;
    return checkpointer;
}

void RecordV2HeaderRootOf(const CBlockIndex &index) {
    if (index.hashStateRoot.IsNull() || index.nHeaderVersion != lotus::v2::kHeaderVersion) return;
    RecordV2HeaderRoot(index.GetBlockHash(), index.nHeight, index.hashStateRoot);
}
