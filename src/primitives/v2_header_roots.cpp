// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/v2_header_roots.h>

#include <mutex>
#include <unordered_map>

namespace {
struct HashKey {
    size_t operator()(const BlockHash &hash) const { return size_t(hash.GetUint64(0)); }
};

std::mutex g_mutex;
std::unordered_map<BlockHash, std::pair<uint64_t, uint256>, HashKey> g_roots;
} // namespace

void RecordV2HeaderRoot(const BlockHash &hash, uint64_t height, const uint256 &state_root) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_roots.insert_or_assign(hash, std::make_pair(height, state_root));
}

std::optional<std::pair<uint64_t, uint256>> LookupV2HeaderRoot(const BlockHash &hash) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_roots.find(hash);
    if (it == g_roots.end()) return std::nullopt;
    return it->second;
}

size_t CountV2HeaderRoots() {
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_roots.size();
}
