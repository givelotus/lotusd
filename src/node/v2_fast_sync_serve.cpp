// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fast_sync_serve.h>

#include <chain.h>
#include <lotus_v2/fast_sync_tree.h>
#include <node/v2_state_checkpoint.h>
#include <primitives/block.h>
#include <primitives/v2_state_retention.h>
#include <validation.h>

#include <sync.h>

#include <cstring>
#include <memory>

namespace {

struct PivotState {
    CBlockHeader header;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
};

bool LoadPivotState(ChainstateManager &chainman, const lotus::v2::Hash &pivot_id,
                    PivotState &out, std::string &error) {
    uint256 raw;
    std::memcpy(raw.begin(), pivot_id.data(), 32);
    const BlockHash hash{raw};
    int height = 0;
    int tip_height = 0;
    {
        LOCK(cs_main);
        const CBlockIndex *index = chainman.m_blockman.LookupBlockIndex(hash);
        if (!index || !chainman.ActiveChain().Contains(index)) {
            error = "block not on the active chain";
            return false;
        }
        out.header = index->GetBlockHeader();
        height = index->nHeight;
        tip_height = chainman.ActiveChain().Height();
    }
    if (height == 0) {
        out.root.reset();
        out.monetary = lotus::v2::GetInitialV2MonetaryState();
        return true;
    }
    if (GetCachedV2BlockStateSnapshot(hash, out.root, out.monetary)) return true;
    // Otherwise only the newest checkpoint is served. Every node takes one at
    // each multiple of the checkpoint interval, so a client asks for the
    // newest at or below its target and honest servers hold it; an older one
    // would cost a file read per request and is not answered (the client
    // times out and asks another peer). The checkpoint is read once and kept
    // apart from the node's own cache, so that peers cannot evict the states
    // the node is using; it is replaced when the next one becomes newest.
    if (height != V2CheckpointHeightAtOrBelow(tip_height)) {
        error = "state not cached and not the newest checkpoint";
        return false;
    }
    static Mutex served_mutex;
    static BlockHash served_hash GUARDED_BY(served_mutex);
    static std::shared_ptr<const lotus::v2::SmtNode> served_root GUARDED_BY(served_mutex);
    static lotus::v2::MonetaryState served_monetary GUARDED_BY(served_mutex);
    static uint64_t served_generation GUARDED_BY(served_mutex){0};
    // A newest checkpoint that failed to load as a complete file: not read
    // again for every request, only once the next one is newest (or the
    // state directory is replaced).
    static BlockHash damaged_hash GUARDED_BY(served_mutex);
    static uint64_t damaged_generation GUARDED_BY(served_mutex){0};
    const uint64_t generation = GetV2StateDirectoryGeneration();
    LOCK(served_mutex);
    if (hash == damaged_hash && generation == damaged_generation) {
        error = "newest checkpoint is damaged";
        return false;
    }
    // A state read from a replaced state directory is not served.
    if (served_hash != hash || served_generation != generation) {
        std::shared_ptr<const lotus::v2::SmtNode> root;
        lotus::v2::MonetaryState monetary;
        bool damaged = false;
        if (!LoadV2StateCheckpointUncached(hash, root, monetary, &damaged)) {
            if (damaged) {
                damaged_hash = hash;
                damaged_generation = generation;
                error = "newest checkpoint is damaged";
            } else {
                error = "newest checkpoint not stored yet";
            }
            return false;
        }
        served_hash = hash;
        served_generation = generation;
        served_root = std::move(root);
        served_monetary = monetary;
        // The tree is held apart from the cache: charge it to the budget.
        const uint64_t coins = served_root ? served_root->count : 0;
        SetV2StateServedBytes(EstimateV2StateRetainedBytes(0, coins, coins));
    }
    out.root = served_root;
    out.monetary = served_monetary;
    return true;
}

} // namespace

bool ServeV2UtxoRoots(ChainstateManager &chainman,
                      const lotus::v2::GetUtxoRootsRequest &request,
                      lotus::v2::UtxoRootsMessage &out, std::string &error) {
    PivotState state;
    if (!LoadPivotState(chainman, request.pivot_block_id, state, error)) return false;
    return lotus::v2::ExportUtxoRootsFromTree(state.root, GetActiveV2ChainId(),
                                              state.header.ToV2Header(),
                                              state.monetary, out, error);
}

bool ServeV2UtxoShard(ChainstateManager &chainman,
                      const lotus::v2::GetUtxoShardRequest &request,
                      lotus::v2::UtxoShardMessage &out, std::string &error) {
    PivotState state;
    if (!LoadPivotState(chainman, request.pivot_block_id, state, error)) return false;
    return lotus::v2::ExportUtxoShardFromTree(state.root, request.pivot_block_id,
                                              request.prefix_depth,
                                              request.prefix_bits, out, error);
}
