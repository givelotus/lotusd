// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_fast_sync_serve.h>

#include <chain.h>
#include <lotus_v2/fast_sync_tree.h>
#include <primitives/block.h>
#include <validation.h>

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
    {
        LOCK(cs_main);
        const CBlockIndex *index = chainman.m_blockman.LookupBlockIndex(hash);
        if (!index || !chainman.ActiveChain().Contains(index)) {
            error = "block not on the active chain";
            return false;
        }
        out.header = index->GetBlockHeader();
        height = index->nHeight;
    }
    if (height == 0) {
        out.root.reset();
        out.monetary = lotus::v2::GetInitialV2MonetaryState();
        return true;
    }
    if (!GetV2BlockStateSnapshot(hash, out.root, out.monetary)) {
        error = "state not available";
        return false;
    }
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
