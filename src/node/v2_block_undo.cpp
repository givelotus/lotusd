// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_block_undo.h>

#include <chain.h>
#include <lotus_v2/mempool_overlay.h>
#include <primitives/block.h>

bool V2UndoParentMonetary(const CBlockIndex &index, std::array<uint8_t, 56> &out) {
    if (!index.pprev) return false;
    std::shared_ptr<const lotus::v2::SmtNode> root;
    lotus::v2::MonetaryState monetary;
    if (!GetV2BlockStateSnapshot(index.pprev->GetBlockHash(), root, monetary)) {
        if (index.pprev->nHeight != 0) return false;
        monetary = lotus::v2::GetInitialV2MonetaryState();
    }
    out = lotus::v2::EncodeMonetaryState(monetary);
    return true;
}
