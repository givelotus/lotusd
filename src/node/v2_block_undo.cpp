// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/v2_block_undo.h>

#include <chain.h>
#include <coins.h>
#include <lotus_v2/mempool_overlay.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <undo.h>
#include <validation.h>

#include <cstring>
#include <set>

namespace {

lotus::v2::Outpoint V2Outpoint(const COutPoint &o) {
    lotus::v2::Outpoint out;
    std::memcpy(out.tx_id.data(), o.GetTxId().begin(), 32);
    out.index = o.GetN();
    return out;
}

bool ToV2Coin(const COutPoint &outpoint, const Coin &coin, const CBlockIndex &index,
              lotus::v2::Coin &out, std::string &error) {
    const uint32_t height = coin.GetHeight();
    if (height >= uint32_t(index.nHeight)) {
        error = "undo coin not created before the block";
        return false;
    }
    const CBlockIndex *creation = index.GetAncestor(int(height));
    if (!creation) {
        error = "undo coin creation block not an ancestor";
        return false;
    }
    out.outpoint = V2Outpoint(outpoint);
    out.output = coin.GetTxOut().ToV2Output();
    out.creation_height = height;
    out.creation_parent_mtp =
        creation->pprev ? uint64_t(creation->pprev->GetMedianTimePast()) : 0;
    out.coinbase = coin.IsCoinBase();
    out.fee_per_output = coin.GetFeePerOutput();
    out.expiration_height = coin.GetExpirationHeight();
    return true;
}

} // namespace

bool BuildV2BlockUndoMessage(const CBlock &block, const CBlockUndo &undo,
                             const CBlockIndex &index,
                             lotus::v2::BlockUndoMessage &out,
                             std::string &error) {
    if (block.vtx.empty() || undo.vtxundo.size() + 1 != block.vtx.size()) {
        error = "undo record does not match the block";
        return false;
    }
    lotus::v2::BlockUndoMessage msg;
    std::memcpy(msg.block_id.data(), index.GetBlockHash().begin(), 32);
    msg.parent_monetary_state = undo.parent_monetary_state;

    std::set<TxId> in_block;
    for (const auto &tx : block.vtx) in_block.insert(tx->GetId());
    for (size_t t = 1; t < block.vtx.size(); ++t) {
        const CTransaction &tx = *block.vtx[t];
        const CTxUndo &txundo = undo.vtxundo[t - 1];
        if (txundo.vprevout.size() != tx.vin.size()) {
            error = "undo record does not match a transaction";
            return false;
        }
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const CTxIn &in = tx.vin[i];
            if (in.nFlags == 3) continue; // A mint resolves no coin.
            if (in_block.count(in.prevout.GetTxId())) continue;
            lotus::v2::Coin coin;
            if (!ToV2Coin(in.prevout, txundo.vprevout[i], index, coin, error)) return false;
            msg.prior_spent_coins.push_back(std::move(coin));
        }
    }
    for (const auto &expired : undo.vexpired) {
        lotus::v2::Coin coin;
        if (!ToV2Coin(expired.outpoint, expired.coin, index, coin, error)) return false;
        msg.expired_swept_coins.push_back(std::move(coin));
    }
    out = std::move(msg);
    error.clear();
    return true;
}

bool ServeV2BlockUndo(ChainstateManager &chainman, const BlockHash &block_hash,
                      lotus::v2::BlockUndoMessage &out, std::string &error) {
    const CBlockIndex *index = nullptr;
    {
        LOCK(cs_main);
        index = chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!index || index->nHeight <= 0 || !index->pprev ||
            !chainman.ActiveChain().Contains(index)) {
            error = "block not on the active chain";
            return false;
        }
        if (!index->nStatus.hasData() || !index->nStatus.hasUndo()) {
            error = "block or undo data not available";
            return false;
        }
    }
    CBlock block;
    CBlockUndo undo;
    if (!chainman.m_blockman.ReadBlock(block, *index) ||
        !chainman.m_blockman.ReadBlockUndo(undo, *index)) {
        error = "block or undo data unreadable";
        return false;
    }
    return BuildV2BlockUndoMessage(block, undo, *index, out, error);
}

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
