// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/snapshot_serving.h>
#include <net/v2_protocol_handler.h>

#include <node/metrics.h>
#include <common/args.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <crypto/siphash.h>
#include <logging.h>
#include <lotus_v2/fast_sync_serve.h>
#include <lotus_v2/tagged_hash.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/metrics.h>
#include <txmempool.h>
#include <util/parallel_range.h>
#include <validation.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <mutex>
#include <numeric>
#include <unordered_set>



namespace lotus::v2::net {

namespace {

constexpr size_t MAX_OVERLAYS_PER_PREV = 16;

std::vector<CTransactionRef>
NormalizeCtorTxList(const std::vector<CTransactionRef> &txs) {
    std::vector<CTransactionRef> sorted;
    sorted.reserve(txs.size());
    for (const auto &tx : txs) {
        if (tx && !tx->IsNull() && !tx->IsCoinBase()) {
            sorted.push_back(tx);
        }
    }
    std::sort(sorted.begin(), sorted.end(),
              [](const CTransactionRef &a, const CTransactionRef &b) {
                  return a->GetId() < b->GetId();
              });
    sorted.erase(
        std::unique(sorted.begin(), sorted.end(),
                    [](const CTransactionRef &a, const CTransactionRef &b) {
                        return a->GetId() == b->GetId();
                    }),
        sorted.end());
    if (sorted.size() > V2PeerProtocolHandler::MAX_SCOPED_TXS) {
        sorted.resize(V2PeerProtocolHandler::MAX_SCOPED_TXS);
    }
    return sorted;
}

lotus::v2::TxIdentityPair MakeTxIdentityPair(const CTransaction &tx) noexcept {
    lotus::v2::TxIdentityPair pair{};
    std::memcpy(pair.tx_hash.data(), tx.GetHash().begin(), 32);
    std::memcpy(pair.tx_id.data(), tx.GetId().begin(), 32);
    return pair;
}

lotus::v2::Hash
ComputeSubtreeAHash(const std::vector<CTransactionRef> &normalized_txs) {
    std::vector<lotus::v2::TxIdentityPair> pairs;
    pairs.reserve(normalized_txs.size());
    for (const auto &tx : normalized_txs) {
        if (tx && !tx->IsNull() && !tx->IsCoinBase()) {
            pairs.push_back(MakeTxIdentityPair(*tx));
        }
    }
    return lotus::v2::BuildTxSubtreeA(pairs);
}

} // namespace

std::pair<uint64_t, uint64_t>
DeriveReconSipHashKey(ReconScope scope, const uint256 &context_id,
                      uint64_t epoch_or_nonce) noexcept {
    std::array<uint8_t, 42> payload{};
    payload[0] = 0x52; // domain sub-tag 'R' for reconciliation SipHash key
    payload[1] = static_cast<uint8_t>(scope);
    std::memcpy(payload.data() + 2, context_id.begin(), 32);
    for (unsigned i = 0; i < 8; ++i) {
        payload[34 + i] = static_cast<uint8_t>(epoch_or_nonce >> (8 * i));
    }
    const lotus::v2::Hash digest =
        lotus::v2::TaggedHash(lotus::v2::HashDomain::TxRoot, payload);
    uint64_t k0 = 0;
    uint64_t k1 = 0;
    for (unsigned i = 0; i < 8; ++i) {
        k0 |= uint64_t(digest[i]) << (8 * i);
        k1 |= uint64_t(digest[8 + i]) << (8 * i);
    }
    return {k0, k1};
}

bool IsValidReconSipHashKey(ReconScope scope, const uint256 &context_id,
                            uint64_t salt_k0, uint64_t salt_k1) noexcept {
    const auto [k0_default, k1_default] =
        DeriveReconSipHashKey(scope, context_id, 0);
    if (salt_k0 == k0_default && salt_k1 == k1_default) {
        return true;
    }
    // Also permit salt_k0 as an explicit epoch/nonce if salt_k1 matches the
    // second half of DeriveReconSipHashKey(scope, context_id, salt_k0).
    const auto [_, k1_from_nonce] =
        DeriveReconSipHashKey(scope, context_id, salt_k0);
    return salt_k1 == k1_from_nonce;
}

uint256 ComputeScopedMerklixRoot(const std::vector<CTransactionRef> &txs) {
    const std::vector<CTransactionRef> normalized = NormalizeCtorTxList(txs);
    const lotus::v2::Hash root = ComputeSubtreeAHash(normalized);
    uint256 out{};
    std::memcpy(out.begin(), root.data(), 32);
    return out;
}

uint256 ComputeV2TxRootFromSubtreeA(const CTransaction &coinbase_tx,
                                    const lotus::v2::Hash &subtree_a_root) {
    const lotus::v2::TxIdentityPair cb_pair = MakeTxIdentityPair(coinbase_tx);
    const lotus::v2::Hash root =
        lotus::v2::CombineCoinbaseAndSubtreeA(cb_pair, subtree_a_root);
    uint256 out{};
    std::memcpy(out.begin(), root.data(), 32);
    return out;
}

uint64_t ComputeMerklixShortId(uint64_t salt_k0, uint64_t salt_k1,
                               const TxId &txid) noexcept {
    const uint64_t sid = SipHashUint256(salt_k0, salt_k1, txid);
    return sid != 0 ? sid : 1ULL;
}

const char *FastSyncSwarmStateToString(FastSyncSwarmState state) noexcept {
    switch (state) {
        case FastSyncSwarmState::IDLE:
            return "idle";
        case FastSyncSwarmState::FETCHING_ROOTS:
            return "fetching_roots";
        case FastSyncSwarmState::FETCHING_SHARDS:
            return "fetching_shards";
        case FastSyncSwarmState::PIVOT_ACTIVE_PEELING:
            return "pivot_active_peeling";
        case FastSyncSwarmState::COMPLETED:
            return "completed";
        case FastSyncSwarmState::FAILED:
            return "failed";
        case FastSyncSwarmState::FETCHING_PIVOT_BLOCK:
            return "fetching_pivot_block";
    }
    return "unknown";
}

V2PeerProtocolHandler::V2PeerProtocolHandler(ChainstateManager &chainman,
                                             CTxMemPool &mempool,
                                             CConnman &connman,
                                             PeerManager &peerman)
    : m_chainman(chainman), m_mempool(mempool), m_connman(connman),
      m_peerman(peerman) {}

bool V2PeerProtocolHandler::TryHandleMessage(
    CNode &pfrom, const std::string &msg_type, DataStream &vRecv,
    std::chrono::microseconds time_received) {
    {
        LOCK(m_mutex);
        m_peer_nodes[pfrom.GetId()] = &pfrom;
    }
    if (msg_type == NetMsgType::SEALEDHEADER ||
        msg_type == NetMsgType::MINEDHEADER) {
        HandleSealedHeader(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::GETSHORTTX) {
        HandleGetShortTx(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::SHORTTX) {
        HandleShortTx(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::GETUTXOROOTS) {
        HandleGetUtxoRoots(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::UTXOROOTS) {
        HandleUtxoRoots(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::GETUTXOSHARD) {
        HandleGetUtxoShard(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::UTXOSHARD) {
        HandleUtxoShard(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::GETBLOCKUNDO) {
        HandleGetBlockUndo(pfrom, vRecv, time_received);
        return true;
    }
    if (msg_type == NetMsgType::BLOCKUNDO) {
        HandleBlockUndo(pfrom, vRecv, time_received);
        return true;
    }
    return false;
}

bool V2PeerProtocolHandler::CheckPeerRateLimit(
    NodeId peer_id, std::chrono::microseconds time_received) {
    LOCK(m_mutex);
    auto &state = m_peer_rates[peer_id];
    const auto window_us =
        std::chrono::duration_cast<std::chrono::microseconds>(
            RATE_LIMIT_WINDOW);
    if (time_received < state.window_start ||
        (time_received - state.window_start) >= window_us) {
        state.window_start = time_received;
        state.count = 1;
        return true;
    }
    if (state.count >= MAX_SYNC_MESSAGES_PER_WINDOW) {
        ++m_stats.rate_limited_messages;
        return false;
    }
    ++state.count;
    return true;
}

bool V2PeerProtocolHandler::CheckPeerRelayRateLimit(
    NodeId peer_id, std::chrono::microseconds time_received) {
    LOCK(m_mutex);
    auto &state = m_peer_relay_windows[peer_id];
    const auto window_us =
        std::chrono::duration_cast<std::chrono::microseconds>(
            RATE_LIMIT_WINDOW);
    if (time_received < state.window_start ||
        (time_received - state.window_start) >= window_us) {
        state.window_start = time_received;
        state.count = 1;
        return true;
    }
    if (state.count >= MAX_RELAY_MESSAGES_PER_WINDOW) {
        ++m_stats.rate_limited_messages;
        return false;
    }
    ++state.count;
    return true;
}

bool V2PeerProtocolHandler::IsRelayEpoch(ReconScope scope,
                                         const uint256 &context_id, uint64_t k0,
                                         uint64_t k1) const {
    if (scope != ReconScope::LIVE_MEMPOOL || !m_relay_epochs ||
        context_id.IsNull()) {
        return false;
    }
    const auto key{m_relay_epochs->RelayEpochKey(context_id)};
    return key && key->first == k0 && key->second == k1;
}

uint64_t V2PeerProtocolHandler::ScopedShortId(ReconScope scope,
                                              const uint256 &context_id,
                                              uint64_t k0, uint64_t k1,
                                              const TxId &txid) const {
    uint64_t short_id{ComputeMerklixShortId(k0, k1, txid)};
    if (IsRelayEpoch(scope, context_id, k0, k1)) {
        short_id &= m_relay_epochs->RelayShortIdMask();
        if (short_id == 0) {
            short_id = 1;
        }
    }
    return short_id;
}

bool V2PeerProtocolHandler::CheckPeerShardRateLimit(
    NodeId peer_id, std::chrono::microseconds time_received) {
    LOCK(m_mutex);
    auto &state = m_peer_shard_windows[peer_id];
    const auto window_us =
        std::chrono::duration_cast<std::chrono::microseconds>(
            RATE_LIMIT_WINDOW);
    if (time_received < state.window_start ||
        (time_received - state.window_start) >= window_us) {
        state.window_start = time_received;
        state.count = 1;
        return true;
    }
    if (state.count >= MAX_SHARD_MESSAGES_PER_WINDOW) {
        ++m_stats.rate_limited_messages;
        return false;
    }
    ++state.count;
    return true;
}

void V2PeerProtocolHandler::AccountReplyBytes(NodeId peer_id, size_t bytes) {
    const size_t units = AdditionalReplyUnits(bytes);
    if (!units) return;
    LOCK(m_mutex);
    auto it = m_peer_shard_windows.find(peer_id);
    if (it != m_peer_shard_windows.end()) {
        auto &count = it->second.count;
        count = std::min(MAX_SHARD_MESSAGES_PER_WINDOW, count + units);
    }
}

bool V2PeerProtocolHandler::SendServedReply(CNode &pfrom, const char *msg_type,
                                            const BlockHash &block) {
    std::shared_ptr<const std::vector<uint8_t>> payload;
    {
        LOCK(m_mutex);
        for (const ServedReply &reply : m_served_replies) {
            if (reply.msg_type == msg_type && reply.block == block) {
                payload = reply.payload;
                break;
            }
        }
    }
    if (!payload) {
        return false;
    }
    AccountReplyBytes(pfrom.GetId(), payload->size());
    m_connman.PushMessage(&pfrom, NetMsg::Make(msg_type, Span{*payload}));
    return true;
}

void V2PeerProtocolHandler::KeepServedReply(
    const char *msg_type, const BlockHash &block,
    const std::vector<uint8_t> &payload) {
    LogDebug(BCLog::NET, "built %s for block %s (%u bytes)\n", msg_type,
             block.ToString(), payload.size());
    if (payload.size() > MAX_SERVED_REPLY_BYTES) {
        return;
    }
    LOCK(m_mutex);
    m_served_replies.push_front(ServedReply{
        msg_type, block,
        std::make_shared<const std::vector<uint8_t>>(payload)});
    size_t bytes{0};
    size_t keep{0};
    while (keep < m_served_replies.size() && keep < MAX_SERVED_REPLIES &&
           bytes + m_served_replies[keep].payload->size() <=
               MAX_SERVED_REPLY_BYTES) {
        bytes += m_served_replies[keep].payload->size();
        ++keep;
    }
    m_served_replies.resize(keep);
}

void V2PeerProtocolHandler::RegisterCandidateOverlay(
    const BlockHash &prev_block_hash, std::vector<CTransactionRef> txs) {
    CandidateOverlayEntry entry;
    entry.txs = NormalizeCtorTxList(txs);
    entry.subtree_a_root = ComputeSubtreeAHash(entry.txs);
    LOCK(m_mutex);
    auto &vec = m_candidate_overlays[prev_block_hash];
    if (vec.size() >= MAX_OVERLAYS_PER_PREV) {
        vec.erase(vec.begin());
    }
    vec.push_back(std::move(entry));
}

void V2PeerProtocolHandler::ClearCandidateOverlays() {
    LOCK(m_mutex);
    m_candidate_overlays.clear();
}

std::shared_ptr<const CBlock> V2PeerProtocolHandler::MatchCandidateOverlay(
    const CBlockHeader &header, const CTransactionRef &coinbase_tx,
    bool include_mempool, RebuildMatch *match) const {
    RebuildMatch found;
    const auto matched{[&](RebuildMatch::Source source,
                           std::shared_ptr<const CBlock> block) {
        if (match) {
            found.source = source;
            found.empty = block->vtx.size() <= 1;
            *match = found;
        }
        return block;
    }};
    if (header.IsNull() || !coinbase_tx || coinbase_tx->IsNull() ||
        !coinbase_tx->IsCoinBase()) {
        return nullptr;
    }

    uint64_t parent_mtp = 0;
    if (!header.hashStateRoot.IsNull()) {
        LOCK(cs_main);
        const CBlockIndex *pindex_prev =
            m_chainman.m_blockman.LookupBlockIndex(header.hashPrevBlock);
        if (pindex_prev) {
            parent_mtp =
                static_cast<uint64_t>(pindex_prev->GetMedianTimePast());
        }
    }

    lotus::v2::Hash cb_tx_id{};
    std::memcpy(cb_tx_id.data(), coinbase_tx->GetId().begin(), 32);
    lotus::v2::Hash prev_block_id{};
    std::memcpy(prev_block_id.data(), header.hashPrevBlock.begin(), 32);

    // Search Snowstorm's frozen overlay prefix chain on header.hashPrevBlock
    // (newest cut to oldest, up to MAX_SNOWSTORM_SEALED_LAYERS). Each cut's
    // SubtreeA Merklix root is cached per immutable TemplateLayer so checking
    // subsequent sealed headers against all potential miniblock cuts is O(1)
    // per cut.
    if (header.nHeight > 0 && !header.hashPrevBlock.IsNull()) {
        auto collect_layer_txs =
            [](const std::shared_ptr<const ::TemplateLayer> &tip_layer) {
                std::vector<CTransactionRef> sorted;
                sorted.reserve(tip_layer->cumulative_size);
                for (auto cur = tip_layer; cur; cur = cur->prev) {
                    for (const auto &tx : cur->batch) {
                        if (tx && !tx->IsNull() && !tx->IsCoinBase()) {
                            sorted.push_back(tx);
                        }
                    }
                }
                std::sort(sorted.begin(), sorted.end(),
                          [](const CTransactionRef &a,
                             const CTransactionRef &b) {
                              return a->GetId() < b->GetId();
                          });
                sorted.erase(std::unique(sorted.begin(), sorted.end(),
                                         [](const CTransactionRef &a,
                                            const CTransactionRef &b) {
                                             return a->GetId() == b->GetId();
                                         }),
                             sorted.end());
                return sorted;
            };

        auto snowstorm_head =
            m_mempool.Policy().LatestFrozenOverlay(header.hashPrevBlock);
        found.parent_frozen = snowstorm_head != nullptr;
        if (match) {
            match->parent_frozen = found.parent_frozen;
        }
        size_t layers_checked = 0;
        for (auto layer = snowstorm_head;
             layer && layers_checked < MAX_SNOWSTORM_SEALED_LAYERS;
             layer = layer->prev, ++layers_checked) {
            lotus::v2::Hash subtree_a_root{};
            std::vector<CTransactionRef> sorted_txs;
            bool cache_hit = false;
            {
                LOCK(m_mutex);
                if (m_cached_frozen_tip != header.hashPrevBlock) {
                    m_cached_frozen_tip = header.hashPrevBlock;
                    m_snowstorm_layer_roots.clear();
                }
                auto it = m_snowstorm_layer_roots.find(layer.get());
                if (it != m_snowstorm_layer_roots.end() &&
                    !it->second.layer_ref.expired()) {
                    subtree_a_root = it->second.subtree_a_root;
                    cache_hit = true;
                }
            }
            if (!cache_hit) {
                sorted_txs = collect_layer_txs(layer);
                subtree_a_root = ComputeSubtreeAHash(sorted_txs);
                LOCK(m_mutex);
                if (m_cached_frozen_tip == header.hashPrevBlock) {
                    if (m_snowstorm_layer_roots.size() >=
                        MAX_SNOWSTORM_SEALED_LAYERS) {
                        for (auto it = m_snowstorm_layer_roots.begin();
                             it != m_snowstorm_layer_roots.end();) {
                            if (it->second.layer_ref.expired()) {
                                it = m_snowstorm_layer_roots.erase(it);
                            } else {
                                ++it;
                            }
                        }
                    }
                    if (m_snowstorm_layer_roots.size() <
                        MAX_SNOWSTORM_SEALED_LAYERS) {
                        m_snowstorm_layer_roots[layer.get()] =
                            CachedFrozenLayerRoot{layer, subtree_a_root};
                    }
                }
            }
            const uint256 expected_merkle_root =
                lotus::v2::net::ComputeV2TxRootFromSubtreeA(*coinbase_tx,
                                                            subtree_a_root);
            if (expected_merkle_root != header.hashMerkleRoot) {
                continue;
            }
            if (cache_hit) {
                sorted_txs = collect_layer_txs(layer);
            }
            auto block = std::make_shared<CBlock>(header);
            block->vtx.reserve(1 + sorted_txs.size());
            block->vtx.push_back(coinbase_tx);
            for (const auto &tx : sorted_txs) {
                block->vtx.push_back(tx);
            }
            if (!header.hashStateRoot.IsNull()) {
                const uint256 expected_state_root = ComputeV2BlockStateRoot(
                    *block, header.hashPrevBlock,
                    static_cast<uint64_t>(header.nHeight), parent_mtp,
                    /*record=*/false);
                if (expected_state_root != header.hashStateRoot) {
                    continue;
                }
            }
            {
                LOCK(m_mutex);
                ++m_stats.sealedheader_overlay_fastpath;
            }
            found.layers_back = layers_checked;
            return matched(RebuildMatch::Source::FROZEN, std::move(block));
        }
    }

    // Check progressive Merklix overlay layers (finalized epoch layers L_k and
    // live speculative layer L_spec) in O(1) using pre-computed Subtree A and
    // UTXO overlay roots before falling back to explicit candidates.
    std::shared_ptr<const CBlock> overlay_matched;
    bool used_overlay_fastpath = false;
    // An Avalanche epoch layer, else the speculative overlay of the mempool
    bool epoch_matched = false;
    {
        LOCK(m_mempool.cs);
        if (header.nHeight > 0 && !header.hashPrevBlock.IsNull() &&
            m_mempool.size() > 0) {
            m_mempool.SyncMerklixOverlayToTip(
                header.hashPrevBlock, static_cast<uint64_t>(header.nHeight),
                parent_mtp);
        }
        auto try_match_layer = [&](const lotus::v2::MempoolOverlayLayer &layer)
            -> std::shared_ptr<const CBlock> {
            const uint256 expected_merkle_root =
                lotus::v2::net::ComputeV2TxRootFromSubtreeA(
                    *coinbase_tx, layer.GetSubtreeARoot());
            if (expected_merkle_root != header.hashMerkleRoot ||
                layer.Contains(cb_tx_id)) {
                return nullptr;
            }
            const bool anchored =
                layer.GetParentBlockId() == prev_block_id &&
                layer.GetHeight() == static_cast<uint64_t>(header.nHeight) &&
                layer.GetParentMtp() == parent_mtp;
            if (!header.hashStateRoot.IsNull() && anchored) {
                const uint256 expected_state_root =
                    ComputeV2StateRootFromOverlay(layer, header.nBits);
                if (expected_state_root != header.hashStateRoot) {
                    return nullptr;
                }
            }
            auto block = std::make_shared<CBlock>(header);
            // CheckBlock must still validate the reconstructed transaction root.
            block->vtx.reserve(1 + layer.GetTxCount());
            block->vtx.push_back(coinbase_tx);
            for (const auto &[_, oentry] : layer.GetOrderedTxs()) {
                block->vtx.push_back(
                    std::static_pointer_cast<const CTransaction>(oentry.tx_ref));
            }
            if (!header.hashStateRoot.IsNull() && !anchored) {
                const uint256 expected_state_root = ComputeV2BlockStateRoot(
                    *block, header.hashPrevBlock,
                    static_cast<uint64_t>(header.nHeight), parent_mtp,
                    /*record=*/false);
                if (expected_state_root != header.hashStateRoot) {
                    return nullptr;
                }
            } else if (!header.hashStateRoot.IsNull() && anchored) {
                used_overlay_fastpath = true;
            }
            return block;
        };

        // Optimization (rolled into initial V2 protocol handler): query
        // CTxMemPool::GetOverlayManager()'s frozen pre-consensus epoch layers
        // (L_k) and speculative mempool layer (L_spec) in O(1) via precomputed
        // Subtree A and UTXO overlay roots before scanning explicit candidates.
        auto &overlay_mgr = m_mempool.GetOverlayManager();
        const auto &frozen_epochs = overlay_mgr.GetFrozenEpochs();
        for (auto it = frozen_epochs.rbegin(); it != frozen_epochs.rend();
             ++it) {
            if (auto matched = try_match_layer(*it)) {
                overlay_matched = std::move(matched);
                epoch_matched = true;
                break;
            }
        }
        if (!overlay_matched) {
            overlay_matched =
                try_match_layer(overlay_mgr.GetSpeculativeOverlay());
        }
    }
    if (overlay_matched) {
        if (used_overlay_fastpath) {
            LOCK(m_mutex);
            ++m_stats.sealedheader_overlay_fastpath;
        }
        return matched(epoch_matched ? RebuildMatch::Source::AVALANCHE_EPOCH
                                     : RebuildMatch::Source::MEMPOOL,
                       std::move(overlay_matched));
    }

    std::vector<CandidateOverlayEntry> candidates;
    {
        LOCK(m_mutex);
        auto it_prev = m_candidate_overlays.find(header.hashPrevBlock);
        if (it_prev != m_candidate_overlays.end()) {
            for (const auto &overlay : it_prev->second) {
                candidates.push_back(overlay);
            }
        }
        auto it_merkle =
            m_candidate_overlays.find(BlockHash(header.hashMerkleRoot));
        if (it_merkle != m_candidate_overlays.end()) {
            for (const auto &overlay : it_merkle->second) {
                candidates.push_back(overlay);
            }
        }
        for (const ReconScope scope :
             {ReconScope::BLOCK_RECON, ReconScope::EPOCH_BATCH,
              ReconScope::LIVE_MEMPOOL}) {
            auto it_scope_prev =
                m_scoped_txs.find(ScopeKey{scope, header.hashPrevBlock});
            if (it_scope_prev != m_scoped_txs.end()) {
                candidates.push_back(CandidateOverlayEntry{
                    it_scope_prev->second.txs,
                    it_scope_prev->second.subtree_a_root});
            }
            auto it_scope_hash =
                m_scoped_txs.find(ScopeKey{scope, header.GetHash()});
            if (it_scope_hash != m_scoped_txs.end()) {
                candidates.push_back(CandidateOverlayEntry{
                    it_scope_hash->second.txs,
                    it_scope_hash->second.subtree_a_root});
            }
        }
    }

    // Candidates before this index are announced sets; the mempool's follows.
    const size_t announced_candidates{candidates.size()};
    // Include the live CTOR-ordered mempool transaction set as a candidate.
    if (include_mempool) {
        std::vector<CTransactionRef> mempool_txs;
        {
            LOCK(m_mempool.cs);
            mempool_txs.reserve(m_mempool.mapTx.size());
            for (const auto &entry : m_mempool.mapTx) {
                mempool_txs.push_back(entry->GetSharedTx());
            }
        }
        CandidateOverlayEntry mempool_entry;
        mempool_entry.txs = NormalizeCtorTxList(mempool_txs);
        mempool_entry.subtree_a_root = ComputeSubtreeAHash(mempool_entry.txs);
        candidates.push_back(std::move(mempool_entry));
    }

    // Also include the empty non-coinbase candidate set (for coinbase-only
    // blocks).
    {
        CandidateOverlayEntry empty_entry;
        empty_entry.subtree_a_root = lotus::v2::BuildTxSubtreeA({});
        candidates.push_back(std::move(empty_entry));
    }

    for (size_t candidate_index = 0; candidate_index < candidates.size();
         ++candidate_index) {
        const auto &candidate{candidates[candidate_index]};
        // O(1) Merklix root pre-filter (single BLAKE3 hash over coinbase_leaf
        // and pre-computed candidate.subtree_a_root) BEFORE allocating
        // block->vtx or computing ComputeV2BlockStateRoot!
        const uint256 expected_merkle_root =
            lotus::v2::net::ComputeV2TxRootFromSubtreeA(
                *coinbase_tx, candidate.subtree_a_root);
        if (expected_merkle_root != header.hashMerkleRoot) {
            continue;
        }

        auto block = std::make_shared<CBlock>(header);
        block->vtx.reserve(1 + candidate.txs.size());
        block->vtx.push_back(coinbase_tx);
        for (const auto &tx : candidate.txs) {
            block->vtx.push_back(tx);
        }

        if (!header.hashStateRoot.IsNull()) {
            uint64_t parent_mtp = 0;
            {
                LOCK(cs_main);
                const CBlockIndex *pindex_prev =
                    m_chainman.m_blockman.LookupBlockIndex(
                        header.hashPrevBlock);
                if (pindex_prev) {
                    parent_mtp = static_cast<uint64_t>(
                        pindex_prev->GetMedianTimePast());
                }
            }
            const uint256 expected_state_root = ComputeV2BlockStateRoot(
                *block, header.hashPrevBlock,
                static_cast<uint64_t>(header.nHeight), parent_mtp,
                /*record=*/false);
            if (expected_state_root != header.hashStateRoot) {
                continue;
            }
        }

        // The empty set is the last candidate; matched() reports any set
        // with no transaction as empty.
        return matched(candidate_index < announced_candidates
                           ? RebuildMatch::Source::ANNOUNCED
                           : RebuildMatch::Source::MEMPOOL,
                       std::move(block));
    }

    return nullptr;
}

void V2PeerProtocolHandler::HandleSealedHeader(
    CNode &pfrom, DataStream &vRecv, std::chrono::microseconds time_received) {
    const auto arrived{std::chrono::steady_clock::now()};
    const uint64_t message_bytes{vRecv.size()};
    if (!CheckPeerRateLimit(pfrom.GetId(), time_received)) {
        LOCK(m_mutex);
        m_sealed_header_gaps.insert(pfrom.GetId());
        return;
    }
    // An oversized coinbase is refused below, but decoding it first would let
    // any peer make us allocate and parse a full-sized message for nothing.
    if (vRecv.size() >
        lotus::v2::MAX_COINBASE_BYTES + MAX_SEALEDHEADER_OTHER_BYTES) {
        node::CountSealedHeader(node::SealedHeaderOutcome::REJECTED);
        LOCK(m_mutex);
        ++m_stats.sealedheader_received;
        ++m_stats.sealedheader_invalid;
        ++m_stats.sealedheader_rejected;
        // The message may have announced a valid block whose coinbase is
        // simply too large to take this way, and the peer sends no other
        // announcement of it. Ask for its headers, as for a message dropped
        // by the rate limit, or the block is never learned of.
        m_sealed_header_gaps.insert(pfrom.GetId());
        return;
    }

    SealedHeader sealed;
    try {
        vRecv >> sealed;
    } catch (const std::exception &) {
        node::CountSealedHeader(node::SealedHeaderOutcome::INVALID);
        LOCK(m_mutex);
        ++m_stats.sealedheader_invalid;
        ++m_stats.malformed_messages;
        return;
    }

    {
        LOCK(m_mutex);
        ++m_stats.sealedheader_received;
    }

    if (!sealed.IsValid()) {
        node::CountSealedHeader(node::SealedHeaderOutcome::INVALID);
        LOCK(m_mutex);
        ++m_stats.sealedheader_invalid;
        ++m_stats.malformed_messages;
        return;
    }

    // Defect C1 (Hole 7): Enforce coinbase serialization size cap before any
    // header/overlay processing.
    if (::GetSerializeSize(*sealed.coinbase_tx) >
        lotus::v2::MAX_COINBASE_BYTES) {
        node::CountSealedHeader(node::SealedHeaderOutcome::REJECTED);
        LOCK(m_mutex);
        ++m_stats.sealedheader_invalid;
        ++m_stats.sealedheader_rejected;
        m_sealed_header_gaps.insert(pfrom.GetId());
        return;
    }

    // Defect C1 (Hole 7): Validate header PoW and chain context via
    // ProcessNewBlockHeaders (AcceptBlockHeader) BEFORE running
    // MatchCandidateOverlay or emitting fallback GETDATA(MSG_CMPCT_BLOCK).
    //
    // The header stays in the block index forever, so as in the headers path it
    // must have enough work: otherwise cheap headers forking near genesis fill
    // memory for free. Without a known parent this is false and it is refused.
    const bool parent_known = WITH_LOCK(
        cs_main, return m_chainman.m_blockman.LookupBlockIndex(
                     sealed.header.hashPrevBlock) != nullptr);
    if (!parent_known) {
        LOCK(m_mutex);
        m_sealed_header_gaps.insert(pfrom.GetId());
    }
    // A peer with the noban permission is trusted not to feed us a low-work
    // chain, as it is for a headers message.
    const bool min_pow_checked = pfrom.HasPermission(NetPermissionFlags::NoBan) ||
                                 WITH_LOCK(cs_main, {
        const CBlockIndex *prev =
            m_chainman.m_blockman.LookupBlockIndex(sealed.header.hashPrevBlock);
        const CBlockIndex *tip = m_chainman.ActiveTip();
        if (!prev || !tip) {
            return false;
        }
        const arith_uint256 near_tip =
            tip->nChainWork -
            std::min<arith_uint256>(144 * GetBlockProof(*tip), tip->nChainWork);
        return prev->nChainWork + CalculateClaimedHeadersWork({sealed.header}) >=
               std::max(near_tip, m_chainman.MinimumChainWork());
    });
    BlockValidationState header_state;
    const CBlockIndex *pindex = nullptr;
    if (!m_chainman.ProcessNewBlockHeaders({sealed.header}, min_pow_checked,
                                           header_state, &pindex)) {
        node::CountSealedHeader(node::SealedHeaderOutcome::REJECTED);
        LOCK(m_mutex);
        ++m_stats.sealedheader_invalid;
        ++m_stats.sealedheader_rejected;
        return;
    }

    const BlockHash block_hash = sealed.header.GetHash();
    RecordPeerKnownBlock(pfrom.GetId(), block_hash);

    if (pindex && WITH_LOCK(cs_main, return pindex->nStatus.hasData())) {
        node::CountSealedHeader(node::SealedHeaderOutcome::ALREADY_HAVE);
        LOCK(m_mutex);
        ++m_stats.sealedheader_reconstructed;
        return;
    }

    // Rebuilding spends CPU and holds locks, and resending a header costs the
    // peer nothing once it is known. So it is only for a header that would
    // become the tip, which takes real work to produce, and the O(mempool)
    // candidate gets one attempt per header. A later copy still checks the
    // announced candidates, which may have arrived since.
    // Nor for a chain below the minimum chain work, whose blocks are not
    // downloaded either (a noban peer's header gets this far).
    if (!pindex || !WITH_LOCK(cs_main, return pindex->nChainWork >
                                              m_chainman.ActiveTip()->nChainWork &&
                                          pindex->nChainWork >=
                                              m_chainman.MinimumChainWork())) {
        node::CountSealedHeader(node::SealedHeaderOutcome::REJECTED);
        LOCK(m_mutex);
        ++m_stats.sealedheader_rejected;
        return;
    }
    bool scan_mempool{false};
    {
        LOCK(m_mutex);
        if (std::find(m_sealed_mempool_attempts.begin(),
                      m_sealed_mempool_attempts.end(),
                      block_hash) == m_sealed_mempool_attempts.end()) {
            scan_mempool = true;
            ++m_stats.sealedheader_mempool_scans;
            m_sealed_mempool_attempts.push_back(block_hash);
            if (m_sealed_mempool_attempts.size() > MAX_SEALED_MEMPOOL_ATTEMPTS) {
                m_sealed_mempool_attempts.pop_front();
            }
        }
    }

    RebuildMatch match;
    std::shared_ptr<const CBlock> reconstructed;
    try {
        reconstructed = MatchCandidateOverlay(
            sealed.header, sealed.coinbase_tx, scan_mempool, &match);
    } catch (const lotus::v2::UtxoTreeStaleReadError &) {
        // The speculative view aged out. Use ordinary block retrieval.
    }
    // For metrics: how it was rebuilt, or not, from here to its connection
    const auto count_rebuild{[&](node::BlockRebuildSource source) {
        auto *metrics{node::GetNodeMetrics()};
        if (!metrics) {
            return;
        }
        const std::array<size_t, 2> idx{size_t(source),
                                        match.parent_frozen ? 1U : 0U};
        metrics->block_rebuilds.Add(metrics->block_rebuilds.SeriesIndex(idx));
        if (source == node::BlockRebuildSource::FROZEN_NEWEST ||
            source == node::BlockRebuildSource::FROZEN_OLDER) {
            metrics->block_rebuild_layers_back.Record(match.layers_back);
        }
        m_relay_tracker.Start(block_hash, size_t(source), arrived,
                              message_bytes, sealed.header.GetSize());
    }};
    if (reconstructed) {
        using S = node::BlockRebuildSource;
        S source{S::MEMPOOL};
        if (match.empty) {
            source = S::EMPTY;
        } else {
            switch (match.source) {
                case RebuildMatch::Source::FROZEN:
                    source = match.layers_back == 0 ? S::FROZEN_NEWEST
                                                    : S::FROZEN_OLDER;
                    break;
                case RebuildMatch::Source::AVALANCHE_EPOCH:
                    source = S::AVALANCHE_EPOCH;
                    break;
                case RebuildMatch::Source::ANNOUNCED:
                    source = S::ANNOUNCED;
                    break;
                case RebuildMatch::Source::MEMPOOL:
                    source = S::MEMPOOL;
                    break;
            }
        }
        count_rebuild(source);
        node::CountSealedHeader(node::SealedHeaderOutcome::REBUILT);
        {
            LOCK(m_mutex);
            ++m_stats.sealedheader_reconstructed;
        }
        if (m_sealed_block_sink) {
            m_sealed_block_sink->ProcessSealedHeaderBlock(pfrom, reconstructed);
            return;
        }
        bool fNewBlock = false;
        m_chainman.ProcessNewBlock(reconstructed, /*force_processing=*/true,
                                   /*min_pow_checked=*/true, &fNewBlock);
        return;
    }

    // Fast-path candidate overlay missed: fall back to requesting
    // MSG_CMPCT_BLOCK via getdata from pfrom without penalizing the peer.
    // The request is recorded as a block in flight from this peer. Otherwise
    // the block downloader, which only knows the header, asks the same peer
    // for the full block as well and the block is downloaded and processed
    // twice.
    if (m_sealed_block_sink &&
        !m_sealed_block_sink->RequestSealedHeaderBlock(pfrom, *pindex)) {
        // Nothing is wrong with the header; the block downloader has it.
        count_rebuild(node::BlockRebuildSource::NOT_REQUESTED);
        node::CountSealedHeader(node::SealedHeaderOutcome::NOT_REQUESTED);
        LOCK(m_mutex);
        ++m_stats.sealedheader_not_requested;
        return;
    }
    const CInv fallback_inv(MSG_CMPCT_BLOCK, block_hash);
    count_rebuild(node::BlockRebuildSource::FALLBACK);
    node::CountSealedHeader(node::SealedHeaderOutcome::FALLBACK);
    {
        LOCK(m_mutex);
        ++m_stats.sealedheader_fallback_getdata;
        m_last_fallback_inv = fallback_inv;
    }
    // The header in hand bounds the reply.
    pfrom.m_solicited.SetBlockSize(uint256{block_hash},
                                   sealed.header.GetSize());
    m_connman.PushMessage(
        &pfrom, NetMsg::Make(NetMsgType::GETDATA,
                             std::vector<CInv>{fallback_inv}));
}

void BlockRelayTracker::Start(const BlockHash &hash, size_t source,
                              std::chrono::steady_clock::time_point at,
                              uint64_t bytes, uint64_t block_size) {
    LOCK(m_mutex);
    if (Entry *e{Find(hash)}) {
        // Another copy of the header: its bytes, the first one's outcome
        e->done.bytes += bytes;
        return;
    }
    if (m_entries.size() >= MAX_BLOCKS) {
        m_entries.pop_front();
    }
    Entry e{hash, at, {}};
    e.done.source = source;
    e.done.bytes = bytes;
    e.done.block_size = block_size;
    m_entries.push_back(std::move(e));
    m_size.store(m_entries.size(), std::memory_order_relaxed);
}

BlockRelayTracker::Entry *BlockRelayTracker::Find(const BlockHash &hash) {
    for (Entry &e : m_entries) {
        if (e.hash == hash) {
            return &e;
        }
    }
    return nullptr;
}

void BlockRelayTracker::AddPart(const BlockHash &hash, Part part,
                                uint64_t bytes) {
    if (Size() == 0) {
        return;
    }
    LOCK(m_mutex);
    if (Entry *e{Find(hash)}) {
        e->done.bytes += bytes;
        switch (part) {
            case Part::COMPACT:
                e->done.compact = true;
                break;
            case Part::TXNS:
                e->done.txns = true;
                break;
            case Part::FULL:
                e->done.full = true;
                break;
        }
    }
}

void BlockRelayTracker::AddMissing(const BlockHash &hash, uint64_t count) {
    if (Size() == 0) {
        return;
    }
    LOCK(m_mutex);
    if (Entry *e{Find(hash)}) {
        e->done.missing += count;
    }
}

std::optional<BlockRelayTracker::Done>
BlockRelayTracker::Connected(const BlockHash &hash,
                             std::chrono::steady_clock::time_point at) {
    if (Size() == 0) {
        return std::nullopt;
    }
    LOCK(m_mutex);
    for (auto it = m_entries.begin(); it != m_entries.end(); ++it) {
        if (it->hash == hash) {
            Done done{it->done};
            done.elapsed = at - it->start;
            m_entries.erase(it);
            m_size.store(m_entries.size(), std::memory_order_relaxed);
            return done;
        }
    }
    return std::nullopt;
}

void V2PeerProtocolHandler::NoteBlockRelayPart(const BlockHash &hash,
                                               BlockRelayTracker::Part part,
                                               uint64_t bytes) {
    m_relay_tracker.AddPart(hash, part, bytes);
}

void V2PeerProtocolHandler::NoteBlockRelayMissing(const BlockHash &hash,
                                                  uint64_t missing) {
    m_relay_tracker.AddMissing(hash, missing);
}

void V2PeerProtocolHandler::NoteBlockConnected(const BlockHash &hash) {
    const auto done{
        m_relay_tracker.Connected(hash, std::chrono::steady_clock::now())};
    auto *metrics{node::GetNodeMetrics()};
    if (!done || !metrics) {
        return;
    }
    metrics->block_relay_seconds.RecordDuration(done->elapsed, done->source);
    metrics->block_relay_received_bytes.Record(done->bytes, done->source);
    metrics->block_relay_block_bytes.Add(done->source, done->block_size);
    if (done->source == size_t(node::BlockRebuildSource::FALLBACK)) {
        metrics->block_rebuild_fallback_fetches.Add(done->full    ? 2
                                                    : done->txns  ? 1
                                                    : done->compact ? 0
                                                                    : 3);
        metrics->block_rebuild_missing_transactions.Record(done->missing);
    }
}

void V2PeerProtocolHandler::SetScopedTransactions(
    ReconScope scope, const uint256 &context_id,
    std::vector<CTransactionRef> txs) {
    ScopedTxSetEntry entry;
    entry.txs = NormalizeCtorTxList(txs);
    entry.subtree_a_root = ComputeSubtreeAHash(entry.txs);
    LOCK(m_mutex);
    const ScopeKey key{scope, context_id};
    if (m_scoped_txs.find(key) == m_scoped_txs.end() &&
        m_scoped_txs.size() >= MAX_TRACKED_RECON_SCOPES) {
        m_scoped_txs.erase(m_scoped_txs.begin());
    }
    m_scoped_txs[key] = std::move(entry);
}

std::vector<CTransactionRef> V2PeerProtocolHandler::GetScopedTransactions(
    ReconScope scope, const uint256 &context_id,
    std::optional<NodeId> for_peer) const {
    {
        LOCK(m_mutex);
        auto it = m_scoped_txs.find(ScopeKey{scope, context_id});
        if (it != m_scoped_txs.end()) {
            return it->second.txs;
        }
    }
    if (scope == ReconScope::LIVE_MEMPOOL && !for_peer) {
        std::vector<CTransactionRef> mempool_txs;
        {
            LOCK(m_mempool.cs);
            mempool_txs.reserve(m_mempool.mapTx.size());
            for (const auto &entry : m_mempool.mapTx) {
                mempool_txs.push_back(entry->GetSharedTx());
            }
        }
        return NormalizeCtorTxList(mempool_txs);
    }
    return {};
}

std::vector<CTransactionRef> V2PeerProtocolHandler::ResolveShortIds(
    ReconScope scope, const uint256 &context_id, uint64_t salt_k0,
    uint64_t salt_k1, const std::vector<uint64_t> &short_ids,
    std::optional<NodeId> for_peer) const {
    if (short_ids.empty()) {
        return {};
    }
    if (salt_k0 == 0 && salt_k1 == 0) {
        std::tie(salt_k0, salt_k1) = DeriveReconSipHashKey(scope, context_id, 0);
    }
    const std::vector<CTransactionRef> local_txs =
        GetScopedTransactions(scope, context_id, for_peer);
    std::unordered_map<uint64_t, CTransactionRef> by_sid;
    by_sid.reserve(local_txs.size());
    for (const auto &tx : local_txs) {
        const uint64_t sid =
            ComputeMerklixShortId(salt_k0, salt_k1, tx->GetId());
        by_sid.emplace(sid, tx);
    }

    std::vector<CTransactionRef> resolved;
    resolved.reserve(short_ids.size());
    for (const uint64_t sid : short_ids) {
        auto it = by_sid.find(sid);
        if (it != by_sid.end()) {
            resolved.push_back(it->second);
        }
    }
    return resolved;
}

void V2PeerProtocolHandler::RecordPendingShortTxRequest(
    NodeId peer_id, ReconScope scope, const uint256 &context_id,
    uint64_t salt_k0, uint64_t salt_k1,
    const std::vector<uint64_t> &short_ids) {
    if (short_ids.empty()) {
        return;
    }
    if (salt_k0 == 0 && salt_k1 == 0) {
        std::tie(salt_k0, salt_k1) = DeriveReconSipHashKey(scope, context_id, 0);
    }

    LOCK(m_mutex);
    const PendingShortTxKey key{peer_id, scope, context_id};
    if (m_pending_shorttx_requests.find(key) ==
            m_pending_shorttx_requests.end() &&
        m_pending_shorttx_requests.size() >= MAX_TRACKED_RECON_SCOPES) {
        m_pending_shorttx_requests.erase(m_pending_shorttx_requests.begin());
    }
    PendingShortTxEntry &entry = m_pending_shorttx_requests[key];
    entry.salt_k0 = salt_k0;
    entry.salt_k1 = salt_k1;
    for (const uint64_t sid : short_ids) {
        if (entry.requested_short_ids.size() < MAX_SCOPED_TXS) {
            entry.requested_short_ids.insert(sid);
        }
    }
}

bool V2PeerProtocolHandler::HasPendingShortTxRequests(NodeId peer_id) const {
    LOCK(m_mutex);
    for (const auto &[key, entry] : m_pending_shorttx_requests) {
        if (key.peer_id == peer_id && !entry.requested_short_ids.empty()) {
            return true;
        }
    }
    return false;
}

void V2PeerProtocolHandler::SetHighBandwidthShortTxPeer(NodeId peer_id,
                                                        bool enabled) {
    LOCK(m_mutex);
    if (enabled) {
        m_high_bandwidth_shorttx_peers.insert(peer_id);
    } else {
        m_high_bandwidth_shorttx_peers.erase(peer_id);
    }
}

bool V2PeerProtocolHandler::IsHighBandwidthShortTxPeer(NodeId peer_id) const {
    LOCK(m_mutex);
    return m_high_bandwidth_shorttx_peers.count(peer_id) > 0;
}

void V2PeerProtocolHandler::SetSealedHeaderPeer(NodeId peer_id, bool enabled) {
    LOCK(m_mutex);
    if (enabled) {
        m_sealed_header_peers.insert(peer_id);
    } else {
        m_sealed_header_peers.erase(peer_id);
    }
}

bool V2PeerProtocolHandler::IsSealedHeaderPeer(NodeId peer_id) const {
    LOCK(m_mutex);
    return m_sealed_header_peers.count(peer_id) > 0;
}

void V2PeerProtocolHandler::SetSnapSyncEnabled(std::optional<bool> enabled) {
    {
        LOCK(cs_main);
        if (!m_chainman.GetAll().empty()) {
            m_chainman.ActiveChainstate().SetSnapSyncEnabled(enabled);
        }
    }
    LOCK(m_mutex);
    m_snapsync_enabled_override = enabled;
}

void V2PeerProtocolHandler::SetReverseSyncEnabled(std::optional<bool> enabled) {
    {
        LOCK(cs_main);
        if (!m_chainman.GetAll().empty()) {
            m_chainman.ActiveChainstate().SetReverseSyncEnabled(enabled);
        }
    }
    LOCK(m_mutex);
    m_reversesync_enabled_override = enabled;
}

bool V2PeerProtocolHandler::IsSnapSyncEnabled() const {
    LOCK(m_mutex);
    const bool snap =
        m_snapsync_enabled_override.value_or(gArgs.GetBoolArg("-snapsync", true));
    const bool rev = m_reversesync_enabled_override.value_or(
        gArgs.GetBoolArg("-reversesync", true));
    return snap && rev;
}

bool V2PeerProtocolHandler::IsReverseSyncEnabled() const {
    return IsSnapSyncEnabled();
}

void V2PeerProtocolHandler::SetPeerServices(NodeId peer_id,
                                            ServiceFlags services) {
    LOCK(m_mutex);
    m_peer_services[peer_id] = services;
}

ServiceFlags V2PeerProtocolHandler::GetPeerServices(NodeId peer_id) const {
    LOCK(m_mutex);
    auto it = m_peer_services.find(peer_id);
    if (it != m_peer_services.end()) {
        return it->second;
    }
    return NODE_NONE;
}

bool V2PeerProtocolHandler::PeerSupportsUtxoShardsLocked(NodeId peer_id) const {
    AssertLockHeld(m_mutex);
    const auto node = m_peer_nodes.find(peer_id);
    if (node != m_peer_nodes.end() && node->second && node->second->fDisconnect) return false;
    const auto services = m_peer_services.find(peer_id);
    return services != m_peer_services.end() && (services->second & NODE_UTXO_SHARD) != 0;
}

void V2PeerProtocolHandler::RegisterPeerNode(CNode &pnode) {
    LOCK(m_mutex);
    m_peer_nodes[pnode.GetId()] = &pnode;
}

void V2PeerProtocolHandler::RemovePeer(NodeId peer_id) {
    LOCK(m_mutex);
    for (auto it = m_pending_shorttx_requests.begin();
         it != m_pending_shorttx_requests.end();) {
        if (it->first.peer_id == peer_id) {
            it = m_pending_shorttx_requests.erase(it);
        } else {
            ++it;
        }
    }
    m_shorttx_replies.erase(peer_id);
    m_high_bandwidth_shorttx_peers.erase(peer_id);
    m_sealed_header_peers.erase(peer_id);
    m_peer_rates.erase(peer_id);
    m_sealed_header_gaps.erase(peer_id);
    m_peer_shard_windows.erase(peer_id);
    m_peer_relay_windows.erase(peer_id);
    m_peer_known_blocks.erase(peer_id);
    m_peer_nodes.erase(peer_id);
    m_peer_services.erase(peer_id);
    if (m_swarm.state == FastSyncSwarmState::FETCHING_ROOTS ||
        m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS ||
        m_swarm.state == FastSyncSwarmState::FETCHING_PIVOT_BLOCK ||
        m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING) {
        const bool was_in_swarm =
            std::find(m_swarm.healthy_peers.begin(),
                      m_swarm.healthy_peers.end(),
                      peer_id) != m_swarm.healthy_peers.end() ||
            m_swarm.roots_in_flight_peer == peer_id ||
            m_swarm.undo_in_flight_peer == peer_id;
        if (was_in_swarm) {
            HandleSwarmPeerFailureLocked(peer_id, std::nullopt);
        }
    }
}

void V2PeerProtocolHandler::RemovePeer(CNode &pnode) {
    pnode.m_bip152_highbandwidth_to.store(false);
    pnode.m_bip152_highbandwidth_from.store(false);
    RemovePeer(pnode.GetId());
}

void V2PeerProtocolHandler::RecordPeerKnownBlock(NodeId peer_id,
                                                 const BlockHash &block_hash) {
    LOCK(m_mutex);
    m_peer_known_blocks[peer_id] = block_hash;
}

bool V2PeerProtocolHandler::PeerKnowsBlock(NodeId peer_id,
                                           const BlockHash &block_hash) const {
    LOCK(m_mutex);
    auto it = m_peer_known_blocks.find(peer_id);
    return it != m_peer_known_blocks.end() && it->second == block_hash;
}

std::optional<BlockHash>
V2PeerProtocolHandler::GetLastPeerKnownBlock(NodeId peer_id) const {
    LOCK(m_mutex);
    auto it = m_peer_known_blocks.find(peer_id);
    if (it == m_peer_known_blocks.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::unordered_map<NodeId, V2PeerProtocolHandler::PeerAnnounceView>
V2PeerProtocolHandler::GetPeerAnnounceViews() const {
    LOCK(m_mutex);
    std::unordered_map<NodeId, PeerAnnounceView> views;
    for (const auto &[peer_id, block_hash] : m_peer_known_blocks) {
        views[peer_id].last_known_block = block_hash;
    }
    for (const NodeId peer_id : m_high_bandwidth_shorttx_peers) {
        views[peer_id].high_bandwidth = true;
    }
    for (const NodeId peer_id : m_sealed_header_peers) {
        views[peer_id].sealed_header = true;
    }
    return views;
}

bool V2PeerProtocolHandler::PeerHasSealedHeaderGap(NodeId peer_id) const {
    LOCK(m_mutex);
    return m_sealed_header_gaps.count(peer_id) != 0;
}

void V2PeerProtocolHandler::ClearSealedHeaderGap(NodeId peer_id) {
    LOCK(m_mutex);
    m_sealed_header_gaps.erase(peer_id);
}

void V2PeerProtocolHandler::HandleGetShortTx(
    CNode &pfrom, DataStream &vRecv, std::chrono::microseconds time_received) {
    ShortTxRequest req;
    try {
        vRecv >> req;
    } catch (const std::exception &) {
        if (!CheckPeerRateLimit(pfrom.GetId(), time_received)) {
            return;
        }
        LOCK(m_mutex);
        ++m_stats.malformed_messages;
        return;
    }

    const bool relay_epoch{IsValidReconScope(req.scope) &&
                           IsRelayEpoch(static_cast<ReconScope>(req.scope),
                                        req.context_id, req.salt_k0,
                                        req.salt_k1)};
    if (!(relay_epoch ? CheckPeerRelayRateLimit(pfrom.GetId(), time_received)
                      : CheckPeerRateLimit(pfrom.GetId(), time_received))) {
        return;
    }

    if (!IsValidReconScope(req.scope) || req.short_ids.empty() ||
        req.short_ids.size() > ShortTxRequest::MAX_SHORT_IDS) {
        LOCK(m_mutex);
        ++m_stats.malformed_messages;
        return;
    }
    // A short id names one transaction, sent once however often it is
    // asked for: a small request must not make us serialize and queue the
    // same body thousands of times.
    {
        std::unordered_set<uint64_t> seen;
        seen.reserve(req.short_ids.size());
        std::erase_if(req.short_ids, [&](uint64_t short_id) {
            return !seen.insert(short_id).second;
        });
    }

    if (relay_epoch) {
        // Nucleation relay: answer from the relay index (O(request)).
        {
            LOCK(m_mutex);
            ++m_stats.getshorttx_received;
        }
        std::vector<CTransactionRef> resolved{
            m_relay_epochs->ResolveRelayShortIds(pfrom.GetId(), req.context_id,
                                                 req.short_ids)};
        QueueShortTxReplies(pfrom, SplitShortTxReply(req.scope, req.context_id,
                                                     std::move(resolved)));
        return;
    }

    const ReconScope scope = static_cast<ReconScope>(req.scope);
    if ((req.salt_k0 != 0 || req.salt_k1 != 0) &&
        !IsValidReconSipHashKey(scope, req.context_id, req.salt_k0,
                                req.salt_k1)) {
        LOCK(m_mutex);
        ++m_stats.malformed_messages;
        return;
    }
    if (req.salt_k0 == 0 && req.salt_k1 == 0) {
        std::tie(req.salt_k0, req.salt_k1) =
            DeriveReconSipHashKey(scope, req.context_id, 0);
    }

    {
        LOCK(m_mutex);
        ++m_stats.getshorttx_received;
    }

    std::vector<CTransactionRef> resolved =
        ResolveShortIds(scope, req.context_id, req.salt_k0, req.salt_k1,
                        req.short_ids, pfrom.GetId());
    QueueShortTxReplies(pfrom, SplitShortTxReply(req.scope, req.context_id,
                                                 std::move(resolved)));
}

void V2PeerProtocolHandler::QueueShortTxReplies(
    CNode &pfrom, std::vector<ShortTxResponse> replies) {
    if (replies.empty()) {
        return;
    }
    {
        LOCK(m_mutex);
        auto &owed{m_shorttx_replies[pfrom.GetId()]};
        owed.insert(owed.end(), std::make_move_iterator(replies.begin()),
                    std::make_move_iterator(replies.end()));
    }
    SendPendingShortTx(pfrom);
}

bool V2PeerProtocolHandler::SendPendingShortTx(CNode &pfrom) {
    // A request of up to 4096 short ids can name hundreds of megabytes of
    // transactions: they are queued as the peer reads, a reply at a time,
    // so its send buffer holds at most one reply past its limit.
    while (true) {
        ShortTxResponse resp;
        {
            LOCK(m_mutex);
            const auto it{m_shorttx_replies.find(pfrom.GetId())};
            if (it == m_shorttx_replies.end()) {
                return false;
            }
            if (pfrom.fPauseSend) {
                return true;
            }
            resp = std::move(it->second.front());
            it->second.pop_front();
            if (it->second.empty()) {
                m_shorttx_replies.erase(it);
            }
        }
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::SHORTTX, resp));
    }
}

std::vector<ShortTxResponse> SplitShortTxReply(uint8_t scope,
                                               const uint256 &context_id,
                                               std::vector<CTransactionRef> txs) {
    ShortTxResponse resp;
    resp.scope = scope;
    resp.context_id = context_id;
    // An empty reply, with room for the widest transaction count.
    const uint64_t fixed{::GetSerializeSize(resp) +
                         GetSizeOfCompactSize(ShortTxResponse::MAX_TXS) - 1};
    std::vector<ShortTxResponse> replies;
    uint64_t size{fixed};
    ShortTxResponse one;
    const uint64_t empty{::GetSerializeSize(one)};
    for (CTransactionRef &tx : txs) {
        // The transaction's bytes as the reply encodes it.
        one.txs.assign(1, tx);
        const uint64_t bytes{::GetSerializeSize(one) - empty};
        if (fixed + bytes > MAX_PROTOCOL_MESSAGE_LENGTH) {
            continue;
        }
        if (resp.txs.size() == ShortTxResponse::MAX_TXS ||
            size + bytes > MAX_PROTOCOL_MESSAGE_LENGTH) {
            replies.push_back(std::move(resp));
            resp = ShortTxResponse{};
            resp.scope = scope;
            resp.context_id = context_id;
            size = fixed;
        }
        resp.txs.push_back(std::move(tx));
        size += bytes;
    }
    if (!resp.txs.empty()) {
        replies.push_back(std::move(resp));
    }
    return replies;
}

ShortTxResponse DecodeShortTxResponse(DataStream &stream) {
    ShortTxResponse response;
    stream >> response.scope >> response.context_id;
    const uint64_t count = ReadCompactSize(stream);
    if (count > ShortTxResponse::MAX_TXS) {
        throw std::ios_base::failure("SHORTTX transaction count exceeds limit");
    }

    // Reuse the transaction decoder's exact structural scanner. Its spans
    // borrow the receive buffer until all synchronous workers have finished.
    // This pass neither copies script bytes nor constructs transactions in the
    // shared tier. Hosts extending the wire grammar extend that same scanner.
    std::vector<TransactionWire> wires;
    wires.reserve(count);
    auto remaining = Span<const uint8_t>{UCharCast(stream.data()), stream.size()};
    size_t consumed = 0;
    for (uint64_t i = 0; i < count; ++i) {
        auto wire = ScanTransactionWire(remaining);
        consumed += wire.bytes.size();
        remaining = remaining.subspan(wire.bytes.size());
        wires.push_back(wire);
    }

    response.txs.resize(count);
    std::vector<std::exception_ptr> errors(count);
    auto decode = [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            try {
                auto tx = MakeTransactionRef(wires[i]);
                // Keep null/coinbase rejection in the existing handler. The
                // preparation is context-free and never admits a transaction.
                if (tx) {
                    (void)tx->GetId();
                    PrecomputedBatchTxData regular;
                    PrecomputeSingleTxData(*tx, regular);
                }
                response.txs[i] = std::move(tx);
            } catch (...) {
                errors[i] = std::current_exception();
            }
        }
    };
    if (count >= 8) {
        util::GetParallelRangeExecutor().Run(count, 1, decode, 8);
    } else {
        decode(0, count);
    }
    // Worker scheduling must not select which exception reaches the caller.
    for (const auto &error : errors) {
        if (error) std::rethrow_exception(error);
    }
    stream.ignore(consumed);
    return response;
}

void V2PeerProtocolHandler::HandleShortTx(
    CNode &pfrom, DataStream &vRecv, std::chrono::microseconds time_received) {
    ShortTxResponse resp;
    try {
        resp = DecodeShortTxResponse(vRecv);
    } catch (const std::exception &) {
        if (!CheckPeerRateLimit(pfrom.GetId(), time_received)) {
            return;
        }
        LOCK(m_mutex);
        ++m_stats.malformed_messages;
        return;
    }

    // Responses to relay-epoch requests come every tick: their own limit.
    const bool relay_epoch{
        resp.scope == static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL) &&
        m_relay_epochs && !resp.context_id.IsNull() &&
        m_relay_epochs->RelayEpochKey(resp.context_id).has_value()};
    const bool high_bandwidth_opt_in = WITH_LOCK(
        m_mutex,
        return pfrom.m_bip152_highbandwidth_to.load() ||
               pfrom.m_bip152_highbandwidth_from.load() ||
               m_high_bandwidth_shorttx_peers.count(pfrom.GetId()) > 0 ||
               pfrom.HasPermission(NetPermissionFlags::Relay) ||
               gArgs.GetBoolArg("-highbandwidthtx", false));
    // So do the bodies a peer pushes because we accept them unrequested: one
    // message per relay tick, the only copy this peer will send. Counting
    // them against the reconciliation limit, which sealed headers share, lost
    // them whenever a burst of blocks or more than 32 busy ticks fell in the
    // same second: the sender had already marked them as known to us.
    const bool relay_push{
        high_bandwidth_opt_in && resp.context_id.IsNull() &&
        resp.scope == static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL)};
    if (!(relay_epoch || relay_push
              ? CheckPeerRelayRateLimit(pfrom.GetId(), time_received)
              : CheckPeerRateLimit(pfrom.GetId(), time_received))) {
        LogDebug(BCLog::NET,
                 "shorttx over the rate limit, dropping %u transactions "
                 "peer=%d\n",
                 resp.txs.size(), pfrom.GetId());
        return;
    }

    if (!IsValidReconScope(resp.scope) || resp.txs.empty() ||
        resp.txs.size() > ShortTxResponse::MAX_TXS) {
        LOCK(m_mutex);
        ++m_stats.malformed_messages;
        return;
    }

    for (const auto &tx : resp.txs) {
        if (!tx || tx->IsNull() || tx->IsCoinBase()) {
            LOCK(m_mutex);
            ++m_stats.malformed_messages;
            return;
        }
    }

    const ReconScope scope = static_cast<ReconScope>(resp.scope);
    if (relay_epoch) {
        // Relay requests already live in the ordinary request tracker. A
        // second 4096-ID set cannot represent all requests outstanding in it.
        auto selected{m_peerman.FilterRequestedShortTxResponse(
            pfrom.GetId(), resp.context_id, resp.txs, high_bandwidth_opt_in)};
        {
            LOCK(m_mutex);
            if (selected.empty()) {
                ++m_stats.unsolicited_shorttx;
                ++m_stats.unsolicited_shorttx_dropped;
                return;
            }
            ++m_stats.shorttx_received;
        }
        m_peerman.ProcessShortTxResponse(pfrom, selected);
        return;
    }

    std::vector<CTransactionRef> solicited_txs;
    {
        LOCK(m_mutex);
        const PendingShortTxKey key{pfrom.GetId(), scope, resp.context_id};
        auto it = m_pending_shorttx_requests.find(key);
        if (it != m_pending_shorttx_requests.end() &&
            !it->second.requested_short_ids.empty()) {
            solicited_txs.reserve(resp.txs.size());
            for (const auto &tx : resp.txs) {
                const uint64_t sid =
                    ScopedShortId(scope, resp.context_id, it->second.salt_k0,
                                  it->second.salt_k1, tx->GetId());
                // Receiving one requested body does not revoke opt-in for
                // the other bodies in the same pushed message.
                if (it->second.requested_short_ids.erase(sid) > 0 ||
                    relay_push) {
                    solicited_txs.push_back(tx);
                }
            }
            if (it->second.requested_short_ids.empty()) {
                m_pending_shorttx_requests.erase(it);
            }
            if (solicited_txs.empty() && !relay_push) {
                ++m_stats.unsolicited_shorttx;
                ++m_stats.unsolicited_shorttx_dropped;
                return;
            }
        } else if (relay_push) {
            solicited_txs = resp.txs;
        } else {
            ++m_stats.unsolicited_shorttx;
            ++m_stats.unsolicited_shorttx_dropped;
            return;
        }

        if (solicited_txs.empty()) {
            solicited_txs = resp.txs;
        }
        ++m_stats.shorttx_received;
    }

    // Transactions for the live mempool, pushed or asked for, enter the way
    // every other transaction from a peer does: the same refusal of peers
    // that may not relay, the same reject memory, orphan handling and
    // admission queue. Bodies nobody asked for are accepted only here.
    if (scope == ReconScope::LIVE_MEMPOOL && resp.context_id.IsNull()) {
        m_peerman.ProcessShortTxResponse(pfrom, solicited_txs);
        return;
    }

    // Defect D2: Validate each transaction via ProcessRawTxBatch /
    // ProcessTransaction (or check m_mempool) BEFORE inserting into
    // m_scoped_txs so invalid transactions never pollute reconciliation state!
    std::vector<CTransactionRef> valid_txs;
    std::vector<CTransactionRef> accepted_txs;
    std::vector<CTransactionRef> missing_txs;
    valid_txs.reserve(solicited_txs.size());
    missing_txs.reserve(solicited_txs.size());
    {
        LOCK(cs_main);
        std::unordered_set<TxId, SaltedTxIdHasher> seen_missing;
        seen_missing.reserve(solicited_txs.size());
        for (const auto &tx : solicited_txs) {
            const TxId &txid = tx->GetId();
            if (m_mempool.exists(txid)) {
                valid_txs.push_back(tx);
            } else if (seen_missing.insert(txid).second) {
                missing_txs.push_back(tx);
            }
        }

        if (!missing_txs.empty()) {
            // Topologically sort missing_txs so any in-batch parents precede
            // their children before calling ProcessRawTxBatch.
            if (missing_txs.size() > 1) {
                std::unordered_map<TxId, size_t, SaltedTxIdHasher> txid_to_idx;
                txid_to_idx.reserve(missing_txs.size());
                for (size_t i = 0; i < missing_txs.size(); ++i) {
                    txid_to_idx.emplace(missing_txs[i]->GetId(), i);
                }
                std::vector<std::vector<size_t>> children(missing_txs.size());
                std::vector<size_t> in_degree(missing_txs.size(), 0);
                bool has_internal_deps = false;
                for (size_t i = 0; i < missing_txs.size(); ++i) {
                    for (const auto &in : missing_txs[i]->vin) {
                        if (in.nFlags == 3) {
                            continue;
                        }
                        auto it = txid_to_idx.find(in.prevout.GetTxId());
                        if (it != txid_to_idx.end() && it->second != i) {
                            children[it->second].push_back(i);
                            ++in_degree[i];
                            has_internal_deps = true;
                        }
                    }
                }
                if (has_internal_deps) {
                    std::vector<CTransactionRef> sorted;
                    sorted.reserve(missing_txs.size());
                    std::vector<uint8_t> placed(missing_txs.size(), 0);
                    bool progress = true;
                    while (progress && sorted.size() < missing_txs.size()) {
                        progress = false;
                        for (size_t i = 0; i < missing_txs.size(); ++i) {
                            if (!placed[i] && in_degree[i] == 0) {
                                placed[i] = 1;
                                sorted.push_back(missing_txs[i]);
                                for (const size_t child_idx : children[i]) {
                                    if (in_degree[child_idx] > 0) {
                                        --in_degree[child_idx];
                                    }
                                }
                                progress = true;
                            }
                        }
                    }
                    for (size_t i = 0; i < missing_txs.size(); ++i) {
                        if (!placed[i]) {
                            sorted.push_back(missing_txs[i]);
                        }
                    }
                    missing_txs = std::move(sorted);
                }
            }

            accepted_txs.reserve(missing_txs.size());
            const PackageMempoolAcceptResult batch_res = ProcessRawTxBatch(
                m_chainman.ActiveChainstate(), m_mempool, missing_txs,
                /*test_accept=*/false);
            if (batch_res.m_state.IsValid()) {
                for (const auto &tx : missing_txs) {
                    const TxId &txid = tx->GetId();
                    if (m_mempool.exists(txid)) {
                        valid_txs.push_back(tx);
                        accepted_txs.push_back(tx);
                    }
                }
            } else {
                // Per-tx fallback when a SHORTTX batch contains an invalid or
                // conflicting transaction so valid transactions in the batch
                // are still admitted.
                for (const auto &tx : missing_txs) {
                    const TxId &txid = tx->GetId();
                    if (m_mempool.exists(txid)) {
                        valid_txs.push_back(tx);
                        accepted_txs.push_back(tx);
                        continue;
                    }
                    const MempoolAcceptResult res =
                        m_chainman.ProcessTransaction(tx, /*test_accept=*/false);
                    if (res.m_result_type ==
                        MempoolAcceptResult::ResultType::VALID) {
                        valid_txs.push_back(tx);
                        accepted_txs.push_back(tx);
                    }
                }
            }
        }
    }

    m_peerman.MarkPeerKnownTxBatch(pfrom.GetId(), valid_txs);

    // The live mempool (null or relay-epoch context) is not a scoped set.
    if (!valid_txs.empty() && !relay_epoch &&
        !(scope == ReconScope::LIVE_MEMPOOL && resp.context_id.IsNull())) {
        std::vector<CTransactionRef> merged =
            GetScopedTransactions(scope, resp.context_id);
        merged.insert(merged.end(), valid_txs.begin(), valid_txs.end());
        SetScopedTransactions(scope, resp.context_id, std::move(merged));
    }

    m_peerman.RelayTransactionBatch(accepted_txs);
}

V2ProtocolHandlerStats V2PeerProtocolHandler::GetStats() const {
    LOCK(m_mutex);
    return m_stats;
}

std::optional<CInv> V2PeerProtocolHandler::GetLastFallbackInv() const {
    LOCK(m_mutex);
    return m_last_fallback_inv;
}

bool V2PeerProtocolHandler::SendRawPayloadToPeerLocked(
    NodeId peer_id, const char *msg_type, Span<const uint8_t> payload) {
    AssertLockHeld(m_mutex);
    bool sent = m_connman.ForNode(peer_id, [&](CNode *pnode) {
        m_connman.PushMessage(pnode, NetMsg::Make(msg_type, payload));
        return true;
    });
    if (!sent) {
        auto it = m_peer_nodes.find(peer_id);
        if (it != m_peer_nodes.end() && it->second != nullptr) {
            m_connman.PushMessage(it->second, NetMsg::Make(msg_type, payload));
            sent = true;
        }
    }
    return sent;
}

void V2PeerProtocolHandler::NoteBlockSizeLocked(
    NodeId peer_id, const BlockHash &hash, uint64_t size,
    std::optional<uint64_t> spent_coins) {
    AssertLockHeld(m_mutex);
    if (size == 0) {
        return;
    }
    if (!m_connman.ForNode(peer_id, [&](CNode *pnode) {
            pnode->m_solicited.SetBlockSize(uint256{hash}, size, spent_coins);
            return true;
        })) {
        auto it = m_peer_nodes.find(peer_id);
        if (it != m_peer_nodes.end() && it->second != nullptr) {
            it->second->m_solicited.SetBlockSize(uint256{hash}, size,
                                                 spent_coins);
        }
    }
}

namespace {
/**
 * The coins a block's undo carries: its inputs that spend coins created
 * before it, in the partition the peel checks (PeelFastSyncBlock), so
 * neither coinbase inputs, nor inputs flagged 3, nor inputs spending an
 * output of a later transaction of the same block.
 */
uint64_t PriorSpentCoins(const CBlock &block) {
    std::set<COutPoint> created;
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const CTransaction &tx{*block.vtx[i]};
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (!tx.vout[j].scriptPubKey.IsUnspendable() &&
                !tx.vout[j].ToV2Output().IsBurn()) {
                created.emplace(tx.GetId(), static_cast<uint32_t>(j));
            }
        }
    }
    uint64_t prior{0};
    for (const auto &tx : block.vtx) {
        if (tx->IsCoinBase()) {
            continue;
        }
        for (const CTxIn &txin : tx->vin) {
            if (txin.nFlags != 3 && !created.contains(txin.prevout)) {
                ++prior;
            }
        }
    }
    return prior;
}
} // namespace

FlatFilePos V2PeerProtocolHandler::StoredBlockPos(const CBlockIndex *pindex) {
    AssertLockHeld(cs_main);
    return pindex && pindex->nStatus.hasData() ? pindex->GetBlockPos()
                                               : FlatFilePos{};
}

std::optional<uint64_t>
V2PeerProtocolHandler::SpentCoinsAt(const FlatFilePos &pos,
                                    const BlockHash &hash) const {
    AssertLockNotHeld(cs_main);
    if (pos.IsNull()) {
        return std::nullopt;
    }
    CBlock block;
    // Pruned meanwhile, or another block there now: no count, and the size
    // bounds the undo instead.
    if (!m_chainman.m_blockman.ReadBlock(block, pos) ||
        block.GetHash() != hash) {
        return std::nullopt;
    }
    return PriorSpentCoins(block);
}

bool V2PeerProtocolHandler::IsFastSyncBlockRequested(const BlockHash &hash) const {
    LOCK(m_mutex);
    return (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING &&
            hash == m_swarm.undo_in_flight_hash) ||
           (m_swarm.state == FastSyncSwarmState::FETCHING_PIVOT_BLOCK &&
            hash == m_swarm.pivot_hash);
}

bool V2PeerProtocolHandler::RequestPivotBlockLocked() {
    AssertLockHeld(m_mutex);
    const std::vector<CInv> request{CInv(MSG_BLOCK, m_swarm.pivot_hash)};
    while (!m_swarm.healthy_peers.empty()) {
        const size_t idx = m_swarm.rr_cursor % m_swarm.healthy_peers.size();
        const NodeId peer_id = m_swarm.healthy_peers[idx];
        ++m_swarm.rr_cursor;
        NoteBlockSizeLocked(peer_id, m_swarm.pivot_hash,
                            m_swarm.pivot_header.size);
        bool sent = m_connman.ForNode(peer_id, [&](CNode *pnode) {
            m_connman.PushMessage(pnode,
                                  NetMsg::Make(NetMsgType::GETDATA, request));
            return true;
        });
        if (!sent) {
            auto it = m_peer_nodes.find(peer_id);
            if (it != m_peer_nodes.end() && it->second != nullptr) {
                m_connman.PushMessage(
                    it->second, NetMsg::Make(NetMsgType::GETDATA, request));
                sent = true;
            }
        }
        if (sent) {
            m_swarm.pivot_block_peer = peer_id;
            m_swarm.request_deadlines[peer_id] =
                GetTime<std::chrono::microseconds>() + 30s;
            return true;
        }
        m_swarm.healthy_peers.erase(m_swarm.healthy_peers.begin() +
                                    static_cast<std::ptrdiff_t>(idx));
    }
    m_swarm.pending_pivot_utxo.reset();
    m_swarm.pivot_block_peer = -1;
    m_swarm.state = FastSyncSwarmState::FAILED;
    return false;
}

void V2PeerProtocolHandler::ActivateAssembledPivot(
    lotus::v2::UtxoSet utxo, const lotus::v2::MonetaryState &monetary) {
    BlockHash pivot_hash;
    {
        LOCK(m_mutex);
        pivot_hash = m_swarm.pivot_hash;
    }
    bool block_missing = false;
    bool activated = false;
    std::string act_err;
    {
        LOCK(cs_main);
        CBlockIndex *pindex_pivot =
            m_chainman.m_blockman.LookupBlockIndex(pivot_hash);
        if (pindex_pivot && !pindex_pivot->nStatus.hasData()) {
            // The pivot's own coinbase coins come only from its block.
            block_missing = true;
        } else if (pindex_pivot) {
            activated =
                m_chainman.ActiveChainstate().ActivateVerifiedFastSyncPivot(
                    pindex_pivot, utxo.Coins(), monetary, act_err);
        }
    }
    LOCK(m_mutex);
    if (block_missing) {
        m_swarm.pending_pivot_utxo = std::move(utxo);
        m_swarm.pending_pivot_monetary = monetary;
        m_swarm.state = FastSyncSwarmState::FETCHING_PIVOT_BLOCK;
        RequestPivotBlockLocked();
        return;
    }
    m_swarm.pending_pivot_utxo.reset();
    m_swarm.pivot_block_peer = -1;
    if (!activated) {
        LogPrintf("Fast sync: pivot %s not activated: %s\n",
                  pivot_hash.ToString(), act_err);
        m_swarm.state = FastSyncSwarmState::FAILED;
        return;
    }
    m_swarm.coins_imported = utxo.Coins().size();
    if (m_swarm.auto_peel && m_swarm.pivot_height > 0) {
        // The pivot block is stored by now.
        m_swarm.need_peel_block = false;
        m_swarm.state = FastSyncSwarmState::PIVOT_ACTIVE_PEELING;
        RequestNextReversePeelBlockLocked(m_swarm.pivot_height,
                                          m_swarm.pivot_hash,
                                          m_swarm.pivot_header.size,
                                          std::nullopt);
    } else {
        m_swarm.state = FastSyncSwarmState::COMPLETED;
    }
}

void V2PeerProtocolHandler::BlockDataReceived(const BlockHash &hash) {
    NodeId undo_peer = -1;
    std::vector<uint8_t> payload;
    {
        LOCK(m_mutex);
        if (m_swarm.state != FastSyncSwarmState::PIVOT_ACTIVE_PEELING ||
            hash != m_swarm.undo_in_flight_hash ||
            !m_swarm.pending_undo_for_block) {
            return;
        }
        std::string err;
        if (!lotus::v2::EncodeBlockUndoMessage(
                *m_swarm.pending_undo_for_block,
                m_swarm.pending_undo_for_block->prior_spent_coins.size(),
                payload, err)) {
            return;
        }
        undo_peer = m_swarm.pending_undo_peer;
    }
    // Retain attribution to the undo supplier even if a different peer sent
    // the body. Reuse the same authenticated reverse-validation path.
    auto resume = [&](CNode *node) {
        DataStream stream{payload};
        HandleBlockUndo(*node, stream, GetTime<std::chrono::microseconds>());
        return true;
    };
    if (!m_connman.ForNode(undo_peer, resume)) {
        CNode *node = nullptr;
        {
            LOCK(m_mutex);
            auto it = m_peer_nodes.find(undo_peer);
            if (it != m_peer_nodes.end()) node = it->second;
        }
        if (node) resume(node);
    }
}

void V2PeerProtocolHandler::CheckFastSyncTimeouts(
    NodeId peer_id, std::chrono::microseconds now) {
    LOCK(m_mutex);
    bool pending =
        (m_swarm.state == FastSyncSwarmState::FETCHING_ROOTS &&
         m_swarm.roots_in_flight_peer == peer_id) ||
        (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING &&
         m_swarm.undo_in_flight_peer == peer_id) ||
        (m_swarm.state == FastSyncSwarmState::FETCHING_PIVOT_BLOCK &&
         m_swarm.pivot_block_peer == peer_id);
    if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS) {
        for (const auto &[key, supplier] : m_swarm.in_flight_shards) {
            if (supplier == peer_id) pending = true;
        }
    }
    auto deadline = m_swarm.request_deadlines.find(peer_id);
    if (!pending) {
        m_swarm.request_deadlines.erase(peer_id);
    } else if (deadline != m_swarm.request_deadlines.end() &&
               now >= deadline->second) {
        m_swarm.request_deadlines.erase(deadline);
        auto pacing_it = m_swarm.peer_pacing.find(peer_id);
        if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS &&
            pacing_it != m_swarm.peer_pacing.end() &&
            pacing_it->second.made_progress) {
            // The peer delivered valid shards before stalling (for example,
            // because an initial burst tripped its per-second byte limit).
            // Re-queue its timed-out shards with a smaller in-flight window
            // rather than banning an honest supplier on the first timeout.
            pacing_it->second.made_progress = false;
            pacing_it->second.max_in_flight =
                std::max<size_t>(1, pacing_it->second.max_in_flight / 2);
            for (auto it = m_swarm.in_flight_shards.begin();
                 it != m_swarm.in_flight_shards.end();) {
                if (it->second == peer_id) {
                    const ShardKey k = it->first;
                    it = m_swarm.in_flight_shards.erase(it);
                    if (m_swarm.verified_shards.find(k) ==
                            m_swarm.verified_shards.end() &&
                        std::find(m_swarm.pending_shards.begin(),
                                  m_swarm.pending_shards.end(),
                                  k) == m_swarm.pending_shards.end()) {
                        m_swarm.pending_shards.push_back(k);
                    }
                } else {
                    ++it;
                }
            }
            DispatchPendingSwarmShardsLocked(now);
            return;
        }
        HandleSwarmPeerFailureLocked(peer_id, std::nullopt);
        return;
    }
    if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS &&
        !m_swarm.pending_shards.empty()) {
        DispatchPendingSwarmShardsLocked(now);
    }
}

bool V2PeerProtocolHandler::RequestSwarmRootsLocked() {
    AssertLockHeld(m_mutex);
    const lotus::v2::GetUtxoRootsRequest req{m_swarm.pivot_v2_id};
    const std::vector<uint8_t> payload =
        lotus::v2::EncodeGetUtxoRootsRequest(req);
    while (!m_swarm.healthy_peers.empty()) {
        const size_t idx = m_swarm.rr_cursor % m_swarm.healthy_peers.size();
        const NodeId peer_id = m_swarm.healthy_peers[idx];
        ++m_swarm.rr_cursor;
        if (SendRawPayloadToPeerLocked(peer_id, NetMsgType::GETUTXOROOTS,
                                       Span{payload})) {
            m_swarm.request_deadlines[peer_id] =
                GetTime<std::chrono::microseconds>() + 30s;
            m_swarm.roots_in_flight_peer = peer_id;
            return true;
        }
        m_swarm.healthy_peers.erase(m_swarm.healthy_peers.begin() +
                                    static_cast<std::ptrdiff_t>(idx));
    }
    m_swarm.roots_in_flight_peer = -1;
    return false;
}

void V2PeerProtocolHandler::DispatchPendingSwarmShardsLocked(
    std::optional<std::chrono::microseconds> now_opt) {
    AssertLockHeld(m_mutex);
    const auto now = now_opt.value_or(GetTime<std::chrono::microseconds>());
    const auto window_us =
        std::chrono::duration_cast<std::chrono::microseconds>(
            RATE_LIMIT_WINDOW);
    // Keep a small headroom below MAX_SHARD_MESSAGES_PER_WINDOW so minor shard
    // size variance or an earlier UTXOROOTS reply does not trip the supplier's
    // per-second rate limit.
    constexpr size_t PACING_BUDGET = MAX_SHARD_MESSAGES_PER_WINDOW - 8;

    std::map<NodeId, size_t> in_flight;
    for (const auto &[key, peer] : m_swarm.in_flight_shards) {
        ++in_flight[peer];
    }
    while (!m_swarm.pending_shards.empty() && !m_swarm.healthy_peers.empty()) {
        const ShardKey key = m_swarm.pending_shards.front();
        m_swarm.pending_shards.pop_front();

        lotus::v2::GetUtxoShardRequest req{};
        req.pivot_block_id = m_swarm.pivot_v2_id;
        req.prefix_depth = key.prefix_depth;
        req.prefix_bits = key.prefix_bits;
        std::vector<uint8_t> payload;
        std::string err;
        if (!lotus::v2::EncodeGetUtxoShardRequest(req, payload, err)) {
            m_swarm.state = FastSyncSwarmState::FAILED;
            return;
        }

        bool dispatched = false;
        size_t full = 0;
        while (!m_swarm.healthy_peers.empty() &&
               full < m_swarm.healthy_peers.size()) {
            const size_t idx = m_swarm.rr_cursor % m_swarm.healthy_peers.size();
            const NodeId peer_id = m_swarm.healthy_peers[idx];
            ++m_swarm.rr_cursor;
            auto &pacing = m_swarm.peer_pacing[peer_id];
            if (now < pacing.window_start ||
                (now - pacing.window_start) >= window_us) {
                pacing.window_start = now;
                pacing.units_used = 0;
            }
            const size_t peer_cap = std::min(pacing.max_in_flight,
                                             MAX_UTXO_SHARDS_IN_FLIGHT_PER_PEER);
            if (in_flight[peer_id] >= peer_cap) {
                ++full;
                continue;
            }
            const size_t est = std::max<size_t>(1, pacing.estimated_shard_units);
            const size_t projected =
                pacing.units_used + in_flight[peer_id] * (est - 1) + est;
            if ((in_flight[peer_id] > 0 || pacing.units_used > 0) &&
                projected > PACING_BUDGET) {
                ++full;
                continue;
            }
            if (SendRawPayloadToPeerLocked(peer_id, NetMsgType::GETUTXOSHARD,
                                           Span{payload})) {
                m_swarm.request_deadlines[peer_id] = now + 30s;
                m_swarm.in_flight_shards[key] = peer_id;
                ++in_flight[peer_id];
                pacing.units_used =
                    std::min(MAX_SHARD_MESSAGES_PER_WINDOW,
                             pacing.units_used + 1);
                dispatched = true;
                break;
            }
            m_swarm.healthy_peers.erase(m_swarm.healthy_peers.begin() +
                                        static_cast<std::ptrdiff_t>(idx));
        }
        if (!dispatched) {
            m_swarm.pending_shards.push_front(key);
            break;
        }
    }
    if (m_swarm.healthy_peers.empty() &&
        (!m_swarm.pending_shards.empty() ||
         !m_swarm.in_flight_shards.empty())) {
        m_swarm.state = FastSyncSwarmState::FAILED;
    }
}

bool V2PeerProtocolHandler::RequestNextReversePeelBlockLocked(
    int target_height, const BlockHash &target_hash, uint64_t target_size,
    std::optional<uint64_t> spent_coins) {
    AssertLockHeld(m_mutex);
    if (target_height <= 0 || target_hash.IsNull() ||
        (m_swarm.max_peel_blocks > 0 &&
         m_swarm.blocks_peeled >= m_swarm.max_peel_blocks)) {
        m_swarm.undo_in_flight_hash = BlockHash{};
        m_swarm.undo_in_flight_peer = -1;
        m_swarm.need_peel_block = false;
        m_swarm.pending_peel_block.reset();
        m_swarm.pending_peel_undo.reset();
        m_swarm.state = FastSyncSwarmState::COMPLETED;
        return true;
    }

    m_swarm.pending_peel_block.reset();
    m_swarm.pending_peel_undo.reset();
    lotus::v2::GetBlockUndoRequest req{};
    std::memcpy(req.block_id.data(), target_hash.begin(), 32);
    const std::vector<uint8_t> payload =
        lotus::v2::EncodeGetBlockUndoRequest(req);
    // Each healthy peer at most once.
    for (size_t tries{m_swarm.healthy_peers.size()};
         tries > 0 && !m_swarm.healthy_peers.empty(); --tries) {
        const size_t idx = m_swarm.rr_cursor % m_swarm.healthy_peers.size();
        const NodeId peer_id = m_swarm.healthy_peers[idx];
        ++m_swarm.rr_cursor;
        NoteBlockSizeLocked(peer_id, target_hash, target_size, spent_coins);
        if (SendRawPayloadToPeerLocked(peer_id, NetMsgType::GETBLOCKUNDO,
                                       Span{payload})) {
            if (m_swarm.need_peel_block) {
                std::vector<CInv> vGetData{CInv(MSG_BLOCK, target_hash)};
                const bool sent = m_connman.ForNode(peer_id, [&](CNode *pnode) {
                    m_connman.PushMessage(
                        pnode, NetMsg::Make(NetMsgType::GETDATA, vGetData));
                    return true;
                });
                if (!sent) {
                    auto it = m_peer_nodes.find(peer_id);
                    if (it != m_peer_nodes.end() && it->second != nullptr) {
                        m_connman.PushMessage(
                            it->second,
                            NetMsg::Make(NetMsgType::GETDATA, vGetData));
                    }
                }
            }
            m_swarm.pending_undo_for_block.reset();
            m_swarm.request_deadlines[peer_id] =
                GetTime<std::chrono::microseconds>() + 30s;
            m_swarm.undo_in_flight_hash = target_hash;
            m_swarm.undo_in_flight_size = target_size;
            m_swarm.undo_in_flight_spent = spent_coins;
            m_swarm.undo_in_flight_peer = peer_id;
            return true;
        }
        m_swarm.healthy_peers.erase(m_swarm.healthy_peers.begin() +
                                    static_cast<std::ptrdiff_t>(idx));
    }
    // No peer left to ask: every one failed.
    m_swarm.undo_in_flight_hash = BlockHash{};
    m_swarm.undo_in_flight_peer = -1;
    m_swarm.state = FastSyncSwarmState::FAILED;
    return false;
}

void V2PeerProtocolHandler::HandleSwarmPeerFailureLocked(
    NodeId peer_id, std::optional<ShardKey> failed_shard) {
    AssertLockHeld(m_mutex);
    m_swarm.banned_peers.insert(peer_id);
    auto it_hp = std::find(m_swarm.healthy_peers.begin(),
                           m_swarm.healthy_peers.end(), peer_id);
    if (it_hp != m_swarm.healthy_peers.end()) {
        const size_t old_size = m_swarm.healthy_peers.size();
        const size_t erased_idx = static_cast<size_t>(
            std::distance(m_swarm.healthy_peers.begin(), it_hp));
        const size_t next_idx = m_swarm.rr_cursor % old_size;
        m_swarm.healthy_peers.erase(it_hp);
        if (!m_swarm.healthy_peers.empty()) {
            m_swarm.rr_cursor =
                (erased_idx < next_idx)
                    ? (next_idx - 1)
                    : (next_idx % m_swarm.healthy_peers.size());
        } else {
            m_swarm.rr_cursor = 0;
        }
    }

    auto enqueue_unique_front = [&](const ShardKey &k)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
            if (m_swarm.verified_shards.find(k) !=
                m_swarm.verified_shards.end()) {
                return;
            }
            if (std::find(m_swarm.pending_shards.begin(),
                          m_swarm.pending_shards.end(),
                          k) == m_swarm.pending_shards.end()) {
                m_swarm.pending_shards.push_front(k);
            }
        };
    auto enqueue_unique_back = [&](const ShardKey &k)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
            if (m_swarm.verified_shards.find(k) !=
                m_swarm.verified_shards.end()) {
                return;
            }
            if (std::find(m_swarm.pending_shards.begin(),
                          m_swarm.pending_shards.end(),
                          k) == m_swarm.pending_shards.end()) {
                m_swarm.pending_shards.push_back(k);
            }
        };

    if (failed_shard.has_value()) {
        m_swarm.in_flight_shards.erase(*failed_shard);
        enqueue_unique_front(*failed_shard);
    }

    for (auto it = m_swarm.in_flight_shards.begin();
         it != m_swarm.in_flight_shards.end();) {
        if (it->second == peer_id) {
            const ShardKey k = it->first;
            it = m_swarm.in_flight_shards.erase(it);
            enqueue_unique_back(k);
        } else {
            ++it;
        }
    }

    if (m_swarm.state == FastSyncSwarmState::FETCHING_ROOTS) {
        if (m_swarm.roots_in_flight_peer == peer_id ||
            m_swarm.roots_in_flight_peer == -1) {
            if (!RequestSwarmRootsLocked()) {
                m_swarm.state = FastSyncSwarmState::FAILED;
            }
        }
    } else if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS) {
        DispatchPendingSwarmShardsLocked();
    } else if (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING) {
        if (m_swarm.undo_in_flight_peer == peer_id &&
            !m_swarm.undo_in_flight_hash.IsNull()) {
            const BlockHash retry_hash = m_swarm.undo_in_flight_hash;
            // A corrupt undo does not invalidate a body already available
            // locally. Retain the existing body requirement on failover.
            RequestNextReversePeelBlockLocked(/*target_height=*/1, retry_hash,
                                              m_swarm.undo_in_flight_size,
                                              m_swarm.undo_in_flight_spent);
        }
    } else if (m_swarm.state == FastSyncSwarmState::FETCHING_PIVOT_BLOCK) {
        if (m_swarm.pivot_block_peer == peer_id) {
            m_swarm.pivot_block_peer = -1;
            RequestPivotBlockLocked();
        }
    }
}

bool V2PeerProtocolHandler::StartFastSyncSwarm(
    const BlockHash &pivot_hash, const std::vector<NodeId> &peer_ids,
    bool auto_peel, std::string &err) {
    if (!IsSnapSyncEnabled()) { err = "snapsync / reverse sync disabled"; return false; }

    lotus::v2::Header pivot_header{};
    int pivot_height = 0;
    {
        LOCK(cs_main);
        const CBlockIndex *pindex =
            m_chainman.m_blockman.LookupBlockIndex(pivot_hash);
        if (!pindex) {
            err = "pivot block header not found in block index";
            return false;
        }
        if (pindex->nHeight <= 0) {
            err = "pivot height must be > 0";
            return false;
        }
        if (!m_chainman.ActiveChainstate().CheckFastSyncPivotChoice(pindex,
                                                                    err)) {
            return false;
        }
        const CBlockHeader hdr = pindex->GetBlockHeader();
        if (hdr.hashStateRoot.IsNull()) {
            err = "pivot block header has null state root";
            return false;
        }
        pivot_header = hdr.ToV2Header();
        pivot_height = pindex->nHeight;
    }

    std::vector<NodeId> connman_any_peers;
    if (peer_ids.empty()) {
        m_connman.ForEachNode([&](CNode *pnode) {
            if (pnode && !pnode->fDisconnect) {
                connman_any_peers.push_back(pnode->GetId());
            }
        });
    }

    LOCK(m_mutex);
    std::vector<NodeId> peers;
    std::unordered_set<NodeId> seen;
    auto add_peer = [&](NodeId pid) {
        if (PeerSupportsUtxoShardsLocked(pid) && seen.insert(pid).second) peers.push_back(pid);
    };
    if (!peer_ids.empty()) {
        for (const auto pid : peer_ids) add_peer(pid);
    } else {
        for (const auto pid : connman_any_peers) add_peer(pid);
        for (const auto &[pid, node] : m_peer_nodes) if (node) add_peer(pid);
        std::sort(peers.begin(), peers.end());
    }
    if (peers.empty()) { err = "no NODE_UTXO_SHARD capable peers available"; return false; }

    m_swarm = FastSyncSwarmCoordinatorState{};
    m_swarm.max_peel_blocks = std::max<int64_t>(0, gArgs.GetIntArg("-reversesynchorizon", DEFAULT_MAX_PEEL_BLOCKS));
    m_swarm.state = FastSyncSwarmState::FETCHING_ROOTS;
    m_swarm.pivot_hash = pivot_hash;
    std::memcpy(m_swarm.pivot_v2_id.data(), pivot_hash.begin(), 32);
    m_swarm.pivot_header = pivot_header;
    m_swarm.pivot_height = pivot_height;
    m_swarm.auto_peel = auto_peel;
    m_swarm.healthy_peers = std::move(peers);

    if (!RequestSwarmRootsLocked()) {
        m_swarm.state = FastSyncSwarmState::FAILED;
        err = "failed to send GETUTXOROOTS to any swarm peer";
        return false;
    }
    err.clear();
    return true;
}

bool V2PeerProtocolHandler::StartReversePeelSwarm(
    const std::vector<NodeId> &peer_ids, std::string &err) {
    if (!IsReverseSyncEnabled()) { err = "snapsync / reverse sync disabled"; return false; }

    BlockHash target_hash{};
    int target_height = 0;
    bool need_block = false;
    uint64_t target_size = 0;
    FlatFilePos target_pos;
    {
        LOCK(cs_main);
        Chainstate &cs = m_chainman.ActiveChainstate();
        if (!cs.IsFastSyncActive()) {
            err = "fast-sync mode is not active";
            return false;
        }
        const int earliest_h = cs.GetEarliestVerifiedHeight();
        const CBlockIndex *pindex = cs.m_chain[earliest_h];
        if (!pindex && cs.FastSyncPivotBase()) {
            pindex = cs.FastSyncPivotBase()->GetAncestor(earliest_h);
        }
        if (!pindex || pindex->nHeight <= 0) {
            err = "earliest verified block index invalid or already at genesis";
            return false;
        }
        target_hash = pindex->GetBlockHash();
        target_height = pindex->nHeight;
        need_block = !pindex->nStatus.hasData();
        target_size = pindex->nSize;
        target_pos = StoredBlockPos(pindex);
    }
    const std::optional<uint64_t> target_spent{
        SpentCoinsAt(target_pos, target_hash)};

    std::vector<NodeId> connman_any_peers;
    if (peer_ids.empty()) {
        m_connman.ForEachNode([&](CNode *pnode) {
            if (pnode && !pnode->fDisconnect) {
                connman_any_peers.push_back(pnode->GetId());
            }
        });
    }

    LOCK(m_mutex);
    std::vector<NodeId> candidates = peer_ids.empty() ? connman_any_peers : peer_ids;
    if (peer_ids.empty()) for (const auto &[pid, node] : m_peer_nodes) if (node) candidates.push_back(pid);
    std::vector<NodeId> peers;
    std::unordered_set<NodeId> seen;
    for (const auto pid : candidates) {
        if (m_swarm.banned_peers.count(pid) == 0 && PeerSupportsUtxoShardsLocked(pid) &&
            seen.insert(pid).second) peers.push_back(pid);
    }
    if (peers.empty()) { err = "no healthy NODE_UTXO_SHARD peers available"; return false; }
    m_swarm.healthy_peers = std::move(peers);
    m_swarm.max_peel_blocks = std::max<int64_t>(0, gArgs.GetIntArg("-reversesynchorizon", DEFAULT_MAX_PEEL_BLOCKS));
    m_swarm.auto_peel = true;
    m_swarm.need_peel_block = need_block;
    m_swarm.state = FastSyncSwarmState::PIVOT_ACTIVE_PEELING;
    if (!RequestNextReversePeelBlockLocked(target_height, target_hash,
                                           target_size, target_spent)) {
        err = "failed to send GETBLOCKUNDO to any swarm peer";
        return false;
    }
    err.clear();
    return true;
}

bool V2PeerProtocolHandler::SplitSwarmShardToSubShards(uint8_t prefix_depth,
                                                       uint16_t prefix_bits,
                                                       std::string &err) {
    if (prefix_depth < lotus::v2::kMinUtxoShardPrefixDepth ||
        prefix_depth >= lotus::v2::kMaxUtxoShardPrefixDepth) {
        err = "prefix_depth for sub-shard split must be in [8..15]";
        return false;
    }
    LOCK(m_mutex);
    if (m_swarm.state != FastSyncSwarmState::FETCHING_SHARDS) {
        err = "swarm is not currently fetching shards";
        return false;
    }
    const ShardKey target{prefix_depth, prefix_bits};
    if (m_swarm.verified_shards.count(target) > 0) {
        err = "shard is already verified";
        return false;
    }
    bool removed = false;
    if (m_swarm.in_flight_shards.erase(target) > 0) {
        removed = true;
    }
    auto it_pend = std::find(m_swarm.pending_shards.begin(),
                             m_swarm.pending_shards.end(), target);
    if (it_pend != m_swarm.pending_shards.end()) {
        m_swarm.pending_shards.erase(it_pend);
        removed = true;
    }
    if (!removed) {
        err = "target shard is neither pending nor in-flight";
        return false;
    }

    const uint8_t next_depth = static_cast<uint8_t>(prefix_depth + 1);
    const ShardKey sub0{next_depth, prefix_bits};
    const ShardKey sub1{
        next_depth,
        static_cast<uint16_t>(prefix_bits | (uint16_t{1} << prefix_depth))};
    ++m_swarm.total_non_empty_shards;
    m_swarm.pending_shards.push_front(sub1);
    m_swarm.pending_shards.push_front(sub0);
    DispatchPendingSwarmShardsLocked();
    err.clear();
    return true;
}

FastSyncSwarmStatus V2PeerProtocolHandler::GetFastSyncSwarmStatus() const {
    LOCK(m_mutex);
    FastSyncSwarmStatus status;
    status.state = m_swarm.state;
    status.pivot_block_hash = m_swarm.pivot_hash;
    status.pivot_height = m_swarm.pivot_height;
    status.total_non_empty_shards = m_swarm.total_non_empty_shards;
    status.verified_shards = m_swarm.verified_shards.size();
    status.pending_shards = m_swarm.pending_shards.size();
    status.in_flight_shards = m_swarm.in_flight_shards.size();
    status.active_peers = m_swarm.healthy_peers.size();
    status.banned_swarm_peers = m_swarm.banned_peers.size();
    status.coins_imported = m_swarm.coins_imported;
    status.corrupted_roots_rejected = m_stats.swarm_corrupted_roots_rejected;
    status.corrupted_shards_rejected = m_stats.swarm_corrupted_shards_rejected;
    status.corrupted_undo_rejected = m_stats.swarm_corrupted_undo_rejected;
    status.blocks_peeled = m_stats.swarm_blocks_peeled;
    return status;
}

void StopServingOnTreeStoreFailure(kernel::Notifications &notifications,
                                   const V2StateCacheError &failure,
                                   const char *request) {
    // A stale read (UtxoTreeStaleReadError) is no exception here: the
    // request read its tree under g_v2_utxo_mutex, so no flush ran while
    // it read, and it read no held tree. A node missing from that tree is a
    // damaged store, named stale only because some other reader's held view
    // has been let go of.
    LogError("%s not answered: %s\n", request, failure.what());
    StopOnTreeStoreFailure(notifications, failure);
}

// Peer requests may undo a bounded number of active-chain blocks. Leave
// forward replay and recovery from other branches to local validation.
static bool PrepareServingState(Chainstate &state, const CBlockIndex *target)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    const auto &chain = state.m_chain;
    if (!chain.Contains(target)) return false;
    const auto source = ServingSource(
        target->nHeight, chain.Height(), [&](int height) {
            std::shared_ptr<const SmtNode> root;
            MonetaryState monetary;
            return GetV2BlockStateSnapshot(chain[height]->GetBlockHash(),
                                            root, monetary);
        });
    if (!source) return false;
    std::string error;
    for (int height = *source; height > target->nHeight; --height) {
        if (!state.DeriveParentBlockState(chain[height], error)) return false;
    }
    return true;
}

void V2PeerProtocolHandler::HandleGetUtxoRoots(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds time_received) try {
    if (!IsServeUtxoShardsEnabled()) {
        vRecv.ignore(vRecv.size());
        return;
    }
    if (!CheckPeerShardRateLimit(pfrom.GetId(), time_received)) {
        vRecv.ignore(vRecv.size());
        return;
    }
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());
    {
        LOCK(m_mutex);
        ++m_stats.getutxoroots_received;
    }

    lotus::v2::GetUtxoRootsRequest req{};
    std::string err;
    if (!lotus::v2::DecodeGetUtxoRootsRequest(bytes, req, err)) {
        {
            LOCK(m_mutex);
            ++m_stats.malformed_messages;
        }
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), "bad-getutxoroots");
        return;
    }

    uint256 raw_hash;
    std::memcpy(raw_hash.begin(), req.pivot_block_id.data(), 32);
    const BlockHash block_hash{raw_hash};
    // The tree of a block below the tip is derived from the tip's on
    // request. The node keeps what that takes for the last
    // BLOCK_STATE_RETENTION blocks.
    const auto served_block = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
        -> const CBlockIndex * {
        const CBlockIndex *pindex =
            m_chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!pindex || !m_chainman.ActiveChain().Contains(pindex) ||
            uint64_t(m_chainman.ActiveHeight() - pindex->nHeight) >
                BLOCK_STATE_RETENTION) {
            return nullptr;
        }
        return pindex;
    };
    if (WITH_LOCK(cs_main, return served_block()) == nullptr) {
        return;
    }
    // A kept reply is sent before the state is looked for.
    if (SendServedReply(pfrom, NetMsgType::UTXOROOTS, block_hash)) {
        return;
    }
    CBlockHeader hdr;
    uint64_t height = 0;
    {
        LOCK(cs_main);
        const CBlockIndex *pindex = served_block();
        if (!pindex || !PrepareServingState(m_chainman.ActiveChainstate(), pindex)) {
            return;
        }
        hdr = pindex->GetBlockHeader();
        height = static_cast<uint64_t>(pindex->nHeight);
    }

    // 256 short walks down the block's tree, not a copy of its coins.
    lotus::v2::UtxoRootsMessage roots_msg{};
    bool exported = false;
    if (!ReadBlockStateTree(
            block_hash, height,
            [&](const std::shared_ptr<const lotus::v2::SmtNode> &root,
                const lotus::v2::MonetaryState &mon_state) {
                exported = lotus::v2::ExportUtxoRootsFromTree(
                    root, GetActiveV2ChainId(), hdr.ToV2Header(), mon_state,
                    roots_msg, err);
            }) ||
        !exported) {
        return;
    }
    const std::vector<uint8_t> payload =
        lotus::v2::EncodeUtxoRootsMessage(roots_msg);
    KeepServedReply(NetMsgType::UTXOROOTS, block_hash, payload);
    AccountReplyBytes(pfrom.GetId(), payload.size());
    m_connman.PushMessage(&pfrom,
                          NetMsg::Make(NetMsgType::UTXOROOTS, Span{payload}));
} catch (const V2StateCacheError &failure) {
    StopServingOnTreeStoreFailure(m_chainman.GetNotifications(), failure,
                                  "getutxoroots");
}

void V2PeerProtocolHandler::HandleUtxoRoots(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds /*time_received*/) {
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());

    lotus::v2::UtxoRootsMessage roots_msg{};
    std::string err;
    const bool decoded =
        lotus::v2::DecodeUtxoRootsMessage(bytes, roots_msg, err);

    bool need_discourage = false;
    std::string discourage_reason;
    bool activate_empty_pivot = false;
    BlockHash pivot_hash{};
    {
        LOCK(m_mutex);
        ++m_stats.utxoroots_received;
        if (!decoded) {
            ++m_stats.malformed_messages;
            ++m_stats.swarm_corrupted_roots_rejected;
            if (m_swarm.state == FastSyncSwarmState::FETCHING_ROOTS) {
                HandleSwarmPeerFailureLocked(pfrom.GetId(), std::nullopt);
            }
            need_discourage = true;
            discourage_reason = "bad-utxoroots";
        } else if (m_swarm.state == FastSyncSwarmState::FETCHING_ROOTS &&
                   roots_msg.pivot_block_id == m_swarm.pivot_v2_id) {
            if (!lotus::v2::VerifyUtxoRootsAgainstHeader(
                    m_swarm.pivot_header, GetActiveV2ChainId(), roots_msg,
                    err)) {
                ++m_stats.swarm_corrupted_roots_rejected;
                HandleSwarmPeerFailureLocked(pfrom.GetId(), std::nullopt);
                need_discourage = true;
                discourage_reason = "bad-utxoroots-commitment";
            } else {
                m_swarm.has_verified_roots = true;
                m_swarm.verified_roots = roots_msg;
                m_swarm.roots_in_flight_peer = -1;
                m_swarm.pending_shards.clear();
                m_swarm.in_flight_shards.clear();
                m_swarm.verified_shards.clear();
                for (size_t i = 0; i < lotus::v2::kFastSyncShardCount; ++i) {
                    if (roots_msg.shards[i].cardinality_tag != 0) {
                        m_swarm.pending_shards.push_back(
                            ShardKey{8, static_cast<uint16_t>(i)});
                    }
                }
                m_swarm.total_non_empty_shards = m_swarm.pending_shards.size();
                if (m_swarm.pending_shards.empty()) {
                    activate_empty_pivot = true;
                    pivot_hash = m_swarm.pivot_hash;
                } else {
                    auto &pacing = m_swarm.peer_pacing[pfrom.GetId()];
                    pacing.window_start = GetTime<std::chrono::microseconds>();
                    pacing.units_used = std::min(
                        MAX_SHARD_MESSAGES_PER_WINDOW,
                        1 + AdditionalReplyUnits(bytes.size()));
                    m_swarm.state = FastSyncSwarmState::FETCHING_SHARDS;
                    DispatchPendingSwarmShardsLocked();
                }
            }
        }
    }

    if (need_discourage) {
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), discourage_reason);
        return;
    }

    if (activate_empty_pivot) {
        lotus::v2::UtxoSet assembled_utxo;
        lotus::v2::MonetaryState assembled_monetary{};
        std::string act_err;
        bool assembled = false;
        {
            LOCK(cs_main);
            CBlockIndex *pindex_pivot =
                m_chainman.m_blockman.LookupBlockIndex(pivot_hash);
            assembled =
                pindex_pivot &&
                lotus::v2::AssembleAndVerifyFastSyncPivot(
                    pindex_pivot->GetBlockHeader().ToV2Header(),
                    GetActiveV2ChainId(), roots_msg, {}, assembled_utxo,
                    assembled_monetary, act_err);
        }
        if (!assembled) {
            LOCK(m_mutex);
            m_swarm.state = FastSyncSwarmState::FAILED;
            return;
        }
        ActivateAssembledPivot(std::move(assembled_utxo), assembled_monetary);
    }
}

void V2PeerProtocolHandler::HandleGetUtxoShard(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds time_received) try {
    if (!IsServeUtxoShardsEnabled()) {
        vRecv.ignore(vRecv.size());
        return;
    }
    if (!CheckPeerShardRateLimit(pfrom.GetId(), time_received)) {
        vRecv.ignore(vRecv.size());
        return;
    }
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());
    {
        LOCK(m_mutex);
        ++m_stats.getutxoshard_received;
    }

    lotus::v2::GetUtxoShardRequest req{};
    std::string err;
    if (!lotus::v2::DecodeGetUtxoShardRequest(bytes, req, err)) {
        {
            LOCK(m_mutex);
            ++m_stats.malformed_messages;
        }
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), "bad-getutxoshard");
        return;
    }

    uint256 raw_hash;
    std::memcpy(raw_hash.begin(), req.pivot_block_id.data(), 32);
    const BlockHash block_hash{raw_hash};
    uint64_t height = 0;
    {
        LOCK(cs_main);
        const CBlockIndex *pindex =
            m_chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!pindex || !m_chainman.ActiveChain().Contains(pindex)) {
            return;
        }
        // The tree of a block below the tip is derived from the tip's on
        // request. The node keeps what that takes for the last
        // BLOCK_STATE_RETENTION blocks.
        if (uint64_t(m_chainman.ActiveHeight() - pindex->nHeight) >
                BLOCK_STATE_RETENTION ||
            !PrepareServingState(m_chainman.ActiveChainstate(), pindex)) {
            return;
        }
        height = static_cast<uint64_t>(pindex->nHeight);
    }

    // The walk to the shard and its siblings, and the shard's own coins:
    // not a copy of every coin of the block's state.
    lotus::v2::UtxoShardMessage shard_msg{};
    bool exported = false;
    if (!ReadBlockStateTree(
            block_hash, height,
            [&](const std::shared_ptr<const lotus::v2::SmtNode> &root,
                const lotus::v2::MonetaryState &) {
                exported = lotus::v2::ExportUtxoShardFromTree(
                    root, req.pivot_block_id, req.prefix_depth,
                    req.prefix_bits, shard_msg, err);
            }) ||
        !exported) {
        return;
    }
    std::vector<uint8_t> payload;
    if (!lotus::v2::EncodeUtxoShardMessage(shard_msg, payload, err)) {
        return;
    }
    AccountReplyBytes(pfrom.GetId(), payload.size());
    m_connman.PushMessage(&pfrom,
                          NetMsg::Make(NetMsgType::UTXOSHARD, Span{payload}));
} catch (const V2StateCacheError &failure) {
    StopServingOnTreeStoreFailure(m_chainman.GetNotifications(), failure,
                                  "getutxoshard");
}

void V2PeerProtocolHandler::HandleUtxoShard(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds /*time_received*/) {
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());

    lotus::v2::UtxoShardMessage shard_msg{};
    std::string err;
    const bool decoded =
        lotus::v2::DecodeUtxoShardMessage(bytes, shard_msg, err);

    bool need_discourage = false;
    std::string discourage_reason;
    bool all_shards_ready = false;
    BlockHash pivot_hash{};
    lotus::v2::UtxoRootsMessage verified_roots{};
    std::vector<lotus::v2::UtxoShardMessage> verified_shards_vec;
    {
        LOCK(m_mutex);
        ++m_stats.utxoshard_received;
        if (!decoded) {
            ++m_stats.malformed_messages;
            ++m_stats.swarm_corrupted_shards_rejected;
            if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS) {
                HandleSwarmPeerFailureLocked(pfrom.GetId(), std::nullopt);
            }
            need_discourage = true;
            discourage_reason = "bad-utxoshard";
        } else if (m_swarm.state == FastSyncSwarmState::FETCHING_SHARDS &&
                   m_swarm.has_verified_roots &&
                   shard_msg.pivot_block_id == m_swarm.pivot_v2_id) {
            const ShardKey key{shard_msg.prefix_depth, shard_msg.prefix_bits};
            if (m_swarm.verified_shards.count(key) == 0) {
                const bool was_in_flight =
                    m_swarm.in_flight_shards.count(key) > 0;
                const auto it_pend = std::find(m_swarm.pending_shards.begin(),
                                               m_swarm.pending_shards.end(),
                                               key);
                const bool was_pending =
                    it_pend != m_swarm.pending_shards.end();
                if (was_in_flight || was_pending) {
                    const auto &expected_d8 =
                        m_swarm.verified_roots
                            .shards[shard_msg.prefix_bits & 0xFF];
                    if (!lotus::v2::VerifyAndBuildUtxoShard(
                            expected_d8,
                            static_cast<uint64_t>(m_swarm.pivot_height),
                            shard_msg, nullptr, err)) {
                        ++m_stats.swarm_corrupted_shards_rejected;
                        HandleSwarmPeerFailureLocked(pfrom.GetId(), key);
                        need_discourage = true;
                        discourage_reason = "bad-utxoshard-proof";
                    } else {
                        ++m_stats.swarm_shards_verified;
                        m_swarm.in_flight_shards.erase(key);
                        if (was_pending) {
                            m_swarm.pending_shards.erase(it_pend);
                        }
                        {
                            const auto now =
                                GetTime<std::chrono::microseconds>();
                            auto &pacing = m_swarm.peer_pacing[pfrom.GetId()];
                            const size_t extra =
                                AdditionalReplyUnits(bytes.size());
                            pacing.units_used = std::min(
                                MAX_SHARD_MESSAGES_PER_WINDOW,
                                pacing.units_used + extra);
                            pacing.estimated_shard_units = std::max(
                                pacing.estimated_shard_units, 1 + extra);
                            pacing.made_progress = true;
                            bool peer_still_in_flight = false;
                            for (const auto &[_, supplier] :
                                 m_swarm.in_flight_shards) {
                                if (supplier == pfrom.GetId()) {
                                    peer_still_in_flight = true;
                                    break;
                                }
                            }
                            if (peer_still_in_flight) {
                                m_swarm.request_deadlines[pfrom.GetId()] =
                                    now + 30s;
                            } else {
                                m_swarm.request_deadlines.erase(pfrom.GetId());
                            }
                        }
                        m_swarm.verified_shards[key] = std::move(shard_msg);
                        if (m_swarm.pending_shards.empty() &&
                            m_swarm.in_flight_shards.empty() &&
                            m_swarm.verified_shards.size() ==
                                m_swarm.total_non_empty_shards) {
                            all_shards_ready = true;
                            pivot_hash = m_swarm.pivot_hash;
                            verified_roots = m_swarm.verified_roots;
                            verified_shards_vec.reserve(
                                m_swarm.verified_shards.size());
                            for (const auto &[_, s] : m_swarm.verified_shards) {
                                verified_shards_vec.push_back(s);
                            }
                        } else {
                            DispatchPendingSwarmShardsLocked();
                        }
                    }
                }
            }
        }
    }

    if (need_discourage) {
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), discourage_reason);
        return;
    }

    if (all_shards_ready) {
        lotus::v2::UtxoSet assembled_utxo;
        lotus::v2::MonetaryState assembled_monetary{};
        std::string act_err;
        bool assembled = false;
        {
            LOCK(cs_main);
            CBlockIndex *pindex_pivot =
                m_chainman.m_blockman.LookupBlockIndex(pivot_hash);
            assembled =
                pindex_pivot &&
                lotus::v2::AssembleAndVerifyFastSyncPivot(
                    pindex_pivot->GetBlockHeader().ToV2Header(),
                    GetActiveV2ChainId(), verified_roots, verified_shards_vec,
                    assembled_utxo, assembled_monetary, act_err);
        }
        if (!assembled) {
            LOCK(m_mutex);
            m_swarm.state = FastSyncSwarmState::FAILED;
            return;
        }
        ActivateAssembledPivot(std::move(assembled_utxo), assembled_monetary);
    }
}

void V2PeerProtocolHandler::HandleGetBlockUndo(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds time_received) try {
    if (!IsServeUtxoShardsEnabled()) {
        vRecv.ignore(vRecv.size());
        return;
    }
    if (!CheckPeerShardRateLimit(pfrom.GetId(), time_received)) {
        vRecv.ignore(vRecv.size());
        return;
    }
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());
    {
        LOCK(m_mutex);
        ++m_stats.getblockundo_received;
    }

    lotus::v2::GetBlockUndoRequest req{};
    std::string err;
    if (!lotus::v2::DecodeGetBlockUndoRequest(bytes, req, err)) {
        {
            LOCK(m_mutex);
            ++m_stats.malformed_messages;
        }
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), "bad-getblockundo");
        return;
    }

    uint256 raw_hash;
    std::memcpy(raw_hash.begin(), req.block_id.data(), 32);
    const BlockHash block_hash{raw_hash};
    BlockHash parent_hash;
    uint64_t parent_height = 0;
    CBlock block;
    const auto served_block = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
        -> const CBlockIndex * {
        const auto *index = m_chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!index || !index->pprev ||
            !CanServeUndo(m_chainman.ActiveChain().Contains(index),
                          m_chainman.ActiveHeight(), index->nHeight)) {
            return nullptr;
        }
        return index;
    };
    if (!WITH_LOCK(cs_main, return served_block())) {
        return;
    }
    if (SendServedReply(pfrom, NetMsgType::BLOCKUNDO, block_hash)) {
        return;
    }
    const CBlockIndex *served{nullptr};
    {
        LOCK(cs_main);
        // A reorganisation may have changed the active chain while unlocked.
        const CBlockIndex *pindex = served_block();
        if (!pindex ||
            !PrepareServingState(m_chainman.ActiveChainstate(), pindex->pprev)) {
            return;
        }
        parent_hash = pindex->pprev->GetBlockHash();
        parent_height = static_cast<uint64_t>(pindex->pprev->nHeight);
        served = pindex;
    }
    // Read from disk without holding cs_main, as a block is for getdata. A
    // block index entry lives as long as the node.
    if (!m_chainman.m_blockman.ReadBlock(block, *served)) {
        return;
    }
    struct V2OutpointLess {
        bool operator()(const lotus::v2::Outpoint &a,
                        const lotus::v2::Outpoint &b) const {
            if (a.tx_id != b.tx_id) {
                return a.tx_id < b.tx_id;
            }
            return a.index < b.index;
        }
    };

    std::set<lotus::v2::Outpoint, V2OutpointLess> created_outpoints;
    for (const auto &ptx : block.vtx) {
        const CTransaction &tx = *ptx;
        lotus::v2::Hash txid{};
        std::memcpy(txid.data(), tx.GetId().begin(), 32);
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            if (tx.vout[j].scriptPubKey.IsUnspendable()) {
                continue;
            }
            const lotus::v2::Output v2out = tx.vout[j].ToV2Output();
            if (!v2out.IsBurn()) {
                created_outpoints.insert(
                    lotus::v2::Outpoint{txid, static_cast<uint32_t>(j)});
            }
        }
    }

    lotus::v2::BlockUndoMessage undo_msg{};
    undo_msg.block_id = req.block_id;
    // Each spent coin is looked up in the parent's tree: a walk per input,
    // not a copy of every coin of the parent's state.
    bool complete = true;
    if (!ReadBlockStateTree(
            parent_hash, parent_height,
            [&](const std::shared_ptr<const lotus::v2::SmtNode> &parent_root,
                const lotus::v2::MonetaryState &parent_mon_state) {
                undo_msg.parent_monetary_state =
                    lotus::v2::EncodeMonetaryState(parent_mon_state);
                for (const auto &ptx : block.vtx) {
                    const CTransaction &tx = *ptx;
                    if (tx.IsCoinBase()) {
                        continue;
                    }
                    for (const auto &txin : tx.vin) {
                        if (txin.nFlags == 3) {
                            continue;
                        }
                        lotus::v2::Outpoint op{};
                        std::memcpy(op.tx_id.data(),
                                    txin.prevout.GetTxId().begin(), 32);
                        op.index = txin.prevout.GetN();
                        if (created_outpoints.count(op) > 0) {
                            // Intra-block spend (I_h^intra): excluded from
                            // BlockUndo
                            continue;
                        }
                        const auto coin =
                            lotus::v2::SmtFind(parent_root, op);
                        if (!coin) {
                            complete = false;
                            return;
                        }
                        undo_msg.prior_spent_coins.push_back(*coin);
                    }
                }
            }) ||
        !complete) {
        return;
    }
    std::vector<uint8_t> payload;
    if (!lotus::v2::EncodeBlockUndoMessage(
            undo_msg, undo_msg.prior_spent_coins.size(), payload, err)) {
        return;
    }
    KeepServedReply(NetMsgType::BLOCKUNDO, block_hash, payload);
    AccountReplyBytes(pfrom.GetId(), payload.size());
    m_connman.PushMessage(&pfrom,
                          NetMsg::Make(NetMsgType::BLOCKUNDO, Span{payload}));
} catch (const V2StateCacheError &failure) {
    StopServingOnTreeStoreFailure(m_chainman.GetNotifications(), failure,
                                  "getblockundo");
}

void V2PeerProtocolHandler::HandleBlockUndo(
    CNode &pfrom, DataStream &vRecv,
    std::chrono::microseconds /*time_received*/) {
    const auto span = MakeUCharSpan(vRecv);
    const std::vector<uint8_t> bytes(span.begin(), span.end());
    vRecv.ignore(vRecv.size());

    // An undo for the block in flight is bounded by that block: the coins
    // its inputs spend if its body is at hand, else what its committed size
    // can hold. Any other undo is bounded by its bytes alone (and ignored).
    uint64_t max_spent{std::numeric_limits<uint64_t>::max()};
    if (bytes.size() >= 32) {
        uint256 id;
        std::copy_n(bytes.begin(), 32, id.begin());
        LOCK(m_mutex);
        if (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING &&
            BlockHash{id} == m_swarm.undo_in_flight_hash) {
            max_spent = m_swarm.undo_in_flight_spent.value_or(
                m_swarm.undo_in_flight_size / MIN_SPENDING_INPUT_BYTES);
        }
    }
    lotus::v2::BlockUndoMessage undo_msg{};
    std::string err;
    const bool decoded =
        lotus::v2::DecodeBlockUndoMessage(
            bytes, max_spent, undo_msg, err);

    bool body_missing = false;
    if (decoded) {
        uint256 id; std::copy(undo_msg.block_id.begin(), undo_msg.block_id.end(), id.begin());
        LOCK(cs_main);
        const auto *index = m_chainman.m_blockman.LookupBlockIndex(BlockHash{id});
        body_missing = index && !index->nStatus.hasData();
    }
    BlockHash block_hash{};
    bool should_peel = false;
    bool need_discourage = false;
    std::string discourage_reason;
    std::shared_ptr<const CBlock> block_override;
    {
        LOCK(m_mutex);
        ++m_stats.blockundo_received;
        if (!decoded) {
            ++m_stats.malformed_messages;
            ++m_stats.swarm_corrupted_undo_rejected;
            if (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING) {
                HandleSwarmPeerFailureLocked(pfrom.GetId(), std::nullopt);
            }
            need_discourage = true;
            discourage_reason = "bad-blockundo";
        } else {
            uint256 raw_hash;
            std::memcpy(raw_hash.begin(), undo_msg.block_id.data(), 32);
            block_hash = BlockHash{raw_hash};
            if (m_swarm.state == FastSyncSwarmState::PIVOT_ACTIVE_PEELING &&
                block_hash == m_swarm.undo_in_flight_hash) {
                if (body_missing && !m_swarm.need_peel_block && !m_swarm.pending_peel_block) {
                    m_swarm.need_peel_block = true;
                    const std::vector<CInv> request{CInv(MSG_BLOCK, block_hash)};
                    if (m_swarm.undo_in_flight_size > 0) {
                        pfrom.m_solicited.SetBlockSize(
                            uint256{block_hash}, m_swarm.undo_in_flight_size);
                    }
                    m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::GETDATA, request));
                }
                if (m_swarm.need_peel_block && !m_swarm.pending_peel_block) {
                    m_swarm.pending_peel_undo = undo_msg;
                } else {
                    block_override = m_swarm.pending_peel_block;
                    should_peel = true;
                }
            }
        }
    }

    if (need_discourage) {
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), discourage_reason);
        return;
    }

    if (!should_peel) {
        return;
    }

    Chainstate::FastSyncPeelResult peel_res{};
    std::string peel_err;
    bool peeled = false;
    bool next_need_block = false;
    uint64_t next_size = 0;
    FlatFilePos next_pos;
    {
        LOCK(cs_main);
        peeled = m_chainman.ActiveChainstate().PeelFastSyncBlock(
            block_hash, undo_msg, block_override.get(), peel_res, peel_err);
        if (peeled && peel_res.fast_sync_active &&
            peel_res.earliest_verified_height > 0) {
            const CBlockIndex *pnext =
                m_chainman.m_blockman.LookupBlockIndex(peel_res.parent_blockhash);
            next_need_block = (pnext && !pnext->nStatus.hasData());
            next_size = pnext ? pnext->nSize : 0;
            next_pos = StoredBlockPos(pnext);
        }
    }
    const std::optional<uint64_t> next_spent{
        SpentCoinsAt(next_pos, peel_res.parent_blockhash)};

    bool peel_failed_discourage = false;
    {
        LOCK(m_mutex);
        if (!peeled) {
            ++m_stats.swarm_corrupted_undo_rejected;
            HandleSwarmPeerFailureLocked(pfrom.GetId(), std::nullopt);
            peel_failed_discourage = true;
        } else {
            ++m_stats.swarm_blocks_peeled;
            ++m_swarm.blocks_peeled;
            m_swarm.undo_in_flight_hash = BlockHash{};
            m_swarm.undo_in_flight_peer = -1;
            m_swarm.need_peel_block = false;
            m_swarm.pending_peel_block.reset();
            m_swarm.pending_peel_undo.reset();
            if (!peel_res.fast_sync_active ||
                peel_res.earliest_verified_height <= 0 ||
                (m_swarm.max_peel_blocks > 0 &&
                 m_swarm.blocks_peeled >= m_swarm.max_peel_blocks)) {
                m_swarm.state = FastSyncSwarmState::COMPLETED;
            } else if (m_swarm.auto_peel) {
                m_swarm.need_peel_block = next_need_block;
                RequestNextReversePeelBlockLocked(
                    peel_res.earliest_verified_height,
                    peel_res.parent_blockhash, next_size, next_spent);
            }
        }
    }

    if (peel_failed_discourage) {
        pfrom.fDisconnect = true;
        m_peerman.DiscouragePeer(pfrom.GetId(), "bad-blockundo-peel");
    }
}

void V2PeerProtocolHandler::NotifyReversePeelBlockReceived(
    const BlockHash &block_hash, const std::shared_ptr<const CBlock> &pblock) {
    if (!pblock) {
        return;
    }
    lotus::v2::BlockUndoMessage undo_msg{};
    NodeId undo_peer = -1;
    bool ready_to_peel = false;
    std::optional<lotus::v2::UtxoSet> pivot_utxo;
    lotus::v2::MonetaryState pivot_monetary{};
    {
        LOCK(m_mutex);
        if (m_swarm.state == FastSyncSwarmState::FETCHING_PIVOT_BLOCK &&
            block_hash == m_swarm.pivot_hash && m_swarm.pending_pivot_utxo) {
            pivot_utxo = std::move(m_swarm.pending_pivot_utxo);
            m_swarm.pending_pivot_utxo.reset();
            pivot_monetary = m_swarm.pending_pivot_monetary;
        } else if (m_swarm.state != FastSyncSwarmState::PIVOT_ACTIVE_PEELING ||
                   block_hash != m_swarm.undo_in_flight_hash) {
            return;
        } else {
            m_swarm.pending_peel_block = pblock;
            m_swarm.need_peel_block = false;
            if (m_swarm.pending_peel_undo.has_value()) {
                undo_msg = *m_swarm.pending_peel_undo;
                undo_peer = m_swarm.undo_in_flight_peer;
                ready_to_peel = true;
            }
        }
    }
    if (pivot_utxo) {
        // The pivot block is stored: activate the state that waited for it.
        ActivateAssembledPivot(std::move(*pivot_utxo), pivot_monetary);
        return;
    }

    if (!ready_to_peel) {
        return;
    }

    Chainstate::FastSyncPeelResult peel_res{};
    std::string peel_err;
    bool peeled = false;
    bool next_need_block = false;
    uint64_t next_size = 0;
    FlatFilePos next_pos;
    {
        LOCK(cs_main);
        peeled = m_chainman.ActiveChainstate().PeelFastSyncBlock(
            block_hash, undo_msg, pblock.get(), peel_res, peel_err);
        if (peeled && peel_res.fast_sync_active &&
            peel_res.earliest_verified_height > 0) {
            const CBlockIndex *pnext =
                m_chainman.m_blockman.LookupBlockIndex(peel_res.parent_blockhash);
            next_need_block = (pnext && !pnext->nStatus.hasData());
            next_size = pnext ? pnext->nSize : 0;
            next_pos = StoredBlockPos(pnext);
        }
    }
    const std::optional<uint64_t> next_spent{
        SpentCoinsAt(next_pos, peel_res.parent_blockhash)};

    bool peel_failed_discourage = false;
    {
        LOCK(m_mutex);
        if (!peeled) {
            ++m_stats.swarm_corrupted_undo_rejected;
            if (undo_peer >= 0) {
                HandleSwarmPeerFailureLocked(undo_peer, std::nullopt);
                peel_failed_discourage = true;
            }
        } else {
            ++m_stats.swarm_blocks_peeled;
            ++m_swarm.blocks_peeled;
            m_swarm.undo_in_flight_hash = BlockHash{};
            m_swarm.undo_in_flight_peer = -1;
            m_swarm.need_peel_block = false;
            m_swarm.pending_peel_block.reset();
            m_swarm.pending_peel_undo.reset();
            if (!peel_res.fast_sync_active ||
                peel_res.earliest_verified_height <= 0 ||
                (m_swarm.max_peel_blocks > 0 &&
                 m_swarm.blocks_peeled >= m_swarm.max_peel_blocks)) {
                m_swarm.state = FastSyncSwarmState::COMPLETED;
            } else if (m_swarm.auto_peel) {
                m_swarm.need_peel_block = next_need_block;
                RequestNextReversePeelBlockLocked(
                    peel_res.earliest_verified_height,
                    peel_res.parent_blockhash, next_size, next_spent);
            }
        }
    }

    if (peel_failed_discourage && undo_peer >= 0) {
        m_peerman.DiscouragePeer(undo_peer, "bad-blockundo-peel");
    }
}


} // namespace lotus::v2::net
