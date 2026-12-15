// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_V2_PROTOCOL_HANDLER_H
#define BITCOIN_NET_V2_PROTOCOL_HANDLER_H

#include <blockencodings.h>
#include <flatfile.h>
#include <lotus_v2/commitment.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/monetary.h>
#include <net.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

class CBlockIndex;
class ChainstateManager;
class CTxMemPool;
class PeerManager;
struct TemplateLayer;
namespace kernel {
class Notifications;
}

namespace lotus::v2::net {

/** Undo uses the parent tree, one step farther back than the block. */
constexpr bool CanServeUndo(bool active, int tip, int height) {
    return active && height > 0 && tip >= height &&
           uint64_t(tip - height) < BLOCK_STATE_RETENTION;
}


/**
 * A failure of the tree store met while answering a peer's getutxoroots,
 * getutxoshard or getblockundo (`request`). An expired held view
 * abandons only this request. Other store errors stop the node.
 * Neither failure is the peer's fault.
 */
void StopServingOnTreeStoreFailure(kernel::Notifications &notifications,
                                   const V2StateCacheError &failure,
                                   const char *request);

/**
 * Scope tag for generalized Merklix set reconciliation.
 */
enum class ReconScope : uint8_t {
    LIVE_MEMPOOL = 0x01,
    EPOCH_BATCH = 0x02,
    BLOCK_RECON = 0x03,
    AVA_CONFLICT_SET = 0x04,
};

constexpr bool IsValidReconScope(uint8_t raw) noexcept {
    return raw >= static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL) &&
           raw <= static_cast<uint8_t>(ReconScope::AVA_CONFLICT_SET);
}

/**
 * Deterministically derive the 128-bit SipHash key (k0, k1) for Merklix set
 * reconciliation from (scope, context_id, epoch_or_nonce) using tagged BLAKE3.
 */
std::pair<uint64_t, uint64_t>
DeriveReconSipHashKey(ReconScope scope, const uint256 &context_id,
                      uint64_t epoch_or_nonce = 0) noexcept;

/**
 * Check whether (salt_k0, salt_k1) is a valid deterministically derived key
 * for (scope, context_id).
 */
bool IsValidReconSipHashKey(ReconScope scope, const uint256 &context_id,
                            uint64_t salt_k0, uint64_t salt_k1) noexcept;

/**
 * Compute the 256-bit SubtreeA Merklix root over a CTOR-normalized set of
 * non-coinbase transactions.
 */
uint256 ComputeScopedMerklixRoot(const std::vector<CTransactionRef> &txs);

/**
 * Compute the 256-bit block TransactionRoot in O(1) from a coinbase
 * transaction and a precomputed SubtreeA root.
 */
uint256 ComputeV2TxRootFromSubtreeA(const CTransaction &coinbase_tx,
                                    const lotus::v2::Hash &subtree_a_root);

/**
 * Precomputed candidate overlay entry storing normalized non-coinbase
 * transactions alongside their precomputed SubtreeA Merklix root.
 */
struct CandidateOverlayEntry {
    std::vector<CTransactionRef> txs;
    lotus::v2::Hash subtree_a_root{};
};

/**
 * Request for missing transactions by 64-bit salted short IDs (getshorttx).
 * Request for missing transactions by 64-bit salted short IDs (getshorttx).
 */
struct ShortTxRequest {
    static constexpr size_t MAX_SHORT_IDS = 4096;

    uint8_t scope{static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL)};
    uint256 context_id{};
    uint64_t salt_k0{0};
    uint64_t salt_k1{0};
    std::vector<uint64_t> short_ids;

    SERIALIZE_METHODS(ShortTxRequest, obj) {
        READWRITE(obj.scope, obj.context_id, obj.salt_k0, obj.salt_k1,
                  obj.short_ids);
    }
};

/**
 * Response carrying transactions matching a ShortTxRequest (shorttx).
 */
struct ShortTxResponse {
    static constexpr size_t MAX_TXS = 4096;

    uint8_t scope{static_cast<uint8_t>(ReconScope::LIVE_MEMPOOL)};
    uint256 context_id{};
    std::vector<CTransactionRef> txs;

    SERIALIZE_METHODS(ShortTxResponse, obj) {
        READWRITE(obj.scope, obj.context_id,
                  Using<VectorFormatter<TransactionCompression>>(obj.txs));
    }
};

/**
 * The shorttx messages that carry `txs`, in order: each holds at most
 * ShortTxResponse::MAX_TXS transactions and serializes to at most
 * MAX_PROTOCOL_MESSAGE_LENGTH bytes, the most a peer accepts. Every sender
 * of shorttx uses this. A transaction that does not fit a message by itself
 * is left out.
 */
std::vector<ShortTxResponse> SplitShortTxReply(uint8_t scope,
                                               const uint256 &context_id,
                                               std::vector<CTransactionRef> txs);

/** Decode bounded SHORTTX bodies in wire order, warming transaction caches.
 * Leaves any trailing message bytes unread, like ShortTxResponse deserialization.
 */
ShortTxResponse DecodeShortTxResponse(DataStream &stream);

/**
 * Compute non-zero 64-bit SipHash short ID for a transaction ID.
 */
uint64_t ComputeMerklixShortId(uint64_t salt_k0, uint64_t salt_k1,
                               const TxId &txid) noexcept;

/**
 * Telemetry / inspection counters for V2PeerProtocolHandler.
 */
struct V2ProtocolHandlerStats {
    uint64_t sealedheader_received{0};
    uint64_t sealedheader_reconstructed{0};
    uint64_t sealedheader_overlay_fastpath{0};
    uint64_t sealedheader_fallback_getdata{0};
    //! Times a sealed header made us build a candidate from the whole mempool
    uint64_t sealedheader_mempool_scans{0};
    uint64_t sealedheader_invalid{0};
    uint64_t sealedheader_rejected{0};
    //! Valid sealed headers whose block was not requested from the sender
    //! (already in flight, no download slot, or away from the tip)
    uint64_t sealedheader_not_requested{0};
    uint64_t getshorttx_received{0};
    uint64_t shorttx_received{0};
    uint64_t unsolicited_shorttx{0};
    uint64_t unsolicited_shorttx_dropped{0};
    uint64_t rate_limited_messages{0};
    uint64_t malformed_messages{0};
    uint64_t getutxoroots_received{0};
    uint64_t utxoroots_received{0};
    uint64_t getutxoshard_received{0};
    uint64_t utxoshard_received{0};
    uint64_t getblockundo_received{0};
    uint64_t blockundo_received{0};
    uint64_t swarm_corrupted_roots_rejected{0};
    uint64_t swarm_corrupted_shards_rejected{0};
    uint64_t swarm_corrupted_undo_rejected{0};
    uint64_t swarm_shards_verified{0};
    uint64_t swarm_blocks_peeled{0};
};

enum class FastSyncSwarmState : uint8_t {
    IDLE = 0,
    FETCHING_ROOTS = 1,
    FETCHING_SHARDS = 2,
    PIVOT_ACTIVE_PEELING = 3,
    COMPLETED = 4,
    FAILED = 5,
    //! The shards are verified, and activation waits for the pivot block:
    //! the pivot's own coinbase coins, which its child's tree takes in, are
    //! not in the pivot's tree and come only from the block.
    FETCHING_PIVOT_BLOCK = 6,
};

const char *FastSyncSwarmStateToString(FastSyncSwarmState state) noexcept;

struct FastSyncSwarmStatus {
    FastSyncSwarmState state{FastSyncSwarmState::IDLE};
    BlockHash pivot_block_hash{};
    int pivot_height{0};
    size_t total_non_empty_shards{0};
    size_t verified_shards{0};
    size_t pending_shards{0};
    size_t in_flight_shards{0};
    size_t active_peers{0};
    size_t banned_swarm_peers{0};
    uint64_t coins_imported{0};
    uint64_t corrupted_roots_rejected{0};
    uint64_t corrupted_shards_rejected{0};
    uint64_t corrupted_undo_rejected{0};
    uint64_t blocks_peeled{0};
};

/**
 * Nucleation relay's view of its short-id epochs (implemented by the peer
 * manager over txrelay::TxRelayIndex). For a LIVE_MEMPOOL context_id that
 * names a relay epoch and is keyed with that epoch's key, the handler
 * resolves short ids through the relay index instead of scanning the
 * mempool, and rate limits the messages separately from reconciliation:
 * relay requests arrive every tick.
 */
class TxRelayEpochProvider {
public:
    virtual ~TxRelayEpochProvider() = default;
    /** The SipHash key of the relay epoch named context_id, if indexed */
    virtual std::optional<std::pair<uint64_t, uint64_t>>
    RelayEpochKey(const uint256 &context_id) const = 0;
    /** Short ids are truncated to this mask (all ones except in tests) */
    virtual uint64_t RelayShortIdMask() const = 0;
    /** The mempool transactions with these short ids in this epoch, which
     * peer_id asked for and is about to be sent */
    virtual std::vector<CTransactionRef>
    ResolveRelayShortIds(NodeId peer_id, const uint256 &context_id,
                         const std::vector<uint64_t> &short_ids) const = 0;
    /** Whether we have a transaction with this short id in this epoch */
    virtual bool HaveRelayShortId(const uint256 &context_id,
                                  uint64_t short_id) const = 0;
};

/**
 * Block download bookkeeping for blocks that arrive as a sealed header
 * (implemented by the peer manager, which owns the in-flight block table and
 * the record of which peer supplied each block).
 */
class SealedHeaderBlockSink {
public:
    virtual ~SealedHeaderBlockSink() = default;
    /**
     * Validate a block rebuilt from pfrom's sealed header, crediting pfrom as
     * its source the way a reconstructed compact block credits its sender.
     */
    virtual void
    ProcessSealedHeaderBlock(CNode &pfrom,
                             const std::shared_ptr<const CBlock> &block) = 0;
    /**
     * The block could not be rebuilt and is about to be requested from pfrom
     * as a compact block: record it as in flight from pfrom. Returns false if
     * it must not be requested (it already is from this peer, or the peer or
     * the block has no download slot left).
     */
    virtual bool RequestSealedHeaderBlock(CNode &pfrom,
                                          const CBlockIndex &pindex) = 0;
};

/**
 * Constructor-injected handler for Lotus P2P protocol messages:
 * - SealedHeader ("sealedheader") fast-path O(1) block reconstruction and
 *   automatic getdata fallback.
 * - Short-ID transaction relay ("getshorttx", "shorttx") across LIVE_MEMPOOL,
 *   EPOCH_BATCH, BLOCK_RECON, and AVA_CONFLICT_SET scopes.
 * - Fast UTXO Shard Sync & Bijective Reverse Block Peeling Swarm Coordinator
 *   ("getutxoroots", "utxoroots", "getutxoshard", "utxoshard",
 *   "getblockundo", "blockundo").
 */
/** Where MatchCandidateOverlay found a sealed header's transactions */
struct RebuildMatch {
    enum class Source {
        //! A complete frozen Snowstorm overlay on the parent
        FROZEN,
        //! A frozen Avalanche pre-consensus (Merklix) epoch layer
        AVALANCHE_EPOCH,
        //! A set a peer announced (candidate overlays, scoped sets)
        ANNOUNCED,
        //! The whole mempool: its speculative Merklix overlay, or a scan
        MEMPOOL,
    };
    Source source{Source::FROZEN};
    //! FROZEN: layers below the newest complete one (0 = the newest)
    size_t layers_back{0};
    //! The matched set holds no transaction but the coinbase
    bool empty{false};
    //! This node had a complete frozen overlay on the parent (hit or miss)
    bool parent_frozen{false};
};

/**
 * For metrics only: the blocks whose sealed header reached a rebuild, from
 * then to their connection, with the bytes received for them. At most
 * MAX_BLOCKS, the oldest dropped first (a header whose block never
 * connects). Cheap when empty: one relaxed load per block message.
 */
class BlockRelayTracker {
public:
    static constexpr size_t MAX_BLOCKS{16};
    enum class Part { COMPACT, TXNS, FULL };
    struct Done {
        size_t source{0};
        std::chrono::steady_clock::duration elapsed{};
        uint64_t bytes{0};
        uint64_t block_size{0};
        bool compact{false};
        bool txns{false};
        bool full{false};
        uint64_t missing{0};
    };
    /** A sealed header for `hash`: the first one sets the source and time */
    void Start(const BlockHash &hash, size_t source,
               std::chrono::steady_clock::time_point at, uint64_t bytes,
               uint64_t block_size) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** A block-relay message for `hash`, if tracked */
    void AddPart(const BlockHash &hash, Part part, uint64_t bytes)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Transactions asked for by getblocktxn, if tracked */
    void AddMissing(const BlockHash &hash, uint64_t count)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The block connected: what was tracked, which is forgotten */
    std::optional<Done> Connected(const BlockHash &hash,
                                  std::chrono::steady_clock::time_point at)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    size_t Size() const { return m_size.load(std::memory_order_relaxed); }

private:
    struct Entry {
        BlockHash hash;
        std::chrono::steady_clock::time_point start;
        Done done;
    };
    Entry *Find(const BlockHash &hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    mutable Mutex m_mutex;
    std::deque<Entry> m_entries GUARDED_BY(m_mutex);
    std::atomic<size_t> m_size{0};
};

class V2PeerProtocolHandler {
public:
    static constexpr size_t MAX_SYNC_MESSAGES_PER_WINDOW = 32;
    /**
     * getshorttx/shorttx exchanged for relay-epoch short-id announcements,
     * and shorttx pushed unrequested to a peer that accepts it (one of each
     * per peer per relay tick at most each way, plus slack)
     */
    static constexpr size_t MAX_RELAY_MESSAGES_PER_WINDOW = 1000;
    static constexpr size_t MAX_SHARD_MESSAGES_PER_WINDOW = 512;
    static constexpr size_t SWARM_SHARDS_IN_FLIGHT_PER_PEER = 16;
    static constexpr std::chrono::milliseconds RATE_LIMIT_WINDOW{1000};
    //! Longest a sealed header's fields other than its coinbase can be
    static constexpr size_t MAX_SEALEDHEADER_OTHER_BYTES = 256;
    static constexpr size_t MAX_SEALED_MEMPOOL_ATTEMPTS = 64;
    static constexpr size_t MAX_SNOWSTORM_SEALED_LAYERS = 64;
    static constexpr size_t MAX_TRACKED_RECON_SCOPES = 64;
    static constexpr size_t MAX_SCOPED_TXS = 4096;

    V2PeerProtocolHandler(ChainstateManager &chainman, CTxMemPool &mempool,
                          CConnman &connman, PeerManager &peerman);

    /** Set once, before any message is handled */
    void SetTxRelayEpochProvider(const TxRelayEpochProvider *provider) {
        m_relay_epochs = provider;
    }
    /** Set once, before any message is handled */
    void SetSealedHeaderBlockSink(SealedHeaderBlockSink *sink) {
        m_sealed_block_sink = sink;
    }
    /** Whether (scope, context_id, k0, k1) is a relay epoch and its key */
    bool IsRelayEpoch(ReconScope scope, const uint256 &context_id, uint64_t k0,
                      uint64_t k1) const;
    /**
     * Short id of txid for a request in (scope, context_id),
     * truncated as relay epochs require
     */
    uint64_t ScopedShortId(ReconScope scope, const uint256 &context_id,
                           uint64_t k0, uint64_t k1, const TxId &txid) const;

    /**
     * Dispatch V2 protocol messages. Returns true if msg_type was handled by
     * V2PeerProtocolHandler, false if PeerManagerImpl should continue normal
     * V1/legacy processing.
     */
    bool TryHandleMessage(CNode &pfrom, const std::string &msg_type,
                          DataStream &vRecv,
                          std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    void HandleSealedHeader(CNode &pfrom, DataStream &vRecv,
                            std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleGetShortTx(CNode &pfrom, DataStream &vRecv,
                          std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleShortTx(CNode &pfrom, DataStream &vRecv,
                       std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Owe `replies` to the peer and send what its buffer takes now
    void QueueShortTxReplies(CNode &pfrom, std::vector<ShortTxResponse> replies)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    void HandleGetUtxoRoots(CNode &pfrom, DataStream &vRecv,
                            std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleUtxoRoots(CNode &pfrom, DataStream &vRecv,
                         std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleGetUtxoShard(CNode &pfrom, DataStream &vRecv,
                            std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleUtxoShard(CNode &pfrom, DataStream &vRecv,
                         std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleGetBlockUndo(CNode &pfrom, DataStream &vRecv,
                            std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void HandleBlockUndo(CNode &pfrom, DataStream &vRecv,
                         std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Register a CNode reference for direct P2P message pushing (also recorded
     * automatically in TryHandleMessage; useful for unit tests using
     * stack-allocated CNode instances).
     */
    void RegisterPeerNode(CNode &pnode) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Start an autonomous multi-peer Fast-Sync UTXO Shard Swarm session for
     * pivot_hash across peer_ids (or all connected peers if peer_ids is empty).
     */
    bool StartFastSyncSwarm(const BlockHash &pivot_hash,
                            const std::vector<NodeId> &peer_ids,
                            bool auto_peel,
                            std::string &err)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Start or resume multi-peer reverse block peeling (GETBLOCKUNDO /
     * BLOCKUNDO) backwards from earliest_verified_height toward genesis.
     */
    bool StartReversePeelSwarm(const std::vector<NodeId> &peer_ids,
                               std::string &err)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Split a pending or in-flight shard (prefix_depth, prefix_bits) into two
     * adaptive sub-shards at prefix_depth + 1 and dispatch them across healthy
     * swarm peers.
     */
    bool SplitSwarmShardToSubShards(uint8_t prefix_depth, uint16_t prefix_bits,
                                    std::string &err)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Requested historical bodies must be accepted by ABC before undo replay. */
    bool IsFastSyncBlockRequested(const BlockHash &hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void BlockDataReceived(const BlockHash &hash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Called by the normal peer send loop, including while no reply arrives. */
    void CheckFastSyncTimeouts(NodeId peer_id, std::chrono::microseconds now)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    FastSyncSwarmStatus GetFastSyncSwarmStatus() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    static constexpr uint64_t DEFAULT_MAX_PEEL_BLOCKS = 50;

    void SetServeUtxoShards(bool enabled) noexcept {
        m_serve_utxo_shards.store(enabled, std::memory_order_relaxed);
    }

    bool IsServeUtxoShardsEnabled() const noexcept {
        return m_serve_utxo_shards.load(std::memory_order_relaxed);
    }

    void SetSnapSyncEnabled(std::optional<bool> enabled)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SetReverseSyncEnabled(std::optional<bool> enabled)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsSnapSyncEnabled() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsReverseSyncEnabled() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void SetPeerServices(NodeId peer_id, ServiceFlags services)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    ServiceFlags GetPeerServices(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    void NotifyReversePeelBlockReceived(
        const BlockHash &block_hash,
        const std::shared_ptr<const CBlock> &pblock)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Register a candidate transaction overlay for O(1) sealedheader
     * reconstruction keyed by the parent block hash (or block merkle root).
     * Precomputes subtree_a_root once via lotus::v2::BuildTxSubtreeA.
     */
    void RegisterCandidateOverlay(const BlockHash &prev_block_hash,
                                  std::vector<CTransactionRef> txs)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Clear all registered candidate overlays.
     */
    void ClearCandidateOverlays() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Attempt O(1) reconstruction of a full CBlock from a SealedHeader
     * against registered candidate overlays or the local CTOR mempool.
     * Verifies both header.hashMerkleRoot and header.hashStateRoot.
     */
    std::shared_ptr<const CBlock>
    MatchCandidateOverlay(const CBlockHeader &header,
                          const CTransactionRef &coinbase_tx,
                          bool include_mempool = true,
                          RebuildMatch *match = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * For metrics: a block-relay message (cmpctblock, blocktxn, block) for
     * `hash` with a payload of `bytes`, or a getblocktxn asking for
     * `missing` transactions of it; and the block's connection. No-ops
     * without -metrics or when the block's sealed header did not reach a
     * rebuild.
     */
    void NoteBlockRelayPart(const BlockHash &hash, BlockRelayTracker::Part part,
                            uint64_t bytes);
    void NoteBlockRelayMissing(const BlockHash &hash, uint64_t missing);
    void NoteBlockConnected(const BlockHash &hash);

    /**
     * Register or update the local transaction set for a specific
     * (ReconScope, context_id) pair. For LIVE_MEMPOOL, our own view (not a
     * peer's request) reads directly from m_mempool when no explicit set is
     * registered.
     */
    void SetScopedTransactions(ReconScope scope, const uint256 &context_id,
                               std::vector<CTransactionRef> txs)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Retrieve the current local transactions for (scope, context_id).
     * Registered sets (SetScopedTransactions) are returned as they are.
     * Without one, LIVE_MEMPOOL is the whole mempool for our own view, and
     * nothing when answering a peer (for_peer): copying and sorting the
     * mempool for every request would let any peer make each of its
     * getshorttx messages cost that much. A peer fetches live-mempool
     * bodies by short id under a relay epoch (ResolveRelayShortIds).
     */
    std::vector<CTransactionRef>
    GetScopedTransactions(ReconScope scope, const uint256 &context_id,
                          std::optional<NodeId> for_peer = std::nullopt) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Resolve a list of short IDs against our local transaction set for
     * (scope, context_id).
     */
    std::vector<CTransactionRef>
    ResolveShortIds(ReconScope scope, const uint256 &context_id,
                    uint64_t salt_k0, uint64_t salt_k1,
                    const std::vector<uint64_t> &short_ids,
                    std::optional<NodeId> for_peer = std::nullopt) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Record a pending GETSHORTTX request sent to peer_id so only solicited
     * SHORTTX responses matching requested short_ids are accepted.
     */
    void RecordPendingShortTxRequest(NodeId peer_id, ReconScope scope,
                                     const uint256 &context_id,
                                     uint64_t salt_k0, uint64_t salt_k1,
                                     const std::vector<uint64_t> &short_ids)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    bool HasPendingShortTxRequests(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Configure or query whether a peer is opted into High-Bandwidth
     * unsolicited SHORTTX body push (-highbandwidthtx / TXRELAY_HIGH_BANDWIDTH).
     */
    void SetHighBandwidthShortTxPeer(NodeId peer_id, bool enabled)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsHighBandwidthShortTxPeer(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Configure or query whether a peer accepts compact SEALEDHEADER
     * (SnapBlock) block announcements (TXRELAY_SEALEDHEADER).
     */
    void SetSealedHeaderPeer(NodeId peer_id, bool enabled)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool IsSealedHeaderPeer(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Queue the getshorttx replies still owed to this peer, in order, while
     * its send buffer has room. True if some are left: the peer's next
     * message is read only once they are queued, as for getdata.
     */
    bool SendPendingShortTx(CNode &pfrom) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Clean up all per-peer state when a peer disconnects.
     */
    void RemovePeer(NodeId peer_id) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RemovePeer(CNode &pnode) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * Record and query the last block known to have been announced/sent by a
     * peer via SEALEDHEADER so we do not redundantly re-announce it back.
     */
    void RecordPeerKnownBlock(NodeId peer_id, const BlockHash &block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool PeerKnowsBlock(NodeId peer_id, const BlockHash &block_hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::optional<BlockHash> GetLastPeerKnownBlock(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    // What block announcement needs to know about each peer. Announcing runs
    // under CConnman's m_nodes_mutex, and this class holds m_mutex while calling
    // CConnman, so the announcer must read this before it iterates the nodes.
    struct PeerAnnounceView {
        std::optional<BlockHash> last_known_block;
        bool high_bandwidth{false};
        bool sealed_header{false};
    };
    std::unordered_map<NodeId, PeerAnnounceView> GetPeerAnnounceViews() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    // A sealed header from this peer was dropped by the rate limit or did not
    // connect, so the peer may have blocks this node never heard about. No later
    // announcement is guaranteed, so the caller must ask for headers.
    bool PeerHasSealedHeaderGap(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void ClearSealedHeaderGap(NodeId peer_id)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    bool CheckPeerRateLimit(NodeId peer_id,
                            std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool CheckPeerShardRateLimit(NodeId peer_id,
                                 std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /**
     * Answers to getutxoroots and getblockundo that were already built.
     * Building one reads the whole coin set of its block, and the answer
     * depends on nothing but the block, so it is built once and kept: the
     * newest MAX_SERVED_REPLIES, within MAX_SERVED_REPLY_BYTES in total.
     * SendServedReply sends a kept answer and says whether there was one.
     */
    void AccountReplyBytes(NodeId peer_id, size_t bytes)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Counts work done for a peer as that many of its requests. */
    void ChargeShardUnits(NodeId peer_id, size_t units)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /**
     * Charges the blocks a request made the node undo to the peer that
     * sent it, once the request is done and cs_main is released: each
     * costs as much as a request, so a peer cannot have 50 undone for one.
     */
    struct RewindCharge {
        V2PeerProtocolHandler &handler;
        NodeId peer;
        size_t undone{0};
        ~RewindCharge() { handler.ChargeShardUnits(peer, undone); }
    };
    bool SendServedReply(CNode &pfrom, const char *msg_type,
                         const BlockHash &block)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void KeepServedReply(const char *msg_type, const BlockHash &block,
                         const std::vector<uint8_t> &payload)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool CheckPeerRelayRateLimit(NodeId peer_id,
                                 std::chrono::microseconds time_received)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    V2ProtocolHandlerStats GetStats() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::optional<CInv> GetLastFallbackInv() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct ShardKey {
        uint8_t prefix_depth{8};
        uint16_t prefix_bits{0};

        bool operator==(const ShardKey &o) const noexcept {
            return prefix_depth == o.prefix_depth &&
                   prefix_bits == o.prefix_bits;
        }
        bool operator<(const ShardKey &o) const noexcept {
            if (prefix_depth != o.prefix_depth) {
                return prefix_depth < o.prefix_depth;
            }
            return prefix_bits < o.prefix_bits;
        }
    };

    struct FastSyncSwarmCoordinatorState {
        FastSyncSwarmState state{FastSyncSwarmState::IDLE};
        BlockHash pivot_hash{};
        lotus::v2::Hash pivot_v2_id{};
        lotus::v2::Header pivot_header{};
        int pivot_height{0};
        bool auto_peel{false};
        std::vector<NodeId> healthy_peers;
        std::unordered_set<NodeId> banned_peers;
        size_t rr_cursor{0};
        struct PeerShardPacing {
            std::chrono::microseconds window_start{0};
            size_t units_used{0};
            size_t estimated_shard_units{1};
            size_t max_in_flight{SWARM_SHARDS_IN_FLIGHT_PER_PEER};
            std::chrono::microseconds retry_after{0};
        };
        std::map<NodeId, PeerShardPacing> peer_pacing;
        std::map<NodeId, std::chrono::microseconds> request_deadlines;
        NodeId roots_in_flight_peer{-1};
        bool has_verified_roots{false};
        lotus::v2::UtxoRootsMessage verified_roots{};
        size_t total_non_empty_shards{0};
        std::deque<ShardKey> pending_shards;
        struct ShardRequest {
            NodeId peer;
            std::chrono::microseconds deadline;
        };
        std::map<ShardKey, ShardRequest> in_flight_shards;
        std::map<ShardKey, lotus::v2::UtxoShardMessage> verified_shards;
        uint64_t coins_imported{0};
        uint64_t blocks_peeled{0};
        uint64_t max_peel_blocks{DEFAULT_MAX_PEEL_BLOCKS};
        BlockHash undo_in_flight_hash{};
        //! The size undo_in_flight_hash's header commits to
        uint64_t undo_in_flight_size{0};
        std::optional<uint64_t> undo_in_flight_spent;
        NodeId undo_in_flight_peer{-1};
        std::optional<lotus::v2::BlockUndoMessage> pending_undo_for_block{};
        NodeId pending_undo_peer{-1};
        bool need_peel_block{false};
        std::shared_ptr<const CBlock> pending_peel_block;
        std::optional<lotus::v2::BlockUndoMessage> pending_peel_undo;
        //! The verified pivot state, held while the pivot block is fetched.
        std::optional<lotus::v2::UtxoSet> pending_pivot_utxo;
        lotus::v2::MonetaryState pending_pivot_monetary{};
        NodeId pivot_block_peer{-1};
    };

    bool SendRawPayloadToPeerLocked(NodeId peer_id, const char *msg_type,
                                    Span<const uint8_t> payload)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool RequestSwarmRootsLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void DispatchPendingSwarmShardsLocked(
        std::optional<std::chrono::microseconds> now_opt = std::nullopt)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void HandleSwarmPeerFailureLocked(NodeId peer_id,
                                      std::optional<ShardKey> failed_shard)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** target_size: the size target_hash's header commits to, which bounds
     * the undo and block replies (0 if unknown); spent_coins: the coins its
     * inputs spend, when its body is at hand, which bounds the undo more
     * tightly. */
    bool RequestNextReversePeelBlockLocked(
        int target_height, const BlockHash &target_hash, uint64_t target_size,
        std::optional<uint64_t> spent_coins) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Ask the next healthy swarm peer for the pivot block. */
    bool RequestPivotBlockLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /**
     * Activate a verified pivot state, or, while the pivot block is not
     * stored, hold the state and fetch the block first.
     */
    void ActivateAssembledPivot(lotus::v2::UtxoSet utxo,
                                const lotus::v2::MonetaryState &monetary)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Note, for a peer this node asks about the block, the size its header
     * commits to (and the coins it spends, if known): they bound the replies
     * (SolicitedReplies). */
    void NoteBlockSizeLocked(NodeId peer_id, const BlockHash &hash,
                             uint64_t size,
                             std::optional<uint64_t> spent_coins = std::nullopt)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Where a block's body is stored, if it is (null otherwise). */
    static FlatFilePos StoredBlockPos(const CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The earlier coins the inputs of the block stored at pos spend,
     * exactly the count its undo carries, or nothing if it cannot be read
     * (or is not that block). Reads and deserializes the block, so never
     * under cs_main. */
    std::optional<uint64_t> SpentCoinsAt(const FlatFilePos &pos,
                                         const BlockHash &hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_main);

    ChainstateManager &m_chainman;
    CTxMemPool &m_mempool;
    CConnman &m_connman;
    PeerManager &m_peerman;
    const TxRelayEpochProvider *m_relay_epochs{nullptr};
    SealedHeaderBlockSink *m_sealed_block_sink{nullptr};
    std::atomic<bool> m_serve_utxo_shards{true};

    std::optional<bool> m_snapsync_enabled_override GUARDED_BY(m_mutex);
    std::optional<bool> m_reversesync_enabled_override GUARDED_BY(m_mutex);
    bool PeerSupportsUtxoShardsLocked(NodeId peer_id) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    BlockRelayTracker m_relay_tracker;
    mutable Mutex m_mutex;
    std::unordered_map<NodeId, CNode *> m_peer_nodes GUARDED_BY(m_mutex);
    std::unordered_map<NodeId, ServiceFlags> m_peer_services GUARDED_BY(m_mutex);
    FastSyncSwarmCoordinatorState m_swarm GUARDED_BY(m_mutex);
    std::map<BlockHash, std::vector<CandidateOverlayEntry>>
        m_candidate_overlays GUARDED_BY(m_mutex);

    struct ScopeKey {
        ReconScope scope;
        uint256 context_id;

        bool operator<(const ScopeKey &other) const noexcept {
            if (scope != other.scope) {
                return static_cast<uint8_t>(scope) <
                       static_cast<uint8_t>(other.scope);
            }
            return context_id < other.context_id;
        }
    };
    struct ScopedTxSetEntry {
        std::vector<CTransactionRef> txs;
        lotus::v2::Hash subtree_a_root{};
    };
    std::map<ScopeKey, ScopedTxSetEntry>
        m_scoped_txs GUARDED_BY(m_mutex);

    struct PendingShortTxKey {
        NodeId peer_id;
        ReconScope scope;
        uint256 context_id;

        bool operator<(const PendingShortTxKey &other) const noexcept {
            if (peer_id != other.peer_id) {
                return peer_id < other.peer_id;
            }
            if (scope != other.scope) {
                return static_cast<uint8_t>(scope) <
                       static_cast<uint8_t>(other.scope);
            }
            return context_id < other.context_id;
        }
    };
    struct PendingShortTxEntry {
        uint64_t salt_k0{0};
        uint64_t salt_k1{0};
        std::unordered_set<uint64_t> requested_short_ids;
    };
    std::map<PendingShortTxKey, PendingShortTxEntry>
        m_pending_shorttx_requests GUARDED_BY(m_mutex);

    //! getshorttx replies not yet queued for each peer (its send buffer
    //! filled): at most one request's, as its next message waits for them
    std::unordered_map<NodeId, std::deque<ShortTxResponse>>
        m_shorttx_replies GUARDED_BY(m_mutex);

    std::unordered_set<NodeId>
        m_high_bandwidth_shorttx_peers GUARDED_BY(m_mutex);
    std::unordered_set<NodeId>
        m_sealed_header_peers GUARDED_BY(m_mutex);

    struct CachedFrozenLayerRoot {
        std::weak_ptr<const ::TemplateLayer> layer_ref;
        lotus::v2::Hash subtree_a_root{};
    };
    mutable BlockHash m_cached_frozen_tip GUARDED_BY(m_mutex){};
    mutable std::unordered_map<const ::TemplateLayer *,
                               CachedFrozenLayerRoot>
        m_snowstorm_layer_roots GUARDED_BY(m_mutex);

    struct PeerRateState {
        std::chrono::microseconds window_start{0};
        size_t count{0};
    };
    std::unordered_map<NodeId, PeerRateState>
        m_peer_rates GUARDED_BY(m_mutex);
    std::unordered_set<NodeId> m_sealed_header_gaps GUARDED_BY(m_mutex);
    std::unordered_map<NodeId, PeerRateState>
        m_peer_shard_windows GUARDED_BY(m_mutex);
    static constexpr size_t MAX_SERVED_REPLIES = 8;
    static constexpr size_t MAX_SERVED_REPLY_BYTES = 4 * 1024 * 1024;
    struct ServedReply {
        const char *msg_type;
        BlockHash block;
        std::shared_ptr<const std::vector<uint8_t>> payload;
    };
    //! Newest first.
    std::deque<ServedReply> m_served_replies GUARDED_BY(m_mutex);
    std::unordered_map<NodeId, PeerRateState>
        m_peer_relay_windows GUARDED_BY(m_mutex);
    std::unordered_map<NodeId, BlockHash>
        m_peer_known_blocks GUARDED_BY(m_mutex);

    mutable V2ProtocolHandlerStats m_stats GUARDED_BY(m_mutex);
    std::optional<CInv> m_last_fallback_inv GUARDED_BY(m_mutex);
    //! Headers that already had their one attempt against the mempool, oldest first
    std::deque<BlockHash> m_sealed_mempool_attempts GUARDED_BY(m_mutex);
};

} // namespace lotus::v2::net

#endif // BITCOIN_NET_V2_PROTOCOL_HANDLER_H
