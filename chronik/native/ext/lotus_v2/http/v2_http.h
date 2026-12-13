// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef CHRONIK_NATIVE_EXT_LOTUS_V2_HTTP_V2_HTTP_H
#define CHRONIK_NATIVE_EXT_LOTUS_V2_HTTP_V2_HTTP_H

#include <chronik/native/http.h>

#include <ext/lotus_v2/query/branches.h>
#include <ext/lotus_v2/service/authority.h>

#include <array>
#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace chronik::native {
class GroupDef;
namespace mem {
class Mempool;
} // namespace mem
} // namespace chronik::native

/**
 * The unified confirmed Lotus index API (Protobuf + canonical Proto3 JSON)
 * registered directly on the bare-root Chronik router:
 *
 *   GET  /status
 *   POST /branches/utxos
 *   POST /branches/outputs
 *   GET  /outputs/:txid/:out_idx
 *   GET  /explorer/blocks
 *   GET  /explorer/blocks/by-height/:height
 *   GET  /explorer/blocks/:block_id
 *   GET  /explorer/blocks/:block_id/transactions
 *   GET  /explorer/transactions/by-id/:txid
 *   GET  /explorer/transactions/by-hash/:txhash
 *   GET  /explorer/transactions/by-id/:txid/inputs
 *   GET  /explorer/transactions/by-id/:txid/outputs
 *   GET  /explorer/transactions/by-id/:txid/witnesses
 *   GET  /explorer/transactions/by-id/:txid/wire
 *   GET  /explorer/assets
 *   GET  /explorer/assets/:token_id
 *   GET  /explorer/assets/:token_id/events
 *   GET  /explorer/assets/:token_id/outputs
 *
 * Content negotiation defaults to binary Protobuf (`application/x-protobuf`)
 * and serves canonical Proto3 JSON (`application/json`) when requested via
 * `Accept: application/json`.
 */
namespace chronik::native::lotus_v2 {
struct SharedV2Db;
class V2Service;
} // namespace chronik::native::lotus_v2

namespace chronik::native::lotus_v2::http {

/** Relay fee rate for a transaction entering the next block. */
struct RelayFeeRate {
    /** Atoms per 1,000 cost units. */
    uint64_t atoms_per_kcu = 0;
    /** Height of the tip the rate was computed on. */
    uint64_t height = 0;
    /** The floor rate of the same tip: atoms per 1,000 cost units. */
    uint64_t floor_atoms_per_kcu = 0;
    /** Dust limit of the block built on that tip, in atoms. */
    uint64_t dust_limit_atoms = 0;
    /** Rent rate of that block: atoms per block times 2^32, in decimal. */
    std::string rent_atoms_per_block_q32;
    /** Block id (digest bytes) of the tip at `height`, read with the rate. */
    std::array<uint8_t, 32> block_id{};
};

/** The consensus size limit of the block that follows the tip. */
struct BlockSizeLimit {
    uint64_t limit = 0;
    uint64_t median = 0;
    uint32_t window = 0;
    /** Height of the tip the limit was computed on. */
    uint64_t height = 0;
};

/**
 * The node's coin lifespan rule, with what turns a height into a time. The
 * rent that buys blocks beyond the minimum is RelayFeeRate's.
 */
struct CoinLifespan {
    /** Height of the node's tip. */
    uint64_t height = 0;
    /** Seconds the network aims to leave between blocks. */
    uint32_t target_block_interval_seconds = 0;
    uint64_t min_blocks = 0;
    uint64_t max_blocks = 0;
};

/** The node's Avalanche finality boundary on its active chain. */
struct ChainFinality {
    /** The tip of the chain the boundary was read on. */
    Anchor tip;
    /** Height of the last finalized block; nullopt when none is. */
    std::optional<uint64_t> finalized_height;
};

/**
 * What the node tells Chronik beyond the index. Every member may be empty;
 * all are called without the database lock, because the node answers under
 * its own.
 */
struct NodeSources {
    /**
     * The node's current relay fee rate, for GET /status; a nullopt answer
     * when the node cannot price.
     */
    std::function<std::optional<RelayFeeRate>()> fee_rate;
    /**
     * The size limit of the next block, for GET /status; a nullopt answer
     * when the node has none.
     */
    std::function<std::optional<BlockSizeLimit>()> block_size_limit;
    /** The node's coin lifespan rule, for GET /status. */
    std::function<std::optional<CoinLifespan>()> coin_lifespan;
    /**
     * For each outpoint, in order, the expiry height in the node's record of
     * the coin; nullopt where the node holds no such unspent coin.
     */
    std::function<std::vector<std::optional<uint64_t>>(
        const std::vector<OutPoint> &)>
        coin_expiry_heights;
    /**
     * The Avalanche finality boundary; empty when the node does not run
     * Avalanche, a nullopt answer when it has no chain view. Unlike the
     * others it takes no lock, and is read while the database is held so a
     * response describes one boundary.
     */
    std::function<std::optional<ChainFinality>()> chain_finality;
    /**
     * Runs `read` on Chronik's mempool and the branch group that indexes it
     * (the data /script/branch serves), under the indexer's lock; false when
     * the indexer cannot be read. Empty when the service has no indexer, and
     * then /branches/* report nothing unconfirmed.
     */
    std::function<bool(
        const std::function<void(const mem::Mempool &, const GroupDef &)> &)>
        mempool;
    /** Host::AreFrozen: for each txid, in order, whether it is frozen now. */
    std::function<std::vector<bool>(const std::vector<TxId> &)> frozen;
};

/** Confirmed-index HTTP state shared across requests. */
struct V2HttpState {
    /** Operational transition failure; cleared only by successful indexing. */
    std::shared_ptr<std::atomic<bool>> index_error;
    /** Per-service-open entropy. */
    std::array<uint8_t, 16> service_epoch{};
    /** Confirmed database; reads answer 503 if another owner holds it. */
    std::shared_ptr<SharedV2Db> db;
    /** Coherent stamped node observation; empty when unavailable. */
    std::function<AuthoritativeState()> node_anchor;
    /** Host SHA-256 (branch filter and explorer cursor digests). */
    query_branches::Sha256Fn sha256;
    /** What the node answers beyond the index. */
    NodeSources node;
};

/** The state of an open service. */
V2HttpState MakeV2HttpState(
    const V2Service &service, query_branches::Sha256Fn sha256,
    NodeSources node = {});

/**
 * Current state per request; nullopt while the service is closed, which
 * every route answers as index_unavailable.
 */
using V2HttpStateProvider = std::function<std::optional<V2HttpState>()>;

/** Register the unified 18-route bare-root confirmed-index API. */
void RegisterV2Routes(Router &router, V2HttpStateProvider provider);
void RegisterV2ExplorerRoutes(Router &router, V2HttpStateProvider provider);

} // namespace chronik::native::lotus_v2::http

#endif // CHRONIK_NATIVE_EXT_LOTUS_V2_HTTP_V2_HTTP_H
